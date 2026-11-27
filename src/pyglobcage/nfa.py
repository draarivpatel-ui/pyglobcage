"""Deterministic-resource Thompson NFA compiler and simulator.

This module is deliberately independent of Python's re and fnmatch modules.
All matching is performed by iterative state-set simulation. Complemented
extglobs are compiled through bounded symbolic subset construction, so they
also execute without backtracking.
"""
from __future__ import annotations

from typing import Dict, FrozenSet, Iterable, List, Optional, Sequence, Set, Tuple

from ._charset import ALPHABET, MAX_CODEPOINT, contains_codepoint, intersects_ranges, normalize_ranges, subtract_ranges
from .errors import PYGLOBCAGE_ERROR_CODES as ERROR
from .errors import GlobCageError
from .parser import alt_node, char_node, empty_node, repeat_node, separator_ranges, seq_node
from .policy import GlobPolicy

Transition = Tuple[int, object]


class CompileMeter:
    """Shared compile-time state and work budget."""

    def __init__(self, policy: GlobPolicy) -> None:
        self.policy = policy
        self.states = 0
        self.steps = 0

    def add_state(self) -> None:
        self.states += 1
        if self.states > self.policy.max_states:
            raise GlobCageError(ERROR["MAX_STATES"], "compiled glob exceeds max_states")

    def consume(self, count: int = 1) -> None:
        self.steps += count
        if self.steps > self.policy.max_steps:
            raise GlobCageError(ERROR["MAX_STEPS"], "compiled glob exceeds the compile work budget")


class NFA:
    """Small mutable automaton used only during trusted compilation."""

    def __init__(self, meter: CompileMeter) -> None:
        self.meter = meter
        self.transitions: List[List[Transition]] = []
        self.start = self.new_state()
        self.accept = self.new_state()

    def new_state(self) -> int:
        self.meter.add_state()
        self.transitions.append([])
        return len(self.transitions) - 1

    def epsilon(self, source: int, target: int) -> None:
        self.transitions[source].append((target, None))
        self.meter.consume()

    def consume(self, source: int, target: int, ranges) -> None:
        self.transitions[source].append((target, normalize_ranges(ranges)))
        self.meter.consume()


def _compile_node(nfa: NFA, node, meter: CompileMeter, depth: int = 0):
    if depth > 64:
        raise GlobCageError(ERROR["MALFORMED_GLOB"], "compiled pattern nesting is too deep")
    kind = node[0]
    if kind == "empty":
        start = nfa.new_state()
        accept = nfa.new_state()
        nfa.epsilon(start, accept)
        return start, accept
    if kind == "char":
        start = nfa.new_state()
        accept = nfa.new_state()
        nfa.consume(start, accept, node[1])
        return start, accept
    if kind == "seq":
        children = node[1]
        if not children:
            return _compile_node(nfa, empty_node(), meter, depth + 1)
        first_start = None
        previous_accept = None
        for child in children:
            child_start, child_accept = _compile_node(nfa, child, meter, depth + 1)
            if first_start is None:
                first_start = child_start
            else:
                nfa.epsilon(previous_accept, child_start)
            previous_accept = child_accept
        return first_start, previous_accept
    if kind == "alt":
        start = nfa.new_state()
        accept = nfa.new_state()
        for child in node[1]:
            child_start, child_accept = _compile_node(nfa, child, meter, depth + 1)
            nfa.epsilon(start, child_start)
            nfa.epsilon(child_accept, accept)
        return start, accept
    if kind == "repeat":
        child, minimum, maximum = node[1], node[2], node[3]
        if maximum is not None and maximum != 1:
            raise GlobCageError(ERROR["MALFORMED_GLOB"], "unsupported bounded repeat in glob AST")
        child_start, child_accept = _compile_node(nfa, child, meter, depth + 1)
        start = nfa.new_state()
        accept = nfa.new_state()
        if maximum == 1:
            nfa.epsilon(start, child_start)
            if minimum == 0:
                nfa.epsilon(start, accept)
            nfa.epsilon(child_accept, accept)
            return start, accept
        nfa.epsilon(start, child_start)
        if minimum == 0:
            nfa.epsilon(start, accept)
        nfa.epsilon(child_accept, child_start)
        nfa.epsilon(child_accept, accept)
        return start, accept
    if kind == "complement":
        inner = NFA(meter)
        inner_start, inner_accept = _compile_node(inner, node[1], meter, depth + 1)
        inner.start = inner_start
        inner.accept = inner_accept
        return _embed_complement(nfa, inner, meter)
    raise GlobCageError(ERROR["MALFORMED_GLOB"], "unknown glob AST node")


def _single_closure(nfa: NFA, state: int, cache: Dict[int, FrozenSet[int]]) -> FrozenSet[int]:
    cached = cache.get(state)
    if cached is not None:
        return cached
    seen: Set[int] = {state}
    stack = [state]
    while stack:
        current = stack.pop()
        for target, ranges in nfa.transitions[current]:
            if ranges is None and target not in seen:
                seen.add(target)
                stack.append(target)
    result = frozenset(seen)
    cache[state] = result
    return result


def closure_set(nfa: NFA, states: Iterable[int], cache: Dict[int, FrozenSet[int]]) -> FrozenSet[int]:
    output: Set[int] = set()
    for state in states:
        output.update(_single_closure(nfa, state, cache))
    return frozenset(output)


def compute_closures(nfa: NFA) -> Tuple[int, ...]:
    """Return epsilon closures as integer bitmasks for fast simulation."""

    cache: Dict[int, FrozenSet[int]] = {}
    output = []
    for state in range(len(nfa.transitions)):
        mask = 0
        for member in _single_closure(nfa, state, cache):
            mask |= 1 << member
        output.append(mask)
    return tuple(output)


def _popcount(mask: int) -> int:
    return bin(mask).count("1")


def _subset_closure(inner: NFA, states: Iterable[int], cache: Dict[int, FrozenSet[int]]) -> FrozenSet[int]:
    return closure_set(inner, states, cache)


def _embed_complement(outer: NFA, inner: NFA, meter: CompileMeter):
    """Embed the complemented language of inner as a deterministic subautomaton."""

    cache: Dict[int, FrozenSet[int]] = {}
    start_subset = _subset_closure(inner, (inner.start,), cache)
    subset_to_id: Dict[FrozenSet[int], int] = {start_subset: 0}
    subsets: List[FrozenSet[int]] = [start_subset]
    subset_transitions: List[List[Tuple[Tuple[Tuple[int, int], ...], int]]] = []
    meter.add_state()

    index = 0
    while index < len(subsets):
        subset = subsets[index]
        outgoing: List[Tuple[int, object]] = []
        for state in subset:
            for target, ranges in inner.transitions[state]:
                if ranges is not None:
                    outgoing.append((target, ranges))
        boundaries = {0, MAX_CODEPOINT + 1}
        for _target, ranges in outgoing:
            for start, end in ranges:
                boundaries.add(start)
                if end + 1 <= MAX_CODEPOINT:
                    boundaries.add(end + 1)
        ordered = sorted(boundaries)
        pieces: List[Tuple[int, int, FrozenSet[int]]] = []
        for position in range(len(ordered) - 1):
            low = ordered[position]
            high_exclusive = ordered[position + 1]
            if low >= high_exclusive:
                continue
            high = high_exclusive - 1
            targets: Set[int] = set()
            for target, ranges in outgoing:
                meter.consume()
                if intersects_ranges(ranges, low, high):
                    targets.update(_subset_closure(inner, (target,), cache))
            pieces.append((low, high, frozenset(targets)))
        compressed: List[Tuple[Tuple[Tuple[int, int], ...], int]] = []
        for low, high, target_subset in pieces:
            if target_subset not in subset_to_id:
                meter.add_state()
                subset_to_id[target_subset] = len(subsets)
                subsets.append(target_subset)
            target_id = subset_to_id[target_subset]
            ranges = ((low, high),)
            if compressed and compressed[-1][1] == target_id:
                old_ranges, old_target = compressed[-1]
                if old_ranges[-1][1] + 1 == low:
                    compressed[-1] = (normalize_ranges(tuple(old_ranges) + ranges), old_target)
                    continue
            compressed.append((ranges, target_id))
        subset_transitions.append(compressed)
        index += 1

    state_map: Dict[int, int] = {}
    fragment_start = outer.new_state()
    fragment_accept = outer.new_state()
    for dfa_id in range(len(subsets)):
        state_map[dfa_id] = outer.new_state()
    outer.epsilon(fragment_start, state_map[subset_to_id[start_subset]])
    for dfa_id, subset in enumerate(subsets):
        outer_state = state_map[dfa_id]
        original_accepts = inner.accept in subset
        complement_accepts = not original_accepts
        if complement_accepts:
            outer.epsilon(outer_state, fragment_accept)
        if dfa_id < len(subset_transitions):
            for ranges, target_id in subset_transitions[dfa_id]:
                restricted = subtract_ranges(ranges, separator_ranges(meter.policy))
                if restricted:
                    outer.consume(outer_state, state_map[target_id], restricted)
    return fragment_start, fragment_accept


def compile_ast(ast, policy: GlobPolicy) -> Tuple[NFA, Tuple[int, ...]]:
    meter = CompileMeter(policy)
    nfa = NFA(meter)
    start, accept = _compile_node(nfa, ast, meter)
    nfa.start = start
    nfa.accept = accept
    nfa.runtime_transitions = tuple(
        tuple((target, ranges) for target, ranges in transitions if ranges is not None)
        for transitions in nfa.transitions
    )
    return nfa, compute_closures(nfa)


class StepBudget:
    def __init__(self, maximum: int) -> None:
        self.maximum = maximum
        self.steps = 0

    def consume(self, count: int = 1) -> None:
        self.steps += count
        if self.steps > self.maximum:
            raise GlobCageError(ERROR["MAX_STEPS"], "glob matching exceeded max_steps")


def simulate_nfa(
    nfa: NFA,
    closures: Sequence[int],
    text: str,
    max_steps: int,
    max_states: int,
    budget: Optional[StepBudget] = None,
    windows_separators: bool = False,
) -> Tuple[bool, int]:
    """Simulate the NFA iteratively using integer state-set bitmasks."""

    if budget is None:
        budget = StepBudget(max_steps)
    current: int = closures[nfa.start]
    budget.consume(_popcount(current))
    if _popcount(current) > max_states:
        raise GlobCageError(ERROR["MAX_STATES"], "glob matcher live states exceed max_states")
    if text == "":
        return bool((current >> nfa.accept) & 1), budget.steps
    transition_cache = {}
    for character in text:
        codepoint = ord(character)
        cache_key = (current, codepoint)
        cached_target = transition_cache.get(cache_key)
        if cached_target is not None:
            budget.consume()
            current = cached_target
            if not current:
                return False, budget.steps
            continue
        targets = 0
        remaining = current
        while remaining:
            lowest = remaining & -remaining
            state = lowest.bit_length() - 1
            remaining ^= lowest
            for target, ranges in nfa.runtime_transitions[state]:
                budget.consume()
                matched = contains_codepoint(ranges, codepoint)
                if (
                    not matched
                    and windows_separators
                    and codepoint == 0x5C
                    and contains_codepoint(ranges, 0x2F)
                ):
                    matched = True
                if matched:
                    targets |= closures[target]
        transition_cache[cache_key] = targets
        if not targets:
            return False, budget.steps
        current = targets
    return bool((current >> nfa.accept) & 1), budget.steps
