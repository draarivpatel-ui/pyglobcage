"""Public polynomial-time glob compiler, matcher, and path filter."""
from __future__ import annotations

from functools import lru_cache
from typing import Iterable, List, Sequence, Tuple

from ._charset import ALPHABET
from ._input import coerce_text, validate_safe_text
from .errors import PYGLOBCAGE_ERROR_CODES as ERROR
from .errors import GlobCageError
from .model import GlobCageFinding, GlobCageStats, GlobFilterResult
from .nfa import StepBudget, compile_ast, simulate_nfa
from .parser import GLOBSTAR, char_node, parse_glob, predicate_node, repeat_node, seq_node
from .policy import GlobPolicy, normalize_policy
from .security import has_dotfile_segment, percent_decode_repeated, validate_path_security


def _optional(node):
    return repeat_node(node, 0, 1)


def _segments_to_ast(segments: Sequence[object]):
    pieces = []
    any_character = predicate_node(ALPHABET)
    star_all = repeat_node(any_character, 0, None)
    plus_all = repeat_node(any_character, 1, None)
    slash = char_node("/")
    last_index = len(segments) - 1
    for index, segment in enumerate(segments):
        if segment == GLOBSTAR:
            if index == 0 and index == last_index:
                pieces.append(star_all)
            elif index == 0:
                pieces.append(_optional(seq_node((plus_all, slash))))
            elif index == last_index:
                pieces.append(_optional(seq_node((slash, plus_all))))
            else:
                pieces.append(_optional(seq_node((slash, plus_all))))
            continue
        piece = seq_node(segment)
        if index > 0:
            previous = segments[index - 1]
            previous_is_initial_globstar = previous == GLOBSTAR and index - 1 == 0
            if not previous_is_initial_globstar:
                pieces.append(slash)
        pieces.append(piece)
    return seq_node(tuple(pieces))


def _compile_unchecked(pattern: str, policy: GlobPolicy):
    segments = parse_glob(pattern, policy)
    ast = _segments_to_ast(segments)
    nfa, closures = compile_ast(ast, policy)
    return nfa, closures, segments


@lru_cache(maxsize=64)
def _compile_deny_automata(policy: GlobPolicy):
    output = []
    for pattern in policy.deny_patterns:
        try:
            validate_safe_text(pattern)
            nfa, closures, _segments = _compile_unchecked(pattern.casefold(), policy)
        except GlobCageError as error:
            raise GlobCageError(ERROR["INVALID_POLICY"], "invalid deny pattern " + repr(pattern)) from error
        output.append((nfa, closures))
    return tuple(output)


class CompiledGlob:
    """Reusable compiled glob automaton.

    The object exposes immutable metadata. Its automaton tables are private and
    are never modified by matching operations.
    """

    __slots__ = (
        "_pattern",
        "_policy",
        "_nfa",
        "_closures",
        "_segments",
        "_pattern_bytes",
        "_deny_automata",
    )

    def __init__(self, pattern: str, pattern_bytes: int, policy: GlobPolicy, nfa, closures, segments, deny_automata) -> None:
        self._pattern = pattern
        self._pattern_bytes = pattern_bytes
        self._policy = policy
        self._nfa = nfa
        self._closures = closures
        self._segments = tuple(segments)
        self._deny_automata = deny_automata

    @property
    def pattern(self) -> str:
        return self._pattern

    @property
    def pattern_bytes(self) -> int:
        return self._pattern_bytes

    @property
    def states(self) -> int:
        return len(self._nfa.transitions)

    @property
    def segments(self) -> int:
        return len(self._segments)

    @property
    def policy(self) -> GlobPolicy:
        return self._policy

    def _coerce_path(self, path: object) -> str:
        text, _byte_count = coerce_text(path, self._policy.max_path_bytes, "path")
        validate_path_security(text, self._policy)
        return text

    def _matches_denied(self, path: str) -> bool:
        if not self._deny_automata:
            return False
        variants = [path]
        decoded = percent_decode_repeated(path)
        if decoded != path:
            variants.append(decoded)
        budget = StepBudget(self._policy.max_steps)
        for variant in variants:
            folded = variant.casefold()
            for nfa, closures in self._deny_automata:
                matched, _steps = simulate_nfa(
                    nfa,
                    closures,
                    folded,
                    self._policy.max_steps,
                    self._policy.max_states,
                    budget=budget,
                    windows_separators=self._policy.windows_separators,
                )
                if matched:
                    return True
        return False

    def match_unrestricted(self, path: str) -> bool:
        """Match normalized text without dotfile or deny-list policy filtering."""

        matched, _steps = simulate_nfa(
            self._nfa,
            self._closures,
            path,
            self._policy.max_steps,
            self._policy.max_states,
            windows_separators=self._policy.windows_separators,
        )
        return matched

    def match(self, path: object) -> bool:
        normalized = self._coerce_path(path)
        if not self._policy.allow_dotfiles and has_dotfile_segment(normalized, self._policy.windows_separators):
            return False
        if self._matches_denied(normalized):
            return False
        return self.match_unrestricted(normalized)

    def match_with_steps(self, path: object) -> Tuple[bool, int]:
        normalized = self._coerce_path(path)
        if not self._policy.allow_dotfiles and has_dotfile_segment(normalized, self._policy.windows_separators):
            return False, 0
        if self._matches_denied(normalized):
            return False, 0
        return simulate_nfa(
            self._nfa,
            self._closures,
            normalized,
            self._policy.max_steps,
            self._policy.max_states,
            windows_separators=self._policy.windows_separators,
        )


def compile_glob(pattern: object, policy: object = None, preset: object = None, **overrides) -> CompiledGlob:
    """Compile a glob into a guaranteed non-backtracking automaton."""

    resolved = normalize_policy(policy, preset=preset, **overrides)
    text, byte_count = coerce_text(pattern, resolved.max_pattern_bytes, "pattern")
    validate_safe_text(text)
    nfa, closures, segments = _compile_unchecked(text, resolved)
    deny_automata = _compile_deny_automata(resolved)
    return CompiledGlob(text, byte_count, resolved, nfa, closures, segments, deny_automata)


def match_glob(pattern: object, path: object, policy: object = None, preset: object = None, **overrides) -> bool:
    """Return whether path matches pattern under the resolved security policy."""

    return compile_glob(pattern, policy=policy, preset=preset, **overrides).match(path)


def _iterable_paths(paths: object):
    if isinstance(paths, (str, bytes, bytearray, memoryview)):
        raise GlobCageError(ERROR["INVALID_INPUT"], "paths must be an iterable of path values, not one path value")
    try:
        return iter(paths)
    except TypeError:
        raise GlobCageError(ERROR["INVALID_INPUT"], "paths must be iterable") from None


def filter_paths_detailed(
    pattern: object,
    paths: object,
    policy: object = None,
    preset: object = None,
    **overrides,
) -> GlobFilterResult:
    """Filter canonical safe paths and return per-path rejection metadata."""

    resolved = normalize_policy(policy, preset=preset, **overrides)
    compiled = compile_glob(pattern, policy=resolved)
    output: List[str] = []
    findings: List[GlobCageFinding] = []
    total_input_bytes = 0
    path_count = 0
    overflow = False

    def add_finding(error: GlobCageError) -> None:
        nonlocal overflow
        if overflow:
            return
        if len(findings) >= resolved.max_findings:
            findings.append(
                GlobCageFinding(
                    ERROR["MAX_FINDINGS"],
                    "path rejection findings exceeded max_findings",
                    "critical",
                    kind="resource",
                )
            )
            overflow = True
            return
        findings.append(GlobCageFinding(error.code, error.detail, "high", error.offset, "path"))

    for item in _iterable_paths(paths):
        path_count += 1
        if path_count > resolved.max_paths:
            raise GlobCageError(ERROR["MAX_PATHS"], "path input exceeds max_paths")
        try:
            _text, byte_count = coerce_text(item, resolved.max_path_bytes, "path")
        except GlobCageError as error:
            add_finding(error)
            continue
        total_input_bytes += byte_count + 1
        if total_input_bytes > resolved.max_input_bytes:
            raise GlobCageError(ERROR["MAX_INPUT_BYTES"], "path input exceeds max_input_bytes")
        try:
            normalized = compiled._coerce_path(item)
            if not resolved.allow_dotfiles and has_dotfile_segment(normalized, resolved.windows_separators):
                continue
            if compiled._matches_denied(normalized):
                continue
            if compiled.match_unrestricted(normalized):
                output.append(normalized)
        except GlobCageError as error:
            add_finding(error)
    if overflow:
        raise GlobCageError(ERROR["MAX_FINDINGS"], "path rejection findings exceeded max_findings")
    stats = GlobCageStats(
        pattern_bytes=compiled.pattern_bytes,
        path_bytes=total_input_bytes,
        segments=compiled.segments,
        states=compiled.states,
        paths=path_count,
        matched=len(output),
        findings=len(findings),
    )
    return GlobFilterResult(tuple(output), tuple(findings), stats)


def filter_paths(
    pattern: object,
    paths: object,
    policy: object = None,
    preset: object = None,
    **overrides,
) -> Tuple[str, ...]:
    """Return canonical normalized paths that match and are allowed by policy.

    Hostile or malformed candidates are fail-closed omissions rather than
    accidental matches. Use filter_paths_detailed to inspect their findings.
    """

    return filter_paths_detailed(pattern, paths, policy=policy, preset=preset, **overrides).paths
