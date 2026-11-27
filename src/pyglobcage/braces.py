"""Bounded shell-style brace expansion with preallocation accounting."""
from __future__ import annotations

from typing import List, Sequence, Tuple

from ._input import coerce_text, utf8_length, validate_safe_text
from .errors import PYGLOBCAGE_ERROR_CODES as ERROR
from .errors import GlobCageError
from .policy import GlobPolicy, normalize_policy

_LITERAL = "literal"
_GROUP = "group"
_RANGE = "range"


def _signed_integer(text: str):
    if not text:
        return None
    negative = text.startswith("-")
    digits = text[1:] if negative else text
    if not digits or not all("0" <= character <= "9" for character in digits):
        return None
    if len(digits) > 30:
        raise GlobCageError(ERROR["MAX_RANGE_SPAN"], "brace range endpoint is too large")
    value = int(digits)
    return -value if negative else value


def _range_spec(text: str, policy: GlobPolicy, offset: int):
    parts = text.split("..")
    if len(parts) not in (2, 3):
        return None
    start_text, end_text = parts[0], parts[1]
    if len(parts) == 3:
        step = _signed_integer(parts[2])
        if step is None:
            raise GlobCageError(ERROR["INVALID_RANGE"], "brace range step is not an integer", offset)
    else:
        step = 1
    if step == 0:
        raise GlobCageError(ERROR["INVALID_RANGE"], "brace range step must not be zero", offset)
    step = abs(step)

    start_number = _signed_integer(start_text)
    end_number = _signed_integer(end_text)
    if start_number is not None and end_number is not None:
        start = start_number
        end = end_number
        is_alpha = False
        start_digits = start_text[1:] if start_text.startswith("-") else start_text
        end_digits = end_text[1:] if end_text.startswith("-") else end_text
        padded = (len(start_digits) > 1 and start_digits.startswith("0")) or (
            len(end_digits) > 1 and end_digits.startswith("0")
        )
        width = max(len(start_digits), len(end_digits)) if padded else 0
    elif len(start_text) == 1 and len(end_text) == 1 and start_text.isascii() and end_text.isascii() and start_text.isalpha() and end_text.isalpha():
        start = ord(start_text)
        end = ord(end_text)
        is_alpha = True
        width = 0
    else:
        raise GlobCageError(ERROR["INVALID_RANGE"], "brace sequence endpoints are inconsistent", offset)
    count = abs(end - start) // step + 1
    if count > policy.max_range_span:
        raise GlobCageError(ERROR["MAX_RANGE_SPAN"], "brace sequence exceeds max_range_span", offset)
    return (_RANGE, start, end, step, width, is_alpha, count)


class BraceParser:
    def __init__(self, text: str, policy: GlobPolicy) -> None:
        self.text = text
        self.policy = policy
        self.length = len(text)

    def parse(self):
        nodes, terminator, _position = self._parse_level(0, 0, False)
        if terminator is not None:
            raise GlobCageError(ERROR["UNMATCHED_BRACE"], "closing brace has no opening brace", 0)
        return tuple(nodes)

    def _parse_level(self, position: int, depth: int, inside_group: bool):
        nodes = []
        literal: List[str] = []

        def flush() -> None:
            if literal:
                nodes.append((_LITERAL, "".join(literal)))
                literal[:] = []

        while position < self.length:
            character = self.text[position]
            if character == "\\":
                if position + 1 >= self.length:
                    raise GlobCageError(ERROR["TRAILING_ESCAPE"], "brace input ends with a dangling escape", position)
                literal.append(self.text[position:position + 2])
                position += 2
                continue
            if character == "{":
                flush()
                node, position = self._parse_group(position + 1, depth + 1, position)
                nodes.append(node)
                continue
            if inside_group and character in ",}":
                flush()
                return nodes, character, position
            if character == "}" and not inside_group:
                raise GlobCageError(ERROR["UNMATCHED_BRACE"], "closing brace has no opening brace", position)
            literal.append(character)
            position += 1
        flush()
        if inside_group:
            raise GlobCageError(ERROR["UNMATCHED_BRACE"], "opening brace has no closing brace", position)
        return nodes, None, position

    def _parse_group(self, position: int, depth: int, offset: int):
        if depth > self.policy.max_brace_depth:
            raise GlobCageError(ERROR["MAX_BRACE_DEPTH"], "brace nesting exceeds max_brace_depth", offset)
        alternatives = []
        while True:
            sequence, terminator, end_position = self._parse_level(position, depth, True)
            alternatives.append(tuple(sequence))
            if terminator == ",":
                position = end_position + 1
                continue
            if terminator == "}":
                position = end_position + 1
                break
            raise GlobCageError(ERROR["UNMATCHED_BRACE"], "opening brace has no closing brace", offset)
        if len(alternatives) > 1:
            return (_GROUP, tuple(alternatives)), position
        sequence = alternatives[0]
        if len(sequence) == 1 and sequence[0][0] == _LITERAL:
            literal_text = sequence[0][1]
            if "\\" not in literal_text:
                spec = _range_spec(literal_text, self.policy, offset)
                if spec is not None:
                    return spec, position
        raise GlobCageError(ERROR["MALFORMED_BRACE"], "brace group is neither an alternation nor a sequence", offset)


def parse_braces(text: str, policy: GlobPolicy):
    return BraceParser(text, policy).parse()


def _format_range_value(value: int, width: int, is_alpha: bool) -> str:
    if is_alpha:
        return chr(value)
    sign = "-" if value < 0 else ""
    digits = str(abs(value))
    if width:
        digits = digits.rjust(width, "0")
    return sign + digits


def _range_values(node) -> Tuple[str, ...]:
    _kind, start, end, step, width, is_alpha, _count = node
    output: List[str] = []
    current = start
    if start <= end:
        while current <= end:
            output.append(_format_range_value(current, width, is_alpha))
            current += step
    else:
        while current >= end:
            output.append(_format_range_value(current, width, is_alpha))
            current -= step
    return tuple(output)


def _measure_sequence(nodes: Sequence[tuple], policy: GlobPolicy) -> Tuple[int, int]:
    count = 1
    max_length = 0
    for node in nodes:
        kind = node[0]
        if kind == _LITERAL:
            node_count = 1
            node_length = utf8_length(node[1])
        elif kind == _RANGE:
            node_count = node[6]
            if node[5]:
                node_length = 1
            else:
                node_length = max(len(_format_range_value(node[1], node[4], False)), len(_format_range_value(node[2], node[4], False)))
        else:
            alternative_counts = []
            alternative_lengths = []
            for alternative in node[1]:
                alt_count, alt_length = _measure_sequence(alternative, policy)
                alternative_counts.append(alt_count)
                alternative_lengths.append(alt_length)
            node_count = sum(alternative_counts)
            node_length = max(alternative_lengths) if alternative_lengths else 0
            if node_count > policy.max_expansions:
                raise GlobCageError(ERROR["MAX_EXPANSIONS"], "brace expansion exceeds max_expansions")
        count *= node_count
        max_length += node_length
        if count > policy.max_expansions:
            raise GlobCageError(ERROR["MAX_EXPANSIONS"], "brace expansion exceeds max_expansions")
        if count * max_length > policy.max_expansion_bytes:
            raise GlobCageError(ERROR["MAX_EXPANSION_BYTES"], "brace expansion exceeds max_expansion_bytes")
    return count, max_length


def measure_braces(text: str, policy: GlobPolicy) -> Tuple[int, int]:
    nodes = parse_braces(text, policy)
    count, max_length = _measure_sequence(nodes, policy)
    return count, count * max_length


def _expand_sequence(nodes: Sequence[tuple], policy: GlobPolicy) -> List[str]:
    outputs = [""]
    for node in nodes:
        if node[0] == _LITERAL:
            options = (node[1],)
        elif node[0] == _RANGE:
            options = _range_values(node)
        else:
            group_options: List[str] = []
            for alternative in node[1]:
                group_options.extend(_expand_sequence(alternative, policy))
            options = tuple(group_options)
        next_outputs: List[str] = []
        for prefix in outputs:
            for option in options:
                next_outputs.append(prefix + option)
                if len(next_outputs) > policy.max_expansions:
                    raise GlobCageError(ERROR["MAX_EXPANSIONS"], "brace expansion exceeds max_expansions")
        outputs = next_outputs
    return outputs


def expand_braces(pattern: object, policy: object = None, preset: object = None, **overrides) -> Tuple[str, ...]:
    """Expand brace alternation and bounded numeric or alpha sequences.

    Expansion is measured before output generation, so Cartesian products fail
    before a large result list can be allocated. Backslash escape pairs are
    preserved in output so the result remains safe glob syntax.
    """

    resolved = normalize_policy(policy, preset=preset, **overrides)
    text, _byte_count = coerce_text(pattern, resolved.max_pattern_bytes, "pattern")
    validate_safe_text(text)
    nodes = parse_braces(text, resolved)
    count, max_length = _measure_sequence(nodes, resolved)
    byte_upper_bound = count * max_length
    if count > resolved.max_expansions:
        raise GlobCageError(ERROR["MAX_EXPANSIONS"], "brace expansion exceeds max_expansions")
    if byte_upper_bound > resolved.max_expansion_bytes:
        raise GlobCageError(ERROR["MAX_EXPANSION_BYTES"], "brace expansion exceeds max_expansion_bytes")
    return tuple(_expand_sequence(nodes, resolved))
