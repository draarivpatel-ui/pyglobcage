"""Glob parser producing a small immutable regular expression tree.

The parser never uses regular expressions or recursive backtracking. Extglob
recursion is tightly bounded by policy and hard capped by policy validation.
"""
from __future__ import annotations

from typing import List, Sequence, Tuple, Union

from ._charset import (
    complement_ranges,
    normalize_ranges,
    ranges_for_characters,
    singleton,
    subtract_ranges,
)
from .errors import PYGLOBCAGE_ERROR_CODES as ERROR
from .errors import GlobCageError
from .policy import GlobPolicy

Ast = Tuple[object, ...]
Segment = Union[List[Ast], str]
GLOBSTAR = "globstar-segment"
_METACHARS = set("*?[]{}()!@+|,^-~\\/")


def empty_node() -> Ast:
    return ("empty",)


def char_node(character: str) -> Ast:
    return ("char", singleton(character))


def predicate_node(ranges) -> Ast:
    return ("char", tuple(ranges))


def seq_node(nodes: Sequence[Ast]) -> Ast:
    if not nodes:
        return empty_node()
    if len(nodes) == 1:
        return nodes[0]
    return ("seq", tuple(nodes))


def alt_node(nodes: Sequence[Ast]) -> Ast:
    if not nodes:
        return empty_node()
    if len(nodes) == 1:
        return nodes[0]
    return ("alt", tuple(nodes))


def repeat_node(node: Ast, minimum: int, maximum=None) -> Ast:
    return ("repeat", node, minimum, maximum)


def complement_node(node: Ast) -> Ast:
    return ("complement", node)


def separator_ranges(policy: GlobPolicy):
    characters = ["/"]
    if policy.windows_separators:
        characters.append("\\")
    return ranges_for_characters(characters)


def nonseparator_ranges(policy: GlobPolicy):
    return complement_ranges(separator_ranges(policy))


class PatternParser:
    """Bounded parser for pyglobcage pattern syntax."""

    def __init__(self, pattern: str, policy: GlobPolicy) -> None:
        self.pattern = pattern
        self.policy = policy
        self.length = len(pattern)
        self.position = 0

    def parse(self) -> List[Segment]:
        segments: List[Segment] = []
        current: List[Ast] = []
        while self.position < self.length:
            character = self.pattern[self.position]
            if character == "/":
                self._close_segment(segments, current)
                current = []
                self.position += 1
                continue
            if character == "\\":
                escaped, is_separator = self._parse_escape(self.position)
                if is_separator:
                    self._close_segment(segments, current)
                    current = []
                else:
                    current.append(char_node(escaped))
                continue
            if character == "*" and self._is_exact_globstar_start(current):
                current.append(("globstar",))
                self.position += 2
                continue
            current.append(self._parse_atom(False, 0))
        self._close_segment(segments, current)
        compressed: List[Segment] = []
        for segment in segments:
            if segment == GLOBSTAR and compressed and compressed[-1] == GLOBSTAR:
                continue
            compressed.append(segment)
        if len(compressed) > self.policy.max_segments:
            raise GlobCageError(ERROR["MAX_SEGMENTS"], "pattern exceeds max_segments")
        return compressed

    def _close_segment(self, segments: List[Segment], current: List[Ast]) -> None:
        if len(current) == 1 and current[0][0] == "globstar":
            segments.append(GLOBSTAR)
        else:
            segments.append(list(current))

    def _is_exact_globstar_start(self, current: List[Ast]) -> bool:
        if current or not self.pattern.startswith("**", self.position):
            return False
        after = self.position + 2
        if after >= self.length:
            return True
        following = self.pattern[after]
        if following == "/":
            return True
        if following == "\\" and self.policy.windows_separators:
            return True
        return False

    def _parse_escape(self, position: int):
        if position + 1 >= self.length:
            raise GlobCageError(ERROR["TRAILING_ESCAPE"], "pattern ends with a dangling escape", position)
        following = self.pattern[position + 1]
        if self.policy.windows_separators and following not in _METACHARS:
            self.position += 1
            return "/", True
        self.position += 2
        return following, False

    def _parse_atom(self, in_group: bool, depth: int) -> Ast:
        if self.position >= self.length:
            raise GlobCageError(ERROR["MALFORMED_GLOB"], "unexpected end of pattern", self.position)
        character = self.pattern[self.position]
        if character in "?*+@!" and self.position + 1 < self.length and self.pattern[self.position + 1] == "(":
            return self._parse_extglob(character, depth)
        if character == "*":
            self.position += 1
            return repeat_node(predicate_node(nonseparator_ranges(self.policy)), 0, None)
        if character == "?":
            self.position += 1
            return predicate_node(nonseparator_ranges(self.policy))
        if character == "[":
            return self._parse_class()
        if character == "\\":
            escaped, is_separator = self._parse_escape(self.position)
            if is_separator:
                return char_node("/")
            return char_node(escaped)
        self.position += 1
        return char_node(character)

    def _parse_extglob(self, operator: str, depth: int) -> Ast:
        offset = self.position
        if not self.policy.allow_extglob:
            raise GlobCageError(ERROR["EXTGLOB_DISABLED"], "extglob syntax is disabled by policy", offset)
        if operator == "!" and not self.policy.allow_extglob_negation:
            raise GlobCageError(
                ERROR["EXTGLOB_NEGATION_DISABLED"],
                "extglob negation is disabled by policy",
                offset,
            )
        if depth + 1 > self.policy.max_extglob_depth:
            raise GlobCageError(ERROR["MAX_EXTGLOB_DEPTH"], "extglob nesting exceeds policy depth", offset)
        self.position += 2
        alternatives: List[List[Ast]] = []
        current: List[Ast] = []
        while self.position < self.length:
            character = self.pattern[self.position]
            if character == ")":
                alternatives.append(current)
                self.position += 1
                if len(alternatives) > self.policy.max_extglob_alternatives:
                    raise GlobCageError(
                        ERROR["MAX_EXTGLOB_ALTERNATIVES"],
                        "extglob has too many alternatives",
                        offset,
                    )
                option = alt_node(tuple(seq_node(items) for items in alternatives))
                if operator == "?":
                    return repeat_node(option, 0, 1)
                if operator == "*":
                    return repeat_node(option, 0, None)
                if operator == "+":
                    return repeat_node(option, 1, None)
                if operator == "@":
                    return option
                return complement_node(option)
            if character == "|":
                alternatives.append(current)
                current = []
                self.position += 1
                if len(alternatives) >= self.policy.max_extglob_alternatives:
                    raise GlobCageError(
                        ERROR["MAX_EXTGLOB_ALTERNATIVES"],
                        "extglob has too many alternatives",
                        offset,
                    )
                continue
            if character == "/":
                raise GlobCageError(
                    ERROR["MALFORMED_EXTGLOB"],
                    "path separators are not allowed inside extglob alternatives",
                    self.position,
                )
            if character == "\\" and self.position + 1 < self.length:
                following = self.pattern[self.position + 1]
                windows_separator = self.policy.windows_separators and following not in _METACHARS
                windows_literal_separator = self.policy.windows_separators and following == "\\"
                if following == "/" or windows_separator or windows_literal_separator:
                    raise GlobCageError(
                        ERROR["MALFORMED_EXTGLOB"],
                        "path separators are not allowed inside extglob alternatives",
                        self.position,
                    )
            current.append(self._parse_atom(True, depth + 1))
        raise GlobCageError(ERROR["MALFORMED_EXTGLOB"], "extglob group is not closed", offset)

    def _class_character(self, offset: int) -> Tuple[str, int]:
        if offset >= self.length:
            raise GlobCageError(ERROR["UNCLOSED_CLASS"], "character class is not closed", offset)
        if self.pattern[offset] == "\\":
            if offset + 1 >= self.length:
                raise GlobCageError(ERROR["TRAILING_ESCAPE"], "character class ends with a dangling escape", offset)
            return self.pattern[offset + 1], offset + 2
        return self.pattern[offset], offset + 1

    def _parse_class(self) -> Ast:
        offset = self.position
        index = offset + 1
        negated = False
        if index < self.length and self.pattern[index] in "!^":
            negated = True
            index += 1
        ranges = []
        first = True
        closed = False
        while index < self.length:
            if self.pattern[index] == "]" and not first:
                closed = True
                index += 1
                break
            start_character, index = self._class_character(index)
            first = False
            if (
                index < self.length
                and self.pattern[index] == "-"
                and index + 1 < self.length
                and self.pattern[index + 1] != "]"
            ):
                end_character, index = self._class_character(index + 1)
                if ord(start_character) > ord(end_character):
                    raise GlobCageError(ERROR["INVALID_CLASS_RANGE"], "character class range is reversed", offset)
                ranges.append((ord(start_character), ord(end_character)))
            else:
                ranges.append((ord(start_character), ord(start_character)))
        if not closed:
            raise GlobCageError(ERROR["UNCLOSED_CLASS"], "character class is not closed", offset)
        if not ranges:
            raise GlobCageError(ERROR["EMPTY_CLASS"], "character class is empty", offset)
        merged = normalize_ranges(ranges)
        if negated:
            merged = complement_ranges(merged)
        merged = subtract_ranges(merged, separator_ranges(self.policy))
        if not merged:
            raise GlobCageError(ERROR["EMPTY_CLASS"], "character class cannot match any path character", offset)
        self.position = index
        return predicate_node(merged)


def parse_glob(pattern: str, policy: GlobPolicy) -> List[Segment]:
    return PatternParser(pattern, policy).parse()
