"""Compact inclusive Unicode codepoint range operations."""
from __future__ import annotations

from typing import Iterable, List, Sequence, Tuple

MAX_CODEPOINT = 0x10FFFF
ALPHABET = ((0, MAX_CODEPOINT),)
Ranges = Tuple[Tuple[int, int], ...]


def normalize_ranges(ranges: Iterable[Tuple[int, int]]) -> Ranges:
    clean: List[Tuple[int, int]] = []
    for start, end in ranges:
        start = max(0, int(start))
        end = min(MAX_CODEPOINT, int(end))
        if start <= end:
            clean.append((start, end))
    clean.sort()
    output: List[Tuple[int, int]] = []
    for start, end in clean:
        if output and start <= output[-1][1] + 1:
            previous_start, previous_end = output[-1]
            output[-1] = (previous_start, max(previous_end, end))
        else:
            output.append((start, end))
    return tuple(output)


def complement_ranges(ranges: Sequence[Tuple[int, int]]) -> Ranges:
    source = normalize_ranges(ranges)
    output: List[Tuple[int, int]] = []
    cursor = 0
    for start, end in source:
        if cursor < start:
            output.append((cursor, start - 1))
        cursor = max(cursor, end + 1)
    if cursor <= MAX_CODEPOINT:
        output.append((cursor, MAX_CODEPOINT))
    return tuple(output)


def subtract_ranges(base: Sequence[Tuple[int, int]], blocks: Sequence[Tuple[int, int]]) -> Ranges:
    result: List[Tuple[int, int]] = []
    block_list = list(normalize_ranges(blocks))
    for start, end in normalize_ranges(base):
        pieces = [(start, end)]
        for block_start, block_end in block_list:
            next_pieces: List[Tuple[int, int]] = []
            for piece_start, piece_end in pieces:
                if block_end < piece_start or block_start > piece_end:
                    next_pieces.append((piece_start, piece_end))
                    continue
                if piece_start < block_start:
                    next_pieces.append((piece_start, block_start - 1))
                if block_end < piece_end:
                    next_pieces.append((block_end + 1, piece_end))
            pieces = next_pieces
            if not pieces:
                break
        result.extend(pieces)
    return normalize_ranges(result)


def intersects_ranges(left: Sequence[Tuple[int, int]], start: int, end: int) -> bool:
    for range_start, range_end in left:
        if range_start > end:
            return False
        if range_end >= start:
            return True
    return False


def contains_codepoint(ranges: Sequence[Tuple[int, int]], codepoint: int) -> bool:
    low = 0
    high = len(ranges)
    while low < high:
        middle = (low + high) // 2
        start, end = ranges[middle]
        if codepoint < start:
            high = middle
        elif codepoint > end:
            low = middle + 1
        else:
            return True
    return False


def singleton(character: str) -> Ranges:
    return ((ord(character), ord(character)),)


def ranges_for_characters(characters: Iterable[str]) -> Ranges:
    return normalize_ranges((ord(character), ord(character)) for character in characters)
