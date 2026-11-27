"""Lexical path and pattern security checks shared by the API and auditor."""
from __future__ import annotations

from typing import List, Optional

from ._input import validate_safe_text
from .errors import PYGLOBCAGE_ERROR_CODES as ERROR
from .errors import GlobCageError
from .policy import GlobPolicy

_GLOB_METACHARS = set("*?[]{}()!@+|,^-~\\/")
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def percent_decode_once(text: str) -> str:
    """Decode ASCII percent triplets once without treating malformed input as valid."""

    output: List[str] = []
    index = 0
    while index < len(text):
        if (
            text[index] == "%"
            and index + 2 < len(text)
            and text[index + 1] in _HEX_DIGITS
            and text[index + 2] in _HEX_DIGITS
        ):
            output.append(chr(int(text[index + 1:index + 3], 16)))
            index += 3
            continue
        output.append(text[index])
        index += 1
    return "".join(output)


def percent_decode_repeated(text: str, rounds: int = 0) -> str:
    """Decode nested percent triplets until a fixed point within input length."""

    maximum = len(text) if rounds <= 0 else min(rounds, len(text))
    current = text
    for _round in range(maximum):
        decoded = percent_decode_once(current)
        if decoded == current:
            break
        current = decoded
    return current


def structural_segments(text: str, windows_separators: bool = True, glob_escapes: bool = False) -> List[str]:
    """Return lexical segments with glob escapes accounted for when requested."""

    segments: List[str] = []
    current: List[str] = []
    index = 0
    while index < len(text):
        character = text[index]
        if glob_escapes and not windows_separators and character == "\\" and index + 1 < len(text):
            current.append(text[index + 1])
            index += 2
            continue
        is_separator = character == "/" or (windows_separators and character == "\\")
        if is_separator:
            segments.append("".join(current))
            current = []
            index += 1
            if character == "\\" and glob_escapes and index < len(text) and text[index] in ("\\", "/"):
                index += 1
            continue
        current.append(character)
        index += 1
    segments.append("".join(current))
    return segments


def is_drive_path(text: str) -> bool:
    if len(text) < 2 or text[1] != ":":
        return False
    first = text[0]
    return ("a" <= first <= "z") or ("A" <= first <= "Z")


def is_unc_path(text: str, windows_separators: bool = True) -> bool:
    if text.startswith("//"):
        return True
    if windows_separators and text.startswith("\\\\"):
        return True
    return False


def is_absolute_path(text: str, windows_separators: bool = True, glob_escapes: bool = False) -> bool:
    if is_unc_path(text, windows_separators):
        return False
    if text.startswith("/"):
        return True
    if windows_separators and text.startswith("\\") and not text.startswith("\\\\"):
        if glob_escapes and len(text) > 1 and text[1] in _GLOB_METACHARS and text[1] not in ("\\", "/"):
            return False
        return True
    return False


def first_segment(text: str, windows_separators: bool = True) -> str:
    segments = structural_segments(text, windows_separators)
    return segments[0] if segments else ""


def _has_trailing_dot_space_segment(segments: List[str]) -> bool:
    for segment in segments:
        if segment in ("", ".", ".."):
            continue
        if segment.endswith((".", " ")):
            return True
    return False


def scan_structure(text: str, policy: GlobPolicy, label: str) -> Optional[GlobCageError]:
    """Return the first structural security error for a pattern or path."""

    if text == "":
        return GlobCageError(ERROR["EMPTY_PATTERN" if label == "pattern" else "INVALID_PATH"], label + " is empty", 0)

    glob_escapes = label == "pattern"
    variants = [text]
    decoded = percent_decode_repeated(text)
    if decoded != text:
        try:
            validate_safe_text(decoded)
        except GlobCageError as error:
            return error
        variants.append(decoded)

    for variant_index, variant in enumerate(variants):
        encoded_variant = variant_index > 0
        normalized = variant.replace("\\", "/") if policy.windows_separators else variant
        if is_unc_path(variant, policy.windows_separators) or is_unc_path(normalized, False):
            if not policy.allow_unc_paths:
                return GlobCageError(ERROR["UNC_PATH"], label + " uses a UNC or device path", 0)
        elif is_drive_path(variant) or (encoded_variant and is_drive_path(normalized)):
            if not policy.allow_drive_paths:
                return GlobCageError(ERROR["DRIVE_PATH"], label + " uses a drive-letter path", 0)
        elif is_absolute_path(variant, policy.windows_separators, glob_escapes):
            if not policy.allow_absolute:
                return GlobCageError(ERROR["ABSOLUTE_PATH"], label + " is absolute", 0)
        segments = structural_segments(variant, policy.windows_separators, glob_escapes)
        if variant.startswith("~") and not policy.allow_tilde:
            return GlobCageError(ERROR["TILDE_PATH"], label + " uses home-directory tilde syntax", 0)
        offset = 0
        for segment in segments:
            if segment == ".." and not policy.allow_traversal:
                if encoded_variant:
                    return GlobCageError(
                        ERROR["ENCODED_TRAVERSAL"],
                        label + " percent-decodes to a parent traversal segment",
                        offset,
                    )
                return GlobCageError(ERROR["TRAVERSAL"], label + " contains a parent traversal segment", offset)
            offset += len(segment) + 1
        if policy.windows_separators and _has_trailing_dot_space_segment(segments):
            return GlobCageError(
                ERROR["TRAILING_DOT_SPACE"],
                label + " has a trailing dot or space in a Windows path segment",
                0,
            )
    return None


def validate_path_security(path: str, policy: GlobPolicy) -> None:
    """Fail closed on hostile candidate path structure and characters."""

    validate_safe_text(path)
    structural = scan_structure(path, policy, "path")
    if structural is not None:
        raise structural
    variants = [path]
    decoded = percent_decode_repeated(path)
    if decoded != path:
        variants.append(decoded)
    for variant in variants:
        normalized = variant.replace("\\", "/") if policy.windows_separators else variant
        if len(normalized.split("/")) > policy.max_segments:
            raise GlobCageError(ERROR["MAX_SEGMENTS"], "path exceeds max_segments")


def has_dotfile_segment(path: str, windows_separators: bool = True) -> bool:
    variants = [path]
    decoded = percent_decode_repeated(path)
    if decoded != path:
        variants.append(decoded)
    for variant in variants:
        normalized = variant.replace("\\", "/") if windows_separators else variant
        for segment in normalized.split("/"):
            if segment.startswith(".") and segment not in (".", ".."):
                return True
    return False


def _wildcard_semantic_segments(pattern: str, windows_separators: bool) -> List[str]:
    """Split pattern text while preventing escaped stars from counting as wildcards."""

    segments: List[str] = []
    current: List[str] = []
    index = 0
    while index < len(pattern):
        character = pattern[index]
        if character == "\\" and index + 1 < len(pattern):
            following = pattern[index + 1]
            if not windows_separators or following in _GLOB_METACHARS:
                current.append("_")
                index += 2
                continue
            segments.append("".join(current))
            current = []
            index += 1
            continue
        if character == "\\" and index + 1 >= len(pattern):
            current.append("_")
            index += 1
            continue
        if character == "/":
            segments.append("".join(current))
            current = []
            index += 1
            continue
        current.append(character)
        index += 1
    segments.append("".join(current))
    return segments


def looks_like_broad_wildcard(pattern: str, windows_separators: bool = True) -> bool:
    pieces = [piece for piece in _wildcard_semantic_segments(pattern, windows_separators) if piece]
    if not pieces:
        return False
    return all(piece in ("*", "**") for piece in pieces)
