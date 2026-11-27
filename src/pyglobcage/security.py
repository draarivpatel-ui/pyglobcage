"""Lexical path and pattern security checks shared by the API and auditor."""
from __future__ import annotations

from typing import List

from ._input import validate_safe_text
from .errors import PYGLOBCAGE_ERROR_CODES as ERROR
from .errors import GlobCageError
from .policy import GlobPolicy

_ESCAPED_STRUCTURAL_CHARS = set("\\/")


def structural_segments(text: str, windows_separators: bool = True) -> List[str]:
    """Return rough lexical segments with escapes resolved enough for audits."""

    segments: List[str] = []
    current: List[str] = []
    index = 0
    while index < len(text):
        character = text[index]
        is_separator = character == "/" or (windows_separators and character == "\\")
        if character == "\\" and index + 1 < len(text):
            following = text[index + 1]
            if windows_separators and following not in _ESCAPED_STRUCTURAL_CHARS:
                is_separator = True
            elif following in _ESCAPED_STRUCTURAL_CHARS:
                is_separator = True
            else:
                current.append(following)
                index += 2
                continue
        if is_separator:
            segments.append("".join(current))
            current = []
            index += 1
            if character == "\\" and index < len(text) and text[index] in _ESCAPED_STRUCTURAL_CHARS:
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


def is_absolute_path(text: str, windows_separators: bool = True) -> bool:
    if is_unc_path(text, windows_separators):
        return False
    if text.startswith("/"):
        return True
    if windows_separators and text.startswith("\\") and not text.startswith("\\\\"):
        return True
    return False


def first_segment(text: str, windows_separators: bool = True) -> str:
    segments = structural_segments(text, windows_separators)
    return segments[0] if segments else ""


def scan_structure(text: str, policy: GlobPolicy, label: str) -> GlobCageError:
    """Return the first structural security error for a pattern or path."""

    if text == "":
        return GlobCageError(ERROR["EMPTY_PATTERN" if label == "pattern" else "INVALID_PATH"], label + " is empty", 0)
    normalized = text.replace("\\", "/") if policy.windows_separators else text
    if is_unc_path(text, policy.windows_separators) or is_unc_path(normalized, False):
        if not policy.allow_unc_paths:
            return GlobCageError(ERROR["UNC_PATH"], label + " uses a UNC or device path", 0)
    elif is_drive_path(text):
        if not policy.allow_drive_paths:
            return GlobCageError(ERROR["DRIVE_PATH"], label + " uses a drive-letter path", 0)
    elif is_absolute_path(text, policy.windows_separators):
        if not policy.allow_absolute:
            return GlobCageError(ERROR["ABSOLUTE_PATH"], label + " is absolute", 0)
    segments = structural_segments(text, policy.windows_separators)
    if segments and segments[0].startswith("~") and not policy.allow_tilde:
        return GlobCageError(ERROR["TILDE_PATH"], label + " uses home-directory tilde syntax", 0)
    offset = 0
    for segment in segments:
        if segment == ".." and not policy.allow_traversal:
            return GlobCageError(ERROR["TRAVERSAL"], label + " contains a parent traversal segment", offset)
        offset += len(segment) + 1
    return None


def validate_path_security(path: str, policy: GlobPolicy) -> None:
    """Fail closed on hostile candidate path structure and characters."""

    validate_safe_text(path)
    structural = scan_structure(path, policy, "path")
    if structural is not None:
        raise structural
    normalized = path.replace("\\", "/") if policy.windows_separators else path
    if len(normalized.split("/")) > policy.max_segments:
        raise GlobCageError(ERROR["MAX_SEGMENTS"], "path exceeds max_segments")


def has_dotfile_segment(path: str, windows_separators: bool = True) -> bool:
    normalized = path.replace("\\", "/") if windows_separators else path
    for segment in normalized.split("/"):
        if segment.startswith(".") and segment not in (".", ".."):
            return True
    return False


def looks_like_broad_wildcard(pattern: str, windows_separators: bool = True) -> bool:
    normalized = pattern.replace("\\", "/") if windows_separators else pattern
    while "//" in normalized:
        normalized = normalized.replace("//", "/")
    normalized = normalized.strip("/")
    if normalized in ("*", "**"):
        return True
    pieces = [piece for piece in normalized.split("/") if piece]
    if not pieces:
        return False
    if all(piece in ("*", "**") for piece in pieces):
        return True
    return False
