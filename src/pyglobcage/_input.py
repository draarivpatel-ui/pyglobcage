"""Safe text coercion, byte accounting, Unicode checks, and terminal neutralization."""
from __future__ import annotations

import unicodedata
from typing import Optional, Tuple

from .errors import PYGLOBCAGE_ERROR_CODES as ERROR
from .errors import GlobCageError


def utf8_length(text: str) -> int:
    total = 0
    for character in text:
        codepoint = ord(character)
        if codepoint < 0x80:
            total += 1
        elif codepoint < 0x800:
            total += 2
        elif codepoint < 0x10000:
            total += 3
        else:
            total += 4
    return total


def check_surrogates(text: str, offset_base: int = 0) -> None:
    for index, character in enumerate(text):
        codepoint = ord(character)
        if 0xD800 <= codepoint <= 0xDFFF:
            raise GlobCageError(
                ERROR["UNPAIRED_SURROGATE"],
                "input contains an unpaired UTF-16 surrogate",
                offset_base + index,
            )


def coerce_text(value: object, max_bytes: int, label: str) -> Tuple[str, int]:
    """Copy text or bytes-like input only after enforcing its encoded length."""

    if type(value) is str:
        text = value
        byte_count = utf8_length(text)
        if byte_count > max_bytes:
            raise GlobCageError(
                ERROR["MAX_PATTERN_BYTES"] if label == "pattern" else ERROR["MAX_PATH_BYTES"],
                label + " exceeds the configured byte limit",
            )
        check_surrogates(text)
        return text, byte_count

    if type(value) in (bytes, bytearray):
        byte_count = len(value)
        if byte_count > max_bytes:
            raise GlobCageError(
                ERROR["MAX_PATTERN_BYTES"] if label == "pattern" else ERROR["MAX_PATH_BYTES"],
                label + " exceeds the configured byte limit",
            )
        try:
            raw = bytes(value)
        except (TypeError, ValueError, MemoryError) as error:
            raise GlobCageError(ERROR["INVALID_INPUT"], label + " could not be copied safely") from error
    elif type(value) is memoryview:
        try:
            dimensions = int(value.ndim)
            itemsize = int(value.itemsize)
            format_code = value.format
            contiguous = bool(value.c_contiguous)
            byte_count = int(value.nbytes)
        except (TypeError, ValueError) as error:
            raise GlobCageError(ERROR["INPUT_RELEASED"], label + " memoryview is released or unreadable") from error
        if dimensions != 1:
            raise GlobCageError(ERROR["INVALID_INPUT"], label + " memoryview must be one-dimensional")
        if itemsize != 1 or format_code not in ("B", "b", "c"):
            raise GlobCageError(ERROR["INVALID_INPUT"], label + " memoryview must use a one-byte element format")
        if not contiguous:
            raise GlobCageError(ERROR["INVALID_INPUT"], label + " memoryview must be C-contiguous before copying")
        if byte_count > max_bytes:
            raise GlobCageError(
                ERROR["MAX_PATTERN_BYTES"] if label == "pattern" else ERROR["MAX_PATH_BYTES"],
                label + " exceeds the configured byte limit",
            )
        try:
            raw = value.tobytes()
        except ValueError as error:
            raise GlobCageError(ERROR["INPUT_RELEASED"], label + " memoryview was released before copying") from error
        except (TypeError, MemoryError) as error:
            raise GlobCageError(ERROR["INVALID_INPUT"], label + " memoryview could not be copied safely") from error
    else:
        raise GlobCageError(ERROR["INVALID_INPUT"], label + " must be str, bytes, bytearray, or memoryview")

    try:
        text = raw.decode("utf-8", "strict")
    except UnicodeDecodeError as error:
        raise GlobCageError(ERROR["INVALID_UTF8"], label + " is not valid UTF-8", error.start) from error
    check_surrogates(text)
    return text, byte_count


def character_error(text: str, offset_base: int = 0) -> Optional[GlobCageError]:
    """Return the first hostile character error in text, if one exists."""

    for index, character in enumerate(text):
        codepoint = ord(character)
        offset = offset_base + index
        if codepoint == 0:
            return GlobCageError(ERROR["NUL_BYTE"], "input contains a NUL byte", offset)
        if codepoint < 0x20 or 0x7F <= codepoint <= 0x9F:
            return GlobCageError(ERROR["CONTROL_CHARACTER"], "input contains a control character", offset)
        if codepoint in (0x2028, 0x2029):
            return GlobCageError(ERROR["LINE_SEPARATOR"], "input contains a Unicode line separator", offset)
        if unicodedata.category(character) == "Cf":
            return GlobCageError(ERROR["FORMAT_CHARACTER"], "input contains a Unicode format character", offset)
    return None


def validate_safe_text(text: str, offset_base: int = 0) -> None:
    error = character_error(text, offset_base)
    if error is not None:
        raise error


def count_segments(path: str, windows_separators: bool = True) -> int:
    if windows_separators:
        path = path.replace("\\", "/")
    if path == "":
        return 1
    return len(path.split("/"))


def normalize_candidate_separators(path: str, windows_separators: bool = True) -> str:
    if windows_separators:
        return path.replace("\\", "/")
    return path


def neutralize_terminal(text: object) -> str:
    """Render text on one terminal line without control or format effects."""

    value = str(text)
    output = []
    for character in value:
        codepoint = ord(character)
        if character == "\n":
            output.append("\\n")
        elif character == "\r":
            output.append("\\r")
        elif character == "\t":
            output.append("\\t")
        elif codepoint == 0:
            output.append("\\x00")
        elif codepoint < 0x20 or 0x7F <= codepoint <= 0x9F:
            output.append("\\x" + format(codepoint, "02x"))
        elif codepoint in (0x2028, 0x2029) or unicodedata.category(character) == "Cf":
            output.append("\\u" + format(codepoint, "04x"))
        else:
            output.append(character)
    return "".join(output)
