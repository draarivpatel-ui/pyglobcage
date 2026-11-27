"""Lexical root containment and root-relative glob matching."""
from __future__ import annotations

import os
from typing import List, Tuple

from ._input import coerce_text, validate_safe_text
from .errors import PYGLOBCAGE_ERROR_CODES as ERROR
from .errors import GlobCageError
from .matcher import compile_glob
from .policy import normalize_policy


def _slashify(text: str) -> str:
    return text.replace("\\", "/")


def _drive_prefix(path: str):
    if len(path) >= 2 and path[1] == ":" and (("a" <= path[0] <= "z") or ("A" <= path[0] <= "Z")):
        return path[0].lower()
    return None


def _resolve_segments(initial: List[str], pieces) -> List[str]:
    stack = list(initial)
    for piece in pieces:
        if piece == "" or piece == ".":
            continue
        if piece == "..":
            if stack:
                stack.pop()
            continue
        stack.append(piece)
    return stack


def _analyze_absolute(text: str):
    """Return (root_key, segments) for an absolute POSIX, drive, or UNC path."""

    path = _slashify(text)
    if path.startswith("//"):
        pieces = path[2:].split("/")
        if len(pieces) < 2 or not pieces[0] or not pieces[1]:
            raise GlobCageError(ERROR["INVALID_PATH"], "UNC path must include a server and share")
        key = ("unc", pieces[0].lower(), pieces[1].lower())
        return key, _resolve_segments([], pieces[2:])
    drive = _drive_prefix(path)
    if drive is not None:
        if len(path) > 2 and not path.startswith(path[:2] + "/"):
            raise GlobCageError(ERROR["INVALID_PATH"], "drive-relative paths are not supported")
        rest = path[3:] if len(path) > 2 else ""
        return ("drive", drive), _resolve_segments([], rest.split("/"))
    if path.startswith("/"):
        return ("posix",), _resolve_segments([], path[1:].split("/"))
    raise GlobCageError(ERROR["INVALID_ROOT"], "path is not rooted")


def _comparison_segments(key, segments: List[str]) -> List[str]:
    if key[0] == "posix":
        return list(segments)
    return [segment.lower() for segment in segments]


def _is_within(root_key, root_segments: List[str], candidate_key, candidate_segments: List[str]) -> bool:
    if root_key != candidate_key:
        return False
    root_compare = _comparison_segments(root_key, root_segments)
    candidate_compare = _comparison_segments(candidate_key, candidate_segments)
    if len(candidate_compare) < len(root_compare):
        return False
    return candidate_compare[:len(root_compare)] == root_compare


def _analyze_root(root_dir: object, use_filesystem: bool):
    text, _byte_count = coerce_text(root_dir, 4096, "path")
    validate_safe_text(text)
    if not text:
        raise GlobCageError(ERROR["INVALID_ROOT"], "root directory must not be empty")
    if use_filesystem:
        text = os.path.realpath(text)
    try:
        key, segments = _analyze_absolute(text)
    except GlobCageError as error:
        raise GlobCageError(ERROR["INVALID_ROOT"], "root directory must be an absolute POSIX, drive, or UNC path") from error
    return text, key, segments


def _candidate_absolute_text(root_text: str, candidate_text: str, use_filesystem: bool) -> str:
    if use_filesystem:
        path = _slashify(candidate_text)
        rooted = path.startswith("/") or _drive_prefix(path) is not None or path.startswith("//")
        if rooted:
            return os.path.realpath(candidate_text)
        return os.path.realpath(os.path.join(root_text, candidate_text))
    return candidate_text


def match_within_root(
    root_dir: object,
    pattern: object,
    candidate_paths: object,
    policy: object = None,
    preset: object = None,
    use_filesystem: bool = False,
    **overrides,
) -> Tuple[str, ...]:
    """Match candidates after lexical containment inside root_dir.

    The default mode is purely lexical and never touches the filesystem. Set
    use_filesystem=True only when symlink-aware realpath resolution is an
    explicit requirement. Returned values are root-relative paths using forward
    slashes. Escaping or malformed candidates are omitted fail-closed.
    """

    resolved = normalize_policy(policy, preset=preset, **overrides)
    root_text, root_key, root_segments = _analyze_root(root_dir, use_filesystem)
    compiled = compile_glob(pattern, policy=resolved)
    if isinstance(candidate_paths, (str, bytes, bytearray, memoryview)):
        raise GlobCageError(ERROR["INVALID_INPUT"], "candidate_paths must be an iterable, not one path value")
    try:
        iterator = iter(candidate_paths)
    except TypeError:
        raise GlobCageError(ERROR["INVALID_INPUT"], "candidate_paths must be iterable") from None

    output: List[str] = []
    count = 0
    total_bytes = 0
    for candidate in iterator:
        count += 1
        if count > resolved.max_paths:
            raise GlobCageError(ERROR["MAX_PATHS"], "candidate input exceeds max_paths")
        try:
            candidate_text, byte_count = coerce_text(candidate, resolved.max_path_bytes, "path")
            validate_safe_text(candidate_text)
        except GlobCageError:
            continue
        total_bytes += byte_count + 1
        if total_bytes > resolved.max_input_bytes:
            raise GlobCageError(ERROR["MAX_INPUT_BYTES"], "candidate input exceeds max_input_bytes")
        if not candidate_text:
            continue
        try:
            absolute_text = _candidate_absolute_text(root_text, candidate_text, use_filesystem)
            path = _slashify(absolute_text)
            rooted = path.startswith("/") or _drive_prefix(path) is not None or path.startswith("//")
            if rooted:
                candidate_key, candidate_segments = _analyze_absolute(path)
            else:
                candidate_key = root_key
                candidate_segments = _resolve_segments(root_segments, path.split("/"))
            if len(candidate_segments) > resolved.max_segments:
                continue
            if not _is_within(root_key, root_segments, candidate_key, candidate_segments):
                continue
            relative_pieces = candidate_segments[len(root_segments):]
            if not relative_pieces:
                continue
            relative = "/".join(relative_pieces)
            if compiled.match(relative):
                output.append(relative)
        except (GlobCageError, OSError, ValueError):
            continue
    return tuple(output)
