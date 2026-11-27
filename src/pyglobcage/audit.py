"""Pattern security auditing, validation, escaping, and safety checks."""
from __future__ import annotations

import unicodedata
from typing import List, Optional

from ._input import coerce_text, utf8_length, validate_safe_text
from .braces import measure_braces
from .errors import PYGLOBCAGE_ERROR_CODES as ERROR
from .errors import GlobCageError
from .matcher import compile_glob
from .model import GlobAuditReport, GlobCageFinding, GlobCageStats
from .policy import normalize_policy
from .security import (
    has_dotfile_segment,
    is_absolute_path,
    is_drive_path,
    is_unc_path,
    looks_like_broad_wildcard,
    scan_structure,
    structural_segments,
)

SECRET_PROBE_PATHS = (
    ".env",
    ".env.production",
    ".git/config",
    ".ssh/id_rsa",
    "server.pem",
    "server.key",
    "id_rsa",
    "certs/server.pem",
    "keys/server.key",
    "deploy/id_rsa",
    "secrets/app/token.txt",
)

_ESCAPE_CHARS = frozenset("*?[]{}()!@+|,^-~\\")


class _FindingCollector:
    def __init__(self, maximum: int) -> None:
        self.maximum = maximum
        self.findings: List[GlobCageFinding] = []
        self.overflow = False

    def add(self, code: str, message: str, severity: str = "high", offset: Optional[int] = None, kind: Optional[str] = None) -> None:
        if self.overflow:
            return
        if len(self.findings) >= self.maximum:
            self.findings.append(
                GlobCageFinding(
                    ERROR["MAX_FINDINGS"],
                    "audit findings exceeded max_findings; audit failed closed",
                    "critical",
                    kind="resource",
                )
            )
            self.overflow = True
            return
        self.findings.append(GlobCageFinding(code, message, severity, offset, kind))

    def add_error(self, error: GlobCageError, kind: str = "input") -> None:
        severity = "critical" if error.code in (ERROR["NUL_BYTE"], ERROR["MAX_FINDINGS"]) else "high"
        self.add(error.code, error.detail, severity, error.offset, kind)


def _scan_characters(text: str, collector: _FindingCollector) -> None:
    for index, character in enumerate(text):
        codepoint = ord(character)
        if codepoint == 0:
            collector.add(ERROR["NUL_BYTE"], "pattern contains a NUL byte", "critical", index, "unicode")
        elif codepoint < 0x20 or 0x7F <= codepoint <= 0x9F:
            collector.add(ERROR["CONTROL_CHARACTER"], "pattern contains a control character", "high", index, "unicode")
        elif codepoint in (0x2028, 0x2029):
            collector.add(ERROR["LINE_SEPARATOR"], "pattern contains a Unicode line separator", "high", index, "unicode")
        elif unicodedata.category(character) == "Cf":
            collector.add(ERROR["FORMAT_CHARACTER"], "pattern contains a Unicode format character", "high", index, "unicode")


def _scan_structure_findings(text: str, policy, collector: _FindingCollector) -> None:
    if text == "":
        collector.add(ERROR["EMPTY_PATTERN"], "pattern is empty", "high", 0, "structure")
        return
    if (is_unc_path(text, policy.windows_separators) or is_unc_path(text.replace("\\", "/"), False)) and not policy.allow_unc_paths:
        collector.add(ERROR["UNC_PATH"], "pattern uses a UNC or device path", "high", 0, "structure")
    elif is_drive_path(text) and not policy.allow_drive_paths:
        collector.add(ERROR["DRIVE_PATH"], "pattern uses a drive-letter path", "high", 0, "structure")
    elif is_absolute_path(text, policy.windows_separators) and not policy.allow_absolute:
        collector.add(ERROR["ABSOLUTE_PATH"], "pattern is absolute", "high", 0, "structure")
    segments = structural_segments(text, policy.windows_separators)
    if segments and segments[0].startswith("~") and not policy.allow_tilde:
        collector.add(ERROR["TILDE_PATH"], "pattern uses home-directory tilde syntax", "high", 0, "structure")
    offset = 0
    traversal_reported = False
    for segment in segments:
        if segment == ".." and not policy.allow_traversal and not traversal_reported:
            collector.add(ERROR["TRAVERSAL"], "pattern contains a parent traversal segment", "high", offset, "structure")
            traversal_reported = True
        offset += len(segment) + 1


def audit_glob(pattern: object, policy: object = None, preset: object = None, **overrides) -> GlobAuditReport:
    """Audit a glob without expanding it or touching the filesystem."""

    resolved = normalize_policy(policy, preset=preset, **overrides)
    collector = _FindingCollector(resolved.max_findings)
    stats = GlobCageStats()
    try:
        text, byte_count = coerce_text(pattern, resolved.max_pattern_bytes, "pattern")
    except GlobCageError as error:
        collector.add_error(error)
        stats = GlobCageStats(findings=len(collector.findings))
        return GlobAuditReport(False, tuple(collector.findings), stats)

    _scan_characters(text, collector)
    _scan_structure_findings(text, resolved, collector)

    rough_segments = structural_segments(text, resolved.windows_separators)
    if any(segment.startswith(".") and segment not in (".", "..") for segment in rough_segments):
        if not resolved.allow_dotfiles:
            collector.add(ERROR["DOTFILE"], "pattern explicitly addresses hidden dotfile segments", "high", 0, "scope")

    if resolved.sensitive_scope and looks_like_broad_wildcard(text, resolved.windows_separators):
        collector.add(ERROR["BROAD_WILDCARD"], "pattern is an overly broad wildcard for a sensitive scope", "high", 0, "scope")

    expansion_count = 0
    expansion_bytes = 0
    if "{" in text or "}" in text:
        try:
            probe_text = text
            validate_safe_text(probe_text)
            expansion_count, expansion_bytes = measure_braces(probe_text, resolved)
        except GlobCageError as error:
            collector.add_error(error, "braces")

    compiled = None
    compile_error = None
    try:
        compiled = compile_glob(text, policy=resolved)
    except GlobCageError as error:
        compile_error = error
        collector.add_error(error, "syntax")

    secret_exposed = False
    if compiled is not None:
        for probe in SECRET_PROBE_PATHS:
            try:
                if compiled.match_unrestricted(probe):
                    secret_exposed = True
                    break
            except GlobCageError:
                break
    if secret_exposed:
        collector.add(
            ERROR["SECRET_PATTERN"],
            "pattern can select a denied secret or credential-shaped path",
            "critical",
            0,
            "scope",
        )

    segment_count = len(rough_segments)
    states = compiled.states if compiled is not None else 0
    stats = GlobCageStats(
        pattern_bytes=byte_count,
        segments=segment_count,
        states=states,
        expansions=expansion_count,
        expansion_bytes=expansion_bytes,
        findings=len(collector.findings),
    )
    safe = len(collector.findings) == 0 and not collector.overflow and compile_error is None
    return GlobAuditReport(safe, tuple(collector.findings), stats)


def validate_glob(pattern: object, policy: object = None, preset: object = None, **overrides) -> str:
    """Return validated pattern text or raise the first blocking finding."""

    report = audit_glob(pattern, policy=policy, preset=preset, **overrides)
    if not report.safe:
        first = report.findings[0]
        raise GlobCageError(first.code, first.message, first.offset)
    text, _byte_count = coerce_text(pattern, normalize_policy(policy, preset=preset, **overrides).max_pattern_bytes, "pattern")
    return text


def is_safe_glob(pattern: object, policy: object = None, preset: object = None, **overrides) -> bool:
    """Return True only when audit_glob reports no blocking finding."""

    try:
        return audit_glob(pattern, policy=policy, preset=preset, **overrides).safe
    except GlobCageError:
        return False


def escape_glob(literal: object, policy: object = None, preset: object = None, **overrides) -> str:
    """Escape one literal path segment so it cannot inject glob metacharacters.

    Path separators cannot be represented inside one segment, so they are
    rejected instead of being given a false sense of safety.
    """

    resolved = normalize_policy(policy, preset=preset, **overrides)
    text, _byte_count = coerce_text(literal, resolved.max_path_bytes, "path")
    validate_safe_text(text)
    if text == "":
        raise GlobCageError(ERROR["INVALID_INPUT"], "literal path segment must not be empty", 0)
    if "/" in text:
        raise GlobCageError(ERROR["INVALID_PATH"], "escape_glob accepts one segment, not a separated path", 0)
    output = []
    for character in text:
        if character in _ESCAPE_CHARS:
            output.append("\\")
        output.append(character)
    return "".join(output)
