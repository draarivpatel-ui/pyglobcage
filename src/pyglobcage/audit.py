"""Pattern security auditing, validation, escaping, and safety checks."""
from __future__ import annotations

import unicodedata
from typing import List, Optional

from ._input import coerce_text, validate_safe_text
from .braces import expand_braces, measure_braces
from .errors import PYGLOBCAGE_ERROR_CODES as ERROR
from .errors import GlobCageError
from .matcher import compile_glob
from .model import GlobAuditReport, GlobCageFinding, GlobCageStats
from .policy import normalize_policy
from .security import (
    looks_like_broad_wildcard,
    percent_decode_repeated,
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
    "project/.env",
    "project/.env.production",
    "project/.git/config",
    "project/.ssh/id_rsa",
    ".aws/credentials",
    "project/.aws/credentials",
    "id_ed25519",
    "keys/id_ed25519",
    "server.p12",
    "server.pfx",
    "certs/server.pem",
    "keys/server.key",
    "deploy/id_rsa",
    "secrets/app/token.txt",
    "project/secrets/token.txt",
)

_ESCAPE_CHARS = frozenset("*?[]{}()!@+|,^-~\\")
_SECRET_EXACT_NAMES = frozenset((".env", ".git", ".ssh", ".aws", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "secrets"))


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
    error = scan_structure(text, policy, "pattern")
    if error is not None:
        collector.add_error(error, "structure")


def _windows_alias_fold(segment: str) -> str:
    folded = segment.casefold()
    while folded.endswith((".", " ")):
        folded = folded[:-1]
    return folded


def _is_secret_segment(segment: str) -> bool:
    folded = _windows_alias_fold(segment)
    return (
        folded in _SECRET_EXACT_NAMES
        or folded.startswith(".env.")
        or folded.endswith(".pem")
        or folded.endswith(".key")
        or folded.endswith(".p12")
        or folded.endswith(".pfx")
    )


def _scan_direct_secret_segments(text: str, policy, collector: _FindingCollector) -> None:
    if any(finding.code == ERROR["SECRET_PATTERN"] for finding in collector.findings):
        return
    variants = [text]
    decoded = percent_decode_repeated(text)
    if decoded != text:
        variants.append(decoded)
    for variant in variants:
        for segment in structural_segments(variant, policy.windows_separators, True):
            if _is_secret_segment(segment):
                collector.add(
                    ERROR["SECRET_PATTERN"],
                    "pattern directly addresses a denied secret or credential-shaped path segment",
                    "critical",
                    0,
                    "scope",
                )
                return


def _range_choices(ranges, max_width: int = 4):
    total = 0
    for start, end in ranges:
        total += end - start + 1
        if total > max_width:
            return None
    return tuple(chr(start + offset) for start, end in ranges for offset in range(end - start + 1))


def _combine_languages(left, right, max_length: int, limit: int):
    if left is None or right is None:
        return None
    output = set()
    for prefix in left:
        for suffix in right:
            value = prefix + suffix
            if len(value) <= max_length:
                output.add(value)
                if len(output) > limit:
                    return None
    return output


def _small_language(node, max_length: int = 2, limit: int = 64):
    kind = node[0]
    if kind == "empty":
        return {""}
    if kind == "char":
        choices = _range_choices(node[1])
        if choices is None:
            return None
        return set(choices)
    if kind == "seq":
        output = {""}
        for child in node[1]:
            child_language = _small_language(child, max_length, limit)
            output = _combine_languages(output, child_language, max_length, limit)
            if output is None:
                return None
        return output
    if kind == "alt":
        output = set()
        for child in node[1]:
            child_language = _small_language(child, max_length, limit)
            if child_language is None:
                return None
            output.update(child_language)
            if len(output) > limit:
                return None
        return output
    if kind == "repeat":
        child, minimum, maximum = node[1], node[2], node[3]
        repetition_cap = max_length if maximum is None else min(maximum, max_length)
        child_language = _small_language(child, max_length, limit)
        if child_language is None:
            return None
        output = {""} if minimum == 0 else set()
        current = {""}
        for iteration in range(1, repetition_cap + 1):
            current = _combine_languages(current, child_language, max_length, limit)
            if current is None:
                return None
            if iteration >= minimum:
                output.update(current)
            if len(output) > limit:
                return None
        return output
    return None


def _segment_list_language(nodes, max_length: int = 2):
    output = {""}
    for node in nodes:
        language = _small_language(node, max_length)
        output = _combine_languages(output, language, max_length, 64)
        if output is None:
            return None
    return output


def _compiled_can_spell_parent(compiled) -> bool:
    for segment in compiled._segments:
        if isinstance(segment, list):
            language = _segment_list_language(segment, 2)
            if language is not None and ".." in language:
                return True
    return False


def _scan_expanded_pattern(text: str, resolved, collector: _FindingCollector, expansion_count: int):
    """Scan every bounded brace expansion and return usable compiled automata."""

    if expansion_count == 0 and "{" not in text and "}" not in text:
        expanded_values = (text,)
    else:
        try:
            expanded_values = expand_braces(text, policy=resolved)
        except GlobCageError as error:
            collector.add_error(error, "braces")
            return ()

    compiled_values = []
    reported = set()
    for expanded in expanded_values:
        structural = scan_structure(expanded, resolved, "pattern")
        if structural is not None and structural.code not in reported:
            collector.add_error(structural, "structure")
            reported.add(structural.code)
        expanded_segments = structural_segments(expanded, resolved.windows_separators, True)
        if (
            not resolved.allow_dotfiles
            and ERROR["DOTFILE"] not in reported
            and not any(finding.code == ERROR["DOTFILE"] for finding in collector.findings)
            and any(segment.startswith(".") and segment not in (".", "..") for segment in expanded_segments)
        ):
            collector.add(ERROR["DOTFILE"], "pattern explicitly addresses hidden dotfile segments", "high", 0, "scope")
            reported.add(ERROR["DOTFILE"])
        if (
            resolved.sensitive_scope
            and ERROR["BROAD_WILDCARD"] not in reported
            and not any(finding.code == ERROR["BROAD_WILDCARD"] for finding in collector.findings)
            and looks_like_broad_wildcard(expanded, resolved.windows_separators)
        ):
            collector.add(ERROR["BROAD_WILDCARD"], "pattern is an overly broad wildcard for a sensitive scope", "high", 0, "scope")
            reported.add(ERROR["BROAD_WILDCARD"])
        _scan_direct_secret_segments(expanded, resolved, collector)
        try:
            compiled_values.append(compile_glob(expanded, policy=resolved))
        except GlobCageError as error:
            if error.code not in reported:
                collector.add_error(error, "syntax")
                reported.add(error.code)
    return tuple(compiled_values)


def audit_glob(pattern: object, policy: object = None, preset: object = None, **overrides) -> GlobAuditReport:
    """Audit a glob without touching the filesystem.

    Brace alternation is expanded within the configured accounting budget and
    every resulting pattern variant is audited, so dangerous alternatives cannot
    hide inside an otherwise innocent brace group.
    """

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

    rough_segments = structural_segments(text, resolved.windows_separators, True)
    if any(segment.startswith(".") and segment not in (".", "..") for segment in rough_segments):
        if not resolved.allow_dotfiles:
            collector.add(ERROR["DOTFILE"], "pattern explicitly addresses hidden dotfile segments", "high", 0, "scope")

    if resolved.sensitive_scope and looks_like_broad_wildcard(text, resolved.windows_separators):
        collector.add(ERROR["BROAD_WILDCARD"], "pattern is an overly broad wildcard for a sensitive scope", "high", 0, "scope")

    expansion_count = 0
    expansion_bytes = 0
    if "{" in text or "}" in text:
        try:
            validate_safe_text(text)
            expansion_count, expansion_bytes = measure_braces(text, resolved)
        except GlobCageError as error:
            collector.add_error(error, "braces")

    compiled_values = _scan_expanded_pattern(text, resolved, collector, expansion_count)

    secret_exposed = False
    obfuscated_traversal = False
    for compiled in compiled_values:
        for probe in SECRET_PROBE_PATHS:
            try:
                if compiled.match_unrestricted(probe):
                    secret_exposed = True
                    break
            except GlobCageError:
                break
        if secret_exposed:
            break
    if secret_exposed and not any(finding.code == ERROR["SECRET_PATTERN"] for finding in collector.findings):
        collector.add(
            ERROR["SECRET_PATTERN"],
            "pattern can select a denied secret or credential-shaped path",
            "critical",
            0,
            "scope",
        )

    if not any(finding.code == ERROR["TRAVERSAL"] for finding in collector.findings):
        for compiled in compiled_values:
            if _compiled_can_spell_parent(compiled):
                obfuscated_traversal = True
                break
    if obfuscated_traversal and not resolved.allow_traversal:
        collector.add(
            ERROR["TRAVERSAL"],
            "pattern contains an obfuscated parent traversal segment",
            "high",
            0,
            "structure",
        )

    segment_count = len(rough_segments)
    states = max((compiled.states for compiled in compiled_values), default=0)
    stats = GlobCageStats(
        pattern_bytes=byte_count,
        segments=segment_count,
        states=states,
        expansions=expansion_count,
        expansion_bytes=expansion_bytes,
        findings=len(collector.findings),
    )
    safe = len(collector.findings) == 0 and not collector.overflow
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
