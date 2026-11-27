"""Immutable public result model for pyglobcage."""
from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Dict, Mapping, Optional, Tuple

from ._immutable import harden_frozen_dataclass


def freeze_detail(value: Any, depth: int = 0) -> Any:
    if depth > 32:
        return value
    if isinstance(value, Mapping):
        return MappingProxyType({key: freeze_detail(item, depth + 1) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(freeze_detail(item, depth + 1) for item in value)
    if isinstance(value, (set, frozenset)):
        return frozenset(freeze_detail(item, depth + 1) for item in value)
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    return value


@harden_frozen_dataclass
@dataclass(frozen=True)
class GlobCageFinding:
    """One machine readable security, syntax, or resource finding."""

    code: str
    message: str
    severity: str = "high"
    offset: Optional[int] = None
    kind: Optional[str] = None
    details: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "details", freeze_detail(dict(self.details)))

    def to_dict(self) -> Dict[str, Any]:
        output: Dict[str, Any] = {
            "code": self.code,
            "message": self.message,
            "severity": self.severity,
        }
        if self.offset is not None:
            output["offset"] = self.offset
        if self.kind is not None:
            output["kind"] = self.kind
        if self.details:
            output["details"] = dict(self.details)
        return output


@harden_frozen_dataclass
@dataclass(frozen=True)
class GlobCageStats:
    """Counts collected while auditing, compiling, expanding, or filtering."""

    pattern_bytes: int = 0
    path_bytes: int = 0
    segments: int = 0
    states: int = 0
    expansions: int = 0
    expansion_bytes: int = 0
    paths: int = 0
    matched: int = 0
    steps: int = 0
    findings: int = 0

    def to_dict(self) -> Dict[str, int]:
        return {
            "pattern_bytes": self.pattern_bytes,
            "path_bytes": self.path_bytes,
            "segments": self.segments,
            "states": self.states,
            "expansions": self.expansions,
            "expansion_bytes": self.expansion_bytes,
            "paths": self.paths,
            "matched": self.matched,
            "steps": self.steps,
            "findings": self.findings,
        }


@harden_frozen_dataclass
@dataclass(frozen=True)
class GlobAuditReport:
    """Non-mutating audit report for a glob pattern."""

    safe: bool
    findings: Tuple[GlobCageFinding, ...] = field(default_factory=tuple)
    stats: GlobCageStats = field(default_factory=GlobCageStats)

    def __post_init__(self) -> None:
        object.__setattr__(self, "findings", tuple(self.findings))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "safe": self.safe,
            "findings": [finding.to_dict() for finding in self.findings],
            "stats": self.stats.to_dict(),
        }


@harden_frozen_dataclass
@dataclass(frozen=True)
class GlobFilterResult:
    """Detailed filter output for callers that need rejection metadata."""

    paths: Tuple[str, ...] = field(default_factory=tuple)
    findings: Tuple[GlobCageFinding, ...] = field(default_factory=tuple)
    stats: GlobCageStats = field(default_factory=GlobCageStats)

    def __post_init__(self) -> None:
        object.__setattr__(self, "paths", tuple(self.paths))
        object.__setattr__(self, "findings", tuple(self.findings))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "paths": list(self.paths),
            "findings": [finding.to_dict() for finding in self.findings],
            "stats": self.stats.to_dict(),
        }
