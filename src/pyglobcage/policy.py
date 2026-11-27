"""Immutable glob security policy objects and validated presets."""
from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Tuple

from ._immutable import harden_frozen_dataclass
from .errors import PYGLOBCAGE_ERROR_CODES as ERROR
from .errors import GlobCageError

DEFAULT_DENY_PATTERNS = (
    "**/.env",
    "**/.env.*",
    "**/.git",
    "**/.git/**",
    "**/.ssh",
    "**/.ssh/**",
    "**/.aws",
    "**/.aws/**",
    "**/*.pem",
    "**/*.key",
    "**/*.p12",
    "**/*.pfx",
    "**/id_rsa",
    "**/id_dsa",
    "**/id_ecdsa",
    "**/id_ed25519",
    "**/secrets/**",
)


def _invalid_policy(message: str, field_name: str) -> GlobCageError:
    return GlobCageError(ERROR["INVALID_POLICY"], message + " for " + field_name)


def _validate_bool(instance: "GlobPolicy", name: str) -> None:
    if type(getattr(instance, name)) is not bool:
        raise _invalid_policy("expected a boolean", name)


def _validate_int(instance: "GlobPolicy", name: str, minimum: int, maximum: int) -> None:
    value = getattr(instance, name)
    if type(value) is not int or value < minimum or value > maximum:
        raise _invalid_policy("expected an integer between " + str(minimum) + " and " + str(maximum), name)


def _freeze_deny_patterns(value: Iterable[str]) -> Tuple[str, ...]:
    if isinstance(value, (str, bytes, bytearray, memoryview)):
        raw_items = (value,)
    else:
        try:
            raw_items = tuple(value)
        except TypeError:
            raise _invalid_policy("expected an iterable of glob strings", "deny_patterns")
    output = []
    for item in raw_items:
        if type(item) is not str:
            raise _invalid_policy("deny patterns must be strings", "deny_patterns")
        if not item:
            raise _invalid_policy("deny patterns must not be empty", "deny_patterns")
        if len(item) > 1024:
            raise _invalid_policy("deny patterns are limited to 1024 characters", "deny_patterns")
        if any(ord(character) < 0x20 or ord(character) == 0x7F for character in item):
            raise _invalid_policy("deny patterns must not contain control characters", "deny_patterns")
        output.append(item)
    if len(output) > 256:
        raise _invalid_policy("at most 256 deny patterns are supported", "deny_patterns")
    return tuple(output)


@harden_frozen_dataclass
@dataclass(frozen=True)
class GlobPolicy:
    """Immutable security and resource policy for glob operations.

    Defaults are strict. Dotfiles and denied secret locations are excluded from
    matching even when a caller supplied pattern would otherwise select them.
    """

    allow_dotfiles: bool = False
    allow_extglob: bool = False
    allow_extglob_negation: bool = False
    allow_absolute: bool = False
    allow_tilde: bool = False
    allow_traversal: bool = False
    allow_drive_paths: bool = False
    allow_unc_paths: bool = False
    windows_separators: bool = True
    sensitive_scope: bool = True
    max_pattern_bytes: int = 4096
    max_path_bytes: int = 4096
    max_input_bytes: int = 1048576
    max_segments: int = 128
    max_expansions: int = 256
    max_expansion_bytes: int = 65536
    max_range_span: int = 1024
    max_brace_depth: int = 8
    max_extglob_depth: int = 4
    max_extglob_alternatives: int = 8
    max_states: int = 2048
    max_steps: int = 250000
    max_findings: int = 256
    max_paths: int = 10000
    deny_patterns: Tuple[str, ...] = field(default=DEFAULT_DENY_PATTERNS)

    def __post_init__(self) -> None:
        for name in (
            "allow_dotfiles",
            "allow_extglob",
            "allow_extglob_negation",
            "allow_absolute",
            "allow_tilde",
            "allow_traversal",
            "allow_drive_paths",
            "allow_unc_paths",
            "windows_separators",
            "sensitive_scope",
        ):
            _validate_bool(self, name)
        for name, minimum, maximum in (
            ("max_pattern_bytes", 1, 1048576),
            ("max_path_bytes", 1, 1048576),
            ("max_input_bytes", 1, 67108864),
            ("max_segments", 1, 4096),
            ("max_expansions", 1, 100000),
            ("max_expansion_bytes", 1, 16777216),
            ("max_range_span", 1, 1000000),
            ("max_brace_depth", 1, 32),
            ("max_extglob_depth", 1, 16),
            ("max_extglob_alternatives", 1, 64),
            ("max_states", 16, 65536),
            ("max_steps", 16, 100000000),
            ("max_findings", 0, 10000),
            ("max_paths", 1, 1000000),
        ):
            _validate_int(self, name, minimum, maximum)
        if self.allow_extglob_negation and not self.allow_extglob:
            raise _invalid_policy("extglob negation requires extglob support", "allow_extglob_negation")
        object.__setattr__(self, "deny_patterns", _freeze_deny_patterns(self.deny_patterns))

    def replace(self, **changes: Any) -> "GlobPolicy":
        return dataclasses.replace(self, **changes)


STRICT_POLICY = GlobPolicy()

WORKSPACE_POLICY = GlobPolicy(
    allow_extglob=True,
    allow_extglob_negation=False,
    max_expansions=512,
    max_steps=400000,
)

GITIGNORE_POLICY = GlobPolicy(
    allow_dotfiles=True,
    allow_extglob=False,
    sensitive_scope=False,
    max_expansions=512,
    max_states=4096,
    max_steps=600000,
)

SEARCH_POLICY = GlobPolicy(
    allow_extglob=True,
    allow_extglob_negation=True,
    sensitive_scope=False,
    max_expansions=1024,
    max_states=4096,
    max_steps=800000,
)

DEFAULT_POLICY = STRICT_POLICY
_POLICY_FIELDS = frozenset(field.name for field in dataclasses.fields(GlobPolicy))


def get_policy(name: str) -> GlobPolicy:
    """Return an immutable named policy preset."""

    if type(name) is not str:
        raise GlobCageError(ERROR["INVALID_POLICY"], "policy preset name must be a string")
    normalized = name.strip().lower()
    presets: Mapping[str, GlobPolicy] = {
        "strict": STRICT_POLICY,
        "default": STRICT_POLICY,
        "workspace": WORKSPACE_POLICY,
        "gitignore": GITIGNORE_POLICY,
        "search": SEARCH_POLICY,
    }
    try:
        return presets[normalized]
    except KeyError:
        raise GlobCageError(ERROR["INVALID_POLICY"], "unknown policy preset " + repr(name)) from None


def normalize_policy(policy: object = None, preset: object = None, **overrides: Any) -> GlobPolicy:
    """Resolve a policy object or preset and apply validated field overrides."""

    if policy is not None and preset is not None:
        raise GlobCageError(ERROR["INVALID_POLICY"], "pass either policy or preset, not both")
    if preset is not None:
        if type(preset) is not str:
            raise GlobCageError(ERROR["INVALID_POLICY"], "preset must be a policy preset name")
        base = get_policy(preset)
    elif policy is None:
        base = STRICT_POLICY
    elif isinstance(policy, GlobPolicy):
        base = policy
    elif type(policy) is str:
        base = get_policy(policy)
    else:
        raise GlobCageError(ERROR["INVALID_POLICY"], "policy must be a GlobPolicy, preset name, or None")
    if not overrides:
        return base
    unknown = sorted(set(overrides) - _POLICY_FIELDS)
    if unknown:
        raise GlobCageError(ERROR["INVALID_POLICY"], "unknown policy field " + unknown[0])
    try:
        return dataclasses.replace(base, **overrides)
    except TypeError as error:
        raise GlobCageError(ERROR["INVALID_POLICY"], "invalid policy override") from error
