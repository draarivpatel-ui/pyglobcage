"""pyglobcage: zero-dependency glob security firewall and polynomial-time matcher."""
from __future__ import annotations

__version__ = "1.0.0"
PYGLOBCAGE_VERSION = __version__

from .audit import audit_glob, escape_glob, is_safe_glob, validate_glob
from .braces import expand_braces
from .errors import CODE, ERROR_CODES, PYGLOBCAGE_ERROR_CODES, GlobCageError
from .matcher import CompiledGlob, compile_glob, filter_paths, filter_paths_detailed, match_glob
from .model import GlobAuditReport, GlobCageFinding, GlobCageStats, GlobFilterResult
from .policy import (
    DEFAULT_POLICY,
    GITIGNORE_POLICY,
    SEARCH_POLICY,
    STRICT_POLICY,
    WORKSPACE_POLICY,
    GlobPolicy,
    get_policy,
    normalize_policy,
)
from .root import match_within_root


class GlobCage:
    """Reusable policy-bound facade for glob security operations."""

    def __init__(self, policy=None, preset=None, **options) -> None:
        self.policy = normalize_policy(policy, preset=preset, **options)

    def compile(self, pattern):
        return compile_glob(pattern, policy=self.policy)

    def match(self, pattern, path):
        return match_glob(pattern, path, policy=self.policy)

    def filter(self, pattern, paths):
        return filter_paths(pattern, paths, policy=self.policy)

    def filter_detailed(self, pattern, paths):
        return filter_paths_detailed(pattern, paths, policy=self.policy)

    def audit(self, pattern):
        return audit_glob(pattern, policy=self.policy)

    def validate(self, pattern):
        return validate_glob(pattern, policy=self.policy)

    def is_safe(self, pattern):
        return is_safe_glob(pattern, policy=self.policy)

    def expand(self, pattern):
        return expand_braces(pattern, policy=self.policy)

    def escape(self, literal):
        return escape_glob(literal, policy=self.policy)

    def within_root(self, root_dir, pattern, candidate_paths, use_filesystem=False):
        return match_within_root(
            root_dir,
            pattern,
            candidate_paths,
            policy=self.policy,
            use_filesystem=use_filesystem,
        )


def create_glob_cage(policy=None, preset=None, **options) -> GlobCage:
    return GlobCage(policy, preset=preset, **options)


__all__ = (
    "__version__",
    "PYGLOBCAGE_VERSION",
    "PYGLOBCAGE_ERROR_CODES",
    "ERROR_CODES",
    "CODE",
    "STRICT_POLICY",
    "WORKSPACE_POLICY",
    "GITIGNORE_POLICY",
    "SEARCH_POLICY",
    "DEFAULT_POLICY",
    "GlobCageError",
    "GlobPolicy",
    "GlobAuditReport",
    "GlobCageFinding",
    "GlobCageStats",
    "GlobFilterResult",
    "CompiledGlob",
    "GlobCage",
    "create_glob_cage",
    "compile_glob",
    "match_glob",
    "filter_paths",
    "filter_paths_detailed",
    "expand_braces",
    "audit_glob",
    "validate_glob",
    "is_safe_glob",
    "escape_glob",
    "match_within_root",
    "get_policy",
    "normalize_policy",
)
