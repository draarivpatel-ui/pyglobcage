# Changelog

All notable changes to this project are documented here. The format follows Keep a Changelog concepts, and versions use semantic versioning.

## [1.0.0] - 2026-11-27

### Added

- Thompson-NFA glob compiler and iterative matcher with `*`, `?`, `**`, character classes, escapes, and bounded extglobs
- symbolic complement compilation for extglob negation without backtracking
- strict state and step budgets for compile-time and match-time work
- bounded brace expansion with multiplicative Cartesian-product accounting, byte accounting, nested-brace limits, and numeric or alpha range limits
- lexical audit for direct, encoded, and obfuscated traversal, absolute paths, drive-letter paths, UNC and device paths, tilde paths, broad wildcards, dotfiles, credential-shaped exposure, malformed syntax, Unicode controls, NUL bytes, and resource violations
- depth-independent and case-folded secret deny enforcement for nested credential and key locations, including `.env`, `.git`, `.ssh`, `.aws`, PEM, key, PKCS, and `secrets` paths
- post-expansion audit of brace alternatives for hidden traversal, absolute roots, drives, dotfiles, broad scopes, tilde paths, and secret-file access
- byte-format, dimension, contiguity, release-state, and pre-copy size validation for memoryview inputs
- recursive immutable copying of nested finding detail containers with cycle and opaque-object rejection
- immutable policy, finding, result, and statistics objects hardened against indirect field writes
- POSIX, drive, and UNC-aware lexical root containment helper
- typed `GlobCageError` values with stable codes, details, and offsets
- strict, workspace, gitignore, and search presets
- terminal-safe command line interface with audit, match, expand, escape, and filter commands
- examples, distribution verification, packaging metadata, and continuous integration workflows
