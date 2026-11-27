# Security policy

## Reporting

Report suspected vulnerabilities privately through GitHub Security Advisories:

https://github.com/draarivpatel-ui/pyglobcage/security/advisories/new

Please report suspected vulnerabilities through the repository's private security advisory flow when available. Do not open a public issue with exploit details before a maintainer has had a reasonable opportunity to assess the report.

Include:

- the pyglobcage version
- Python version and operating system
- the exact pattern, path, policy, and API call
- whether the issue concerns matching correctness, resource use, audit coverage, or scope escape
- a minimal reproducer

## Scope

In scope:

- violation of the non-backtracking matching guarantee
- policy bypasses that select dotfiles or configured deny-pattern locations
- brace-expansion accounting bypasses
- lexical root-containment bypasses
- memoryview, bytes, Unicode, or terminal-output confusion that weakens a documented control

Out of scope:

- attacks requiring write access to a trusted policy object before it is constructed
- symlink or filesystem race behavior in purely lexical mode
- resource use inside caller-controlled Python objects that are not part of pyglobcage input parsing
- absence of filesystem access when the API is documented as lexical

## Hardening expectations

Security fixes should include regression tests for the malicious input and deterministic resource measurements. Matcher fixes must preserve the no-`re`, no-`fnmatch`, zero-runtime-dependency invariant.
