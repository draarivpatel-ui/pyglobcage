# pyglobcage

pyglobcage is a zero-dependency Python 3.9+ glob security firewall and guaranteed non-backtracking matcher. It is designed for places where a glob is attacker-controlled or where the path list is attacker-controlled: CI artifact filters, build tools, backup selectors, file routers, archive extraction rules, and AI coding-agent file permissions.

The library defends against four common failure classes:

- catastrophic glob matching backtracking, CWE-1333
- exponential brace expansion memory and CPU use, CWE-400
- path traversal and scope escape through `..`, percent-encoded traversal, absolute paths, drive paths, UNC paths, and tilde syntax
- accidental dotfile and credential-shaped file exposure such as nested `.env` files, `.git/config`, `.ssh` keys, `.aws/credentials`, PEM and key files, PKCS files, and `secrets` directories

pyglobcage has no runtime dependencies and never uses Python `re` or `fnmatch` for user-controlled glob matching.

## Security model

`compile_glob` translates a pattern into a Thompson-style NFA and matches it with iterative state-set simulation. There is no recursive backtracker. Live state count and charged work are bounded by `max_states` and `max_steps`. Repetition is part of the automaton, not a recursive call stack.

Extglob negation is compiled with bounded symbolic subset construction. This makes `!(a|b)` available without a backtracking search, while still allowing policy authors to disable it. Extglob support is off in the strict preset.

The audit API is lexical. It does not need the files to exist and does not touch the filesystem. `match_within_root` is also lexical by default. Pass `use_filesystem=True` only when symlink-aware realpath resolution is an explicit requirement.

Brace expansion is deliberately separate from matching. A pattern passed to `compile_glob` treats braces as ordinary literal characters. Call `expand_braces` first when shell-style brace expansion is wanted. This keeps expansion cost visible and auditable. `audit_glob` still evaluates every bounded brace expansion before reporting a pattern safe, so traversal, dotfile, secret, drive, UNC, absolute-root, tilde, or broad-scope alternatives cannot hide inside braces.

## Quick start

```python
from pyglobcage import (
    audit_glob,
    compile_glob,
    escape_glob,
    expand_braces,
    filter_paths,
    match_within_root,
)

report = audit_glob("src/**/*.py", preset="workspace")
if not report.safe:
    for finding in report.findings:
        print(finding.code, finding.message)

compiled = compile_glob("src/**/*.py", preset="workspace")
print(compiled.match("src/main.py"))

print(filter_paths(
    "*.py",
    ["main.py", "notes.txt", ".env", "keys/prod.pem"],
    preset="gitignore",
))
# ('main.py',)

print(expand_braces("artifact-{linux,windows}-{1..2}"))
# ('artifact-linux-1', 'artifact-linux-2', 'artifact-windows-1', 'artifact-windows-2')

literal = escape_glob("literal*[x]")
print(literal)
# literal\*\[x\]

inside = match_within_root(
    "/srv/site",
    "assets/**/*.png",
    ["assets/a.png", "../outside.png", "/srv/site/assets/icons/b.png"],
)
print(inside)
# ('assets/a.png', 'assets/icons/b.png')
```

## Public API

### Matching

- `compile_glob(pattern, policy=None, preset=None, **overrides)` returns a reusable `CompiledGlob`.
- `match_glob(pattern, path, ...)` compiles once and returns a boolean.
- `filter_paths(pattern, paths, ...)` returns a tuple of accepted paths.
- `filter_paths_detailed(pattern, paths, ...)` also returns per-path rejection findings and statistics.
- `CompiledGlob.match(path)` reuses one compiled automaton.
- `CompiledGlob.states`, `segments`, and `pattern_bytes` expose resource metadata.

Matching is exact and case-sensitive. `*` and `?` do not cross path separators. A complete `**` segment crosses directories and can represent zero directory segments, so `a/**/b` matches both `a/b` and `a/x/y/b`. Character classes support literals, ranges, negation with `!` or `^`, and backslash escapes.

When `windows_separators` is true, unescaped backslashes in patterns act as separators and candidate backslashes can satisfy forward-slash separators. Wildcards never match either separator form in that mode.

Hostile candidate structure is fail-closed. Under the strict policy, a candidate containing direct or repeatedly percent-encoded traversal, an absolute root, a drive prefix, a UNC prefix, tilde syntax, a Windows trailing dot or space alias, NUL, control characters, Unicode format characters, or Unicode line separators is rejected. Dotfile segments and configured deny-pattern locations are never selected when `allow_dotfiles` is false or when a deny pattern matches them. Built-in deny patterns are depth-independent and are compared case-insensitively after bounded percent-decoding so nested or encoded `.env`, `.git`, `.ssh`, `.aws`, key, certificate, and `secrets` locations cannot slip through spelling variants.

### Security audit

- `audit_glob(pattern, ...)` returns an immutable `GlobAuditReport`.
- `validate_glob(pattern, ...)` returns validated pattern text or raises the first blocking `GlobCageError`.
- `is_safe_glob(pattern, ...)` returns a boolean.

Audit findings carry stable `PYGLOBCAGE_*` codes, severity, optional offsets, and immutable detail mappings. `max_findings=0` is supported and fails closed on the first finding.

The auditor detects direct, encoded, and obfuscated traversal, absolute roots, drive-letter paths, UNC and device paths, tilde syntax, Windows trailing dot and space aliases, NUL bytes including percent-decoded NUL bytes, control characters, Unicode format characters including bidi controls, Unicode line separators, broad wildcard scopes, explicit dotfile access, credential-shaped exposure, malformed glob syntax, resource-limit violations, malformed braces, nested brace bombs, Cartesian expansion bombs, and oversized numeric or alpha ranges.

### Brace expansion

`expand_braces(pattern, ...)` supports:

- alternation such as `{linux,windows}`
- nesting such as `a{b,c{d,e}}f`
- numeric ranges such as `{1..10}` and `{01..10..2}`
- descending ranges such as `{10..1..2}`
- ASCII alpha ranges such as `{a..z}` and `{z..a..2}`

Expansion count and an output byte upper bound are computed before output generation. `{a,b}{c,d}...` products abort as soon as the configured multiplicative count is exceeded. Large ranges abort at `max_range_span`. Unmatched, empty, or malformed brace groups raise typed errors rather than silently changing meaning.

Backslash escape pairs are preserved in expansion output. That keeps escaped glob metacharacters escaped if the result is later compiled.

### Escaping

`escape_glob(literal)` escapes glob metacharacters in one literal path segment. It covers `*`, `?`, `[`, `]`, `{`, `}`, `(`, `)`, `!`, `@`, `+`, backslash, and context-sensitive characters including comma, pipe, caret, hyphen, and tilde. A forward slash cannot be represented inside one segment and is rejected.

### Root containment

`match_within_root(root_dir, pattern, candidate_paths, ...)` normalizes POSIX and Windows separators lexically, collapses `.` and `..`, joins relative candidates to the root, recognizes POSIX roots, drive roots, and UNC roots, and returns only matching root-relative paths. Candidates escaping the root are omitted. The root itself is not returned as a file match.

The default mode does not call filesystem APIs. It cannot detect symlink escapes in that mode. `use_filesystem=True` opts in to `os.path.realpath` resolution.

### Errors

`GlobCageError` exposes:

- `code`: stable machine-readable `PYGLOBCAGE_*` code
- `detail`: human-readable detail string
- `offset`: optional zero-based input offset

## Policies and presets

`GlobPolicy` is immutable, including against `object.__setattr__` field tampering and reinitialization. Policy collections are copied into immutable containers. Result objects and finding detail mappings are immutable in the same way.

| Preset | Intended use | Important behavior |
| --- | --- | --- |
| `STRICT_POLICY` | security gates and permission checks | no extglob, no dotfiles, sensitive-scope broad wildcard checks |
| `WORKSPACE_POLICY` | project file selection | bounded extglob without negation, no dotfiles, sensitive scope |
| `GITIGNORE_POLICY` | gitignore-like matching | dotfiles may match, sensitive broad-scope audit warnings off, extglob off |
| `SEARCH_POLICY` | interactive search tooling | bounded extglob including negation, larger work budgets |

Use `get_policy("workspace")` or `preset="workspace"`. Field-level overrides are validated:

```python
from pyglobcage import compile_glob

compiled = compile_glob(
    "build/**/*",
    preset="workspace",
    max_steps=100000,
    max_expansions=128,
)
```

Important limits include `max_pattern_bytes`, `max_path_bytes`, `max_input_bytes`, `max_segments`, `max_expansions`, `max_expansion_bytes`, `max_range_span`, `max_brace_depth`, `max_extglob_depth`, `max_extglob_alternatives`, `max_states`, `max_steps`, `max_findings`, and `max_paths`.

## Extglob syntax

When enabled, these operators are supported without backtracking:

- `?(a|b)`: zero or one alternative
- `*(a|b)`: zero or more repetitions
- `+(a|b)`: one or more repetitions
- `@(a|b)`: exactly one alternative
- `!(a|b)`: complement of the alternatives, when negation is enabled

Nesting depth and alternative count are bounded. Extglob alternatives are segment-local; unescaped or escaped path separators inside them are rejected so negation cannot silently cross a directory boundary. `STRICT_POLICY` disables extglob entirely. `WORKSPACE_POLICY` enables bounded extglob but disables negation. `SEARCH_POLICY` enables both.

## CLI

```bash
pyglobcage audit 'src/**/*.py' --policy workspace --json
pyglobcage match '*.py' 'main.py' --policy gitignore
pyglobcage expand 'artifact-{linux,windows}-{1..2}'
pyglobcage escape 'literal*[x]'
printf 'a.py\nb.txt\n' | pyglobcage filter '*.py' --policy gitignore
```

Commands are also available through `python -m pyglobcage`. Exit code 0 means safe, matched, or successful. Exit code 1 means unsafe, unmatched, or a typed security or resource failure. Exit code 2 means command-line usage failure.

The filter command reads stdin only up to `max_input_bytes`. It does not strip whitespace from candidate lines, so hostile whitespace cannot be hidden by normalization. Terminal output neutralizes ANSI controls, C0 and C1 controls, Unicode format characters, and Unicode line separators. JSON output is ASCII-escaped.

## Installation for development

```bash
python3 -m pip install -e .
PYTHONPATH=src python3 -m unittest discover -s tests
python3 -m build
python3 scripts/check_dist.py dist
```

## Threat-model boundaries

pyglobcage is a lexical security control. It does not replace operating-system permissions, container isolation, archive extraction isolation, or filesystem race protection. Lexical root containment cannot know whether a symlink will change after validation. Use `use_filesystem=True`, file descriptors, or operating-system sandboxing when time-of-check/time-of-use resistance is required.

Audit probes are conservative security heuristics for credential-shaped locations. They are not a proof that two arbitrary glob languages have no intersection. The deny-list enforcement used during matching is the authoritative runtime control.

## License

MIT. See `LICENSE`.
