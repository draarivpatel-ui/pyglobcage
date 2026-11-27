"""Command line interface for pyglobcage."""
from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from . import __version__
from ._input import neutralize_terminal
from .audit import audit_glob, escape_glob
from .braces import expand_braces
from .errors import GlobCageError
from .matcher import filter_paths_detailed, match_glob
from .policy import get_policy, normalize_policy


def _json_print(payload) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n")


def _print_error(error: GlobCageError) -> None:
    message = error.code + ": " + error.detail
    if error.offset is not None:
        message += " at offset " + str(error.offset)
    sys.stderr.write(neutralize_terminal(message) + "\n")


def _resolved_policy(args):
    try:
        return get_policy(args.policy)
    except GlobCageError:
        raise


def _read_stdin_lines(limit: int):
    raw = sys.stdin.buffer.read(limit + 1)
    if len(raw) > limit:
        raise GlobCageError("PYGLOBCAGE_MAX_INPUT_BYTES", "stdin exceeds max_input_bytes")
    try:
        text = raw.decode("utf-8", "strict")
    except UnicodeDecodeError as error:
        raise GlobCageError("PYGLOBCAGE_INVALID_UTF8", "stdin is not valid UTF-8", error.start) from error
    if text == "":
        return []
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pyglobcage",
        description="Audit, expand, escape, and match glob patterns without backtracking.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    subparsers = parser.add_subparsers(dest="command")

    def add_common(sub):
        sub.add_argument("--policy", default="strict", choices=("strict", "workspace", "gitignore", "search"))
        sub.add_argument("--json", action="store_true", help="write machine readable JSON")

    audit = subparsers.add_parser("audit", help="audit one glob pattern")
    audit.add_argument("pattern")
    add_common(audit)

    match = subparsers.add_parser("match", help="match one path against one glob")
    match.add_argument("pattern")
    match.add_argument("path")
    add_common(match)

    expand = subparsers.add_parser("expand", help="expand bounded brace syntax")
    expand.add_argument("pattern")
    add_common(expand)

    escape = subparsers.add_parser("escape", help="escape one literal path segment")
    escape.add_argument("literal")
    add_common(escape)

    filter_command = subparsers.add_parser("filter", help="filter paths or stdin lines")
    filter_command.add_argument("pattern")
    filter_command.add_argument("paths", nargs="*")
    add_common(filter_command)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        sys.stderr.write("usage error: a command is required\n")
        return 2
    try:
        policy = _resolved_policy(args)
        if args.command == "audit":
            report = audit_glob(args.pattern, policy=policy)
            if args.json:
                _json_print(report.to_dict())
            else:
                sys.stdout.write("safe=" + ("true" if report.safe else "false") + "\n")
                for finding in report.findings:
                    line = finding.code + "\t" + finding.severity + "\t" + finding.message
                    sys.stdout.write(neutralize_terminal(line) + "\n")
            return 0 if report.safe else 1

        if args.command == "match":
            matched = match_glob(args.pattern, args.path, policy=policy)
            if args.json:
                _json_print({"match": matched, "path": args.path, "pattern": args.pattern})
            else:
                sys.stdout.write("match=" + ("true" if matched else "false") + "\n")
            return 0 if matched else 1

        if args.command == "expand":
            values = expand_braces(args.pattern, policy=policy)
            if args.json:
                _json_print({"expansions": list(values), "count": len(values)})
            else:
                for value in values:
                    sys.stdout.write(neutralize_terminal(value) + "\n")
            return 0

        if args.command == "escape":
            escaped = escape_glob(args.literal, policy=policy)
            if args.json:
                _json_print({"escaped": escaped})
            else:
                sys.stdout.write(neutralize_terminal(escaped) + "\n")
            return 0

        if args.command == "filter":
            paths = list(args.paths)
            if not paths:
                paths = _read_stdin_lines(policy.max_input_bytes)
            result = filter_paths_detailed(args.pattern, paths, policy=policy)
            if args.json:
                _json_print(result.to_dict())
            else:
                for path in result.paths:
                    sys.stdout.write(neutralize_terminal(path) + "\n")
            return 0 if not result.findings else 1
    except GlobCageError as error:
        _print_error(error)
        return 1
    sys.stderr.write("usage error: unknown command\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
