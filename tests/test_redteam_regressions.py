"""Regression tests for adversarial red-team findings."""
from __future__ import annotations

import array
import unittest

from pyglobcage import (
    GlobCageError,
    GlobCageFinding,
    audit_glob,
    compile_glob,
    escape_glob,
    match_glob,
    match_within_root,
)


def codes(report):
    return [finding.code for finding in report.findings]


class NestedSecretDenyRegressionTests(unittest.TestCase):
    def test_nested_default_secret_paths_are_denied(self):
        compiled = compile_glob("project/**", preset="gitignore")
        for path in (
            ".env",
            "project/.env",
            "project/.env.production",
            "project/.git/config",
            "project/.ssh/id_rsa",
            "project/server.pem",
            "project/server.key",
            "project/id_rsa",
            "project/id_ed25519",
            "project/.aws/credentials",
            "project/server.p12",
            "project/server.pfx",
            "project/secrets/token.txt",
        ):
            with self.subTest(path=path):
                self.assertFalse(compiled.match(path))

    def test_case_variant_secret_paths_are_denied(self):
        compiled = compile_glob("project/**", preset="gitignore")
        for path in ("PROJECT/.ENV", "project/.Git/config", "project/.SSH/ID_RSA", "project/SERVER.PEM"):
            with self.subTest(path=path):
                self.assertFalse(compiled.match(path))

    def test_nested_secret_patterns_are_critical_in_gitignore_audit(self):
        for pattern in ("project/.env", "project/.git/config", "project/.ssh/id_rsa", "project/**"):
            with self.subTest(pattern=pattern):
                report = audit_glob(pattern, preset="gitignore")
                self.assertFalse(report.safe)
                self.assertIn("PYGLOBCAGE_SECRET_PATTERN", codes(report))
                self.assertIn("critical", [finding.severity for finding in report.findings])

    def test_windows_trailing_alias_cannot_hide_key_file(self):
        compiled = compile_glob("project/**", preset="gitignore")
        for path in ("project/server.pem.", "project/server.pem ", "project/.env."):
            with self.subTest(path=path):
                with self.assertRaises(GlobCageError) as caught:
                    compiled.match(path)
                self.assertEqual(caught.exception.code, "PYGLOBCAGE_TRAILING_DOT_SPACE")


class EncodedStructureRegressionTests(unittest.TestCase):
    def test_encoded_traversal_is_rejected_in_pattern_and_candidate(self):
        for pattern in ("%2e%2e/x", "x/%252e%252e/y", "%2525252e%2525252e/x", "x%2f..%2fsecret"):
            with self.subTest(pattern=pattern):
                report = audit_glob(pattern)
                self.assertFalse(report.safe)
                self.assertIn("PYGLOBCAGE_ENCODED_TRAVERSAL", codes(report))
        with self.assertRaises(GlobCageError) as caught:
            match_glob("**", "%2e%2e/x", preset="gitignore")
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_ENCODED_TRAVERSAL")

    def test_encoded_root_drive_unc_and_tilde_are_rejected(self):
        cases = (
            ("%2fetc/x", "PYGLOBCAGE_ABSOLUTE_PATH"),
            ("%43%3a/x", "PYGLOBCAGE_DRIVE_PATH"),
            ("%5c%5cserver%5cshare", "PYGLOBCAGE_UNC_PATH"),
            ("%7e/x", "PYGLOBCAGE_TILDE_PATH"),
        )
        for pattern, code in cases:
            with self.subTest(pattern=pattern):
                self.assertIn(code, codes(audit_glob(pattern)))

    def test_encoded_secret_and_dotfile_do_not_bypass_policy(self):
        self.assertFalse(match_glob("**", "%2eenv", preset="gitignore"))
        self.assertFalse(match_glob("**", "x/%2eenv", preset="gitignore"))
        self.assertFalse(match_glob("**", "%2econfig", preset="strict"))
        report = audit_glob("%2eenv", preset="gitignore")
        self.assertIn("PYGLOBCAGE_SECRET_PATTERN", codes(report))

    def test_encoded_nul_is_rejected_after_decode(self):
        with self.assertRaises(GlobCageError) as caught:
            match_glob("**", "%00x", preset="gitignore")
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_NUL_BYTE")


class BraceSmugglingRegressionTests(unittest.TestCase):
    def test_dangerous_brace_alternatives_are_audited(self):
        cases = (
            ("{.,..}/secret", "PYGLOBCAGE_TRAVERSAL"),
            ("{a,..}/../etc/passwd", "PYGLOBCAGE_TRAVERSAL"),
            ("{.env,safe.txt}", "PYGLOBCAGE_SECRET_PATTERN"),
            ("{/etc,src}/passwd", "PYGLOBCAGE_ABSOLUTE_PATH"),
            ("{C:,src}/Windows", "PYGLOBCAGE_DRIVE_PATH"),
            ("{~,x}/home", "PYGLOBCAGE_TILDE_PATH"),
            ("{.config,safe.txt}", "PYGLOBCAGE_DOTFILE"),
            ("{*,x}", "PYGLOBCAGE_BROAD_WILDCARD"),
            ("{**/*,x}", "PYGLOBCAGE_BROAD_WILDCARD"),
        )
        for pattern, code in cases:
            with self.subTest(pattern=pattern):
                report = audit_glob(pattern)
                self.assertFalse(report.safe)
                self.assertIn(code, codes(report))

    def test_nested_brace_smuggling_is_audited(self):
        report = audit_glob("x/{safe,{also-safe,{..,oops}}}/tail")
        self.assertFalse(report.safe)
        self.assertIn("PYGLOBCAGE_TRAVERSAL", codes(report))

    def test_escaped_braces_remain_inert_and_safe(self):
        report = audit_glob("\\{safe,literal\\}")
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])


class ObfuscatedTraversalRegressionTests(unittest.TestCase):
    def test_character_class_parent_segment_is_flagged(self):
        for pattern in ("[.][.]", "a/[.][.]/b"):
            with self.subTest(pattern=pattern):
                report = audit_glob(pattern)
                self.assertFalse(report.safe)
                self.assertIn("PYGLOBCAGE_TRAVERSAL", codes(report))

    def test_extglob_parent_alternative_is_flagged_when_extglob_enabled(self):
        for pattern in ("@(a|..)", "?(..)", "@(..|x)", "*(..)", "+(..)"):
            with self.subTest(pattern=pattern):
                report = audit_glob(pattern, allow_extglob=True)
                self.assertFalse(report.safe)
                self.assertIn("PYGLOBCAGE_TRAVERSAL", codes(report))

    def test_broad_question_globs_are_not_exact_parent_literals(self):
        report = audit_glob("??", preset="gitignore")
        self.assertNotIn("PYGLOBCAGE_TRAVERSAL", codes(report))


class InputAndImmutabilityRegressionTests(unittest.TestCase):
    def test_noncontiguous_memoryview_rejected_before_copy(self):
        backing = bytearray(b"abc")
        with self.assertRaises(GlobCageError) as caught:
            match_glob("abc", memoryview(backing)[::2], preset="gitignore")
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_INVALID_INPUT")

    def test_nonbyte_memoryview_format_rejected_before_decode(self):
        view = memoryview(array.array("H", [0x0061, 0x0062]))
        with self.assertRaises(GlobCageError) as caught:
            match_glob("ab", view, preset="gitignore")
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_INVALID_INPUT")

    def test_released_memoryview_is_typed_error(self):
        backing = bytearray(b"abc")
        view = memoryview(backing)
        view.release()
        with self.assertRaises(GlobCageError) as caught:
            match_glob("abc", view, preset="gitignore")
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_INPUT_RELEASED")

    def test_deeply_nested_details_are_frozen(self):
        source = []
        cursor = source
        for _ in range(40):
            child = []
            cursor.append(child)
            cursor = child
        cursor.append("end")
        finding = GlobCageFinding("X", "message", details={"nested": source})
        value = finding.details["nested"]
        depth = 0
        while isinstance(value, tuple) and value:
            value = value[0]
            depth += 1
        self.assertEqual(value, "end")
        self.assertGreaterEqual(depth, 40)
        source[0].append("caller mutation")
        self.assertNotIn("caller mutation", repr(finding.details["nested"]))

    def test_recursive_and_opaque_details_are_rejected(self):
        recursive = []
        recursive.append(recursive)
        with self.assertRaises(ValueError):
            GlobCageFinding("X", "message", details={"recursive": recursive})
        with self.assertRaises(TypeError):
            GlobCageFinding("X", "message", details={"opaque": object()})


class AuditPrecisionRegressionTests(unittest.TestCase):
    def test_escaped_leading_metacharacter_is_not_absolute_or_broad(self):
        for literal in ("*", "?", "[", "{"):
            with self.subTest(literal=literal):
                escaped = escape_glob(literal)
                report = audit_glob(escaped)
                self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])
                self.assertTrue(match_glob(escaped, literal, preset="gitignore"))
        escaped_tilde = escape_glob("~")
        self.assertTrue(audit_glob(escaped_tilde).safe)
        self.assertTrue(match_glob(escaped_tilde, "~", preset="gitignore", allow_tilde=True))

    def test_escaped_metacharacter_never_matches_different_literal(self):
        literal = "pre*[x]{a,b}(z)!@+|,^-~\\post"
        escaped = escape_glob(literal)
        self.assertTrue(match_glob(escaped, literal, preset="gitignore"))
        self.assertFalse(match_glob(escaped, literal.replace("pre", "x", 1), preset="gitignore"))

    def test_root_prefix_collision_remains_segment_bounded(self):
        matched = match_within_root(
            "/app/src",
            "**/*.py",
            ["ok.py", "/app/src-secret/evil.py", "/app/src/inside.py"],
            preset="gitignore",
        )
        self.assertIn("ok.py", matched)
        self.assertIn("inside.py", matched)
        self.assertNotIn("/app/src-secret/evil.py", matched)
        self.assertNotIn("evil.py", matched)


if __name__ == "__main__":
    unittest.main()
