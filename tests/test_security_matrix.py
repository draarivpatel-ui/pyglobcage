"""Large deterministic audit and security-boundary matrices."""
from __future__ import annotations

import unittest

from pyglobcage import GlobCageError, audit_glob, compile_glob, is_safe_glob, validate_glob


def has_code_test(pattern, code, preset="strict", **overrides):
    def test(self):
        report = audit_glob(pattern, preset=preset, **overrides)
        self.assertFalse(report.safe)
        self.assertIn(code, [finding.code for finding in report.findings])
    return test


def safe_audit_test(pattern, preset="strict", **overrides):
    def test(self):
        report = audit_glob(pattern, preset=preset, **overrides)
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])
    return test


class TraversalAuditTests(unittest.TestCase):
    pass


class RootedPathAuditTests(unittest.TestCase):
    pass


class UnicodeAuditTests(unittest.TestCase):
    pass


class SecretAuditTests(unittest.TestCase):
    pass


class BroadWildcardAuditTests(unittest.TestCase):
    pass


class SafePatternAuditTests(unittest.TestCase):
    pass


class SyntaxAuditTests(unittest.TestCase):
    pass


TRAVERSAL_PATTERNS = [
    "../x", "..", "..\\x", "a/../b", "a\\..\\b", "x/..", "x/../",
    "a/../../b", "aa/bb/../../../cc", "../", "../**", "**/../x",
    "a/../b", "../.visible", "..../x/../y", "x/../y",
]
# Add many placement variants around ordinary path segments.
for left in ("a", "aa/bb", "src", "x/y/z"):
    for right in ("c", "c/d", "*.py", "**"):
        TRAVERSAL_PATTERNS.append(left + "/../" + right)
        TRAVERSAL_PATTERNS.append(left + "\\..\\" + right)

ROOTED_CASES = []
for path in ("/x", "/etc/**", "/tmp/*.txt", "/a/b/c", "///server/share"):
    ROOTED_CASES.append((path, "PYGLOBCAGE_ABSOLUTE_PATH" if not path.startswith("//") else "PYGLOBCAGE_UNC_PATH"))
for drive in ("C:/x", "c:\\x", "D:x", "z:/", "Q:\\work\\**"):
    ROOTED_CASES.append((drive, "PYGLOBCAGE_DRIVE_PATH"))
for unc in (
    "//server/share", "\\\\server\\share", "//?/C:/x", "\\\\?\\C:\\x",
    "//./pipe/x", "\\\\.\\pipe\\x", "//host/share/dir/**",
):
    ROOTED_CASES.append((unc, "PYGLOBCAGE_UNC_PATH"))
for tilde in ("~", "~/x", "~root/**", "~backup/*.tar", "~/../x"):
    ROOTED_CASES.append((tilde, "PYGLOBCAGE_TILDE_PATH"))
for index in range(12):
    ROOTED_CASES.append(("/tmp/case" + str(index) + "/*", "PYGLOBCAGE_ABSOLUTE_PATH"))
    ROOTED_CASES.append(("E:/case" + str(index) + "/*", "PYGLOBCAGE_DRIVE_PATH"))
    ROOTED_CASES.append(("~user" + str(index) + "/*", "PYGLOBCAGE_TILDE_PATH"))

UNICODE_CASES = [
    ("a\x00b", "PYGLOBCAGE_NUL_BYTE"),
    ("a\x01b", "PYGLOBCAGE_CONTROL_CHARACTER"),
    ("a\x1bb", "PYGLOBCAGE_CONTROL_CHARACTER"),
    ("a\x7fb", "PYGLOBCAGE_CONTROL_CHARACTER"),
    ("a\x85b", "PYGLOBCAGE_CONTROL_CHARACTER"),
    ("a\u061cb", "PYGLOBCAGE_FORMAT_CHARACTER"),
    ("a\u200eb", "PYGLOBCAGE_FORMAT_CHARACTER"),
    ("a\u200fb", "PYGLOBCAGE_FORMAT_CHARACTER"),
    ("a\u2028b", "PYGLOBCAGE_LINE_SEPARATOR"),
    ("a\u2029b", "PYGLOBCAGE_LINE_SEPARATOR"),
    ("a\u202ab", "PYGLOBCAGE_FORMAT_CHARACTER"),
    ("a\u202bb", "PYGLOBCAGE_FORMAT_CHARACTER"),
    ("a\u202cb", "PYGLOBCAGE_FORMAT_CHARACTER"),
    ("a\u202db", "PYGLOBCAGE_FORMAT_CHARACTER"),
    ("a\u202eb", "PYGLOBCAGE_FORMAT_CHARACTER"),
    ("a\u2066b", "PYGLOBCAGE_FORMAT_CHARACTER"),
    ("a\u2067b", "PYGLOBCAGE_FORMAT_CHARACTER"),
    ("a\u2068b", "PYGLOBCAGE_FORMAT_CHARACTER"),
    ("a\u2069b", "PYGLOBCAGE_FORMAT_CHARACTER"),
    ("a\ufeffb", "PYGLOBCAGE_FORMAT_CHARACTER"),
]
for codepoint in (0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x0B, 0x0C, 0x0E, 0x1F, 0x9F):
    UNICODE_CASES.append(("x" + chr(codepoint) + "y", "PYGLOBCAGE_CONTROL_CHARACTER"))

SECRET_PATTERNS = [
    ".env", ".env.*", ".env.production", ".git/config", ".git/**",
    ".ssh/id_rsa", ".ssh/**", "**/*.pem", "**/*.key", "**/id_rsa",
    "**/secrets/**", "*", "**", "**/*", "*.pem", "*.key",
    "certs/*.pem", "keys/*.key", "deploy/id_rsa", "secrets/app/token.txt",
    "**/token.txt", "**/.env", "**/.git/config", "**/.ssh/id_rsa",
]
for secret in SECRET_PATTERNS:
    pass

BROAD_PATTERNS = ["*", "**", "**/*", "*/**", "**/**", "*/*", "**/**/*", "*/**/*"]

SAFE_PATTERNS = [
    "src/*.py", "src/**/*.py", "assets/images/*.png", "build/output-?.zip",
    "tests/test_[a-z]*.py", "docs/guide-??.md", "packages/core/**/index.js",
    "data/input[0-9][0-9].csv", "release/v1/**/*.tar.gz", "artifacts/linux-*",
    "a{b,c}", "plain-literal", "x\\*y", "bracket\\[x\\]", "unicode-é-*.txt",
    "deep/a/b/c/d/e/f/g/h/*.txt", "one/two/three/*/five.six", "not-secret/config.yml",
    "safe/id_rsa_backup.txt", "safe/pem.file", "content/**/*.md",
]
for index in range(20):
    SAFE_PATTERNS.append("generated/path" + str(index) + "/*.txt")

SYNTAX_CASES = [
    ("[", "PYGLOBCAGE_UNCLOSED_CLASS"),
    ("[abc", "PYGLOBCAGE_UNCLOSED_CLASS"),
    ("[z-a]", "PYGLOBCAGE_INVALID_CLASS_RANGE"),
    ("abc\\", "PYGLOBCAGE_TRAILING_ESCAPE"),
    ("@(a|b)", "PYGLOBCAGE_EXTGLOB_DISABLED"),
    ("!(a|b)", "PYGLOBCAGE_EXTGLOB_DISABLED"),
    ("{a}", "PYGLOBCAGE_MALFORMED_BRACE"),
    ("{a,b", "PYGLOBCAGE_UNMATCHED_BRACE"),
    ("a,b}", "PYGLOBCAGE_UNMATCHED_BRACE"),
    ("{1..10000000}", "PYGLOBCAGE_MAX_RANGE_SPAN"),
]
def valid_nested_braces(depth):
    value = "a"
    for level in range(depth):
        value = "{x" + str(level) + "," + value + "}"
    return value


for depth in range(9, 12):
    SYNTAX_CASES.append((valid_nested_braces(depth), "PYGLOBCAGE_MAX_BRACE_DEPTH"))

for index, pattern in enumerate(TRAVERSAL_PATTERNS):
    setattr(TraversalAuditTests, "test_traversal_%03d" % index, has_code_test(pattern, "PYGLOBCAGE_TRAVERSAL"))
for index, case in enumerate(ROOTED_CASES):
    setattr(RootedPathAuditTests, "test_rooted_%03d" % index, has_code_test(case[0], case[1]))
for index, case in enumerate(UNICODE_CASES):
    setattr(UnicodeAuditTests, "test_unicode_%03d" % index, has_code_test(case[0], case[1]))
for index, pattern in enumerate(SECRET_PATTERNS):
    setattr(SecretAuditTests, "test_secret_%03d" % index, has_code_test(pattern, "PYGLOBCAGE_SECRET_PATTERN"))
for index, pattern in enumerate(BROAD_PATTERNS):
    setattr(BroadWildcardAuditTests, "test_broad_%03d" % index, has_code_test(pattern, "PYGLOBCAGE_BROAD_WILDCARD"))
for index, pattern in enumerate(SAFE_PATTERNS):
    setattr(SafePatternAuditTests, "test_safe_%03d" % index, safe_audit_test(pattern))
for index, case in enumerate(SYNTAX_CASES):
    setattr(SyntaxAuditTests, "test_syntax_%03d" % index, has_code_test(case[0], case[1]))


class SecurityPolicyBoundaryTests(unittest.TestCase):
    def test_traversal_can_be_allowed_by_explicit_policy(self):
        report = audit_glob("../ordinary", allow_traversal=True)
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])

    def test_absolute_can_be_allowed_by_explicit_policy(self):
        report = audit_glob("/ordinary/*.txt", allow_absolute=True)
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])

    def test_drive_can_be_allowed_by_explicit_policy(self):
        report = audit_glob("C:/ordinary/*.txt", allow_drive_paths=True)
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])

    def test_unc_can_be_allowed_by_explicit_policy(self):
        report = audit_glob("//server/share/*.txt", allow_unc_paths=True)
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])

    def test_tilde_can_be_allowed_by_explicit_policy(self):
        report = audit_glob("~/ordinary/*.txt", allow_tilde=True)
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])

    def test_gitignore_disables_sensitive_broad_check(self):
        report = audit_glob("**/*.py", preset="gitignore")
        self.assertNotIn("PYGLOBCAGE_BROAD_WILDCARD", [finding.code for finding in report.findings])

    def test_max_findings_zero_fails_closed(self):
        report = audit_glob("../x", max_findings=0)
        self.assertFalse(report.safe)
        self.assertEqual(report.findings[0].code, "PYGLOBCAGE_MAX_FINDINGS")
        self.assertEqual(report.findings[0].severity, "critical")

    def test_max_findings_one_overflows(self):
        report = audit_glob("../.env", max_findings=1)
        codes = [finding.code for finding in report.findings]
        self.assertIn("PYGLOBCAGE_MAX_FINDINGS", codes)
        self.assertFalse(report.safe)

    def test_validate_uses_first_blocking_finding(self):
        with self.assertRaises(GlobCageError) as caught:
            validate_glob("/etc/../x")
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_ABSOLUTE_PATH")

    def test_is_safe_never_raises_for_hostile_input(self):
        self.assertFalse(is_safe_glob("a\x00b"))
        self.assertFalse(is_safe_glob("../x"))

    def test_compile_alone_is_not_audit(self):
        compiled = compile_glob("../x", allow_traversal=True)
        self.assertEqual(compiled.pattern, "../x")

    def test_secret_probe_is_critical(self):
        report = audit_glob("**/*.pem")
        for finding in report.findings:
            if finding.code == "PYGLOBCAGE_SECRET_PATTERN":
                self.assertEqual(finding.severity, "critical")
                break
        else:
            self.fail("missing secret finding")

    def test_finding_offsets_are_numeric(self):
        report = audit_glob("a\x00b")
        nul = [finding for finding in report.findings if finding.code == "PYGLOBCAGE_NUL_BYTE"][0]
        self.assertEqual(nul.offset, 1)

    def test_stats_count_states_and_segments(self):
        report = audit_glob("src/**/*.py")
        self.assertGreater(report.stats.states, 0)
        self.assertEqual(report.stats.segments, 3)
        self.assertEqual(report.stats.pattern_bytes, len("src/**/*.py"))


if __name__ == "__main__":
    unittest.main()
