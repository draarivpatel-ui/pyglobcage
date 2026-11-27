"""Core public API, immutability, typing, preset, and containment tests."""
from __future__ import annotations

import dataclasses
import unittest

from pyglobcage import (
    DEFAULT_POLICY,
    ERROR_CODES,
    GITIGNORE_POLICY,
    SEARCH_POLICY,
    STRICT_POLICY,
    WORKSPACE_POLICY,
    GlobCage,
    GlobCageError,
    GlobCageFinding,
    GlobPolicy,
    audit_glob,
    compile_glob,
    create_glob_cage,
    escape_glob,
    expand_braces,
    filter_paths,
    filter_paths_detailed,
    get_policy,
    is_safe_glob,
    match_glob,
    match_within_root,
    normalize_policy,
    validate_glob,
)
from pyglobcage import __version__


class PublicApiTests(unittest.TestCase):
    def test_version_is_stable(self):
        self.assertEqual(__version__, "1.0.0")

    def test_error_codes_are_stable_and_prefixed(self):
        for name, code in ERROR_CODES.items():
            self.assertTrue(code.startswith("PYGLOBCAGE_"), name)
            self.assertNotIn(" ", code)

    def test_error_shape(self):
        error = GlobCageError("PYGLOBCAGE_TEST", "detail", 7)
        self.assertEqual(error.code, "PYGLOBCAGE_TEST")
        self.assertEqual(error.detail, "detail")
        self.assertEqual(error.offset, 7)
        self.assertIn("offset 7", str(error))
        self.assertEqual(error.to_dict()["offset"], 7)

    def test_compile_and_match_boolean(self):
        compiled = compile_glob("src/*.py", preset="workspace")
        self.assertTrue(compiled.match("src/main.py"))
        self.assertFalse(compiled.match("src/main.txt"))
        self.assertFalse(compiled.match("other/main.py"))

    def test_compiled_metadata(self):
        compiled = compile_glob("src/**/*.py", preset="workspace")
        self.assertEqual(compiled.pattern, "src/**/*.py")
        self.assertGreater(compiled.states, 0)
        self.assertEqual(compiled.segments, 3)
        self.assertEqual(compiled.pattern_bytes, len("src/**/*.py"))

    def test_match_accepts_bytes_bytearray_and_memoryview(self):
        self.assertTrue(match_glob(b"*.py", b"main.py", preset="gitignore"))
        self.assertTrue(match_glob(bytearray(b"*.py"), bytearray(b"main.py"), preset="gitignore"))
        self.assertTrue(match_glob(memoryview(b"*.py"), memoryview(b"main.py"), preset="gitignore"))

    def test_invalid_input_type_is_typed_error(self):
        with self.assertRaises(GlobCageError) as caught:
            compile_glob(123)
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_INVALID_INPUT")

    def test_invalid_utf8_is_typed_error(self):
        with self.assertRaises(GlobCageError) as caught:
            compile_glob(b"\xff")
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_INVALID_UTF8")
        self.assertEqual(caught.exception.offset, 0)

    def test_pattern_length_bound_precopy(self):
        with self.assertRaises(GlobCageError) as caught:
            compile_glob(bytearray(b"abcdef"), max_pattern_bytes=3)
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_MAX_PATTERN_BYTES")

    def test_path_length_bound_precopy(self):
        compiled = compile_glob("abcdef", preset="gitignore", max_path_bytes=3)
        with self.assertRaises(GlobCageError) as caught:
            compiled.match(bytearray(b"abcdef"))
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_MAX_PATH_BYTES")

    def test_memoryview_rejected_after_limit_before_copy(self):
        data = memoryview(b"abcdef")
        with self.assertRaises(GlobCageError) as caught:
            match_glob("*", data, max_path_bytes=3)
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_MAX_PATH_BYTES")

    def test_released_memoryview_input(self):
        view = memoryview(b"abc")
        view.release()
        with self.assertRaises(GlobCageError) as caught:
            compile_glob(view)
        self.assertIn(caught.exception.code, {"PYGLOBCAGE_INPUT_RELEASED", "PYGLOBCAGE_INVALID_INPUT"})

    def test_validate_returns_pattern_text(self):
        self.assertEqual(validate_glob("src/*.py"), "src/*.py")

    def test_validate_raises_first_finding(self):
        with self.assertRaises(GlobCageError) as caught:
            validate_glob("../x")
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_TRAVERSAL")

    def test_is_safe_true_and_false(self):
        self.assertTrue(is_safe_glob("src/*.py"))
        self.assertFalse(is_safe_glob("../x"))

    def test_audit_report_shape(self):
        report = audit_glob("src/*.py")
        self.assertTrue(report.safe)
        payload = report.to_dict()
        self.assertTrue(payload["safe"])
        self.assertEqual(payload["findings"], [])
        self.assertIn("states", payload["stats"])

    def test_escape_round_trip_literal(self):
        literal = "literal*[x]{}(z)!@+|,^-~\\ end"
        escaped = escape_glob(literal)
        self.assertNotIn("literal*", escaped)
        self.assertTrue(match_glob(escaped, literal, preset="gitignore"))
        self.assertFalse(match_glob(escaped, "literalX[x]{}(z)!@+|,^-~\\ end", preset="gitignore"))

    def test_escape_rejects_forward_slash(self):
        with self.assertRaises(GlobCageError) as caught:
            escape_glob("a/b")
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_INVALID_PATH")

    def test_expand_braces_basic(self):
        self.assertEqual(expand_braces("x{a,b}y"), ("xay", "xby"))

    def test_filter_paths(self):
        self.assertEqual(
            filter_paths("*.py", ["a.py", "b.txt", "c.py"], preset="gitignore"),
            ("a.py", "c.py"),
        )

    def test_filter_paths_detailed_reports_hostile_candidate(self):
        result = filter_paths_detailed("*.py", ["a.py", "../evil.py"], preset="gitignore")
        self.assertEqual(result.paths, ("a.py",))
        self.assertEqual(result.findings[0].code, "PYGLOBCAGE_TRAVERSAL")
        self.assertEqual(result.stats.paths, 2)
        self.assertEqual(result.stats.matched, 1)

    def test_filter_never_selects_secret_even_when_pattern_matches(self):
        values = ["main.py", ".env", ".git/config", "keys/prod.pem", "deploy/id_rsa"]
        self.assertEqual(filter_paths("**", values, preset="gitignore"), ("main.py",))

    def test_match_rejects_hostile_candidate(self):
        with self.assertRaises(GlobCageError) as caught:
            match_glob("../x", "../x", preset="gitignore")
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_TRAVERSAL")

    def test_root_containment_relative_and_absolute(self):
        result = match_within_root(
            "/srv/root",
            "*.py",
            ["a.py", "sub/../b.py", "../escape.py", "/srv/root/c.py", "/etc/passwd"],
        )
        self.assertEqual(result, ("a.py", "b.py", "c.py"))

    def test_root_containment_windows_drive(self):
        result = match_within_root(
            "C:/work",
            "*.txt",
            ["a.txt", "C:/work/b.txt", "C:/evil/c.txt", "sub\\..\\d.txt"],
        )
        self.assertEqual(result, ("a.txt", "b.txt", "d.txt"))

    def test_root_containment_unc(self):
        result = match_within_root(
            "//server/share/root",
            "*.py",
            ["a.py", "//server/share/root/b.py", "//server/share/other/c.py"],
        )
        self.assertEqual(result, ("a.py", "b.py"))

    def test_root_rejects_relative_root(self):
        with self.assertRaises(GlobCageError) as caught:
            match_within_root("relative/root", "*", ["x"])
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_INVALID_ROOT")

    def test_policy_presets(self):
        self.assertIs(get_policy("strict"), STRICT_POLICY)
        self.assertIs(get_policy("workspace"), WORKSPACE_POLICY)
        self.assertIs(get_policy("gitignore"), GITIGNORE_POLICY)
        self.assertIs(get_policy("search"), SEARCH_POLICY)
        self.assertIs(DEFAULT_POLICY, STRICT_POLICY)

    def test_unknown_policy_preset(self):
        with self.assertRaises(GlobCageError):
            get_policy("missing")

    def test_policy_override(self):
        policy = normalize_policy(preset="workspace", max_steps=12345)
        self.assertEqual(policy.max_steps, 12345)
        self.assertTrue(policy.allow_extglob)

    def test_unknown_policy_override(self):
        with self.assertRaises(GlobCageError):
            normalize_policy(no_such_field=True)

    def test_policy_bool_validation(self):
        with self.assertRaises(GlobCageError) as caught:
            GlobPolicy(allow_dotfiles=1)
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_INVALID_POLICY")

    def test_policy_limit_validation(self):
        with self.assertRaises(GlobCageError):
            GlobPolicy(max_findings=-1)
        with self.assertRaises(GlobCageError):
            GlobPolicy(max_brace_depth=33)

    def test_negation_requires_extglob(self):
        with self.assertRaises(GlobCageError):
            GlobPolicy(allow_extglob=False, allow_extglob_negation=True)

    def test_facade(self):
        cage = GlobCage(preset="gitignore")
        self.assertTrue(cage.match("*.py", "x.py"))
        self.assertEqual(cage.filter("*.py", ["x.py", "x.txt"]), ("x.py",))
        self.assertEqual(cage.expand("x{1..2}"), ("x1", "x2"))
        self.assertTrue(cage.is_safe("*.py"))
        created = create_glob_cage(preset="gitignore")
        self.assertIsInstance(created, GlobCage)


class ImmutabilityTests(unittest.TestCase):
    def objects(self):
        report = audit_glob("../x")
        finding = GlobCageFinding("X", "message", details={"nested": {"items": [1, 2]}})
        detailed = filter_paths_detailed("*.py", ["a.py"], preset="gitignore")
        return report, report.stats, finding, detailed, GlobPolicy()

    def test_normal_assignment_fails(self):
        report, stats, finding, detailed, policy = self.objects()
        for obj, name in (
            (report, "safe"),
            (stats, "states"),
            (finding, "code"),
            (detailed, "paths"),
            (policy, "max_steps"),
        ):
            with self.assertRaises(dataclasses.FrozenInstanceError):
                setattr(obj, name, None)

    def test_object_setattr_fails(self):
        report, stats, finding, detailed, policy = self.objects()
        for obj, name in (
            (report, "safe"),
            (stats, "states"),
            (finding, "code"),
            (detailed, "paths"),
            (policy, "max_steps"),
        ):
            with self.assertRaises(dataclasses.FrozenInstanceError):
                object.__setattr__(obj, name, None)

    def test_reinitialization_fails(self):
        report, stats, finding, detailed, policy = self.objects()
        with self.assertRaises(dataclasses.FrozenInstanceError):
            report.__init__(True)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            policy.__init__()

    def test_finding_details_are_deeply_immutable(self):
        finding = GlobCageFinding("X", "message", details={"nested": {"items": [1, 2]}})
        with self.assertRaises(TypeError):
            finding.details["nested"] = {}
        self.assertIsInstance(finding.details["nested"]["items"], tuple)
        with self.assertRaises(AttributeError):
            finding.details["nested"]["items"].append(3)

    def test_result_tuples_are_immutable(self):
        detailed = filter_paths_detailed("*.py", ["a.py"], preset="gitignore")
        self.assertIsInstance(detailed.paths, tuple)
        self.assertIsInstance(detailed.findings, tuple)
        with self.assertRaises(AttributeError):
            detailed.paths.append("x")

    def test_policy_deny_tuple_immutable_and_copied(self):
        source = [".env"]
        policy = GlobPolicy(deny_patterns=source)
        source.append("changed")
        self.assertEqual(policy.deny_patterns, (".env",))
        with self.assertRaises(AttributeError):
            policy.deny_patterns.append("x")

    def test_extra_attribute_does_not_change_field(self):
        report = audit_glob("src/*.py")
        object.__setattr__(report, "shadow", "value")
        self.assertTrue(report.safe)
        self.assertTrue(report.to_dict()["safe"])


class ExtglobApiTests(unittest.TestCase):
    def test_strict_disables_extglob(self):
        with self.assertRaises(GlobCageError) as caught:
            compile_glob("@(a|b)")
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_EXTGLOB_DISABLED")

    def test_workspace_disables_negation(self):
        with self.assertRaises(GlobCageError) as caught:
            compile_glob("!(a|b)", preset="workspace")
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_EXTGLOB_NEGATION_DISABLED")

    def test_search_negation(self):
        self.assertTrue(match_glob("!(foo|bar).txt", "baz.txt", preset="search"))
        self.assertFalse(match_glob("!(foo|bar).txt", "foo.txt", preset="search"))

    def test_extglob_repetition(self):
        self.assertTrue(match_glob("+(ab|cd).txt", "abcdab.txt", preset="search"))
        self.assertFalse(match_glob("+(ab|cd).txt", "abx.txt", preset="search"))

    def test_extglob_alternative_bound(self):
        with self.assertRaises(GlobCageError) as caught:
            compile_glob("@(a|b|c)", preset="search", max_extglob_alternatives=2)
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_MAX_EXTGLOB_ALTERNATIVES")

    def test_extglob_depth_bound(self):
        with self.assertRaises(GlobCageError) as caught:
            compile_glob("@(a|@(b|c))", preset="search", max_extglob_depth=1)
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_MAX_EXTGLOB_DEPTH")

    def test_extglob_separator_is_rejected(self):
        with self.assertRaises(GlobCageError) as caught:
            compile_glob("@(a/b|c)", preset="search")
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_MALFORMED_EXTGLOB")

    def test_extglob_negation_does_not_cross_separator(self):
        self.assertFalse(match_glob("!(a)", "x/y", preset="search"))
        self.assertTrue(match_glob("!(a)/y", "x/y", preset="search"))


if __name__ == "__main__":
    unittest.main()
