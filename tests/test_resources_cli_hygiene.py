"""Resource limits, CLI behavior, terminal neutralization, packaging, and repository hygiene."""
from __future__ import annotations

import ast
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import ROOT, PyGlobCageTestCase, run_cli
from pyglobcage import GlobCageError, audit_glob, compile_glob, expand_braces, filter_paths_detailed, match_glob
from pyglobcage._input import neutralize_terminal


class ResourceLimitTests(PyGlobCageTestCase):
    def test_pattern_byte_limit(self):
        with self.assertRaises(GlobCageError) as caught:
            compile_glob("abcdef", max_pattern_bytes=3)
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_MAX_PATTERN_BYTES")

    def test_path_byte_limit(self):
        compiled = compile_glob("abcdef", max_path_bytes=3)
        with self.assertRaises(GlobCageError) as caught:
            compiled.match("abcdef")
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_MAX_PATH_BYTES")

    def test_segment_limit_pattern(self):
        with self.assertRaises(GlobCageError) as caught:
            compile_glob("/".join("abcd" for _ in range(10)), max_segments=5)
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_MAX_SEGMENTS")

    def test_segment_limit_path(self):
        compiled = compile_glob("**", preset="gitignore", max_segments=5)
        with self.assertRaises(GlobCageError) as caught:
            compiled.match("/".join("abcdef" for _ in range(10)))
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_MAX_SEGMENTS")

    def test_filter_input_byte_limit(self):
        with self.assertRaises(GlobCageError) as caught:
            filter_paths_detailed("*", ["abcd", "efgh"], preset="gitignore", max_input_bytes=5)
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_MAX_INPUT_BYTES")

    def test_filter_max_paths(self):
        with self.assertRaises(GlobCageError) as caught:
            filter_paths_detailed("*", ["a", "b"], preset="gitignore", max_paths=1)
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_MAX_PATHS")

    def test_filter_max_findings_zero_fail_closed(self):
        with self.assertRaises(GlobCageError) as caught:
            filter_paths_detailed("*", ["../x"], preset="gitignore", max_findings=0)
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_MAX_FINDINGS")

    def test_audit_max_findings_zero_valid_pattern_can_be_safe(self):
        report = audit_glob("src/*.py", max_findings=0)
        self.assertTrue(report.safe)

    def test_deep_extglob_is_bounded_not_recursive(self):
        pattern = "a"
        for _index in range(15):
            pattern = "@(" + pattern + "|b)"
        with self.assertRaises(GlobCageError) as caught:
            compile_glob(pattern, preset="search")
        self.assertIn(caught.exception.code, {"PYGLOBCAGE_MAX_EXTGLOB_DEPTH", "PYGLOBCAGE_MAX_STATES", "PYGLOBCAGE_MAX_STEPS"})

    def test_deep_brace_is_bounded_not_recursive(self):
        pattern = "a"
        for index in range(40):
            pattern = "{x" + str(index) + "," + pattern + "}"
        with self.assertRaises(GlobCageError) as caught:
            expand_braces(pattern)
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_MAX_BRACE_DEPTH")

    def test_compile_does_not_mutate_pattern_bytes_object(self):
        data = bytearray(b"*.py")
        before = bytes(data)
        compile_glob(data)
        self.assertEqual(bytes(data), before)

    def test_filter_does_not_mutate_caller_list(self):
        values = ["a.py", "b.txt"]
        before = list(values)
        filter_paths_detailed("*.py", values, preset="gitignore")
        self.assertEqual(values, before)


class CliTests(unittest.TestCase):
    def test_version(self):
        proc = run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, b"1.0.0\n")

    def test_no_command_is_usage_error(self):
        proc = run_cli()
        self.assertEqual(proc.returncode, 2)
        self.assertIn(b"usage error", proc.stderr)

    def test_unknown_command_is_usage_error(self):
        proc = run_cli("bogus")
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn(b"\x1b", proc.stderr)

    def test_audit_safe_json(self):
        proc = run_cli("audit", "src/*.py", "--json")
        self.assertEqual(proc.returncode, 0)
        payload = json.loads(proc.stdout.decode("ascii"))
        self.assertTrue(payload["safe"])

    def test_audit_unsafe_exit_one(self):
        proc = run_cli("audit", "../x")
        self.assertEqual(proc.returncode, 1)
        self.assertIn(b"safe=false", proc.stdout)
        self.assertIn(b"PYGLOBCAGE_TRAVERSAL", proc.stdout)

    def test_audit_unsafe_json_exit_one(self):
        proc = run_cli("audit", "../x", "--json")
        self.assertEqual(proc.returncode, 1)
        payload = json.loads(proc.stdout.decode("ascii"))
        self.assertFalse(payload["safe"])
        self.assertEqual(payload["findings"][0]["code"], "PYGLOBCAGE_TRAVERSAL")

    def test_match_true(self):
        proc = run_cli("match", "*.py", "x.py", "--policy", "gitignore")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, b"match=true\n")

    def test_match_false(self):
        proc = run_cli("match", "*.py", "x.txt", "--policy", "gitignore")
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(proc.stdout, b"match=false\n")

    def test_match_json_escapes_unicode(self):
        proc = run_cli("match", "*.py", "é.py", "--policy", "gitignore", "--json")
        self.assertEqual(proc.returncode, 0)
        self.assertNotIn("é".encode("utf-8"), proc.stdout)
        payload = json.loads(proc.stdout.decode("ascii"))
        self.assertTrue(payload["match"])

    def test_expand_output(self):
        proc = run_cli("expand", "x{1..3}")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, b"x1\nx2\nx3\n")

    def test_expand_json(self):
        proc = run_cli("expand", "x{a,b}", "--json")
        self.assertEqual(proc.returncode, 0)
        payload = json.loads(proc.stdout.decode("ascii"))
        self.assertEqual(payload["expansions"], ["xa", "xb"])
        self.assertEqual(payload["count"], 2)

    def test_expand_error_exit_one(self):
        proc = run_cli("expand", "{1..10000000}")
        self.assertEqual(proc.returncode, 1)
        self.assertIn(b"PYGLOBCAGE_MAX_RANGE_SPAN", proc.stderr)

    def test_escape_output(self):
        proc = run_cli("escape", "a*b")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, b"a\\*b\n")

    def test_escape_slash_error(self):
        proc = run_cli("escape", "a/b")
        self.assertEqual(proc.returncode, 1)
        self.assertIn(b"PYGLOBCAGE_INVALID_PATH", proc.stderr)

    def test_filter_stdin(self):
        proc = run_cli("filter", "*.py", "--policy", "gitignore", input_data=b"a.py\nb.txt\nc.py\n")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, b"a.py\nc.py\n")

    def test_filter_arguments(self):
        proc = run_cli("filter", "*.py", "a.py", "b.txt", "--policy", "gitignore")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, b"a.py\n")

    def test_filter_json(self):
        proc = run_cli("filter", "*.py", "--policy", "gitignore", "--json", input_data=b"a.py\n")
        self.assertEqual(proc.returncode, 0)
        payload = json.loads(proc.stdout.decode("ascii"))
        self.assertEqual(payload["paths"], ["a.py"])

    def test_filter_does_not_strip_hostile_whitespace(self):
        proc = run_cli("filter", "*.py", "--policy", "gitignore", input_data=b"a.py \n")
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(proc.stdout, b"")

    def test_filter_blank_line_is_rejection_not_invisible_success(self):
        proc = run_cli("filter", "*", "--policy", "gitignore", input_data=b"\n")
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(proc.stdout, b"")

    def test_filter_traversal_line_exit_one(self):
        proc = run_cli("filter", "*", "--policy", "gitignore", input_data=b"../x\n")
        self.assertEqual(proc.returncode, 1)

    def test_control_input_never_reaches_stderr_raw(self):
        proc = run_cli("escape", "a\x1bb")
        self.assertEqual(proc.returncode, 1)
        self.assertNotIn(b"\x1b", proc.stderr)
        self.assertNotIn(b"\x1b", proc.stdout)

    def test_stderr_is_single_terminal_line_for_control_error(self):
        proc = run_cli("escape", "a\nb")
        self.assertEqual(proc.returncode, 1)
        self.assertLessEqual(len(proc.stderr.splitlines()), 1)


class TerminalNeutralizationTests(unittest.TestCase):
    def test_ansi_escape_is_neutralized(self):
        self.assertEqual(neutralize_terminal("a\x1bb"), "a\\x1bb")

    def test_c0_control_is_neutralized(self):
        self.assertEqual(neutralize_terminal("a\x01b"), "a\\x01b")

    def test_c1_control_is_neutralized(self):
        self.assertEqual(neutralize_terminal("a\x85b"), "a\\x85b")

    def test_nul_is_neutralized(self):
        self.assertEqual(neutralize_terminal("a\x00b"), "a\\x00b")

    def test_newline_tab_cr_are_named(self):
        self.assertEqual(neutralize_terminal("a\nb\tc\rd"), "a\\nb\\tc\\rd")

    def test_bidi_format_is_neutralized(self):
        self.assertEqual(neutralize_terminal("a\u202eb"), "a\\u202eb")

    def test_line_separator_is_neutralized(self):
        self.assertEqual(neutralize_terminal("a\u2028b"), "a\\u2028b")
        self.assertEqual(neutralize_terminal("a\u2029b"), "a\\u2029b")

    def test_printable_unicode_is_preserved(self):
        self.assertEqual(neutralize_terminal("café"), "café")


class RepositoryHygieneTests(unittest.TestCase):
    def repo_files(self):
        try:
            output = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT, stderr=subprocess.DEVNULL)
            names = [item.decode("utf-8") for item in output.split(b"\0") if item]
            if names:
                return sorted(os.path.join(ROOT, name) for name in names)
        except Exception:
            pass
        output = []
        for base, dirs, files in os.walk(ROOT):
            dirs[:] = [name for name in dirs if name not in {".git", "__pycache__", "build", "dist"} and not name.endswith(".egg-info")]
            for name in files:
                if name == ".DS_Store" or name.endswith((".pyc", ".pyo")):
                    continue
                output.append(os.path.join(base, name))
        return sorted(output)

    def test_no_em_or_en_dash_bytes(self):
        forbidden = [b"\xe2\x80\x94", b"\xe2\x80\x93"]
        offenders = []
        for path in self.repo_files():
            with open(path, "rb") as handle:
                data = handle.read()
            if any(marker in data for marker in forbidden):
                offenders.append(os.path.relpath(path, ROOT))
        self.assertEqual(offenders, [])

    def test_no_local_user_paths(self):
        posix_home = ("/" + "Users" + "/").encode("ascii")
        windows_home = ("\\" + "Users" + "\\").encode("ascii")
        offenders = []
        for path in self.repo_files():
            with open(path, "rb") as handle:
                data = handle.read()
            if posix_home in data or windows_home in data:
                offenders.append(os.path.relpath(path, ROOT))
        self.assertEqual(offenders, [])

    def test_no_personal_mailbox_fragments(self):
        forbidden = [
            ("someone" + "@").encode("ascii"),
            ("handle-redacted286" + "@").encode("ascii"),
        ]
        offenders = []
        for path in self.repo_files():
            with open(path, "rb") as handle:
                data = handle.read()
            if any(marker in data for marker in forbidden):
                offenders.append(os.path.relpath(path, ROOT))
        self.assertEqual(offenders, [])

    def test_no_coauthored_trailer_in_repository_files(self):
        marker = ("Co-Authored" + "-By:").encode("ascii")
        offenders = []
        for path in self.repo_files():
            with open(path, "rb") as handle:
                if marker in handle.read():
                    offenders.append(os.path.relpath(path, ROOT))
        self.assertEqual(offenders, [])

    def test_package_does_not_import_re_or_fnmatch(self):
        src = os.path.join(ROOT, "src", "pyglobcage")
        offenders = []
        for name in sorted(os.listdir(src)):
            if not name.endswith(".py"):
                continue
            path = os.path.join(src, name)
            with open(path, "r", encoding="utf-8") as handle:
                tree = ast.parse(handle.read(), filename=path)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    names = [node.module or ""]
                else:
                    continue
                if any(name == "re" or name.startswith("re.") or name == "fnmatch" or name.startswith("fnmatch.") for name in names):
                    offenders.append(name)
        self.assertEqual(offenders, [])

    def test_pyproject_has_zero_runtime_dependencies(self):
        with open(os.path.join(ROOT, "pyproject.toml"), "r", encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn("dependencies = []", text)
        self.assertIn('pyglobcage = "pyglobcage.cli:main"', text)
        self.assertIn('requires-python = ">=3.9"', text)

    def test_py_typed_exists(self):
        self.assertTrue(os.path.exists(os.path.join(ROOT, "src", "pyglobcage", "py.typed")))

    def test_publish_workflow_is_release_only_and_oidc_hardened(self):
        with open(os.path.join(ROOT, ".github", "workflows", "publish.yml"), "r", encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn("release:", text)
        self.assertIn("types: [published]", text)
        self.assertIn("id-token: write", text)
        self.assertIn("environment:", text)
        self.assertIn("name: pypi", text)
        self.assertNotIn("workflow_dispatch", text)

    def test_ci_workflow_uses_five_python_versions(self):
        with open(os.path.join(ROOT, ".github", "workflows", "ci.yml"), "r", encoding="utf-8") as handle:
            text = handle.read()
        for version in ("3.9", "3.10", "3.11", "3.12", "3.13"):
            self.assertIn('"' + version + '"', text)
        self.assertIn("ubuntu-24.04", text)

    def test_required_project_files_exist(self):
        for relative in (
            "README.md", "CONTRIBUTING.md", "SECURITY.md", "CHANGELOG.md", "LICENSE",
            "scripts/check_dist.py", "examples/basic_usage.py", "examples/ci_artifact_filter.py",
            "examples/agent_file_permissions.py",
        ):
            self.assertTrue(os.path.exists(os.path.join(ROOT, relative)), relative)


if __name__ == "__main__":
    unittest.main()
