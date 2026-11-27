"""Large deterministic matcher matrices and polynomial-time ReDoS immunity proofs."""
from __future__ import annotations

import time
import unittest

from pyglobcage import GlobCageError, compile_glob, match_glob


def matrix_test(pattern, path, expected, preset="gitignore"):
    def test(self):
        self.assertIs(match_glob(pattern, path, preset=preset), expected)
    return test


class LiteralMatrixTests(unittest.TestCase):
    pass


class StarMatrixTests(unittest.TestCase):
    pass


class QuestionMatrixTests(unittest.TestCase):
    pass


class ClassMatrixTests(unittest.TestCase):
    pass


class GlobstarMatrixTests(unittest.TestCase):
    pass


class WindowsSeparatorMatrixTests(unittest.TestCase):
    pass


class ExtglobMatrixTests(unittest.TestCase):
    pass


class EscapeMatrixTests(unittest.TestCase):
    pass


LITERAL_CASES = [
    ("abc", "abc", True), ("abc", "abd", False), ("abc", "ab", False),
    ("abc", "abcd", False), ("a/b/c", "a/b/c", True), ("a/b/c", "a/c", False),
    ("a/b/c", "x/a/b/c", False), ("readme.txt", "readme.txt", True),
    ("readme.txt", "README.TXT", False), ("file name", "file name", True),
    ("file name", "file  name", False), ("unicode-é", "unicode-é", True),
    ("unicode-é", "unicode-e", False), ("dot.end", "dot.end", True),
    ("dot.end", "dotxend", False), ("a//b", "a//b", True),
    ("a//b", "a/b", False), ("trailing/", "trailing/", True),
    ("trailing/", "trailing", False), ("-", "-", True),
    ("--", "--", True), ("...", "...", True), ("x~literal", "x~literal", True),
    ("plus+at@", "plus+at@", True), ("paren()", "paren()", True),
]

STAR_CASES = [
    ("*", "a", True), ("*", "abc", True), ("*", "a/b", False),
    ("*", ".hidden", True), ("*.py", "x.py", True), ("*.py", "x.pyc", False),
    ("*.py", "x/y.py", False), ("a*", "a", True), ("a*", "abc", True),
    ("a*", "ba", False), ("*a", "a", True), ("*a", "ba", True),
    ("*a", "ab", False), ("a*b", "ab", True), ("a*b", "acb", True),
    ("a*b", "acbd", False), ("a*b", "a/cb", False), ("*.*", "x.y", True),
    ("*.*", "x", False), ("*.*", "x/y.z", False), ("a*c*e", "abcde", True),
    ("a*c*e", "ace", True), ("a*c*e", "abce", True), ("a*c*e", "abcde/x", False),
    ("*/x", "a/x", True), ("*/x", "a/b/x", False), ("x/*", "x/a", True),
    ("x/*", "x/a/b", False), ("x/*/z", "x/y/z", True), ("x/*/z", "x/y/q/z", False),
    ("**x", "axx", True), ("**x", "ax", True), ("x**", "xaa", True),
    ("x**", "x", True), ("a**b", "axxb", True), ("a**b", "ab", True),
    ("*a*b*", "xxaybzz", True), ("*a*b*", "xab", True), ("*a*b*", "bac", False),
    ("*.tar.gz", "a.tar.gz", True), ("*.tar.gz", "a.gz", False),
    ("*-*", "a-b", True), ("*-*", "ab", False), ("pre*post", "prepost", True),
    ("pre*post", "preXpost", True), ("pre*post", "preX/post", False),
    ("*", "é Unicode", True), ("é*", "éclair", True), ("*é", "café", True),
    ("*é*", "café noir", True), ("*é*", "cafe", False),
]
# Add systematic star position cases with independently obvious expectations.
for prefix in ("", "a", "ab"):
    for suffix in ("", "z", "zz"):
        pattern = prefix + "*" + suffix
        for text, expected in (
            (prefix + suffix, True),
            (prefix + "middle" + suffix, True),
            (prefix + "mid/dle" + suffix, False),
        ):
            if text:
                STAR_CASES.append((pattern, text, expected))

QUESTION_CASES = [
    ("?", "a", True), ("?", "ab", False), ("?", "é", True),
    ("?.py", "a.py", True), ("?.py", "ab.py", False), ("a?c", "abc", True),
    ("a?c", "ac", False), ("a?c", "a/c", False), ("a??c", "abbc", True),
    ("a??c", "abc", False), ("??", "ab", True), ("??", "abc", False),
    ("?/?", "a/b", True), ("?/?", "ab/c", False), ("x?y?z", "xaybz", True),
    ("x?y?z", "xayz", False), ("?*", "a", True), ("?*", "abc", True),
    ("*?", "abc", True), ("*?", "a/b", False), ("?*?", "ab", True),
    ("?*?", "abc", True), ("?*?", "a/b/c", False), ("[x]?", "xa", True),
]

CLASS_CASES = [
    ("[abc]", "a", True), ("[abc]", "b", True), ("[abc]", "c", True),
    ("[abc]", "d", False), ("[abc]", "ab", False), ("[a-z]", "a", True),
    ("[a-z]", "m", True), ("[a-z]", "z", True), ("[a-z]", "A", False),
    ("[a-z]", "0", False), ("[A-Z]", "Q", True), ("[0-9]", "5", True),
    ("[0-9]", "x", False), ("[!a]", "b", True), ("[!a]", "a", False),
    ("[^a]", "b", True), ("[^a]", "a", False), ("[!a-z]", "A", True),
    ("[!a-z]", "m", False), ("[^0-9]", "x", True), ("[^0-9]", "4", False),
    ("[a-cx-z]", "b", True), ("[a-cx-z]", "y", True), ("[a-cx-z]", "m", False),
    ("[-a]", "-", True), ("[-a]", "a", True), ("[-a]", "b", False),
    ("[a-]", "-", True), ("[a-]", "a", True), ("[a-]", "b", False),
    ("[[]", "[", True), ("[[]", "x", False), ("[\\]]", "]", True),
    ("[\\]]", "x", False), ("a[bc]d", "abd", True), ("a[bc]d", "acd", True),
    ("a[bc]d", "ad", False), ("[a-z]*", "abc", True), ("[a-z]*", "Abc", False),
    ("*[0-9]", "x4", True), ("*[0-9]", "x", False), ("?[0-9]", "x4", True),
    ("?[0-9]", "xy", False), ("[!/]x", "ax", True), ("[!/]x", "bx", True),
    ("[é-ê]", "ê", True), ("[é-ê]", "e", False), ("[!é]", "e", True),
]
# Systematic range endpoints and interiors.
for low, high in (("a", "f"), ("0", "4"), ("A", "E")):
    for offset in range(4):
        char = chr(ord(low) + offset)
        CLASS_CASES.append(("[" + low + "-" + high + "]", char, True))
    CLASS_CASES.append(("[" + low + "-" + high + "]", chr(ord(high) + 1), False))
    CLASS_CASES.append(("[!" + low + "-" + high + "]", chr(ord(high) + 1), True))
    CLASS_CASES.append(("[!" + low + "-" + high + "]", low, False))

GLOBSTAR_CASES = [
    ("**", "a", True), ("**", "a/b", True), ("**", "a/b/c", True),
    ("**/x", "x", True), ("**/x", "a/x", True), ("**/x", "a/b/x", True),
    ("**/x", "a/b/y", False), ("x/**", "x", True), ("x/**", "x/a", True),
    ("x/**", "x/a/b", True), ("x/**", "y/a", False), ("x/**/y", "x/y", True),
    ("x/**/y", "x/a/y", True), ("x/**/y", "x/a/b/y", True),
    ("x/**/y", "x/a/b", False), ("a/**/b", "a/b", True),
    ("a/**/b", "a/x/b", True), ("a/**/b", "a/x/y/b", True),
    ("a/**/b", "a/x/y/c", False), ("**/*.py", "x.py", True),
    ("**/*.py", "a/x.py", True), ("**/*.py", "a/b/x.py", True),
    ("**/*.py", "a/b/x.txt", False), ("src/**/test?.py", "src/test1.py", True),
    ("src/**/test?.py", "src/a/b/test9.py", True), ("src/**/test?.py", "src/a/b/test10.py", False),
    ("**/test/**", "test", True), ("**/test/**", "a/test", True),
    ("**/test/**", "a/test/b", True), ("**/test/**", "a/other/b", False),
    ("a/**/b/**/c", "a/b/c", True), ("a/**/b/**/c", "a/x/b/y/c", True),
    ("a/**/b/**/c", "a/x/b/y", False), ("**/**/x", "x", True),
    ("**/**/x", "a/b/x", True), ("a/**/**/z", "a/z", True),
    ("a/**/**/z", "a/q/r/z", True), ("**/*", "a", True),
    ("**/*", "a/b", True), ("*/**", "a", True), ("*/**", "a/b", True),
    ("*/**", "a/b/c", True), ("x**y/z", "xaay/z", True),
    ("x**y/z", "xaay/q/z", False),
]

WINDOWS_CASES = [
    ("a/b", "a\\b", True), ("a/*/c", "a\\x\\c", True),
    ("a/**/c", "a\\x\\y\\c", True), ("*.py", "x.py", True),
    ("src/*.py", "src/x.py", True), ("src/*.py", "src\\x.py", True),
    ("C:\\\\work\\\\*.txt", "work/a.txt", False),
]

EXTGLOB_CASES = [
    ("@(a|b)", "a", True), ("@(a|b)", "b", True), ("@(a|b)", "c", False),
    ("@(a|b)", "ab", False), ("?(a|b)", "a", True), ("?(a|b)", "b", True),
    ("?(a|b)", "c", False), ("*(a|b)", "a", True), ("*(a|b)", "ab", True),
    ("*(a|b)", "abab", True), ("*(a|b)", "c", False), ("+(a|b)", "a", True),
    ("+(a|b)", "ab", True), ("+(a|b)", "abab", True), ("+(a|b)", "c", False),
    ("x@(foo|bar).txt", "xfoo.txt", True), ("x@(foo|bar).txt", "xbar.txt", True),
    ("x@(foo|bar).txt", "xbaz.txt", False), ("@(ab|c?)d", "abd", True),
    ("@(ab|c?)d", "cxd", True), ("@(ab|c?)d", "cd", False),
    ("*(a?)x", "aaax", False), ("*(a?)x", "x", True), ("+(a?)x", "ax", False),
    ("+(a?)x", "x", False), ("!(foo|bar).txt", "baz.txt", True),
    ("!(foo|bar).txt", "foo.txt", False), ("!(foo|bar).txt", "bar.txt", False),
    ("!(a)", "b", True), ("!(a)", "aa", True), ("!(a)", "a", False),
    ("x!(a)y", "xcy", True), ("x!(a)y", "xay", False), ("!(*a*)", "bbb", True),
    ("!(*a*)", "xxaxx", False), ("@(!(a)|b)", "b", True), ("@(!(a)|b)", "c", True),
    ("@(!(a)|b)", "a", False), ("!(a|b)*", "c*", True), ("!(a|b)*", "cd", True),
]

ESCAPE_CASES = [
    ("\\*", "*", True), ("\\*", "x", False), ("\\?", "?", True),
    ("\\?", "x", False), ("\\[", "[", True), ("\\[", "x", False),
    ("\\]", "]", True), ("a\\*b", "a*b", True), ("a\\*b", "axb", False),
    ("a\\?b", "a?b", True), ("a\\?b", "acb", False), ("\\{a\\}", "{a}", True),
    ("\\(a\\)", "(a)", True), ("\\!x", "!x", True), ("\\@x", "@x", True),
    ("\\+x", "+x", True), ("\\|x", "|x", True), ("\\,x", ",x", True),
    ("x\\~x", "x~x", True), ("\\^x", "^x", True), ("\\-x", "-x", True),
]

for index, case in enumerate(LITERAL_CASES):
    setattr(LiteralMatrixTests, "test_literal_%03d" % index, matrix_test(*case))
for index, case in enumerate(STAR_CASES):
    setattr(StarMatrixTests, "test_star_%03d" % index, matrix_test(*case))
for index, case in enumerate(QUESTION_CASES):
    setattr(QuestionMatrixTests, "test_question_%03d" % index, matrix_test(*case))
for index, case in enumerate(CLASS_CASES):
    setattr(ClassMatrixTests, "test_class_%03d" % index, matrix_test(*case))
for index, case in enumerate(GLOBSTAR_CASES):
    setattr(GlobstarMatrixTests, "test_globstar_%03d" % index, matrix_test(*case))
for index, case in enumerate(WINDOWS_CASES):
    setattr(WindowsSeparatorMatrixTests, "test_windows_%03d" % index, matrix_test(*case))
for index, case in enumerate(EXTGLOB_CASES):
    setattr(ExtglobMatrixTests, "test_extglob_%03d" % index, matrix_test(*case, preset="search"))
for index, case in enumerate(ESCAPE_CASES):
    setattr(EscapeMatrixTests, "test_escape_%03d" % index, matrix_test(*case))


class RedosImmunityTests(unittest.TestCase):
    def assert_bomb_fast(self, pattern, text):
        compiled = compile_glob(pattern, preset="gitignore", max_steps=500000)
        started = time.perf_counter()
        result = compiled.match(text)
        elapsed = time.perf_counter() - started
        self.assertIsInstance(result, bool)
        self.assertLess(elapsed, 0.050)

    def test_classic_star_backtracking_bomb(self):
        self.assert_bomb_fast("a*" * 20 + "b", "a" * 200)

    def test_alternating_star_bomb(self):
        self.assert_bomb_fast("*a" * 20 + "b", "a" * 200)

    def test_question_star_bomb(self):
        self.assert_bomb_fast("?*" * 20 + "b", "a" * 200)

    def test_nested_globstar_bomb(self):
        self.assert_bomb_fast("**/" * 12 + "x", "a/" * 100 + "x")

    def test_repeated_suffix_bomb(self):
        self.assert_bomb_fast("*.a" * 12 + ".z", "x.a" * 100)

    def test_long_literal_prefix_bomb(self):
        self.assert_bomb_fast("a*" * 30 + "b", "a" * 300)

    def test_class_dense_bomb(self):
        self.assert_bomb_fast("[a-z]*" * 20 + "0", "a" * 200)

    def test_extglob_repetition_bomb(self):
        compiled = compile_glob("*(a|aa)b", preset="search", max_steps=500000)
        started = time.perf_counter()
        result = compiled.match("a" * 200)
        elapsed = time.perf_counter() - started
        self.assertFalse(result)
        self.assertLess(elapsed, 0.050)

    def test_extglob_complement_bomb(self):
        compiled = compile_glob("!(*a*)b", preset="search", max_steps=500000)
        started = time.perf_counter()
        result = compiled.match("a" * 200)
        elapsed = time.perf_counter() - started
        self.assertIsInstance(result, bool)
        self.assertLess(elapsed, 0.050)

    def test_step_budget_fail_closed(self):
        with self.assertRaises(GlobCageError) as caught:
            match_glob("a*" * 20 + "b", "a" * 200, preset="gitignore", max_steps=16)
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_MAX_STEPS")

    def test_state_budget_fail_closed(self):
        with self.assertRaises(GlobCageError) as caught:
            compile_glob("abcdefghij", preset="gitignore", max_states=16)
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_MAX_STATES")


if __name__ == "__main__":
    unittest.main()
