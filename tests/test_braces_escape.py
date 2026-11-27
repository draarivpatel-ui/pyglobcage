"""Brace expansion, range accounting, malformed brace, and escape round-trip matrices."""
from __future__ import annotations

import itertools
import unittest

from pyglobcage import GlobCageError, escape_glob, expand_braces, match_glob


def expansion_test(pattern, expected, **overrides):
    def test(self):
        self.assertEqual(expand_braces(pattern, **overrides), tuple(expected))
    return test


def expansion_error_test(pattern, code, **overrides):
    def test(self):
        with self.assertRaises(GlobCageError) as caught:
            expand_braces(pattern, **overrides)
        self.assertEqual(caught.exception.code, code)
    return test


def escape_roundtrip_test(literal):
    def test(self):
        escaped = escape_glob(literal)
        if literal.endswith((".", " ")):
            with self.assertRaises(GlobCageError) as caught:
                match_glob(escaped, literal, preset="gitignore")
            self.assertEqual(caught.exception.code, "PYGLOBCAGE_TRAILING_DOT_SPACE")
            self.assertTrue(match_glob(escaped, literal, preset="gitignore", windows_separators=False))
            return
        self.assertTrue(match_glob(escaped, literal, preset="gitignore"))
        if len(literal) > 1:
            wrong = literal[:-1] + ("X" if literal[-1] != "X" else "Y")
            self.assertFalse(match_glob(escaped, wrong, preset="gitignore"))
    return test


class BraceExactTests(unittest.TestCase):
    pass


class BraceRangeTests(unittest.TestCase):
    pass


class BraceNestedTests(unittest.TestCase):
    pass


class BraceErrorTests(unittest.TestCase):
    pass


class EscapeRoundTripTests(unittest.TestCase):
    pass


EXACT_CASES = [
    ("plain", ["plain"]),
    ("{a,b}", ["a", "b"]),
    ("{a,b,c}", ["a", "b", "c"]),
    ("x{a,b}y", ["xay", "xby"]),
    ("{,a}", ["", "a"]),
    ("{a,}", ["a", ""]),
    ("{,}", ["", ""]),
    ("pre{a,b}mid{c,d}post", ["pre" + a + "mid" + b + "post" for a, b in itertools.product(("a", "b"), ("c", "d"))]),
    ("{red,green,blue}.txt", ["red.txt", "green.txt", "blue.txt"]),
]
# Systematic Cartesian products. Expected ordering is row order of itertools.product.
for left_count in range(2, 5):
    for right_count in range(2, 5):
        left = list("abcdef"[:left_count])
        right = list("1234"[:right_count])
        pattern = "x{" + ",".join(left) + "}{" + ",".join(right) + "}z"
        expected = ["x" + a + b + "z" for a, b in itertools.product(left, right)]
        EXACT_CASES.append((pattern, expected))
for alt_count in range(1, 7):
    values = ["v" + str(index) for index in range(alt_count + 1)]
    EXACT_CASES.append(("{" + ",".join(values) + "}", values))

RANGE_CASES = [
    ("{1..3}", ["1", "2", "3"]),
    ("{3..1}", ["3", "2", "1"]),
    ("{1..5..2}", ["1", "3", "5"]),
    ("{5..1..2}", ["5", "3", "1"]),
    ("{01..05}", ["01", "02", "03", "04", "05"]),
    ("{001..003}", ["001", "002", "003"]),
    ("{-2..2}", ["-2", "-1", "0", "1", "2"]),
    ("{2..-2}", ["2", "1", "0", "-1", "-2"]),
    ("{-03..01}", ["-03", "-02", "-01", "00", "01"]),
    ("{a..c}", ["a", "b", "c"]),
    ("{c..a}", ["c", "b", "a"]),
    ("{a..f..2}", ["a", "c", "e"]),
    ("{f..a..2}", ["f", "d", "b"]),
    ("{z..x}", ["z", "y", "x"]),
    ("x{1..2}y", ["x1y", "x2y"]),
    ("{1..10..9}", ["1", "10"]),
    ("{10..1..9}", ["10", "1"]),
    ("{0..0}", ["0"]),
    ("{a..a}", ["a"]),
]
for start in range(0, 30, 3):
    end = start + 4
    RANGE_CASES.append(("{" + str(start) + ".." + str(end) + "}", [str(value) for value in range(start, end + 1)]))
    RANGE_CASES.append(("{" + str(end) + ".." + str(start) + "}", [str(value) for value in range(end, start - 1, -1)]))
for start in range(10, 60, 10):
    RANGE_CASES.append(("item-{01.." + str(start) + "..9}", ["item-" + str(value).rjust(2, "0") for value in range(1, start + 1, 9)]))
for letter_index in range(10):
    start = chr(ord("a") + letter_index)
    end = chr(ord("a") + letter_index + 5)
    RANGE_CASES.append(("{" + start + ".." + end + "}", [chr(value) for value in range(ord(start), ord(end) + 1)]))

NESTED_CASES = [
    ("a{b,c{d,e}}f", ["abf", "acdf", "acef"]),
    ("{a,{b,c}}", ["a", "b", "c"]),
    ("{{a,b},c}", ["a", "b", "c"]),
    ("x{a,b{y,z}}q", ["xaq", "xbyq", "xbzq"]),
    ("{a,{b,{c,d}}}", ["a", "b", "c", "d"]),
    ("{a,b{c,d}}e", ["ae", "bce", "bde"]),
    ("{a,b}{c,d{ e,f}}".replace(" ", ""), ["ac", "ade", "adf", "bc", "bde", "bdf"]),
]
for depth in range(1, 8):
    pattern = "a"
    for level in range(depth):
        pattern = "{x" + str(level) + "," + pattern + "}"
    expected = ["x" + str(level) for level in range(depth - 1, -1, -1)] + ["a"]
    NESTED_CASES.append((pattern, expected))
for count in range(2, 9):
    pattern = "".join("{" + chr(97 + index) + "," + chr(107 + index) + "}" for index in range(count))
    letters = [(chr(97 + index), chr(107 + index)) for index in range(count)]
    expected = ["".join(values) for values in itertools.product(*letters)]
    NESTED_CASES.append((pattern, expected))

ERROR_CASES = [
    ("{a}", "PYGLOBCAGE_MALFORMED_BRACE"),
    ("{}", "PYGLOBCAGE_MALFORMED_BRACE"),
    ("{a,b", "PYGLOBCAGE_UNMATCHED_BRACE"),
    ("a,b}", "PYGLOBCAGE_UNMATCHED_BRACE"),
    ("{a,{b,c}", "PYGLOBCAGE_UNMATCHED_BRACE"),
    ("{1..x}", "PYGLOBCAGE_INVALID_RANGE"),
    ("{a..1}", "PYGLOBCAGE_INVALID_RANGE"),
    ("{1..a}", "PYGLOBCAGE_INVALID_RANGE"),
    ("{1..10..0}", "PYGLOBCAGE_INVALID_RANGE"),
    ("{1..10..x}", "PYGLOBCAGE_INVALID_RANGE"),
    ("{1..10000000}", "PYGLOBCAGE_MAX_RANGE_SPAN"),
    ("{a..z}{1..10000000}", "PYGLOBCAGE_MAX_RANGE_SPAN"),
    ("{a,b" + "\\", "PYGLOBCAGE_TRAILING_ESCAPE"),
]
for repeat in range(9, 15):
    ERROR_CASES.append(("{a,b}" * repeat, "PYGLOBCAGE_MAX_EXPANSIONS"))
for depth in range(9, 14):
    value = "a"
    for level in range(depth):
        value = "{x" + str(level) + "," + value + "}"
    ERROR_CASES.append((value, "PYGLOBCAGE_MAX_BRACE_DEPTH"))
for span in (1025, 2000, 10000, 999999):
    ERROR_CASES.append(("{1.." + str(span) + "}", "PYGLOBCAGE_MAX_RANGE_SPAN"))

ESCAPE_LITERALS = []
metacharacters = "*?[]{}()!@+|,^-~\\"
for character in metacharacters:
    ESCAPE_LITERALS.append("pre" + character + "post")
    ESCAPE_LITERALS.append(character + "post" if character not in "~\\" else "pre" + character)
    ESCAPE_LITERALS.append("pre" + character + character + "post")
# Deterministic mixed strings, always starting with x so tilde is not a home prefix.
alphabet = "ab*?[]{}()!@+|,^-~\\xyz09._-"
for index in range(110):
    length = 2 + (index % 13)
    value = "x"
    for position in range(length):
        value += alphabet[(index * 7 + position * 11) % len(alphabet)]
    ESCAPE_LITERALS.append(value)

for index, case in enumerate(EXACT_CASES):
    setattr(BraceExactTests, "test_exact_%03d" % index, expansion_test(case[0], case[1]))
for index, case in enumerate(RANGE_CASES):
    setattr(BraceRangeTests, "test_range_%03d" % index, expansion_test(case[0], case[1]))
for index, case in enumerate(NESTED_CASES):
    setattr(BraceNestedTests, "test_nested_%03d" % index, expansion_test(case[0], case[1]))
for index, case in enumerate(ERROR_CASES):
    setattr(BraceErrorTests, "test_error_%03d" % index, expansion_error_test(case[0], case[1]))
for index, literal in enumerate(ESCAPE_LITERALS):
    setattr(EscapeRoundTripTests, "test_roundtrip_%03d" % index, escape_roundtrip_test(literal))


class BraceResourceTests(unittest.TestCase):
    def test_cartesian_bomb_aborts_before_result_allocation(self):
        with self.assertRaises(GlobCageError) as caught:
            expand_braces("{a,b}" * 100)
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_MAX_EXPANSIONS")

    def test_exactly_at_expansion_limit_passes(self):
        values = expand_braces("{a,b}" * 8)
        self.assertEqual(len(values), 256)

    def test_custom_low_expansion_limit(self):
        with self.assertRaises(GlobCageError) as caught:
            expand_braces("{a,b}{c,d}", max_expansions=3)
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_MAX_EXPANSIONS")

    def test_custom_range_span_limit(self):
        with self.assertRaises(GlobCageError) as caught:
            expand_braces("{1..4}", max_range_span=3)
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_MAX_RANGE_SPAN")

    def test_output_byte_limit(self):
        with self.assertRaises(GlobCageError) as caught:
            expand_braces("{aaaa,bbbb}{cccc,dddd}", max_expansion_bytes=8)
        self.assertEqual(caught.exception.code, "PYGLOBCAGE_MAX_EXPANSION_BYTES")

    def test_escaped_brace_does_not_expand(self):
        self.assertEqual(expand_braces("\\{a\\,b\\}"), ("\\{a\\,b\\}",))

    def test_escape_glob_output_is_brace_inert(self):
        escaped = escape_glob("{a,b}")
        self.assertEqual(expand_braces(escaped), (escaped,))
        self.assertTrue(match_glob(escaped, "{a,b}", preset="gitignore"))

    def test_duplicate_alternatives_are_preserved(self):
        self.assertEqual(expand_braces("{a,a,b}"), ("a", "a", "b"))

    def test_empty_alternatives_are_preserved(self):
        self.assertEqual(expand_braces("x{,a}"), ("x", "xa"))

    def test_large_step_small_output(self):
        self.assertEqual(expand_braces("{1..999999..500000}"), ("1", "500001"))


if __name__ == "__main__":
    unittest.main()
