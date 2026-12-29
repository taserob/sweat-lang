"""Generic proof and validation tests for the Sweat Language Index adapter.

Attribution: the adapter generates kernels from the shared trees and catalogue
harness of Language Index (https://github.com/ParkerrDev/language-index).
Sweat is MIT-licensed (see the Sweat repository's LICENSE).

Run with an explicit Language Index source root:
    python3 test_sweat.py --index /path/to/language-index [--compiler PATH]
or set LANGUAGE_INDEX (and optionally SWEAT_COMPILER).
"""
from __future__ import annotations

import argparse
import ast
import contextlib
import copy
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import compare
import verify
from verify import (EXPECTED_BYTES, EXPECTED_SHA256, OFFICIAL_TASKS, digest,
                    load_adapter, private_environment, run_checked,
                    verify_generic_probes, verify_release, work_environment)

sys.dont_write_bytecode = True

adapter = None
COMPILER = None


def setUpModule():
    global adapter
    if adapter is None:
        env = os.environ.get("LANGUAGE_INDEX")
        if not env:
            raise RuntimeError(
                "set LANGUAGE_INDEX=/path/to/language-index or run with --index PATH")
        adapter = load_adapter(env)


def analyze(source):
    return adapter.analyze_tree(ast.parse(source).body)


def rules(source):
    return [candidate.rule for candidate in analyze(source).candidates]


def emitter(source, index=0, task="zeros"):
    return adapter.render_kernel(task, ast.parse(source).body, index)


def rewrite(source, task=None):
    return adapter.rewrite_tree(ast.parse(source).body, task)


class ValidationRejectionTests(unittest.TestCase):
    def test_rejects_out_of_range_constants(self):
        for source in (
            "return 9223372036854775808\n",
            "x = 9223372036854775809\nreturn x\n",
            "return 0 - 9223372036854775808\n",
            "i = 0\nwhile i <= 9223372036854775808:\n    table[i] = 0\n    i += 1\nreturn 0\n",
        ):
            with self.subTest(source=source):
                with self.assertRaises(ValueError):
                    rewrite(source)

    def test_int_min_literal_is_valid_and_not_a_trap(self):
        self.assertEqual(emitter("return -9223372036854775808\n"),
                         "q0 n = -9223372036854775808")
        self.assertEqual(emitter("return -(-9223372036854775808)\n"),
                         "q0 n = -(-9223372036854775808)")
        expr = ast.parse("-9223372036854775808").body[0].value
        self.assertEqual(adapter._evaluate_expression(expr, {}), adapter.INT_MIN)
        # A valid Int.min assignment must not be mistaken for a definite trap.
        self.assertEqual(
            rules(
                "i = 0\n"
                "while i <= n:\n"
                "    x = -9223372036854775808\n"
                "    i += 1\n"
                "return 0\n"
            ),
            [],
        )
        # A table index of Int.min is still an out-of-bounds trap.
        self.assertEqual(
            rules(
                "table = [0] * 257\n"
                "i = 0\n"
                "while i <= n:\n"
                "    table[-9223372036854775808] = 0\n"
                "    i += 1\n"
                "return 0\n"
            ),
            ["inclusive_body_dominates_exit"],
        )

    def test_rejects_unsupported_augassign_operator(self):
        for source in ("x = 1\nx **= 2\nreturn x\n",
                       "table = [0] * 257\ntable[i] <<= 1\nreturn 0\n"):
            with self.subTest(source=source):
                with self.assertRaises(ValueError):
                    rewrite(source)

    def test_rejects_table_use_before_or_without_declaration(self):
        for source in (
            "i = 0\nwhile i <= n:\n    table[i] = 0\n    i += 1\ntable = [0] * 257\nreturn 0\n",
            "table[i] = 0\nreturn 0\n",
            "return table[i]\n",
        ):
            with self.subTest(source=source):
                with self.assertRaises(ValueError):
                    rewrite(source)

    def test_rejects_bare_reserved_names_and_task_mismatch(self):
        cases = [
            ("return table\n", None),
            ("x = s\nreturn x\n", None),
            ("s = 1\nreturn 0\n", "zeros"),
            ("n = 1\nreturn 0\n", "zeros"),
            ("return len(s)\n", "zeros"),
            ("return s[0]\n", "zeros"),
            ("return n\n", "edit"),
        ]
        for source, task in cases:
            with self.subTest(source=source, task=task):
                with self.assertRaises(ValueError):
                    rewrite(source, task)
        # Valid task-specific inputs remain accepted.
        rewrite("return len(s)\n", "edit")
        rewrite("return s[0]\n", "edit")
        rewrite("return n\n", "zeros")

    def test_rejects_other_unsupported_shapes(self):
        cases = [
            "while n < 3:\n    n += 1\nelse:\n    n = 0\nreturn 0\n",
            "for i in n:\n    return 0\nreturn 0\n",
            's = "text"\nreturn 0\n',
            "table = [1] * 257\nreturn 0\n",
            "if n:\n    table = [0] * 257\nreturn 0\n",
            "table = [0] * 257\ntable = [0] * 257\nreturn 0\n",
            "table = [0] * 257\ntable += 1\nreturn 0\n",
            "return n + (1 if n else 0)\n",
            "return 1 < n < 3\n",
            "a = b = 1\nreturn a\n",
            "return n if n else 0\n",
        ]
        for source in cases:
            with self.subTest(source=source):
                with self.assertRaises(ValueError):
                    rewrite(source)

    def test_names_and_expression_types(self):
        for source in (
            "return x",
            "if n > 0:\n    return x\nreturn 0",
            "i = 0\nwhile i < x:\n    i += 1\nreturn 0",
            "var = 1\nreturn var",
            "defer = 1\nreturn defer",
            "match = 1\nreturn match",
            "len = 1\nreturn len",
            "_ = 1\nreturn 0",
            "é = 1\nreturn é",
            "if n:\n    return 1\nreturn 0",
            "i = 0\nwhile n:\n    i += 1\nreturn i",
            "return n < 5",
            "x = n < 5\nreturn x",
            "if n > 0 and n:\n    return 1\nreturn 0",
            "if (n < 5) == 1:\n    return 1\nreturn 0",
            "table = [0] * 257\nreturn table[n < 3]",
        ):
            with self.subTest(source=source), self.assertRaises(ValueError):
                rewrite(source)
        rewrite("if n > 0 and n < 5:\n    return 1\nreturn 0")
        rewrite("if len(s) == 0:\n    return 0\nreturn 1", "edit")
        rewrite("x = i\ni = 0\nreturn x")


class ProofTests(unittest.TestCase):
    def test_inclusive_requires_overflow_proof(self):
        self.assertEqual(rules("i = 0\nwhile i <= n:\n    i += 1\nreturn 0\n"), [])
        self.assertEqual(
            rules("i = 0\nwhile i <= n:\n    j = 0\n    i += 1\nreturn 0\n"), [])
        self.assertEqual(
            rules("i = 0\nwhile i <= 9223372036854775807:\n    i += 1\nreturn 0\n"), [])
        self.assertEqual(
            rules("i = 0\nwhile i <= 9223372036854775806:\n    i += 1\nreturn 0\n"),
            ["inclusive_literal"])

    def test_inclusive_table_trap_is_conservative(self):
        self.assertEqual(
            rules(
                "table = [0] * 257\n"
                "i = 0\n"
                "while i <= 9223372036854775807:\n"
                "    table[i] = 0\n"
                "    i += 1\n"
                "return 0\n"
            ),
            ["inclusive_body_dominates_exit"],
        )
        self.assertEqual(
            rules(
                "table = [0] * 257\n"
                "i = 0\n"
                "while i <= n:\n"
                "    table[256] = 0\n"
                "    i += 1\n"
                "return 0\n"
            ),
            [],
        )
        self.assertEqual(
            rules(
                "i = 0\n"
                "while i <= n:\n"
                "    if i == 5:\n"
                "        table[999] = 0\n"
                "    i += 1\n"
                "return 0\n"
            ),
            [],
        )
        self.assertEqual(
            rules(
                "i = 0\n"
                "while i <= n:\n"
                "    j = i + 1\n"
                "    i += 1\n"
                "return 0\n"
            ),
            ["inclusive_body_dominates_exit"],
        )
        self.assertEqual(
            rules(
                "i = 0\n"
                "while i <= n:\n"
                "    table[-1] = 0\n"
                "    i += 1\n"
                "return 0\n"
            ),
            ["inclusive_body_dominates_exit"],
        )
        # Negating INT_MAX does not trap; do not convert unsoundly.
        self.assertEqual(
            rules("i = 0\nwhile i <= n:\n    j = -i\n    i += 1\nreturn 0\n"),
            [],
        )

    def test_checked_unary_minus_trap(self):
        expr = ast.parse("-x").body[0].value
        self.assertIs(adapter._evaluate_expression(expr, {"x": adapter.INT_MIN}),
                      adapter.TRAP)
        self.assertEqual(adapter._evaluate_expression(expr, {"x": 5}), -5)
        inner = ast.parse("-(-9223372036854775808)").body[0].value
        self.assertIs(adapter._evaluate_expression(inner, {}), adapter.TRAP)

    def test_upper_bound_cases(self):
        cases = {
            "n - 1": ["inclusive_bound_lt_intmax"],
            "n // 2": ["inclusive_bound_lt_intmax"],
            "n // 1": [],
            "n + 1": [],
            "n % 2": [],
            "n - 0": [],
        }
        for bound, expected in cases.items():
            with self.subTest(bound=bound):
                self.assertEqual(
                    rules("i = 0\n" f"while i <= {bound}:\n" "    i += 1\nreturn 0\n"),
                    expected)

    def test_correlation_rule_is_sound(self):
        good = (
            "size = len(s)\n"
            "half = size // 2\n"
            "width = size - half\n"
            "i = 0\n"
            "while i <= width:\n"
            "    i += 1\n"
            "return 0\n"
        )
        self.assertEqual(rules(good), ["inclusive_bound_lt_intmax"])
        self.assertEqual(
            rules(
                "size = len(s)\n"
                "half = size // 2\n"
                "size = 1\n"
                "width = size - half\n"
                "i = 0\n"
                "while i <= width:\n"
                "    i += 1\n"
                "return 0\n"
            ),
            [],
        )
        self.assertEqual(
            rules(
                "half = size // 2\n"
                "size = len(s)\n"
                "width = size - half\n"
                "i = 0\n"
                "while i <= width:\n"
                "    i += 1\n"
                "return 0\n"
            ),
            [],
        )
        self.assertEqual(
            rules(
                "size = len(s)\n"
                "half = size // 2\n"
                "width = (size + 0) - half\n"
                "i = 0\n"
                "while i <= width:\n"
                "    i += 1\n"
                "return 0\n"
            ),
            [],
        )
        self.assertEqual(
            rules(
                "size = len(s)\n"
                "width = size - size // 2\n"
                "i = 0\n"
                "while i <= width:\n"
                "    i += 1\n"
                "return 0\n"
            ),
            [],
        )

    def test_offset_and_liveness(self):
        self.assertEqual(
            rules("size = len(s)\ni = 0\nwhile i + 1 < size:\n    i += 1\nreturn 0\n"),
            ["offset"])
        self.assertEqual(
            rules("i = 0\nwhile i + 1 < n:\n    i += 1\nreturn 0\n"), [])
        self.assertEqual(
            rules("i = 0\nwhile i + 1 < size:\n    i += 1\nsize = len(s)\nreturn 0\n"),
            [])
        self.assertEqual(
            rules("size = len(s)\ni = 0\nwhile i + 0 < size:\n    i += 1\nreturn 0\n"),
            [])
        self.assertEqual(
            rules("i = 9223372036854775807\nwhile i + 1 < 9223372036854775807:\n    i += 1\nreturn 0\n"),
            [])
        self.assertEqual(
            rules("i = 0\nwhile i + 1 < 9223372036854775807:\n    i += 1\nreturn 0\n"),
            ["offset"])
        self.assertEqual(
            rules("i = 0\nwhile i < n:\n    i += 1\nreturn i\n"), [])
        self.assertEqual(
            rules(
                "i = 0\nwhile i < n:\n    i += 1\n"
                "if n > 0:\n    return i\nreturn 0\n"
            ),
            [],
        )
        self.assertEqual(
            rules("i = 0\nwhile i < n:\n    i += 1\ni = 5\nreturn i\n"),
            ["simple"])
        self.assertEqual(
            rules("i = k\nk = 5\nwhile i < n:\n    i += 1\nreturn 0\n"), [])
        self.assertEqual(
            rules("i = n + 1\nk = 2\nwhile i < n:\n    i += 1\nreturn 0\n"), [])
        self.assertEqual(
            rules("i = 0\nk = i\nwhile i < n:\n    i += 1\nreturn 0\n"), [])
        self.assertEqual(
            rules("i = 0\nwhile i < n:\n    i = 0\n    i += 1\nreturn 0\n"), [])
        self.assertEqual(
            rules(
                "i = 0\nwhile i < n:\n    if i == 3:\n        break\n"
                "    i += 1\nreturn 0\n"
            ),
            [],
        )
        self.assertEqual(
            rules("i = 0\nwhile i < n:\n    i += 1\nelse:\n    x = 1\nreturn 0\n"),
            [])

    def test_compound_assign_only_safe(self):
        def has_augassign(source):
            source = "table = [0] * 257\ni = 0\nj = 1\n" + source
            return any(
                isinstance(item, ast.AugAssign)
                for statement in rewrite(source)
                for item in ast.walk(statement)
            )

        self.assertTrue(has_augassign("table[i] = table[i] + 1\nreturn table[i]\n"))
        self.assertTrue(has_augassign("table[i] = table[i] % 7\nreturn table[i]\n"))
        for source in (
            "table[i] = table[i] + table[j]\nreturn 0\n",
            "table[i] = table[i + 1] + 1\nreturn 0\n",
            "table[i + 1] = table[i + 1] + 1\nreturn 0\n",
        ):
            with self.subTest(source=source):
                self.assertFalse(has_augassign(source))

    def test_hoist_loop_declaration_removal_and_pre_read(self):
        self.assertEqual(
            emitter(
                "if n > 0:\n"
                "    i = 0\n"
                "    while i < n:\n"
                "        i += 1\n"
                "else:\n"
                "    x = i\n"
                "return 0\n"
            ),
            "q0 n = var i if n>0 {for i=n {}} else {x:=i} 0",
        )
        self.assertEqual(
            emitter(
                "if n > 0:\n"
                "    x = i\n"
                "i = 0\n"
                "while i < n:\n"
                "    i += 1\n"
                "return x\n"
            ),
            "q0 n = var i,x if n>0 x=i for i=n {} x",
        )

    def test_emitter_shapes_and_precedence(self):
        self.assertEqual(
            emitter("if n > 0:\n    x = 1\nelse:\n    x = 2\nreturn x\n"),
            "q0 n = x:=n>0?1:2 x",
        )
        self.assertEqual(emitter("x = 0\nreturn -x\n"), "q0 n = var x; -x")
        self.assertEqual(emitter("x = 0\nreturn (x + n) * 2\n"), "q0 n = var x; (x+n)*2")
        self.assertEqual(emitter("x = 0\nx = 0\nreturn x\n"), "q0 n->x=x=0")
        self.assertEqual(emitter("x = n - n\nreturn x\n"), "q0 n = x:=n-n x")
        self.assertEqual(emitter("x = 1\nreturn -1\n"), "q0 n = x:=1; -1")
        self.assertEqual(emitter("x = n\nreturn (x + 1) * 2\n"), "q0 n = x:=n; (x+1)*2")
        self.assertEqual(emitter("x = n\nx += 2\nreturn (x - 1) * 3\n"),
                         "q0 n = x:=n x+=2; (x-1)*3")
        self.assertEqual(emitter("return -(-n)\n"), "q0 n = -(-n)")
        self.assertEqual(emitter("return n - -1"), "q0 n = n- -1")
        self.assertEqual(emitter("return 0 - -n"), "q0 n = 0- -n")
        self.assertEqual(
            adapter.Emitter("edit", rewrite("return len(s)\n", "edit")).render(12),
            "q12 s = #s",
        )
        with self.assertRaises(ValueError):
            adapter.Emitter("zeros", ast.parse("x = 1\n").body).render(0)

    def test_hoist_through_rewritten_ranges(self):
        nodes = rewrite("i = 0\nwhile i < n:\n    j = 0\n    while j < n:\n"
                        "        x = i + j\n        j += 1\n    i += 1\nreturn x\n")
        self.assertEqual(adapter.Emitter("zeros", nodes).render(0),
                         "q0 n = var x for i=n for j=n x=i+j x")

    def test_single_statement_bodies_and_separators(self):
        cases = {
            "x = 1\nx -= 1\nreturn -x\n": "q0 n = x:=1 x--; -x",
            "if n > 0:\n    x = 1\nreturn 0\n": "q0 n = if n>0 {x:=1} 0",
            "if n > 0:\n    x += 1\n    x += 1\nreturn x\n":
                "q0 n = var x if n>0 {x++ x++} x",
            "if n > 0:\n    x += 1\nelse:\n    x -= 1\nreturn x\n":
                "q0 n = var x if n>0 x++ else x-- x",
            "if n > 0:\n    return 1\nreturn 0\n": "q0 n = n>0?1:0",
            "if n > 0:\n    return 1\n    x = 2\nreturn 0\n":
                "q0 n = if n>0 {return 1 x:=2} 0",
            "return 1\nreturn 0\n": "q0 n = return 1 0",
            "if n > 0:\n    if n > 1:\n        x = 1\nreturn 0\n":
                "q0 n = if n>0 {if n>1 {x:=1}} 0",
            "x = n\nwhile x > 0:\n    if x > 1:\n        x -= 1\n    else:\n        return x\nreturn 0\n":
                "q0 n = x:=n while x>0 if x>1 x-- else return x 0",
            "x = n\nif n > 0:\n    while x > 1:\n        x -= 1\nelse:\n    x += 1\nreturn x\n":
                "q0 n->x=n:if n>0 {while x>1 x--} else x++",
            "table = [0] * 257\ntable[0] = table[0] + 1\nreturn table[0]\n":
                "q0 n = var table[257] table[0]++ table[0]",
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(emitter(source), expected)

    def test_else_stays_with_its_original_condition(self):
        # A colon body ending in a nested if would let the inner if take
        # the outer else. The same rule applies inside an else-if chain.
        branch = ("n < 4:\n    v += 1\n    if n == 0:\n        v = 7\n"
                  "else:\n    v *= 3\nreturn v")
        for header in ("if", "if n == 7:\n    v -= 7\nelif"):
            self.assertIn("if n<4 {v++ if n==0 v=7} else v*=3",
                          emitter(f"v = 2\n{header} {branch}"))
        # A ternary's last operand can also consume an unbraced else.
        nested = ("v = 1\nif n < 2:\n    if n == 0:\n        v += 1\n"
                  "    else:\n        v += 10 // n\nelse:\n    v += n\nreturn v")
        self.assertIn("if n<2 {v+=n==0?1:10/n} else v+=n", emitter(nested))

    def test_contextual_names_keep_their_spelling_and_statement_boundaries(self):
        loop = "u = 1\nwhile u < n:\n    v *= 2\n    u += 1\nreturn v"
        for name in ("all", "sum", "count", "find", "steps", "streak", "perform"):
            self.assertIn(f"v:=({name}) for ", emitter(f"{name} = n\nv = {name}\n" + loop))
        by = ("by = 1\nu = 0\nwhile u < len(s):\n    by += s[u]\n"
              "    u += 1\nreturn by")
        self.assertIn("for u=s {by+=u}", emitter(by, task="edit"))
        self.assertIn("comptime+=1 x:=n", emitter(
            "comptime = n\ncomptime += 1\nx = n\nreturn comptime + x"))

    def test_signed_table_index_literals(self):
        for expr, expected in (
            ("-1", "-1i64"), ("1 + n", "1i64+n"), ("0 - 1 + 2", "0i64-1+2"),
            ("-9223372036854775808", "-9223372036854775808i64"),
            ("n - 1", "n-1"), ("1", "1"),
        ):
            with self.subTest(expr=expr):
                self.assertEqual(emitter(f"table = [0] * 257\nreturn table[{expr}]"),
                                 f"q0 n = var table[257] table[{expected}]")

    def test_scalar_compounds(self):
        for op in ("+", "-", "*", "//", "%"):
            with self.subTest(op=op):
                self.assertEqual(emitter(f"x = 3\nx = x {op} n\nreturn x\n"),
                                 f"q0 n->x=3:x{op[0]}=n")
        self.assertEqual(emitter("x = 3\nx = x + 1\nreturn x\n"), "q0 n->x=3:x++")
        self.assertEqual(emitter("x = 3\nx = n + x\nreturn x\n"), "q0 n->x=3:x=n+x")
        self.assertEqual(
            emitter("table = [0] * 257\nx = 1\nx = x + table[0]\nreturn x\n"),
            "q0 n->x=1:var table[257] x=x+table[0]",
        )

    def test_byte_scans_become_direct_byte_loops(self):
        # V6: a counted accumulation loop becomes a `sum` reduction.
        # When the index is read only as `s[i]`, the clause binds the
        # byte value directly (`sum i=s:`); loops that also use the
        # index itself stay counted (`sum i=#s:`).
        for lo, condition, term, expected in [
            (0, "i < len(s)", "s[i]", "q0 s = sum i=s:i"),
            (0, "i < len(s)", "s[i] * s[i]", "q0 s = sum i=s:i*i"),
            (0, "i < len(s)", "s[s[i]]", "q0 s = sum i=s:s[i]"),
            (0, "i < len(s)", "s[i] + i", "q0 s = sum i=#s:s[i]+i"),
            (0, "i < len(s)", "s[i+1]", "q0 s = sum i=#s:s[i+1]"),
            (0, "i < len(s)", "2", "q0 s = sum i=s:2"),
            (1, "i < len(s)", "s[i]", "q0 s = sum i=1..#s:s[i]"),
            (0, "i + 1 < len(s)", "s[i]", "q0 s = sum i=#s-1:s[i]"),
        ]:
            source = f"v = 0\ni = {lo}\nwhile {condition}:\n    v += {term}\n    i += 1\nreturn v\n"
            with self.subTest(source=source):
                self.assertEqual(emitter(source, task="edit"), expected)

    def test_len_cache_inlined_only_when_cheap(self):
        # A len(s) cache read at most three times emits direct #s reads;
        # hotter, reassigned or pre-read caches keep the declaration.
        self.assertEqual(emitter("size = len(s)\nreturn size\n", task="edit"),
                         "q0 s = #s")
        self.assertEqual(
            emitter("size = len(s)\nx = size + size + size\nreturn x\n", task="edit"),
            "q0 s = x:=#s+#s+#s x")
        self.assertEqual(
            emitter("size = len(s)\nx = size + size + size + size\nreturn x\n",
                    task="edit"),
            "q0 s = size:=#s x:=size+size+size+size x")
        self.assertEqual(
            emitter("size = len(s)\nsize = 1\nreturn size\n", task="edit"),
            "q0 s->size=#s:size=1")
        self.assertEqual(
            emitter("x = size\nsize = len(s)\nreturn x\n", task="edit"),
            "q0 s = var size x:=size size=#s x")

    def test_byte_scan_nested_scopes(self):
        template = ("v = 0\ni = 0\nwhile i < len(s):\n    j = 0\n"
                    "    while j < {}:\n        v += s[i] + s[j]\n        j += 1\n"
                    "    i += 1\ni = 0\nreturn v + s[i]\n")
        self.assertIn("for i=s for j=s v+=i+j var i v+s[i]",
                      emitter(template.format("len(s)"), task="edit"))
        self.assertIn("for i=#s for j=i v+=s[i]+s[j] var i",
                      emitter(template.format("i"), task="edit"))

    def test_rewrite_does_not_mutate_input(self):
        from evaluation.matched.cases import TASKS
        from evaluation.matched.emit import body
        for task in TASKS:
            original = copy.deepcopy(body(task))
            before = [ast.dump(n, include_attributes=False) for n in original]
            adapter.rewrite_tree(original, task)
            after = [ast.dump(n, include_attributes=False) for n in original]
            self.assertEqual(before, after, task)


class V115RewriteTests(unittest.TestCase):
    """Sweat 1.1.5 forms: min=/max=, semicolon-free bodies, var lists."""

    def test_minmax_unguarded_all_comparison_forms(self):
        for cond in ("n + 1 < v", "n + 1 <= v", "v > n + 1", "v >= n + 1"):
            with self.subTest(cond=cond):
                self.assertEqual(
                    emitter(f"v = 10\nif {cond}:\n    v = n + 1\nreturn v\n"),
                    "q0 n->v=10:v min=n+1")
        for cond in ("n + 1 > v", "n + 1 >= v", "v < n + 1", "v <= n + 1"):
            with self.subTest(cond=cond):
                self.assertEqual(
                    emitter(f"v = 10\nif {cond}:\n    v = n + 1\nreturn v\n"),
                    "q0 n->v=10:v max=n+1")

    def test_minmax_guarded_keeps_short_circuit_shape(self):
        # The absorbed comparison is the last `&&` conjunct, so its RHS
        # (here a table read that would trap for n < 4) is still evaluated
        # only when every earlier conjunct holds.
        self.assertEqual(
            emitter(
                "table = [0] * 257\ntable[0] = 5\nv = 9\ni = n\n"
                "if i >= 4 and table[i - 4] + 1 < v:\n"
                "    v = table[i - 4] + 1\nreturn v\n"),
            "q0 n->v=9:var table[257] table[0]=5 i:=n "
            "if i>=4 v min=table[i-4]+1")
        self.assertEqual(
            emitter(
                "v = 9\nif n > 0 and n < 10 and n + 1 < v:\n"
                "    v = n + 1\nreturn v\n"),
            "q0 n->v=9:if n>0&&n<10 v min=n+1")
        self.assertEqual(
            emitter(
                "v = 9\nif n > 0 and v < n + 1:\n    v = n + 1\nreturn v\n"),
            "q0 n->v=9:if n>0 v max=n+1")

    def test_minmax_rejections(self):
        cases = {
            # else branch present
            "v = 10\nif n < v:\n    v = n\nelse:\n    v = 1\nreturn v\n":
                "q0 n->v=10:v=n<v?n:1",
            # multi-statement body
            "v = 10\nx = 1\nif n < v:\n    x = n\n    v = n\nreturn v + x\n":
                "q0 n = v:=10 x:=1 if n<v {x=n v=n} v+x",
            # subscript (table element) target, not a plain name
            "table = [0] * 257\nif n < table[0]:\n    table[0] = n\nreturn table[0]\n":
                "q0 n = var table[257] if n<table[0] table[0]=n table[0]",
            # compared expression differs from assigned expression
            "v = 10\nif n < v:\n    v = n + 1\nreturn v\n":
                "q0 n->v=10:if n<v v=n+1",
            # equality comparisons are not ordering comparisons
            "v = 10\nif n == v:\n    v = n\nreturn v\n":
                "q0 n->v=10:if n==v v=n",
            "v = 10\nif n != v:\n    v = n\nreturn v\n":
                "q0 n->v=10:if n!=v v=n",
            # undeclared LHS: not rewritten; the emitter hoists `var v`
            # and keeps the original guarded assignment.
            "if n < v:\n    v = n\nreturn v\n":
                "q0 n = var v if n<v v=n v",
            # declared only inside an earlier branch: not visible here
            "if n > 0:\n    v = 1\nif n < v:\n    v = n\nreturn v\n":
                "q0 n = var v if n>0 v=1 if n<v v=n v",
            # assigned expression is the target itself
            "v = 10\nif v < v:\n    v = v\nreturn v\n":
                "q0 n->v=10:if v<v v=v",
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                rendered = emitter(source)
                self.assertEqual(rendered, expected)
                self.assertNotIn(" min=", rendered)
                self.assertNotIn(" max=", rendered)

    def test_minmax_inside_counted_loop(self):
        self.assertEqual(
            emitter(
                "v = 10\ni = 0\nwhile i < n:\n"
                "    if i < v:\n        v = i\n    i += 1\nreturn v\n"),
            "q0 n = min(10) i=n:i")

    def test_semicolon_free_and_continuation_boundaries(self):
        cases = {
            # `;` kept: a following `-` would extend the previous RHS.
            "x = 5\nx -= 1\nreturn -x\n": "q0 n = x:=5 x--; -x",
            "if n > 0:\n    return 1\nreturn -1\n":
                "q0 n = n>0?1:-1",
            "x = 0\nif n > 0:\n    x += 1\nreturn -x\n":
                "q0 n = var x if n>0 x++; -x",
            # `;` kept before a parenthesized tail expression.
            "x = 1\nx += 1\nreturn (x + n) * 2\n":
                "q0 n = x:=1 x++; (x+n)*2",
            # Dropped before identifier/digit statements.
            "x = 5\nx -= 1\nreturn x - n\n": "q0 n = x:=5 x-- x-n",
            "if n > 0:\n    return 1\nreturn 0\n":
                "q0 n = n>0?1:0",
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(emitter(source), expected)

    def test_var_list_merging_and_scope(self):
        cases = {
            "x = 0\ny = 0\nz = 1\nreturn x + y + z\n":
                "q0 n = var x,y z:=1 x+y+z",
            "a = 0\nb = 0\nc = 0\nreturn a + b + c\n":
                "q0 n = var a,b,c a+b+c",
            # Non-consecutive declarations are not merged.
            "x = 0\nz = 1\ny = 0\nreturn x + y + z\n":
                "q0 n = var x z:=1 var y x+y+z",
            # Both merged names remain in scope and assignable.
            "x = 0\ny = 0\nx = 3\ny = 4\nreturn x + y\n":
                "q0 n = var x,y x=3 y=4 x+y",
            # `var table[257]` merges with an adjacent zero-init `var`.
            "table = [0] * 257\nx = 0\nreturn table[x]\n":
                "q0 n = var table[257],x table[x]",
            "x = 0\ntable = [0] * 257\nreturn table[x]\n":
                "q0 n = var x,table[257] table[x]",
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(emitter(source), expected)

    def test_minmax_and_varlist_compiled_probes(self):
        if COMPILER is None:
            self.skipTest("pass --compiler or set SWEAT_COMPILER to compile probes")

        def build_and_run(name, kernel, expr, want_rc=0, want_out=None):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                src = root / f"{name}.swt"
                src.write_text(
                    "module probe\nuse std.io (println)\n\n" + kernel
                    + "\n\nfn main() io -> Unit {\n  println(\"{" + expr + "}\")\n}\n")
                binary = root / name
                run_checked(
                    [COMPILER, "build", src, "--release", "--strip",
                     "--forbid-unsafe", "--no-cache", "-o", binary],
                    root, work_environment(root), 180, f"{name} build")
                result = subprocess.run([binary], cwd=root, capture_output=True,
                                        text=True, timeout=10)
                self.assertEqual(result.returncode, want_rc, result.stderr)
                if want_out is not None:
                    self.assertEqual(result.stdout, want_out)
                    self.assertEqual(result.stderr, "")
                else:
                    self.assertEqual(result.stdout, "")

        # Guarded min=: for n < 4 the table index must never be evaluated.
        kernel = emitter(
            "table = [0] * 257\ntable[0] = 5\nv = 9\ni = n\n"
            "if i >= 4 and table[i - 4] + 1 < v:\n"
            "    v = table[i - 4] + 1\nreturn v\n")
        self.assertIn("if i>=4 v min=table[i-4]+1", kernel)
        build_and_run("guarded", kernel, "q0(0) + q0(3) * 10 + q0(4) * 100",
                      want_out="699\n")
        # Unguarded trap: division by zero in E traps exactly once via =.
        kernel = emitter(
            "v = 10\nif 100 // (n - 2) < v:\n    v = 100 // (n - 2)\nreturn v\n")
        self.assertEqual(kernel, "q0 n->v=10:v min=100/(n-2)")
        build_and_run("trap", kernel, "q0(2)", want_rc=101)
        build_and_run("nontrap", kernel, "q0(102)", want_out="1\n")
        # Equality: min with an equal value is the identity on v.
        kernel = emitter("v = 5\nif n <= v:\n    v = n\nreturn v\n")
        build_and_run("equal", kernel, "q0(5) + q0(3) * 10 + q0(9) * 100",
                      want_out="535\n")
        # Merged var list compiles with both names live.
        kernel = emitter("a = 0\nb = 0\na = n\nb = n + 2\nreturn a + b\n")
        self.assertIn("var a,b", kernel)
        build_and_run("varlist", kernel, "q0(10)", want_out="22\n")


class V2IterationRewriteTests(unittest.TestCase):
    """Sweat 1.1.5 V2 forms: byte/indexed loops, strided loops, mixed var."""

    def test_byte_binding_drops_index_when_unused_after(self):
        self.assertEqual(
            emitter("v = 0\ni = 0\nwhile i < len(s):\n    x = s[i]\n"
                    "    v += x\n    i += 1\nreturn v\n", task="edit"),
            "q0 s = sum x=s:x")

    def test_byte_binding_keeps_index_when_used_after(self):
        self.assertEqual(
            emitter("v = 0\ni = 0\nwhile i < len(s):\n    x = s[i]\n"
                    "    v += x + i\n    i += 1\nreturn v\n", task="edit"),
            "q0 s = sum i,x=s:x+i")
        # A later `s[i-1]` read also keeps the indexed form.
        self.assertEqual(
            emitter("v = 0\ni = 0\nwhile i < len(s):\n    x = s[i]\n"
                    "    if i > 0:\n        v += x - s[i-1]\n    i += 1\nreturn v\n",
                    task="edit"),
            "q0 s = sum i,x=s if i>0:x-s[i-1]")

    def test_strided_loops(self):
        self.assertEqual(
            emitter("v = 0\ni = 0\nwhile i < len(s):\n    v += s[i]\n"
                    "    i += 2\nreturn v\n", task="edit"),
            "q0 s = sum i=#s by 2:s[i]")
        self.assertEqual(
            emitter("v = 0\ni = 2\nwhile i + 2 < len(s):\n    v += s[i]\n"
                    "    i += 2\nreturn v\n", task="edit"),
            "q0 s = sum i=2..#s-2 by 2:s[i]")
        self.assertEqual(
            emitter("v = 0\ni = 0\nwhile i < 100:\n    v += i\n"
                    "    i += 2\nreturn v\n"),
            "q0 n = sum i=100 by 2:i")
        # An unknown bound near Int.max cannot prove the +2 step safe:
        # the loop stays a `while`, exactly as the step-1 proofs require.
        self.assertEqual(
            emitter("v = 0\ni = 0\nwhile i < n:\n    v += i\n"
                    "    i += 2\nreturn v\n"),
            "q0 n->v=var i while i<n:v+=i i+=2")
        self.assertEqual(
            rules("i = 0\nwhile i < n:\n    i += 2\nreturn 0\n"), [])

    def test_strides_need_the_last_step_and_the_next_test_to_fit(self):
        m = adapter.INT_MAX
        # The step reaches Int.max; it is the *next comparison* that traps.
        offset = f"i = {m - 2}\nwhile i + 1 < {m}:\n    i += 2\nreturn 0"
        self.assertEqual(rules(offset), [])
        self.assertEqual(rules(offset.replace(f"< {m}", f"< {m - 1}")), ["offset"])
        self.assertEqual(rules(offset.replace("+= 2", "+= 1")), ["offset"])
        # The body would trap at Int.max, but stepping from Int.max-1
        # overflows before we ever get there.
        inclusive = f"i = {m - 1}\nwhile i <= n:\n    v = i + 1\n    i += 2\nreturn v"
        self.assertEqual(rules(inclusive), [])
        self.assertEqual(rules(inclusive.replace("+= 2", "+= 1")),
                         ["inclusive_body_dominates_exit"])
        self.assertEqual(rules(inclusive.replace("<= n", f"<= {m - 2}")), ["inclusive_literal"])

    def test_byte_iteration_needs_an_earlier_length_definition(self):
        loop = "v = 0\ni = 0\nwhile i < size:\n    v += s[i]\n    i += 1\n"
        self.assertIn("for i=size", emitter(loop + "size = len(s)\nreturn v", task="edit"))
        self.assertIn("sum i=s:i", emitter("size = len(s)\n" + loop + "return v", task="edit"))

    def test_v3_named_result_colon_bodies_and_hash_len(self):
        # A zero-initialized accumulator returned last becomes `->name=`;
        # a multi-statement control body in tail position becomes a
        # `:` body; len(s) reads emit as `#s`.
        self.assertEqual(
            emitter("v = 0\nx = n\nwhile x > 0:\n    x = x // 5\n"
                    "    v += x\nreturn v\n"),
            "q0 n->v=x:=n while x>0:x/=5 v+=x")
        self.assertEqual(
            emitter("v = 0\nx = n\nwhile x > 0:\n    x = x // 5\n"
                    "    v += x\nreturn x\n"),
            "q0 n->x=n:var v while x>0:x/=5 v+=x")
        self.assertEqual(
            emitter("v = 0\nif n > 0:\n    v += 2\n    v += 3\nelse:\n"
                    "    v += 4\n    v += 5\nreturn v\n"),
            "q0 n->v=if n>0:v+=2 v+=3 else:v+=4 v+=5")
        self.assertEqual(
            emitter("v = 0\nreturn len(s)\n", task="edit"),
            "q0 s = var v #s")

    def test_v4_for_eq_canonical_eq_and_named_init(self):
        # V4: every loop emits `for pat = iter`, every short kernel
        # emits the canonical `=` (a plain declaration is spaced
        # `q0 s = ...`, a named result stays glued `q0 n->v=...`;
        # GAP-26), and an accumulator whose first binding is
        # a simple entry-safe initializer (literal, `n`, or `#s`)
        # declares `->name=init:` instead of `->name=`.
        self.assertEqual(
            emitter("v = 1\ni = 2\nwhile i <= n:\n    v *= i\n"
                    "    i += 1\nreturn v\n"),
            "q0 n->v=1:i:=2 while i<=n:v*=i i++")
        self.assertEqual(
            emitter("v = n\nx = n\nwhile x > 0:\n    x = x // 5\n"
                    "    v += x\nreturn v\n"),
            "q0 n->v=n:x:=n while x>0:x/=5 v+=x")
        self.assertEqual(
            emitter("size = len(s)\ni = 1\nwhile i < size:\n"
                    "    i += 1\nreturn size\n", task="edit"),
            "q0 s->size=#s:for i=1..#s {}")
        self.assertEqual(
            emitter("v = 0\ni = 0\nwhile i < len(s):\n    v += i\n"
                    "    i += 1\nreturn v\n", task="edit"),
            "q0 s = sum i=#s:i")

    def test_strided_compiled_probe(self):
        if COMPILER is None:
            self.skipTest("pass --compiler or set SWEAT_COMPILER to compile probes")
        kernel = emitter("v = 0\ni = 0\nwhile i < 100:\n    v += i\n"
                         "    i += 2\nreturn v\n")
        self.assertIn("by 2", kernel)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            src = root / "step2.swt"
            src.write_text(
                "module probe\nuse std.io (println)\n\n" + kernel
                + "\n\nfn main() io -> Unit {\n  println(\"{q0(0)}\")\n}\n")
            binary = root / "step2"
            run_checked(
                [COMPILER, "build", src, "--release", "--strip",
                 "--forbid-unsafe", "--no-cache", "-o", binary],
                root, work_environment(root), 180, "step2 build")
            result = subprocess.run([binary], cwd=root, capture_output=True,
                                    text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "2450\n")


class GuardSemanticsTests(unittest.TestCase):
    """SPEC 12.4 guard shielding: a reduction guard skips the whole body
    (preceding statements included), so only an ``if`` wrapping both the
    pre-statements and the update may become a guard. Outside-prefix
    forms fold the predicate into the tail (``count``/``sum``) or stay
    ordinary loops (``max``, decrements, nonzero sum seeds)."""

    def test_outside_prefix_count_predicate_becomes_tail(self):
        # The toggle runs on every iteration; putting it under the comma
        # guard would never toggle on a quote byte (csv_fields shape).
        self.assertEqual(
            emitter("q = 0\nv = 0\ni = 0\nwhile i < len(s):\n"
                    "    if s[i] == 34:\n        q = 1 - q\n"
                    "    if s[i] == 44 and q == 0:\n        v += 1\n"
                    "    i += 1\nreturn v\n", task="edit"),
            "q0 s = var q count i=s:if i==34 q=1-q i==44&&q==0")

    def test_outside_prefix_sum_tail_is_conditional(self):
        self.assertEqual(
            emitter("v = 0\ni = 0\nwhile i < n:\n    x = i * 2\n"
                    "    if i > 1:\n        v += x\n    i += 1\nreturn v\n"),
            "q0 n = sum i=n:x:=i*2 i>1?x:0")

    def test_inside_if_prefix_keeps_guard(self):
        # Pre-statements inside the update's `if` are shielded by the
        # guard exactly as written, so the guard form is exact.
        self.assertEqual(
            emitter("v = 0\ni = 0\nwhile i < n:\n    if i > 1:\n"
                    "        x = i * 2\n        v += x + x\n    i += 1\nreturn v\n"),
            "q0 n = sum i=n if i>1:x:=i*2 x+x")

    def test_reduction_tail_cannot_continue_a_prefix_statement(self):
        src = "v = 0\ni = 0\nwhile i < n:\n    x = i\n    v += {}\n    i += 1\nreturn v"
        for tail, expected in [("-x", "x:=i; -x"), ("(x+1)*2", "x:=i; (x+1)*2"),
                               ("x+1", "x:=i x+1")]:
            self.assertEqual(emitter(src.format(tail)), "q0 n = sum i=n:" + expected)

    def test_fused_prefix_requires_a_private_scan_counter(self):
        loop = ("v = 0\ni = 0\nwhile i < n:\n    j = 0\n"
                "    while j < 2 and n > 0:\n        j += 1\n    if j == 2:\n"
                "        v += 1\n    i += 1\n")
        self.assertIn("all j=2:", emitter(loop + "return v"))
        for outer in ("", "j = 9\n"):
            for term in ("v+j", "j+v"):
                self.assertIn("while j<2", emitter(outer + loop + "return " + term))
        # The inner count can also be materialized inside an outer sum.
        nested = ("z = 0\nk = 0\nwhile k < 2:\n" +
                  "".join("    " + line for line in loop.splitlines(keepends=True)) +
                  "    z += v + j\n    k += 1\nreturn z")
        self.assertIn("while j<2", emitter(nested))

    def test_nested_search_preserves_the_previous_scan_for_the_next_initializer(self):
        loop = ("i = 0\nwhile i < 2:\n    k = {}\n    while k < 1:\n"
                "        j = 0\n        while j < 2 and j <= i:\n            j += 1\n"
                "        if j == 2:\n            return 1\n        k += 1\n"
                "    i += 1\nreturn 0")
        self.assertIn("any j=2:", emitter(loop.format("0")))
        # The first scan leaves j at one. Reusing the value from entry
        # would either run k's loop again or skip a division by zero.
        for start in ("j", "0 // (1 - j)"):
            self.assertIn("while j<2", emitter("j = n\n" + loop.format(start)))

    def test_outside_prefix_max_folds_seed_into_tail(self):
        # window shape: `v += digit` runs before the `i >= 4` test, so a
        # guarded max would skip the accumulation for i < 4. The tail
        # fold keeps the pre-statements and yields the seed while the
        # guard is false; the accumulator starts at the seed and only
        # rises, so the fallback is a no-op (V7).
        self.assertEqual(
            emitter("v = 0\nbest = 0\ni = 0\nwhile i < n:\n    v += i\n"
                    "    if i >= 2 and v > best:\n        best = v\n"
                    "    i += 1\nreturn best\n"),
            "q0 n = var v max i=n:v+=i i>=2?v:0")
        # A negative literal seed folds the same way.
        self.assertEqual(
            emitter("v = 0\nbest = -5\ni = 0\nwhile i < n:\n    v += i\n"
                    "    if i > 100 and v > best:\n        best = v\n"
                    "    i += 1\nreturn best\n"),
            "q0 n = var v max(-5) i=n:v+=i i>100?v:-5")
        # A seed that is not entry-safe cannot be re-evaluated as the
        # fallback, so the loop stays ordinary.
        self.assertIn("if i>=2 best max=v", emitter(
            "v = 0\nw = n\nbest = w + 1\ni = 0\nwhile i < n:\n    v += i\n"
            "    if i >= 2 and v > best:\n        best = v\n"
            "    i += 1\nreturn best\n"))

    def test_descending_search_order_preserved(self):
        # The outer search still descends with its early exit; only the
        # inner prefix scan becomes an `all` test (V7), never a reversed
        # ascending `max` scan.
        rendered = emitter(
            "size = len(s)\nk = size - 1\nwhile k > 0:\n    i = 0\n"
            "    while i < k and s[i] == s[size - k + i]:\n        i += 1\n"
            "    if i == k:\n        return k\n    k -= 1\nreturn 0\n",
            task="border")
        self.assertEqual(
            rendered,
            "q0 s = k:=#s-1 while k>0 {if (all i=k:s[i]==s[#s-k+i]) "
            "return k k--} 0")
        self.assertNotIn("max k=", rendered)

    def test_prefix_search_becomes_all_test(self):
        # period shape: the start is the enclosing counted-loop variable,
        # which is below the shared bound inside the loop body.
        self.assertEqual(
            emitter("size = len(s)\ni = 1\nwhile i < size:\n"
                    "    j = i\n"
                    "    while j < size and s[j] == s[j - i]:\n        j += 1\n"
                    "    if j == size:\n        return i\n    i += 1\n"
                    "return size\n", task="period"),
            "q0 s = find(#s) i=1..#s:all j=i..#s:s[j]==s[j-i]")

    def test_prefix_search_rejections(self):
        # INIT <= bound unprovable: an empty range would disagree with
        # the while exiting at INIT != bound.
        self.assertIn("while j<3&&n>0 j++", emitter(
            "j = n + 1\ni = 0\nwhile i < n:\n"
            "    while j < 3 and n > 0:\n        j += 1\n"
            "    if j == 3:\n        return 1\n    i += 1\nreturn 0\n"))
        # The scan variable is read after the pattern.
        self.assertIn("while j<#s&&s[j]==s[j-i] j++", emitter(
            "size = len(s)\ni = 1\nwhile i < size:\n"
            "    j = i\n"
            "    while j < size and s[j] == s[j - i]:\n        j += 1\n"
            "    if j == size:\n        return i\n    i += 1\nreturn j\n",
            task="period"))
        # The returned value reads the scan variable, which an `all`
        # clause does not bind outside its test.
        self.assertIn("if j==#s return j", emitter(
            "size = len(s)\ni = 1\nwhile i < size:\n"
            "    j = i\n"
            "    while j < size and s[j] == s[j - i]:\n        j += 1\n"
            "    if j == size:\n        return j\n    i += 1\nreturn 0\n",
            task="period"))
        # Reassignment before the pattern invalidates the start proof.
        self.assertIn("while j<size&&s[j]==s[j-i] j++", emitter(
            "size = len(s)\ni = 1\nwhile i < size:\n"
            "    if s[0] == 0:\n        i = size + 5\n"
            "    j = i\n"
            "    while j < size and s[j] == s[j - i]:\n        j += 1\n"
            "    if j == size:\n        return i\n    i += 1\nreturn 0\n",
            task="period"))

    def test_prefix_search_facts_do_not_cross_backedges(self):
        # `start <= n` holds on entry, but `start += 10` later in the
        # body makes it stale on the next iteration (start jumps past
        # n, the scan exits at once with j != n, and no return fires).
        # Only facts re-established at each loop entry may be used, so
        # the scan stays a while.
        rendered = emitter(
            "start = 1\nk = 3\nif start <= n:\n    while k > 0:\n"
            "        j = start\n"
            "        while j < n and j < 2:\n            j += 1\n"
            "        if j == n:\n            return 1\n"
            "        start += 10\n        k -= 1\nreturn 0\n")
        self.assertIn("while j<n&&j<2 j++", rendered)
        self.assertNotIn("all j=", rendered)
        # Negative literals are compared by signed value, not spelling:
        # start -1 against `k > 0` folds, against `k > -5` it must not.
        self.assertIn("if (all j=-1..k:j<2) return 1", emitter(
            "k = n\nwhile k > 0:\n    j = -1\n"
            "    while j < k and j < 2:\n        j += 1\n"
            "    if j == k:\n        return 1\n    k -= 1\nreturn 0\n"))
        self.assertIn("while j<k&&j<2 j++", emitter(
            "k = n\nwhile k > -5:\n    j = -1\n"
            "    while j < k and j < 2:\n        j += 1\n"
            "    if j == k:\n        return 1\n    k -= 1\nreturn 0\n"))
        # Both bounds negative literals: -3 <= -1 folds.
        self.assertIn("if (all j=-3..-1:j<2) return 1", emitter(
            "k = n\nwhile k > 0:\n    j = -3\n"
            "    while j < -1 and j < 2:\n        j += 1\n"
            "    if j == -1:\n        return 1\n    k -= 1\nreturn 0\n"))

    def test_same_expr_is_structural(self):
        same = adapter._same_expr
        self.assertTrue(same(ast.parse("x + 1").body[0].value,
                             ast.parse("x + 1").body[0].value))
        self.assertFalse(same(ast.Constant(True), ast.Constant(1)))
        self.assertTrue(same(ast.Name(id="x", ctx=ast.Load()),
                             ast.Name(id="x", ctx=ast.Store())))
        self.assertFalse(same(
            adapter.Tern(ast.Constant(True), ast.Constant(1), ast.Constant(0)),
            adapter.Reduction("all", [], None, [], ast.Constant(1), None)))

    def test_v7_compiled_probes(self):
        if COMPILER is None:
            self.skipTest("pass --compiler or set SWEAT_COMPILER to compile probes")

        def build_and_run(name, kernel, expr, want_rc=0, want_out=None):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                src = root / f"{name}.swt"
                src.write_text(
                    "module probe\nuse std.io (println)\n\n" + kernel
                    + "\n\nfn main() io -> Unit {\n  println(\"{" + expr + "}\")\n}\n")
                binary = root / name
                run_checked(
                    [COMPILER, "build", src, "--release", "--strip",
                     "--forbid-unsafe", "--no-cache", "-o", binary],
                    root, work_environment(root), 180, f"{name} build")
                result = subprocess.run([binary], cwd=root, capture_output=True,
                                        text=True, timeout=10)
                self.assertEqual(result.returncode, want_rc, result.stderr)
                if want_out is not None:
                    self.assertEqual(result.stdout, want_out)
                    self.assertEqual(result.stderr, "")

        # Outside-guard max: E traps at i == 1 and must never be
        # evaluated while the guard is false; the negative seed must
        # survive when the guard never holds.
        kernel = emitter(
            "v = 0\nbest = 0\ni = 0\nwhile i < n:\n    v += i\n"
            "    if i >= 2 and 10 // (i - 1) > best:\n"
            "        best = 10 // (i - 1)\n    i += 1\nreturn best\n")
        self.assertIn("i>=2?10/(i-1):0", kernel)
        build_and_run("v7trap", kernel, "q0(4) + q0(2) * 100", want_out="10\n")
        kernel = emitter(
            "v = 0\nbest = -5\ni = 0\nwhile i < n:\n    v += i\n"
            "    if i > 100 and v > best:\n        best = v\n"
            "    i += 1\nreturn best\n")
        self.assertIn("max(-5)", kernel)
        build_and_run("v7seed", kernel, "q0(3) + 10 * q0(0)", want_out="-55\n")
        # Prefix search: the descending scan still returns the first
        # bound the inner condition reaches, in the original order.
        kernel = emitter(
            "k = n - 1\nwhile k > 0:\n    j = 0\n"
            "    while j < k and j < 10:\n        j += 1\n"
            "    if j == k:\n        return k\n    k -= 1\nreturn 0\n")
        self.assertIn("if (all j=k:j<10) return k", kernel)
        build_and_run("v7prefix", kernel,
                      "q0(5) + 10 * q0(100) + 100 * q0(1) + 1000 * q0(0)",
                      want_out="104\n")

    def test_update_not_hoisted_over_trailing_statements(self):
        # The trapping update must stay ahead of the trailing store:
        # hoisting the update into a reduction tail ahead of the prefix
        # would evaluate the store first and change the trap.
        self.assertEqual(
            emitter("table = [0] * 257\nv = 0\ni = 0\nwhile i < 3:\n"
                    "    v += 10 // i\n    table[300] = 1\n    i += 1\nreturn v\n"),
            "q0 n->v=var table[257] for i=3:v+=10/i table[300]=1")

    def test_decrement_and_nonzero_seed_sum_not_folded(self):
        # `init - sum(...)` would compute INT_MIN + 1 without trapping;
        # the sequential form traps on the first subtraction.
        self.assertEqual(
            emitter("v = 0\ni = 0\nwhile i < 2:\n    if i == 0:\n"
                    "        v -= -9223372036854775808\n    else:\n"
                    "        v -= 1\n    i += 1\nreturn v\n"),
            "q0 n->v=for i=2 v-=i==0?-9223372036854775808:1")
        self.assertEqual(
            emitter("v = 9223372036854775807\ni = 0\nwhile i < n:\n"
                    "    v += i\n    i += 1\nreturn v\n"),
            "q0 n->v=9223372036854775807:for i=n v+=i")


class AbsByteAndSubstitutionTrapTests(unittest.TestCase):
    """`.abs()` only over provably non-`Int.min` byte arithmetic (the
    official byte-difference shape keeps it); byte-element bindings
    stay counted loops when the element outlives the loop or is
    stored to; reduction substitution into a return expression is
    materialized at the loop position whenever the accumulator load
    is not evaluated first and unconditionally there."""

    def test_abs_only_when_int_min_impossible(self):
        # `v -= INT_MIN` is in range for v < 0; `.abs()` would trap.
        self.assertEqual(
            emitter("v = n\nif n < 0:\n    v -= n\nelse:\n    v += n\nreturn v\n"),
            "q0 n->v=n:if n<0 v-=n else v+=n")
        # `#s` has no `.abs()` method.
        self.assertEqual(
            emitter("v = 5\nif len(s) < 0:\n    v -= len(s)\n"
                    "else:\n    v += len(s)\nreturn v\n", task="edit"),
            "q0 s->v=5:if #s<0 v-=#s else v+=#s")
        # A name assigned once from a byte difference keeps the fold.
        self.assertEqual(
            emitter("v = 5\ni = 1\nd = s[i] - s[i - 1]\n"
                    "if d < 0:\n    v -= d\nelse:\n    v += d\nreturn v\n",
                    task="edit"),
            "q0 s->v=5:i:=1 v+=(s[i]-s[i-1]).abs()")

    def test_return_abs_preserves_checked_negation(self):
        self.assertEqual(emitter("if n < 0:\n    return -n\nreturn n"), "q0 n = n.abs()")
        self.assertNotIn(".abs()", emitter("if n < 0:\n    return -n\nreturn 0"))
        self.assertEqual(
            emitter("size = len(s)\nif size < 0:\n    return -size\nreturn size", task="edit"),
            "q0 s = #s<0?-#s:#s")

    def test_inline_update_preserves_order_and_single_use(self):
        self.assertEqual(emitter("v = 0\nx = n * 2\nv += n * x\nreturn v"),
                         "q0 n->v=v+=n*(n*2)")
        self.assertEqual(emitter("v = 1\nx = n + 1\nif x > v:\n    v = x\nreturn v"),
                         "q0 n->v=1:v max=n+1")
        self.assertIn("d:=s[i] v+=10/(i-2)+d", emitter(
            "v = 0\ni = 2\nd = s[i]\nv += 10 // (i - 2) + d\nreturn v", task="edit"))
        for update in ("v += x + x", "if n > 1:\n    v += x", "x += 1\nv += x",
                       "v += 1\nv += x", "table[0] += x"):
            self.assertIn("x:=n*2", emitter(
                "table = [0] * 257\nv = 0\nx = n * 2\n" + update + "\nreturn v"), update)

    def test_literal_membership_preserves_order(self):
        def cond(test):
            return emitter(f"if {test}:\n    return 1\nreturn 0")
        self.assertEqual(cond("n == 10 or n == 2 or n == 3"), "q0 n = n in [10, 2, 3]?1:0")
        for test in ("n == 1 or n == 2", "n == 1 or n == 2 or n == 1",
                     "n == 1 or n == 2 or n + 1 == 3", "n == 1 or n == 2 or n == n"):
            self.assertNotIn(" in [", cond(test))

    def test_byte_element_outliving_or_stored_stays_counted(self):
        self.assertEqual(
            emitter("i = 0\nwhile i < len(s):\n    x = s[i]\n    i += 1\n"
                    "return x\n", task="edit"),
            "q0 s = var x for i=#s x=s[i] x")
        self.assertEqual(
            emitter("v = 0\ni = 0\nwhile i < len(s):\n    x = s[i]\n"
                    "    x = x + 1\n    v = x\n    i += 1\nreturn v\n",
                    task="edit"),
            "q0 s->v=for i=#s:x:=s[i] x++ v=x")

    def test_reduction_clause_and_prefix_vars_in_return(self):
        # The byte element is a clause variable: it cannot be read
        # after the reduction, so the counted clause keeps `x` as a
        # plain prefix variable (hoisted; its last value persists).
        self.assertEqual(
            emitter("v = 0\ni = 0\nwhile i < len(s):\n    x = s[i]\n"
                    "    v += x + i\n    i += 1\nreturn v + x\n", task="edit"),
            "q0 s = var x; (sum i=#s:x=s[i] x+i)+x")
        self.assertEqual(
            emitter("v = 0\ni = 0\nwhile i < n:\n    y = i + 1\n"
                    "    x = y * 2\n    v += x\n    i += 1\nreturn v + x\n"),
            "q0 n = var x; (sum i=n:y:=i+1 x=y*2 x)+x")

    def test_reduction_used_as_an_index_stays_outside_brackets(self):
        src = ("table = [0] * 257\nv = 0\ni = 0\nwhile i < n:\n"
               "    v += 2\n    i += 1\nreturn ")
        for index in ("v", "-v", "v+1", "1+table[v]", "v+1//n"):
            with self.subTest(index=index):
                self.assertIn("v:=(sum i=n:2) table[", emitter(src + f"table[{index}]"))
        self.assertIn("v:=(sum i=s:i-48) s[v]", emitter(
            "v = 0\ni = 0\nwhile i < len(s):\n    v += s[i] - 48\n"
            "    i += 1\nreturn s[v]", task="edit"))
        # An unrelated subscript still allows reduction substitution.
        # Ordinary arithmetic can still inline into the index itself.
        self.assertIn("(sum i=n:2)+table[n]", emitter(src + "v + table[n]"))
        self.assertIn("v+=table[1i64/n]", emitter(
            "table = [0] * 257\nv = 0\nx = 1 // n\nv += table[x]\nreturn v"))

    def test_guard_sees_previous_value_before_prefix(self):
        self.assertEqual(
            emitter("v = 0\ni = 0\nwhile i < len(s):\n    if x > 0:\n"
                    "        x = s[i]\n        v += 1\n    i += 1\nreturn v\n", task="edit"),
            "q0 s = var x count i=s if x>0:x=i true")

    def test_nested_loop_bindings_and_mutations(self):
        nested = ("    j = 0\n    while j < len(s):\n        k = 0\n"
                  "        while k < len(s):\n            v += {} + {}\n"
                  "            k += 1\n        j += 1\n    i += 1\nreturn v\n")
        head = "v = 0\ni = 0\nwhile i < len(s):\n"
        self.assertEqual(
            emitter(head + nested.format("i", "s[k]"), task="edit"),
            "q0 s = sum i=#s for j=s for k=s:i+k")
        self.assertEqual(
            emitter(head + "    b = s[i]\n" + nested.format("b", "i"), task="edit"),
            "q0 s = sum i,b=s for j=s for k=s:b+i")
        self.assertEqual(
            emitter(head + "    b = s[i]\n    j = 0\n    while j < len(s):\n"
                    "        if s[j] > b:\n            b = s[j]\n        j += 1\n"
                    "    v += b\n    i += 1\nreturn v\n", task="edit"),
            "q0 s = sum i=#s:b:=(max(s[i]) j=s:j) b")

    def test_nonzero_count_seed_requires_single_bounded_range(self):
        byte = adapter.ByteFor("i", [])
        end = ast.parse("len(s)", mode="eval").body
        start = adapter.ForRange("j", ast.Constant(0), end, False, [])
        allowed = adapter._count_seed_ok
        self.assertTrue(allowed(ast.Constant(0), [byte, start]))
        for seed in (ast.Constant(1), ast.parse("-9223372036854775807", mode="eval").body):
            self.assertTrue(allowed(seed, [byte]))
            self.assertTrue(allowed(seed, [start]))
            self.assertFalse(allowed(seed, [byte, start]))
            self.assertFalse(allowed(seed, [start._replace(inclusive=True)]))
            self.assertTrue(allowed(seed, [start._replace(init=ast.Constant(1), inclusive=True)]))
            for origin in ("-9223372036854775808", "0 - len(s)", "x"):
                self.assertFalse(allowed(seed, [start._replace(init=ast.parse(origin, mode="eval").body)]))

    def test_materialized_accumulator_not_read_in_own_loop(self):
        self.assertEqual(
            emitter("v = 0\ni = 0\nwhile i < n:\n    a = 0\n    j = 0\n"
                    "    while j < 4:\n        if a < 2:\n            a += 1\n"
                    "        j += 1\n    v += a\n    i += 1\nreturn v\n"),
            "q0 n = sum i=n:var a for j=4 if a<2 a++ a")

    def test_count_seed_and_substitution_trap_order(self):
        # A large literal seed over a literal bound would defer the
        # crossing overflow behind the third iteration's trap.
        self.assertEqual(
            emitter("v = 9223372036854775806\ni = 0\nwhile i < 4:\n"
                    "    x = 10 // (2 - i)\n    v += 1\n    i += 1\nreturn v\n"),
            "q0 n->v=9223372036854775806:for i=4:x:=10/(2-i) v++")
        # Accumulator behind a trapping left operand, and behind a
        # ternary branch: materialize at the loop position instead of
        # substituting behind `table[300]` / the branch condition.
        self.assertEqual(
            emitter("table = [0] * 257\nv = 0\ni = 0\nwhile i < 3:\n"
                    "    x = 10 // (i - 1)\n    v += x\n    i += 1\n"
                    "return table[300] + v\n"),
            "q0 n = var table[257] v:=(sum i=3:10/(i-1)) table[300]+v")
        self.assertEqual(
            emitter("v = 0\ni = 0\nwhile i < 3:\n    x = 10 // (i - 1)\n"
                    "    v += x\n    i += 1\nif n > 0:\n    return v\n"
                    "return 7\n"),
            "q0 n = v:=(sum i=3:10/(i-1)) n>0?v:7")
        # A prefix store to the accumulator is not the matched update.
        self.assertEqual(
            emitter("v = 0\ni = 0\nwhile i < n:\n    v += 2\n    v += i\n"
                    "    i += 1\nreturn v\n"),
            "q0 n->v=for i=n:v+=2 v+=i")


class StoreOrderTests(unittest.TestCase):
    def test_zero_store_requires_fresh_table_and_literal_in_bounds(self):
        table = "table = [0] * 257\n"
        self.assertEqual(emitter(table + "table[0] = 0\nreturn table[0]"),
                         "q0 n = var table[257] table[0]")
        for change in ("table[0] = 5", "table[1] = 5", "x = 1"):
            self.assertIn("table[0]=0", emitter(
                table + change + "\ntable[0] = 0\nreturn table[0]"))
        for store in ("table[0]=1", "table[257]=0", "table[n]=0"):
            self.assertIn(store, emitter(table + store + "\nreturn table[0]"))

    def test_byte_offset_requires_immutable_local_dead_after_loop(self):
        loop = "v = 0\ni = 0\nwhile i < len(s):\n    x = s[i] "
        for op, update, result in [("- 48", "x + i", "sum i,x=s:x-48+i"),
                                   ("- 48", "x", "sum x=s:x-48"),
                                   ("+ 5", "x", "sum x=s:x+5")]:
            src = loop + op + "\n    v += " + update + "\n    i += 1\nreturn v"
            self.assertEqual(emitter(src, task="edit"), "q0 s = " + result)
        self.assertEqual(
            emitter("i = 0\nwhile i < len(s):\n    x = s[i] - 48\n"
                    "    i += 1\nreturn x\n", task="edit"),
            "q0 s = var x for i=#s x=s[i]-48 x")
        self.assertEqual(
            emitter(loop + "- 48\n    x = x + 1\n    v = x\n"
                    "    i += 1\nreturn v\n", task="edit"),
            "q0 s->v=for i=#s:x:=s[i]-48 x++ v=x")

    def test_reduction_must_precede_reads_of_other_loop_stores(self):
        body = ("x = 0\ny = 0\ni = 0\nwhile i < len(s):\n    x += s[i]\n"
                "    y += i * i\n    i += 1\n")
        self.assertEqual(
            emitter(body + "return len(s) * y - x * x", task="edit"),
            "q0 s = var x #s*(sum i=#s:x+=s[i] i*i)-x*x")
        for expr in ("x + y", "x * x + len(s) * y", "y * y - x * x"):
            with self.subTest(expr=expr):
                self.assertIn("y:=(sum i=#s:x+=s[i] i*i)",
                              emitter(body + "return " + expr, task="edit"))

    def test_named_result_requires_initial_assignment_and_nonempty_body(self):
        self.assertEqual(emitter("if n > 1:\n    x = n\nx = 0\nreturn x"),
                         "q0 n = if n>1 {x:=n} var x x")
        self.assertEqual(emitter("size = len(s)\ny = 5\nreturn y", task="edit"),
                         "q0 s = y:=5 y")
        self.assertEqual(emitter("Y = 2\nY += n\nreturn Y"), "q0 n = Y:=2 Y+=n Y")


class DispatchTests(unittest.TestCase):
    @staticmethod
    def make(src, task="zeros"):
        return adapter.DispatchArm(task, rewrite(src, task))

    def test_find_returns_the_selected_binding_and_keeps_miss_order(self):
        src = "i = 0\nwhile i < len(s):\n    if s[i] == 5:\n        return i\n    i += 1\nreturn -1"
        self.assertEqual(self.make(src, "edit").arm({"v": ""}), "find:x==5")
        byte = src.replace("return i", "return s[i]")
        self.assertEqual(self.make(byte, "edit").arm({"v": ""}), "find i=s:i==5")
        self.assertIn("find(#s)", emitter(src.replace("-1", "len(s)"), task="edit"))
        for reject in (src.replace("-1", "s[0]"), src.replace("-1", "1 // len(s)"),
                       "z = 7\n" + src.replace("-1", "z").replace("    if", "    z += 1\n    if")):
            self.assertNotIn("find", emitter(reject, task="edit"))

    def test_bisect_requires_exact_interval_updates_and_positive_midpoints(self):
        src = ("left = 0\nright = n\nwhile left < right:\n    pivot = (left+right)//2\n"
               "    if pivot < 11:\n        left = pivot + 1\n    else:\n"
               "        right = pivot\nreturn left")
        last = src.replace("left <", "left + 1 <").replace("left = pivot + 1", "left = pivot")
        arm = lambda s: self.make(s).arm({"v": ""})
        self.assertEqual(arm(src), "bisect pivot=n:pivot<11")
        self.assertEqual(arm(last), "bisect last pivot=n:pivot<11")
        self.assertEqual(arm(last.replace("left = 0", "left = 2")), "bisect last pivot=2..n:pivot<11")
        self.assertNotIn("bisect", self.make(src).arm({"v": "", "pivot": ""}))
        for bad in (
                src.replace("left = 0", "left = -1"), src.replace("left = 0", "left = n"),
                src.replace("left <", "left <="), src.replace("right = n", "right = left+n"),
                src.replace("left+right", "right-left"), src.replace("//2", "//3"),
                src.replace("left = pivot + 1", "left = pivot"),
                src.replace("right = pivot", "right = pivot - 1"),
                src.replace("pivot < 11", "pivot < right"), src.replace("pivot < 11", "left < 11"),
                src.replace("return left", "return right"), src.replace("return left", "return pivot"),
                src.replace("    if", "    pivot += 1\n    if"),
                last.replace("left + 1", "left + 2"), last.replace("left = pivot", "left = pivot + 1")):
            self.assertNotIn("bisect", arm(bad), bad)

    def test_parallel_rotation_needs_two_bound_destinations_and_a_private_copy(self):
        src = ("a = 2\nb = 1\ni = 0\nwhile i < n:\n    t = a - b\n    a = b\n"
               "    b = t\n    i += 1\nreturn a")
        arm = lambda s: self.make(s).arm({"v": ""})
        self.assertIn("a, b=b, a-b", arm(src))
        for other in ("t = 7\n" + src, src.replace("return a", "return t"),
                      src.replace("a = b", "a = a"), src.replace("b = t", "b = a"),
                      src.replace("    t =", "    a += t\n    t ="),
                      src.replace("    b = t", "    b = t\n    b += t")):
            self.assertNotIn("a, b=", arm(other))

    def test_implicit_loop_ends_the_header_before_a_parallel_assignment(self):
        src = ("v = 0\nb = 1\ni = 0\nwhile i < n:\n    t = v + b\n    v = b\n"
               "    b = t\n    i += 1\nreturn v")
        self.assertEqual(self.make(src).arm({"v": ""}), "b:=1 for {v, b=b, v+b}")

    def test_default_loop_body_keeps_ambiguous_bindings_delimited(self):
        text = ("v = 0\ni = 0\nwhile i < len(s):\n    if s[i] == 9:\n"
                "        v += 8 - (v % 8)\n    else:\n        v += 1\n"
                "    i += 1\nreturn v")
        self.assertEqual(self.make(text, "edit").arm({"v": ""}), "for v+=x==9?8-v%8:1")
        plain = "v = 0\ni = 0\nwhile i < n:\n    v = i\n    i += 1\nreturn v"
        self.assertEqual(self.make(plain).arm({"v": ""}), "for:v=i")
        for name in ("by", "digits", "bits", "quotients"):
            changed = plain.replace("v", name).replace(f"{name} = i", f"{name} += 1")
            changed = changed.replace("return " + name, "return " + name + " * 2")
            body = self.make(changed).arm({"v": ""})
            self.assertNotIn(f"for {name}++", body)

    def test_bare_body_after_explicit_suffix_keeps_ambiguous_statements_delimited(self):
        # A subscript assignment after an explicit bound is not taken
        # bare by the parser (it would be read as part of the header),
        # so the braced body stays; a plain assignment keeps its colon.
        table = ("table = [0] * 257\ni = 0\nwhile i < 10:\n"
                 "    table[i] = i\n    i += 1\nreturn table[0]")
        self.assertEqual(self.make(table).arm({"v": ""}),
                         "var table[257] for ..10 {table[i]=i} table[0]")
        plain = "v = 0\ni = 0\nwhile i < 10:\n    v = i\n    i += 1\nreturn v"
        self.assertEqual(self.make(plain).arm({"v": ""}), "for ..10:v=i")
        # Inclusive containment uses the existing `to` range spelling;
        # a contextual operand named `to` stays parenthesized/readable.
        named = "to = 5\nif n >= 0 and n <= to:\n    return 1\nreturn 0"
        self.assertEqual(self.make(named).arm({"v": ""}), "to:=5 flag n in 0 to(to)")
        named_lo = "to = 5\nif n >= to and n <= 9:\n    return 1\nreturn 0"
        self.assertEqual(self.make(named_lo).arm({"v": ""}), "to:=5 flag n in (to) to 9")

    def test_nested_rotation_closes_the_implicit_header_in_either_branch(self):
        src = ("v = 0\nb = 1\ni = 0\nwhile i < n:\n    if i > 0:\n"
               "        t = v + b\n        v = b\n        b = t\n    i += 1\nreturn v")
        self.assertEqual(self.make(src).arm({"v": ""}), "b:=1 for if i>0 {v, b=b, v+b}")
        other = src.replace("i > 0:", "i > 0:\n        v += 2\n    else:")
        self.assertEqual(self.make(other).arm({"v": ""}),
                         "b:=1 for if i>0 v+=2 else {v, b=b, v+b}")

    def test_steps_close_the_header_before_a_parallel_assignment(self):
        src = ("v = 0\nb = 1\ni = 0\nwhile i < n:\n    t = v + b\n    v = b\n"
               "    b = t\n    i += 1\nreturn i")
        self.assertEqual(self.make(src).arm({"v": ""}), "b:=1 steps i while i<n {v, b=b, v+b}")
        window = src.replace("i < n", "i < len(s) and s[i] != 65")
        self.assertIn("steps .. while i<#s&&x!=65 {v, b=b, v+b}",
                      self.make(window, "edit").arm({"v": ""}))
        anonymous = src.replace("while i < n:", "j = n\nwhile j > 0:\n    j -= 1")
        self.assertIn("steps while j>0 {j-- v, b=b, v+b}", self.make(anonymous).arm({"v": ""}))

    def test_shared_digit_source_closes_the_header_before_a_rotation(self):
        src = ("v = 0\nb = 1\nx = n\nwhile x > 0:\n    t = v + b + x % 2\n"
               "    v = b\n    b = t\n    x //= 2\nreturn v")
        self.assertIn("for bits bit=x:v, b=b, v+b+bit", self.make(src).arm({"v": ""}))
        header, lines = adapter.dispatch([(i, self.make(src)) for i in range(3)], True)
        self.assertIn("  digits of x\n", header)
        self.assertEqual(list(lines.values()), ["for bits bit {v,b=b,v+b+bit}"] * 3)

    def test_private_squares_keep_initializers_and_traps_in_order(self):
        src = ("v = 0\ni = 0\nwhile i < len(s):\n    x = s[i] - 65\n    y = s[i+1] - 65\n"
               "    v += x * x + y * y\n    i += 2\nreturn v")
        arm = lambda s: self.make(s, "edit").arm({"v": ""})
        self.assertEqual(arm(src), "sum by 2:(x-65).square()+(next-65).square()")
        single = src.replace("    y = s[i+1] - 65\n", "").replace(" + y * y", "")
        self.assertEqual(arm(single), "sum.square by 2:x-65")
        for reject in (src.replace("s[i] - 65", "s[i] + 3037000245"),
                       src.replace("x * x + y * y", "y * y + x * x"),
                       src.replace("y * y", "x * y"), src.replace("y = s[i+1]", "y = x"),
                       src.replace("return v", "return v + x"), "x = 0\n" + src):
            self.assertNotIn(".square", arm(reject))

    def test_exclusive_sum_preserves_both_updates(self):
        source = ("v = 0\np = 0\ni = 0\nwhile i < n:\n"
                  "    v += p\n    p += 7 // (i - 1)\n    i += 1\nreturn v")
        arm = lambda s: self.make(s).arm({"v": ""})
        self.assertEqual(arm(source), "sum exclusive sum:7/(i-1)")
        for reject in (source.replace("p = 0", "p = 2"), source.replace("7 //", "p //"),
                       source.replace("7 //", "v //"), source.replace("v += p", "v -= p"),
                       source.replace("return v", "return p + v")):
            self.assertNotIn("exclusive", arm(reject))

    def test_arg_extrema_require_stable_scores_and_first_ties(self):
        source = ("table = [0] * 257\ntable[3] = 6\nbest = 0\ni = 1\nwhile i < 7:\n"
                  "    if table[i] > table[best]:\n        best = i\n    i += 1\nreturn best")
        arm = lambda s: self.make(s, "edit").arm({"v": ""})
        self.assertIn("argmax ..7:table[i]", arm(source))
        self.assertIn("argmin ..7:table[i]", arm(source.replace(" > ", " < ")))
        self.assertIn("argmin ..7:table[i]", arm(source.replace(
            "table[i] > table[best]", "table[best] > table[i]")))
        by_byte = source[source.index("best ="):].replace("table[", "s[").replace("i < 7", "i < len(s)")
        self.assertEqual(arm(by_byte), "argmax(0):x")
        self.assertNotIn("argmax", arm(by_byte.replace("len(s)", "len(s) + 1")))
        for reject in (source.replace(" > ", " >= "), source.replace("best = 0", "best = 1"),
                       source.replace("i = 1", "i = 2"), source.replace("best = i", "best = 2"),
                       source.replace("i += 1", "table[i] += 1\n    i += 1"),
                       source.replace("table[i]", "table[i-1]")):
            self.assertNotIn("argmax", arm(reject))

    def test_offset_search_preserves_coordinates_and_guards(self):
        src = ("i = 2\nwhile i < len(s):\n    if s[i-2] == 65 and s[i] == 66:\n"
               "        return i - 2\n    i += 1\nreturn -1")
        arm = lambda s: self.make(s, "edit").arm({"v": ""})
        self.assertEqual(arm(src), "find ..-2:x==65&&ahead==66")
        self.assertEqual(arm(src.replace("s[i] == 66", "i * 3 == 66")),
                         "find ..-2:x==65&&(i+2)*3==66")
        for other in (src.replace("i = 2", "i = 3"), src.replace("return i - 2", "return i - 1"),
                      src.replace("i += 1", "i += 2"), src.replace("len(s)", "len(s)-1"),
                      src.replace("    if", "    z = s[0]\n    if")):
            # A projection can keep the original coordinates. It may
            # never justify shifting a nonmatching range to zero.
            self.assertNotIn("find ..-2", arm(other))
            if "find" in arm(other):
                self.assertIn(" -> i-", arm(other))
        self.assertNotIn("find", arm(src.replace("return -1", "return s[0]")))

    def test_projected_hit_keeps_its_checked_expression_and_miss(self):
        src = ("i = 0\nwhile i < len(s):\n    if s[i] > 1:\n"
               "        return 9 // i\n    i += 1\nreturn -1")
        arm = lambda s: self.make(s, "edit").arm({"v": ""})
        self.assertEqual(arm(src), "find:x>1 -> 9/i")
        self.assertNotIn("find", arm(src.replace("return -1", "return 1 // len(s)")))
        self.assertNotIn("find", arm(src.replace("    i +=", "    z = s[0]\n    i +=")))

    def test_live_search_preserves_direction_decision_and_step(self):
        src = ("k = n - 1\nwhile k > 0:\n    if 12 // k == 2:\n"
               "        return k\n    k -= 1\nreturn 0")
        arm = lambda s: self.make(s).arm({"v": ""})
        self.assertEqual(arm(src), "find(0) k=n-1 down 0:12/k==2")
        for other in (src.replace("k > 0", "k >= 0"), src.replace("k -= 1", "k -= 2"),
                      src.replace("return 0", "return 1 // n"),
                      src.replace("    if", "    k -= 1\n    if")):
            self.assertNotIn(" down ", arm(other))
        up = ("if n < 3:\n    return 0\np = 3\nwhile p * p <= n:\n"
              "    if n % p == 0:\n        return 0\n    p += 1\nreturn 1")
        self.assertEqual(arm(up), "flag n>=3&&all p=3 while p*p<=n:n%p!=0")
        self.assertIn("all inout p while", self.make(up).arm({"v": "", "p": " = 3"}))
        self.assertNotIn("all inout", self.make(up).arm({"v": "", "p": " = 4"}))
        self.assertNotIn("all ", arm(up.replace("p += 1", "p += 2")))

    def test_down_uses_the_formatter_spacing_for_its_lower_bound(self):
        src = ("k = n\nwhile k > {}:\n    if k == 2:\n        return k\n"
               "    k -= 1\nreturn 99")
        for bound, text in [("-2", "down-2"), ("(k+1)//2", "down(k+1)/2"), ("0", "down 0")]:
            self.assertEqual(self.make(src.format(bound)).arm({"v": ""}),
                             f"find(99) k=n {text}:k==2")

    def test_steps_window_never_adds_a_length_guard_or_captures_a_name(self):
        src = "i = 0\nwhile s[i] > 9:\n    i += 1\nreturn i"
        arm = lambda s: self.make(s, "edit").arm({"v": ""})
        self.assertEqual(arm(src), "steps .. while x>9")
        self.assertIn("steps i while s[i]>x", arm("x = 9\n" + src.replace("> 9", "> x")))
        mutated = ("i = 0\nwhile s[i] > 9:\n    i -= 1\n    if i > 0:\n"
                   "        return i\n    i += 1\nreturn i")
        text = self.make(mutated, "edit").arm({"v": ""}, {("i", "==", 0): "first"})
        self.assertIn("i>0", text)
        self.assertNotIn("!first", text)

    def test_private_byte_alias_cannot_capture_existing_bindings(self):
        base = ("v = 0\ni = 0\nwhile i < len(s):\n    c = s[i]\n"
                "    v += c\n    i += 1\nreturn v")
        arm = lambda s: self.make(s, "edit").arm({"v": ""})
        self.assertEqual(arm(base), "sum:x")
        for name in ("x", "next", "prev"):
            other = f"{name} = 7\n" + base.replace("v += c", f"v += {name} + c")
            self.assertIn(f"sum c=s:{name}+c", arm(other))
        self.assertIn("i,c=s", arm(base.replace("v += c", "v += i + c")))
        self.assertIn("c:=", arm(base.replace("v += c", "c += 1\n    v += c")))

    def test_inner_presence_requires_a_byte_only_index(self):
        src = ("i = 1\nwhile i < 4:\n    j = 0\n"
               "    while j < len(s) and s[j] != i:\n        j += 1\n"
               "    if j == len(s):\n        return 0\n    i += 1\nreturn 1")
        arm = lambda s: self.make(s, "edit").arm({"v": ""})
        self.assertIn("any:y==i", arm(src))
        self.assertIn("any j=s:j==i", self.make(src, "edit").arm({"v": ""}, levels=1))
        self.assertIn("any:x==k", arm(src.replace("i =", "k =").replace("i <", "k <")
                                      .replace("!= i", "!= k").replace("i +=", "k +=")))
        other = src.replace("s[j] != i", "s[j] != i + j")
        self.assertIn("any:y==i+j", arm(other))
        self.assertIn("any j=#s:s[j]==i+j", self.make(other, "edit").arm({"v": ""}, levels=1))
        other = src.replace("s[j]", "s[j + 1]")
        self.assertIn("any:z==i", arm(other))
        self.assertIn("any j=#s:s[j+1]==i", self.make(other, "edit").arm({"v": ""}, levels=1))

    def test_flag_only_for_a_complete_numeric_predicate(self):
        def arm(cond, yes=1, no=0):
            src = f"if {cond}:\n    return {yes}\nreturn {no}"
            return self.make(src).arm({"v": ""})
        self.assertEqual(arm("n == 0 or 1 // n == 1"), "flag n==0||1/n==1")
        self.assertEqual(arm("n > 0 and 10 // n > 1"), "flag n>0&&10/n>1")
        self.assertEqual(arm("(n+1)*n > 1"), "(n+1)*n>1?1:0")
        self.assertEqual(arm("-n > 0"), "-n>0?1:0")
        self.assertEqual(arm("n > 0", 1, 2), "n>0?1:2")
        self.assertEqual(arm("n > 0", 0, 1), "n>0?0:1")

    def test_negated_guard_keeps_the_same_short_circuits(self):
        src = ("if len(s) == 0:\n    return 0\ni = 0\nwhile i < len(s):\n"
               "    if s[i] < 65 or s[i] > 90:\n        return 0\n"
               "    i += 1\nreturn 1")
        arm = lambda s: self.make(s, "edit").arm({"v": ""})
        self.assertEqual(arm(src), "flag #s!=0&&all:x in 65 to 90")
        self.assertTrue(arm(src.replace("return 0", "return 3", 1)).startswith("if #s==0 return 3 "))

    def test_streak_requires_a_private_counter_and_safe_reset(self):
        src = ("length = 0\nlongest = 0\ni = 0\nwhile i < n:\n"
               "    if i % 3 == 1:\n        length += 1\n    else:\n        length = 2\n"
               "    if length > longest:\n        longest = length\n    i += 1\nreturn longest")
        self.assertEqual(self.make(src).arm({"v": ""}), "streak(2):i%3==1")
        for reject in (src.replace("length = 0", "length = 1"), src.replace("+= 1", "+= 2", 1),
                       src.replace("length = 2", "length = 5 // i"),
                       src.replace("i % 3", "length % 3"),
                       src.replace("longest = 0", "longest = 1")):
            self.assertNotIn("streak", emitter(reject))

    def test_chain_requires_a_first_item_guard_on_the_position(self):
        src = ("run = 0\nbest = 0\ni = 0\nwhile i < n:\n"
               "    if i > 0 and 6 // i > 0:\n        run += 1\n    else:\n        run = 1\n"
               "    if run > best:\n        best = run\n    i += 1\nreturn best")
        arm = lambda s: self.make(s).arm({"v": ""})
        self.assertEqual(arm(src), "chain:6/i>0")
        self.assertEqual(arm(src.replace("6 // i", "i > 2 and 6 // i")), "chain:i>2&&6/i>0")
        step = src.replace("i += 1", "i += 2")
        self.assertIn("while", arm(step))  # n may equal Int.max
        self.assertIn("chain by 2:", self.make(step.replace("i < n", "i < len(s)"), "edit").arm({"v": ""}))
        for other in (src.replace("i = 0", "i = 1"), src.replace("run = 1", "run = 0"),
                      src.replace("i > 0", "i > 1"), src.replace("i > 0", "n > 0"),
                      src.replace("i > 0 and 6 // i > 0", "6 // i > 0 and i > 0"),
                      src.replace(" and ", " or ")):
            self.assertNotIn("chain", arm(other))
        byte = src.replace("i < n", "i < len(s)").replace("i > 0 and 6 // i", "s[i] > 0 and s[i]")
        self.assertNotIn("chain", self.make(byte, "edit").arm({"v": ""}))

    def test_arithmetic_chains_preserve_operands_and_progression(self):
        def emit(expr):
            src = f"v = 1\ni = 2\nwhile i <= n:\n    v = {expr}\n    i += 1\nreturn v"
            return self.make(src).arm({"v": ""}, moduli={101: "M"})

        self.assertEqual(emit("v * i % 101"), "product while 2..= mod M:i")
        self.assertEqual(emit("(v + 3) % i"), "v=1 while 2..=:v+=3 %=i")
        self.assertEqual(emit("(v * (n-i) + v) % 17"), "v=1 while 2..=:v*=n-i +=v %=17")
        self.assertEqual(emit("v * (i+2) // (i-1)"), "product 2..= over i-1:i+2")
        self.assertEqual(emit("v * (i+v) // (i-1)"), "v=1 while 2..=:v*=i+v /=i-1")
        self.assertIn("v=i*v%M", emit("i * v % 101"))
        self.assertNotIn("%=", emit("v * (i % 101)"))
        self.assertIn("v=(i+v)%i", emit("(i + v) % i"))

    def test_indexed_chain_requires_the_exact_first_read(self):
        def emit(expr):
            src = f"table = [0] * 257\ntable[n] = {expr}\nreturn table[n]"
            return self.make(src).arm({"v": ""})

        self.assertIn("table[n]+=table[n-1] %=7", emit("(table[n] + table[n-1]) % 7"))
        self.assertIn("table[n]*=2 +=table[n] /=3", emit("(table[n]*2 + table[n]) // 3"))
        self.assertNotIn("%=", emit("(table[0] + table[n]) % 7"))
        self.assertNotIn("%=", emit("(1 // n + table[n]) % 7"))
        self.assertNotIn("%=", emit("table[n] + table[n-1] % 7"))

    def test_product_and_inclusive_endpoints(self):
        src = "v = 1\ni = 2\nwhile i < n:\n    v *= i\n    i += 1\nreturn v"
        self.assertEqual(self.make(src).arm({"v": ""}), "product 2..:i")
        self.assertNotIn("product", emitter(src.replace("v = 1", "v = 2")))
        self.assertNotIn("product", emitter(src.replace("v *= i", "v *= v + i")))
        self.assertIn("while", emitter(src.replace("i < n", "i <= n")))
        bounded = ("table = [0] * 257\ni = 1\nwhile i <= n:\n"
                   "    table[i] = i\n    i += 1\nreturn table[n]")
        self.assertIn("for 1..= table[i]=i", self.make(bounded).arm({"v": ""}))

    def test_scaled_reductions_keep_order_and_private_state(self):
        def arm(src):
            return self.make(src).arm({"v": ""})

        base = ("acc = 1\nk = 1\nwhile k < n:\n"
                "    acc = acc * (k + 3) // (k - 2)\n    k += 1\nreturn acc")
        self.assertEqual(arm(base), "product k=1..n over k-2:k+3")
        self.assertEqual(arm(base.replace("k - 2", "-k")), "product k=1..n over-k:k+3")
        self.assertEqual(arm(base.replace("k - 2", "(k+2)*3")), "product k=1..n over(k+2)*3:k+3")
        live = base.replace("k < n", "k <= n").replace("// (k - 2)", "% k").replace("k + 3", "k - 1")
        self.assertEqual(arm(live), "product while k=1..=n mod k:k-1")
        addition = live.replace("acc = 1", "acc = 0").replace("acc * (k - 1)", "(acc + (k - 1))")
        self.assertEqual(arm(addition), "sum while k=1..=n mod k:k-1")
        self.assertEqual(arm(addition.replace("k += 1", "k += 2")),
                         "sum while k=1..=n by 2 mod k:k-1")
        for other in (base.replace("acc = 1", "acc = 3"), base.replace("k - 2", "acc - 2"),
                      base.replace("k + 3", "acc + 3"), base.replace("return acc", "return acc+k"),
                      base.replace("acc * (k + 3)", "(k + 3) * acc"),
                      base.replace("k += 1", "acc += 2\n    k += 1"),
                      live.replace("k <= n", "k <= acc")):
            self.assertNotIn(" over ", arm(other))
            self.assertNotIn(" mod ", arm(other))

    def test_counter_while_preserves_live_tests_and_checked_last_step(self):
        def arm(src):
            return self.make(src).arm({"v": ""})

        base = "i = 2\nv = 0\nwhile i <= n:\n    v += i\n    i += 1\nreturn v"
        self.assertEqual(arm(base), "while 2..=:v+=i")
        self.assertEqual(arm(base.replace("2", "n")), "while n..=:v+=i")
        self.assertEqual(arm(base.replace("i <= n", "i * i <= n")), "while i=2, i*i<=n v+=i")
        self.assertEqual(arm(base.replace("i += 1", "i += 2")), "while 2..= by 2:v+=i")
        stride = base.replace("2", "0").replace("<=", "<").replace("i += 1", "i += 2")
        self.assertEqual(arm(stride), "while 0.. by 2:v+=i")
        live = "m = n\n" + base.replace("<= n", "<= m").replace("v += i", "m -= 2\n    v += i")
        self.assertEqual(arm(live), "m:=n while 2..=m:m-=2 v+=i")
        for other in (
            base.replace("return v", "return v+i"), base.replace("v = 0", "v = i"),
            "x = i\n" + base, base.replace("2", "n+1"), base.replace("i += 1", "i += n"),
            base.replace("i += 1", "i -= 1"), base.replace("i += 1", "i += 0"),
            base.replace("i += 1", "i += 1\n    v += 1"),
        ):
            self.assertFalse(self.make(other).arm({"v": ""}).startswith("while "), other)
        self.assertIn("while i<=n", self.make(base).arm({"v": "", "i": " = 2"}))

    def test_counter_while_mutable_window_and_common_step(self):
        def arm(src):
            return self.make(src, "edit").arm({"v": ""})

        scan = ("v = 0\ni = 0\nwhile i < len(s):\n    if s[i] == 37:\n"
                "        i += 2\n    v += 1\n    i += 1\nreturn v")
        self.assertEqual(arm(scan), "while:if x==37 i+=2 v++")
        self.assertEqual(arm(scan.replace("i += 2", "i = 8")), "while:if x==37 i=8 v++")
        self.assertEqual(arm(scan.replace("v += 1", "v += s[i]")), "while:if x==37 i+=2 v+=x")
        self.assertIn("while i=0..#s", arm("prev = 4\n" + scan.replace("v += 1", "v += prev")))
        branch = ("v = 0\ni = 0\nwhile i < len(s):\n    if s[i] >= 53:\n"
                  "        v += 1\n        i += 3\n    else:\n        i += 1\nreturn v")
        self.assertEqual(arm(branch), "while:if x>=53:v++ i+=2")
        for other in (
            branch.replace("i += 3", "v += 3"), branch.replace("i += 3", "i -= 3"),
            branch.replace("i += 3", "i += v"), branch.replace("i += 1", "i += 0"),
            branch.replace("i += 3", "i += 3\n        v += 1"),
            branch.replace("return v", "return i"), branch.replace("v += 1\n        i += 3", "i += 1"),
        ):
            self.assertNotIn("while:", arm(other), other)

    def test_steps_only_absorbs_the_last_checked_increment(self):
        def arm(src):
            return self.make(src).arm({"v": ""})

        private = "k = 1\nwhile k * k <= n:\n    k += 1\nreturn k"
        self.assertEqual(arm(private), "steps(1) k while k*k<=n")
        self.assertNotIn("steps", self.make(private).arm({"v": "", "k": " = 1"}))
        scan = "i = 0\nr = n\nwhile i < r:\n    r -= i\n    i += 1\nreturn i"
        self.assertEqual(arm(scan), "r:=n steps i while i<r:r-=i")
        base = "x = n\nv = 1\nwhile x > 0:\n    x //= 3\n    v += 1\nreturn v"
        self.assertEqual(arm(base), "x:=n steps(1) while x>0:x/=3")
        self.assertEqual(arm(base.replace("v = 1", "v = 0")), "x:=n steps while x>0:x/=3")
        for other in (
            base.replace("v = 1", "v = n+1"), base.replace("return v", "return v + 1"),
            base.replace("v += 1", "v += 2"), base.replace("v += 1", "v -= 1"),
            base.replace("x > 0", "x > v"), base.replace("x //= 3", "x //= v"),
            base.replace("x //= 3", "v = 2"), base.replace("x //= 3\n    v += 1", "v += 1\n    x //= 3"),
            base.replace("while", "v = 3\nwhile"), base.replace("while", "y = v\nwhile"),
            "y = v\n" + base,
        ):
            self.assertNotIn("steps", arm(other), other)

    def test_only_repeated_pure_initializers_are_shared(self):
        programs = [
            "x = n\na = 0\nreturn x + a", "a = 0\nx = n\nreturn a - x",
            "a = 0\nx = 3\nreturn a + x", "if n > 0:\n    x = 7\nx = n\nreturn x",
            "z = n + 1\nreturn z", "z = n + 1\nreturn z * 2",
        ]
        entries = [(i, self.make(s)) for i, s in enumerate(programs)]
        shared = adapter._common_locals([a for _, a in entries])
        self.assertEqual(shared, {"v": "", "x": " = n", "a": ""})
        declaration, lines = adapter.dispatch(entries, True)
        self.assertIn("  var x = n\n  var a\n", declaration)
        self.assertEqual(list(lines.values()),
                         ["x+a", "a-x", "x=3 a+x", "if n>0 x=7 x=n x", "z:=n+1 z", "z:=n+1 z*2"])
        self.assertEqual(adapter.dispatch(entries, True), (declaration, lines))

    def test_repeated_signed_seeds_preserve_overrides_and_reads(self):
        entries = [(i, self.make(s)) for i, s in enumerate([
            "p = -2\nreturn p + n", "p = -2\nreturn p - n",
            "p = 2\nreturn p", "q = n\np = q\nreturn p",
            "if n == 3:\n    p = 8\np = -2\nreturn p",
        ])]
        block, lines = adapter.dispatch(entries, True)
        self.assertIn("  var p = -2\n", block)
        self.assertEqual(list(lines.values()), ["p+n", "p-n", "p=2 p", "q:=n p=q p",
                                                "if n==3 p=8 p=-2 p"])
        prior = self.make("a = p\np = -2\nreturn a")
        self.assertNotIn("p", adapter._common_locals([prior, entries[0][1], entries[1][1]]))

    def test_moduli_use_distinct_arms_and_respect_names_and_precedence(self):
        arms = [self.make(src) for src in [
            "return (n + 1) % 12345 + 12345", "MOD = n\nreturn MOD % 12345 % 12345",
            "v = n\nv = v % 12345\nreturn v", "return n % 12346",
            "return n % 7", "return (n+5) % 7", "return n % 7 + 1",
        ]]
        self.assertEqual(adapter._moduli(arms[:2]), {})
        moduli = adapter._moduli(arms)
        self.assertEqual(moduli, {12345: "MOD2"})
        self.assertEqual(adapter._constants(moduli), ["const MOD2: Int = 12345"])
        _, lines = adapter.dispatch(list(enumerate(arms)), True, moduli)
        self.assertEqual(list(lines.values()), [
            "(n+1)%MOD2+12345", "MOD:=n MOD%MOD2%MOD2", "v=n v%=MOD2", "n%12346",
            "n%7", "(n+5)%7", "n%7+1",
        ])
        self.assertEqual(arms[0].arm({"v": ""}), "(n+1)%12345+12345")

    def test_length_views_use_remaining_reads_in_distinct_arms(self):
        def group(*programs):
            return adapter.dispatch([(i, self.make(s, "edit")) for i, s in enumerate(programs)], False)

        few = ["return len(s)//2", "return len(s)//2 + len(s)//2"]
        self.assertNotIn("  view ", group(*few)[0])
        source, arms = group(*few, "return (len(s)//2)*3")
        self.assertIn("  view half = #s / 2\n", source)
        self.assertNotIn("  view len", source)
        self.assertEqual(list(arms.values()), ["half", "half+half", "half*3"])
        source, arms = group("size = len(s)\nreturn size//2+size",
                             "len_v = 7\nreturn len_v+len(s)//2+len(s)",
                             "half = 3\nreturn half+(len(s)//2)*3",
                             "return len(s)//0", "return (len(s)+2)//2",
                             "size = len(s)\nsize = 5\nreturn size//2")
        self.assertIn("  view len = #s\n  view half2 = #s / 2\n", source)
        self.assertEqual(list(arms.values()), [
            "half2+len", "len_v:=7 len_v+half2+len", "half:=3 half+half2*3",
            "len/0", "(len+2)/2", "size:=len size=5 size/2",
        ])

    def test_unused_position_is_discarded_only_for_statement_loops(self):
        loop = "x = n\nk = 0\nwhile k < 12:\n    x = x // 2\n    k += 1\nreturn x"
        self.assertIn("for _=12 x/=2", self.make(loop).arm({"v": ""}))
        self.assertIn("for k=12", self.make(loop.replace("2\n    k", "(k+1)\n    k")).arm({"v": ""}))
        nested = loop.replace("x = x // 2", "j = 0\n    while j < k:\n        x += j\n        j += 1")
        self.assertIn("for k=12", self.make(nested).arm({"v": ""}))
        find = "k = 0\nwhile k < 12:\n    if n == 9:\n        return k\n    k += 1\nreturn -1"
        self.assertIn("find k=12", self.make(find).arm({"v": ""}))

    def test_live_exact_division(self):
        src = "t = n\nd = 3\nwhile t % d == 0:\n    t //= d\nreturn t"

        def emit(text):
            return self.make(text).arm({"v": ""})

        self.assertIn("while t/=d exactly", emit(src))
        self.assertIn("while (min) divides t t/=(min)", emit(src.replace("d", "min")))
        length = "d = len(s)\nt = 12\nwhile t % d == 0:\n    t //= d\nreturn t"
        self.assertNotIn(" exactly", self.make(length, "edit").arm({"v": ""}))
        byte = ("v = 18\ni = 0\nwhile i < len(s):\n    while v % s[i] == 0:\n"
                "        v //= s[i]\n    i += 1\nreturn v")
        self.assertIn("while v/=x exactly", self.make(byte, "edit").arm({"v": ""}))
        self.assertIn("while t/=3 exactly", emit(src.replace("d", "3").replace("3 = 3\n", "")))
        for other in (src.replace("==", "!="), src.replace("== 0", "== 1"),
                      src.replace("t //=", "d //="), src.replace("//= d", "//= n"),
                      src.replace("//=", "%="), src.replace("t //=", "d += 1\n    t //="),
                      src.replace("% d", "% (d+1)").replace("//= d", "//= (d+1)")):
            self.assertNotIn(" exactly", emit(other), other)
        self.assertNotIn(" divides ", emit(src.replace("t % d", "(t+1) % d")))

    def test_division_counts_and_digit_defaults(self):
        ordinary = "t = n\nv = 1\nwhile t > 6:\n    t //= 7\n    v += 1\nreturn v"
        exact = "t = n\nv = 0\nwhile t % 3 == 0:\n    v += 1\n    t //= 3\nreturn v"
        def emit(src):
            return self.make(src).arm({"v": "", "t": " = n"})

        self.assertEqual(emit(ordinary), "steps(1) divisions(7) of t")
        self.assertEqual(emit(ordinary.replace("> 6", ">= 7")), "steps(1) divisions(7) of t")
        self.assertEqual(emit(exact), "steps exact divisions(3) of t")
        self.assertEqual(emit(exact.replace("v", "score")), "steps exact divisions(3) of t")
        for rejected in (
            ordinary.replace("> 6", "> 5"), ordinary.replace("7", "8"),
            ordinary.replace("v += 1", "v += 2"), ordinary.replace("return v", "return t+v"),
            ordinary.replace("t //= 7\n    v += 1", "v += 1\n    t //= 7"),
            exact.replace("3", "1"), exact.replace("== 0", "!= 0"),
            exact.replace("% 3", "% 4"), exact.replace("t //= 3", "t //= n"),
            exact.replace("while", "v += 1\nwhile"), exact.replace("while", "k = v\nwhile"),
            exact.replace("v += 1\n    t //= 3", "t //= 3\n    v += 1"),
        ):
            self.assertNotIn("divisions(", emit(rejected), rejected)
        bits = "t = n\nv = 0\nwhile t > 0:\n    v += t % 2\n    t //= 2\nreturn v"
        entries = list(enumerate(map(self.make, [ordinary, exact, bits, bits.replace("t ", "z ")])))
        self.assertNotIn("digits of", adapter.dispatch(entries[:2], True)[0])
        source, arms = adapter.dispatch(entries, True)
        self.assertIn("  digits of t\n", source)
        self.assertEqual(list(arms.values()), ["steps 1 divisions 7", "steps exact divisions 3",
                                               "sum bits", "z:=n sum bits of z"])
        # Bare statement bodies require an explicit source, so three
        # such loops still do not justify a default in the header.
        bare = [(i, self.make(bits.replace("v = 0", f"v = {i+2}"))) for i in range(3)]
        self.assertNotIn("digits of", adapter.dispatch(bare, True)[0])

    def test_pack_preserves_byte_scan_order(self):
        def arm(expr, seed=0):
            src = (f"h = {seed}\ni = 0\nwhile i < len(s):\n    h = {expr}\n"
                   "    i += 1\nreturn h")
            return self.make(src, "edit").arm({"v": ""}, moduli={10007: "MOD"})

        self.assertEqual(arm("h*17+s[i]"), "pack 17:x")
        self.assertEqual(arm("(h*17+(s[i]-1))%10007"), "pack 17 mod MOD:x-1")
        self.assertEqual(arm("(h*17+s[i])%101"), "pack 17 mod 101:x")
        self.assertNotIn("pack ", arm("h*17+s[i]", 1))
        for expr in ("(h*17+s[i]-1)%101", "(h*17+h)%101", "(h*17+(s[i]+h))%101",
                     "s[i]+h*17", "17*h+s[i]", "h*s[i]+2", "(h*17+s[i])%s[i]"):
            self.assertNotIn("pack ", arm(expr), expr)

    def test_private_digit_consumption_and_live_quotients(self):
        def emit(src):
            return self.make(src).arm({"v": "", "t": " = n"})

        bits = "t = n\nv = 0\nwhile t > 0:\n    v += t % 2\n    t //= 2\nreturn v"
        self.assertEqual(emit(bits), "sum bits of t")
        self.assertEqual(emit(bits.replace("2", "10")), "sum digits of t")
        self.assertIn("for bits bit2=t", emit("bit = 0\n" + bits.replace("v = 0", "v = 4")))
        self.assertIn("for bits bit=t v+=bit", emit(bits.replace("v = 0", "v = 5")))
        contextual = bits.replace("t ", "perform ").replace("v = 0", "v = 5")
        self.assertIn("for bits bit=(perform) v+=bit", emit(contextual))
        self.assertIn("for bits bit=t v+=bit+bit", emit(bits.replace("t % 2", "t % 2 + t % 2")))
        for rejected in (
            bits.replace("t > 0", "t != 0"), bits.replace("t > 0", "t > 1"),
            bits.replace("t % 2", "t % 3"), bits.replace("t //= 2", "t //= 4"),
            bits.replace("t % 2", "t % 2 + t"), bits.replace("v += t", "t += 1\n    v += t"),
            bits.replace("return v", "return v + t"), bits.replace("v += t", "v += n"),
        ):
            self.assertNotIn("bits ", emit(rejected))
        fixed = ("t = n\nv = 0\ni = 0\nwhile i < 4:\n    v = v*2+t%2\n"
                 "    t //= 2\n    i += 1\nreturn v")
        self.assertEqual(emit(fixed), "pack bits(4) of t")
        for rejected in (fixed.replace("v*2", "v*3"), fixed.replace("v = 0", "v = 1"),
                         fixed.replace("v*2+t%2", "t%2+v*2"), fixed.replace("return v", "return v+t")):
            self.assertNotIn("pack ", emit(rejected))
        quotient = "t = n\nv = 0\nwhile t > 0:\n    t //= 7\n    v += t\nreturn v"
        self.assertEqual(emit(quotient), "sum quotients(7) of t")
        for rejected in (quotient.replace("7", "1"), quotient.replace("7", "0"),
                         quotient.replace("v += t", "v += n"), quotient.replace("> 0", ">= 0"),
                         quotient.replace("return v", "return v+t"), quotient.replace("v = 0", "v = 1"),
                         quotient.replace("t //= 7\n    v += t", "v += t\n    t //= 7")):
            self.assertNotIn("quotients", emit(rejected))
        for rejected in (fixed.replace("v*2", "i*2"), fixed.replace("i += 1", "i += 2"),
                         fixed.replace("i = 0", "i = 1"), fixed.replace("i < 4", "i < n")):
            self.assertNotIn("bits(", emit(rejected))

    def test_pre_reads_hoists_and_loop_bindings(self):
        a = self.make("x = n\nreturn x")
        b = self.make("y = x\nx = n\nreturn y + x")
        self.assertEqual(adapter._common_locals([a, a, b]), {"v": ""})
        self.assertEqual(b.arm({"v": ""}), "var x y:=x x=n y+x")
        c = self.make("v = 0\nx = 0\nwhile x < n:\n    v += x\n    x += 1\nreturn v")
        self.assertEqual(adapter._common_locals([a, a, c]), {"v": ""})
        v = self.make("y = v\nv = 0\nreturn y + v")
        self.assertEqual(v.arm({"v": ""}), "y:=v v=0 y+v")
        self.assertEqual(self.make("v = 0\na = 0\nreturn v").arm({"v": "", "a": ""}), "v")
        self.assertEqual(self.make("v = n\nv += 1\nreturn v").arm({"v": ""}), "v=n v++")
        self.assertEqual(self.make("v = n\nreturn (v + 1) * 2").arm({"v": ""}), "v=n; (v+1)*2")
        with self.assertRaisesRegex(ValueError, "selector"):
            self.make("selector = n\nreturn selector")
        conflict = self.make("v = 0\nwhile v < n:\n    v += 1\nreturn 7")
        with self.assertRaisesRegex(ValueError, "loop binding"):
            adapter.dispatch([(2, conflict)], True)

    def test_contextual_names_in_dispatch_initializers_and_word_operators(self):
        for name in ("min", "max"):
            src = f"{name} = 1\nif n > {name}:\n    {name} = n\nreturn {name}"
            arm = self.make(src)
            self.assertNotIn(name, adapter._common_locals([arm, arm]))
            self.assertIn(f"if n>({name}) {{{name}=n}}", arm.arm({"v": ""}))
        for name in ("to", "divides"):
            src = f"{name} = n\nif n % {name} == 0:\n    return 1\nreturn 0"
            self.assertIn(f"({name}) divides n?1:0", self.make(src).arm({"v": ""}))
        src = "sum = n\nif sum % 2 == 0:\n    return 1\nreturn 0"
        self.assertIn("(sum)%2==0", self.make(src).arm({"v": ""}))

    def test_min_max_locals_are_separate_from_header_operands(self):
        for name in ("min", "max"):
            for test, header in (("n >= 0 and n < hi", "n in 0..hi"),
                                 ("n >= 0 and n <= hi", "n in 0 to hi"),
                                 ("n % hi == 0", "hi divides n")):
                src = f"hi = 4\n{name} = 0\nif {test}:\n    {name} = n\nreturn {name}"
                self.assertIn(f"if {header} {{{name}=n}}", self.make(src).arm({"v": ""}))
        self.assertIn("if 2 divides n v max=n", self.make(
            "v = 0\nif n % 2 == 0 and n > v:\n    v = n\nreturn v").arm({"v": ""}))

    def test_removed_loop_index_still_blocks_a_shared_initializer(self):
        src = ("v = k\nk = 0\nwhile k < len(s):\n    x = s[k]\n"
               "    v += x\n    k += 1\nreturn v")
        arms = [self.make(s, "edit") for s in (src, "k = 5\nreturn k", "k = 5\nreturn k+1")]
        self.assertIn("var k v:=k", emitter(src, task="edit"))
        self.assertNotIn("k", adapter._common_locals(arms))
        _, lines = adapter.dispatch(list(enumerate(arms)), False)
        self.assertIn("var k v=k", lines[0])

    def test_inlined_length_result_must_survive_fallthrough(self):
        src = ("v = len(s)\nif v > 0:\n    if s[0] == 65:\n"
               "        return 7\nreturn v")
        arm = self.make(src, "edit")
        self.assertEqual(arm.arm({"v": ""}), "if #s>0 {if s[0]==65 return 7} #s")

    def test_input_type_and_contiguous_runs(self):
        a = self.make("return n")
        b = self.make("return n + 1")
        text = self.make("return len(s)", "edit")
        decl, lines = adapter.dispatch([(4, a), (5, b), (9, b)], True)
        self.assertIn("  4..=5, 9 {\n    n\n    n+1\n    n+1\n  }\n  _ 0", decl)
        self.assertEqual(lines, {4: "n", 5: "n+1", 9: "n+1"})
        decl_d, lines_d = adapter.dispatch([(4, a), (5, b), (9, b)], True, distinct=True)
        self.assertIn("  4 n\n  5 n+1\n  9 n+1\n  _ 0", decl_d)
        self.assertEqual(lines_d, {4: "4 n", 5: "5 n+1", 9: "9 n+1"})
        for entries in ([], [(1, a), (1, b)], [(2, b), (1, a)], [(3, text)]):
            with self.assertRaises(ValueError):
                adapter.dispatch(entries, True)

    def test_implicit_byte_and_index_provenance(self):
        def loop(expr, init=0, hi="len(s)", step=1):
            src = (f"v = 0\ni = {init}\nwhile i < {hi}:\n"
                   f"    v += {expr}\n    i += {step}\nreturn v")
            return self.make(src, "edit").arm({"v": ""})

        self.assertEqual(loop("s[s[i]]"), "sum:s[x]")
        self.assertEqual(loop("i + s[i]"), "sum:i+x")
        self.assertEqual(loop("s[i - 1] + s[i] + s[i + 1]", 1, "len(s) - 1", 2),
                         "sum 1..-1 by 2:prev+x+next")
        self.assertEqual(loop("s[i + 1]", hi="len(s) - 1"), "sum ..-1:next")
        self.assertEqual(loop("s[i + 2]"), "sum:ahead")
        self.assertEqual(loop("s[i - 15]"), "sum:prev15")
        self.assertEqual(loop("s[i + 16]"), "sum:s[i+16]")
        self.assertEqual(loop("s[i - 2] + s[i + 5]"), "sum:prior+next5")
        self.assertEqual(loop("s[i]", hi="10"), "sum ..10:x")
        self.assertEqual(loop("s[i]", init=2), "sum 2..:x")
        src = "v = 0\ni = 0\nwhile i < len(s):\n    x = s[i]\n    v += x + i\n    i += 1\nreturn v"
        self.assertEqual(self.make(src, "edit").arm({"v": ""}), "sum:x+i")

    def test_nested_bindings_and_alias_conflicts_keep_explicit_loops(self):
        for name in ("prev", "next", "x", "prior", "next12"):
            src = (f"{name} = 2\ni = 0\nwhile i < len(s):\n"
                   f"    {name} += s[i]\n    i += 1\nreturn {name}")
            self.assertIn(f"for i=s {name}+=i", self.make(src, "edit").arm({"v": ""}))
        src = ("v = 0\ni = 0\nwhile i < len(s):\n    x = 0\n    while x < i:\n"
               "        v += s[i] + s[x]\n        x += 1\n    i += 1\nreturn v")
        self.assertEqual(self.make(src, "edit").arm({"v": ""}), "sum i=#s for x=i:s[i]+s[x]")
        src = src.replace("x", "j")
        self.assertEqual(self.make(src, "edit").arm({"v": ""}), "sum before:x+y")
        self.assertEqual(self.make(src, "edit").arm({"v": ""}, levels=1), "sum for j=i:x+s[j]")
        for name in ("back", "y", "z", "forward15"):
            conflict = f"{name} = 1\n" + src.replace("s[j]", f"s[j] + {name}")
            self.assertIn("sum for j=i:x+s[j]+" + name, self.make(conflict, "edit").arm({"v": ""}))

    def test_window_bound_and_subscript_provenance(self):
        def arm(expr, lo="0", hi="i"):
            src = (f"v = 0\ni = 0\nwhile i < len(s):\n    j = {lo}\n    while j < {hi}:\n"
                   f"        v += {expr}\n        j += 1\n    i += 1\nreturn v")
            return self.make(src, "edit").arm({"v": ""})

        self.assertEqual(arm("s[i] - s[j-1]", "1"), "sum for 1..i:x-back")
        self.assertEqual(arm("s[j] + s[i-1]"), "sum before:y+prev")
        self.assertEqual(arm("s[i] + s[j+16]"), "sum before:x+s[j+16]")
        self.assertEqual(arm("s[s[i]] + s[s[j]]"), "sum before:s[x]+s[y]")
        self.assertEqual(arm("s[i] + s[j]", "i+1", "len(s)"), "sum after:x+y")
        self.assertEqual(arm("s[i] + s[j]", "i+2", "len(s)"), "sum for i+2..:x+y")
        self.assertEqual(arm("s[j+1] + s[i]", "i", "len(s)-1"), "sum for i..-1:z+x")
        self.assertEqual(arm("s[i] + s[j]", "0", "i-1"), "sum for j=i-1:x+s[j]")
        self.assertEqual(arm("s[j] + s[i]", "2*i", "len(s)"), "sum for j=2*i..#s:s[j]+x")

    def test_nested_window_requires_recurrence_and_independent_places(self):
        group = [self.make("table = [0] * 257\nv = 0\ni = 0\nwhile i < len(s):\n"
                           "    j = 0\n    while j < i:\n"
                           f"        table[j] += s[i] + {i}\n"
                           "        v += table[j] + s[j] + s[j-1]\n"
                           "        j += 1\n    i += 1\nreturn v", "edit") for i in range(3)]
        two = adapter.dispatch(list(enumerate(group[:2])), False)
        self.assertNotIn("  stream j", two[0])
        self.assertIn("for j=i:table[j]+=x+0", two[1][0])
        source, arms = adapter.dispatch(list(enumerate(group)), False)
        self.assertIn("  stream j, [back, y, _] = s\n  view col = table[j]\n", source)
        self.assertEqual(arms[0], "sum before:col+=x+0 col+y+back")
        self.assertEqual(adapter.dispatch(list(enumerate(group[:2])), False), two)

    def test_views_require_distinct_arms_and_avoid_all_existing_bindings(self):
        def entry(expr, prefix=""):
            return self.make(prefix + "v = 0\ni = 0\nwhile i < len(s):\n"
                             f"    v += {expr}\n    i += 1\nreturn v", "edit")

        a = entry("(s[i] - 48) * (s[i] - 48)")
        b = entry("i * (s[i] - 48)")
        c = entry("s[i] - 48 + num", "num = 2\n")
        # Unbounded `acc` cannot reassociate `(acc + s[i]) - 48`.
        d = self.make("acc = 0\ni = 0\nwhile i < len(s):\n    acc = acc + s[i] - 48\n"
                      "    i += 1\nreturn acc", "edit")
        short, _ = adapter.dispatch([(0, a), (1, b), (2, d)], False)
        self.assertNotIn("  view ", short)
        source, lines = adapter.dispatch([(0, a), (1, b), (2, c), (3, d)], False)
        self.assertIn("  view num2 = x - 48\n", source)
        self.assertEqual(lines[0], "sum num2*num2")
        self.assertEqual(lines[1], "sum i*num2")
        self.assertEqual(lines[2], "num:=2 sum num2+num")
        self.assertEqual(lines[3], "var acc for {acc=acc+x-48} acc")
        self.assertEqual(adapter.dispatch([(0, a), (1, b), (2, d)], False)[0], short)
        # Lexically bounded index `i < #s` CAN reassociate `(i + s[i]) - 48 -> i + num`.
        bounded = entry("i + s[i] - 48")
        bsource, blines = adapter.dispatch([(0, a), (1, b), (2, bounded)], False)
        self.assertIn("  view num = x - 48\n", bsource)
        self.assertEqual(blines[2], "sum i+num")

    def test_byte_position_and_value_are_distinct_in_views(self):
        def item(expr):
            return self.make("v = 0\ni = 0\nwhile i < len(s):\n"
                             f"    if {expr}:\n        v += 1\n    i += 1\nreturn v", "edit")

        group = [(i, item(expr)) for i, expr in enumerate((
            "i == 0", "i == 0 or s[i] == 65", "i == 0 or s[i-2] == 0", "s[i] == 0"))]
        block, lines = adapter.dispatch(group, False)
        self.assertIn("stream i, [prior, _, x, _, _] = s", block)
        self.assertIn("view first = i == 0", block)
        self.assertEqual(lines[2], "count first||prior==0")
        self.assertEqual(lines[3], "count x==0")

    def test_fixed_window_preserves_guarded_reads_and_signed_order(self):
        def arm(src):
            return self.make(src, "edit").arm({"v": ""})
        scan = "if len(s) < 7:\n    return 0\nreturn s[4] + s[5] - s[6]"
        self.assertEqual(arm(scan), "at 5:#s<7?0:prev+x-next")
        for other in (scan.replace("s[5]", "s[4]"), scan.replace("s[5]", "s[len(s)]"),
                      scan.replace("s[6]", "s[35]"), "prev = 3\n" + scan, "i = 0\n" + scan):
            self.assertNotIn("at ", arm(other))
        edge = (1 << 63) - 1
        self.assertEqual(arm(f"return s[{edge}]+s[{edge-1}]+s[{edge-2}]"),
                         f"at {edge-1}:next+x+prev")

    def test_bound_window_keeps_initializer_and_avoids_capture(self):
        src = ("v = 0\ni = 0\nwhile i < len(s):\n    j = 12 // (i + 1)\n"
               "    v += s[j] - s[j-1]\n    i += 1\nreturn v")
        arm = lambda s: self.make(s, "edit").arm({"v": ""})
        self.assertEqual(arm(src), "sum:at j=12/(i+1):y-back")
        self.assertNotIn("at ", arm("y = 1\n" + src.replace("s[j] -", "s[j] + y -")))
        self.assertNotIn("at ", arm(src.replace("s[j-1]", "s[i]")))
        self.assertNotIn("at ", self.make(src, "edit").arm({"v": ""}, levels=1))
        self.assertNotIn("at ", arm(src.replace("return v", "return v + j")))

    def test_bound_table_position_follows_mutation_and_requires_shared_place(self):
        src = ("table = [0] * 257\ni = 0\nwhile i < len(s):\n"
               "    j = i\n    table[j] = 1\n    j += 1\n    table[j] = s[i]\n"
               "    i += 1\nreturn table[0]")
        shared = {"table": "[257]", "v": ""}
        places = {("j", "", 0): "column"}
        self.assertNotIn("at ", self.make(src, "edit").arm(shared))
        code = self.make(src, "edit").arm(shared, places=places)
        self.assertIn("at j=i:column=1 j++ column=x", code)
        leaked = src.replace("return table[0]", "return j")
        self.assertNotIn("at ", self.make(leaked, "edit").arm(shared, places=places))
        changed = src.replace("j = i", "j = 0").replace("j += 1\n    table", "j -= 1\n    if j > 0:\n        table")
        code = self.make(changed, "edit").arm(shared, {("j", "==", 0): "start"}, places=places)
        self.assertIn("at j=0:column=1 j-- if j>0 column=x", code)

    def test_comparison_views_keep_guards_bounds_and_operand_order(self):
        def item(expr, lo="0", hi="len(s)", before=""):
            return self.make(f"v = 0\ni = {lo}\nwhile i < {hi}:\n{before}"
                             f"    if {expr}:\n        v += 1\n    i += 1\nreturn v", "edit")

        def group(*items):
            return adapter.dispatch(list(enumerate(items)), False)

        up = item("s[i] > s[i-1]", "1")
        guarded = item("i>0 and s[i] > s[i-1]")
        unproved = item("s[i-1] < s[i]", "1", "17")
        self.assertNotIn("view rising", group(up, guarded, unproved)[0])
        block, lines = group(up, guarded, item("i>0 and s[i-1] < s[i]"), unproved)
        self.assertIn("stream i, [prev, x, _] = s", block)
        self.assertIn("view rising = x > prev", block)
        self.assertEqual(list(lines.values()), ["count 1..:rising", "count i>0&&rising",
                                                "count i>0&&rising", "count 1..17 prev<x"])
        block, lines = group(item("i==0"), item("i!=0"), item("i>0"),
                             item("i>0", before="    i -= 2\n"), item("i>0", "-2"))
        self.assertIn("view first = i == 0", block)
        self.assertEqual(list(lines.values()), ["count first", "count !first", "count !first",
                                                "while:i-=2 if i>0 v++", "count i=-2..#s:i>0"])
        block, lines = group(item("s[i]<77"), item("s[i]>=77"),
                             item("s[i]<77 and s[i+1]<77"), item("s[i-1]<77"))
        self.assertIn("view below = x < 77", block)
        self.assertEqual(list(lines.values()), ["count below", "count !below",
                                                "count below&&next<77", "count prev<77"])

    def test_indexed_views_keep_the_table_and_subscript(self):
        def entry(key, add="1", prefix=""):
            return self.make(prefix + "table = [0] * 257\nv = 0\ni = 0\nwhile i < len(s):\n"
                             f"    table[{key}] += {add}\n    v += table[{key}]\n"
                             "    i += 1\nreturn v", "edit")
        a = entry("s[i]-48")
        b = entry("s[i]-48", "i")
        c = entry("s[i]-48", "bin", "bin = 42\n")
        d = entry("s[i]-49")
        e = entry("s[i-1]-48")
        few = list(enumerate((a, b, d)))
        short = adapter.dispatch(few, False)
        self.assertNotIn(" = table[", short[0])
        source, lines = adapter.dispatch([*few, (3, e), (4, c)], False)
        self.assertIn("  stream [pre, bin2, _] = table[s - 48]\n", source)
        self.assertIn("bin2++ bin2", lines[0])
        self.assertIn("bin2+=i bin2", lines[1])
        self.assertIn("table[x-49]", lines[2])
        self.assertIn("pre++ pre", lines[3])
        self.assertIn("bin2+=bin bin2", lines[4])
        self.assertEqual(adapter.dispatch(few, False), short)

    def test_indexed_views_distinguish_byte_and_position(self):
        def item(key, offset):
            return self.make("table = [0] * 257\ni = 0\nwhile i < len(s):\n"
                             f"    table[{key}] += {offset}\n    i += 1\nreturn table[0]", "edit")
        group = [item(key, offset) for key in ("i", "s[i]") for offset in (1, 2, 3)]
        block, lines = adapter.dispatch(list(enumerate(group)), False)
        self.assertIn("  view slot = table[i]\n", block)
        self.assertIn("  view bin = table[x]\n", block)
        self.assertIn("slot++", lines[0])
        self.assertIn("bin++", lines[3])
        self.assertTrue(all(k.endswith(" table[0]") for k in lines.values()))

    def test_spans_are_exact_repeatable_and_capture_free(self):
        def entry(expr, start=1, end="len(s)-1", step=1, prefix=""):
            return self.make(f"{prefix}v = 0\ni = {start}\nwhile i < {end}:\n"
                             f"    v += {expr}\n    i += {step}\nreturn v", "edit")

        items = [entry("s[i-1]"), entry("s[i+1]"), entry("i", end="len(s)"),
                 entry("i", step=2), entry("s[i] + i", start=0)]
        few = list(enumerate(items))
        source, lines = adapter.dispatch(few, False)
        self.assertNotIn("  span ", source)
        items.append(entry("s[i] + inside", prefix="inside = 1\n"))
        source2, lines2 = adapter.dispatch(list(enumerate(items)), False)
        self.assertIn("  span inside2 = 1..#s - 1\n", source2)
        self.assertEqual(lines2[0], "sum inside2 prev")
        self.assertEqual(lines2[1], "sum inside2 next")
        self.assertEqual(lines2[5], "inside:=1 sum inside2 x+inside")
        for i in (2, 3, 4):
            self.assertEqual(lines2[i], lines[i])
        self.assertEqual(adapter.dispatch(few, False), (source, lines))

    def test_span_bounds_and_steps_preserve_the_explicit_range(self):
        for start, inclusive, trim, step, relative, explicit in (
                (0, False, -1, 1, "", "0..n"),
                (0, False, -1, 2, "by 2", "0..n by 2"),
                (1, True, -1, 1, "1..=", "1..=n"),
                (0, False, 0, 1, "..-0", "0..n - 0"),
                (1, False, 2, 2, "1..-2 by 2", "1..n - 2 by 2")):
            shape = adapter.Span(start, inclusive, trim, step)
            self.assertEqual(adapter._span_text(shape), relative)
            self.assertEqual(adapter._span_text(shape, "n"), explicit)

    def test_only_literal_printable_membership(self):
        def condition(k):
            src = f"if n == 97 or n == 98 or n == {k}:\n    return 1\nreturn 0"
            return self.make(src).arm({"v": ""})
        self.assertEqual(condition(99), 'flag n in "abc"')
        for k in (0, 10, 31, 34, 92, 123, 125, 127, 255):
            self.assertEqual(condition(k), f"flag n in [97, 98, {k}]")
        self.assertNotIn(" in ", condition(97))

    def test_independent_arm_accounting_and_panic_identity(self):
        source = adapter.files()["suite.swt"]
        _, arms, _, frames = verify.parse_reference(source)
        self.assertEqual([arms[i] for i in range(96)], list(adapter.kernels().values()))
        self.assertTrue(arms[25].startswith("25 "))
        self.assertTrue(arms[30].startswith("30 "))
        self.assertTrue(arms[71].startswith("71 "))
        for replacement in ("0..=10", "0..=12", "1..=0", "12..=23", "44, 0..=11"):
            with self.assertRaises(SystemExit):
                verify.parse_reference(source.replace("0..=11", replacement, 1))
        for replacement in ("  0 ", "  12 ", "  96 ", "  _ "):
            with self.assertRaises(SystemExit):
                verify.parse_reference(source.replace("  30 ", replacement, 1))
        lineno = next(line for (owner, line), key in frames.items() if key == b"q44")
        failure = (b"panic: index out of bounds at suite.swt:1 in run_num\n"
                   + f"  #0 run_num (suite.swt:{lineno})\n".encode())
        self.assertEqual(verify.panic_signature(failure, frames), (b"index out of bounds", b"q44"))
        self.assertIsNone(verify.panic_signature(failure.replace(b"run_num", b"run_txt"), frames))
        self.assertIsNone(verify.panic_signature(failure.replace(b"run_num", b"q44"), frames))

    def test_wave2_numeric_rewrites_and_soundness(self):
        def num_arm(src, moduli=None):
            _, lines = adapter.dispatch([(0, self.make(src))], True, moduli)
            return lines[0].removeprefix("0 ")

        # Mod-bounded Fibonacci shift is valid ONLY when 2 <= M <= INT_MAX // 2.
        fib_mod = ("a = 0\nb = 1\ni = 0\nwhile i < n:\n    t = (a + b) % 10007\n"
                   "    a = b\n    b = t\n    i += 1\nreturn a")
        self.assertEqual(num_arm(fib_mod), "fold 1,0 mod 10007 a+b")
        fib_plain = fib_mod.replace(" % 10007", "")
        self.assertNotIn("fold ", num_arm(fib_plain))
        fib_huge = fib_mod.replace("10007", str((1 << 62) + 10))
        self.assertNotIn("fold ", num_arm(fib_huge))

        # `product 1..=K over i (n+1-i)` -> `product ..K over i+1 n-i` ONLY when K >= 2.
        ch5 = "v = 1\ni = 1\nwhile i <= 5:\n    v = v * (n + 1 - i) // i\n    i += 1\nreturn v"
        self.assertEqual(num_arm(ch5), "product ..5 over i+1 n-i")
        self.assertNotIn("..1", num_arm(ch5.replace("<= 5", "<= 1")))

        # `find ...` ONLY when P(0) is proved True & trap-free.
        inv = "x = 1\nwhile x * n % 1009 != 1:\n    x += 1\nreturn x"
        self.assertEqual(num_arm(inv), "find ... i*n%1009==1")
        self.assertNotIn("find ...", num_arm(inv.replace("!= 1", "!= 0")))

        # Dead symbolic zero-fill loop proof requires unconditional follow-up loop.
        part = ("table = [0] * 257\ntable[0] = 1\ni = 1\nwhile i <= n:\n    table[i] = 0\n    i += 1\n"
                "i = 1\nwhile i <= n:\n    j = i\n    while j <= n:\n"
                "        table[j] = (table[j] + table[j - i]) % 10007\n        j += 1\n    i += 1\nreturn table[n]")
        self.assertEqual(num_arm(part), "memo 1 1..= suffix += mod 10007 lag i")
        # If table[i] = 0 is NOT followed by an unconditional 1..=n loop, it MUST stay (bounds trap!).
        only_fill = "table = [0] * 257\ni = 1\nwhile i <= n:\n    table[i] = 0\n    i += 1\nreturn 0"
        self.assertIn("table[i]=0", num_arm(only_fill))

        # Primes, power, ratio.
        tot = ("x = n\nv = n\np = 2\nwhile p * p <= x:\n    if x % p == 0:\n        v -= v // p\n"
               "        while x % p == 0:\n            x //= p\n    p += 1\nif x > 1:\n    v -= v // x\nreturn v")
        self.assertIn("for primes p", num_arm(tot))
        pwr = ("x = n\nb = 13\nv = 1\nwhile x > 0:\n    if x % 2 == 1:\n        v = v * b % 1009\n"
               "    b = b * b % 1009\n    x //= 2\nreturn v")
        self.assertIn("power 13 mod 1009", num_arm(pwr))
        rat = ("a = n\nb = 97\nv = 0\nwhile b > 0:\n    v += a // b\n    r = a % b\n"
               "    a = b\n    b = r\nreturn v")
        self.assertIn("sum ratio 97", num_arm(rat))

    def test_wave2_text_and_bounded_reassociation_soundness(self):
        def txt_arm(src, moduli=None):
            _, lines = adapter.dispatch([(0, self.make(src, "edit"))], False, moduli)
            return lines[0].removeprefix("0 ")

        # Bounded modular pack `(h*17 + s[i] - 1) % 101` IS sound; huge mult or unbounded seed MUST NOT reassociate!
        good_pack = "h = 0\ni = 0\nwhile i < len(s):\n    h = (h * 17 + s[i] - 1) % 101\n    i += 1\nreturn h"
        self.assertEqual(txt_arm(good_pack), "pack 17 mod 101 x-1")
        huge_mult = good_pack.replace("17", "100000000000000000")
        self.assertNotIn("pack ", txt_arm(huge_mult))
        unmod_pack = "h = 0\ni = 0\nwhile i < len(s):\n    h = h * 17 + s[i] - 1\n    i += 1\nreturn h"
        self.assertNotIn("pack ", txt_arm(unmod_pack))

        # Stream-mode `every`, `in s`, `runs`, `skip`, `toggle`, `diff`, `balance exact`, `find "..."`, `%%`.
        self.assertEqual(txt_arm("if len(s) == 0:\n    return 0\ni = 0\nwhile i < len(s):\n"
                                 "    if s[i] < 65 or s[i] > 90:\n        return 0\n    i += 1\nreturn 1"),
                         'flag every in "A-Z"')
        self.assertEqual(txt_arm("i = 1\nwhile i < 4:\n    j = 0\n    while j < len(s) and s[j] != i:\n"
                                 "        j += 1\n    if j == len(s):\n        return 0\n    i += 1\nreturn 1"),
                         "flag all 1..4 in s")
        self.assertEqual(txt_arm("i = 0\nwhile i < len(s) - 1:\n    if s[i] == 51 and s[i + 1] == 55:\n"
                                 "        return i\n    i += 1\nreturn -1"),
                         'find "37"')
        self.assertEqual(txt_arm("v = 0\ni = 0\nwhile i < len(s):\n    v += (s[i] - 48) * (1 + 2 * (i % 2))\n"
                                 "    i += 1\nreturn (10 - v % 10) % 10"),
                         "-sum:(x-48)*(1+i%2*2)%%10")
        # Components `replace` MUST evaluate `s[i]-48` BEFORE `s[i+1]-48` (OOB trap order).
        comp = ("table = [0] * 257\ni = 0\nwhile i < 10:\n    table[i] = i\n    i += 1\nv = 10\ni = 0\n"
                "while i < len(s):\n    a = table[s[i] - 48]\n    b = table[s[i + 1] - 48]\n"
                "    if a != b:\n        v -= 1\n        j = 0\n        while j < 10:\n"
                "            if table[j] == b:\n                table[j] = a\n            j += 1\n"
                "    i += 2\nreturn v")
        self.assertEqual(txt_arm(comp), "fill 10 10-count by 2 replace 10 table[x-48],table[next-48]")


class SharedTreeTests(unittest.TestCase):
    def test_interface_metadata_attribution_and_build_flags(self):
        from evaluation.matched.cases import NUMERIC, TASKS
        self.assertEqual(adapter.NAME, "Sweat")
        self.assertEqual(adapter.KEY, "sweat")
        self.assertEqual(adapter.TOOL, "bin/sweat")
        self.assertEqual(adapter.LICENSE, "MIT")
        self.assertEqual(adapter.ARTIFACT, "suite")
        self.assertEqual(adapter.LAUNCH, ["./suite"])
        self.assertEqual(getattr(adapter, "INPUT", "argv"), "argv")
        self.assertEqual(adapter.RUN_ENV, {})
        self.assertTrue(adapter.NOTE)
        self.assertTrue(adapter.SOURCE)
        verify_release(adapter, COMPILER)
        self.assertIn("Language Index", adapter.__doc__)
        self.assertIn("MIT", adapter.__doc__)

        calls = []
        original = adapter.step

        def fake_step(args, cwd=None, timeout=None):
            calls.append((args, cwd, timeout))
            return ""

        adapter.step = fake_step
        try:
            result = adapter.build(Path("fake-tools"), Path("fake-tools"))
        finally:
            adapter.step = original
        self.assertEqual(result, ["suite"])
        self.assertEqual(len(calls), 1)
        args, cwd, timeout = calls[0]
        self.assertEqual(args[0], "fake-tools/bin/sweat")
        self.assertEqual(args[1:3], ["build", "suite.swt"])
        for flag in ("--release", "--strip", "--forbid-unsafe", "--no-cache", "--human", "-o", "suite"):
            self.assertIn(flag, args)
        self.assertEqual(cwd, Path("fake-tools"))
        self.assertEqual(timeout, 180)
        self.assertEqual(len(NUMERIC), 22)
        self.assertEqual(len(TASKS), OFFICIAL_TASKS)

    def test_release_requires_complete_pin_and_matching_compiler(self):
        with tempfile.TemporaryDirectory() as work:
            tool = Path(work) / "sweat"
            tool.write_bytes(b"compiler fixture")
            with patch.multiple(adapter, VERSION="1.2.3", REVISION="a" * 40,
                                DIGEST=digest(tool.read_bytes())):
                verify_release(adapter, tool)
                with patch.object(adapter, "REVISION", ""), self.assertRaises(SystemExit):
                    verify_release(adapter, tool)
                tool.write_bytes(b"changed")
                with self.assertRaises(SystemExit):
                    verify_release(adapter, tool)

    def test_private_environment_restores_compiler_cache(self):
        with tempfile.TemporaryDirectory() as work, patch.dict(os.environ, SWEAT_CACHE_DIR="outside"):
            env = work_environment(Path(work))
            with private_environment(env):
                cache = Path(os.environ["SWEAT_CACHE_DIR"])
                self.assertTrue(cache.is_dir() and cache.parent == Path(work))
            self.assertEqual(os.environ["SWEAT_CACHE_DIR"], "outside")

    def test_exact_source_and_structure(self):
        from evaluation.matched.cases import TASKS
        files = adapter.files()
        self.assertEqual(list(files), ["suite.swt"])
        source = files["suite.swt"]
        data = source.encode()
        self.assertEqual(len(data), EXPECTED_BYTES)
        self.assertEqual(digest(data), EXPECTED_SHA256)
        kernels = adapter.kernels()
        self.assertEqual(list(kernels), list(TASKS))
        self.assertEqual(len(kernels), OFFICIAL_TASKS)
        self.assertEqual(len(set(kernels.values())), OFFICIAL_TASKS)
        header, arms, driver, frames = verify.parse_reference(source)
        self.assertEqual(header, adapter.HEAD)
        self.assertEqual(driver, adapter.driver())
        self.assertEqual(len(frames), OFFICIAL_TASKS)
        for index, task in enumerate(TASKS):
            kernel = kernels[task]
            self.assertEqual(source.count(kernel), 1, task)
            self.assertEqual(kernel, arms[index], task)
        self.assertIn("use std.env (arg_count, arg_view, ArgView)", source)
        self.assertIn("use std.io (StackBufWriter)", source)
        self.assertIn("  digits of x\n  stream i = n", source)
        self.assertEqual(arms[0], "sum quotients 5")
        self.assertEqual(arms[1], "bisect last ..= within")
        self.assertEqual(arms[2], "v=n for primes p v-=v/p")
        self.assertEqual(arms[3], "sum 1 while within if i divides n sq<n?i+n/i:i")
        self.assertEqual(arms[4], "flag n>1&&all 2 while within:n%i!=0")
        self.assertEqual(arms[5], "count primes")
        self.assertEqual(arms[6], "fold 1,0 mod MOD a+b")
        self.assertEqual(arms[7], "steps while x>1:x=2 divides x?x/2:3*x+1")
        self.assertEqual(arms[8], "power 37 mod MOD")
        self.assertEqual(arms[9], "sum while full mod i 7")
        self.assertEqual(arms[10], "pack digits")
        self.assertEqual(arms[11], "sum ratio 997")
        self.assertEqual(arms[12], "count runs!=32")
        self.assertEqual(arms[13], "chain prev==x")
        self.assertEqual(arms[14], "fold a+(==9?8-a%8:1)")
        self.assertEqual(arms[15], "count(1) !toggle==34&&==44")
        self.assertEqual(arms[16], "count tail prev>96&&<91")
        self.assertEqual(arms[17], "steps skip 2==37")
        self.assertEqual(arms[18], "max(-1) balance exact==40")
        self.assertEqual(arms[19], "(sum 2 divides len-i?2*num-(9 when high):num)%10")
        self.assertEqual(arms[20], "flag pack 2 mod 7 num==0")
        self.assertEqual(arms[21], "at 2:len==5&&==58&&(h:=two*10+one)<24&&(m:=sec*10+far)<60?h*60+m:-1")
        self.assertEqual(arms[22], 'flag every in "_a-z"||!first&&in "0-9"')
        self.assertEqual(arms[23], "flag all split(4) 46:v=0 every (first||v!=0)&&(v*=10 +=num)<256")
        self.assertEqual(arms[24], "count fit prev<x>next")
        self.assertEqual(arms[25], "25 sum.abs diff")
        self.assertEqual(arms[26], "max x-mins 58")
        self.assertEqual(arms[27], "chain prev<x")
        self.assertEqual(arms[30], "30 max sums floor 0 mid")
        self.assertEqual(arms[31], "right:=sum num find exclusive sum num==(right-=num)")
        self.assertEqual(arms[32], "count before y<x")
        self.assertEqual(arms[33], "count suffix sums y-53==0")
        self.assertEqual(arms[35], "max rolling 5 num")
        self.assertEqual(arms[36], "sum i=2*len:steps rev ..=i/2==(i+1)/2..")
        self.assertEqual(arms[37], "find(len) tail i..==..len-i")
        self.assertEqual(arms[38], "argmin lex s[(i+j)%len]")
        self.assertEqual(arms[39], "count tail all before x!=y||prev!=back")
        self.assertEqual(arms[40], "find(0) rev tail ..i==len-i..")
        self.assertEqual(arms[41], "max ..half for half.. steps i..half==j..")
        self.assertEqual(arms[42], "max memo 1+max before if y<x table[j]")
        self.assertEqual(arms[43], "fold max(b,a+num)")
        self.assertEqual(arms[44], "memo full 1+min d=[1,4,7] if i>=d lag d")
        self.assertEqual(arms[45], "fold 1 mod MOD:(b when!=48)+(a when !first&&(prev==49||prev==50&&<55))")
        self.assertEqual(arms[46], "var edge for ..-1 peaks i+num:if i==edge:if (edge=it)==i return -1 v++")
        self.assertEqual(arms[47], "grid ..half,half.. edge i:min(diag+flag a!=b,up+1,left+1)")
        self.assertEqual(arms[48], "65536*sum mod 65521 sums 1 into a+a")
        self.assertEqual(arms[49], "256*sum mod 255 sums into a+a")
        self.assertEqual(arms[50], "-sum num*(1+i%2*2)%%10")
        self.assertEqual(arms[51], "sum bits")
        self.assertEqual(arms[52], "steps exact divisions 2")
        self.assertEqual(arms[53], "pack bits 24")
        self.assertEqual(arms[54], "for insert x sum i*slot")
        self.assertEqual(arms[55], "count after x>y")
        self.assertEqual(arms[56], "for bin++ find ... sums slot>half")
        self.assertEqual(arms[57], "bisect !high")
        self.assertEqual(arms[58], 'find "37"')
        self.assertEqual(arms[59], "find fit ahead==x!=next")
        self.assertEqual(arms[60], "abs sum pair wrap x*z-y*next")
        self.assertEqual(arms[61], "max pair after sq(x-y)+sq(next-z)")
        self.assertEqual(arms[62], "sum.abs diff 2")
        self.assertEqual(arms[63], "max peaks-x")
        self.assertEqual(arms[64], "sum diff>0")
        self.assertEqual(arms[65], "fold 10000 a+a*num/100")
        self.assertEqual(arms[66], "fill 10 10-count pair replace 10 bin,peer")
        self.assertEqual(arms[67], "memo 1 9 for pair if bin==1 peer=1")
        self.assertEqual(arms[68], "max ++bin")
        self.assertEqual(arms[69], "for min(a,b)+=num max(a,b)")
        self.assertEqual(arms[70], "sum exclusive sum num")
        self.assertEqual(arms[71], "71 max sums floor 0 mid")
        self.assertEqual(arms[72], "sum.square pair x-next")
        self.assertEqual(arms[73], "sum pair num*sec")
        self.assertEqual(arms[74], "len*sum.square-sq(sum)")
        self.assertEqual(arms[75], "2*count runs")
        self.assertEqual(arms[76], "steps 1 divisions 128")
        self.assertEqual(arms[77], "pack.zigzag 19 mod MOD diff num")
        self.assertEqual(arms[78], "product over i+2 4*i+2")
        self.assertEqual(arms[79], "product ..5 over i+1 n-i")
        self.assertEqual(arms[80], "memo 1 full suffix += mod MOD lag i")
        self.assertEqual(arms[81], "product while full mod MOD")
        self.assertEqual(arms[82], "find ... i*n%1009==1")
        self.assertEqual(arms[83], "pack 31 mod 65537")
        self.assertEqual(arms[84], "pack 26 mod MOD (x-84)%26")
        self.assertEqual(arms[85], "flag all 97..123 in s")
        self.assertEqual(arms[86], 'count in "aeiou"')
        self.assertEqual(arms[87], "find balance high==0 -> i+1")
        self.assertEqual(arms[88], "last balance ..=8 high")
        self.assertEqual(arms[89], "count skip 2 high")
        self.assertEqual(arms[90], "sum.square diff diff")
        self.assertEqual(arms[91], "sum fit mid*past")
        self.assertEqual(arms[92], "count tail mid*lag<0")
        self.assertEqual(arms[93], "count bin++==0")
        self.assertEqual(arms[94], "for bin++ argmax ..10 slot")
        self.assertEqual(arms[95], "sum bin++")
        self.assertIn("const MOD: Int = 1000003", source)
        self.assertEqual(sum("MOD" in k for k in kernels.values()), 7)
        self.assertNotIn("  var p = 2\n", source)
        self.assertIn("  var table[257], a, b\n", source)
        self.assertIn("  view sq = i * i\n  view within = sq <= n\n  span full = 1..=n\n", source)
        self.assertIn("  view len = #s\n  view half = #s / 2\n", source)
        self.assertIn("  stream i, [_, prev, x, next, ahead] = s\n", source)
        self.assertIn("  stream [two, one, num, sec, far] = s - 48\n", source)
        self.assertIn("  stream [past, _, lag, mid, _, _, _] = s - 53\n", source)
        self.assertIn("  stream [_, bin, peer] = table[s - 48]\n", source)
        self.assertIn("  view high = x >= 53\n  view first = i == 0\n  view slot = table[i]\n", source)
        self.assertIn("  span pair = 0..#s by 2\n  span tail = 1..#s\n", source)
        self.assertIn("  stream j, [back, y, z] = s\n", source)
        self.assertNotIn("view later", source)
        self.assertEqual(source.count("table[257]"), 2)
        self.assertEqual(source.count(";"), 0)
        self.assertIn("dispatch run_txt(selector, s: ArgView) -> v", source)
        self.assertNotIn("; else", source)
        for token in ("unsafe", "extern", "libc", "std.ffi", "std.net", "vtable", "vlength"):
            self.assertNotIn(token, source)

    def test_shared_tree_rule_counts(self):
        from collections import Counter
        from evaluation.matched.cases import TASKS
        from evaluation.matched.emit import body
        counts = Counter()
        compounds = 0
        inlined = []
        for task in TASKS:
            nodes = copy.deepcopy(body(task))
            emitter = adapter.Emitter(task, adapter.rewrite_tree(nodes, task))
            self.assertFalse(emitter.hoisted, task)
            if emitter.inline_len:
                self.assertEqual(emitter.inline_len, "size", task)
                inlined.append(task)
            for candidate in adapter.analyze_tree(nodes).candidates:
                counts[candidate.rule] += 1
            for node in ast.walk(ast.Module(body=nodes, type_ignores=[])):
                if isinstance(node, ast.Assign) and adapter._compound_assign(node):
                    compounds += 1
        self.assertEqual(
            counts,
            Counter({
                "simple": 83,
                "offset": 5,
                "inclusive_body_dominates_exit": 4,
                "inclusive_bound_lt_intmax": 3,
                "inclusive_literal": 1,
            }),
        )
        self.assertEqual(sum(counts.values()), 96)
        self.assertEqual(compounds, 5)
        self.assertEqual(len(inlined), 34)
        self.assertTrue(set(inlined).isdisjoint({"rotation"}))

    def test_generic_compiled_probe(self):
        if COMPILER is None:
            self.skipTest("pass --compiler or set SWEAT_COMPILER to compile generic probes")
        with tempfile.TemporaryDirectory(prefix="sweat-generic-") as directory:
            root = Path(directory)
            verify_generic_probes(adapter, COMPILER, root, work_environment(root))


class ReplayTests(unittest.TestCase):
    """Exercise the local comparison without executing any reference binaries."""

    def test_harness_snapshot(self):
        if not str(verify.ADAPTER_PATH).startswith(str(verify.HERE)):
            self.skipTest("harness archive requires the in-tree adapter "
                          "(tests/language_index/sweat.py); private V6 "
                          "adapter lives outside the tests tree")
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder)
            files = compare.archive_harness(out)
            self.assertEqual(set(files), {"sweat.py", "test_sweat.py", "compare.py", "verify.py", "elf_checks.py"})
            for name, sha in files.items():
                root = out / "harness"
                if name != "elf_checks.py":
                    root /= "language_index"
                self.assertEqual(digest((root / name).read_bytes()), sha)

    def test_tokenizer_cache_is_read_only(self):
        from evaluation.matched import tokens
        self.assertEqual(tuple(compare.TOKEN_FILES), tokens.ENCODINGS)
        with self.assertRaisesRegex(SystemExit, "TIKTOKEN_CACHE_DIR"):
            compare.check_tokenizer_cache(None)
        # Use tiny stand-ins so the tests themselves need no tokenizers.
        files = {name: (key, digest(name.encode()))
                 for name, (key, _) in compare.TOKEN_FILES.items()}
        with tempfile.TemporaryDirectory() as cache, patch.object(compare, "TOKEN_FILES", files):
            for name, (key, _) in files.items():
                path = Path(cache) / key
                with self.assertRaisesRegex(SystemExit, key):
                    compare.check_tokenizer_cache(cache)
                path.write_bytes(b"damaged")
                with self.assertRaisesRegex(SystemExit, key):
                    compare.check_tokenizer_cache(cache)
                self.assertEqual(path.read_bytes(), b"damaged")
                path.write_bytes(name.encode())
            compare.check_tokenizer_cache(cache)

    def test_schedule_and_raw_observations(self):
        from evaluation.matched import run
        field = (*compare.REFERENCES, compare.CANDIDATE, compare.RECOMPILED)
        trials = iter(compare.schedule(field))
        rows = []
        for session, task, block, order, args, want in run.schedule(verify.EDITION):
            names = []
            for _ in field:
                key, actual_args, expected = next(trials)
                self.assertEqual((key[:3], actual_args, expected), ([session, task, block], args, want))
                names.append(key[3])
                rows.append([*key, 200000, 100, 40, 0, 0, 0, digest(want)])
            self.assertCountEqual(names, field)
            self.assertEqual([n for n in names if n in compare.REFERENCES],
                             [n for n in order if n in compare.REFERENCES])
            if block in (1, 3):
                self.assertEqual(names, previous[::-1])
            previous = names
        self.assertIsNone(next(trials, None))
        self.assertEqual(len(rows), 7680)
        compare.check_rows(rows, field)
        for col, value in ((2, 0), (4, -1), (5, 0), (6, None), (-1, "bad")):
            broken = rows[0].copy()
            broken[col] = value
            with self.subTest(col=col), self.assertRaises(SystemExit):
                compare.check_rows([broken, *rows[1:]], field)
        with self.assertRaises(SystemExit):
            compare.check_rows([rows[1], rows[0], *rows[2:]], field)
        with self.assertRaises(SystemExit):
            compare.check_rows(rows[:-1], field)

    def test_scoring_and_diagnostic_controls(self):
        from evaluation.matched.cases import TASKS
        # Measured observations for the candidate cost half as much as C.
        # Even faster historical controls should never change a rank.
        records, rows = {}, []
        for name in (*compare.REFERENCES, compare.CANDIDATE, compare.RECOMPILED):
            cost = 5 if name not in compare.RANKED else 50 if name == compare.CANDIDATE else 100
            records[name] = dict(complete=[1000] * 3, tasks={t: [cost] * 3 for t in TASKS})
            for task in TASKS:
                for session in (1, 2):
                    for block in range(-1, 4):
                        value = 9999 if block == -1 else cost
                        rows.append([session, task, block, name, value * 1000, value, value])
        with contextlib.redirect_stdout(io.StringIO()):
            report = compare.summarize(rows, records)
        self.assertEqual(report["index"]["overall"][compare.CANDIDATE], [66.67] * 4)
        self.assertEqual(report["index"]["overall"]["C"], [50.0] * 4)
        self.assertEqual(report["index"]["rankRange"][compare.CANDIDATE], [1, 1])
        self.assertEqual(report["ranks"], {n: 1 if n == compare.CANDIDATE else 2 for n in compare.RANKED})
        self.assertEqual(report["diagnostics"], ["Sweat", compare.RECOMPILED])
        self.assertEqual(report["ranked_field"], list(compare.RANKED))
        self.assertEqual(report["rank_scope"], "local subset")
        self.assertEqual(report["baseline"], "C")
        sensitivity = report["sensitivity"]
        for s in (1, 2):
            self.assertEqual(sensitivity["sessions"][s]["ranks"], report["ranks"])
        margins = sensitivity["candidate_minus_reference_omit_one_family"]
        self.assertEqual(set(margins), set(compare.RANKED) - {compare.CANDIDATE})
        for low, high in margins.values():
            self.assertAlmostEqual(low, 100 / 6)
            self.assertEqual(low, high)
        self.assertEqual(report["statistics"]["comparisons_to_C"], 7)
        self.assertEqual(report["statistics"]["exploratory_pairs"], 28)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--index", type=Path,
                        help="Language Index source root (or set LANGUAGE_INDEX)")
    parser.add_argument("--compiler", type=Path,
                        help="Sweat compiler for generic compile probes (or set SWEAT_COMPILER)")
    options, rest = parser.parse_known_args()
    index = options.index or (
        Path(os.environ["LANGUAGE_INDEX"]) if os.environ.get("LANGUAGE_INDEX") else None)
    if index is None:
        parser.error("--index PATH is required (or set LANGUAGE_INDEX)")
    adapter = load_adapter(index)
    compiler = options.compiler or (
        Path(os.environ["SWEAT_COMPILER"]) if os.environ.get("SWEAT_COMPILER") else None)
    if compiler is not None:
        COMPILER = compiler.resolve()
        if not COMPILER.is_file():
            parser.error(f"missing compiler {COMPILER}")
    unittest.main(argv=[sys.argv[0], *rest], verbosity=2)
