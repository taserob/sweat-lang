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
            "q0 n->v=10:for i=n v min=i")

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
            "q0 s->size=#s:for i=1..#s if (all j=i..#s:s[j]==s[j-i]) return i")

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
        for flag in ("--release", "--strip", "--forbid-unsafe", "--no-cache", "-o", "suite"):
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
        for index, task in enumerate(TASKS):
            kernel = kernels[task]
            self.assertEqual(source.count(kernel), 1, task)
            self.assertTrue(kernel.startswith(f"q{index} "), task)
        self.assertIn("use std.env (arg_count, arg_view, ArgView)", source)
        self.assertIn("use std.io (StackBufWriter)", source)
        self.assertIn("q0 n->v=x:=n while x>0:x/=5 v+=x", source)
        self.assertIn("q12 s = count i=#s:", source)
        self.assertIn("q4 n = if n<2 return 0 p:=2 while p*p<=n {if n%p==0 return 0 p++} 1", source)
        self.assertIn("q3 n->v=i:=1 while i*i<=n:if n%i==0 {v+=i if i*i<n v+=n/i} i++", source)
        self.assertIn("q42 s = var table[257] max i=#s:", source)
        self.assertIn("v%=1000003", source)
        self.assertIn("table[k-48]++", source)
        self.assertIn("for i=s ", source)
        self.assertIn("any i,x=s:", source)
        self.assertEqual(source.count("#s"), 62)
        self.assertEqual(source.count(" by 2"), 7)
        self.assertIn("q74 s = var x #s*(sum i=s:x+=i i*i)-x*x", source)
        self.assertEqual(sum(k.count("var ") for k in kernels.values()), 43)
        self.assertEqual(source.count("var table[257]"), 12)
        self.assertEqual(source.count(" min="), 5)
        self.assertEqual(source.count(" max="), 7)
        self.assertEqual(source.count(";"), 2)
        self.assertIn("run_txt(k: Int, s: ArgView)", source)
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
        for session, task, block, order, args, want in run.schedule(10):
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
