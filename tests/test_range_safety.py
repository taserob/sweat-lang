#!/usr/bin/env python3
"""Differential safety tests for the whole-function Int range proof
(compiler/src/opt.swt `range_of`), bounded-table proof (`tb_*`) and
codegen's local bound facts.

Every case is built three ways -- `--no-opt`, `--release --strip` and `-g` --
and run. For overflow and bounds cases all three modes must panic identically:
same exit code and a panic line naming the exact source line of the
checked operation.  Before the fixes, the "bad" cases below silently
wrapped in `--release --strip` (exit 0) while `--no-opt`/`-g` trapped,
because an untraversed branch/initializer, an ignored effectful table
expression, or a stale branch or loop fact let the proof remove the check.
The "adjacent" cases pin reject paths that must stay rejected, and the
"legit" cases pin optimizations/results that must be preserved. The
bounded-cache cases (dup_*/passcut_*/budget_*) additionally pin exact
overflow-check counts in `compute` and run cross-built for AArch64 under
QEMU when available (see JO_COUNTS/BVS_COUNTS/A64_CASES below).

Usage: python3 tests/test_range_safety.py --compiler <path-to-sweat>
"""

import argparse
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIG = "9223372036854775807"
HALF = "4611686018427387903"
QEMU = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")

MODULE = "module {name}\n\nuse std.io\n\n"
MAIN = '\nfn main() io -> Unit {{\n  let v = {call}\n  io.println("v={{v}}")\n}}\n'


def prog(name, body, main_call):
    if main_call == "compute_arg()":
        body += """
fn compute_arg() io -> Int {
  let view = arg_view(1usize) else { return 0 }
  compute(view)
}
"""
    return (MODULE.format(name=name) + body + MAIN.format(call=main_call)).replace(
        "{BIG}", BIG).replace("{HALF}", HALF)


def table_trap(name, statements, operation="table[0] + 1"):
    body = """
const MAX_VALUE: Int = {BIG}
@inline(never)
fn compute(n: Int) -> Int {
  var table = [0; 8]
  var v = 0
  """ + statements + """
  table[0] = v
  """ + operation + """
}
"""
    return name, prog(name, body, "compute({BIG})"), "trap", operation, None


def budget_case(name, size, *, overflow=False, late=False):
    # Each assignment consumes several nodes. A partial walk may not
    # publish even the facts it found before hitting its node limit.
    padding = "  x = x + 0\n" * size
    site = "  let r = x + 1\n"
    upper = BIG if overflow else "100"
    src = prog(name, f"""
@inline(never)
fn compute(ok: Bool) -> Int {{
  var total = 0
  var other = 0
  for i in 0..10 {{
    total += i
    other = i
  }}
  var x = if ok {{ 0 }} else {{ {upper} }}
{padding + site if late else site + padding}  r + x + total + other
}}
""", "compute(false)" if overflow else "compute(true)")
    if overflow:
        return name, src, "trap", site.strip(), None
    return name, src, "ok", None, "v=55"


def split_loop(name, n, *, before="", between="", receiver="s", after="",
               fill="for i in 0..=width { table[i] = i }", dest=8,
               marker="result[j] = j", expected=None):
    """A successful inclusive fill may bound a second loop over half."""
    body = f"""
use std.env (ArgView, arg_view)
fn replace(inout x: Int) {{ x = 8 }}
fn shrink(inout x: ArgView) {{ x = x.subslice(0usize, 12usize) }}
@inline(never)
fn compute(view: ArgView) -> Int {{
  var s = view.subslice(0usize, {n}usize)
  {before}
  var half = s.size / 2
  {between}
  var width = {receiver}.size - half
  {after}
  var table = [0; 8]
  {fill}
  var result = [0; {dest}]
  for j in 0..=half {{ result[j] = j }}
  result[{dest-1}usize] + table[7usize]
}}
"""
    kind = "bounds" if expected is None else "ok"
    body = "\n".join(line for line in body.splitlines() if line.strip()) + "\n"
    return name, prog(name, body, "compute_arg()"), kind, marker, expected


def induction_trap(name, start, stop, gate, *, factor=100000000, store="table[i] = i",
                   bounds=False):
    # The arithmetic runs before the subscript. Even an unconditional store
    # cannot constrain the first iteration or prevent a return before it.
    body = f"""
@inline(never)
fn compute(first: Int, end: Int) -> Int {{
  var table = [0; 8]
  for i in {start}..end {{
    if {gate} {{ return (i * {factor}) * (i * {factor}) }}
    {store}
  }}
  table[0]
}}
"""
    return (name, prog(name, body, f"compute(100, {stop})"),
            "bounds" if bounds else "trap", store if bounds else "return (i * ", None)


def skipped_store(name, statement, read="a[i]"):
    # Skipping b[4] makes i == 5 reachable. The first bad read must
    # panic at its own site, before the later b[5] store.
    body = f"""
fn take(k: Int) -> Int {{ k }}
@inline(never)
fn compute(end: Int) -> Int {{
  var b = [3; 4]
  let a = [2; 5]
  var v = 0
  for i in 1..=end {{
    {statement}
    v += {read} // first bad read
    b[i] = v
  }}
  v + b[2]
}}
"""
    return name, prog(name, body, "compute(5)"), "bounds", "first bad read", None


def scaled_index(name, index):
    # All three subscripts denote zero. If the offset isn't scaled along
    # with the loop coefficient, the store appears to be at a higher index
    # and the inferred bound on table[0] is too small for the next store.
    body = f"""
@inline(never)
fn compute() -> Int {{
  var table = [0; 8]
  for i in 5..6 {{ table[{index}] = 6 }}
  table[1] = table[0] * 2
  let _square = (table[1] * 300000000) * (table[1] * 300000000)
  table[1]
}}
"""
    return name, prog(name, body, "compute()"), "trap", "let _square", None


def changing_start(name, change, *, after=False, overflow=False):
    # The induction variable keeps its original lower bound, while this
    # subtraction reads the live binding. a[j] also selects the versioned
    # copy so both the guarded and generic copies exercise the proof.
    read = "total += a[j - lo]"
    first, second = (read, change) if after else (change, read)
    body = f"""
fn replace(inout x: Int) {{ x = -100 }}
@inline(never)
fn compute() -> Int {{
  let a = [10, 20, 30, 40, 50, 60, 70, 80]
  var lo = 0
  var total = 0
  for j in lo..4 {{
    total += a[j]
    {first}
    {second}
  }}
  total
}}
"""
    return name, prog(name, body, "compute()"), "trap" if overflow else "bounds", "a[j - lo]", None


def byte_subscript(name, offset, expected=None):
    # Peeling an addition must stop before subtracting more than the
    # remaining array length. Report the user's subscript at run time.
    body = f"""
use std.env (ArgView, arg_view)
@inline(never)
fn compute(view: ArgView) -> Int {{
  var table = [0; 257]
  table[98] = 123
  table[view[0] + {offset}]
}}
"""
    return (name, prog(name, body, "compute_arg()"),
            "ok" if expected else "bounds", "table[view", expected)


def guarded_index(name, statements, *, start=5, expected=None, overflow=False):
    body = f"""
fn change(inout k: Int) -> Int {{ k = -100; 0 }}
@inline(never)
fn compute(initial: Int) -> Int {{
  let a = [10, 20, 30, 40, 50, 60, 70, 80]
  var i = initial
  var total = 0
  {statements}
  total + i
}}
"""
    kind = "ok" if expected else "trap" if overflow else "bounds"
    return name, prog(name, body, f"compute({start})"), kind, "a[i - 2]", expected


def carried_cell(name, body, value, *, n=5, initial=23, result="total", marker=None):
    # A register carrying a[i-1] must be read before the store, and
    # exactly one store to a[i] must reach every continuing iteration.
    src = prog(name, f"""
@inline(never)
fn compute(n: Int) -> Int {{
  var a = [0; 16]
  var total = 0
  a[0] = {initial}
  for i in 1..n {{
    {body}
  }}
  {result}
}}
""", f"compute({n})")
    if marker:
        return name, src, "bounds" if n > 16 else "trap", marker, None
    return name, src, "ok", None, f"v={value}"


def byte_hoist(name, condition, expected, depth=0):
    # The first true entry test need not have read s[k]. A deep body
    # also invalidates the entire walk, including a shallower candidate.
    src = prog(name, f"""
use std.env (ArgView, arg_view)
@inline(never)
fn compute(s: ArgView, k: Int) -> Int {{
  var i = 0
  while {condition} {{ i += 1{" + 0" * depth} }}
  i
}}
fn run_view() io -> Int {{
  let view = arg_view(1usize) else {{ return 0 }}
  compute(view, {0 if depth else -1})
}}
""", "run_view()")
    return name, src, "ok", None, f"v={expected}"


def previous_byte(name, guard):
    # The right side reaches i-1 only for i > 0. The second read sits
    # inside a nested short circuit, and the first iteration must skip both.
    src = prog(name, f"""
use std.env (ArgView, arg_view)
@inline(never)
fn compute(s: ArgView) -> Int {{
  var total
  for i in #s {{
    if {guard} (s[i - 1] == 97 || s[i - 1] == 98 && s[i] == 99) {{ total += i }}
  }}
  total
}}
""", "compute_arg()")
    return name, src, "ok", None, "v=1580"


def square_guard(name, body, *, start=3, expected=None, site=None):
    src = prog(name, f"""
use std.rt (wrapping_mul)
fn change(inout x: Int) -> Int {{ x = Int.max; 1 }}
@inline(never)
fn compute(x: Int, n: Int) -> Int {{
  {body}
  x
}}
""", f"compute({start}, {{BIG}})")
    return name, src, "ok" if expected else "trap", site, expected


# Each case: (name, source, kind, site_marker, expected_stdout)
# "trap" and "bounds" require the specified panic at the line with site_marker.
# kind "ok":   all modes must exit 0 with expected_stdout.
CASES = [
    skipped_store("skip_binary", "v += (if i == 4 { continue } else { 0 }) + 1"),
    skipped_store("skip_call", "v += take(if i == 4 { continue } else { 0 })"),
    skipped_store("skip_index", "v += a[if i == 4 { continue } else { 0 }]"),
    skipped_store("skip_array", "let x = [if i == 4 { continue } else { 0 }, i]; v += x[0]"),
    skipped_store("skip_inner_bound", "for j in 0..(if i == 4 { continue } else { 1 }) { v += j }"),
    skipped_store("skip_unary", "v += -(if i == 4 { continue } else { 0 })", "b[i-1]"),
    skipped_store("skip_step", "for j in 0..1 by (if i == 4 { continue } else { 1 }) { v += j }", "b[i-1]"),
    carried_cell("carry_order", "a[i] = i; total += a[i-1]", 29),
    carried_cell("carry_skipped", "total += a[i-1]; if i != 2 { a[i] = i }", 27),
    carried_cell("carry_skipped_guard", "if i != 2 { a[i] = a[i-1] + 1 }", 2, result="a[4]"),
    carried_cell("carry_rhs", "a[i] = a[i-1] + i", 33, result="a[4]"),
    carried_cell("carry_early", "if i != 2 { total += a[i-1] }; a[i] = i", 28),
    carried_cell("carry_deep", "total += a[i-1]; a[i] = i; total += i" + " + 0" * 55, 39),
    carried_cell("carry_order_trap", "a[i] = i; total += a[i-1] + 1", None,
                 initial=BIG, marker="total += a[i-1]"),
    carried_cell("carry_bounds", "a[i] = a[i-1] + i", None, n=17, marker="a[i] ="),
    byte_hoist("byte_lazy_neg", "!(i >= 1 || (i < 0 && s[k] == 0))", 1),
    byte_hoist("byte_lazy_eq", "(i >= 1 || (i < 0 && s[k] > 0)) == false", 1),
    byte_hoist("byte_shallow", "i < s[k]", ord("a"), 4),
    byte_hoist("byte_deep", "i < s[k]", ord("a"), 55),
    previous_byte("previous_ne", "i != 0 &&"),
    previous_byte("previous_ne_reverse", "0 != i &&"),
    previous_byte("previous_not_eq", "!(i == 0) &&"),
    previous_byte("previous_not_eq_reverse", "!(0 == i) &&"),
    previous_byte("previous_not_ne", "!(i != 0) ||"),
    previous_byte("previous_or", "0 == i ||"),
    guarded_index("negative_ne", "if i != 0 { total += a[i - 2] }", start=-1),
    guarded_index("wrong_ne", "if !(0 != i) { total += a[i - 2] }", start=0),
    guarded_index("changed_ne", "if !(i == 0) { i = 0; total += a[i - 2] }"),
    guarded_index("borrowed_ne", "if i != 0 && change(inout i) == 0 { total += a[i - 2] }"),
    guarded_index("too_far_ne", "if i != 0 { total += a[i - 2] }", start=1),
    ("or_body", prog("or_body", """
@inline(never)
fn compute() -> Int {
  for i in 0..2 {
    if i != 0 || i < 2 { return 10 / i }
  }
  0
}
""", "compute()"), "zero", "10 / i", None),
    ("nested_or_body", prog("nested_or_body", """
@inline(never)
fn compute(n: Int) -> Int {
  for i in 0..n {
    if !(0 == i) && i > n || i == 0 { return 10 / i }
  }
  0
}
""", "compute(5)"), "zero", "10 / i", None),
    ("defer_after_update", prog("defer_after_update", """
@inline(never)
fn compute(n: Int, x: Int) -> Int {
  if x > 0 {
    defer { let _ = n / x }
    x = n / (n + 1)
  }
  x
}
""", "compute(4, 1)"), "zero", "n / x", None),
    # Only the body may use the successful guard. This proves the
    # magnitude of x, not its sign, nor the next loop's x*x.
    square_guard("square_repeat", "if x*x <= n { return x*x }", start=-3037000499,
                 expected="v=9223372030926249001"),
    square_guard("square_reverse", "if n >= x*x { x += 2147483647 }", start=3037000499,
                 expected="v=5184484146"),
    square_guard("square_last", "while x*x <= n { x++ }", start=3037000499, site="while x*x"),
    square_guard("square_negative", "if x*x <= n { return x*x }", start=-3037000500, site="if x*x"),
    square_guard("square_other", "if x*0 <= n { x++ }", start=BIG, site="x++"),
    square_guard("square_wrapped", "if wrapping_mul(x,x) <= n { x++ }", start=BIG, site="x++"),
    square_guard("square_or", "if n > 0 || x*x <= n { x++ }", start=BIG, site="x++"),
    square_guard("square_reassigned", "if x*x <= n { x = n; x++ }", site="x++"),
    square_guard("square_inout", "if x*x <= n { let _ = change(inout x); x++ }", site="x++"),
    square_guard("square_condition", "if x*x > change(inout x) { x++ }", site="x++"),
    square_guard("square_nested", "if x*x <= n { for i in 0..1 { x = n }; x++ }", site="x++"),
    square_guard("square_deferred", "if x*x <= n { defer { x++ }\n    x = n }", site="x++"),
    square_guard("square_after", "if x*x <= n { x = n }\n  x++", site="x++"),
    # --- old failures: proof ignored a mutation -------------------------
    ("range_else_skip", prog("range_else_skip", """
@inline(never)
fn compute(ok: Bool) -> Int {
  var x = 5
  var y = 0
  let z = if ok { x } else { x = {BIG}; y = 2; 7 }
  let r = x + 1
  r + y + z
}
""", "compute(false)"), "trap", "let r = x + 1", None),

    ("range_array_init_if", prog("range_array_init_if", """
@inline(never)
fn compute(ok: Bool) -> Int {
  var x = 5
  var a: [Int; 4] = if ok { x = {BIG}; [0, 0, 0, 0] } else { [0, 0, 0, 0] }
  let r = x + 1
  r + a[0usize]
}
""", "compute(true)"), "trap", "let r = x + 1", None),

    ("table_rhs_call", prog("table_rhs_call", """
fn poison(inout t: [Int; 8]) -> Int {
  t[0usize] = {BIG}
  0
}

@inline(never)
fn compute() -> Int {
  var table: [Int; 8] = [0; 8]
  for i in 0..8 { table[i] = i + 1 }
  var y = poison(inout table)
  let r = table[y] + 1
  r
}
""", "compute()"), "trap", "let r = table[y] + 1", None),

    ("table_endpoint_call", prog("table_endpoint_call", """
fn poison_end(inout t: [Int; 8]) -> Int {
  t[7usize] = {BIG}
  4
}

@inline(never)
fn compute() -> Int {
  var table: [Int; 8] = [0; 8]
  for i in 0..poison_end(inout table) { table[i] = i + 1 }
  table[7usize] + 1
}
""", "compute()"), "trap", "table[7usize] + 1", None),

    ("table_match_rhs", prog("table_match_rhs", """
@inline(never)
fn compute() -> Int {
  var table: [Int; 8] = [0; 8]
  for i in 0..8 { table[i] = i + 1 }
  let k = 1
  var y = match k {
    1 { table[0usize] = {BIG}; 0 }
    _ { 0 }
  }
  table[y] + 1
}
""", "compute()"), "trap", "table[y] + 1", None),

    # A conditional minimum does not constrain an explicit else. An
    # unknown bound on either path must survive the merge.
    table_trap("table_min_else", "if 1 < v { v = 1 } else { v = n }"),
    table_trap("table_unknown_merge", "if v < 1 { v = MAX_VALUE }"),
    table_trap("table_unknown_loop", "for i in 0..1 { v = n }"),
    table_trap("table_unknown_nested", "for i in 0..1 { if 3 < v { v = 3 } else { v = n } }"),
    table_trap("table_negative_loop", "for i in 0..1 { v = -MAX_VALUE }", "table[0] - 2"),
    table_trap("table_unknown_carried", "for i in 0..1 { v = n }\n  for j in 0..1 { table[j] = v }"),
    table_trap("table_last_iteration", "for i in 0..2 { v = i * 1000000000 }",
               "(table[0] * 10) * (table[0] + 1)"),
    scaled_index("table_scale_zero", "0i64 * 5"),
    scaled_index("table_scale_left", "5i64 * (i - 5)"),
    scaled_index("table_scale_right", "(i - 5) * 5"),

    # The inner loop doesn't run at i=0. A form dominated by j on
    # entered iterations is still needed on that zero-trip path.
    ("table_empty_inner", prog("table_empty_inner", """
@inline(never)
fn compute() -> Int {
  var table = [0; 257]
  var y = 5
  for i in 0..10 {
    for j in 5..i { y = j }
    table[i] = y
  }
  for k in 0..70 { table[0] = table[0] + table[0] }
  table[0]
}
""", "compute()"), "trap", "table[0] + table[0]", None),

    ("table_empty_inner_add", prog("table_empty_inner_add", """
@inline(never)
fn compute() -> Int {
  var table = [0; 257]
  var y = 5
  for i in 0..10 {
    for j in 5..i { y = j + 1 }
    table[i] = y
  }
  for k in 0..70 { table[0] = table[0] + table[0] }
  table[0]
}
""", "compute()"), "trap", "table[0] + table[0]", None),

    ("table_empty_inner_incl", prog("table_empty_inner_incl", """
@inline(never)
fn compute() -> Int {
  var table = [0; 257]
  var y = 5
  for i in 0..10 {
    for j in 5..=i { y = j }
    table[i] = y
  }
  for k in 0..70 { table[0] = table[0] + table[0] }
  table[0]
}
""", "compute()"), "trap", "table[0] + table[0]", None),

    ("table_empty_inner_neg", prog("table_empty_inner_neg", """
@inline(never)
fn compute() -> Int {
  var table = [0; 257]
  var y = 5
  for i in 0..10 {
    for j in -2..i { y = j }
    table[i] = y
  }
  for k in 0..70 { table[0] = table[0] + table[0] }
  table[0]
}
""", "compute()"), "trap", "table[0] + table[0]", None),

    # Provably nonempty inner loops and scaled outer bounds stay valid.
    ("table_nonempty_inner", prog("table_nonempty_inner", """
@inline(never)
fn compute() -> Int {
  var table = [0; 257]
  var y = 5
  for i in 6..10 {
    for j in 5..i { y = j }
    table[i] = y
  }
  for k in 0..70 { table[0] = table[0] + table[0] }
  table[0]
}
""", "compute()"), "ok", None, "v=0"),

    ("table_scale_bound", prog("table_scale_bound", """
@inline(never)
fn compute() -> Int {
  var table = [0; 257]
  var y = 5
  for i in 6..10 {
    for j in 5..2*(i - 2) { y = j }
    table[i] = y
  }
  for k in 0..70 { table[0] = table[0] + table[0] }
  table[0]
}
""", "compute()"), "ok", None, "v=0"),

    # An inner counted loop updates x once per byte. Its entry value is
    # the previous iteration's result, even for a one-trip inner loop.
    ("range_byte_outer", prog("range_byte_outer", """
use std.env (ArgView, arg_view)
@inline(never)
fn compute(view: ArgView) -> Int {
  var x = 0
  for _ in view {
    for _ in 0..1 { x += {HALF} }
  }
  x
}
""", "compute_arg()"), "trap", "x += {HALF}".replace("{HALF}", HALF), None),

    ("range_byte_nested", prog("range_byte_nested", """
use std.env (ArgView, arg_view)
@inline(never)
fn compute(view: ArgView) -> Int {
  var x = 0
  for _ in view {
    for _ in view {
      for _ in 0..1 { x -= {HALF} }
    }
  }
  x
}
""", "compute_arg()"), "trap", "x -= ", None),

    ("table_conditional_check", prog("table_conditional_check", """
@inline(never)
fn compute(n: Int) -> Int {
  var table = [0; 8]
  for i in 0..n {
    if i < 7 { table[i] = i }
    if i == 100 { return (i * 100000000) * (i * 100000000) }
  }
  0
}
""", "compute(101)"), "trap", "return (i * 100000000)", None),

    induction_trap("table_unknown_start", "first", 101, "i == first"),
    induction_trap("table_large_start", "100", 101, "i == 100"),
    induction_trap("table_skipped_store", "0", 101, "i == 100",
                   store="if i < 8 { table[i] = i }"),
    induction_trap("table_nested_store", "0", 101, "i == 100",
                   store="for j in 0..0 { table[i] = i }"),
    # At i == len, the product overflows before a store would fail. Using
    # len-1 to bound arbitrary expressions in the loop would suppress it.
    induction_trap("table_last_before_store", "0", 10, "i == 8", factor=400000000),
    induction_trap("table_first_before_store", "8", 9, "i == 8", factor=400000000),
    induction_trap("table_failing_store", "0", 10, "i == 9", bounds=True),
    induction_trap("table_first_failing_store", "first", 101, "i > first", bounds=True),

    # The second loop is the consumer of the bound. A direct table[half]
    # can keep its own bounds check even if the proof accepted a bad pair.
    split_loop("split_even", 14, expected="v=14"),
    split_loop("split_odd", 13, fill="for i in width+1 { table[i] = i }", expected="v=7"),
    split_loop("split_empty", 0, expected="v=0"),
    split_loop("split_later_shrink", 14, after="shrink(inout s)", expected="v=14"),
    split_loop("split_half_assigned", 14, after="half = 8"),
    split_loop("split_half_inout", 14, after="replace(inout half)"),
    split_loop("split_width_assigned", 16, after="width = 7"),
    split_loop("split_receiver_assigned", 16, between="s = s.subslice(0usize, 12usize)"),
    split_loop("split_receiver_inout", 16, between="shrink(inout s)"),
    split_loop("split_other_receiver", 16, before="let other = s.subslice(0usize, 12usize)",
               receiver="other"),
    split_loop("split_conditional_fill", 16,
               fill="if s.size < 16 { for i in 0..=width { table[i] = i } }"),
    split_loop("split_exclusive", 16, fill="for i in 0..width { table[i] = i }"),
    split_loop("split_step_misses_end", 16, fill="for i in 0..=width by 3 { table[i] = i }"),
    split_loop("split_step_odd", 16, fill="for i in 1..=width by 2 { table[i] = i }"),
    split_loop("split_step_lands", 16, fill="for i in 0..=width by 2 { table[i] = i }",
               marker="table[i] = i"),
    split_loop("split_shorter_destination", 14, dest=4),
    split_loop("split_failing_fill", 15, marker="table[i] = i"),
    changing_start("offset_changed", "lo = 100"),
    changing_start("offset_previous_iteration", "lo = 100", after=True),
    changing_start("offset_inout", "replace(inout lo)"),
    changing_start("offset_sub_overflow", "lo = Int.min", overflow=True),
    byte_subscript("byte_offset_oversized", "300"),
    byte_subscript("byte_offset_nested", "300 + 1"),
    byte_subscript("byte_offset_exact", "257"),
    byte_subscript("byte_offset_fits", "1", expected="v=123"),
    guarded_index("guard_shift", "if i >= 2 total += a[i - 2]", expected="v=45"),
    guarded_index("guard_reverse", "if 1 < i total += a[i - 2]", expected="v=45"),
    guarded_index("guard_large", "if i >= 2 total += a[i - 2]", start=10),
    guarded_index("guard_changed", "if i >= 2 { i = 0; total += a[i - 2] }"),
    guarded_index("guard_compound", "if i >= 2 { i -= 5; total += a[i - 2] }"),
    guarded_index("guard_match", """if i >= 2 {
    match total {
      0 { i = 1 }
      _ { i = 2 }
    }
    total += a[i - 2]
  }"""),
    guarded_index("guard_call", "if i >= 2 { i = change(inout i); total += a[i - 2] }"),
    guarded_index("guard_and_mut", "if i >= 2 && change(inout i)==0 { total += a[i - 2] }"),
    guarded_index("guard_while_mut", "while i >= 2 && change(inout i)==0 { total += a[i - 2] }"),
    guarded_index("guard_final", "if i >= 2 i = a[i - 2]", expected="v=40"),
    guarded_index("guard_next_trip", "while i >= 2 { total += a[i - 2]; i -= 2 }", expected="v=61"),
    guarded_index("guard_overflow", "if i >= 2 { i = Int.min; total += a[i - 2] }", overflow=True),
    guarded_index("guard_rhs_inout", "if i >= 2 i = change(inout i) + a[i - 2]"),
    guarded_index("guard_else", "if i >= 2 total += 1 else total += a[i - 2]", start=1),
    guarded_index("guard_scope", "if i >= 2 total++\n  total += a[i - 2]",
                  start="Int.min", overflow=True),
    guarded_index("guard_short_circuit", "if i >= 2 && a[i - 2] > 0 total++",
                  start=1, expected="v=1"),
    ("guard_loop", prog("guard_loop", """
@inline(never)
fn compute() -> Int {
  let a = [10, 20, 30, 40, 50, 60, 70, 80]
  var total = 0
  for i in 0..8 {
    if i >= 2 total += a[i - 2]
  }
  total
}
""", "compute()"), "ok", None, "v=210"),
    ("stable_offset", prog("stable_offset", """
@inline(never)
fn compute() -> Int {
  let a = [10, 20, 30, 40, 50, 60, 70, 80]
  var b = [0; 8]
  var total = 0
  for i in 0..4 {
    for j in i..8 {
      b[j - i] = j
      total += a[j - i]
    }
  }
  total + b[0] + b[4] + b[7]
}
""", "compute()"), "ok", None, "v=1017"),

    # Split-length facts require both size() reads to use one immutable
    # receiver. Reassignment and inout iteration may shrink it in between.
    ("local_split_reassigned", prog("local_split_reassigned", """
use std.env (ArgView, arg_view)
@inline(never)
fn compute(view: ArgView) -> Int {
  var a: [Int; 16] = [0; 16]
  var v = view
  var half = v.size() / 2
  v = v.subslice(0usize, 2usize)
  var width = v.size() - half
  for i in 0..=width { a[i] = i }
  (half * 100000000) * (half * 100000000)
}
""", "compute_arg()"), "trap", "(half * 100000000) * (half", None),

    ("local_split_consumed", prog("local_split_consumed", """
use std.env (ArgView, arg_view)
@inline(never)
fn compute(view: ArgView) -> Int {
  var a: [Int; 16] = [0; 16]
  var v = view
  var half = v.size() / 2
  for b in inout v { let _ = b }
  var width = v.size() - half
  for i in 0..=width { a[i] = i }
  (half * 100000000) * (half * 100000000)
}
""", "compute_arg()"), "trap", "(half * 100000000) * (half", None),

    # --- adjacent reject paths ------------------------------------------
    ("range_match_rhs", prog("range_match_rhs", """
@inline(never)
fn compute(k: Int) -> Int {
  var x = 5
  var y = match k {
    1 { x = {BIG}; 0 }
    _ { 0 }
  }
  let r = x + 1
  r + y
}
""", "compute(1)"), "trap", "let r = x + 1", None),

    ("range_array_init_match", prog("range_array_init_match", """
@inline(never)
fn compute(k: Int) -> Int {
  var x = 5
  var a: [Int; 4] = match k {
    1 { x = {BIG}; [0, 0, 0, 0] }
    _ { [0, 0, 0, 0] }
  }
  let r = x + 1
  r + a[0usize]
}
""", "compute(1)"), "trap", "let r = x + 1", None),

    ("range_else_call", prog("range_else_call", """
fn bump(inout x: Int) -> Unit {
  x = {BIG}
}

@inline(never)
fn compute(ok: Bool) -> Int {
  var x = 5
  var y = 0
  let z = if ok { x } else { bump(inout x); y = 2; 7 }
  let r = x + 1
  r + y + z
}
""", "compute(false)"), "trap", "let r = x + 1", None),

    ("range_if_stmt", prog("range_if_stmt", """
@inline(never)
fn compute(ok: Bool) -> Int {
  var x = 5
  var y = 0
  if ok { y = 1 } else { x = {BIG}; y = 2 }
  let r = x + 1
  r + y
}
""", "compute(false)"), "trap", "let r = x + 1", None),

    ("table_call_in_index", prog("table_call_in_index", """
fn poison_idx(inout t: [Int; 8]) -> Int {
  t[0usize] = {BIG}
  0
}

@inline(never)
fn compute() -> Int {
  var table: [Int; 8] = [0; 8]
  for i in 0..8 { table[i] = i + 1 }
  let r = table[poison_idx(inout table)] + 1
  r
}
""", "compute()"), "trap", "let r = table[poison_idx(inout table)] + 1", None),

    ("table_if_rhs", prog("table_if_rhs", """
@inline(never)
fn compute(k: Int) -> Int {
  var table: [Int; 8] = [0; 8]
  for i in 0..8 { table[i] = i + 1 }
  var y = if k > 0 { table[0usize] = {BIG}; 0 } else { 0 }
  table[y] + 1
}
""", "compute(1)"), "trap", "table[y] + 1", None),

    budget_case("budget_small", 25),
    budget_case("budget_large", 70),
    budget_case("budget_early_trap", 70, overflow=True),
    budget_case("budget_late_trap", 70, late=True, overflow=True),

    # Duplicate-context accumulator terms: the bounded per-function cache
    # (RangeProofs in compiler/src/opt.swt) walks a candidate's term once
    # internally with every candidate poisoned (reads unknown by design),
    # then again in the final body pass at the program point (known via
    # the accumulator bef/wide range). Internal walks run with
    # `scan.collect = true` so they publish nothing and cannot veto the
    # program-point visit; the cache still ANDs all published visits.
    # The `% 256` wrapper keeps the term itself known in the internal
    # walk, so bef/wide ranges are proven and the walk completes (unlike
    # "dup_acc_term_ok", whose subset failure in the final pass discards
    # the whole walk) -- that discard is pinned by its count too.
    ("dup_rem_ok", prog("dup_rem_ok", """
@inline(never)
fn compute(ok: Bool) -> Int {
  var a = 0
  var b = 0
  var other = 0
  for i in 0..10 {
    a += i
    b += (a + 1) % 256
    other = i
  }
  a + b + other
}
""", "compute(true)"), "ok", None, "v=229"),

    ("dup_rem_self_ok", prog("dup_rem_self_ok", """
@inline(never)
fn compute(ok: Bool) -> Int {
  var b = 0
  var other = 0
  for i in 0..10 {
    b += (b + 1) % 256
    other = i
  }
  b + other
}
""", "compute(true)"), "ok", None, "v=264"),

    ("dup_acc_term_ok", prog("dup_acc_term_ok", """
@inline(never)
fn compute(ok: Bool) -> Int {
  var a = 0
  var b = 0
  var other = 0
  for i in 0..10 {
    a += i
    b += a + 1
    other = i
  }
  a + b + other
}
""", "compute(true)"), "ok", None, "v=229"),

    # Cross-accumulator term with a multiply: `(a * 2)` is unknown in the
    # internal poisoned walk but known at the program point. It must not
    # keep its overflow check (JO_COUNTS pins 0; pre-fix returned 1).
    ("dup_acc_mul_ok", prog("dup_acc_mul_ok", """
@inline(never)
fn compute(ok: Bool) -> Int {
  var a = 0
  var b = 0
  var other = 0
  for i in 0..10 {
    a += i
    b += (a * 2) % 256
    other = i
  }
  a + b + other
}
""", "compute(true)"), "ok", None, "v=384"),

    # The inner add is unknown in both visits (a's hull contains BIG), so
    # the known remainder/assign results must not elide its check.
    ("dup_rem_trap_a", prog("dup_rem_trap_a", """
@inline(never)
fn compute(ok: Bool) -> Int {
  var a = {BIG}
  var b = 0
  var other = 0
  for i in 0..3 {
    b += (a + 1) % 256
    a = i
    other = i
  }
  a + b + other
}
""", "compute(true)"), "trap", "b += (a + 1) % 256", None),

    # Six-deep plain-local copy chain cannot reach a collect fixed point
    # in 4 passes, so the walk is discarded at the pass cut. The early
    # `r = y + 1` must not keep a proof from the partial walk; its count
    # pin (JO_COUNTS/BVS_COUNTS) fails if partial results are published.
    ("passcut_early_ok", prog("passcut_early_ok", """
@inline(never)
fn compute(ok: Bool) -> Int {
  var y = if ok { 0 } else { 100 }
  let r = y + 1
  var x1 = 0
  var x2 = 0
  var x3 = 0
  var x4 = 0
  var x5 = 0
  var x6 = 0
  var total = 0
  for i in 0..10 {
    x6 = x5
    x5 = x4
    x4 = x3
    x3 = x2
    x2 = x1
    x1 = i
    total += x6 + x1
  }
  r + total + x6
}
""", "compute(true)"), "ok", None, "v=60"),

    ("dependent_accumulators", prog("dependent_accumulators", """
@inline(never)
fn compute() -> Int {
  var a = 9223372036854775787
  var b = 0
  var other = 0
  for i in 0..3 {
    b += a + 20
    a += 1
    other = i
  }
  a + b + other
}
""", "compute()"), "trap", "b += a + 20", None),

    ("stepped_accumulator", prog("stepped_accumulator", """
@inline(never)
fn compute() -> Int {
  var total = 0
  for i in 0..10 by 3 { total += i }
  total
}
""", "compute()"), "ok", None, "v=18"),

    ("stepped_overflow", prog("stepped_overflow", """
@inline(never)
fn compute() -> Int {
  var total = 0
  for i in 0..10 by 3 { total += {HALF} }
  total
}
""", "compute()"), "trap", "total +=", None),

    # --- legitimate behavior / optimizations preserved -------------------
    ("legit_range", prog("legit_range", """
@inline(never)
fn compute() -> Int {
  var x = 5
  let r = x + 1
  r
}
""", "compute()"), "ok", None, "v=6"),

    ("legit_range_branch", prog("legit_range_branch", """
@inline(never)
fn compute(ok: Bool) -> Int {
  var x = 5
  var y = 2
  let z = if ok { x } else { y = 2; 7 }
  let r = x + 1
  r + y + z
}
""", "compute(false)"), "ok", None, "v=15"),

    ("legit_table", prog("legit_table", """
@inline(never)
fn compute() -> Int {
  var table: [Int; 8] = [0; 8]
  for i in 0..8 { table[i] = i + 1 }
  table[0usize] + 1
}
""", "compute()"), "ok", None, "v=2"),

    ("legit_table_pure_call", prog("legit_table_pure_call", """
fn one() -> Int { 1 }

@inline(never)
fn compute() -> Int {
  var table: [Int; 8] = [0; 8]
  for i in 0..8 { table[i] = i + 1 }
  var y = one()
  table[y] + 1
}
""", "compute()"), "ok", None, "v=3"),

    ("legit_loop_counter", prog("legit_loop_counter", """
@inline(never)
fn compute() -> Int {
  for j in 0..3 {
    return j + {HALF}
  }
  0
}
""", "compute()"), "ok", None, "v=4611686018427387903"),
]

MODES = [("noopt", ["--no-opt"]), ("release", ["--release", "--strip"]), ("dbg", ["-g"])]

# Exact overflow-check counts in `compute` (`jo` on x86-64, `b.vs` on
# AArch64, via `asm --fn compute --release --strip`). These pin the
# bounded RangeProofs cache semantics that values alone cannot see:
# publishing an internal poisoned candidate-term walk vetoes program-
# point proofs in the dup_*_ok cases (dup_acc_term_ok instead pins the
# whole-walk discard on subset failure), and publishing a partial walk
# after a budget (budget_large) or collect-pass (passcut_early_ok) cut
# drops the checks recorded before the cut. Counts were calibrated on
# the pinned compiler; update them only with a deliberate
# proof-semantics change.
JO_COUNTS = {
    "square_repeat": 1,
    "square_reverse": 1,
    "square_last": 1,
    "budget_small": 0,
    "budget_large": 75,
    "dup_rem_ok": 0,
    "dup_rem_self_ok": 0,
    "dup_acc_term_ok": 5,
    "dup_acc_mul_ok": 0,
    "passcut_early_ok": 5,
}
BVS_COUNTS = {
    "budget_small": 1,
    "budget_large": 5,
    "dup_rem_ok": 2,
    "dup_rem_self_ok": 1,
    "dup_acc_term_ok": 5,
    "dup_acc_mul_ok": 2,
    "passcut_early_ok": 5,
}
# Duplicate-context / bounded-cache cases also run cross-built for
# AArch64 under QEMU when available (release and -g, like the report
# corpus); skipped gracefully when no qemu-aarch64 is installed.
A64_CASES = {
    "budget_small", "budget_large", "budget_early_trap", "budget_late_trap",
    "dup_rem_ok", "dup_rem_self_ok", "dup_acc_term_ok", "dup_acc_mul_ok",
    "dup_rem_trap_a",
    "passcut_early_ok",
}


def site_line(src, marker):
    for i, line in enumerate(src.splitlines(), 1):
        if marker in line:
            return i
    raise AssertionError(f"site marker not found: {marker!r}")


def asm_check_count(compiler, sf, target):
    cmd = [compiler, "asm", sf, "--fn", "compute", "--release", "--strip"]
    pat = r"\bjo\s"
    if target:
        cmd += ["--target", "aarch64-linux"]
        pat = r"b\.vs"
    a = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    if a.returncode != 0:
        return None, (a.stderr or a.stdout).strip()[:400]
    return len(re.findall(pat, a.stdout)), ""


def run_case(compiler, td, name, src, kind, marker, expected, use_a64=True):
    sf = os.path.join(td, f"{name}.swt")
    with open(sf, "w") as f:
        f.write(src)
    want_line = site_line(src, marker) if kind != "ok" else None
    results = {}
    for label, flags in MODES:
        out = os.path.join(td, f"{name}-{label}")
        b = subprocess.run([compiler, "build", sf, "--no-cache", *flags, "-o", out],
                           capture_output=True, text=True, timeout=180)
        if b.returncode != 0:
            return False, f"[{label}] build failed rc={b.returncode}: {(b.stderr or b.stdout).strip()[:400]}"
        checks = {"guard_loop": 0, "stable_offset": 0, "guard_large": 1}
        if label == "release":
            if name.startswith("previous_"):
                checks[name] = 0
            # Only the first fill needs a checked path. Its successful
            # exit proves 0 <= half <= width < 8 for the second fill.
            checks["split_even"] = 1
        if label != "noopt" and name in checks and platform.machine() == "x86_64":
            from test_stack_depth import x64_instructions
            ops = x64_instructions(out, "7compute")
            if ops is not None and sum(op[0] == "jae" for op in ops) != checks[name]:
                return False, f"[{label}] expected {checks[name]} bounds checks: {ops}"
        if label == "release" and platform.machine() == "x86_64" and name in (
                "byte_shallow", "byte_deep", "carry_rhs", "carry_deep"):
            from test_stack_depth import x64_instructions
            ops = x64_instructions(out, "7compute")
            if ops is not None:
                if name.startswith("byte_"):
                    # Entry test plus invariant byte load vs one scalar load.
                    loads = sum(op[0] in ("movzbl", "movzbq") for op in ops)
                    if loads != (2 if name == "byte_shallow" else 1):
                        return False, f"[{label}] unexpected byte hoist: {ops}"
                elif (["mov", "%rax,%rdi"] in ops) != (name == "carry_rhs"):
                    return False, f"[{label}] unexpected previous-element carry: {ops}"
        if label == "release" and (name in JO_COUNTS or name in BVS_COUNTS):
            if name in JO_COUNTS:
                got, err = asm_check_count(compiler, sf, target=None)
                if got is None:
                    return False, f"[release] asm (x86-64) failed: {err}"
                if got != JO_COUNTS[name]:
                    return False, (f"[release] expected {JO_COUNTS[name]} jo checks "
                                   f"in compute, got {got}")
            if name in BVS_COUNTS:
                got, err = asm_check_count(compiler, sf, target="aarch64-linux")
                if got is None:
                    return False, f"[release] asm (aarch64) failed: {err}"
                if got != BVS_COUNTS[name]:
                    return False, (f"[release] expected {BVS_COUNTS[name]} b.vs checks "
                                   f"in compute, got {got}")
        if label == "release" and name in ("budget_small", "budget_large") and platform.machine() == "x86_64":
            from test_stack_depth import x64_instructions
            ops = x64_instructions(out, "7compute")
            if ops is not None and any(op[0] == "jo" for op in ops) != (name == "budget_large"):
                return False, f"[{label}] unexpected overflow checks for {name}: {ops}"
        r = subprocess.run([out, "abcd" * 20], capture_output=True, text=True, timeout=30)
        text = (r.stdout + r.stderr).strip()
        results[label] = (r.returncode, text.splitlines()[0] if text else "")
    a64_note = ""
    if use_a64 and name in A64_CASES:
        if QEMU:
            for label, flags in [("a64rel", ["--release", "--strip"]), ("a64dbg", ["-g"])]:
                out = os.path.join(td, f"{name}-{label}")
                b = subprocess.run([compiler, "build", sf, "--no-cache", *flags,
                                    "--target", "aarch64-linux", "-o", out],
                                   capture_output=True, text=True, timeout=180)
                if b.returncode != 0:
                    return False, (f"[{label}] aarch64 build failed rc={b.returncode}: "
                                   f"{(b.stderr or b.stdout).strip()[:400]}")
                r = subprocess.run([QEMU, out, "abcd" * 20], capture_output=True,
                                   text=True, timeout=30)
                text = (r.stdout + r.stderr).strip()
                results[label] = (r.returncode, text.splitlines()[0] if text else "")
        else:
            a64_note = " (aarch64 skipped: no qemu-aarch64[-static])"
    codes = {label: rc for label, (rc, _) in results.items()}
    if len(set(codes.values())) != 1:
        detail = "; ".join(f"{k}: exit={v[0]} {v[1]!r}" for k, v in results.items())
        return False, f"exit codes diverge across modes: {detail}"
    rc = next(iter(codes.values()))
    if kind in ("trap", "bounds", "zero"):
        reason = {"trap": "integer overflow", "bounds": "index out of bounds", "zero": "division by zero"}[kind]
        if rc != 101:
            detail = "; ".join(f"{k}: exit={v[0]} {v[1]!r}" for k, v in results.items())
            return False, f"expected {reason} panic (exit 101) in all modes: {detail}"
        for label, (_, first) in results.items():
            m = re.fullmatch(rf"panic: {reason} at {re.escape(sf)}:(\d+) in compute", first)
            if not m:
                return False, f"[{label}] no line-accurate {reason} panic: {first!r}"
            if int(m.group(1)) != want_line:
                return False, (f"[{label}] panic at line {m.group(1)}, "
                               f"expected site line {want_line}: {first!r}")
        return True, f"all modes panic at line {want_line}{a64_note}"
    if rc != 0:
        detail = "; ".join(f"{k}: exit={v[0]} {v[1]!r}" for k, v in results.items())
        return False, f"expected exit 0 in all modes: {detail}"
    for label, (_, first) in results.items():
        if first.strip() != expected:
            return False, f"[{label}] stdout {first!r} != expected {expected!r}"
    return True, f"all modes print {expected!r}{a64_note}"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", default=os.path.join(ROOT, "build", "sweat-stage2"))
    ap.add_argument("--skip-a64", action="store_true",
                    help="skip AArch64 QEMU runs for the bounded-cache cases")
    args = ap.parse_args()
    compiler = os.path.abspath(args.compiler)
    if not os.path.exists(compiler):
        print(f"compiler not found: {compiler}")
        return 2
    passed = failed = 0
    with tempfile.TemporaryDirectory(prefix="range_safety_") as td:
        for name, src, kind, marker, expected in CASES:
            try:
                ok, detail = run_case(compiler, td, name, src, kind, marker, expected,
                                      use_a64=not args.skip_a64)
            except Exception as e:  # build/run errors are case failures
                ok, detail = False, f"{type(e).__name__}: {e}"
            if ok:
                passed += 1
                print(f"  [PASS] {name}: {detail}")
            else:
                failed += 1
                print(f"  [FAIL] {name}: {detail}")
    print(f"range_safety: {passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
