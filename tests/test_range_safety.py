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
"legit" cases pin optimizations/results that must be preserved.

Usage: python3 tests/test_range_safety.py --compiler <path-to-sweat>
"""

import argparse
import os
import platform
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIG = "9223372036854775807"
HALF = "4611686018427387903"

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


# Each case: (name, source, kind, site_marker, expected_stdout)
# "trap" and "bounds" require the specified panic at the line with site_marker.
# kind "ok":   all modes must exit 0 with expected_stdout.
CASES = [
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
    split_loop("split_shorter_destination", 14, dest=4),
    split_loop("split_failing_fill", 15, marker="table[i] = i"),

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


def site_line(src, marker):
    for i, line in enumerate(src.splitlines(), 1):
        if marker in line:
            return i
    raise AssertionError(f"site marker not found: {marker!r}")


def run_case(compiler, td, name, src, kind, marker, expected):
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
        if label == "release" and name == "split_even" and platform.machine() == "x86_64":
            # The first fill must retain a checked path. Its successful exit
            # proves 0 <= half <= width < 8 for the second fill.
            from test_stack_depth import x64_instructions
            ops = x64_instructions(out, "7compute")
            if ops is not None and sum(op[0] == "jae" for op in ops) != 1:
                return False, f"expected only the first fill's bounds check: {ops}"
        r = subprocess.run([out, "abcd" * 20], capture_output=True, text=True, timeout=30)
        text = (r.stdout + r.stderr).strip()
        results[label] = (r.returncode, text.splitlines()[0] if text else "")
    codes = {label: rc for label, (rc, _) in results.items()}
    if len(set(codes.values())) != 1:
        detail = "; ".join(f"{k}: exit={v[0]} {v[1]!r}" for k, v in results.items())
        return False, f"exit codes diverge across modes: {detail}"
    rc = next(iter(codes.values()))
    if kind in ("trap", "bounds"):
        reason = "integer overflow" if kind == "trap" else "index out of bounds"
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
        return True, f"all modes panic at line {want_line}"
    if rc != 0:
        detail = "; ".join(f"{k}: exit={v[0]} {v[1]!r}" for k, v in results.items())
        return False, f"expected exit 0 in all modes: {detail}"
    for label, (_, first) in results.items():
        if first.strip() != expected:
            return False, f"[{label}] stdout {first!r} != expected {expected!r}"
    return True, f"all modes print {expected!r}"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", default=os.path.join(ROOT, "build", "sweat-stage2"))
    args = ap.parse_args()
    compiler = os.path.abspath(args.compiler)
    if not os.path.exists(compiler):
        print(f"compiler not found: {compiler}")
        return 2
    passed = failed = 0
    with tempfile.TemporaryDirectory(prefix="range_safety_") as td:
        for name, src, kind, marker, expected in CASES:
            try:
                ok, detail = run_case(compiler, td, name, src, kind, marker, expected)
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
