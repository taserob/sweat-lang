#!/usr/bin/env python3
"""Comprehensive tests for Sweat's Blood-upgraded relational static prover:
  1. Compiler invariants: cold_tail == 0 for all new prover symbols & hello 840 B / 792 B.
  2. Relational Difference-Bound Matrix (DBM): transitive chains, slice windows,
     affine assignments/shifts, subtraction underflow/overflow proofs, div/mod non-zero,
     branch join preservation, negative-cycle unreachable branch pruning, call-site transfer.
  3. Loop-header induction refinement: `for` ranges (lo..hi, 1..#s, 0..#s-1, nested, counted),
     monotonic ascending & descending `while` induction, post-loop `ensures`, runtime parity.
  4. Zero-assume soundness: off-by-one (`i <= #s`, `while i <= #s`), signed overflow (`a + b`,
     unbounded signed `hi - lo`), unsigned underflow (`lo - hi`), non-monotonic reset,
     length invalidation on `.pop()`, coupled dual-mutated vars, E1910/E1911 counterexamples.
  5. Explicit `"skipped_fns"` transparency when a function exceeds prover complexity bounds.
  6. PGO-weighted open-site hotness ranking (`"hot_open_traps"`) across real `SWPGO002`,
     `sweat profile --json`, `.sprof` text, and flat JSON maps (JSON + human).

Usage:
  python3 tests/test_prover_relational.py --compiler ./build/sweat-stage2
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from elf_checks import assert_zero_libc_pie

ROOT = Path(__file__).resolve().parents[1]
NM = shutil.which("nm") or "/usr/bin/nm"
PASS = 0
FAIL = 0


def check(cond, name, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  PASS: {name}")
    else:
        FAIL += 1
        print(f"  FAIL: {name}")
        if detail:
            print(f"        {detail}")


def run(cmd, cwd=None, env=None, timeout=120):
    return subprocess.run(
        [str(c) for c in cmd],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def write(path: Path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def parse_json_lines(text: str):
    out = []
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("{"):
            out.append(json.loads(s))
    return out


def fn_stats_map(rep):
    return {f["name"]: f for f in rep["traps"]["functions"]}


def test_cold_isolation_and_hello(compiler: Path, work: Path):
    print("\n=== 1. Cold Isolation (`cold_tail == 0`) & Hello Binary Sizes ===")
    hello_src = ROOT / "examples" / "hello" / "src" / "main.swt"
    x64_out = work / "hello_x64"
    a64_out = work / "hello_a64"
    rx = run([compiler, "build", hello_src, "--release", "--strip", "--no-cache", "-o", x64_out])
    ra = run([compiler, "build", hello_src, "--target", "aarch64-linux", "--release", "--strip", "--no-cache", "-o", a64_out])
    ok_x64, err_x64 = assert_zero_libc_pie(x64_out) if rx.returncode == 0 else (False, rx.stderr)
    ok_a64, err_a64 = assert_zero_libc_pie(a64_out) if ra.returncode == 0 else (False, ra.stderr)
    check(
        rx.returncode == 0 and x64_out.stat().st_size == 840 and ok_x64
        and ra.returncode == 0 and a64_out.stat().st_size == 792 and ok_a64,
        "examples/hello stays exact 840 B (x86-64) / 792 B (AArch64) zero-libc PIE",
        f"x64=({rx.returncode},{x64_out.stat().st_size if x64_out.exists() else -1},{err_x64}) "
        f"a64=({ra.returncode},{a64_out.stat().st_size if a64_out.exists() else -1},{err_a64})",
    )

    nm = run([NM, "-n", "-S", compiler])
    if nm.returncode == 0 and nm.stdout.strip():
        syms = {}
        for line in nm.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[2] in ("t", "T"):
                syms[parts[3]] = int(parts[0], 16)
        hot_needles = [
            "12run_compiler_",
            "13lex_file_impl_",
            "18parse_module_batch_",
            "13std_slice_one_",
            "16elf_write_pie_ex_",
        ]
        hot_addrs = [a for n, a in syms.items() if any(h in n for h in hot_needles)]
        hot_end = max(hot_addrs) if hot_addrs else 0
        prover_cold_needles = [
            "cv_dbm_add_edge_idx_cold",
            "cv_dbm_prove_add_sub_cold",
            "cv_refine_while_header_cold",
            "verify_traps_with_pgo_cold",
            "cv_load_pgo_file_cold",
            "cv_check_fn_complexity_cold",
        ]
        found = 0
        polluted = []
        for needle in prover_cold_needles:
            matches = [(n, a) for n, a in syms.items() if needle in n]
            if matches:
                found += 1
                for n, a in matches:
                    if a <= hot_end:
                        polluted.append((n, hex(a), hex(hot_end)))
        check(
            hot_end > 0 and found >= 5 and len(polluted) == 0,
            f"cold_tail == 0: all {found} new relational/induction/PGO prover symbols sit strictly > hot_end ({hex(hot_end)})",
            f"found={found} polluted={polluted}",
        )
    else:
        check(False, "nm symbol table readable on sweat-stage2", nm.stderr)


def test_relational_dbm_proofs(compiler: Path, work: Path):
    print("\n=== 2. Relational Difference-Bound Graph (DBM) Proofs ===")
    src = work / "dbm_proofs.swt"
    write(src, """module dbm_proofs
use std.rt (to_int, wrapping_add)

fn chain_2hop(ref s: List[Int], i: USize, j: USize) -> Int {
  requires i < j && j <= #s
  s[i]
}

fn chain_4hop(ref s: List[Int], a: USize, b: USize, c: USize, d: USize) -> Int {
  requires a < b && b <= c && c < d && d <= #s
  wrapping_add(wrapping_add(s[a], s[b]), s[c])
}

fn slice_window_and_div(ref bytes: Bytes, at: USize, end: USize) -> Int {
  requires at < end && end <= bytes.len()
  let first = bytes[at]
  let rem = end - at
  let ratio = 1000usize / rem
  let modulo = 1000usize % rem
  wrapping_add(to_int(first), wrapping_add(to_int(ratio), to_int(modulo)))
}

fn diff_guard_lookahead(ref bytes: Bytes, at: USize, end: USize) -> Int {
  requires at <= end && end <= bytes.len()
  if end - at >= 4usize {
    let b0 = bytes[at]
    let b1 = bytes[at + 1usize]
    let b2 = bytes[at + 2usize]
    let b3 = bytes[at + 3usize]
    return wrapping_add(wrapping_add(to_int(b0), to_int(b1)), wrapping_add(to_int(b2), to_int(b3)))
  }
  0
}

fn assign_and_shift(ref bytes: Bytes, at: USize, end: USize) -> Int {
  requires at + 1usize < end && end <= #bytes
  var p = at
  let a = bytes[p]
  p += 1usize
  let b = bytes[p]
  wrapping_add(to_int(a), to_int(b))
}

fn adj_pair_alias(ref s: List[Int], i: USize) -> Int {
  let end = #s
  if i < end && i + 1usize < end {
    let j = i + 1usize
    return wrapping_add(s[i], s[j])
  }
  0
}

fn signed_sub_and_div(x: Int, lo: Int, hi: Int) -> Int {
  requires 0 <= lo && lo < hi
  ensures hi - lo >= 1
  let span = hi - lo
  let q = x / span
  let r = x % span
  wrapping_add(q, r)
}

fn branch_join_rel(ref s: List[Int], a: USize, b: USize, take_a: Bool) -> Int {
  requires a < #s && b < #s
  var idx = 0usize
  if take_a {
    idx = a
  } else {
    idx = b
  }
  s[idx]
}

fn dead_cycle_pruned(ref s: List[Int], a: Int, b: Int, c: Int, x: Int) -> Int {
  requires a < b && b < c
  if c <= a {
    // Unreachable via negative cycle: a - b <= -1, b - c <= -1, c - a <= 0 => sum -2 < 0
    let _ = x / 0
    return s[999usize]
  }
  0
}

fn next_bounded(i: Int, n: Int) -> Int {
  requires i + 1 < n
  ensures result < n && result > i
  i + 1
}

fn main() {}
""")
    r = run([compiler, "check", src, "--verify-traps", "--json"])
    rep = json.loads(r.stdout) if r.stdout.strip().startswith("{") else {}
    fmap = fn_stats_map(rep) if "traps" in rep else {}
    check(
        r.returncode == 0
        and rep.get("refuted") == 0
        and rep["traps"]["refuted"] == 0
        and rep["traps"]["residual"] == 0
        and rep["traps"]["proved"] >= 20
        and rep["traps"]["open"] == [],
        f"all relational DBM trap sites proved with 0 residual / 0 refuted (proved={rep.get('traps', {}).get('proved')})",
        f"rc={r.returncode} open={rep.get('traps', {}).get('open')} stderr={r.stderr}",
    )
    check(
        "dead_cycle_pruned" not in fmap,
        "contradictory branch (`a < b && b < c && c <= a`) proved unreachable via DBM negative cycle",
        str(fmap.get("dead_cycle_pruned")),
    )
    check(
        rep.get("proved", 0) >= 2,
        f"relational ensures clauses (`hi - lo >= 1`, `result < n && result > i`) proved (proved={rep.get('proved')})",
        str(rep.get("clauses")),
    )

    # Call-site relational precondition transfer (good call proved, bad call E1910)
    call_src = work / "dbm_calls.swt"
    write(call_src, """module dbm_calls
fn slice_at(ref s: List[Int], lo: USize, hi: USize) -> Int {
  requires lo < hi && hi <= #s
  s[lo]
}
fn good_caller(ref xs: List[Int], a: USize, m: USize, b: USize) -> Int {
  requires a < m && m <= b && b <= #xs
  slice_at(ref xs, a, b)
}
fn main() {}
""")
    rc = run([compiler, "check", call_src, "--verify-contracts=direct", "--verify-traps", "--json"])
    crep = json.loads(rc.stdout)
    call_clauses = [c for c in crep["clauses"] if c["site"] == "call"]
    check(
        rc.returncode == 0
        and len(call_clauses) == 1
        and call_clauses[0]["status"] == "proved"
        and crep["traps"]["residual"] == 0,
        "direct call-site relational precondition (`a < m && m <= b && b <= #xs` => `lo < hi && hi <= #s`) proved",
        rc.stdout + rc.stderr,
    )

    bad_call_src = work / "dbm_calls_bad.swt"
    write(bad_call_src, """module dbm_calls_bad
fn get_at(ref s: List[Int], i: USize) -> Int {
  requires i < #s
  s[i]
}
fn bad_caller(ref xs: List[Int]) -> Int {
  let n = #xs
  get_at(ref xs, n)
}
fn main() {}
""")
    rb = run([compiler, "check", bad_call_src, "--verify-contracts", "--json"])
    brep = json.loads(rb.stdout)
    check(
        rb.returncode == 1
        and "E1910" in rb.stderr
        and brep["refuted"] == 1,
        "off-by-one call-site `get_at(ref xs, #xs)` refuted with E1910",
        rb.stdout + rb.stderr,
    )


def test_loop_induction_refinement(compiler: Path, work: Path):
    print("\n=== 3. Loop-Header Induction Refinement & Runtime Parity ===")
    src = work / "loop_induction.swt"
    write(src, """module loop_induction
use std.rt (to_int, wrapping_add)
use std.io (println)

@inline(never)
fn for_lo_hi(ref s: List[Int], lo: USize, hi: USize) -> Int {
  requires lo <= hi && hi <= #s
  var acc = 0
  for i in lo..hi {
    let rem = hi - i
    acc = wrapping_add(acc, wrapping_add(s[i], to_int(rem)))
  }
  acc
}

@inline(never)
fn for_prev_neighbor(ref s: List[Int]) -> Int {
  var acc = 0
  for i in 1usize..#s {
    let prev = s[i - 1usize]
    let cur = s[i]
    acc = wrapping_add(acc, wrapping_add(prev, cur))
  }
  acc
}

@inline(never)
fn for_next_neighbor(ref s: List[Int]) -> Int {
  if #s == 0usize { return 0 }
  var acc = 0
  for i in 0usize..(#s - 1usize) {
    let j = i + 1usize
    acc = wrapping_add(acc, wrapping_add(s[i], s[j]))
  }
  acc
}

@inline(never)
fn for_nested_pairs(ref s: List[Int]) -> Int {
  var acc = 0
  for i in 0usize..#s {
    for j in (i + 1usize)..#s {
      let d = j - i
      let q = 100usize / d
      acc = wrapping_add(acc, wrapping_add(s[i], wrapping_add(s[j], wrapping_add(s[j - 1usize], to_int(q)))))
    }
  }
  acc
}

@inline(never)
fn while_prev_and_cur(ref s: List[Int]) -> Int {
  var i: USize = 1usize
  var acc = 0
  while i < #s {
    let prev = s[i - 1usize]
    let cur = s[i]
    acc = wrapping_add(acc, wrapping_add(prev, cur))
    i = i + 1usize
  }
  acc
}

@inline(never)
fn while_signed_fixed(ref a: [Int; 8], lo: Int, hi: Int) -> Int {
  requires lo >= 0 && hi <= 8
  var i = lo
  var acc = 0
  while i < hi {
    acc = wrapping_add(acc, a[i])
    i = i + 1
  }
  acc
}

@inline(never)
fn while_nested_two_ptr(ref s: List[Int]) -> Int {
  let n = #s
  var i: USize = 0usize
  var acc = 0
  while i < n {
    var j = i + 1usize
    while j < n {
      let prev = s[j - 1usize]
      let span = j - i
      acc = wrapping_add(acc, wrapping_add(s[i], wrapping_add(s[j], wrapping_add(prev, to_int(span)))))
      j = j + 1usize
    }
    i = i + 1usize
  }
  acc
}

@inline(never)
fn while_stride(ref s: List[Int], step: USize) -> Int {
  requires step >= 1usize
  var i: USize = 0usize
  var acc = 0
  while i < #s {
    acc = wrapping_add(acc, s[i])
    i += step
  }
  acc
}

@inline(never)
fn for_stride(ref s: List[Int]) -> Int {
  var acc = 0
  for i in 0usize..#s by 2usize {
    acc = wrapping_add(acc, s[i])
  }
  acc
}

@inline(never)
fn while_descending(ref s: List[Int], lo: USize, hi: USize) -> Int {
  requires lo <= hi && hi <= #s
  var i = hi
  var acc = 0
  while i > lo {
    i -= 1usize
    acc = wrapping_add(acc, s[i])
  }
  acc
}

@inline(never)
fn while_post_nonneg(n: Int) -> Int {
  ensures result >= 0
  var i = 0
  while i < n {
    i += 1
  }
  i
}

fn main() io {
  let xs: List[Int] = [10, 20, 30, 40, 50]
  let arr: [Int; 8] = [1, 2, 3, 4, 5, 6, 7, 8]
  let r1 = for_lo_hi(ref xs, 1usize, 4usize)
  let r2 = for_prev_neighbor(ref xs)
  let r3 = for_next_neighbor(ref xs)
  let r4 = for_nested_pairs(ref xs)
  let r5 = while_prev_and_cur(ref xs)
  let r6 = while_signed_fixed(ref arr, 2, 6)
  let r7 = while_nested_two_ptr(ref xs)
  let r8 = for_stride(ref xs)
  let r9 = while_descending(ref xs, 1usize, 4usize)
  let r10 = while_post_nonneg(7)
  println("{r1} {r2} {r3} {r4} {r5} {r6} {r7} {r8} {r9} {r10}")
}
""")
    rj = run([compiler, "check", src, "--verify-traps", "--json"])
    rep = json.loads(rj.stdout)
    check(
        rj.returncode == 0
        and rep["refuted"] == 0
        and rep["proved"] >= 1
        and rep["traps"]["refuted"] == 0
        and rep["traps"]["residual"] == 0
        and rep["traps"]["proved"] >= 28
        and rep["traps"]["open"] == [],
        f"all 9 loop-induction functions proved 100% trap-free + post-loop ensures proved "
        f"(traps={rep['traps']['proved']}/{rep['traps']['total']}, contracts_proved={rep['proved']})",
        f"rc={rj.returncode} open={rep['traps']['open']} stderr={rj.stderr}",
    )

    # Compile & execute with --release --strip --verify-codegen AND --no-opt to verify runtime parity!
    exe_rel = work / "loop_ind_rel"
    exe_noopt = work / "loop_ind_noopt"
    b1 = run([compiler, "build", src, "--release", "--strip", "--no-cache", "--verify-codegen", "-o", exe_rel])
    b2 = run([compiler, "build", src, "--no-opt", "--no-cache", "-o", exe_noopt])
    r1 = run([exe_rel]) if b1.returncode == 0 else b1
    r2 = run([exe_noopt]) if b2.returncode == 0 else b2
    check(
        b1.returncode == 0 and b2.returncode == 0
        and r1.returncode == 0 and r2.returncode == 0
        and r1.stdout == r2.stdout
        and r1.stdout.strip().startswith("96 240 240 "),
        f"release (--verify-codegen) and --no-opt runtime parity matches ({r1.stdout.strip()})",
        f"b1={b1.stderr} b2={b2.stderr} r1={r1.stdout!r} r2={r2.stdout!r}",
    )


def test_zero_assume_soundness_mutants(compiler: Path, work: Path):
    print("\n=== 4. Zero-Assume Soundness (Mutant & Counterexample Rejection) ===")
    # 4A: Residual mutants that MUST NOT be falsely proved!
    residual_src = work / "soundness_residual.swt"
    write(residual_src, """module soundness_residual
use std.rt (wrapping_add)

fn off_by_one_req(ref s: List[Int], i: USize) -> Int {
  requires i <= #s
  s[i]
}

fn off_by_one_while(ref s: List[Int]) -> Int {
  var i: USize = 0usize
  var acc = 0
  while i <= #s {
    acc = wrapping_add(acc, s[i])
    i += 1usize
  }
  acc
}

fn signed_sub_may_overflow(lo: Int, hi: Int) -> Int {
  // lo <= hi WITHOUT lo >= 0 can overflow (e.g. lo = -5, hi = Int.max)!
  requires lo <= hi
  hi - lo
}

fn signed_add_unbounded(a: Int, b: Int) -> Int {
  a + b
}

fn unsigned_sub_unrelated(lo: USize, hi: USize) -> USize {
  lo - hi
}

fn non_monotonic_reset(ref s: List[Int], flag: Bool) -> Int {
  var i: USize = 1usize
  var acc = 0
  while i < #s {
    if flag { i = 0usize }
    let idx = i - 1usize
    acc = wrapping_add(acc, s[idx])
    i += 1usize
  }
  acc
}

fn pop_invalidates_len(inout xs: List[Int], i: USize) -> Int {
  let n = #xs
  let _ = xs.pop()
  if i < n {
    return xs[i]
  }
  0
}

fn coupled_two_mut_vars(x: Int) -> Int {
  var a = 0
  var b = 1
  var acc = 0
  while b < 10 {
    a += 2
    b += 1
    let d = b - a
    acc = wrapping_add(acc, x / d)
  }
  acc
}

fn main() {}
""")
    rr = run([compiler, "check", residual_src, "--verify-traps", "--json"])
    rrep = json.loads(rr.stdout)
    rmap = fn_stats_map(rrep)
    must_stay_residual = [
        ("off_by_one_req", "bounds"),
        ("off_by_one_while", "bounds"),
        ("signed_sub_may_overflow", "overflow"),
        ("signed_add_unbounded", "overflow"),
        ("unsigned_sub_unrelated", "overflow"),
        ("non_monotonic_reset", "overflow"),
        ("pop_invalidates_len", "bounds"),
        ("coupled_two_mut_vars", "div_zero"),
    ]
    open_pairs = {(o["fn"], o["kind"], o["status"]) for o in rrep["traps"]["open"]}
    missing = [p for p in must_stay_residual if (p[0], p[1], "residual") not in open_pairs]
    check(
        rr.returncode == 0
        and len(missing) == 0
        and all(rmap[fn]["residual"] >= 1 for fn, _ in must_stay_residual),
        "all 8 subtle soundness mutants stay residual (ZERO false proofs)",
        f"missing={missing} open={rrep['traps']['open']}",
    )

    # 4B: Guaranteed trap bugs that MUST be refuted with E1911!
    refuted_src = work / "soundness_refuted.swt"
    write(refuted_src, """module soundness_refuted
fn oob_len(ref s: List[Int]) -> Int {
  let n = #s
  s[n]
}

fn oob_ge(ref s: List[Int], i: USize) -> Int {
  requires i >= #s
  s[i]
}

fn underflow_usize(lo: USize, hi: USize) -> USize {
  requires lo < hi
  lo - hi
}

fn overflow_signed(a: Int, b: Int) -> Int {
  requires a >= 9223372036854775800 && b >= 100
  a + b
}

fn main() {}
""")
    rf = run([compiler, "check", refuted_src, "--verify-traps", "--json"])
    frep = json.loads(rf.stdout)
    fdiags = [d for d in parse_json_lines(rf.stderr) if d.get("code") == "E1911"]
    ref_fns = sorted(o["fn"] for o in frep["traps"]["open"] if o["status"] == "refuted")
    check(
        rf.returncode == 1
        and len(fdiags) == 4
        and frep["traps"]["refuted"] == 4
        and ref_fns == ["oob_ge", "oob_len", "overflow_signed", "underflow_usize"],
        "guaranteed OOB (`s[#s]`, `i >= #s`), underflow (`lo - hi`), and signed overflow (`a + b`) refuted with E1911",
        f"rc={rf.returncode} diags={len(fdiags)} open={frep['traps']['open']}",
    )

    # 4C: Contract counterexample refutations (E1910)
    ce_src = work / "soundness_ce.swt"
    write(ce_src, """module soundness_ce
fn off_by_one_ensures(x: Int) -> Int {
  requires x >= 0 && x <= 10
  ensures result < 10
  x
}

fn contradicted_rel_req(a: Int, b: Int) -> Int {
  requires a < b
  requires a >= b
  a
}

fn main() {}
""")
    rce = run([compiler, "check", ce_src, "--verify-contracts", "--json"])
    cerep = json.loads(rce.stdout)
    ce_diags = [d for d in parse_json_lines(rce.stderr) if d.get("code") == "E1910"]
    check(
        rce.returncode == 1
        and len(ce_diags) == 2
        and cerep["refuted"] == 2
        and any(c.get("counterexample") == "x=10" for c in cerep["clauses"]),
        "off-by-one ensures (`x=10`) and contradictory relational requires (`a < b && a >= b`) refuted with E1910",
        rce.stdout + rce.stderr,
    )


def test_skipped_fns_transparency(compiler: Path, work: Path):
    print("\n=== 5. Explicit `skipped_fns` Complexity-Bound Transparency ===")
    # 900 statements => ~4500 AST nodes, exceeding CV_MAX_FN_NODES (4096).
    lines = [
        "module skip_test",
        "use std.rt (to_int)",
        "fn normal_ok(b: U8, x: Int) -> Int {",
        "  let y = to_int(b) + 1",
        "  x + y",
        "}",
        "fn giant_complexity_fn(x: Int) -> Int {",
        "  var acc = x",
    ]
    for i in range(900):
        lines.append(f"  let t{i} = acc + {i + 1}")
        lines.append(f"  acc = t{i}")
    lines.append("  acc")
    lines.append("}")
    lines.append("fn main() {}")
    src = work / "skip_test.swt"
    write(src, "\n".join(lines) + "\n")

    rj = run([compiler, "check", src, "--verify-traps", "--json"])
    rh = run([compiler, "check", src, "--verify-traps", "--human"])
    rep = json.loads(rj.stdout)
    sk_top = rep.get("skipped_fns", [])
    sk_traps = rep.get("traps", {}).get("skipped_fns", [])
    fmap = fn_stats_map(rep)
    check(
        rj.returncode == 0
        and len(sk_top) == 1
        and sk_top == sk_traps
        and sk_top[0]["fn"] == "giant_complexity_fn"
        and sk_top[0]["file"] == str(src)
        and sk_top[0]["reason"] == "ast_node_budget_exceeded"
        and sk_top[0]["nodes"] > 4096
        and sk_top[0]["limit"] == 4096
        and "normal_ok" in fmap
        and fmap["normal_ok"]["proved"] == 1
        and fmap["normal_ok"]["residual"] == 1,
        "huge function explicitly reported in `skipped_fns` (never silently dropped) while sibling functions still verify",
        f"sk={sk_top} fmap={fmap} stderr={rj.stderr}",
    )
    check(
        rh.returncode == 0
        and "skipped: 1 function exceeded prover complexity bounds" in rh.stdout
        and "giant_complexity_fn" in rh.stdout
        and "ast_node_budget_exceeded" in rh.stdout,
        "human output transparently prints skipped functions and reason",
        rh.stdout,
    )

    # Normal small file has empty top-level `skipped_fns: []` and exact 6-key `traps` dict.
    small = work / "no_skip.swt"
    write(small, "module no_skip\nfn f(b: U8) -> Int { std.rt.to_int(b) + 1 }\nfn main() {}\n")
    rs = run([compiler, "check", small, "--verify-traps", "--json"])
    srep = json.loads(rs.stdout)
    check(
        rs.returncode == 0
        and srep.get("skipped_fns") == []
        and set(srep["traps"].keys()) == {"proved", "refuted", "residual", "total", "functions", "open"},
        "clean file exposes top-level `skipped_fns: []` while preserving exact 6-key `traps` schema",
        rs.stdout,
    )


def test_pgo_hot_open_traps_ranking(compiler: Path, work: Path):
    print("\n=== 6. PGO-Weighted Open-Site Hotness Ranking (`hot_open_traps`) ===")
    src = work / "pgo_rank.swt"
    write(src, """module pgo_rank
use std.rt (to_int, wrapping_add)

@inline(never)
fn cold_open(x: Int, d: Int) -> Int {
  x / d
}

@inline(never)
fn warm_open(ref a: [Int; 4], idx: Int) -> Int {
  a[idx]
}

@inline(never)
fn hot_open(x: Int, n: Int) -> Int {
  x << n
}

@inline(never)
fn hot_proved(b: U8) -> Int {
  to_int(b) + 1
}

fn main() {
  let a: [Int; 4] = [1, 2, 3, 4]
  var acc = 0
  var i = 0
  while i < 5000 {
    acc = wrapping_add(acc, hot_open(i, 1))
    acc = wrapping_add(acc, hot_proved(3u8))
    i += 1
  }
  var j = 0
  while j < 400 {
    acc = wrapping_add(acc, warm_open(ref a, j % 4))
    j += 1
  }
  acc = wrapping_add(acc, cold_open(acc, 3))
  let _ = acc
}
""")

    # 6A. Real SWPGO002 binary profile generated by `sweat profile --save-pgo` + real profile JSON!
    pgo_bin = work / "real.pgo"
    prof_json = work / "real_prof.json"
    rp = run([compiler, "profile", src, "--save-pgo", pgo_bin, "-o", prof_json])
    check(
        rp.returncode == 0 and pgo_bin.is_file() and prof_json.is_file(),
        "generated real SWPGO002 binary and profile.swt JSON report via `sweat profile`",
        rp.stderr,
    )

    for label, pgo_file in [
        ("real SWPGO002 binary", pgo_bin),
        ("real profile.swt JSON", prof_json),
    ]:
        env = dict(os.environ)
        env["SWEAT_VERIFY_PGO"] = str(pgo_file)
        rj = run([compiler, "check", src, "--verify-traps", "--json"], env=env)
        rh = run([compiler, "check", src, "--verify-traps", "--human"], env=env)
        rep = json.loads(rj.stdout)
        hot = rep.get("hot_open_traps", [])
        hot_in_traps = rep.get("traps", {}).get("hot_open_traps", [])
        fns_ranked = [h["fn"] for h in hot]
        weights = [h["weight"] for h in hot]
        check(
            rj.returncode == 0
            and hot == hot_in_traps
            and fns_ranked == ["hot_open", "warm_open", "cold_open"]
            and [h["rank"] for h in hot] == [1, 2, 3]
            and weights[0] >= 5000 and weights[1] >= 400 and weights[2] >= 1
            and weights[0] > weights[1] > weights[2]
            and all(h["fn"] != "hot_proved" for h in hot),
            f"{label}: `hot_open_traps` ranks hot_open ({weights[0]}) > warm_open ({weights[1]}) > cold_open ({weights[2]}), omits 100%-proved hot_proved",
            f"hot={hot}",
        )
        hot_sec = rh.stdout.split("hot open traps (PGO-ranked):", 1)[1] if "hot open traps (PGO-ranked):" in rh.stdout else ""
        check(
            rh.returncode == 0
            and "hot open traps (PGO-ranked):" in rh.stdout
            and hot_sec.find("#1  weight=") < hot_sec.find("#2  weight=") < hot_sec.find("#3  weight=")
            and hot_sec.find("hot_open") < hot_sec.find("warm_open") < hot_sec.find("cold_open"),
            f"{label}: human output prints PGO-ranked hot open traps in descending weight order",
            rh.stdout,
        )

    # 6B. Corrupt SWPGO002 checksum fails closed (weights 0, no crash)
    corrupt_pgo = work / "corrupt.pgo"
    raw = bytearray(pgo_bin.read_bytes())
    raw[140] ^= 0xff
    corrupt_pgo.write_bytes(bytes(raw))
    env_c = dict(os.environ)
    env_c["SWEAT_VERIFY_PGO"] = str(corrupt_pgo)
    rc = run([compiler, "check", src, "--verify-traps", "--json"], env=env_c)
    crep = json.loads(rc.stdout)
    check(
        rc.returncode == 0 and all(h["weight"] == 0 for h in crep.get("hot_open_traps", [])),
        "corrupted SWPGO002 fails SHA-512 checksum safely with 0 weights (no crash)",
        str(crep.get("hot_open_traps")),
    )

    # 6C. `.sprof` text format (inverted weights to prove ranking follows profile, not source order!)
    sprof = work / "sample.sprof"
    write(sprof, "# .sprof sample counts\ncold_open 99999\nwarm_open:1200\nhot_open=7\n")
    env_s = dict(os.environ)
    env_s["SWEAT_VERIFY_PGO"] = str(sprof)
    rs = run([compiler, "check", src, "--verify-traps", "--json"], env=env_s)
    srep = json.loads(rs.stdout)
    shot = srep.get("hot_open_traps", [])
    check(
        rs.returncode == 0
        and [(h["fn"], h["weight"]) for h in shot] == [("cold_open", 99999), ("warm_open", 1200), ("hot_open", 7)],
        "`.sprof` text profile re-ranks open traps dynamically (cold_open=99999 > warm_open=1200 > hot_open=7)",
        str(shot),
    )

    # 6D. Flat JSON map format
    flat_json = work / "flat_pgo.json"
    write(flat_json, json.dumps({"warm_open": 80000, "cold_open": 500, "hot_open": 10}))
    env_f = dict(os.environ)
    env_f["SWEAT_VERIFY_PGO"] = str(flat_json)
    rf = run([compiler, "check", src, "--verify-traps", "--json"], env=env_f)
    frep = json.loads(rf.stdout)
    fhot = frep.get("hot_open_traps", [])
    check(
        rf.returncode == 0
        and [(h["fn"], h["weight"]) for h in fhot] == [("warm_open", 80000), ("cold_open", 500), ("hot_open", 10)],
        "flat JSON weight map ranks open traps accurately (warm_open=80000 > cold_open=500 > hot_open=10)",
        str(fhot),
    )


    # 6E. Adversarial PGO hardening: truncated SWPGO002 fail-closed, leaf/ancestor symlink & `..` rejection
    trunc_pgo = work / "trunc.pgo"
    trunc_pgo.write_bytes(b"SWPGO002\ncold_open 99999\nwarm_open 88888\n")
    env_t = dict(os.environ)
    env_t["SWEAT_VERIFY_PGO"] = str(trunc_pgo)
    rt = run([compiler, "check", src, "--verify-traps", "--json"], env=env_t)
    trep = json.loads(rt.stdout)
    check(
        rt.returncode == 0 and all(h["weight"] == 0 for h in trep.get("hot_open_traps", [])),
        "truncated SWPGO002 (< 272 B) fails closed without falling through to .sprof text parser",
        str(trep.get("hot_open_traps")),
    )

    real_dir = work / "pgo_real_dir"
    real_dir.mkdir()
    real_sub = real_dir / "sub"
    real_sub.mkdir()
    target_pgo = real_dir / "secret_weights.json"
    write(target_pgo, json.dumps({"cold_open": 77777}))
    sym_leaf = work / "sym_leaf.json"
    sym_leaf.symlink_to(target_pgo)
    sym_anc = work / "sym_anc"
    sym_anc.symlink_to(real_dir)
    dotdot_path = str(real_sub) + "/../secret_weights.json"

    pgo_reject_ok = True
    pgo_reject_detail = []
    for plabel, bad_path in [
        ("leaf_symlink", str(sym_leaf)),
        ("ancestor_symlink", str(sym_anc / "secret_weights.json")),
        ("dotdot_traversal", dotdot_path),
    ]:
        env_b = dict(os.environ)
        env_b["SWEAT_VERIFY_PGO"] = bad_path
        rb = run([compiler, "check", src, "--verify-traps", "--json"], env=env_b)
        brep = json.loads(rb.stdout)
        if rb.returncode != 0 or "hot_open_traps" in brep:
            pgo_reject_ok = False
            pgo_reject_detail.append((plabel, rb.returncode, brep.get("hot_open_traps")))
    check(
        pgo_reject_ok,
        "PGO loader rejects leaf symlink, ancestor symlink, and `..` traversal paths fail-closed",
        str(pgo_reject_detail),
    )


def test_adversarial_soundness_regressions(compiler: Path, work: Path):
    print("\n=== 7. Adversarial Soundness Regressions (inout args, env_res, &&/||, if-let/else) ===")
    # 7A: All mutation/short-circuit/if-let/else cases MUST remain residual (0 false proofs!)
    src = work / "adv_soundness.swt"
    write(src, """module adv_soundness
use std.rt (wrapping_add)

@inline(never)
fn shrink(inout s: List[Int]) {
  s.truncate(0usize)
}

@inline(never)
fn bump_idx(inout x: USize) {
  x = 99usize
}

@inline(never)
fn inout_direct(inout s: List[Int], i: USize, j: USize) -> Int {
  requires i < j && j <= #s
  shrink(inout s)
  s[i]
}

@inline(never)
fn inout_for(inout s: List[Int]) -> Int {
  var acc = 0
  for i in 0usize..#s {
    shrink(inout s)
    acc = wrapping_add(acc, s[i])
  }
  acc
}

@inline(never)
fn inout_while_before(inout s: List[Int]) -> Int {
  let n = #s
  var i: USize = 0usize
  var acc = 0
  while i < n {
    shrink(inout s)
    acc = wrapping_add(acc, s[i])
    i += 1usize
  }
  acc
}

@inline(never)
fn inout_while_after(inout s: List[Int]) -> Int {
  let n = #s
  var i: USize = 0usize
  var acc = 0
  while i < n {
    acc = wrapping_add(acc, s[i])
    shrink(inout s)
    i += 1usize
  }
  acc
}

@inline(never)
fn inout_while_ind_var(ref s: List[Int]) -> Int {
  var i: USize = 1usize
  var acc = 0
  while i < #s {
    bump_idx(inout i)
    acc = wrapping_add(acc, s[i])
    i += 1usize
  }
  acc
}

@inline(never)
fn sc_and_if(inout s: List[Int], i: USize, c: Bool) -> Int {
  requires i < #s
  if c && s.pop().is_some() {
    return s[i]
  }
  0
}

@inline(never)
fn sc_or_stmt(inout s: List[Int], i: USize, c: Bool) -> Int {
  requires i < #s
  let _ = c || s.pop().is_some()
  s[i]
}

@inline(never)
fn sc_and_while(inout s: List[Int]) -> Int {
  var i: USize = 0usize
  var acc = 0
  while i < #s && s.pop().is_some() {
    acc = wrapping_add(acc, s[i])
    i += 1usize
  }
  acc
}

@inline(never)
fn sc_or_else(inout s: List[Int], i: USize) -> Int {
  if i >= #s || s.pop().is_none() {
    return 0
  } else {
    return s[i]
  }
}

@inline(never)
fn sc_match_guard(inout s: List[Int], i: USize, tag: Int) -> Int {
  match tag {
    0 if i < #s && s.pop().is_some() { return s[i] }
    _ { return 0 }
  }
}

@inline(never)
fn match_prior_guard_mut(inout s: List[Int], i: USize, tag: Int) -> Int {
  requires i < #s
  match tag {
    0 if s.pop().is_none() { return 0 }
    _ { return s[i] }
  }
}

@inline(never)
fn if_let_one_arm(ref s: List[Int], i: USize, opt: Option[Int]) -> Int {
  requires i < #s
  var idx = 5usize
  if let .some(_) = opt {
    idx = i
  }
  s[idx]
}

@inline(never)
fn if_let_two_arm(ref s: List[Int], i: USize, opt: Option[Int]) -> Int {
  requires i < #s
  var idx = 0usize
  if let .some(_) = opt {
    idx = 5usize
  } else {
    idx = i
  }
  s[idx]
}

@inline(never)
fn expr_else_mut(ref s: List[Int], i: USize, opt: Option[Int]) -> Int {
  requires i < #s
  var idx = 5usize
  let _ = opt else {
    idx = i
    0
  }
  s[idx]
}

fn main() {}
""")
    rj = run([compiler, "check", src, "--verify-traps", "--json"])
    rep = json.loads(rj.stdout)
    fmap = fn_stats_map(rep)
    expected_res_fns = [
        "inout_direct", "inout_for", "inout_while_before", "inout_while_after",
        "inout_while_ind_var", "sc_and_if", "sc_or_stmt", "sc_and_while",
        "sc_or_else", "sc_match_guard", "match_prior_guard_mut",
        "if_let_one_arm", "if_let_two_arm", "expr_else_mut",
    ]
    bad = [fn for fn in expected_res_fns if fmap.get(fn, {}).get("proved", -1) != 0 or fmap.get(fn, {}).get("residual", 0) < 1]
    check(
        rj.returncode == 0 and len(bad) == 0,
        f"all {len(expected_res_fns)} adversarial inout/short-circuit/match-guard/if-let/else cases stay residual (0 false proofs)",
        f"bad={bad} fmap={fmap}",
    )

    # 7B: `let v = opt else { return 0 }; v / 0` MUST NOT silently drop trailing traps!
    div_else_src = work / "adv_else_ret.swt"
    write(div_else_src, """module adv_else_ret
fn div_after_else_ret(opt: Option[Int]) -> Int {
  let v = opt else { return 0 }
  v / 0
}
fn main() {}
""")
    rde = run([compiler, "check", div_else_src, "--verify-traps", "--json"])
    derep = json.loads(rde.stdout)
    check(
        rde.returncode == 1
        and derep["traps"]["refuted"] == 1
        and "E1911" in rde.stderr,
        "`let v = opt else { return 0 }; v / 0` still reaches and refutes trailing `v / 0` (E1911)",
        rde.stdout + rde.stderr,
    )

    # 7C: `env_res` postcondition fallback MUST NOT prove `ensures i < #s` after `s.truncate(0)`
    #     AND runtime binary MUST panic with [E2009] blame=callee!
    ens_src = work / "adv_ens_trunc.swt"
    write(ens_src, """module adv_ens_trunc
@inline(never)
fn broken_ens(inout s: List[Int], i: USize, j: USize) -> USize {
  requires i < j && j <= #s
  ensures i < #s
  s.truncate(0usize)
  #s
}
fn main() {
  var xs: List[Int] = [10, 20, 30]
  let _ = broken_ens(inout xs, 0usize, 2usize)
}
""")
    re_chk = run([compiler, "check", ens_src, "--verify-contracts", "--json"])
    erep = json.loads(re_chk.stdout)
    ens_rows = [c for c in erep["clauses"] if c["kind"] == "ensures"]
    exe_ens_noopt = work / "adv_ens_noopt"
    exe_ens_rel = work / "adv_ens_rel"
    b1 = run([compiler, "build", ens_src, "--no-opt", "--no-cache", "-o", exe_ens_noopt])
    b2 = run([compiler, "build", ens_src, "--release", "--strip", "--verify-traps", "--no-cache", "-o", exe_ens_rel])
    r1 = run([exe_ens_noopt]) if b1.returncode == 0 else b1
    r2 = run([exe_ens_rel]) if b2.returncode == 0 else b2
    check(
        re_chk.returncode == 0
        and len(ens_rows) == 1 and ens_rows[0]["status"] == "residual"
        and b1.returncode == 0 and b2.returncode == 0
        and r1.returncode == 101 and "[E2009] blame=callee" in r1.stderr
        and r2.returncode == 101 and "[E2009] blame=callee" in r2.stderr,
        "`inout s` postcondition `ensures i < #s` after `s.truncate(0)` stays residual and traps [E2009] at runtime (--no-opt & --release --verify-traps)",
        f"clauses={ens_rows} r1=({r1.returncode},{r1.stderr}) r2=({r2.returncode},{r2.stderr})",
    )

    # 7D: Runtime OOB trap preservation under `--release --verify-traps` for inout + && + if-let + else!
    rt_cases = [
        ("inout_oob", """module m
@inline(never)
fn shrink(inout s: List[Int]) { s.truncate(0usize) }
@inline(never)
fn go(inout s: List[Int], i: USize, j: USize) -> Int {
  requires i < j && j <= #s
  shrink(inout s)
  s[i]
}
fn main() { var xs: List[Int] = [1, 2, 3]; let _ = go(inout xs, 0usize, 2usize) }
"""),
        ("sc_and_oob", """module m
@inline(never)
fn go(inout s: List[Int], i: USize, c: Bool) -> Int {
  requires i < #s
  if c && s.pop().is_some() { return s[i] }
  0
}
fn main() { var xs: List[Int] = [1]; let _ = go(inout xs, 0usize, true) }
"""),
        ("if_let_oob", """module m
@inline(never)
fn go(ref s: List[Int], i: USize, opt: Option[Int]) -> Int {
  requires i < #s
  var idx = 5usize
  if let .some(_) = opt { idx = i }
  s[idx]
}
fn main() { let xs: List[Int] = [1, 2]; let _ = go(ref xs, 0usize, Option.none) }
"""),
        ("else_oob", """module m
@inline(never)
fn go(ref s: List[Int], i: USize, opt: Option[Int]) -> Int {
  requires i < #s
  var idx = 5usize
  let _ = opt else { idx = i; 0 }
  s[idx]
}
fn main() { let xs: List[Int] = [1, 2]; let _ = go(ref xs, 0usize, Option.some(1)) }
"""),
    ]
    rt_ok = True
    rt_detail = []
    for cname, csrc in rt_cases:
        cp = work / f"rt_{cname}.swt"
        ce = work / f"rt_{cname}_rel"
        write(cp, csrc)
        cb = run([compiler, "build", cp, "--release", "--strip", "--verify-traps", "--no-cache", "-o", ce])
        cr = run([ce]) if cb.returncode == 0 else cb
        if cb.returncode != 0 or cr.returncode != 101 or "index out of bounds" not in cr.stderr:
            rt_ok = False
            rt_detail.append((cname, cb.returncode, cr.returncode, cr.stderr))
    check(
        rt_ok,
        "all 4 runtime OOB repros panic safely (rc=101, index out of bounds) under `--release --verify-traps`",
        str(rt_detail),
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = ap.parse_args()
    compiler = Path(args.compiler).resolve()
    if not compiler.is_file():
        print(f"ERROR: compiler not found at {compiler}", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory(prefix="sweat_prover_rel_") as td:
        work = Path(td)
        test_cold_isolation_and_hello(compiler, work)
        test_relational_dbm_proofs(compiler, work)
        test_loop_induction_refinement(compiler, work)
        test_zero_assume_soundness_mutants(compiler, work)
        test_skipped_fns_transparency(compiler, work)
        test_pgo_hot_open_traps_ranking(compiler, work)
        test_adversarial_soundness_regressions(compiler, work)

    print(f"\nPROVER_RELATIONAL SUMMARY: {PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
