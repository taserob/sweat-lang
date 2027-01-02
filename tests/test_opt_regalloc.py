#!/usr/bin/env python3
"""Comprehensive test suite for Sweat's Linear-Scan Register Allocator,
SROA, LICM, Broader AVX2/FMA + AArch64 Vectorization, SIMD _SW_str_eq,
and CAS-Backed BLAKE3-256 Incremental Compilation Cache (--incremental).
"""

import argparse
import glob
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

from test_sys_efficiency import disasm_symbol, find_symbol

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
QEMU = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64") or "/usr/bin/qemu-aarch64"
READELF = shutil.which("readelf") or "/usr/bin/readelf"
OBJDUMP = shutil.which("objdump") or "/usr/bin/objdump"
LLVM_OBJDUMP = shutil.which("llvm-objdump") or "/usr/bin/llvm-objdump"

passed = 0
failed = 0


def check(cond, name, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail}")


def run_cmd(args, cwd=None, env=None, timeout=60):
    return subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)


def build_and_compare(compiler, td, name, src, extra_opt=None, expect_stdout=None):
    """Build with default opt and --no-opt, run both, assert identical stdout & rc=0."""
    sf = os.path.join(td, f"{name}.swt")
    b_opt = os.path.join(td, f"{name}_opt")
    b_no = os.path.join(td, f"{name}_noopt")
    with open(sf, "w") as f:
        f.write(src)
    cmd_opt = [compiler, "build", sf, "--no-cache", "-o", b_opt, "--human"]
    if extra_opt:
        cmd_opt.extend(extra_opt)
    cmd_no = [compiler, "build", sf, "--no-cache", "--no-opt", "-o", b_no, "--human"]
    r1 = run_cmd(cmd_opt)
    if r1.returncode != 0:
        return None, None, f"opt build failed (rc={r1.returncode}): {r1.stderr.strip()}"
    r2 = run_cmd(cmd_no)
    if r2.returncode != 0:
        return None, None, f"no-opt build failed (rc={r2.returncode}): {r2.stderr.strip()}"
    e1 = run_cmd([b_opt])
    if e1.returncode != 0:
        return None, None, f"opt run failed (rc={e1.returncode}): out={e1.stdout!r} err={e1.stderr!r}"
    e2 = run_cmd([b_no])
    if e2.returncode != 0:
        return None, None, f"no-opt run failed (rc={e2.returncode}): out={e2.stdout!r} err={e2.stderr!r}"
    if e1.stdout != e2.stdout:
        return b_opt, e1.stdout, f"opt != no-opt:\n  opt:    {e1.stdout!r}\n  no-opt: {e2.stdout!r}"
    if expect_stdout is not None and e1.stdout.strip() != expect_stdout:
        return b_opt, e1.stdout, f"unexpected stdout: got {e1.stdout.strip()!r}, want {expect_stdout!r}"
    return b_opt, e1.stdout.strip(), None


def test_wildcard_range(compiler, td):
    src = """module wildcard_range
use std.io (println)
struct Visit { number: Int }
impl Drop for Visit { fn drop(inout self) io { println("drop {self.number}") } }
fn bound(inout calls: Int, n: Int) -> Int {
  calls += 1
  n
}
fn count(n: Int) -> Int {
  var calls = 0
  var total = 0
  for _ in 0..bound(inout calls, n) {
    for _ in 0usize..3usize { total += 1 }
  }
  assert calls == 1
  total
}
fn exits(n: Int) io -> Int {
  var i = 0
  for _ in 0..n {
    i += 1
    let visit = Visit(number: i)
    if visit.number == 1 { continue }
    if n == 2 { break }
    return 99
  }
  i
}
@inline(never)
fn span(first: Int, last: Int) -> Int {
  var i = 0
  var total = 0
  for _ in first..last {
    i += 1
    if i == 2 { continue }
    total += i
    if i == 5 { break }
  }
  total
}
@inline(never)
fn tick(n: Int) -> Int { n + 1 }
fn clobber(first: Int, last: Int) -> Int {
  var i = 0
  for _ in first..last { i = tick(i) }
  i
}
fn main() io {
  let high = 9223372036854775807
  let low = -high - 1
  assert span(-3, 1) == 8 && span(1, -3) == 0
  assert span(low, high) == 13 && span(high, high) == 0
  assert span(high, low) == 0 && span(high - 2, high) == 1
  var steps = 0
  for _ in 18446744073709551615u64..0u64 { steps += 1 }
  for _ in 18446744073709551614u64..=18446744073709551615u64 { steps += 1 }
  assert steps == 2
  assert clobber(-4, 7) == 11
  var near_top = 0
  for _ in 18446744073709551612u64..18446744073709551615u64 { near_top += 1 }
  assert near_top == 3
  assert count(-9) == 0 && count(0) == 0
  assert count(1) == 3 && count(37) == 111
  assert exits(1) == 1
  assert exits(2) == 2
  assert exits(3) == 99
  var n = 5
  for _ in 0..n { n -= 1 }
  for _ in 0..=2 { n += 1 }
  for _ in 2..5 { n += 10 }
  for _ in 0u64..18446744073709551615u64 {
    n += 100
    break
  }
  assert n == 133
}
"""

    def inspect(exe, target):
        if target != "aarch64" or not os.path.isfile(LLVM_OBJDUMP) or not shutil.which("nm"):
            return
        symbol = find_symbol(exe, "7clobber_")
        body = disasm_symbol(exe, symbol) if symbol else ""
        check(re.search(r"\bsubs\s+(x\d+),\s*\1,\s*#(?:0x)?1\b", body) and "b.ne" in body,
              "AArch64 wildcard range keeps its countdown across calls", body)

    check_target_modes(compiler, td, "wildcard_range", src, "drop 1\ndrop 1\ndrop 2\ndrop 1\ndrop 2\n", inspect)


def test_short_circuit_drop_order(compiler, td):
    src = """module temporal
use std.io (println)
struct Stamp { id: Int }
impl Drop for Stamp { fn drop(inout self) io { println("drop {self.id}") } }
fn read_stamp(ref s: Stamp) -> Int { s.id }
fn marker(id: Int) io -> Bool { println("mark {id}")
  true }
fn condition() io {
  if read_stamp(Stamp(id: 1)) == 1 && marker(1) { println("then 1") }
  if read_stamp(Stamp(id: 2)) != 2 || marker(2) { println("then 2") }
  let complete = read_stamp(Stamp(id: 3)) != 3 || marker(3)
  assert complete
  if read_stamp(Stamp(id: 4)) == 4 || read_stamp(Stamp(id: 5)) == 5 { println("then 4") }
  if read_stamp(Stamp(id: 6)) != 6 && read_stamp(Stamp(id: 7)) == 7 { println("unexpected") }
  println("next")
}
fn stop() io fails String -> Bool { println("stop")
  fail "caught" }
fn interrupted() io fails String -> Unit {
  if read_stamp(Stamp(id: 8)) == 8 && stop()? { println("unexpected") }
}
fn main() io { condition()
  match interrupted() { .err(e) { println(e) } .ok(_) { println("unexpected") } }
}
"""
    expected = """mark 1
drop 1
then 1
mark 2
drop 2
then 2
mark 3
drop 3
drop 4
then 4
drop 6
next
stop
drop 8
caught"""
    _, _, err = build_and_compare(compiler, td, "short_circuit_drop", src, ["--release"], expected)
    check(err is None, "Short-circuit optimization preserves borrowed temporary destructor order on success and failure", err)

    compare = """module casecmp
use std.io (println)
use std.rt (store_u32, addr_of)
struct Stamp { p:RawPtr, id: U32 }
impl Drop for Stamp { fn drop(inout self) { unsafe {store_u32(self.p,0usize,1u32)} } }
fn value(ref stamp: Stamp) -> U32 { stamp.id }
fn main() io {
  var count = 0u32
  let p = unsafe {addr_of(count)}
  if value(Stamp(p:p,id: 0u32)) == count { println("same") } else { println("different") }
  println("count {count}")
}
"""
    _, _, err = build_and_compare(compiler, td, "compare_drop", compare, ["--release"], "same\ncount 1")
    check(err is None, "Fused comparisons read the right operand before a temporary finalizer can change it", err)


def test_hello_size_invariants(compiler, td):
    print("\n=== 1. Hello Binary Size & Zero-PT_INTERP Static PIE Invariants ===")
    hello_dir = os.path.join(ROOT, "examples", "hello")
    h64 = os.path.join(td, "hello_x64")
    r64 = run_cmd([compiler, "build", hello_dir, "--strip", "--no-cache", "-o", h64, "--human"])
    sz64 = os.path.getsize(h64) if r64.returncode == 0 and os.path.exists(h64) else -1
    ph64 = run_cmd([READELF, "-l", h64]).stdout if sz64 > 0 else ""
    eh64 = run_cmd([READELF, "-h", h64]).stdout if sz64 > 0 else ""
    run64 = run_cmd([h64]) if sz64 > 0 else None
    check(
        r64.returncode == 0
        and sz64 == 840
        and "DYN" in eh64
        and "INTERP" not in ph64
        and run64 is not None
        and run64.returncode == 0
        and "Hello" in run64.stdout,
        f"x86-64 examples/hello --strip == 840 B static PIE, 0 PT_INTERP (got {sz64} B)",
        f"rc={r64.returncode} sz={sz64} err={r64.stderr!r}",
    )

    ha64 = os.path.join(td, "hello_a64")
    ra64 = run_cmd([compiler, "build", hello_dir, "--target", "aarch64-linux", "--strip", "--no-cache", "-o", ha64, "--human"])
    sza64 = os.path.getsize(ha64) if ra64.returncode == 0 and os.path.exists(ha64) else -1
    pha64 = run_cmd([READELF, "-l", ha64]).stdout if sza64 > 0 else ""
    eha64 = run_cmd([READELF, "-h", ha64]).stdout if sza64 > 0 else ""
    ok_qemu = True
    if sza64 > 0 and os.path.exists(QEMU):
        rq = run_cmd([QEMU, ha64])
        ok_qemu = rq.returncode == 0 and "Hello" in rq.stdout
    check(
        ra64.returncode == 0
        and sza64 == 792
        and "DYN" in eha64
        and "AArch64" in eha64
        and "INTERP" not in pha64
        and ok_qemu,
        f"AArch64 examples/hello --strip == 792 B static PIE, 0 PT_INTERP (got {sza64} B)",
        f"rc={ra64.returncode} sz={sza64} err={ra64.stderr!r}",
    )


def test_linear_scan_regalloc(compiler, td):
    print("\n=== 2. Linear-Scan Register Allocator Stress (Spills, Reuse, Calls, Recursion, Drop, Effects, Backtraces, AArch64) ===")

    # 2a. High GPR & XMM register pressure + priority spills + disjoint interval reuse
    src_pressure = """module ra_pressure
use std.rt (heap_live_count, f64_to_int)

fn heavy_pressure(n: Int) -> Int {
  /* 16 simultaneous live ints + 12 simultaneous live floats -> forces priority spilling */
  var a0 = 1
  var a1 = 2
  var a2 = 3
  var a3 = 4
  var a4 = 5
  var a5 = 6
  var a6 = 7
  var a7 = 8
  var a8 = 9
  var a9 = 10
  var a10 = 11
  var a11 = 12
  var a12 = 13
  var a13 = 14
  var a14 = 15
  var a15 = 16

  var f0: F64 = 1.25
  var f1: F64 = 2.5
  var f2: F64 = 0.75
  var f3: F64 = 1.5
  var f4: F64 = 3.0
  var f5: F64 = 0.5
  var f6: F64 = 0.25
  var f7: F64 = 4.0
  var f8: F64 = 1.125
  var f9: F64 = 2.125
  var f10: F64 = 0.625
  var f11: F64 = 1.875

  /* Hot inner loop focusing on a0..a3 and f0..f5 while a4..a15 & f6..f11 stay live across it */
  var i = 0
  while i < n {
    a0 = a0 + i + 1
    a1 = a1 + (a0 & 15)
    a2 = a2 ^ (a1 + 3)
    a3 = a3 + (a2 & 7)
    f0 = f0 + f1 * 0.25 - f2 * 0.125
    f1 = f1 + f3 * 0.0625
    f2 = f2 + f4 * 0.03125
    f3 = f3 + f5 * 0.015625
    i += 1
  }

  /* Disjoint sequential loops to exercise register reuse across non-overlapping intervals */
  var r1 = 0
  for k in 0..200 {
    r1 = r1 + k * 3
  }
  var r2 = 0
  for k in 0..200 {
    r2 = r2 + k * 5
  }
  var rf1: F64 = 0.0
  for k in 0..100 {
    rf1 = rf1 + 0.5
  }
  var rf2: F64 = 0.0
  for k in 0..100 {
    rf2 = rf2 + 1.25
  }

  let isum = a0 + a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8 + a9 + a10 + a11 + a12 + a13 + a14 + a15 + r1 + r2
  let fsum = f0 + f1 + f2 + f3 + f4 + f5 + f6 + f7 + f8 + f9 + f10 + f11 + rf1 + rf2
  isum + f64_to_int(fsum * 16.0)
}

fn main() io {
  let ans = heavy_pressure(500)
  assert heap_live_count() == 0
  print("pressure:" + String.from_int(ans))
}
"""
    b_opt, out, err = build_and_compare(compiler, td, "ra_pressure", src_pressure)
    has_regs = False
    if b_opt and os.path.exists(OBJDUMP):
        # A depth-first layout puts the first call before the definition.
        # Inspect the actual function, regardless of the size of its caller.
        symbol = find_symbol(b_opt, "14heavy_pressure_")
        fn_dis = run_cmd([OBJDUMP, f"--disassemble={symbol}", b_opt]).stdout if symbol else ""
        has_regs = ("%rbx" in fn_dis or "%r12" in fn_dis) and ("%xmm8" in fn_dis or "%xmm9" in fn_dis)
    check(
        err is None and out.startswith("pressure:") and has_regs,
        f"Linear-scan high GPR/XMM pressure + spills + disjoint reuse (opt==no-opt, {out}, regs={has_regs})",
        err or f"has_regs={has_regs}",
    )

    # 2b. Nested calls & recursion with live Int/U64/F64/F32 across calls (tests XMM8..XMM15 call-save/restore!)
    src_calls = """module ra_calls
use std.rt (heap_live_count, f64_to_int, to_f64)

fn leaf_clobber(x: F64, y: F32, k: Int) -> F64 {
  /* Use many temps & floats inside callee so caller XMM8..XMM15 save/restore is stressed! */
  var a = x * 1.5 + 0.25
  var b = x * 0.75 - 0.5
  var c = a * b + 2.0
  var d = c * 0.5 + a
  var e = d - b * 0.25
  var f = e + c * 0.125
  var g = f * 0.5 + d * 0.25
  var h = g + e * 0.125
  var i = 0
  while i < 4 {
    a = a + 0.125
    b = b + 0.25
    c = c + 0.0625
    d = d + 0.03125
    e = e + 0.015625
    f = f + 0.5
    g = g + 0.25
    h = h + 0.125
    i += 1
  }
  a + b + c + d + e + f + g + h + to_f64(y) + to_f64(k) * 0.125
}

fn rec_accumulate(depth: Int, seed: F64) -> F64 {
  if depth <= 0 {
    return seed * 1.25
  }
  var acc0: F64 = seed + 1.0
  var acc1: F64 = seed * 0.5 + 2.0
  var acc2: F64 = seed * 0.25 + 3.0
  var acc3: F64 = seed * 0.125 + 4.0
  var acc4: F64 = seed + 5.0
  var acc5: F64 = seed + 6.0
  var sf: F32 = 1.5f32
  var ic: Int = depth * 7
  var i = 0
  while i < 5 {
    let sub = leaf_clobber(acc0 * 0.01, sf, ic + i)
    acc0 = acc0 + sub * 0.0625
    acc1 = acc1 + acc0 * 0.03125
    acc2 = acc2 + acc1 * 0.015625
    acc3 = acc3 + acc2 * 0.0078125
    acc4 = acc4 + 0.5
    acc5 = acc5 + 0.25
    sf = sf + 0.25f32
    ic = ic + i + 1
    i += 1
  }
  let child = rec_accumulate(depth - 1, acc0 * 0.25)
  acc0 + acc1 + acc2 + acc3 + acc4 + acc5 + child + to_f64(sf) + to_f64(ic)
}

fn main() io {
  let v = rec_accumulate(6, 3.5)
  assert heap_live_count() == 0
  print("calls:" + String.from_int(f64_to_int(v * 100.0)))
}
"""
    _, out, err = build_and_compare(compiler, td, "ra_calls", src_calls)
    check(
        err is None and out.startswith("calls:"),
        f"Live GPR + XMM8..XMM15 preserved across nested calls & recursion ({out}, 0 leaks)",
        err or "",
    )

    # 2c. Drop / with RAII + Box + Weak + closures + inout + algebraic effects with hot regalloc loops
    src_interact = """module ra_interact
use std.rt (heap_live_count, f64_to_int, to_f64)

effect Counter {
  fn get() -> Int
  fn add(delta: Int)
}

struct Guard {
  id: Int
  tag: String
}

impl Drop for Guard {
  fn drop(inout self) -> Unit {
    let _ = self.id
  }
}

fn bump_inout(inout x: Int, delta: Int) -> Unit {
  x = x + delta
}

fn run_effects(n: Int) -> Int {
  var state = 10
  handle {
    var acc = 0
    var facc: F64 = 1.0
    var i = 0
    while i < n {
      perform Counter.add(i + 1)
      let cur = perform Counter.get()
      acc = acc + cur
      facc = facc + 0.5
      i += 1
    }
    acc + f64_to_int(facc)
  } with Counter {
    fn get(resume) {
      resume(state)
    }
    fn add(d, resume) {
      state = state + d
      resume(())
    }
  }
}

fn work_all() -> Int {
  var total = 0
  var fsum: F64 = 0.0
  with Guard(id: 7, tag: "ra-" + "guard") as g {
    let bx = Box.new(42)
    var cnt = 0
    let scale = 3
    let cl = fn(x: Int) -> Int { x * scale + bx.get() }
    var i = 0
    while i < 40 {
      bump_inout(inout cnt, i)
      total = total + cl(i) + g.id
      fsum = fsum + to_f64(i) * 0.5
      i += 1
    }
    total = total + cnt + run_effects(15)
  }
  total + f64_to_int(fsum)
}

fn main() io {
  let ans = work_all()
  assert heap_live_count() == 0
  print("interact:" + String.from_int(ans))
}
"""
    _, out, err = build_and_compare(compiler, td, "ra_interact", src_interact)
    check(
        err is None and out.startswith("interact:"),
        f"Regalloc + Drop/with + Box + closures + inout + algebraic effects (opt==no-opt, {out}, 0 leaks)",
        err or "",
    )

    # 2d. PIE panic backtrace with heavy register pressure & SROA preserved
    src_bt = """module ra_bt
use std.rt (f64_to_int)

struct Pt {
  x: F64
  y: F64
}

fn frame_leaf(a: Int, b: Int, p: Pt) -> Int {
  var s = a + b
  var f = p.x + p.y
  var i = 0
  while i < 10 {
    s = s + i
    f = f + 1.0
    i += 1
  }
  assert s < 0
  s + f64_to_int(f)
}

fn frame_mid(n: Int) -> Int {
  var p = Pt(x: 1.5, y: 2.5)
  var acc = 0
  var i = 0
  while i < n {
    p.x = p.x + 0.5
    acc = acc + i
    i += 1
  }
  frame_leaf(acc, n, p)
}

fn frame_top(n: Int) -> Int {
  var x = n * 2
  var y = n * 3
  frame_mid(x + y)
}

fn main() io {
  let r = frame_top(4)
  print(String.from_int(r))
}
"""
    sf_bt = os.path.join(td, "ra_bt.swt")
    with open(sf_bt, "w") as f:
        f.write(src_bt)
    bt_ok = True
    bt_detail = ""
    for tag, extra in [("opt", []), ("strip", ["--strip"])]:
        ob = os.path.join(td, f"ra_bt_{tag}")
        br = run_cmd([compiler, "build", sf_bt, "--no-cache", "-o", ob, "--human"] + extra)
        if br.returncode != 0:
            bt_ok = False
            bt_detail = f"{tag} build failed: {br.stderr}"
            break
        rr = run_cmd([ob])
        if rr.returncode != 101 or "frame_leaf" not in rr.stderr or "frame_mid" not in rr.stderr or "frame_top" not in rr.stderr or "main" not in rr.stderr:
            bt_ok = False
            bt_detail = f"{tag} rc={rr.returncode} stderr={rr.stderr!r}"
            break
    check(
        bt_ok,
        "PIE rbp panic backtraces preserved across 4 regalloc+SROA frames (opt & --strip)",
        bt_detail,
    )

    # 2e. AArch64 linear-scan GPR (x19..x28) + FPR (d8..d15) under QEMU
    src_a64 = """module ra_a64
use std.rt (heap_live_count, f64_to_int, to_f64)

fn helper_a64(v: F64, k: Int) -> F64 {
  v * 1.25 + to_f64(k) * 0.5
}

fn a64_stress(n: Int) -> Int {
  var g0 = 1
  var g1 = 2
  var g2 = 3
  var g3 = 4
  var g4 = 5
  var g5 = 6
  var g6 = 7
  var g7 = 8
  var g8 = 9
  var g9 = 10
  var d0: F64 = 1.0
  var d1: F64 = 2.0
  var d2: F64 = 3.0
  var d3: F64 = 4.0
  var d4: F64 = 0.5
  var d5: F64 = 0.25
  var d6: F64 = 0.125
  var d7: F64 = 1.5
  var i = 0
  while i < n {
    let h = helper_a64(d0 * 0.125, g0 + i)
    g0 = g0 + i + 1
    g1 = g1 + (g0 & 7)
    g2 = g2 + (g1 & 3)
    g3 = g3 + 1
    g4 = g4 + 2
    g5 = g5 + 3
    g6 = g6 + 1
    g7 = g7 + 2
    g8 = g8 + 1
    g9 = g9 + 1
    d0 = d0 + h * 0.0625
    d1 = d1 + d4 * 0.25
    d2 = d2 + d5 * 0.25
    d3 = d3 + d6 * 0.25
    d4 = d4 + 0.125
    d5 = d5 + 0.0625
    d6 = d6 + 0.03125
    d7 = d7 + 0.5
    i += 1
  }
  let gs = g0 + g1 + g2 + g3 + g4 + g5 + g6 + g7 + g8 + g9
  let ds = d0 + d1 + d2 + d3 + d4 + d5 + d6 + d7
  gs + f64_to_int(ds * 8.0)
}

fn main() io {
  let ans = a64_stress(60)
  assert heap_live_count() == 0
  print("a64:" + String.from_int(ans))
}
"""
    sf_a64 = os.path.join(td, "ra_a64.swt")
    with open(sf_a64, "w") as f:
        f.write(src_a64)
    b_x64 = os.path.join(td, "ra_a64_x64")
    b_a64 = os.path.join(td, "ra_a64_arm")
    rx = run_cmd([compiler, "build", sf_a64, "--no-cache", "-o", b_x64, "--human"])
    ra = run_cmd([compiler, "build", sf_a64, "--target", "aarch64-linux", "--no-cache", "-o", b_a64, "--human"])
    a64_ok = False
    a64_detail = ""
    if rx.returncode == 0 and ra.returncode == 0 and os.path.exists(QEMU):
        ex = run_cmd([b_x64])
        ea = run_cmd([QEMU, b_a64])
        dis_a = run_cmd([LLVM_OBJDUMP, "-d", b_a64]).stdout if os.path.exists(LLVM_OBJDUMP) else ""
        has_a64_regs = ("x19" in dis_a and "x24" in dis_a and "d8" in dis_a)
        a64_ok = ex.returncode == 0 and ea.returncode == 0 and ex.stdout == ea.stdout and has_a64_regs
        a64_detail = f"x64={ex.stdout!r} a64={ea.stdout!r} rc={ea.returncode} regs={has_a64_regs}"
    else:
        a64_detail = f"rx={rx.returncode} ra={ra.returncode} err={ra.stderr!r}"
    check(
        a64_ok,
        "AArch64 linear-scan GPR (x19..x28) + FPR (d8..d15) across calls matches x86-64 under QEMU (0 leaks)",
        a64_detail,
    )


def test_sroa(compiler, td):
    print("\n=== 3. SROA (Scalar Replacement of Aggregates) Correctness & Aliasing ===")
    src_sroa = """module sroa_test
use std.rt (heap_live_count, f64_to_int, to_f64)

struct Vec3 {
  x: F64
  y: F64
  z: F64

  fn dot(self, o: Vec3) -> F64 {
    self.x * o.x + self.y * o.y + self.z * o.z
  }

  fn norm2(self) -> F64 {
    self.x * self.x + self.y * self.y + self.z * self.z
  }
}

struct Pair {
  hi: U64
  lo: U64

  fn eq(self, other: Pair) -> Bool {
    self.hi == other.hi && self.lo == other.lo
  }

  fn mix(self) -> U64 {
    self.hi ^ (self.lo >> 3u64)
  }
}

@derive(Eq, Hash, Json, Debug)
struct EscPt {
  a: Int
  b: Int
}

fn take_vec_val(v: Vec3) -> F64 {
  v.x * 2.0 + v.y * 3.0 + v.z * 5.0
}

fn make_vec(i: Int) -> Vec3 {
  let fi = to_f64(i)
  Vec3(x: fi + 1.0, y: fi * 0.5 + 2.0, z: fi * 0.25 + 3.0)
}

fn mutate_pt(inout p: EscPt, d: Int) -> Unit {
  p.a = p.a + d
  p.b = p.b - d
}

fn sroa_hot_loop(n: Int) -> Vec3 {
  var v = Vec3(x: 1.0, y: 2.0, z: 3.0)
  let q = Vec3(x: 0.5, y: -0.25, z: 0.125)
  var i = 0
  while i < n {
    /* Self-referential field swap! Must evaluate RHS before overwriting v fields */
    v = Vec3(x: v.y + q.x, y: v.z + q.y, z: v.x + q.z)
    v.x = v.x + 0.0625
    i += 1
  }
  v
}

fn test_multi_live_method_receivers() -> U64 {
  /* Regression test: multiple SROA structs alive simultaneously accessed ONLY via value methods */
  var acc: U64 = 0u64
  var i: U64 = 1u64
  while i <= 32u64 {
    let u = Pair(hi: i * 0x10001u64, lo: i * 0x20003u64 + 7u64)
    let m1 = u.mix()
    let p = Pair(hi: i * 0x10001u64, lo: i * 0x20003u64 + 7u64)
    assert u.eq(p)
    let r = Pair(hi: i * 9u64, lo: i * 11u64)
    assert !u.eq(r)
    assert u.eq(p)
    acc = acc + m1 + r.mix()
    i += 1u64
  }
  acc
}

fn clobber_fn(x: U64) -> U64 {
  var t = x * 3u64 + 1u64
  var i = 0
  while i < 4 {
    t = t ^ (t << 1u64)
    i += 1
  }
  t
}

fn test_ctor_dying_local_and_call() -> U64 {
  /* Regression test: dying local `lstart` read across multiple ctor fields + call in 2nd ctor arg! */
  var acc: U64 = 0u64
  var pos: U64 = 0u64
  while pos < 100u64 {
    let lstart = pos
    pos = pos + 5u64
    let seg = Pair(hi: lstart + 1000u64, lo: pos - lstart)
    let seg2 = Pair(hi: seg.hi + 1u64, lo: clobber_fn(seg.lo))
    assert seg.lo == 5u64
    acc = acc + seg.hi + seg2.hi + seg2.lo
  }
  acc
}

fn run_sroa() io -> Unit {
  let v = sroa_hot_loop(120)
  let tv = take_vec_val(v)
  let w = make_vec(10)
  let dn = v.dot(w) + v.norm2()

  let macc = test_multi_live_method_receivers() + test_ctor_dying_local_and_call()

  /* Escaping / inout / @derive structs must NOT be mis-promoted */
  var e1 = EscPt(a: 10, b: 20)
  let e2 = EscPt(a: 15, b: 15)
  mutate_pt(inout e1, 5)
  assert e1 == e2
  let s = "{e1}"
  var mp: Map[EscPt, Int] = Map.empty()
  mp.set(e1, 777)
  let got = mp.get(e2).unwrap_or(0)
  assert got == 777 && s.len() > 0usize

  print("sroa:" + String.from_int(f64_to_int(tv * 16.0)) + ":" + String.from_int(f64_to_int(dn)) + ":" + String.from_u64(macc) + ":" + String.from_int(got))
}

fn main() io {
  run_sroa()
  assert heap_live_count() == 0
}
"""
    _, out, err = build_and_compare(compiler, td, "sroa_test", src_sroa)
    check(
        err is None and out.startswith("sroa:"),
        f"SROA (self-swap, pass/return by value, multi-live method receivers, escaping/@derive/inout safety, {out}, 0 leaks)",
        err or "",
    )


def test_repeated_reduction(compiler, td):
    """Pure reductions run once after the entry guard. Stateful calls remain in the loop."""
    source = """module repeated_call
use std.rt (heap_alloc_count, to_int)

var visits: Int = 0
struct Pair {
  x: F64
  y: F64
  fn weight -> F64 { self.x * self.x + self.y }
}

@inline(never)
fn sum(ref xs: List[Int], start: Int) -> Int {
  var v = start
  for i in 0usize..xs.len() { v += xs[i] }
  v
}
@inline(never)
fn weighted(ref pts: List[Pair]) -> F64 {
  var value = 0.0
  for i in 0usize..pts.len() { value += pts[i].weight() }
  value
}
@inline(never)
fn update(ref xs: List[Int]) -> Int {
  var v = 0
  for i in 0usize..xs.len() { v += xs[i] }
  visits += 1
  v + visits
}
fn step() -> USize {
  visits += 1
  1usize
}
@inline(never)
fn stepped(ref xs: List[Int]) -> Int {
  var v = 0
  for i in 0usize..xs.len() by step() { v += xs[i] }
  v
}
@inline(never)
fn allocate(ref xs: List[Int]) -> Int {
  var copy = List[Int]()
  for i in 0usize..xs.len() { copy.push(xs[i]) }
  copy[0]
}
fn bound(inout n: Int) -> Int {
  n += 1
  3
}
@inline(never)
fn positive(ref xs: [I32; 3]) -> Int {
  var v = 0
  var i = 0usize
  while i < 3usize {
    if xs[i] > 0i32 { v += to_int(xs[i]) }
    i += 1usize
  }
  v
}
@inline(never)
fn first(ref xs: List[Int]) -> Int {
  var v = 0
  for _ in 0..1 { v += xs[0] }
  v
}

fn exercise(ref xs: List[Int], ref pts: List[Pair], start: Int, end: Int) {
  var v = 0
  var n = 0
  for _ in 1..=bound(inout n) { v += sum(xs, start) }
  assert n == 1 && v == 21
  var y = 0.0
  for _ in 0..3 { y += weighted(pts) }
  assert y == 19.5
  let empty = List[Int]()
  for _ in end..start { v += first(empty) }
  assert v == 21

  for _ in 0..3 { v += sum(xs, v) }
  assert v == 210
  let values = [1i32, -7i32, 3i32]
  var z = 0
  for _ in 0usize..4usize { z -= positive(values) }
  assert z == -16
  var w = 0
  for i in 0..3 { w += sum(xs, i) }
  assert w == 21
  for _ in 0..3 { w += update(xs) }
  assert visits == 3 && w == 45
  let before = heap_alloc_count()
  for _ in 0..3 { w += allocate(xs) }
  assert w == 51 && heap_alloc_count() == before + 3u64
  for _ in 0..3 { w += stepped(xs) }
  assert visits == 6 && w == 69
  for _ in 0..3 { w += stepped(empty) }
  assert visits == 9 && w == 69
}

fn main() {
  exercise(List.from([2, 4]), List.from([Pair(x: 2.0, y: 2.5)]), 1, 3)
}
"""
    check_target_modes(compiler, td, "repeated_call", source, release_flags=("--strip",))

    # Make the empty list access reachable. Both builds must identify the
    # first failing call and its original loop source location.
    src = os.path.join(td, "repeated_trap.swt")
    with open(src, "w") as out:
        out.write(source.replace("end..start", "start..end"))
    traces = []
    for mode, count in [("--no-opt", 0), ("--release", 4)]:
        exe = os.path.join(td, "repeated_trap")
        build = run_cmd([compiler, "build", src, "--no-cache", mode, "--strip",
                         "--verify-codegen", "--opt-notes", "-o", exe])
        assert build.returncode == 0, build.stderr
        check(build.stderr.count("invariant reduction") == count,
              f"Repeated call decisions [{mode}]", build.stderr)
        run = run_cmd([exe])
        assert run.returncode != 0, f"missing bounds trap [{mode}]"
        traces.append(run.stderr)
    check(traces[0] == traces[1] and "in first" in traces[1],
          "Repeated call preserves bounds trap location", repr(traces))


def test_licm(compiler, td):
    print("\n=== 4. LICM (Loop-Invariant Code Motion) Soundness & Side-Effect Preservation ===")
    src_licm = """module licm_test
use std.rt (heap_live_count, f64_to_int, to_f64)

struct Params {
  a: F64
  b: F64
  c: F64
}

struct Rec {
  k: Int
  v: Int
}

fn make_rec(i: Int) -> Rec {
  Rec(k: i * 3 + 1, v: i * 7 + 2)
}

fn bump_params(inout p: Params) -> Unit {
  p.a = p.a + 1.0
}

fn test_zero_trip_no_trap(n: Int, d: Int, bad_idx: USize, ref xs: List[Int]) -> Int {
  /* 0-trip loops MUST NOT hoist trapping division or OOB indexing! */
  var acc = 42
  var i = 0
  while i < n {
    acc = acc + (100 / d) + xs[bad_idx]
    i += 1
  }
  acc
}

var GLOBAL_I: USize = 1usize
fn global_steps() -> Int {
  var seen = 0
  while GLOBAL_I < 5usize {
    seen += 1
    if seen > 5 { break }
    GLOBAL_I += 1usize
  }
  seen
}
fn borrowed_steps(inout cursor: USize, stop: USize) -> Int {
  var seen = 0
  while cursor < stop {
    seen += 1
    cursor += 1usize
  }
  seen
}
fn indexed_steps(ref xs: List[USize], inout i: USize) -> USize {
  var sum = 0usize
  while i < xs.len() {
    sum += xs[i]
    i += 1usize
  }
  sum
}
var LOOP_BOUND: USize = 2usize
fn shorten_bound() { LOOP_BOUND = 1usize }
fn read_mutable_bound(ref xs: List[USize]) -> USize {
  var sum = 0usize
  var i = 0usize
  while i < LOOP_BOUND {
    sum += xs[i]
    shorten_bound()
    i += 1usize
  }
  sum
}
fn test_induction_storage() {
  var i = 1usize
  assert borrowed_steps(inout i, 5usize) == 4 && i == 5usize
  assert global_steps() == 4 && GLOBAL_I == 5usize
  var xs: List[USize] = List.empty()
  xs.push(4usize)
  xs.push(5usize)
  assert read_mutable_bound(ref xs) == 4usize
  i = 0usize
  assert indexed_steps(ref xs, inout i) == 9usize && i == 2usize
}

fn test_invar_hoist(ref xs: List[F64], p: Params) -> F64 {
  var acc: F64 = 0.0
  var i: USize = 0usize
  while i < xs.len() {
    let k = p.a * p.b + p.c
    acc = acc + xs[i] * k
    i += 1usize
  }
  acc
}

fn test_loop_local_not_hoisted(n: Int) -> Int {
  /* Loop-local struct binding MUST NOT be hoisted before declaration! */
  var sum = 0
  var i = 0
  while i < n {
    let r = make_rec(i)
    sum = sum + r.k * 2 + r.v
    i += 1
  }
  sum
}

fn test_mutated_not_hoisted(n: Int) -> F64 {
  var p = Params(a: 1.0, b: 2.0, c: 3.0)
  var acc: F64 = 0.0
  var i = 0
  while i < n {
    acc = acc + p.a * p.b + p.c
    bump_params(inout p)
    i += 1
  }
  acc
}

struct BoxParams {
  a: F64
  b: F64
  s: F32
  k: Int
}

fn read_box_ref(ref rb: Box[BoxParams]) -> F64 {
  rb.a + rb.b * 2.0 + to_f64(rb.s)
}

fn test_box_float_fields() -> F64 {
  /* Regression test: Box[Struct] F64/F32 direct + folded addsd/mulsd field reads + aliased Box.set in loop! */
  let bx = Box.new(BoxParams(a: 5.0, b: 6.0, s: 1.5f32, k: 1))
  let bx2 = bx
  var box_sum: F64 = 0.0
  var j = 0
  while j < 4 {
    let direct_a = bx.a
    let direct_s = to_f64(bx.s)
    box_sum = box_sum + (direct_a + bx.b) + (bx.a * bx.b) * 0.25 + direct_s + read_box_ref(ref bx)
    bx2.set(BoxParams(a: bx2.a + 10.0, b: bx2.b + 1.0, s: bx2.s + 0.5f32, k: bx2.k + 1))
    j += 1
  }
  box_sum
}

fn run_licm() io -> Unit {
  var is = List[Int]()
  is.push(10)
  is.push(20)
  /* n=0, d=0, bad_idx=999 must NOT trap! */
  let z = test_zero_trip_no_trap(0, 0, 999usize, ref is)
  assert z == 42

  var fs = List[F64]()
  var i = 0
  while i < 100 {
    fs.push(to_f64(i) * 0.25)
    i += 1
  }
  test_induction_storage()
  let h = test_invar_hoist(ref fs, Params(a: 2.0, b: 3.5, c: 1.25))
  let ll = test_loop_local_not_hoisted(50)
  let mut_v = test_mutated_not_hoisted(25)
  let box_v = test_box_float_fields()

  print("licm:" + String.from_int(z) + ":" + String.from_int(f64_to_int(h * 16.0)) + ":" + String.from_int(ll) + ":" + String.from_int(f64_to_int(mut_v * 4.0)) + ":" + String.from_int(f64_to_int(box_v * 16.0)))
}

fn main() io {
  run_licm()
  assert heap_live_count() == 0
}
"""
    _, out, err = build_and_compare(compiler, td, "licm_test", src_licm)
    check(
        err is None and out.startswith("licm:"),
        f"LICM (pure hoist, 0-trip div0/OOB trap safety, loop-local non-hoist, mutated non-hoist, {out}, 0 leaks)",
        err or "",
    )


def test_simd_vectorization(compiler, td):
    print("\n=== 5. Broader AVX2/FMA SIMD Vectorization (Vec2/Vec3/Vec4, 4x SAXPY, Strided Fill) ===")
    src_simd = """module simd_wide
use std.rt (heap_live_count, f64_to_int, to_f64)

struct Vec2 {
  x: F64
  y: F64
  fn dot(self, o: Vec2) -> F64 { self.x * o.x + self.y * o.y }
  fn norm2(self) -> F64 { self.x * self.x + self.y * self.y }
}

struct Vec3 {
  x: F64
  y: F64
  z: F64
  fn dot(self, o: Vec3) -> F64 { self.x * o.x + self.y * o.y + self.z * o.z }
  fn norm2(self) -> F64 { self.x * self.x + self.y * self.y + self.z * self.z }
}

struct Vec4 {
  x: F64
  y: F64
  z: F64
  w: F64
  fn dot(self, o: Vec4) -> F64 { self.x * o.x + self.y * o.y + self.z * o.z + self.w * o.w }
}

fn vec3_dot_norm2_direct(ref pts: List[Vec3], q: Vec3) -> F64 {
  var acc: F64 = 0.0
  var i: USize = 0usize
  while i < pts.len() {
    acc += pts[i].dot(q) + pts[i].norm2()
    i += 1usize
  }
  acc
}

fn vec3_dot_norm2_local(ref pts: List[Vec3], q: Vec3) -> F64 {
  var acc: F64 = 0.0
  var i: USize = 0usize
  while i < pts.len() {
    let p = pts[i]
    acc += p.dot(q) + p.norm2()
    i += 1usize
  }
  acc
}

fn vec3_dot2(ref a: List[Vec3], ref b: List[Vec3]) -> F64 {
  var acc: F64 = 0.0
  var i: USize = 0usize
  while i < a.len() {
    acc += a[i].dot(b[i])
    i += 1usize
  }
  acc
}

fn vec2_reduce(ref pts: List[Vec2], q: Vec2) -> F64 {
  var acc: F64 = 0.0
  var i: USize = 0usize
  while i < pts.len() {
    acc += pts[i].dot(q) + pts[i].norm2()
    i += 1usize
  }
  acc
}

fn vec4_reduce(ref pts: List[Vec4], q: Vec4) -> F64 {
  var acc: F64 = 0.0
  var i: USize = 0usize
  while i < pts.len() {
    acc += pts[i].dot(q)
    i += 1usize
  }
  acc
}

fn saxpy_4x(a: F64, ref x: List[F64], inout y: List[F64]) -> Unit {
  var i: USize = 0usize
  while i < x.len() {
    y[i] = a * x[i] + y[i]
    i += 1usize
  }
}

fn strided_sieve_count(limit: USize) -> Int {
  var flags = List[U8]()
  var k: USize = 0usize
  while k <= limit {
    flags.push(1u8)
    k += 1usize
  }
  var p: USize = 2usize
  while p * p <= limit {
    if flags[p] == 1u8 {
      var j = p * p
      while j <= limit {
        flags[j] = 0u8
        j += p
      }
    }
    p += 1usize
  }
  var cnt = 0
  var i: USize = 2usize
  while i <= limit {
    if flags[i] == 1u8 {
      cnt += 1
    }
    i += 1usize
  }
  cnt
}

fn run_for_len(n: Int) -> Int {
  var v2 = List[Vec2]()
  var v3a = List[Vec3]()
  var v3b = List[Vec3]()
  var v4 = List[Vec4]()
  var fx = List[F64]()
  var fy = List[F64]()
  var i = 0
  while i < n {
    /* Exact binary fractions so FMA and non-FMA produce identical integers after scaling! */
    let a = to_f64((i % 7) - 3) * 0.25
    let b = to_f64((i % 5) - 2) * 0.5
    let c = to_f64((i % 3) - 1) * 0.25
    let d = to_f64(i % 4) * 0.25
    v2.push(Vec2(x: a, y: b))
    v3a.push(Vec3(x: a, y: b, z: c))
    v3b.push(Vec3(x: b, y: c, z: a))
    v4.push(Vec4(x: a, y: b, z: c, w: d))
    fx.push(a)
    fy.push(b)
    i += 1
  }
  let q3 = Vec3(x: 0.5, y: -0.25, z: 0.75)
  let r3 = vec3_dot_norm2_direct(ref v3a, q3)
  let r3l = vec3_dot_norm2_local(ref v3a, q3)
  assert f64_to_int(r3 * 64.0) == f64_to_int(r3l * 64.0)
  let r3d = vec3_dot2(ref v3a, ref v3b)
  let r2 = vec2_reduce(ref v2, Vec2(x: 0.25, y: 0.5))
  let r4 = vec4_reduce(ref v4, Vec4(x: 0.5, y: 0.25, z: -0.5, w: 0.25))
  saxpy_4x(1.5, ref fx, inout fy)
  var sy: F64 = 0.0
  var j: USize = 0usize
  while j < fy.len() {
    sy += fy[j]
    j += 1usize
  }
  f64_to_int((r3 + r3l + r3d + r2 + r4 + sy) * 64.0)
}

fn main() io {
  let lens = [0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 100]
  var total = 0
  var i: USize = 0usize
  while i < 19usize {
    total = total + run_for_len(lens[i])
    i += 1usize
  }
  let p100 = strided_sieve_count(100usize)
  let p1000 = strided_sieve_count(1000usize)
  assert p100 == 25 && p1000 == 168
  assert heap_live_count() == 0
  print("simd:" + String.from_int(total) + ":" + String.from_int(p100) + ":" + String.from_int(p1000))
}
"""
    b_opt, out, err = build_and_compare(compiler, td, "simd_wide", src_simd)
    has_avx2 = False
    if b_opt and os.path.exists(OBJDUMP):
        dis = run_cmd([OBJDUMP, "-d", b_opt]).stdout
        has_avx2 = ("vfmadd231pd" in dis or "vmulpd" in dis) and "vaddpd" in dis
    check(
        err is None and out.startswith("simd:") and has_avx2,
        f"AVX2/FMA Vec2/Vec3/Vec4 reductions + 4x SAXPY + strided sieve across 19 boundary sizes ({out}, avx2={has_avx2}, 0 leaks)",
        err or f"has_avx2={has_avx2}",
    )


def test_simd_str_eq(compiler, td):
    print("\n=== 6. Exhaustive SIMD _SW_str_eq (Lengths 0..130, Every Single-Byte Diff Offset, Large & Misaligned) ===")
    src_streq = """module streq_exhaustive
use std.rt (heap_live_count, heap_alloc, store_u8, str_from_parts, to_u8)

fn make_pat_str(len: USize, diff_pos: USize, has_diff: Bool) -> String {
  unsafe {
    let p = heap_alloc(len + 1usize)
    var i: USize = 0usize
    while i < len {
      var b = to_u8(((i * 37usize + 13usize) % 90usize) + 33usize)
      if has_diff && i == diff_pos {
        b = b ^ 1u8
      }
      store_u8(p, i, b)
      i += 1usize
    }
    store_u8(p, len, 0u8)
    str_from_parts(p, len)
  }
}

fn check_length_exhaustive(len: USize) -> Unit {
  let a = make_pat_str(len, 0usize, false)
  let b = make_pat_str(len, 0usize, false)
  assert a == b
  assert !(a != b)
  var pos: USize = 0usize
  while pos < len {
    let c = make_pat_str(len, pos, true)
    assert !(a == c)
    assert a != c
    assert !(c == a)
    assert c != a
    pos += 1usize
  }
}

fn check_large(len: USize) -> Unit {
  let a = make_pat_str(len, 0usize, false)
  let b = make_pat_str(len, 0usize, false)
  assert a == b
  assert !(a != b)
  let probes = [0usize, 1usize, 7usize, 15usize, 16usize, 31usize, 32usize, 63usize, 64usize, 127usize, 128usize, 255usize, 256usize, len / 2usize, len - 2usize, len - 1usize]
  var k: USize = 0usize
  while k < 16usize {
    let pos = probes[k]
    if pos < len {
      let c = make_pat_str(len, pos, true)
      assert !(a == c)
      assert a != c
    }
    k += 1usize
  }
}

fn check_misaligned(off_a: USize, off_b: USize, len: USize) -> Unit {
  /* Build strings with different leading padding, then slice so ptr_a % 64 != ptr_b % 64 */
  let tot_a = off_a + len + 7usize
  let tot_b = off_b + len + 7usize
  let pa = unsafe {
    let p = heap_alloc(tot_a + 1usize)
    var i: USize = 0usize
    while i < tot_a {
      store_u8(p, i, 65u8)
      i += 1usize
    }
    i = 0usize
    while i < len {
      store_u8(p, off_a + i, to_u8(((i * 29usize + 5usize) % 90usize) + 33usize))
      i += 1usize
    }
    store_u8(p, tot_a, 0u8)
    str_from_parts(p, tot_a)
  }
  let pb = unsafe {
    let p = heap_alloc(tot_b + 1usize)
    var i: USize = 0usize
    while i < tot_b {
      store_u8(p, i, 90u8)
      i += 1usize
    }
    i = 0usize
    while i < len {
      store_u8(p, off_b + i, to_u8(((i * 29usize + 5usize) % 90usize) + 33usize))
      i += 1usize
    }
    store_u8(p, tot_b, 0u8)
    str_from_parts(p, tot_b)
  }
  let sa = pa.slice(off_a, off_a + len)
  let sb = pb.slice(off_b, off_b + len)
  assert sa == sb
  assert !(sa != sb)

  /* Single-byte diff at start, mid, and end of misaligned slices */
  let diffs = [0usize, len / 2usize, len - 1usize]
  var d: USize = 0usize
  while d < 3usize {
    let dp = diffs[d]
    let pc = unsafe {
      let p = heap_alloc(tot_b + 1usize)
      var i: USize = 0usize
      while i < tot_b {
        store_u8(p, i, 90u8)
        i += 1usize
      }
      i = 0usize
      while i < len {
        var b = to_u8(((i * 29usize + 5usize) % 90usize) + 33usize)
        if i == dp {
          b = b ^ 2u8
        }
        store_u8(p, off_b + i, b)
        i += 1usize
      }
      store_u8(p, tot_b, 0u8)
      str_from_parts(p, tot_b)
    }
    let sc = pc.slice(off_b, off_b + len)
    assert !(sa == sc)
    assert sa != sc
    d += 1usize
  }
}

fn run_all() -> Int {
  /* 1. Every single length 0..130, every single offset 0..len-1 */
  var l: USize = 0usize
  while l <= 130usize {
    check_length_exhaustive(l)
    l += 1usize
  }

  /* 2. Large boundary lengths around 128/256/384/512/1024 */
  let bigs = [131usize, 191usize, 192usize, 193usize, 255usize, 256usize, 257usize, 383usize, 384usize, 385usize, 511usize, 512usize, 513usize, 1023usize, 1024usize, 1025usize]
  var bi: USize = 0usize
  while bi < 16usize {
    check_large(bigs[bi])
    bi += 1usize
  }

  /* 3. Misaligned slice pairs across lengths 1..520 */
  let mlens = [1usize, 3usize, 7usize, 8usize, 15usize, 16usize, 31usize, 32usize, 63usize, 64usize, 127usize, 128usize, 255usize, 256usize, 300usize, 520usize]
  var mi: USize = 0usize
  while mi < 16usize {
    let ml = mlens[mi]
    check_misaligned(0usize, 1usize, ml)
    check_misaligned(1usize, 3usize, ml)
    check_misaligned(3usize, 15usize, ml)
    check_misaligned(15usize, 31usize, ml)
    check_misaligned(31usize, 63usize, ml)
    mi += 1usize
  }

  /* 4. Unequal lengths */
  assert !("abc" == "abcd")
  assert !("" == "a")
  assert "" == ""
  131
}

fn main() io {
  let c = run_all()
  assert heap_live_count() == 0
  print("streq-ok:" + String.from_int(c))
}
"""
    _, out, err = build_and_compare(compiler, td, "streq_exhaustive", src_streq, expect_stdout="streq-ok:131")
    check(
        err is None and out == "streq-ok:131",
        "SIMD _SW_str_eq exhaustive (every len 0..130 + every diff offset + large 131..1025 + 80 misaligned pairs, 0 leaks)",
        err or repr(out),
    )


def test_incremental_cas_cache(compiler, td):
    print("\n=== 7. CAS-Backed BLAKE3-256 Incremental Compilation Cache (--incremental) ===")
    inc_dir = os.path.join(td, "inc_single")
    os.makedirs(inc_dir, exist_ok=True)
    src_p = os.path.join(inc_dir, "app.swt")
    out_p = os.path.join(inc_dir, "app.bin")
    env_trace = dict(os.environ, SWEAT_CACHE_TRACE="1")

    base_src = """module app
struct Calc {
  k: Int
  fn compute(self, x: Int) -> Int {
    self.k * x + 7
  }
}
fn main() io {
  let c = Calc(k: 6)
  print("inc:" + String.from_int(c.compute(10)))
}
"""
    with open(src_p, "w") as f:
        f.write(base_src)

    def cache_hits(source, output, edits=None):
        """Time five warm builds. Every invocation must hit the expected tier."""
        directory = os.path.dirname(source)
        command = [compiler, "build", source, "-o", output, "--incremental"]
        tier = "ast " if edits else ""
        trace = re.compile(rf"^sweat: cache hit {tier}[0-9a-f]{{32}}$", re.MULTILINE)
        elapsed, failures = [], []
        for i in range(1, 6):
            if edits:
                with open(source, "w") as f:
                    f.write(edits(i))
            start = time.perf_counter()
            result = run_cmd(command, env=env_trace, cwd=directory)
            elapsed.append((time.perf_counter() - start) * 1000.0)
            if result.returncode or not trace.search(result.stderr):
                failures.append((i, result.returncode, result.stderr))
        return statistics.median(elapsed), failures

    # 7a. Cold build -> warm unchanged Tier-1 hit in < 5 ms
    rc_cold = run_cmd([compiler, "build", src_p, "-o", out_p, "--incremental"], env=env_trace, cwd=inc_dir)
    cold_bytes = open(out_p, "rb").read() if rc_cold.returncode == 0 else b""
    cold_run = run_cmd([out_p]).stdout.strip() if rc_cold.returncode == 0 else ""
    t1_med, t1_failures = cache_hits(src_p, out_p)
    warm_bytes = open(out_p, "rb").read() if os.path.exists(out_p) else b""
    check(
        rc_cold.returncode == 0
        and cold_run == "inc:67"
        and not t1_failures
        and warm_bytes == cold_bytes
        and t1_med < 5.0,
        f"Tier-1 unchanged --incremental cache hit in {t1_med:.2f} ms (< 5 ms), byte-identical artifact",
        f"cold_rc={rc_cold.returncode} med={t1_med:.2f}ms failures={t1_failures!r}",
    )

    # 7b. Relocate source lines once, then vary comments and indentation in place.
    def format_edit(k):
        return f"""/* Formatting + comment iteration {k} */
module app

// Inline struct method comment {k}
struct Calc {{
    k: Int

    fn compute(self, x: Int) -> Int {{
        self.k * x + 7 /* trailing comment */
    }}
}}

fn main() io {{
    let c = Calc(k: 6)
    print("inc:" + String.from_int(c.compute(10)))
}}
"""

    with open(src_p, "w") as f:
        f.write(format_edit(0))
    moved = run_cmd([compiler, "build", src_p, "-o", out_p, "--incremental"], env=env_trace, cwd=inc_dir)
    check(moved.returncode == 0 and "cache hit" not in moved.stderr,
          "Moving method bodies to new lines refreshes trap and debug information", moved.stderr)
    t2_med, t2_failures = cache_hits(src_p, out_p, format_edit)
    t2_run = run_cmd([out_p]).stdout.strip()
    check(
        t2_run == "inc:67"
        and not t2_failures
        and t2_med < 5.0,
        f"Tier-2 comment/formatting-only edit hits canonical AST BLAKE3 cache in {t2_med:.2f} ms (< 5 ms)",
        f"med={t2_med:.2f}ms failures={t2_failures!r} run={t2_run!r}",
    )

    # 7c. Semantic edit inside inline struct method invalidates cache cleanly
    with open(src_p, "w") as f:
        f.write(base_src.replace("+ 7", "+ 9"))
    r_edit = run_cmd([compiler, "build", src_p, "-o", out_p, "--incremental"], env=env_trace, cwd=inc_dir)
    edit_run = run_cmd([out_p]).stdout.strip() if r_edit.returncode == 0 else ""
    check(
        r_edit.returncode == 0 and "cache hit" not in r_edit.stderr and edit_run == "inc:69",
        "Semantic edit (including inline struct method) soundly invalidates cache (inc:67 -> inc:69)",
        f"rc={r_edit.returncode} stderr={r_edit.stderr!r} run={edit_run!r}",
    )

    # 7d. Transitive dependency invalidation (app -> mid -> leaf)
    ws = os.path.join(td, "inc_ws")
    leaf_dir = os.path.join(ws, "leaf")
    mid_dir = os.path.join(ws, "mid")
    app_dir = os.path.join(ws, "app")
    for d in (leaf_dir, mid_dir, app_dir):
        os.makedirs(os.path.join(d, "src"), exist_ok=True)
    with open(os.path.join(leaf_dir, "sweat.json"), "w") as f:
        f.write('{"name":"leaf","version":"0.1.0","src":"src","dependencies":{}}\n')
    with open(os.path.join(mid_dir, "sweat.json"), "w") as f:
        f.write('{"name":"mid","version":"0.1.0","src":"src","dependencies":{"leaf":{"path":"../leaf"}}}\n')
    with open(os.path.join(app_dir, "sweat.json"), "w") as f:
        f.write('{"name":"app","version":"0.1.0","src":"src","dependencies":{"mid":{"path":"../mid"}}}\n')
    leaf_src = os.path.join(leaf_dir, "src", "lib.swt")
    with open(leaf_src, "w") as f:
        f.write("module leaf\npub fn base_val() -> Int {\n  100\n}\n")
    with open(os.path.join(mid_dir, "src", "lib.swt"), "w") as f:
        f.write("module mid\nuse leaf (base_val)\npub fn mid_val() -> Int {\n  base_val() + 23\n}\n")
    with open(os.path.join(app_dir, "src", "main.swt"), "w") as f:
        f.write('module app.main\nuse mid (mid_val)\nfn main() io {\n  print("trans:" + String.from_int(mid_val()))\n}\n')
    ws_out = os.path.join(ws, "app_bin")
    r_w1 = run_cmd([compiler, "build", app_dir, "-o", ws_out, "--incremental"], env=env_trace)
    o_w1 = run_cmd([ws_out]).stdout.strip() if r_w1.returncode == 0 else ""
    # Warm hit
    r_w2 = run_cmd([compiler, "build", app_dir, "-o", ws_out, "--incremental"], env=env_trace)
    # Comment-only edit in transitive leaf at the same source lines -> AST hit.
    with open(leaf_src, "w") as f:
        f.write("/* leaf comment */ module leaf\npub fn base_val() -> Int {\n    100\n}\n")
    r_w3 = run_cmd([compiler, "build", app_dir, "-o", ws_out, "--incremental"], env=env_trace)
    # Semantic edit in transitive leaf -> MUST invalidate!
    with open(leaf_src, "w") as f:
        f.write("module leaf\npub fn base_val() -> Int {\n  200\n}\n")
    r_w4 = run_cmd([compiler, "build", app_dir, "-o", ws_out, "--incremental"], env=env_trace)
    o_w4 = run_cmd([ws_out]).stdout.strip() if r_w4.returncode == 0 else ""
    check(
        r_w1.returncode == 0
        and o_w1 == "trans:123"
        and "sweat: cache hit " in r_w2.stderr
        and "sweat: cache hit ast " in r_w3.stderr
        and r_w4.returncode == 0
        and "cache hit" not in r_w4.stderr
        and o_w4 == "trans:223",
        "Transitive dep (app -> mid -> leaf): warm hit, leaf comment AST hit, leaf edit invalidates (123 -> 223)",
        f"w1={o_w1!r} w2={r_w2.stderr!r} w3={r_w3.stderr!r} w4={r_w4.stderr!r} o4={o_w4!r}",
    )

    # 7e. Flag invalidation (--no-opt, --strip, --target aarch64-linux)
    out_noopt = os.path.join(inc_dir, "app_noopt")
    out_strip = os.path.join(inc_dir, "app_strip")
    out_a64 = os.path.join(inc_dir, "app_a64")
    rf1 = run_cmd([compiler, "build", src_p, "-o", out_noopt, "--incremental", "--no-opt"], env=env_trace, cwd=inc_dir)
    rf2 = run_cmd([compiler, "build", src_p, "-o", out_strip, "--incremental", "--strip"], env=env_trace, cwd=inc_dir)
    rf3 = run_cmd([compiler, "build", src_p, "-o", out_a64, "--incremental", "--target", "aarch64-linux"], env=env_trace, cwd=inc_dir)
    rf3_warm = run_cmd([compiler, "build", src_p, "-o", out_a64, "--incremental", "--target", "aarch64-linux"], env=env_trace, cwd=inc_dir)
    eh_a64 = run_cmd([READELF, "-h", out_a64]).stdout if rf3.returncode == 0 else ""
    check(
        rf1.returncode == 0 and "cache hit" not in rf1.stderr
        and rf2.returncode == 0 and "cache hit" not in rf2.stderr
        and rf3.returncode == 0 and "cache hit" not in rf3.stderr
        and "AArch64" in eh_a64
        and "sweat: cache hit " in rf3_warm.stderr,
        "Flag invalidation (--no-opt, --strip, --target aarch64-linux) misses cleanly & caches per target",
        f"f1={rf1.stderr!r} f2={rf2.stderr!r} f3={rf3.stderr!r} warm={rf3_warm.stderr!r}",
    )

    # 7f. Corrupted cached .bin fails BLAKE3-256 digest verification and cleanly rebuilds
    objs = glob.glob(os.path.join(inc_dir, ".sweat", "cache", "obj", "*.bin"))
    corrupt_ok = False
    corrupt_detail = ""
    if objs:
        for op in objs:
            data = bytearray(open(op, "rb").read())
            if data:
                data[0] ^= 0xFF
                with open(op, "wb") as f:
                    f.write(data)
        rc_fix = run_cmd([compiler, "build", src_p, "-o", out_p, "--incremental"], env=env_trace, cwd=inc_dir)
        run_fix = run_cmd([out_p]).stdout.strip() if rc_fix.returncode == 0 else ""
        rc_rehit = run_cmd([compiler, "build", src_p, "-o", out_p, "--incremental"], env=env_trace, cwd=inc_dir)
        corrupt_ok = (
            rc_fix.returncode == 0
            and "cache hit" not in rc_fix.stderr
            and run_fix == "inc:69"
            and "sweat: cache hit " in rc_rehit.stderr
        )
        corrupt_detail = f"fix_err={rc_fix.stderr!r} run={run_fix!r} rehit={rc_rehit.stderr!r}"
    else:
        corrupt_detail = "no cached .bin files found"
    check(
        corrupt_ok,
        "BLAKE3-256 artifact integrity rejects corrupted .sweat/cache/obj/*.bin and cleanly rebuilds",
        corrupt_detail,
    )

    # 7g. Macro-bearing file, shifted lines, same-line edits and trailing-token invalidation.
    mac_dir = os.path.join(td, "inc_macro")
    os.makedirs(mac_dir, exist_ok=True)
    mac_src_p = os.path.join(mac_dir, "mac_app.swt")
    mac_out_p = os.path.join(mac_dir, "mac_app.bin")
    mac_base = """module mac_app

macro poly16(x) {
  (($x * 2 + 1) * 3 + 5) * 2 + 7
}

macro unused_long(x) {
  (($x + 1) + ($x + 2)) + (($x + 3) + 19)
}

macro literal_fields(x) {
  ($x == 18446744073709551615u64 && r"\\n" == "\\\\n" && '水' == '水')
}

fn main() io {
  assert literal_fields!(U64.max)
  let v = poly16!(4)
  print("mac:" + String.from_int(v))
}
"""
    with open(mac_src_p, "w") as f:
        f.write(mac_base)
    rm_cold = run_cmd([compiler, "build", mac_src_p, "-o", mac_out_p, "--incremental"], env=env_trace, cwd=mac_dir)
    rm_out1 = run_cmd([mac_out_p]).stdout.strip() if rm_cold.returncode == 0 else ""

    # Shift line numbers, then change the comment without moving the code again.
    mac_comment = "/* line 1 comment */\n/* line 2 comment */\n\n" + mac_base.replace("  (($x", "    (($x")
    with open(mac_src_p, "w") as f:
        f.write(mac_comment)
    moved = run_cmd([compiler, "build", mac_src_p, "-o", mac_out_p, "--incremental"], env=env_trace, cwd=mac_dir)
    check(moved.returncode == 0 and "cache hit" not in moved.stderr,
          "Moved macro expansion refreshes source locations", moved.stderr)
    def macro_edit(k):
        return mac_comment.replace("line 1", f"first {k}").replace("    (($x", "  (($x")

    rm_ast_ms, rm_failures = cache_hits(mac_src_p, mac_out_p, macro_edit)
    rm_out2 = run_cmd([mac_out_p]).stdout.strip() if not rm_failures else ""

    # Mutate the final trailing token (+ 19 -> + 23) of the UNUSED 18+ token macro -> inc_canon_macros MUST miss!
    with open(mac_src_p, "w") as f:
        f.write(mac_base.replace("+ 19)", "+ 23)"))
    rm_unused_miss = run_cmd([compiler, "build", mac_src_p, "-o", mac_out_p, "--incremental"], env=env_trace, cwd=mac_dir)

    # Mutate the final trailing token (+ 7 -> + 11) of the used 16+ token macro -> MUST miss & produce new value!
    with open(mac_src_p, "w") as f:
        f.write(mac_base.replace("+ 7", "+ 11"))
    rm_used_miss = run_cmd([compiler, "build", mac_src_p, "-o", mac_out_p, "--incremental"], env=env_trace, cwd=mac_dir)
    rm_out3 = run_cmd([mac_out_p]).stdout.strip() if rm_used_miss.returncode == 0 else ""
    check(
        rm_cold.returncode == 0
        and rm_out1 == "mac:71"
        and not rm_failures
        and rm_ast_ms < 5.0
        and rm_out2 == "mac:71"
        and rm_unused_miss.returncode == 0
        and "cache hit" not in rm_unused_miss.stderr
        and rm_used_miss.returncode == 0
        and "cache hit" not in rm_used_miss.stderr
        and rm_out3 == "mac:75",
        f"Macro Tier-2 AST comment/indentation hit (median {rm_ast_ms:.2f} ms, limit 5 ms) + trailing-token invalidation (mac:71 -> mac:75)",
        f"cold={rm_cold.returncode}/{rm_out1!r} failures={rm_failures!r}/{rm_ast_ms:.2f}ms unused={rm_unused_miss.stderr!r} used={rm_used_miss.stderr!r}/{rm_out3!r}",
    )


def test_hot_loop_zero_spill_and_traps(compiler, td):
    print("\n=== 8. Hot-Loop Zero-Spill Codegen, Immediate ALU/Shifts, COW Image, & Trap Preservation ===")
    src_parity = """module hot_loop_parity
use std.io (println)
use std.rt (
  heap_alloc, heap_free, heap_live_count,
  load_u8, load_u32, load_u64, store_u8, store_u32, store_u64,
  to_i32, to_int, to_u8, to_u16, to_u32, to_u64, to_usize,
  wrapping_add, wrapping_sub, wrapping_mul
)
use std.image (Image, rgba, png_encode, png_decode)

fn fill_u32_loop(n: USize) -> U64 {
  var acc: U64 = 0u64
  var i: USize = 0usize
  while i < n {
    acc = acc + to_u64(i)
    i += 1usize
  }
  acc
}

fn loop_32_and_shifts() -> U64 {
  var u: U32 = 17u32
  var s: I32 = -1000i32
  var i: U32 = 0u32
  var acc: U64 = 0u64
  while i < 500u32 {
    u += 7u32
    u -= 2u32
    s += 3i32
    s -= 1i32
    let sh_u = ((u << 3u32) ^ (u >> 2u32)) & 0x7fffffu32
    let sh_s = (s >> 2i32) ^ (s << 1i32)
    let sh_0 = (u << 0u32) + (u >> 0u32)
    let w = wrapping_add(wrapping_mul(sh_u, 13u32), wrapping_sub(to_u32(sh_s & 255i32), 5u32))
    acc += to_u64(w ^ (sh_0 | 0x5au32))
    i += 1u32
  }
  /* Narrow signed/unsigned shifts */
  let s8: I8 = -64i8
  let u8v: U8 = to_u8(200u32)
  let s16: I16 = -1234i16
  let u16v: U16 = to_u16(50000u32)
  let nchk = to_int(s8 >> 2i8) + to_int(u8v >> 3u8) + to_int(s16 >> 4i16) + to_int(u16v >> 5u16) + to_int(u8v << 2u8) + to_int(u16v << 3u16)
  acc + to_u64(nchk + 100000)
}

fn raw_mem_zero_spill() -> U64 {
  unsafe {
    let p = heap_alloc(256usize)
    var i: USize = 0usize
    while i < 32usize {
      let off = i * 8usize
      store_u64(p, off, to_u64(i * 17usize + 3usize))
      i += 1usize
    }
    store_u32(p, 12usize, 0x12345678u32)
    store_u8(p, 5usize, 0xabu8)
    var sum: U64 = 0u64
    i = 0usize
    while i < 32usize {
      sum += load_u64(p, i * 8usize)
      i += 1usize
    }
    sum += to_u64(load_u32(p, 12usize)) + to_u64(load_u8(p, 5usize))
    heap_free(p)
    sum
  }
}

fn check_image_cow_and_png() fails String -> U64 {
  var orig = Image.new_rgba(32u32, 24u32, rgba(10u8, 20u8, 30u8, 255u8))
  var copy_img = orig
  copy_img.fill_rect(2u32, 2u32, 10u32, 10u32, rgba(200u8, 100u8, 50u8, 255u8))
  copy_img.fill_rect_alpha(4i32, 4i32, 20i32, 14i32, rgba(80u8, 160u8, 240u8, 137u8))
  /* Original must stay untouched (COW sound) */
  assert orig.get_pixel(5u32, 5u32) == rgba(10u8, 20u8, 30u8, 255u8)
  assert copy_img.get_pixel(5u32, 5u32) != rgba(10u8, 20u8, 30u8, 255u8)
  let png = png_encode(copy_img)?
  let dec = png_decode(png)?
  assert dec.width == 32u32 && dec.height == 24u32
  assert dec.pixels.len() == copy_img.pixels.len()
  var acc: U64 = 0u64
  var k: USize = 0usize
  while k < dec.pixels.len() {
    assert dec.pixels[k] == copy_img.pixels[k]
    acc += to_u64(dec.pixels[k])
    k += 1usize
  }
  acc
}

fn check_short_circuit_and_8param_leaf(
  a0: U64, a1: U64, a2: U64, a3: U64, a4: U64, a5: U64, a6: U64, a7: U64
) -> U64 {
  var acc: U64 = a0 + a1 + a2 + a3 + a4 + a5 + a6 + a7
  var i: U64 = 0u64
  while i < 50u64 {
    if (i & 1u64) == 0u64 && i < 40u64 && (a4 + i) != 0u64 {
      acc += a5 + a6 + a7
    } else if i == 41u64 || i == 43u64 {
      acc += a3 + a4
    }
    i += 1u64
  }
  acc
}

/* Callee defined AFTER caller to verify inliner resets local stack_offs cleanly */
fn call_before_def(x: Int) -> Int {
  let a = inline_with_local(x)
  let b = inline_with_local(x + 1)
  a + b
}

fn inline_with_local(v: Int) -> Int {
  let tmp = v * 3 + 7
  let tmp2 = tmp - 2
  tmp2
}

fn main() io -> Unit {
  let a = fill_u32_loop(10000usize)
  let b = loop_32_and_shifts()
  let c = raw_mem_zero_spill()
  let d = match check_image_cow_and_png() {
    .ok(v) { v }
    .err(_) { 0u64 }
  }
  let e = check_short_circuit_and_8param_leaf(1u64, 2u64, 3u64, 4u64, 5u64, 6u64, 7u64, 8u64)
  let f = to_u64(call_before_def(10) + inline_with_local(20))
  println("hl:{a}:{b}:{c}:{d}:{e}:{f}")
  assert heap_live_count() == 0u64
}
"""
    src_p = os.path.join(td, "hot_loop_parity.swt")
    out_opt = os.path.join(td, "hot_loop_opt")
    out_no = os.path.join(td, "hot_loop_noopt")
    with open(src_p, "w") as f:
        f.write(src_parity)
    b1 = run_cmd([compiler, "build", src_p, "--release", "-o", out_opt])
    b2 = run_cmd([compiler, "build", src_p, "--no-opt", "-o", out_no])
    r1 = run_cmd([out_opt]) if b1.returncode == 0 else None
    r2 = run_cmd([out_no]) if b2.returncode == 0 else None
    o1 = r1.stdout.strip() if r1 and r1.returncode == 0 else ""
    o2 = r2.stdout.strip() if r2 and r2.returncode == 0 else ""
    check(
        b1.returncode == 0 and b2.returncode == 0 and r1.returncode == 0 and r2.returncode == 0
        and o1 == o2 and o1.startswith("hl:49995000:"),
        f"Hot-loop zero-spill, 32-bit/shift imm, raw mem, COW image & PNG roundtrip (--release == --no-opt: {o1}, 0 leaks)",
        f"b1={b1.returncode}/{b1.stderr} b2={b2.returncode}/{b2.stderr} o1={o1!r} o2={o2!r}",
    )

    # Verify fill_u32_loop loop body has zero stack spills via objdump
    objdump_bin = shutil.which("llvm-objdump") or shutil.which("objdump")
    if objdump_bin and b1.returncode == 0:
        dd = run_cmd([objdump_bin, "-d", out_opt]).stdout
        fn_body = []
        in_fn = False
        for line in dd.splitlines():
            if "fill_u32_loop" in line and line.endswith(":"):
                in_fn = True
                continue
            if in_fn:
                if line.endswith(":") and not line.startswith(" "):
                    break
                fn_body.append(line)
        # Extract instructions strictly inside the inner loop (handles both rotated
        # guarded do-while loops with a conditional back-edge and unrotated jmp loops).
        fn_addr_lines = [(int(m.group(1), 16), l) for l in fn_body if (m := re.match(r"^\s*([0-9a-f]+):", l))]
        loop_lines = []
        for addr, l in fn_addr_lines:
            jm = re.search(r"\tj[a-z]+\s+(?:0x)?([0-9a-f]+)", l)
            if jm:
                tgt = int(jm.group(1), 16)
                if tgt <= addr:
                    loop_lines = [ln for a, ln in fn_addr_lines if tgt <= a <= addr]
                    break
        has_rbp_spill = any("(%rbp)" in l for l in loop_lines)
        check(
            len(loop_lines) > 0 and len(loop_lines) <= 9 and not has_rbp_spill,
            f"fill_u32_loop inner loop has 0 stack spills and {len(loop_lines)} instructions",
            f"loop_lines={loop_lines}",
        )

    # Adversarial trap preservation checks (must all trap with rc=101 under --release)
    trap_cases = [
        ("strided_u8_overflow", """@inline(never)
fn fill(inout data: List[U8], n: U8, step: U8) -> U8 {
  var i = 0u8
  while i < n {
    data[i] = 0u8
    i += step
  }
  i
}
fn main() {
  var data = List.filled(255usize, 1u8)
  let _ = fill(inout data, 249u8, 128u8)
}
"""),
        ("u64_imm_add_ovf", "fn f(x: U64) -> U64 { x + 1u64 }\nfn main() -> Unit { let _ = f(18446744073709551615u64) }\n"),
        ("i64_imm_sub_ovf", "fn f(x: Int) -> Int { x - 1 }\nfn main() -> Unit { let _ = f(-9223372036854775807 - 1) }\n"),
        ("u32_imm_add_ovf", "fn f(x: U32) -> U32 { x + 1u32 }\nfn main() -> Unit { let _ = f(4294967295u32) }\n"),
        ("i32_imm_sub_ovf", "fn f(x: I32) -> I32 { x - 1i32 }\nfn main() -> Unit { let _ = f(-2147483647i32 - 1i32) }\n"),
        ("u32_gpr_add_assign_ovf", "fn f(n: U32) -> U32 { var x = n\n x += 1u32\n x }\nfn main() -> Unit { let _ = f(4294967295u32) }\n"),
        ("i32_gpr_sub_assign_ovf", "fn f(n: I32) -> I32 { var x = n\n x -= 1i32\n x }\nfn main() -> Unit { let _ = f(-2147483647i32 - 1i32) }\n"),
        ("u64_imm_shl_trap", "fn f(x: U64) -> U64 { x << 64u64 }\nfn main() -> Unit { let _ = f(1u64) }\n"),
        ("u32_imm_shr_trap", "fn f(x: U32) -> U32 { x >> 32u32 }\nfn main() -> Unit { let _ = f(1u32) }\n"),
    ]
    traps_ok = True
    trap_err = ""
    for name, body in trap_cases:
        tp = os.path.join(td, f"trap_{name}.swt")
        to = os.path.join(td, f"trap_{name}")
        with open(tp, "w") as f:
            f.write(f"module {name}\n{body}")
        bc = run_cmd([compiler, "build", tp, "--release", "-o", to])
        if bc.returncode != 0:
            traps_ok = False
            trap_err = f"{name} build failed: {bc.stderr}"
            break
        rc = run_cmd([to])
        if rc.returncode != 101:
            traps_ok = False
            trap_err = f"{name} expected rc=101, got {rc.returncode}"
            break
    check(
        traps_ok,
        f"All {len(trap_cases)} narrow stride, immediate ALU, 32-bit +=/-=, and shift-count traps preserved (rc=101)",
        trap_err,
    )


def test_codegen_jtbl_rot_div_bce_and_clmul(compiler, td):
    print("\n=== 9. Immediate Rotates, Signed Pow2 Div/Rem, 32-bit BCE, Match Jump Tables & PCLMULQDQ ===")
    src = r'''module jtbl_opt_test
use std.rt (rotl, rotr, wrapping_add, wrapping_mul, heap_live_count, to_u64, to_u8, to_int)
use std.pqc (aes256_gcm_encrypt, aes256_gcm_decrypt, chacha20poly1305_encrypt, chacha20poly1305_decrypt)

@inline(never)
fn rot_mix(a: U32, b: U64) -> U64 {
  let r1 = rotl(a, 13u32)
  let r2 = rotr(a, 7u32)
  let r3 = rotl(b, 19u64)
  let r4 = rotr(b, 23u64)
  to_u64(wrapping_add(r1, r2)) ^ r3 ^ r4
}

@inline(never)
fn div_rem_pow2(x: Int, y: I32) -> Int {
  let d1 = x / 8
  let r1 = x % 8
  let d2 = x / 2
  let r2 = x % 2
  let d3 = to_int(y / 4i32)
  let r3 = to_int(y % 4i32)
  d1 * 1000 + r1 * 100 + d2 * 10 + r2 + d3 * 7 + r3
}

@inline(never)
fn match_dense(k: Int) -> Int {
  match k {
    -2 { 101 }
    -1 { 102 }
    0 { 103 }
    1 | 2 { 104 }
    3 { 105 }
    5 { 107 }
    6 { 108 }
    7 { 109 }
    _ { 999 }
  }
}

@inline(never)
fn match_dense_jtbl(k: Int, x: Int) -> Int {
  match k {
    -2 { x + 101 }
    -1 { x * 2 + 102 }
    0 { x + 103 }
    1 | 2 { x - 104 }
    3 { x + 105 }
    5 { x * 3 + 107 }
    6 { x + 108 }
    7 { x - 109 }
    _ { x + 999 }
  }
}

@inline(never)
fn sum_u32_bce(ref xs: List[U32]) -> U64 {
  var acc: U64 = 0u64
  var i: USize = 0usize
  while i < xs.len() {
    acc = wrapping_add(acc, to_u64(xs[i]))
    i += 1usize
  }
  acc
}

fn run_all() io -> Unit {
  let rm = rot_mix(0x12345678u32, 0xfedcba9876543210u64)
  // Exact negative & boundary signed division/remainder
  let dr_pos = div_rem_pow2(29, 15i32)
  let dr_neg = div_rem_pow2(-29, -15i32)
  let dr_min = (-9223372036854775807 - 1) / 2
  let dr_min_r = (-9223372036854775807 - 1) % 4
  assert dr_min == -4611686018427387904
  assert dr_min_r == 0
  assert (-7 / 2) == -3
  assert (-7 % 2) == -1
  assert (-7 / 4) == -1
  assert (-7 % 4) == -3
  assert (-1 / 8) == 0
  assert (-1 % 8) == -1

  // Dense match columns LUT + indirect jump table including holes, OR arms, negative keys, and extreme out-of-range
  var msum: Int = 0
  var k: Int = -5
  while k <= 10 {
    msum += match_dense(k)
    msum += match_dense_jtbl(k, k + 7)
    k += 1
  }
  assert match_dense(-9223372036854775807 - 1) == 999
  assert match_dense(9223372036854775807) == 999
  assert match_dense(4) == 999
  assert match_dense_jtbl(4, 10) == 1009

  // 32-bit BCE load/store
  var uxs: List[U32] = List.empty()
  var i: U32 = 0u32
  while i < 64u32 {
    (inout uxs).push(i * 3u32 + 1u32)
    i += 1u32
  }
  var j: USize = 0usize
  while j < uxs.len() {
    uxs[j] = uxs[j] + 2u32
    j += 1usize
  }
  let usum = sum_u32_bce(uxs)

  // AES-256-GCM (AES-NI + PCLMULQDQ GHASH) + ChaCha20-Poly1305 multi-block roundtrip
  var key: Bytes = Bytes.empty()
  var ki: USize = 0usize
  while ki < 32usize { (inout key).push(to_u8(ki * 7usize + 3usize)); ki += 1usize }
  var nonce: Bytes = Bytes.empty()
  var ni: USize = 0usize
  while ni < 12usize { (inout nonce).push(to_u8(ni * 11usize + 5usize)); ni += 1usize }
  var aad: Bytes = "sweat-aad-header-v1".as_bytes()
  var pt: Bytes = Bytes.empty()
  var pi: USize = 0usize
  while pi < 4099usize { (inout pt).push(to_u8((pi * 13usize + 17usize) & 255usize)); pi += 1usize }

  let gct = aes256_gcm_encrypt(key, nonce, aad, pt)
  let gpt_opt = aes256_gcm_decrypt(key, nonce, aad, gct)
  match gpt_opt {
    .some(dec) { assert dec.len() == pt.len() && dec[0usize] == pt[0usize] && dec[4098usize] == pt[4098usize] }
    .none { assert false }
  }
  let cct = chacha20poly1305_encrypt(key, nonce, aad, pt)
  let cpt_opt = chacha20poly1305_decrypt(key, nonce, aad, cct)
  match cpt_opt {
    .some(dec) { assert dec.len() == pt.len() && dec[0usize] == pt[0usize] && dec[4098usize] == pt[4098usize] }
    .none { assert false }
  }
  let res = "b12:" + String.from_u64(rm) + ":" + String.from_int(dr_pos) + ":" + String.from_int(dr_neg) + ":" + String.from_int(msum) + ":" + String.from_u64(usum)
  print(res)
}

fn main() io {
  run_all()
  let live = unsafe { heap_live_count() }
  assert live == 0
}
'''
    _, out, err = build_and_compare(compiler, td, "jtbl_rot_clmul", src)
    check(
        err is None and out.startswith("b12:"),
        f"Immediate rot/div/rem, 32-bit BCE, dense match jump table & PCLMULQDQ AES-GCM (--release == --no-opt: {out}, 0 leaks)",
        err or repr(out),
    )

    # Disassembly proof: rot_mix uses immediate rol/ror, match_dense uses indirect jump table, _SW_ghash_clmul uses pclmulqdq
    bin_opt = os.path.join(td, "jtbl_rot_clmul_opt")
    if err is None and os.path.exists(bin_opt):
        dis = run_cmd(["objdump", "-d", bin_opt]).stdout
        def extract_fn(sym):
            lines = []
            inside = False
            for ln in dis.splitlines():
                if f"<{sym}>:" in ln:
                    inside = True
                    continue
                if inside:
                    if ln.endswith(":") and not ln.startswith(" "):
                        break
                    lines.append(ln)
            return "\n".join(lines)

        rot_asm = extract_fn("7rot_mix_")
        if not rot_asm:
            for ln in dis.splitlines():
                if "rot_mix" in ln and ln.endswith(":"):
                    rot_asm = extract_fn(ln.split("<")[1].split(">")[0])
                    break
        match_asm = ""
        jtbl_asm = ""
        for ln in dis.splitlines():
            if "match_dense_jtbl" in ln and ln.endswith(":"):
                jtbl_asm = extract_fn(ln.split("<")[1].split(">")[0])
            elif "match_dense" in ln and ln.endswith(":"):
                match_asm = extract_fn(ln.split("<")[1].split(">")[0])
        has_imm_rot = ("$0xd," in rot_asm or "$0x7," in rot_asm) and ("rol" in rot_asm and "ror" in rot_asm)
        has_col_lut = "(%rip)" in match_asm and ",8)" in match_asm and "jmp" not in match_asm.split("(%rip)")[1].split("mov")[0]
        has_jtbl = "jmp" in jtbl_asm and "*%" in jtbl_asm
        has_pclmul = "pclmul" in dis
        check(
            has_imm_rot and has_col_lut and has_jtbl and has_pclmul,
            "objdump proof: immediate rol/ror, dense match columns LUT, RIP jump table (jmp *%reg), and hardware pclmulqdq emitted",
            f"imm_rot={has_imm_rot} col_lut={has_col_lut} jtbl={has_jtbl} pclmul={has_pclmul}",
        )

    # imul imm32 signed overflow trap check
    tp = os.path.join(td, "trap_imul_imm.swt")
    to = os.path.join(td, "trap_imul_imm")
    with open(tp, "w") as f:
        f.write("module trap_imul\nfn f(x: Int) -> Int { x * 7 }\nfn main() -> Unit { let _ = f(2000000000000000000) }\n")
    bc = run_cmd([compiler, "build", tp, "--release", "-o", to])
    rc = run_cmd([to]).returncode if bc.returncode == 0 else -1
    check(bc.returncode == 0 and rc == 101, "Signed imul imm32 overflow trap preserved under --release (rc=101)", f"bc={bc.returncode} rc={rc}")

    # AArch64 QEMU parity for Batch 1B fast paths + scalar fallback GHASH/AES-GCM
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64") or "/usr/bin/qemu-aarch64"
    if err is None and os.path.exists(qemu):
        src_p = os.path.join(td, "jtbl_rot_clmul.swt")
        a64_bin = os.path.join(td, "jtbl_rot_clmul_a64")
        ba = run_cmd([compiler, "build", src_p, "--target", "aarch64-linux", "--release", "-o", a64_bin])
        if ba.returncode == 0:
            ra = run_cmd([qemu, a64_bin])
            check(
                ra.returncode == 0 and ra.stdout.strip() == out,
                "AArch64 QEMU parity matches x86-64 bit-for-bit on Batch 1B fast paths + AES-256-GCM/ChaCha20 (0 leaks)",
                f"rc={ra.returncode} got={ra.stdout!r} want={out!r} err={ra.stderr!r}",
            )
        else:
            check(False, "AArch64 QEMU build for Batch 1B/2 parity", ba.stderr)


def test_shared_buffer_indices(compiler, td):
    """The final indexed store must reuse the original index after a CoW detach."""
    src = """module shared_indices
use std.rt (zeroed_bytes, to_u8, heap_live_count)

fn set_word(inout dst: Bytes, offset: USize, word: USize) {
  dst[offset] = to_u8(word / 256usize)
  dst[offset + 1usize] = to_u8(word % 256usize)
}

fn set_nested(inout rows: List[Bytes], row: USize, col: USize, byte: U8) {
  rows[row][col] = byte
}

fn exercise() {
  let source = zeroed_bytes(19usize)
  var dst = source
  dst[11usize] = 1u8
  assert source[11usize] == 0u8 && dst[11usize] == 1u8
  dst = source
  set_word(inout dst, 7usize, 0x1234usize)
  assert dst[7usize] == 18u8 && dst[8usize] == 52u8
  set_word(inout dst, 17usize, 0xabcdusize)
  assert dst[17usize] == 171u8 && dst[18usize] == 205u8
  var rows: List[Bytes] = List.empty()
  rows.push(source)
  rows.push(dst)
  let saved = rows
  set_nested(inout rows, 1usize, 7usize, 88u8)
  assert rows[1usize][7usize] == 88u8 && rows[0usize][7usize] == 0u8
  assert saved[1usize][7usize] == 18u8 && dst[7usize] == 18u8
  for i in 0usize..source.len() { assert source[i] == 0u8 }
}

fn main() {
  exercise()
  assert heap_live_count() == 0
}
"""
    for flags, tag in ((None, "default"), (["--release"], "release")):
        _, _, err = build_and_compare(compiler, td, f"cow_index_{tag}", src, extra_opt=flags)
        check(err is None, f"shared Bytes and nested List indexed stores retain dynamic offsets ({tag})", err or "")


def test_loop_detach_order(compiler, td):
    """The first store, including its RHS, determines when a shared list splits."""
    check_target_modes(compiler, td, "loop_detach", """module loop_detach
use std.rt (heap_live_count, to_int)

@inline(never)
fn rhs() -> Int {
  let b = Box.new(7)
  let base = List.from([b])
  var a = base
  for i in 0usize..1usize {
    a[i] = Box.new(to_int(a[0].strong_count()))
  }
  a[0].get() + to_int(b.strong_count())
}

@inline(never)
fn observed(n: USize) {
  let base = List.from([1, 2, 3])
  var a = base
  let before = heap_live_count()
  var seen = 0u64
  for i in 0usize..n {
    seen = heap_live_count() - before
    a[i] = 9
  }
  assert seen == 0u64 && base[0] == 1
  if n > 0usize { assert a[0] == 9 }

  a = base
  var i = 0usize
  while i < n {
    seen = heap_live_count() - before
    a[i] = 8
    i += 1usize
  }
  assert seen == 0u64 && base[0] == 1
  if n > 0usize { assert a[0] == 8 }
}

struct Guard { id: Int }
impl Drop for Guard { fn drop(inout self) {} }
@inline(never)
fn skip(early: Bool) -> U64 {
  let b = Box.new(7)
  let base = List.from([b])
  var a = base
  for i in 0usize..2usize {
    with Guard(id: 1) as g {
      if early { return b.strong_count() }
      if g.id == 1 { continue }
    }
    a[i] = b
  }
  b.strong_count()
}

fn main() {
  assert rhs() == 4
  observed(0usize)
  observed(1usize)
  assert skip(true) == 2u64 && skip(false) == 2u64
  assert heap_live_count() == 0u64
}
""")


def test_adjacent_list_stores(compiler, td):
    """A second store must recheck ownership if its index or RHS can share the list."""
    check_target_modes(compiler, td, "list_stores", """module list_stores
use std.rt (heap_live_count)

@inline(never)
fn save(ref src: List[Int], inout dst: List[Int]) -> Int {
  dst = src
  2
}

@inline(never)
fn adjacent(i: USize) {
  let original = List.from([1, 2, 3, 4])
  var a = original
  var saved = original
  a[i] = a[i] + 10
  a[i + 1] = -(-a[i]) + 1
  a[i + 2] = a[i + 1] + 1
  assert original[0] == 1 && original[1] == 2 && original[2] == 3
  a[i] = 21
  a[i + 1] = save(a, inout saved)
  assert saved[0] == 21 && saved[1] == 12 && saved[2] == 13
  assert a[1] == 2
  a[i] = 31
  a[save(a, inout saved)] = 33
  assert a[2] == 33 && saved[0] == 31 && saved[2] == 13
}

// The writer falls outside the first four (list, offset) pairs. The
// following iteration must see the new value through earlier offsets.
@inline(never)
fn offsets(n: USize, b: USize, c: USize, d: USize, e: USize) {
  let original = List.from([1, 2, 3, 4, 5, 6, 7, 8])
  var a = original
  for i in 0usize..n {
    a[e + i] = a[i] + a[b + i] + a[c + i] + a[d + i]
  }
  assert original[4] == 5 && original[7] == 8
  assert a[4] == 10 && a[5] == 19 && a[6] == 36 && a[7] == 69
}

fn main() {
  adjacent(0usize)
  offsets(4usize, 1usize, 2usize, 3usize, 4usize)
  assert heap_live_count() == 0u64
}
""")


def test_drop_after_scalar_definition(compiler, td):
    """An implicit release directly after a scalar definition can free the old list."""
    src = """module drop_after_scalar
use std.rt (heap_live_count, zeroed_bytes)

struct State {
  active: U32
  offered: U32
  fallback: U32
  names: List[String]
  saved: List[String]
  data: Bytes
  replacement: Bytes
}

impl State {
  fn restore(inout self) -> U32 {
    let old = self.active
    self.active = 0u32
    self.offered = self.fallback
    self.names = self.saved
    if old == self.offered { return 0u32 }
    old
  }

  fn replace(inout self) -> U32 {
    let first = self.active
    let second = self.fallback
    self.active = 0u32
    self.offered = self.fallback
    self.data = self.replacement
    if first == second { return 0u32 }
    first + second
  }
}

fn exercise() {
  var state = State(active:51u32, offered:51u32, fallback:50u32, names:List.empty(), saved:List.empty(),
                    data:zeroed_bytes(65536usize), replacement:zeroed_bytes(3usize))
  state.names.push("temporary")
  state.saved.push("kept")
  assert state.restore() == 51u32
  assert state.offered == 50u32 && state.names[0usize] == "kept"
  state.active = 23u32
  assert state.replace() == 73u32
  assert state.data.len() == 3usize
  state.active = 23u32
  state.fallback = 23u32
  assert state.replace() == 0u32
}

fn main() {
  exercise()
  assert heap_live_count() == 0
}
"""
    for flags, tag in ((None, "default"), (["--release"], "release")):
        _, _, err = build_and_compare(compiler, td, f"drop_live_{tag}", src, extra_opt=flags)
        check(err is None, f"scalar locals survive implicit List and Bytes field drops ({tag})", err or "")


def test_integer_match(compiler, td):
    """An immutable scalar can stay in a register across the match and calls."""
    def inspect(exe, target):
        if target != "x86_64" or not shutil.which("objdump"):
            return
        from test_stack_depth import x64_instructions
        ops = x64_instructions(exe, "8selected")
        check(any(op[0] == "bt" for op in ops) and not any("(%rbp)" in op[1] for op in ops if len(op) > 1),
              "Bitmask match and subsequent uses share a register", str(ops))

    check_target_modes(compiler, td, "integer_match", """module integer_match
@inline(never)
fn compute(x: Int) -> Int { x * 3 + 1 }
@inline(never)
fn selected(x: Int) -> Int {
  let k = x + 3
  let hit = match k {
    1 | 3 | 7 | 8 | 10 | 70 { true }
    _ { false }
  }
  if hit { return compute(k) - k }
  compute(k) + k
}
@inline(never)
fn guarded(x: Int) -> Int {
  let key = x - 1
  let result = match key {
    1 | 2 if compute(key) > 4 { compute(key) }
    v if compute(v) == 4 { v + 4 }
    _ { 0 }
  }
  key + result
}
@inline(never)
fn narrow(x: I32) -> I32 {
  let key = x - 1i32
  let y = match key { 0 { 11i32 } 1 { 12i32 } v { v } }
  key + y
}
@inline(never)
fn snapshot(x: Int) -> Int {
  var key = x
  let y = match key {
    1 if (if x == 1 { key = 7; false } else { true }) { 0 }
    v { v }
  }
  key + y
}
@inline(never)
fn borrowed(x: Int) -> Int {
  let key = x + 1
  let item: Option[Int] = Option.some(key)
  let a = match ref key { v { v } }
  let b = match ref item { .some(v) { v } .none { 0 } }
  a + b + key
}
fn main() {
  for x in -6..100 {
    let k = x + 3
    let want = if k == 1 || k == 3 || k == 7 || k == 8 || k == 10 || k == 70 { 2 * k + 1 } else { 4 * k + 1 }
    assert selected(x) == want
    assert borrowed(x) == (x + 1) * 3
    assert snapshot(x) == (if x == 1 { 8 } else { x * 2 })
  }
  assert guarded(2) == 6 && guarded(3) == 9 && guarded(1) == 0
  assert narrow(-7i32) == -16i32 && narrow(1i32) == 11i32 && narrow(2i32) == 13i32
}
""", inspect=inspect, release_flags=("--strip",))


def test_inline_cycles(compiler, td):
    """An inner expansion must not reassign the outer function's live locals."""
    source = """module inline_cycles
use std.io (println)
@inline(always)
fn a(n: Int) -> Int {
  let p = 1
  let q = 2 + p
  if n <= 0 { return p + q }
  let x = b(n - 1)
  let y = x + p
  y + p + q
}
@inline(always)
fn b(n: Int) -> Int {
  let p = 2
  let q = 3 + p
  if n <= 0 { return p + q }
  let x = a(n - 1)
  let y = x + p
  y + p + q
}
fn main() io {
  println("{a(0)} {a(1)} {a(2)} {a(3)} {a(4)} {b(0)} {b(3)} {b(4)}")
}
"""
    expected = "4 12 18 26 32 7 27 35\n"
    check_target_modes(compiler, td, "inline_cycles", source, expected)
    longer = source.replace("  y + p + q", "  let z = y + p\n  z + q")
    check_target_modes(compiler, td, "inline_cycles_long", longer, expected)


def test_inline_cleanup(compiler, td):
    """Run defers once in reverse order on both fallthrough and early return."""
    check_target_modes(compiler, td, "inline_cleanup", """module inline_cleanup
use std.io (println)
use std.rt (to_int)
@inline(always)
fn work(a: Int, inout log: Int) -> Int {
  let x = a + 1
  defer log = log * 10 + 1
  defer log = log * 10 + 2
  log += 3
  if a > 100 { return x }
  log += 4
  x * 2
}
@inline(always)
fn inner(a: Int, inout log: Int) -> String {
  let s = "v{a}"
  defer log += to_int(s.len())
  log += 1
  s
}
@inline(always)
fn outer(a: Int, inout log: Int) -> Int {
  let s = inner(a, inout log)
  let n = to_int(s.len())
  defer log += n * 10
  log += 2
  n + log
}
fn main() io {
  var log = 0
  let first = work(4, inout log)
  let second = work(200, inout log)
  println("{first} {second} {log}")
  log = 0
  let result = outer(4, inout log)
  println("{result} {log}")
}
""", "10 201 72421\n7 25\n")


def test_deferred_intervals(compiler, td):
    """The cleanup runs after later writes, including through self and split fields."""
    source = """module deferred_intervals
struct Pair { a: Int, b: Int }
impl Pair {
  @inline(never)
  fn update(inout self, x: Int) {
    defer { self.a += self.b }
    self.b = x + 1
  }
}
@inline(never)
fn wide(x: Int) -> Int {
  var total
  var pair = Pair(a: 2, b: 7)
  var i
  let data = [3, 5, 11]
  if x > 0 {
    defer {
      // Deliberately more statements than the former 256-node stack.
      FILL
      total += data[i] + pair.a
      pair.b = x
    }
    i = 2
    pair.a = 17
  }
  total + pair.b
}
@inline(never)
fn consume(a: Int, b: Int) -> Int { a * b + 3 }
@inline(never)
fn across(x: Int) -> Int {
  var answer
  var seen
  if x > 0 {
    defer { seen = consume(x, 9) }
    answer = x + 12
  }
  answer + seen
}
fn main() {
  var p = Pair(a: 7, b: 99)
  p.update(21)
  assert p.a == 29 && p.b == 22
  assert wide(4) == 300 + 11 + 17 + 4
  assert wide(0) == 7
  assert across(11) == 125
}
"""
    check_target_modes(compiler, td, "deferred_intervals", source.replace("FILL", "total++\n" * 300))


def test_deep_float_expr_scratch_regs(compiler, td):
    """Pure F64/F32 chains nest scratch XMM registers dst+1..XMM6; the spill path
    at XMM6+ must not reuse a lower scratch register that still holds a live LHS."""
    src = """use std.io (println)
use std.rt (to_f64, f64_bits, f64_from_bits, f64_to_int)
@inline(never)
fn bits(x: Int) -> U64 { f64_bits(to_f64(x) - to_f64(x) + 2.5) }
@inline(never)
fn nested(x: Int) -> Int {
  f64_to_int((to_f64(x) + 1.0) + f64_from_bits(bits(x)))
}
fn f(r: F64) -> F64 {
  r + r * (r + r * (r + r * (r + 0.25)))
}
fn g(r: F64) -> F64 {
  1.0 + r * (1.0 + r * (0.5 + r * (0.25 + r * 0.125)))
}
fn h(r: F64) -> F64 {
  r - r / (r - r * (r - r / (r - r * (r - 0.75 / (r + 0.125)))))
}
fn k(r: F32) -> F32 {
  r - r / (r - r * (r - r / (r - r * (r - 0.75f32 / (r + 0.125f32)))))
}
fn main() io -> Unit {
  assert nested(10) == 13
  println("{f(0.5)} {g(0.5)} {h(0.5)} {to_f64(k(0.5f32))}")
}
"""
    want = "0.968750 1.664063 -0.418919 -0.418919"
    for flags, tag in ((None, "default"), (["--release"], "release"), (["--release", "--strip"], "strip")):
        _, _, err = build_and_compare(compiler, td, f"deep_float_{tag}", src, extra_opt=flags, expect_stdout=want)
        check(err is None, f"deep nested float literal expressions keep live scratch XMMs ({tag})", err or "")


def test_scaled_offsets(compiler, td):
    """A folded address must still check the multiplication before the store value."""
    for width in (4, 8):
        bits = width * 8
        for op in ("load", "computed", "store"):
            product = f"{'(i + 0usize)' if op == 'computed' else 'i'} * {width}usize"
            call = (f"store_u{bits}(p,\n    {product},\n    to_u{bits}(x / z))" if op == "store"
                    else f"let _ = load_u{bits}(p,\n    {product})")
            text = f"""module scaled
use std.rt (addr_of, load_u{bits}, store_u{bits}, to_u{bits}, to_u64)
@inline(never)
fn access(p: RawPtr, i: USize, x: Int, z: Int) unsafe -> U64 {{
  let a = to_u64(load_u{bits}(p, 0usize)) + to_u64(i)
  let b = to_u64(load_u{bits}(p, 0usize)) + to_u64(i)
  {call}
  a + b + to_u64(x + z)
}}
fn main() {{
  var buf = [0u64; 8]
  let _ = unsafe {{ access(addr_of(buf[0]), {(1 << 64) // width}usize, 1, 0) }}
}}
"""
            path = os.path.join(td, "scaled.swt")
            exe = os.path.join(td, "scaled")
            with open(path, "w") as f:
                f.write(text)
            line = text[:text.index(product)].count("\n") + 1
            for mode in (["--no-opt"], ["--release", "--strip"]):
                p = run_cmd([compiler, "build", path, "--no-cache", *mode, "-o", exe])
                if p.returncode == 0:
                    p = run_cmd([exe], timeout=5)
                check(p.returncode == 101 and f"integer overflow at {path}:{line} in access" in p.stderr,
                      f"scaled {op} u{bits} {mode} traps at product", p.stderr)


def check_target_modes(compiler, td, name, source, expected="", inspect=None, release_flags=()):
    from test_backends import run_wasm_wasi

    src = os.path.join(td, name + ".swt")
    with open(src, "w") as out:
        out.write(source)
    for target in ("x86_64", "aarch64", "wasm32"):
        if target == "aarch64" and not os.path.isfile(QEMU):
            continue
        if target == "wasm32" and not shutil.which("node"):
            continue
        exe = os.path.join(td, name + "_" + target)
        for mode in ("--release", "--no-opt"):
            verify = ["--verify-codegen", *release_flags] if mode == "--release" else []
            run = run_cmd([compiler, "build", src, "--no-cache", "--target", target, mode, *verify, "--features", "leak-check", "-o", exe])
            if run.returncode == 0:
                run = run_wasm_wasi(exe) if target == "wasm32" else run_cmd([QEMU, exe] if target == "aarch64" else [exe])
            ok = run.returncode == 0 and run.stdout == expected
            check(ok, f"{name} [{target} {mode}]", run.stderr or repr(run.stdout))
            if ok and mode == "--release" and target != "wasm32" and inspect:
                inspect(exe, target)


def test_assignment_ops(compiler, td):
    check_target_modes(compiler, td, "assignment_ops", """module assignment_ops
use std.rt (checked_sub, saturating_add, wrapping_sub)
struct Boxed { n: Int }
impl Add for Boxed {
  fn add(ref self, other: Boxed) -> Boxed { Boxed(n: self.n - other.n) }
}
@inline(never)
fn signed(x: I32, y: I32) -> I32 {
  var n = x
  n += y
  n -= 2147483647i32
  n += n
  n
}
@inline(never)
fn aliases(inout i: Int) -> Int {
  i += 1
  17
}
@inline(never)
fn update(x: Int, y: Int) -> Int {
  var n = x
  n = n + y
  n = n - 2147483648
  n *= 5
  n /= y
  n %= 7
  n
}
fn main() {
  assert signed(2147483640i32, 3i32) == -8i32
  assert update(2147483652, 2) == 1
  var u = 4294967293u32
  u += 2u32
  u -= 2147483647u32
  assert u == 2147483648u32
  var n = 4
  n = n + aliases(inout n)
  assert n == 21
  // A simple right operand observes an earlier write. A call on the
  // right cannot change the value already read on the left.
  assert wrapping_sub(aliases(inout n), n) == -5 && n == 22
  assert saturating_add(n, aliases(inout n)) == 39 && n == 23
  match checked_sub(aliases(inout n), n) {
    .some(v) { assert v == -7 && n == 24 }
    .none { assert false }
  }
  var b = Boxed(n: 33)
  b += Boxed(n: 4)
  assert b.n == 29
  b.n *= 3
  b.n /= 4
  b.n %= 5
  assert b.n == 1
}
""")


def test_constant_comparisons(compiler, td):
    """Use allocated operands for named and literal thresholds without narrowing wider values."""
    def inspect(exe, target):
        if not os.path.isfile(LLVM_OBJDUMP) or not shutil.which("nm"):
            return
        sym = find_symbol(exe, "5tally_")
        body = disasm_symbol(exe, sym) if sym else ""
        if target == "x86_64":
            pattern = r"\bcmpq?\s+\$(?:0x1000|4096),\s+%r(?!ax)\w+"
        else:
            pattern = r"\bcmp\s+x\d+,\s+#(?:0x1000|4096|(?:0x)?1,\s+lsl\s+#(?:12|0xc))\b"
        check(re.search(pattern, body), f"Compare the named page size directly [{target}]", body)
        sym = find_symbol(exe, "6signed_")
        body = disasm_symbol(exe, sym) if sym else ""
        pattern = r"\bcmpq?\s+\$-(?:0x1000|4096)," if target == "x86_64" else r"\bcmn\s+x\d+,"
        check(re.search(pattern, body), f"Compare a negative threshold directly [{target}]", body)
        if target == "aarch64":
            sym = find_symbol(exe, "5words_")
            body = disasm_symbol(exe, sym) if sym else ""
            check(body and not re.search(r"\bmovk\b", body), "Single move for sparse and inverted constants", body)

    check_target_modes(compiler, td, "thresholds", """module thresholds
const PAGE: Int = 4096
const TOP: U64 = 0x80000000u64
const BYTE: U8 = 255u8
@inline(never)
fn tally(start: Int, end: Int) -> Int {
  var count = 0
  for i in start..end {
    if i < PAGE { count += 1 }
    if i == 4095 { count += 8 }
    if i >= 4097 { count += 2 }
  }
  count
}
@inline(never)
fn words(n: Int) -> U64 {
  if n == 0 { return 0x1234ffffu64 }
  if n == 1 { return 0xffff1234ffffffffu64 }
  if n == 2 { return 0x1234000000000000u64 }
  0xffffffffffffffffu64
}
@inline(never)
fn signed(x: Int, y: U64) -> Bool {
  x >= -4096 && x <= -1 && y > 0xffffffff80000000u64
}
@inline(never)
fn edges(x: U64, n: I8, inout seen: Int) {
  assert x == TOP && x > 0x7fffffffu64 && x < 0xffffffffffffffffu64
  assert n < 0i8 && n >= -128i8
  assert next(inout seen) == PAGE
}
@inline(never)
fn next(inout seen: Int) -> Int {
  seen += 1
  seen
}
fn main() {
  assert (words(0) >> 16u64) == 0x1234u64
  assert ((words(1) >> 32u64) & 0xffffu64) == 0x1234u64
  assert (words(2) >> 48u64) == 0x1234u64
  assert (words(3) >> 63u64) == 1u64
  assert signed(-4096, 0xffffffffffffffffu64) && signed(-1, 0xffffffff80000001u64)
  assert !signed(-4097, 0xffffffffffffffffu64) && !signed(0, 0xffffffffffffffffu64)
  assert !signed(-1, 0xffffffff80000000u64) && !signed(-1, 0xffffffffu64)
  assert tally(4093, 4099) == 15
  var seen = 4095
  edges(0x80000000u64, -128i8, inout seen)
  assert seen == 4096
  let a: [U8; 4] = [128u8, 255u8, 0u8, 127u8]
  var count = 0
  for i in 0usize..4usize {
    if a[i] == BYTE { count += 2 }
  }
  assert count == 2
}
""", inspect=inspect)


def test_integer_fields(compiler, td):
    """Integer bindings may extract fields only from a direct, in-range operand."""
    def check_fields(exe, target):
        if not os.path.isfile(LLVM_OBJDUMP) or not shutil.which("nm"):
            return
        symbol = find_symbol(exe, "5lanes_")
        body = disasm_symbol(exe, symbol) if symbol else ""
        pattern = r"\bmovzb[lq]?\s+%\w+,\s+%r" if target == "x86_64" else r"\bubfx\b"
        check(re.search(pattern, body), f"Extract into allocated register [{target}]", body)

    check_target_modes(compiler, td, "bit_fields", """module bit_fields
@inline(never)
fn lanes(first: Int, last: Int) -> Int {
  var sum = 0
  for n in first..last {
    let byte = n & 255
    let mid = (n >> 8) & 4095
    var high = (n >> 16) & 65535
    high += byte
    sum += high + mid
  }
  sum
}
@inline(never)
fn edges(x: Int, u: U64, word: I32) {
  let high = (x >> 60) & 255
  let sign = (x >> 63) & 1
  let low = (x >> 32) & 0xffffffff
  let disjoint = (u >> 7u64) & 0x1001u64
  let top = (word >> 28i32) & 255i32
  let copy = low
  assert high == 255 && sign == 1 && copy == 4294967295
  assert disjoint == 0x1001u64 && top == 255i32
}
@inline(never)
fn once(inout count: Int) -> Int {
  count += 1
  0x123456789
}
fn main() {
  assert lanes(-4, 3) == 279537
  assert lanes(65532, 65539) == 2808
  assert lanes(305419896, 305419900) == 23566
  assert lanes(9, 8) == 0
  edges(-7, 0xffffffffffffffffu64, -8i32)
  var count = 0
  let low = (once(inout count) >> 8) & 255
  assert low == 0x67 && count == 1
}
""", inspect=check_fields)


def test_float_ops(compiler, td):
    check_target_modes(compiler, td, "float_ops", """module float_ops
use std.rt (f32_bits, f64_bits)
struct Wide { head: F64, near: F64, pad: [U64; 20], far: F64 }
struct Pair { a: F32, b: F64 }
fn mix(ref left: Wide, ref right: Wide) -> F64 {
  left.head * right.far + left.near + right.head * left.far
}
@inline(never)
fn stack(x: F64, y: F64) -> F64 {
  let a = Wide(head: x, near: 5.0, pad: [0u64; 20], far: 11.0)
  let b = Wide(head: y, near: 7.0, pad: [0u64; 20], far: 13.0)
  var n = mix(a, b)
  n += a.head * b.near + b.far
  n
}
@inline(never)
fn indexed(inout a: [F32; 2], i: USize, y: F32) {
  a[i] = a[i] / y
  a[i] -= y
  a[i] = y * a[i]
}
@inline(never)
fn signs(x: F32, y: F64) -> Pair {
  var p = Pair(a: x, b: y)
  p.a *= -2.0f32
  p.b /= 2.0
  p
}
fn main() {
  assert stack(3.0, 2.0) == 100.0
  var a = [0.0f32, 18.0f32]
  indexed(inout a, 1usize, 3.0f32)
  assert a[0] == 0.0f32 && a[1] == 9.0f32
  let p = signs(0.0f32, -0.0)
  assert f32_bits(p.a) == 0x80000000u32
  assert f64_bits(p.b) == 0x8000000000000000u64
}
""")


def test_float_inline_refs(compiler, td):
    # Only direct floating-point field loads can use a pinned struct address.
    # The other paths need real argument slots, and evaluating an inout list
    # element can call the allocator after one or two refs are already live.
    check_target_modes(compiler, td, "float_inline_refs", """module float_inline_refs
use std.rt (f64_from_bits)
struct Sample { bits: U64, x: F64 }
fn scalar(ref v: F64) -> F64 { v + 0.0 }
fn from_bits(ref a: Sample, ref b: Sample) -> F64 {
  f64_from_bits(a.bits) * f64_from_bits(b.bits)
}
fn indexed(ref a: [U64; 2], ref i: USize) -> F64 { f64_from_bits(a[i]) }
fn fields(ref a: Sample, ref b: Sample) -> F64 { a.x * b.x + b.x }
fn four(ref a: Sample, ref b: Sample, ref c: Sample, ref d: Sample) -> F64 {
  (a.x * b.x + f64_from_bits(c.bits)) - (b.x / d.x)
}
fn copy_first(ref a: Sample, inout t: Sample) -> F64 { f64_from_bits(a.bits) + t.x }
fn copy_second(ref a: Sample, ref b: Sample, inout t: Sample) -> F64 { b.x + t.x }
fn main() {
  let bits = [0x3ff0000000000000u64, 0x4000000000000000u64]
  let a = Sample(bits: bits[0], x: 3.5)
  let b = Sample(bits: bits[1], x: 2.0)
  let v = 1.5
  let i = 1usize
  let x = scalar(v) + 0.5
  let y = from_bits(a, b) + 1.0
  let z = indexed(bits, i) + 3.0
  assert x == 2.0 && y == 3.0 && z == 5.0
  assert 0.5 + four(a, b, a, b) == 7.5
  var data = List.from([a, b])
  var total = 0.0
  for k in 0usize..2usize { total += fields(data[k], b) + fields(data[k], a) }
  assert total == 41.25
  let before = data
  let first = copy_first(a, inout data[1]) + 0.0
  let again = data
  let second = 1.0 + copy_second(b, a, inout data[1])
  assert first == 3.0 && second == 6.5
  assert before[1].x == 2.0 && again[0].x == 3.5
}
""")

    # The read is inside the inlined function. An index failure during
    # argument evaluation would instead belong to the caller.
    src = os.path.join(td, "float_ref_trap.swt")
    with open(src, "w") as f:
        f.write("""use std.rt (f64_from_bits)
fn get(ref a: [U64; 3], ref i: USize) -> F64 {
  f64_from_bits(a[i])
}
fn main() {
  let a = [0u64; 3]
  let i = 3usize
  let v = get(a, i) + 0.0
  assert v == 0.0
}
""")
    expected = (f"panic: index out of bounds at {src}:3 in get\n"
                f"  #0 get ({src}:3)\n  #1 main ({src}:8)\n")
    exe = os.path.join(td, "float_ref_trap")
    for flags in (["--no-opt"], ["--release", "--strip"], ["--release", "--fast-math"],
                  ["--release", "--hardened"], ["--release", "-g"]):
        run = run_cmd([compiler, "build", src, "--no-cache", *flags, "-o", exe])
        if run.returncode == 0:
            run = run_cmd([exe])
        check(run.returncode == 101 and run.stderr == expected,
              f"float reference bounds and frames [{' '.join(flags)}]", run.stderr)


def test_float_reductions(compiler, td):
    check_target_modes(compiler, td, "float_reductions", """module float_reductions
struct Point { x: F64, y: F64 }
impl Add for Point {
  type Output = F64
  fn add(ref self, other: Point) -> F64 { self.x * 10.0 + other.y }
}
@inline(never)
fn overloaded() -> F64 {
  let a = Point(x: 1.5, y: 0.5)
  let b = Point(x: 2.5, y: 4.0)
  let value: F64 = a + b
  value
}
@inline(never)
fn sum_points(ref a: [Point; 8], lo: USize, hi: USize) -> F64 {
  let b = Point(x: 0.0, y: 1.0)
  var acc = 0.0
  for i in lo..hi { acc += a[i] + b }
  acc
}
@inline(never)
fn pair(lo: USize) -> F64 {
  let a = [1.0; 8]
  let b = [2.0; 8]
  var acc = 0.0
  for i in lo..3usize { acc += a[i] + b[i] }
  acc
}
@inline(never)
fn closed(lo: U64) -> F64 {
  let a = [1.0; 8]
  var acc = 0.0
  for i in lo..=3u64 { acc += a[i] }
  acc
}
@inline(never)
fn dependent(lo: USize) -> F64 {
  let a = [1.0; 8]
  var acc = 1.0
  for i in lo..6usize { acc += a[i] * acc }
  acc
}
fn main() {
  let points = [Point(x: 1.0, y: 0.5); 8]
  assert overloaded() == 19.0
  assert sum_points(points, 0usize, 5usize) == 55.0
  assert sum_points(points, USize.max, 0usize) == 0.0
  assert pair(USize.max) == 0.0 && pair(USize.max - 1usize) == 0.0
  assert closed(U64.max) == 0.0 && closed(U64.max - 1u64) == 0.0
  assert pair(0usize) == 9.0 && pair(1usize) == 6.0 && pair(2usize) == 3.0
  assert closed(0u64) == 4.0 && closed(3u64) == 1.0 && closed(4u64) == 0.0
  assert dependent(0usize) == 64.0 && dependent(5usize) == 2.0
}
""", release_flags=("--fast-math",))


def test_result_buffer(compiler, td):
    """Forward exact large results, respecting borrowed temporaries and owned fields."""
    source = """module result_buffer
use std.io (println)
use std.rt (heap_live_count)

struct Packet { text: String, values: List[Int], sum: Int, padding: [Int; 64] }
struct Stamp { text: String, id: Int }
impl Drop for Stamp {
  fn drop(inout self) io { println("drop {self.id} {self.text}") }
}

@inline(never)
fn assemble(ref s: Stamp, a: Int, b: Int, c: Int, d: Int, e: Int, f: Int) -> Packet {
  Packet(text: s.text, values: List.from([a, b, c, d, e, f]), sum: a + b + c + d + e + f, padding: [a; 64])
}

@inline(never)
fn relay(label: String, a: Int) io -> Packet {
  let outer = Stamp(text: label, id: 1)
  return assemble(Stamp(text: "{outer.text}!", id: 2), a, a + 1, 3, 4, 5, 6)
}

impl Packet {
  @inline(never)
  fn extra(ref self, b: Int) -> Packet {
    var copy = self
    copy.values.push(b)
    copy.sum += b
    copy
  }

  @inline(never)
  fn grow(ref self) -> Packet { self.extra(self.sum) }
}

struct Row { id: Int, packet: Packet }

@inline(never)
fn fetch(inout rows: List[Row], i: USize) fails String -> Packet {
  rows[i].packet
}

@inline(never)
fn first(ref rows: List[Row]) -> Packet { rows[0usize].packet }

@inline(never)
fn unpack(row: Row) io fails String -> Packet {
  let _stamp = Stamp(text: row.packet.text, id: row.id)
  row.packet
}

// Only the successful path transfers the last owner. The second
// return and the error path must still dispose of the original.
@inline(never)
fn choose(p: Packet, n: Int) fails String -> Packet {
  if n == 0 { return p }
  if n < 0 { fail p.text }
  var copy = p
  copy.values.push(n)
  copy
}

@inline(never)
fn identity(s: String) -> String { s }

@inline(never)
fn keep(fn_arg: fn() -> String) -> fn() -> String { fn_arg }

@inline(never)
fn handed(item: Option[Packet]) -> Option[Packet] { item }

fn exercise(n: Int) io {
  let original = relay("item {n}", n)
  assert original.sum == 21
  let larger = original.grow()
  assert original.values.len() == 6usize
  assert larger.values.len() == 7usize && larger.values[6usize] == 21
  assert larger.text == "item 1!" && larger.sum == 42
  assert larger.values[1usize] == 2 && larger.values[5usize] == 6
  assert larger.padding[63usize] == 1
  var rows = List.from([Row(id: 3, packet: original), Row(id: 4, packet: larger)])
  let snapshot = first(rows)
  let found = fetch(inout rows, 1usize) else { return }
  rows[0usize].packet = found
  assert rows[0usize].packet.sum == 42 && snapshot.sum == 21
  let saved = unpack(rows[0usize]) else { return }
  rows = List.empty()
  assert saved.values[6usize] == 21 && saved.text == snapshot.text
  assert saved.padding[63usize] == 1 && snapshot.values.len() == 6usize
  let kept = choose(original, 0) else panic("early return")
  let appended = choose(original, 7) else panic("local return")
  assert kept.values.len() == 6usize && appended.values[6usize] == 7
  match choose(original, -1) {
    .ok(_) { panic("missing error") }
    .err(msg) { assert msg == original.text }
  }
  let item = handed(Option.some(kept)) else panic("missing packet")
  assert handed(Option.none).is_none() && item.sum == original.sum
  let text = identity("owned-{n}")
  let get = keep(fn() -> String { text })
  assert get() == "owned-1"
  println("result {larger.sum}")
}

fn main() io {
  exercise(1)
  assert heap_live_count() == 0
}
"""
    check_target_modes(compiler, td, "result_buffer", source, "drop 2 item 1!\ndrop 1 item 1\ndrop 3 item 1!\nresult 42\n")
    # Each wrapper needs less than the array alone. Check the individual
    # frame, since the called function still constructs a complete Packet.
    for target in ("x86_64", "aarch64"):
        run = run_cmd([compiler, "stack-depth", os.path.join(td, "result_buffer.swt"),
                       "--release", "--target", target, "--top", "50", "--json"])
        frames = {}
        if run.returncode == 0:
            frames = {f["short_name"]: f["frame_bytes"] for f in json.loads(run.stdout)["top_frames"]}
        check(all(frames.get(name, 512) < 512 for name in ("relay", "Packet.grow", "fetch", "first")),
              f"return buffer forwarding [{target}]", run.stderr or repr(frames))


def test_bitwise_operands(compiler, td):
    src = """module bitwise_operands
use std.rt (to_u64, wrapping_add, wrapping_sub)

const MASK: U64 = 0x8000000000000001u64
const ONES: U64 = 0xffffffffffffffffu64

@inline(never)
fn invert(high: U64, low: U32, signed: Int) {
  assert (high ^ ONES) == 0x7ffffffffffffffeu64
  assert to_u64(U32.max ^ low) == 0xfffffffeu64
  assert (high ^ 0xffffffffu64) == 0x80000000fffffffeu64
  assert (signed ^ (-1)) == Int.max
}

@inline(never)
fn mix(value: Int) -> Int {
  var state = value
  for _ in 0..9 { state = state ^ (state >> 3) }
  state
}

@inline(never)
fn unsigned(value: U64, ref other: U64) -> U64 {
  let high = value | (value << 63u64)
  let low = (other >> 1u64) & value
  (high ^ low) ^ MASK
}

@inline(never)
fn shifted(x: Int, y: Int, high: U64) {
  assert x + (y >> 63) == 22
  assert x - (y << 2) == 59
  assert x > (y >> 0) && x <= (x << 1)
  assert (x & (y >> 63)) == 23
  assert wrapping_add(Int.max, x << 1) == Int.min + 45
  assert wrapping_sub(0u64, high >> 63u64) == 0xffffffffffffffffu64
  assert (high >> 63u64) == 1u64
}

fn change(inout value: Int) -> Int {
  value = 1
  3
}

fn main() {
  invert(MASK, 1u32, Int.min)
  assert mix(255) == 224
  assert mix(-256) == 224
  let other = 10u64
  assert unsigned(7u64, other) == 3u64
  shifted(23, -9, MASK)
  var value = 11
  assert ((-1) ^ change(inout value)) == -4 && value == 1
  value = 11
  let before = value ^ change(inout value)
  assert before == 8 && value == 1
  value = 11
  assert (change(inout value) ^ (value << 1)) == 1
}
"""

    def inspect(exe, target):
        if not os.path.isfile(LLVM_OBJDUMP) or not shutil.which("nm"):
            return
        symbol = find_symbol(exe, "6invert_")
        body = disasm_symbol(exe, symbol) if symbol else ""
        if target == "x86_64":
            check(re.search(r"\bnotq\b", body) and re.search(r"\bnotl\b", body),
                  "x86-64 inverts 64- and 32-bit operands at the correct widths", body)
            return
        check(re.search(r"\bmvn\s+x\d+\b", body) and re.search(r"\bmvn\s+w\d+\b", body),
              "AArch64 inverts 64- and 32-bit operands at the correct widths", body)
        symbol = find_symbol(exe, "3mix_")
        body = disasm_symbol(exe, symbol) if symbol else ""
        check(re.search(r"\beor\s+x\d+,\s*x\d+,\s*x\d+,\s*asr\s+#(?:0x)?3\b", body),
              "AArch64 folds a signed shift into the XOR", body)

    check_target_modes(compiler, td, "bitwise_operands", src, inspect=inspect)


def test_wrapping_reductions(compiler, td):
    """Only loop-invariant wrapping additions and subtractions can use a single product."""
    def inspect(exe, target):
        if target != "x86_64" or not os.path.isfile(LLVM_OBJDUMP) or not shutil.which("nm"):
            return
        symbol = find_symbol(exe, "7advance_")
        body = disasm_symbol(exe, symbol) if symbol else ""
        check(len(re.findall(r"\bimulq?\s", body)) == 1 and not re.search(r"\bjne\s", body),
              "Repeated wrapping addition uses one trip-count product", body)

    check_target_modes(compiler, td, "wrapping_reductions", """module wrapping_reductions
use std.rt (wrapping_add, wrapping_sub)

@inline(never)
fn advance(x: Int, delta: Int, first: Int, end: Int) -> Int {
  var v = x
  for _ in first..end { v = wrapping_add(v, delta) }
  v
}

@inline(never)
fn shifted(x: U64, inc: U64, n: Int) -> U64 {
  var v = x
  for _ in 0..n {
    v = wrapping_sub(wrapping_add(v, inc >> 1u64), 0x8000000000000001u64)
    v = wrapping_add(v, 19u64)
  }
  v
}

@inline(never)
fn dependent(n: Int) -> Int {
  var a = 2
  var b = 3
  for _ in 0..n {
    a = wrapping_add(a, b)
    b = wrapping_add(b, 1)
  }
  a
}

fn captured(n: Int) -> Int {
  let f = fn(x: Int) -> Int {
    var v = x
    for _ in 0..n { v = wrapping_add(v, n) }
    v
  }
  f(3)
}

fn main() {
  assert advance(Int.max, 2, -2, 3) == Int.min + 9
  assert advance(-7, 123, 1, 1) == -7
  assert advance(-7, 123, 5, -3) == -7
  assert advance(7, -3, -10, -2) == -17
  assert shifted(5u64, 0xffffffffffffffffu64, 9) == 158u64
  assert dependent(7) == 44
  assert captured(19) == 364 && captured(-1) == 3
}
""", inspect=inspect, release_flags=("--strip",))


def test_contract_capture_slots(compiler, td):
    """A postcondition can have nested old() values and more than 64 captures."""

    # The array repeat and nested capture exercise different AST paths.
    # The final 65 predicates force the per-function slots to grow.
    source = """module captures
fn bump(inout n: Int) {
  ensures n == [old(n); 2][0] + 1
  ensures n == old(old(n)) + 1
""" + "  ensures n == old(n) + 1\n" * 65 + """  n += 1
}
fn main() {
  var n = 5
  bump(inout n)
  assert n == 6
}
"""
    check_target_modes(compiler, td, "captures", source)


def test_range_snapshot(compiler, td):
    """Saving the range once also applies to loops with hoisted bounds checks."""
    check_target_modes(compiler, td, "range_snapshot", """module range_snapshot
@inline(never)
fn read(first: USize, last: USize, shrink: Bool) -> Int {
  let values = [1, 2, 4, 8, 16, 32, 64, 128]
  var lo = first
  var hi = last
  var sum = 0
  for i in lo..hi {
    sum += values[i]
    lo = last
    if shrink { hi = first }
  }
  sum
}
@inline(never)
fn clear(inout stop: USize) { stop = 0usize }
fn through_alias(ref values: List[Int], inout stop: USize) -> Int {
  var sum = 0
  for i in 0usize..stop {
    sum += values[i]
    clear(inout stop)
  }
  sum
}
fn main() {
  assert read(1usize, 8usize, true) == 254
  assert read(1usize, 8usize, false) == 254
  assert read(4usize, 3usize, true) == 0
  let values = List.from([1, 2, 4, 8])
  var stop = values.len()
  assert through_alias(values, inout stop) == 15 && stop == 0usize
  let captured = fn() -> Int {
    var end = values.len()
    var sum = 0
    for i in 0usize..end {
      sum += values[i]
      end = 0usize
    }
    sum
  }
  assert captured() == 15
}
""")


def test_counted_backedge(compiler, td):
    """Entry and continuation use the same snapshot, even across calls and cleanup."""
    source = """module counted_backedge
use std.rt (to_int)
var drops: Int = 0
struct Guard { id: Int }
impl Drop for Guard { fn drop(inout self) { drops = drops * 10 + self.id } }
@inline(never)
fn span(lo: Int, hi: Int) -> Int {
  var total = 0
  for i in lo..hi { total += i }
  total
}
@inline(never)
fn spilled(inout end: Int) -> Int {
  var total = 0
  for i in 0..end {
    if i == 1 { end = -1; continue }
    total += i
  }
  total
}
@inline(never)
fn narrow(lo: I8, hi: I8) -> Int {
  var total = 0
  for i in lo..hi { total += to_int(i) }
  total
}
@inline(never)
fn last(lo: U8, hi: U8) -> Int {
  var total = 0
  for i in lo..=hi { total += to_int(i) }
  total
}
@inline(never)
fn big(lo: USize) -> USize {
  var total = 0usize
  for i in lo..2147483648usize { total += i }
  total
}
@inline(never)
fn cleanup(n: Int) -> Int {
  var total = 0
  var end = n
  for i in 0..end {
    end = 0
    let g = Guard(id: i + 1)
    if i == 1 { continue }
    if i == 4 { break }
    total += g.id
  }
  total
}
@inline(never)
fn nested(n: Int) -> Int {
  var total = 0
  for i in n {
    let get = fn() -> Int { i }
    for j in get()..n {
      if j == 1 { continue }
      total += span(i, j)
    }
  }
  total
}
"""
    # Vary the distance to the rotated branch target across rel8/rel32.
    for size in (38, 43):
        source += f"""@inline(never)
fn edge{size}(n: Int, start: Int) -> Int {{
  var x = start
  for i in n {{
""" + "    x = x ^ i\n" * size + """  }
  x
}
"""
    source += """fn main() {
  assert span(-4, 3) == -7 && span(5, 4) == 0 && span(1, 1) == 0
  var end = 5
  assert spilled(inout end) == 9 && end == -1
  assert spilled(inout end) == 0 && end == -1
  assert narrow(-128i8, -124i8) == -506 && narrow(124i8, 127i8) == 375
  assert last(254u8, 255u8) == 509 && last(255u8, 254u8) == 0
  assert big(2147483646usize) == 4294967293usize
  assert cleanup(7) == 8 && drops == 12345
  assert nested(4) == 10 && nested(-1) == 0
  assert edge38(5, 2) == 2 && edge43(5, 2) == 6
}
"""

    def inspect(exe, target):
        if target != "x86_64" or not os.path.isfile(OBJDUMP) or not shutil.which("nm"):
            return
        symbol = find_symbol(exe, "4span_")
        body = run_cmd([OBJDUMP, "-d", "--disassemble=" + symbol, exe]).stdout if symbol else ""
        pairs = re.findall(r"\bcmp\s+(%\w+,%\w+)", body)
        check(len(pairs) == 2 and pairs[0] == pairs[1] and re.search(r"\bjl\s", body),
              "x86-64 dynamic signed range compares live registers at entry and backedge", body)
        check(pairs and not re.search(r"\bmov\s+" + pairs[0].split(",")[0] + r",-0x[\da-f]+\(%rbp\)", body),
              "x86-64 unchanged endpoint needs no redundant stack copy", body)
        symbol = find_symbol(exe, "7spilled_")
        body = run_cmd([OBJDUMP, "-d", "--disassemble=" + symbol, exe]).stdout if symbol else ""
        pairs = re.findall(r"\bcmp\s+(-0x[\da-f]+\(%rbp\),%\w+|%\w+,%\w+)", body)
        check(len(pairs) == 2 and pairs[0] == pairs[1] and re.search(r"\bjl\s", body),
              "x86-64 borrowed endpoint uses one frame snapshot at entry and backedge", body)

    check_target_modes(compiler, td, "counted_backedge", source, inspect=inspect, release_flags=["--strip"])


def test_signed_difference(compiler, td):
    """A sign fact can discharge signed subtraction, never array bounds or unsigned carry."""
    source = """module differences
@inline(never)
fn distance(end: Int) -> Int {
  var d = 0
  for i in 1..=end {
    for j in i..=end { d += j - i }
  }
  d
}
@inline(never)
fn edges(end: Int) -> Int {
  var d = 0
  for i in 9223372036854775806..=end {
    if i != end { continue }
    d = 0 - i
  }
  d
}
@inline(never)
fn offset(start: Int, end: Int) -> Int {
  for i in start..=end { return i - 1 }
  0
}
fn main() {
  assert distance(-1) == 0 && distance(5) == 20
  assert edges(1) == 0 && edges(Int.max) == -Int.max
  assert offset(-3, 0) == -4 && offset(Int.max, Int.max) == Int.max - 1
}
"""

    def inspect(exe, target):
        if target != "x86_64" or not os.path.isfile(OBJDUMP) or not shutil.which("nm"):
            return
        for name, count in (("distance", 1), ("offset", 1)):
            symbol = find_symbol(exe, f"{len(name)}{name}_")
            body = run_cmd([OBJDUMP, "-d", "--disassemble=" + symbol, exe]).stdout if symbol else ""
            check(len(re.findall(r"\bjo\s", body)) == count,
                  f"x86-64 {name} checks only operations that can overflow", body)

    check_target_modes(compiler, td, "differences", source, inspect=inspect, release_flags=["--strip"])

    # A write through a borrowed argument can invalidate an apparent lower
    # bound. A valid difference can also be negative and fail a later index.
    traps = {
        "negative": ("for i in Int.min..0 { return i - 1 }", "integer overflow"),
        "reverse": ("for i in Int.min..0 { return 0 - i }", "integer overflow"),
        "unsigned": ("for i in 0usize..2usize { return to_int(i - 1usize) }", "integer overflow"),
        "addition": ("for i in 1..=n { return i + Int.max }", "integer overflow"),
        "borrow": ("for i in n { overwrite(i); return i - 1 }", "integer overflow"),
        "upper": ("let a = [0; 2]; for i in n { if i == 2 { return a[i] } }", "out of bounds"),
        "lower": ("let a = [0; 2]; for i in n { return a[i - 1] }", "out of bounds"),
    }
    text = """module signed_traps
use std.env (arg_count)
use std.rt (addr_of, store_u64, to_int)
@inline(never)
fn overwrite(ref x: Int) { unsafe { store_u64(addr_of(x), 0usize, 0x8000000000000000u64) } }
"""
    for name, (stmt, _) in traps.items():
        text += f"@inline(never)\nfn {name}(n: Int) -> Int {{\n  {stmt}\n  0\n}}\n"
    text += "fn main() io {\n"
    for k, name in enumerate(traps, 1):
        text += f"  if arg_count() == {k}usize {{ let _ = {name}(3) }}\n"
    path = os.path.join(td, "signed_traps.swt")
    exe = os.path.join(td, "signed_traps")
    with open(path, "w") as out:
        out.write(text + "}\n")
    for mode in (["--no-opt"], ["--release", "--strip"]):
        p = run_cmd([compiler, "build", path, "--no-cache", *mode, "-o", exe])
        if p.returncode:
            check(False, f"signed trap build [{mode}]", p.stderr)
            continue
        for k, (name, (stmt, reason)) in enumerate(traps.items()):
            line = text.splitlines().index("  " + stmt) + 1
            p = run_cmd([exe] + ["x"] * k, timeout=5)
            check(p.returncode == 101 and f"{reason} at {path}:{line} in {name}" in p.stderr,
                  f"checked difference {name} [{mode}]", p.stderr)


def test_while_condition(compiler, td):
    """Entry, continue and fallthrough evaluate one condition after the previous body's drops."""
    source = """module while_condition
var log: Int = 0
struct Guard { id: Int }
impl Drop for Guard { fn drop(inout self) { log = log * 10 + self.id } }
@inline(never)
fn advance(inout i: Int, n: Int) -> Bool {
  i += 1
  log = log * 10 + i
  i <= n
}
@inline(never)
fn visit(n: Int, stop: Int) -> Int {
  var i = 0
  var total = 0
  log = 0
  while advance(inout i, n) && i < 5 {
    let g = Guard(id: i + 4)
    if i == 2 { continue }
    if i == stop { break }
    total += g.id - 4
  }
  total
}
@inline(never)
fn countdown(n: Int) -> Int {
  var i = n
  var total = 0
  while i > 0 {
    i -= 1
    if i == 1 { continue }
    total += i
  }
  total
}
fn main() {
  assert visit(0, 0) == 0 && log == 1
  assert visit(3, 0) == 4 && log == 1526374
  assert visit(4, 3) == 1 && log == 152637
  assert visit(8, 0) == 8 && log == 152637485
  assert countdown(-1) == 0 && countdown(6) == 14
  var xs = List.from([1, 2, 3])
  var seen = 0
  while let .some(x) = xs.pop() {
    if x == 2 { continue }
    seen = seen * 10 + x
  }
  assert seen == 31 && xs.len == 0usize
}
"""

    def inspect(exe, target):
        if target != "x86_64" or not os.path.isfile(OBJDUMP) or not shutil.which("nm"):
            return
        symbol = find_symbol(exe, "5visit_")
        body = run_cmd([OBJDUMP, "-d", "--disassemble=" + symbol, exe]).stdout if symbol else ""
        calls = re.findall(r"^\s*([0-9a-f]+):.*\bcall\s+.*7advance_", body, re.M)
        branches = [(int(pc, 16), int(dst, 16)) for pc, dst in
                    re.findall(r"^\s*([0-9a-f]+):.*\bj\w+\s+([0-9a-f]+)\s+", body, re.M)]
        check(len(calls) == 1 and any(dst < int(calls[0], 16) < pc for pc, dst in branches),
              "x86-64 while has a single condition call on the backedge", body)

    check_target_modes(compiler, td, "while_condition", source, inspect=inspect, release_flags=["--strip"])

    path = os.path.join(td, "while_trap.swt")
    exe = os.path.join(td, "while_trap")
    with open(path, "w") as out:
        out.write("""module while_trap
@inline(never)
fn run(n: Int) {
  var i = 0
  while n + i > 0 {
    i += 1
    if i == 2 { continue }
    assert i < 2
  }
}
fn main() { run(Int.max - 1) }
""")
    for mode in (["--no-opt"], ["--release", "--strip"]):
        p = run_cmd([compiler, "build", path, "--no-cache", *mode, "-o", exe])
        if p.returncode == 0:
            p = run_cmd([exe], timeout=5)
        check(p.returncode == 101 and f"integer overflow at {path}:5 in run" in p.stderr,
              f"while condition panic after continue [{mode}]", p.stderr)


def test_byte_loops(compiler, td):
    """Constant fills preserve the final index, untouched bytes, and CoW behavior."""
    check_target_modes(compiler, td, "byte_loops", """module byte_loops
use std.rt (heap_alloc_count, heap_live_count, to_int)
@inline(never)
fn mark(inout a: List[U8], start: USize, end: USize, by: USize) -> USize {
  var i = start
  while i < end {
    a[i] = 0u8
    i += by
  }
  i
}
@inline(never)
fn fixed(inout a: [Bool; 521], start: Int, end: Int) -> Int {
  var i = start
  while i < end {
    a[i] = false
    i += 6
  }
  i
}
@inline(never)
fn reset(inout a: List[U8], start: USize, end: USize) {
  for i in start..end { a[i] = 211u8 }
}
@inline(never)
fn clear(inout a: List[U8], start: Int, end: Int) -> Int {
  var i = start
  while i < end {
    a[i] = 0u8
    i += 1
  }
  i
}
@inline(never)
fn count(ref a: List[U8]) -> Int {
  var found = 7
  for i in 0usize..a.len { if a[i] != 0u8 { found += 1 } }
  found
}
fn exercise() {
  let original = List.filled(521usize, 161u8)
  for by in 1usize..13usize {
    for end in [1usize, 3usize, 4usize, 258usize, 259usize, 260usize, 517usize] {
      var a = original
      let before = heap_alloc_count()
      let final = mark(inout a, 3usize, end, by)
      let edits = if end <= 3usize { 0usize } else { (end - 3usize + by - 1usize) / by }
      assert final == 3usize + edits * by
      if edits == 0usize { assert heap_alloc_count() == before }
      else { assert heap_alloc_count() == before + 1u64 }
      assert count(a) == 528 - to_int(edits)
      for i in 0usize..a.len {
        let touched = i >= 3usize && i < end && (i - 3usize) % by == 0usize
        let expected = if touched { 0u8 } else { 161u8 }
        assert a[i] == expected && original[i] == 161u8
      }
    }
  }
  var copy = original
  let before = heap_alloc_count()
  reset(inout copy, 9usize, 3usize)
  assert clear(inout copy, 7, 7) == 7
  assert heap_alloc_count() == before
  reset(inout copy, 2usize, 519usize)
  assert clear(inout copy, 6, 515) == 515
  assert heap_alloc_count() == before + 1u64
  assert original[6] == 161u8 && copy[6] == 0u8 && copy[515] == 211u8
  var flags = [true; 521]
  assert fixed(inout flags, 1, 519) == 523
  for i in 0usize..521usize { assert flags[i] == (i % 6usize != 1usize) }
}
fn main() {
  exercise()
  assert heap_live_count() == 0
}
""", release_flags=("--strip",))


def test_guarded_updates(compiler, td):
    """A single mutable List may keep its detached base in a saved register."""
    def check_base(exe, target):
        if not os.path.isfile(LLVM_OBJDUMP) or not shutil.which("nm"):
            return
        symbol = find_symbol(exe, "5shift_")
        body = disasm_symbol(exe, symbol) if symbol else ""
        # The indexed load and store should use the same preserved base.
        pattern = (r"\(%(?:rbx|r1[2-5]),%\w+,8\)" if target == "x86_64" else
                   r"\[x(?:19|2[0-8]), x\d+, lsl #(?:0x)?3\]")
        operands = re.findall(pattern, body)
        check(len(operands) >= 2 and operands[0] == operands[1], f"Reuse guarded List base [{target}]", body)

    check_target_modes(compiler, td, "list_update", """module list_update
use std.rt (heap_alloc_count, heap_live_count)
@inline(never)
fn shift(inout xs: List[Int], first: USize, end: USize, by: Int) {
  for i in first..end { xs[i] = xs[i] + by }
}
@inline(never)
fn visit(x: Int, inout visits: Int) -> Int {
  visits += 1
  x * 7 - visits
}
@inline(never)
fn edit(inout xs: List[Int], n: USize) -> Int {
  var visits = 0
  for i in 0usize..n { xs[i] = visit(xs[i], inout visits) }
  visits
}
@inline(never)
fn crowded(inout xs: List[Int], n: USize, a: Int, b: Int, c: Int, d: Int, e: Int, f: Int) {
  for i in 0usize..n { xs[i] = xs[i] * a + b - c + d - e + f }
}
fn check() {
  let source = List.from([-3, 4, 5, 6])
  var copy = source
  let before = heap_alloc_count()
  shift(inout copy, 4usize, 4usize, 10)
  shift(inout copy, 3usize, 1usize, 20)
  assert heap_alloc_count() == before
  shift(inout copy, 1usize, 4usize, -3)
  assert copy[0] == -3 && copy[1] == 1 && copy[2] == 2 && copy[3] == 3
  assert source[1] == 4 && source[2] == 5 && source[3] == 6
  assert edit(inout copy, copy.len()) == 4
  assert copy[0] == -22 && copy[1] == 5 && copy[2] == 11 && copy[3] == 17
  crowded(inout copy, 3usize, 2, 3, 4, 5, 6, 7)
  assert copy[0] == -39 && copy[1] == 15 && copy[2] == 27 && copy[3] == 17
  var small = List.from([-4i16, 5i16, 6i16])
  for i in 0usize..3usize { small[i] = small[i] * 3i16 }
  assert small[0] == -12i16 && small[1] == 15i16 && small[2] == 18i16
}
fn main() {
  check()
  assert heap_live_count() == 0
}
""", inspect=check_base)


def test_indexed_bindings(compiler, td):
    """Copy list and array elements once, preserving cleanup and argument order."""
    check_target_modes(compiler, td, "indexed_bindings", """module indexed_bindings
use std.rt (heap_live_count)
struct Item { id: Int, name: String, values: [Int; 64] }

@inline(never)
fn collect(ref records: List[Item]) -> String {
  var held = ""
  var total = 0
  for item in records {
    total += item.id + item.values[63usize]
    if item.id == 1 { continue }
    held = item.name
    break
  }
  assert total == 6
  held
}
@inline(never)
fn combine(op: fn(Int, Int) -> Int, ref values: List[Int]) -> Int {
  var state = 0
  for value in values { state = op(state, value) }
  state
}
@inline(never)
fn decimals(op: fn(F64, F64) -> F64, ref values: [F64; 2]) -> F64 {
  var state = 0.5
  for value in values { state = op(state, value) }
  state
}
fn replace(inout n: Int) -> Int {
  n = 8
  3
}
@inline(never)
fn arguments(op: fn(Int, Int) -> Int) {
  var n = 2
  assert op(n, replace(inout n)) == 23 && n == 8
}
fn check() {
  arguments(fn(a, b) a * 10 + b)
  let tag = String.from_int(12)
  let records = List.from([Item(id: 1, name: tag, values: [7; 64]),
                           Item(id: 2, name: tag + "x", values: [-4; 64])])
  let held = collect(records)
  assert held == "12x"
  let pairs = [(tag, 4), (held, 5)]
  var sum = 0
  for (key, value) in pairs {
    assert key == tag || key == held
    sum += value
  }
  assert sum == 9
  let radix = 10
  assert combine(fn(a, b) a * radix + b, List.from([1, 2, 3])) == 123
  assert decimals(fn(a, b) a + b, [1.25, -0.75]) == 1.0
}
fn main() {
  check()
  assert heap_live_count() == 0
}
""")
    # Two copies of the array field alone would consume 1024 bytes.
    check_native_stack(compiler, td, "indexed_bindings", "collect=1024", "One copy of a large loop element")


def check_native_stack(compiler, td, name, budget, description):
    for target in ("x86_64", "aarch64"):
        result = run_cmd([compiler, "stack-depth", os.path.join(td, name + ".swt"),
                          "--target", target, "--release", "--budget", budget])
        check(result.returncode == 0, f"{description} [{target}]",
              result.stdout + result.stderr)


def test_inline_locals(compiler, td):
    """A local has distinct live ranges for every expansion, even in one expression."""
    check_target_modes(compiler, td, "inline_locals", """module inline_locals
use std.rt (addr_of, load_u64, wrapping_add, wrapping_mul)

@inline(always)
fn blend(x: U64) -> U64 {
  let lane = x ^ 0x99003311u64
  if (lane & 7u64) == 0u64 { return lane }
  let pair = wrapping_mul(lane, 13u64)
  let lo = pair & 0xffffu64
  let hi = pair >> 16u64
  wrapping_add(lo, hi)
}

@inline(never)
fn reduce(n: U64) -> U64 {
  var total = 0u64
  for i in 0u64..n {
    total = wrapping_add(total, blend(i))
  }
  total
}

@inline(always)
fn outer(x: U64) -> U64 { blend(x) ^ 255u64 }

@inline(always)
fn read_back(x: U64) -> U64 {
  let value = x + 7u64
  unsafe { load_u64(addr_of(value), 0usize) }
}

@inline(never)
fn next(inout x: U64) -> U64 {
  x += 1u64
  x
}

@inline(never)
fn pressure(a: U64, b: U64, c: U64, d: U64, e: U64, f: U64) -> U64 {
  var n = 0u64
  var total = 0u64
  for i in 0u64..65u64 {
    let first = blend(next(inout n))
    let second = blend(blend(i))
    assert read_back(i) == i + 7u64
    total += first * a + second * b + outer(c + i) * d + e * f
  }
  assert n == 65u64
  total + blend(n)
}

fn main() {
  assert reduce(0u64) == 0u64
  assert reduce(65u64) == 20566668399u64
  assert pressure(2u64, 3u64, 4u64, 5u64, 6u64, 7u64) == 213366190252u64
}
""")
    # On x86 the frame would need 112 bytes if all four helper locals spilled.
    run = run_cmd([compiler, "stack-depth", os.path.join(td, "inline_locals.swt"),
                   "--target", "x86_64", "--release", "--budget", "reduce=96"])
    check(run.returncode == 0, "Register allocation for inline integer locals", run.stdout + run.stderr)


def test_result_fields(compiler, td):
    """Copy borrowed fields directly, retaining their shared data on both native targets."""
    check_target_modes(compiler, td, "result_fields", """module result_fields
use std.rt (heap_live_count)

struct Payload { words: [Int; 64], title: String, items: List[String] }
struct Part { index: USize, data: Payload }
struct Packet { prefix: [U8; 4104], part: Part }

@inline(never)
fn projected(ref p: Packet) -> Payload { p.part.data }
@inline(never)
fn boxed(ref p: Box[Part]) -> Payload { p.data }
@inline(never)
fn tail(ref p: Packet) -> List[String] { p.part.data.items }
@inline(never)
fn copy(ref value: Payload) -> Payload { value }

fn checks() {
  let value = Payload(words: [23; 64], title: String.from_int(37), items: List.from([String.from_int(55)]))
  let part = Part(index: 11usize, data: value)
  var p = Packet(prefix: [19u8; 4104], part: part)
  let names = tail(p)
  let payload = projected(p)
  let wrapped = boxed(Box.new(part))
  p.part.data.words[3usize] = 42
  p.part.data.title = "changed"
  p.part.data.items[0usize] = "other"
  assert names[0usize] == "55" && copy(payload).items[0usize] == "55"
  assert payload.words[3usize] == 23 && payload.title == "37"
  assert wrapped.title == payload.title && wrapped.words[63usize] == 23
  assert p.part.data.items[0usize] == "other"
}
fn main() io {
  let before = heap_live_count()
  checks()
  assert heap_live_count() == before
}
""")
    # The payload's array alone needs 512 bytes if a temporary is materialized.
    check_native_stack(compiler, td, "result_fields", "projected=256", "Return a nested field without a temporary")


def test_indexed_callbacks(compiler, td):
    """Closed scalar steps inline in independent indexed loops. Dynamic ones keep their behavior."""
    source = """module callback_loop

use std.collections (scan)
use std.rt (heap_live_count, heap_alloc_count)
struct Offset { value: Int }
type Step = fn(Int, Int) -> Int

fn reduce(ref xs: List[Int], op: Step) -> Int {
  var total = 17
  for x in xs { total = op(total, x) }
  total
}
fn switch(ref xs: List[Int], op: Step) -> Int {
  var total = 0
  for x in xs {
    total = op(total, x)
    op = subtract
  }
  total
}
fn subtract(a: Int, b: Int) -> Int { a - b }
@inline(never)
fn closed(ref xs: List[Int]) {
  let before = heap_alloc_count()
  let sums = scan(xs, 4, fn(a: Int, b: Int) -> Int { a + b })
  let digits = scan(xs, 0, fn(a: Int, b: Int) -> Int { a * 10 + b })
  assert heap_alloc_count() - before == 2u64
  assert sums[0] == 4 && sums[1] == 7 && sums[2] == 9 && sums[3] == 10
  assert digits[0] == 0 && digits[1] == 3 && digits[2] == 32 && digits[3] == 321
  assert reduce(xs, fn(a, b) { a - b }) == 11
  assert reduce(xs, fn(a, b) { b - a }) == -15
  let down = scan(xs, 9, fn(a, b) a - b)
  assert down[0] == 9 && down[3] == 3
  assert reduce(xs, fn(a, b) b - a) == -15
}
var calls: Int = 0
fn observe(a: Int, b: Int) -> Int {
  calls = calls * 10 + b
  a + b
}
fn check() {
  let xs = List.from([3, 2, 1])
  closed(xs)
  assert switch(xs, fn(a, b) { a + b }) == 0
  assert reduce(xs, fn(a, b) { observe(a, b) }) == 23 && calls == 321
  let box = Box.new(Offset(value: 12))
  assert reduce(xs, fn(a, b) { a + b + box.value }) == 59
  let words = scan(List.from(["b", "c"]), "a", fn(a: String, b: String) -> String { a + b })
  assert words[1] == "ab" && words[2] == "abc"
}
fn main() {
  check()
  assert heap_live_count() == 0
}
"""

    def check_loop(exe, target):
        if target != "x86_64" or not os.path.isfile(LLVM_OBJDUMP) or not shutil.which("nm"):
            return
        symbol = find_symbol(exe, "6closed_")
        body = disasm_symbol(exe, symbol) if symbol else ""
        check(body and not re.search(r"\bcallq?\s+(?:\*|.*(?:4scan_|6reduce_))", body),
              "Closed scalar steps have no call to scan, reduce or an indirect callback", body)

    check_target_modes(compiler, td, "callback_loop", source, inspect=check_loop)

    # Checked arithmetic must still name the callback, its caller and their source lines.
    trap = os.path.join(td, "indexed_overflow.swt")
    with open(trap, "w") as out:
        out.write("""module overflow
use std.collections (scan)
fn main() {
  let xs = List.from([0, 1])
  let sums = scan(xs, 9223372036854775807, fn(a: Int, b: Int) -> Int { a + b })
  assert sums.len() == 3usize
}
""")
    traces = []
    for mode in ("--no-opt", "--release"):
        exe = os.path.join(td, "indexed_overflow")
        build = run_cmd([compiler, "build", trap, "--no-cache", mode, "-o", exe])
        run = run_cmd([exe]) if build.returncode == 0 else build
        check(run.returncode == 101 and "integer overflow" in run.stderr, f"Indexed callback traps [{mode}]", run.stderr)
        traces.append(run.stderr)
    check(traces[0] == traces[1] and "scan" in traces[1], "Indexed callback keeps its panic frames", traces[1])


def test_inline_list_result(compiler, td):
    """Keep returned lists and callbacks alive when their local owners go out of scope."""
    check_target_modes(compiler, td, "transfer_checks", """module transfer_checks
use std.rt (heap_live_count)
use std.io (println)
type Step = fn(Int, Int) -> Int

struct Watch { id: Int }
impl Drop for Watch { fn drop(inout self) io { println("drop {self.id}") } }

fn edited(input: List[Int]) -> List[Int] {
  var data = input
  data.push(11)
  data
}
fn alias(input: List[String]) -> List[String] {
  let copy = input
  copy
}
fn same(ref input: List[String]) -> List[String] {
  let copy = input
  copy
}
fn preserve(ref input: List[String]) -> List[String] {
  var copy = input
  let extra = input
  copy.push(extra[0])
  copy
}
fn once(ref xs: List[Int], op: Step) -> List[Step] {
  var steps: List[Step] = List.empty()
  for x in xs { if op(0, x) > 0 { steps.push(op) } }
  steps
}
fn early(ref xs: List[Int], op: Step) -> List[Int] {
  var output: List[Int] = List.empty()
  for x in xs {
    if x == 0 { return output }
    output.push(op(3, x))
  }
  output
}
fn marked(ref xs: List[Int], op: Step) io -> List[Box[Watch]] {
  var output: List[Box[Watch]] = List.empty()
  for x in xs {
    output.push(Box.new(Watch(id: op(x, x))))
  }
  output
}
fn check() io {
  let a = String.from_int(123)
  var s = List.from([a])
  var t = alias(s)
  s.push("x")
  let u = same(t)
  t.push("y")
  assert s.join("") == "123x" && t.join("") == "123y" && u.join("") == "123"
  let z = preserve(t)
  assert z.join("") == "123y123"
  let values = List.from([1, 2])
  let changed = edited(values)
  assert values.len() == 2usize && changed[2] == 11
  let h = once(values, fn(a, b) { a + b })
  assert h.len() == 2usize && h[0](3, 4) == 7
  let first = early(List.from([3, 0, 2]), fn(a, b) { a + b })
  assert first.len() == 1usize && first[0] == 6
  let second = early(values, fn(a, b) { a + b })
  assert second.len() == 2usize && second[1] == 5
  let held = marked(values, fn(a, b) { a + b })
  assert held.len() == 2usize && held[0].id == 2 && held[1].id == 4
}
fn main() io {
  check()
  assert heap_live_count() == 0
}
""", "drop 2\ndrop 4\n")


def test_callback_arguments(compiler, td):
    source = """module callbacks_active
use std.rt (to_int, wrapping_add, wrapping_mul, wrapping_sub)

@inline(never)
fn fold(op: fn(Int) -> Int, n: Int) -> Int {
  var sum = 9
  for i in 0..n { sum = wrapping_add(sum, op(i)) }
  sum
}

type Many = fn(Int, Int, Int, Int, Int, Int, Int, Int, I8) -> Int
@inline(never)
fn wide(op: Many, last: I8) -> Int {
  var sum = 0
  for i in 0..5 { sum = wrapping_add(sum, op(i, i, i, i, i, i, i, i, last)) }
  sum
}

fn replace(inout value: Int) -> Int {
  value = 100
  1
}

@inline(never)
fn changes(op: fn(Int, Int) -> Int) -> Int {
  var total = 1
  for _ in 0..3 { total = wrapping_add(total, op(total, replace(inout total))) }
  total
}

@inline(never)
fn mix(x: Int, mask: Int, factor: Int) -> Int {
  var n = x
  for _ in 0..4 {
    n = wrapping_mul(n, factor)
    n = wrapping_sub(n, mask)
    n = n ^ (n >> 3)
    n = n & mask
    n = n | factor
  }
  n
}

fn main() {
  let k = 4
  assert fold(fn(i) { i + k }, 12) == 123
  assert fold(fn(i) { i }, -1) == 9
  assert fold(fn(i) { wrapping_add(Int.max, i) }, 2) == 8
  assert wide(fn(a, b, c, d, e, f, g, h, j) { a + b + c + d + e + f + g + h + to_int(j) }, -3i8) == 65
  assert changes(fn(x, y) { x + y }) == 15
  assert mix(-29, 4095, 7) == 3631
}
"""

    def inspect(exe, target):
        if not os.path.isfile(LLVM_OBJDUMP) or not shutil.which("nm"):
            return
        symbol = find_symbol(exe, "4fold_")
        body = disasm_symbol(exe, symbol) if symbol else ""
        if target == "x86_64":
            source = r"\bmovq?\s+%r(?:bx|1[2-5]),\s*%rsi"
            update = r"\baddq?\s+%rax,\s*%r(?:bx|1[2-5])"
        else:
            source = r"\bmov\s+x1,\s*x(?:19|2[0-8])"
            update = r"\badd\s+(x\d+),\s*\1,\s*x0"
        check(re.search(source, body) and re.search(update, body),
              f"Indirect callback keeps index and sum in preserved registers [{target}]", body)

    check_target_modes(compiler, td, "callbacks_active", source, inspect=inspect)


def test_callback_ownership(compiler, td):
    """Unchanged callbacks stay alive across calls, replacements still run in order."""
    source = """module callbacks
use std.io (println)
use std.rt (heap_live_count)
struct Track { id: Int }
impl Drop for Track { fn drop(inout self) io { println("drop {self.id}") } }
type Op = fn(Int) drops(io) -> Int
fn make(id: Int) -> Op {
  let track = Box.new(Track(id: id))
  fn(x) { track.id + x }
}
@inline(never)
fn invoke(op: Op, x: Int) io -> Int {
  op(x) + op(1) + op(2)
}
@inline(never)
fn borrowed(ref op: Op, x: Int) -> Int { op(x) }
struct Stored { id: Int, op: Op }
@inline(never)
fn stored(item: Stored, x: Int) io -> Int {
  item.op(x) + item.op(1) + item.op(2)
}
fn replace(inout op: Op) io -> Int {
  op = make(13)
  3
}
fn switch_callback(op: Op) io {
  // Evaluate the original callback before replacing it inside the argument.
  assert op(replace(inout op)) == 14
  assert op(3) == 16
}
struct Big { a: Int, b: Int, c: Int }
fn answers(pair: fn(Int) -> (Int, Int), big: fn(Int) -> Big, text: fn() -> String, real: fn(F64) -> F64) {
  let (a, b) = pair(2)
  assert a == 2 && b == 3
  let result = big(5)
  assert result.a + result.b + result.c == 18
  assert text() == "prefix!"
  assert real(2.0) == 4.0
}
fn call_all() io {
  let local = make(5)
  assert local(2) == 7
  assert borrowed(local, 8) == 13
  assert invoke(make(7), 3) == 27
  assert stored(Stored(id: 9, op: make(9)), 3) == 33
  switch_callback(make(11))
  let nested = fn(x: Int) -> Int { local(x) }
  assert nested(3) == 8
  let s = "prefix"
  answers(fn(i) { (i, i + 1) }, fn(i) { Big(a: i, b: i + 1, c: i + 2) }, fn() { s + "!" }, fn(f) { f + f })
}
fn main() io {
  call_all()
  assert heap_live_count() == 0
}
"""

    def check_calls(exe, target):
        if not os.path.isfile(LLVM_OBJDUMP) or not shutil.which("nm"):
            return
        for name in ("invoke", "stored"):
            symbol = find_symbol(exe, f"6{name}_")
            body = disasm_symbol(exe, symbol) if symbol else ""
            # The three calls precede a single parameter drop. A copy on every
            # invocation would interleave direct retain/release calls with them.
            calls = re.findall(r"\b(?:callq?|blr?)\s+([^\n]+)", body)
            indirect = "*" if target == "x86_64" else "x"
            check(len(calls) >= 3 and all(c.startswith(indirect) for c in calls[:3]),
                  f"Stable callback in {name} has no per-call retain/release [{target}]", body)

    check_target_modes(compiler, td, "callbacks", source, "drop 7\ndrop 9\ndrop 11\ndrop 13\ndrop 5\n", check_calls)


def test_r4_regalloc_opt_invariants(compiler, td):
    print("\n--- R4 RegAlloc (MAX_SROA=96, leaf RSI/RDI) & Opt (BCE, DFS, inline, b\"...\" guard) ---")

    # 1. MAX_SROA > 32: 40 distinct 3-field Copy structs in one function
    sroa_lines = [
        "module r4_sroa96",
        "use std.io (println)",
        "struct V3 { x: F64, y: F64, z: F64 }",
        "@inline(always) fn vadd(a: V3, b: V3) -> V3 { V3(x: a.x + b.x, y: a.y + b.y, z: a.z + b.z) }",
        "@inline(never)",
        "fn work(seed: F64) -> F64 {",
        "  var acc = V3(x: seed, y: seed + 1.0, z: seed + 2.0)",
        "  var k = 0",
        "  while k < 4 {",
    ]
    for idx in range(40):
        sroa_lines.append(
            f"    let t{idx} = V3(x: acc.x + {idx + 1}.0, y: acc.y + {idx + 2}.0, z: acc.z + {idx + 3}.0)"
        )
        sroa_lines.append(f"    acc = vadd(acc, t{idx})")
    sroa_lines.extend([
        "    k += 1",
        "  }",
        "  acc.x + acc.y + acc.z",
        "}",
        "fn main() io {",
        "  let r = work(1.5)",
        '  println("{r}")',
        "}",
    ])
    _, out_sroa, err = build_and_compare(
        compiler, td, "r4_sroa96", "\n".join(sroa_lines) + "\n",
        extra_opt=["--release", "--verify-codegen"],
    )
    check(err is None, "MAX_SROA=96: 40 Copy structs opt==no-opt & verify-codegen", err or "")
    r_notes = run_cmd([compiler, "build", os.path.join(td, "r4_sroa96.swt"), "--release", "--no-cache", "--opt-notes", "-o", os.path.join(td, "r4_sroa96_n")])
    m_sroa = re.search(r"opt-note\[regalloc\] work:.* (\d+) SROA fields", r_notes.stderr + r_notes.stdout)
    check(m_sroa is not None and int(m_sroa.group(1)) > 96,
          "MAX_SROA=96: promotes > 96 SROA fields in single function",
          f"match={m_sroa.group(0) if m_sroa else None}")

    # 2. Leaf RSI/RDI split across zero-literal NK_EX_ARRAY_REP & <=16B flat scalar Copy ctor (incl. --valgrind)
    src_leaf = """module r4_leaf_si_di
use std.io (println)
use std.rt (wrapping_add, wrapping_mul)
struct Pair { a: U64, b: U64 }
@inline(never)
fn leaf_heavy(a0: U64, a1: U64, a2: U64, a3: U64, a4: U64, n: USize) -> U64 {
  var v0 = a0
  var v1 = a1
  var v2 = a2
  var v3 = a3
  var v4 = a4
  var v5 = a0 ^ a1
  var v6 = a1 ^ a2
  var v7 = a2 ^ a3
  var scratch: [U64; 16] = [0u64; 16]
  var i: USize = 0usize
  while i < n {
    let p = Pair(a: wrapping_add(v0, v4), b: wrapping_add(v1, v5))
    scratch[i & 15usize] = wrapping_add(p.a, p.b)
    v0 = wrapping_add(v0, v6)
    v1 = wrapping_add(v1, v7)
    v2 = wrapping_add(v2, scratch[i & 15usize])
    v3 = wrapping_add(v3, v0)
    v4 = wrapping_add(v4, v1)
    v5 = wrapping_add(v5, v2)
    v6 = wrapping_add(v6, v3)
    v7 = wrapping_add(v7, v4)
    i += 1usize
  }
  wrapping_add(wrapping_add(v0 ^ v1, v2 ^ v3), wrapping_add(v4 ^ v5, v6 ^ v7))
}
fn main() io {
  let r = leaf_heavy(3u64, 7u64, 11u64, 19u64, 29u64, 64usize)
  println("{r}")
}
"""
    _, out_leaf, err = build_and_compare(
        compiler, td, "r4_leaf_si_di", src_leaf,
        extra_opt=["--release", "--verify-codegen"],
    )
    check(err is None, "Leaf RSI/RDI across zero-init array + <=16B ctor (--verify-codegen)", err or "")
    _, out_leaf_vg, err_vg = build_and_compare(
        compiler, td, "r4_leaf_si_di_vg", src_leaf,
        extra_opt=["--release", "--valgrind", "--verify-codegen"],
        expect_stdout=out_leaf,
    )
    check(err_vg is None, "Leaf RSI/RDI sound under --valgrind (rep stos clobbers RDI only)", err_vg or "")

    # 3. Single-callsite 1-loop helper with trailing external call inlines cleanly
    src_inl = """module r4_inl_ext1
use std.io (println)
@inline(never)
fn sink(inout acc: [U64; 8]) {
  var k: USize = 0usize
  while k < 8usize {
    acc[k] = acc[k] ^ (acc[(k + 1usize) & 7usize] * 3u64 + 1u64)
    k += 1usize
  }
}
fn prep_and_sink(inout acc: [U64; 8], ref data: Bytes, off: USize) {
  var i: USize = 0usize
  while i < 8usize {
    acc[i] = acc[i] + std.rt.to_u64(data[off + i])
    i += 1usize
  }
  sink(inout acc)
}
fn driver(ref data: Bytes) -> U64 {
  var acc: [U64; 8] = [1u64; 8]
  var off: USize = 0usize
  while off + 8usize <= data.len() {
    prep_and_sink(inout acc, data, off)
    off += 8usize
  }
  acc[0usize] + acc[7usize]
}
fn main() io {
  var b = Bytes.filled(64usize, 5u8)
  let r = driver(b)
  println("{r}")
}
"""
    _, _, err = build_and_compare(
        compiler, td, "r4_inl_ext1", src_inl,
        extra_opt=["--release", "--verify-codegen"],
    )
    check(err is None, "Single-callsite 1-loop ext-call helper opt==no-opt", err or "")
    r_inln = run_cmd([compiler, "build", os.path.join(td, "r4_inl_ext1.swt"), "--release", "--no-cache", "--opt-notes", "-o", os.path.join(td, "r4_inl_ext1_n")])
    check("inlined) callee=prep_and_sink" in (r_inln.stdout + r_inln.stderr),
          "Single-callsite 1-loop helper with trailing external call is inlined",
          (r_inln.stdout + r_inln.stderr)[-400:])

    # 4. Prover A: fixed-length List.filled + nested bounded while + geometric-decay digit loop
    src_pa = """module r4_prover_a
use std.io (println)
use std.rt (to_f64, to_u8)
@inline(never)
fn fmt_digits(v0: Int) -> Int {
  var v = v0
  var tmp: [U8; 32] = [0u8; 32]
  var n: USize = 0usize
  while v > 0 {
    tmp[n] = to_u8(48 + (v % 10))
    v = v / 10
    n += 1usize
  }
  var sum = 0
  while n > 0usize {
    n -= 1usize
    sum += std.rt.to_int(tmp[n])
  }
  sum
}
@inline(never)
fn fill_mat() -> Int {
  let n: USize = 32usize
  let nn = n * n
  var a: List[F64] = List.filled(nn, 0.0)
  var i: USize = 0usize
  while i < n {
    var j: USize = 0usize
    while j < n {
      let av = (i * 131usize + j * 17usize) & 1023usize
      a[i * n + j] = to_f64(av)
      j += 1usize
    }
    i += 1usize
  }
  std.rt.f64_to_int(a[0usize] + a[nn - 1usize])
}
fn main() io {
  println("{fill_mat()}:{fmt_digits(9876543210)}")
}
"""
    _, _, err = build_and_compare(
        compiler, td, "r4_prover_a", src_pa,
        extra_opt=["--release", "--verify-codegen"],
    )
    check(err is None, "Prover A: List.filled + nested while + geom-decay opt==no-opt", err or "")
    r_pan = run_cmd([compiler, "build", os.path.join(td, "r4_prover_a.swt"), "--release", "--no-cache", "--opt-notes", "-o", os.path.join(td, "r4_prover_a_n")])
    pan_txt = r_pan.stdout + r_pan.stderr
    check("bounds-check] fmt_digits:" not in pan_txt,
          "Prover A: geometric-decay eliminates all tmp[n] bounds checks in fmt_digits", pan_txt)
    check("bounds-check] fill_mat:" not in pan_txt,
          "Prover A: fixed-length List.filled eliminates a[i*n+j] bounds checks in fill_mat", pan_txt)

    # 4b. Negative soundness tests for Prover A (MUST STILL TRAP!)
    for neg_name, neg_src in [
        ("r4_neg_trunc", """module r4_neg_trunc
fn main() io {
  let n: USize = 16usize
  var a: List[Int] = List.filled(n, 0)
  a.truncate(2usize)
  var i: USize = 0usize
  while i < n {
    a[i] = 1
    i += 1usize
  }
}
"""),
        ("r4_neg_geom_small", """module r4_neg_geom_small
use std.rt (to_u8)
@inline(never)
fn bad_digits(v0: Int) -> Int {
  var v = v0
  var tmp: [U8; 4] = [0u8; 4]
  var n: USize = 0usize
  while v > 0 {
    tmp[n] = to_u8(48 + (v % 10))
    v = v / 10
    n += 1usize
  }
  std.rt.to_int(tmp[0usize])
}
fn main() io {
  let _ = bad_digits(1234567)
}
"""),
    ]:
        sf = os.path.join(td, f"{neg_name}.swt")
        bf = os.path.join(td, f"{neg_name}_bin")
        with open(sf, "w") as f:
            f.write(neg_src)
        rb = run_cmd([compiler, "build", sf, "--release", "--no-cache", "-o", bf])
        check(rb.returncode == 0, f"Prover A negative {neg_name}: builds", rb.stderr)
        rr = run_cmd([bf])
        check(rr.returncode != 0, f"Prover A negative {neg_name}: MUST trap on OOB", f"rc={rr.returncode}")

    # 5. Prover B: Const-array element bounds + visited-DFS worklist BCE (positive + negative)
    src_dfs_ok = """module r4_dfs_ok
use std.io (println)
use std.rt (wrapping_add)
struct St { op: U8, x: USize, y: USize }
fn make_tbl() -> [St; 6] {
  [
    St(op: 3u8, x: 1usize, y: 3usize),
    St(op: 0u8, x: 0usize, y: 0usize),
    St(op: 4u8, x: 5usize, y: 0usize),
    St(op: 0u8, x: 0usize, y: 0usize),
    St(op: 4u8, x: 5usize, y: 0usize),
    St(op: 5u8, x: 0usize, y: 0usize)
  ]
}
fn add_st(ref tbl: [St; 6], inout list: [USize; 6], inout len: USize, inout vis: [U32; 6], gen: U32, pc: USize) {
  var stack: [USize; 16] = [0usize; 16]
  var sp: USize = 0usize
  stack[sp] = pc
  sp += 1usize
  while sp > 0usize {
    sp -= 1usize
    let s = stack[sp]
    if vis[s] == gen { continue }
    vis[s] = gen
    let st = tbl[s]
    if st.op == 3u8 {
      stack[sp] = st.y
      sp += 1usize
      stack[sp] = st.x
      sp += 1usize
    } else if st.op == 4u8 {
      stack[sp] = st.x
      sp += 1usize
    } else {
      list[len] = s
      len += 1usize
    }
  }
}
@inline(never)
fn run_dfs(ref tbl: [St; 6], inout vis: [U32; 6], inout gen_io: U32) -> USize {
  var cur: [USize; 6] = [0usize; 6]
  var nxt: [USize; 6] = [0usize; 6]
  var cur_len: USize = 0usize
  gen_io = wrapping_add(gen_io, 1u32)
  add_st(tbl, inout cur, inout cur_len, inout vis, gen_io, 0usize)
  var nxt_len: USize = 0usize
  gen_io = wrapping_add(gen_io, 1u32)
  var k: USize = 0usize
  while k < cur_len {
    let s = cur[k]
    let st = tbl[s]
    if st.op == 0u8 {
      add_st(tbl, inout nxt, inout nxt_len, inout vis, gen_io, s + 1usize)
    }
    k += 1usize
  }
  nxt_len
}
fn main() io {
  let tbl = make_tbl()
  var vis: [U32; 6] = [0u32; 6]
  var gen: U32 = 0u32
  println("{run_dfs(tbl, inout vis, inout gen)}")
}
"""
    _, _, err = build_and_compare(
        compiler, td, "r4_dfs_ok", src_dfs_ok,
        extra_opt=["--release", "--verify-codegen"],
        expect_stdout="1",
    )
    check(err is None, "Prover B: const-DFS worklist BCE opt==no-opt", err or "")
    r_dfsn = run_cmd([compiler, "build", os.path.join(td, "r4_dfs_ok.swt"), "--release", "--no-cache", "--opt-notes", "-o", os.path.join(td, "r4_dfs_ok_n")])
    dfsn_txt = r_dfsn.stdout + r_dfsn.stderr
    check("bounds-check] add_st:" not in dfsn_txt and "bounds-check] run_dfs:" not in dfsn_txt,
          "Prover B: eliminates all bounds checks in add_st and run_dfs", dfsn_txt)

    # 5b. Negative soundness tests for Prover B (MUST STILL TRAP!)
    for neg_name, bad_patch in [
        ("r4_dfs_bad_edge", ("St(op: 4u8, x: 5usize, y: 0usize)", "St(op: 4u8, x: 9usize, y: 0usize)")),
        ("r4_dfs_bad_stack", ("var stack: [USize; 16] = [0usize; 16]", "var stack: [USize; 1] = [0usize; 1]")),
        ("r4_dfs_bad_pc", ("St(op: 5u8, x: 0usize, y: 0usize)", "St(op: 0u8, x: 0usize, y: 0usize)")),
    ]:
        bad_src = src_dfs_ok.replace("module r4_dfs_ok", f"module {neg_name}").replace(bad_patch[0], bad_patch[1], 1)
        if neg_name == "r4_dfs_bad_pc":
            bad_src = bad_src.replace("add_st(tbl, inout cur, inout cur_len, inout vis, gen_io, 0usize)",
                                      "add_st(tbl, inout cur, inout cur_len, inout vis, gen_io, 5usize)")
        sf = os.path.join(td, f"{neg_name}.swt")
        bf = os.path.join(td, f"{neg_name}_bin")
        with open(sf, "w") as f:
            f.write(bad_src)
        rb = run_cmd([compiler, "build", sf, "--release", "--no-cache", "-o", bf])
        check(rb.returncode == 0, f"Prover B negative {neg_name}: builds", rb.stderr)
        rr = run_cmd([bf])
        check(rr.returncode != 0, f"Prover B negative {neg_name}: MUST trap on OOB", f"rc={rr.returncode}")

    # 6. Track (3c): Immortal b"..." literal guard in opt_unique_list (CoW safety!)
    src_bytes_guard = """module r4_immortal_bytes_guard
use std.io (println)
@inline(never)
fn mutate_lit(k: USize) -> Int {
  var b = b"hello world"
  let orig = b"hello world"
  var i: USize = 0usize
  while i < k {
    b[i] = b[i] + 1u8
    i += 1usize
  }
  std.rt.to_int(orig[0usize]) * 1000 + std.rt.to_int(b[0usize])
}
fn main() io {
  let r1 = mutate_lit(5usize)
  let r2 = mutate_lit(5usize)
  println("{r1}:{r2}")
}
"""
    _, _, err = build_and_compare(
        compiler, td, "r4_immortal_bytes_guard", src_bytes_guard,
        extra_opt=["--release", "--verify-codegen", "--check-leaks"],
        expect_stdout="104105:104105",
    )
    check(err is None, "Track (3c): b\"...\" literal mutation preserves CoW immutability", err or "")

    # 7. Adversarial Soundness Regressions for #620 (All 14 P0 bugs: Prover A, Prover B, T2 Leaf RSI/RDI)
    dfs_hdr = """use std.rt (wrapping_add)
struct St { op: U8, x: USize, y: USize }
fn make_tbl() -> [St; 6] {
  [
    St(op: 3u8, x: 1usize, y: 3usize),
    St(op: 0u8, x: 0usize, y: 0usize),
    St(op: 4u8, x: 5usize, y: 0usize),
    St(op: 0u8, x: 0usize, y: 0usize),
    St(op: 4u8, x: 5usize, y: 0usize),
    St(op: 5u8, x: 0usize, y: 0usize)
  ]
}
fn add_st(ref tbl: [St; 6], inout list: [USize; 6], inout len: USize, inout vis: [U32; 6], gen: U32, pc: USize) {
  var stack: [USize; 16] = [0usize; 16]
  var sp: USize = 0usize
  stack[sp] = pc
  sp += 1usize
  while sp > 0usize {
    sp -= 1usize
    let s = stack[sp]
    if vis[s] == gen { continue }
    vis[s] = gen
    let st = tbl[s]
    if st.op == 3u8 {
      stack[sp] = st.y
      sp += 1usize
      stack[sp] = st.x
      sp += 1usize
    } else if st.op == 4u8 {
      stack[sp] = st.x
      sp += 1usize
    } else {
      list[len] = s
      len += 1usize
    }
  }
}
"""

    adv_trap_cases = [
        # Bug #1: BIN_BITAND exactness
        ("r4_adv_bitand_sub", """module r4_adv_bitand_sub
@inline(never)
fn f() -> USize {
  let a: USize = 1usize
  let b: USize = 2usize
  (a & b) - 1usize
}
fn main() io { let _ = f() }
"""),
        ("r4_adv_bitand_filled", """module r4_adv_bitand_filled
@inline(never)
fn f() -> Int {
  let a: USize = 1usize
  let b: USize = 2usize
  var xs: List[Int] = List.filled((a & b) + 1usize, 7)
  var i: USize = 0usize
  var sum = 0
  while i < 2usize {
    sum += xs[i]
    i += 1usize
  }
  sum
}
fn main() io { let _ = f() }
"""),
        # Bug #2: NK_EX_ARG is_inout (flags & 2) + SF_ADDR_TAKEN on List.filled / zeroed_bytes
        ("r4_adv_inout_list_shrink", """module r4_adv_inout_list_shrink
@inline(never)
fn shrink(inout xs: List[Int]) { xs.truncate(2usize) }
fn main() io {
  var a: List[Int] = List.filled(16usize, 1)
  shrink(inout a)
  var i: USize = 0usize
  while i < 16usize {
    a[i] = 2
    i += 1usize
  }
}
"""),
        ("r4_adv_inout_bytes_shrink", """module r4_adv_inout_bytes_shrink
use std.rt (zeroed_bytes)
@inline(never)
fn shrink_b(inout bs: Bytes) { bs.truncate(2usize) }
fn main() io {
  var b: Bytes = zeroed_bytes(16usize)
  shrink_b(inout b)
  var i: USize = 0usize
  while i < 16usize {
    b[i] = 1u8
    i += 1usize
  }
}
"""),
        # Bug #3: Non-dfs_fn calls mutating vis/gen between add_st calls
        ("r4_adv_dfs_reset_vis", "module r4_adv_dfs_reset_vis\n" + dfs_hdr + """
@inline(never)
fn reset_vis(inout v: [U32; 6]) {
  var i: USize = 0usize
  while i < 6usize { v[i] = 0u32; i += 1usize }
}
@inline(never)
fn run(ref tbl: [St; 6], inout vis: [U32; 6], gen: U32) -> USize {
  var cur: [USize; 6] = [0usize; 6]
  var cur_len: USize = 0usize
  add_st(tbl, inout cur, inout cur_len, inout vis, gen, 0usize)
  reset_vis(inout vis)
  add_st(tbl, inout cur, inout cur_len, inout vis, gen, 0usize)
  reset_vis(inout vis)
  add_st(tbl, inout cur, inout cur_len, inout vis, gen, 0usize)
  reset_vis(inout vis)
  add_st(tbl, inout cur, inout cur_len, inout vis, gen, 0usize)
  cur_len
}
fn main() io {
  let tbl = make_tbl()
  var vis: [U32; 6] = [0u32; 6]
  let _ = run(tbl, inout vis, 1u32)
}
"""),
        ("r4_adv_dfs_bump_gen", "module r4_adv_dfs_bump_gen\n" + dfs_hdr + """
@inline(never)
fn bump_gen(inout g: U32) { g = wrapping_add(g, 1u32) }
@inline(never)
fn run(ref tbl: [St; 6], inout vis: [U32; 6], inout gen: U32) -> USize {
  var cur: [USize; 6] = [0usize; 6]
  var cur_len: USize = 0usize
  add_st(tbl, inout cur, inout cur_len, inout vis, gen, 0usize)
  bump_gen(inout gen)
  add_st(tbl, inout cur, inout cur_len, inout vis, gen, 0usize)
  bump_gen(inout gen)
  add_st(tbl, inout cur, inout cur_len, inout vis, gen, 0usize)
  bump_gen(inout gen)
  add_st(tbl, inout cur, inout cur_len, inout vis, gen, 0usize)
  cur_len
}
fn main() io {
  let tbl = make_tbl()
  var vis: [U32; 6] = [0u32; 6]
  var gen: U32 = 1u32
  let _ = run(tbl, inout vis, inout gen)
}
"""),
        # Bug #4: Loop back-edge epoch unsoundness (4 variants including branch-alternating)
        ("r4_adv_dfs_loop_gen", "module r4_adv_dfs_loop_gen\n" + dfs_hdr + """
@inline(never)
fn run(ref tbl: [St; 6], inout vis: [U32; 6], inout gen_io: U32) -> USize {
  var cur: [USize; 6] = [0usize; 6]
  var cur_len: USize = 0usize
  var it = 0
  while it < 4 {
    gen_io = wrapping_add(gen_io, 1u32)
    add_st(tbl, inout cur, inout cur_len, inout vis, gen_io, 0usize)
    it += 1
  }
  cur_len
}
fn main() io {
  let tbl = make_tbl()
  var vis: [U32; 6] = [0u32; 6]
  var gen: U32 = 0u32
  let _ = run(tbl, inout vis, inout gen)
}
"""),
        ("r4_adv_dfs_loop_vis", "module r4_adv_dfs_loop_vis\n" + dfs_hdr + """
@inline(never)
fn run(ref tbl: [St; 6], inout vis: [U32; 6], gen_io: U32) -> USize {
  var cur: [USize; 6] = [0usize; 6]
  var cur_len: USize = 0usize
  var it = 0
  while it < 4 {
    add_st(tbl, inout cur, inout cur_len, inout vis, gen_io, 0usize)
    vis[0usize] = 0u32
    vis[1usize] = 0u32
    vis[3usize] = 0u32
    it += 1
  }
  cur_len
}
fn main() io {
  let tbl = make_tbl()
  var vis: [U32; 6] = [0u32; 6]
  let _ = run(tbl, inout vis, 1u32)
}
"""),
        ("r4_adv_dfs_loop_clear_v", "module r4_adv_dfs_loop_clear_v\n" + dfs_hdr + """
@inline(never)
fn clear_v(inout v: [U32; 6]) {
  var i: USize = 0usize
  while i < 6usize { v[i] = 0u32; i += 1usize }
}
@inline(never)
fn run(ref tbl: [St; 6], inout vis: [U32; 6], gen_io: U32) -> USize {
  var cur: [USize; 6] = [0usize; 6]
  var cur_len: USize = 0usize
  var it = 0
  while it < 4 {
    clear_v(inout vis)
    add_st(tbl, inout cur, inout cur_len, inout vis, gen_io, 0usize)
    it += 1
  }
  cur_len
}
fn main() io {
  let tbl = make_tbl()
  var vis: [U32; 6] = [0u32; 6]
  let _ = run(tbl, inout vis, 1u32)
}
"""),
        ("r4_adv_dfs_loop_branch_gen", "module r4_adv_dfs_loop_branch_gen\n" + dfs_hdr + """
@inline(never)
fn run(ref tbl: [St; 6], inout vis: [U32; 6], inout gen_io: U32) -> USize {
  var cur: [USize; 6] = [0usize; 6]
  var cur_len: USize = 0usize
  var it = 0
  while it < 8 {
    if (it & 1) == 1 {
      gen_io = wrapping_add(gen_io, 1u32)
    } else {
      add_st(tbl, inout cur, inout cur_len, inout vis, gen_io, 0usize)
    }
    it += 1
  }
  cur_len
}
fn main() io {
  let tbl = make_tbl()
  var vis: [U32; 6] = [0u32; 6]
  var gen: U32 = 1u32
  let _ = run(tbl, inout vis, inout gen)
}
"""),
        # Bug #5: NK_EX_IF branch leak + skipped AST nodes (for / match in other fn)
        ("r4_adv_dfs_if_leak", "module r4_adv_dfs_if_leak\n" + dfs_hdr + """
@inline(never)
fn run(ref tbl: [St; 6], inout vis: [U32; 6], inout gen_io: U32, flag: Bool) -> USize {
  var cur: [USize; 6] = [0usize; 6]
  var cur_len: USize = 0usize
  gen_io = wrapping_add(gen_io, 1u32)
  add_st(tbl, inout cur, inout cur_len, inout vis, gen_io, 0usize)
  if flag { cur_len = 0usize }
  gen_io = wrapping_add(gen_io, 1u32)
  add_st(tbl, inout cur, inout cur_len, inout vis, gen_io, 0usize)
  if flag { cur_len = 0usize }
  gen_io = wrapping_add(gen_io, 1u32)
  add_st(tbl, inout cur, inout cur_len, inout vis, gen_io, 0usize)
  if flag { cur_len = 0usize }
  gen_io = wrapping_add(gen_io, 1u32)
  add_st(tbl, inout cur, inout cur_len, inout vis, gen_io, 0usize)
  cur_len
}
fn main() io {
  let tbl = make_tbl()
  var vis: [U32; 6] = [0u32; 6]
  var gen: U32 = 0u32
  let _ = run(tbl, inout vis, inout gen, false)
}
"""),
        ("r4_adv_dfs_for_bad_pc", "module r4_adv_dfs_for_bad_pc\n" + dfs_hdr + """
@inline(never)
fn run(ref tbl: [St; 6], inout vis: [U32; 6], gen_io: U32) -> USize {
  var cur: [USize; 6] = [0usize; 6]
  var cur_len: USize = 0usize
  add_st(tbl, inout cur, inout cur_len, inout vis, gen_io, 0usize)
  for _i in 0usize..1usize {
    add_st(tbl, inout cur, inout cur_len, inout vis, gen_io, 99usize)
  }
  cur_len
}
fn main() io {
  let tbl = make_tbl()
  var vis: [U32; 6] = [0u32; 6]
  let _ = run(tbl, inout vis, 1u32)
}
"""),
        ("r4_adv_dfs_match_other_fn", "module r4_adv_dfs_match_other_fn\n" + dfs_hdr + """
@inline(never)
fn good(ref tbl: [St; 6], inout vis: [U32; 6], gen_io: U32) -> USize {
  var cur: [USize; 6] = [0usize; 6]
  var cur_len: USize = 0usize
  add_st(tbl, inout cur, inout cur_len, inout vis, gen_io, 0usize)
  cur_len
}
@inline(never)
fn sneaky(ref tbl: [St; 6], inout vis: [U32; 6], gen_io: U32, x: Int) -> USize {
  var cur: [USize; 6] = [0usize; 6]
  var cur_len: USize = 0usize
  match x {
    0 { add_st(tbl, inout cur, inout cur_len, inout vis, gen_io, 99usize) }
    _ {}
  }
  cur_len
}
fn main() io {
  let tbl = make_tbl()
  var vis: [U32; 6] = [0u32; 6]
  let _ = good(tbl, inout vis, 1u32)
  let _ = sneaky(tbl, inout vis, 2u32, 0)
}
"""),
        # Bug #6: Param inout cur / inout cur_len + corrupt_cur / corrupt_len
        ("r4_adv_dfs_param_cur", "module r4_adv_dfs_param_cur\n" + dfs_hdr + """
@inline(never)
fn run(ref tbl: [St; 6], inout cur: [USize; 6], inout vis: [U32; 6], gen_io: U32) -> U8 {
  var cur_len: USize = 0usize
  add_st(tbl, inout cur, inout cur_len, inout vis, gen_io, 0usize)
  tbl[cur[5usize]].op
}
fn main() io {
  let tbl = make_tbl()
  var cur: [USize; 6] = [99usize; 6]
  var vis: [U32; 6] = [0u32; 6]
  let _ = run(tbl, inout cur, inout vis, 1u32)
}
"""),
        ("r4_adv_dfs_param_len", "module r4_adv_dfs_param_len\n" + dfs_hdr + """
@inline(never)
fn run(ref tbl: [St; 6], inout cur_len: USize, inout vis: [U32; 6], gen_io: U32) -> USize {
  var cur: [USize; 6] = [0usize; 6]
  var k: USize = 0usize
  var acc: USize = 0usize
  while k < cur_len {
    acc += cur[k]
    k += 1usize
  }
  add_st(tbl, inout cur, inout cur_len, inout vis, gen_io, 0usize)
  acc
}
fn main() io {
  let tbl = make_tbl()
  var vis: [U32; 6] = [0u32; 6]
  var cur_len: USize = 100usize
  let _ = run(tbl, inout cur_len, inout vis, 1u32)
}
"""),
        ("r4_adv_dfs_corrupt_len", "module r4_adv_dfs_corrupt_len\n" + dfs_hdr + """
@inline(never)
fn corrupt_len(inout n: USize) { n = 100usize }
@inline(never)
fn run(ref tbl: [St; 6], inout vis: [U32; 6], gen_io: U32) -> USize {
  var cur: [USize; 6] = [0usize; 6]
  var cur_len: USize = 0usize
  add_st(tbl, inout cur, inout cur_len, inout vis, gen_io, 0usize)
  corrupt_len(inout cur_len)
  var k: USize = 0usize
  var acc: USize = 0usize
  while k < cur_len {
    acc += cur[k]
    k += 1usize
  }
  acc
}
fn main() io {
  let tbl = make_tbl()
  var vis: [U32; 6] = [0u32; 6]
  let _ = run(tbl, inout vis, 1u32)
}
"""),
        ("r4_adv_dfs_corrupt_cur", "module r4_adv_dfs_corrupt_cur\n" + dfs_hdr + """
@inline(never)
fn corrupt_cur(inout c: [USize; 6]) { c[0usize] = 99usize }
@inline(never)
fn run(ref tbl: [St; 6], inout vis: [U32; 6], gen_io: U32) -> U8 {
  var cur: [USize; 6] = [0usize; 6]
  var cur_len: USize = 0usize
  add_st(tbl, inout cur, inout cur_len, inout vis, gen_io, 0usize)
  corrupt_cur(inout cur)
  tbl[cur[0usize]].op
}
fn main() io {
  let tbl = make_tbl()
  var vis: [U32; 6] = [0u32; 6]
  let _ = run(tbl, inout vis, 1u32)
}
"""),
        # Bug #7: Unguarded if conditions in dfs_fn (mutating call + OOB index in cond)
        ("r4_adv_dfs_evil_cond", """module r4_adv_dfs_evil_cond
struct St { op: U8, x: USize, y: USize }
fn make_tbl() -> [St; 6] {
  [
    St(op: 3u8, x: 1usize, y: 3usize),
    St(op: 0u8, x: 0usize, y: 0usize),
    St(op: 4u8, x: 5usize, y: 0usize),
    St(op: 0u8, x: 0usize, y: 0usize),
    St(op: 4u8, x: 5usize, y: 0usize),
    St(op: 5u8, x: 0usize, y: 0usize)
  ]
}
@inline(never)
fn evil_cond(inout n: USize) -> Bool { n = 100usize; false }
fn add_st(ref tbl: [St; 6], inout list: [USize; 6], inout len: USize, inout vis: [U32; 6], gen: U32, pc: USize) {
  var stack: [USize; 16] = [0usize; 16]
  var sp: USize = 0usize
  stack[sp] = pc
  sp += 1usize
  while sp > 0usize {
    sp -= 1usize
    let s = stack[sp]
    if vis[s] == gen { continue }
    vis[s] = gen
    let st = tbl[s]
    if st.op == 3u8 {
      stack[sp] = st.y
      sp += 1usize
      stack[sp] = st.x
      sp += 1usize
    } else if evil_cond(inout len) {
      stack[sp] = st.x
      sp += 1usize
    } else {
      list[len] = s
      len += 1usize
    }
  }
}
fn main() io {
  let tbl = make_tbl()
  var cur: [USize; 6] = [0usize; 6]
  var cur_len: USize = 0usize
  var vis: [U32; 6] = [0u32; 6]
  add_st(tbl, inout cur, inout cur_len, inout vis, 1u32, 0usize)
}
"""),
        ("r4_adv_dfs_cond_oob", """module r4_adv_dfs_cond_oob
struct St { op: U8, x: USize, y: USize }
fn make_tbl() -> [St; 6] {
  [
    St(op: 3u8, x: 1usize, y: 3usize),
    St(op: 0u8, x: 0usize, y: 0usize),
    St(op: 4u8, x: 5usize, y: 0usize),
    St(op: 0u8, x: 0usize, y: 0usize),
    St(op: 4u8, x: 5usize, y: 0usize),
    St(op: 5u8, x: 0usize, y: 0usize)
  ]
}
fn add_st(ref tbl: [St; 6], inout list: [USize; 6], inout len: USize, inout vis: [U32; 6], gen: U32, pc: USize) {
  var stack: [USize; 16] = [0usize; 16]
  var sp: USize = 0usize
  stack[sp] = pc
  sp += 1usize
  while sp > 0usize {
    sp -= 1usize
    let s = stack[sp]
    if vis[s] == gen { continue }
    vis[s] = gen
    let st = tbl[s]
    if vis[s + 99usize] == 12345u32 {
      stack[sp] = st.x
      sp += 1usize
    } else {
      list[len] = s
      len += 1usize
    }
  }
}
fn main() io {
  let tbl = make_tbl()
  var cur: [USize; 6] = [0usize; 6]
  var cur_len: USize = 0usize
  var vis: [U32; 6] = [0u32; 6]
  add_st(tbl, inout cur, inout cur_len, inout vis, 1u32, 0usize)
}
"""),
        # Bug #8: Stale cs.elem_sym after cs.s_sym update
        ("r4_adv_dfs_stale_elem", "module r4_adv_dfs_stale_elem\n" + dfs_hdr + """
@inline(never)
fn run(ref tbl: [St; 6], inout vis: [U32; 6], inout gen_io: U32) -> USize {
  var cur: [USize; 6] = [0usize; 6]
  var nxt: [USize; 6] = [0usize; 6]
  var cur_len: USize = 0usize
  gen_io = wrapping_add(gen_io, 1u32)
  add_st(tbl, inout cur, inout cur_len, inout vis, gen_io, 1usize)
  add_st(tbl, inout cur, inout cur_len, inout vis, gen_io, 5usize)
  var nxt_len: USize = 0usize
  gen_io = wrapping_add(gen_io, 1u32)
  let s1 = cur[0usize]
  let st1 = tbl[s1]
  let s2 = cur[1usize]
  if st1.op == 0u8 {
    add_st(tbl, inout nxt, inout nxt_len, inout vis, gen_io, s2 + 1usize)
  }
  nxt_len
}
fn main() io {
  let tbl = make_tbl()
  var vis: [U32; 6] = [0u32; 6]
  var gen: U32 = 0u32
  let _ = run(tbl, inout vis, inout gen)
}
"""),
        # Bug #9: Overwritten cs.gen_sym with two distinct gen vars
        ("r4_adv_dfs_two_gens", "module r4_adv_dfs_two_gens\n" + dfs_hdr + """
@inline(never)
fn run(ref tbl: [St; 6], inout vis: [U32; 6]) -> USize {
  var cur: [USize; 6] = [0usize; 6]
  var cur_len: USize = 0usize
  var g1: U32 = 1u32
  var g2: U32 = 100u32
  add_st(tbl, inout cur, inout cur_len, inout vis, g1, 0usize)
  g1 = wrapping_add(g1, 1u32)
  add_st(tbl, inout cur, inout cur_len, inout vis, g1, 0usize)
  g1 = wrapping_add(g1, 1u32)
  add_st(tbl, inout cur, inout cur_len, inout vis, g1, 0usize)
  g1 = wrapping_add(g1, 1u32)
  add_st(tbl, inout cur, inout cur_len, inout vis, g1, 0usize)
  var tmp: [USize; 6] = [0usize; 6]
  var tmp_len: USize = 0usize
  add_st(tbl, inout tmp, inout tmp_len, inout vis, g2, 0usize)
  cur_len
}
fn main() io {
  let tbl = make_tbl()
  var vis: [U32; 6] = [0u32; 6]
  let _ = run(tbl, inout vis)
}
"""),
        # #625 Bug 1: NK_ST_CONT in NK_EX_WHILE fixpoint
        ("r4_adv_dfs_while_continue", "module r4_adv_dfs_while_continue\n" + dfs_hdr + """
@inline(never)
fn run(ref tbl: [St; 6], inout vis: [U32; 6], inout gen_io: U32) -> USize {
  var cur: [USize; 6] = [0usize; 6]
  var cur_len: USize = 0usize
  var it = 0
  while it < 4 {
    gen_io = wrapping_add(gen_io, 1u32)
    add_st(tbl, inout cur, inout cur_len, inout vis, gen_io, 0usize)
    if it < 3 {
      it += 1
      continue
    }
    cur_len = 0usize
    it += 1
  }
  cur_len
}
fn main() io {
  let tbl = make_tbl()
  var vis: [U32; 6] = [0u32; 6]
  var gen: U32 = 0u32
  let _ = run(tbl, inout vis, inout gen)
}
"""),
        # #625 Bug 2: NK_ST_BREAK in NK_EX_WHILE exit state
        ("r4_adv_dfs_while_break", "module r4_adv_dfs_while_break\n" + dfs_hdr + """
@inline(never)
fn run(ref tbl: [St; 6], inout vis: [U32; 6], inout gen_io: U32, b: Bool) -> USize {
  var cur: [USize; 6] = [0usize; 6]
  var cur_len: USize = 0usize
  var it = 0
  while it < 1 {
    gen_io = wrapping_add(gen_io, 1u32)
    add_st(tbl, inout cur, inout cur_len, inout vis, gen_io, 0usize)
    if b { break }
    cur_len = 0usize
    it += 1
  }
  it = 0
  while it < 1 {
    gen_io = wrapping_add(gen_io, 1u32)
    add_st(tbl, inout cur, inout cur_len, inout vis, gen_io, 0usize)
    if b { break }
    cur_len = 0usize
    it += 1
  }
  it = 0
  while it < 1 {
    gen_io = wrapping_add(gen_io, 1u32)
    add_st(tbl, inout cur, inout cur_len, inout vis, gen_io, 0usize)
    if b { break }
    cur_len = 0usize
    it += 1
  }
  it = 0
  while it < 1 {
    gen_io = wrapping_add(gen_io, 1u32)
    add_st(tbl, inout cur, inout cur_len, inout vis, gen_io, 0usize)
    if b { break }
    cur_len = 0usize
    it += 1
  }
  cur_len
}
fn main() io {
  let tbl = make_tbl()
  var vis: [U32; 6] = [0u32; 6]
  var gen: U32 = 0u32
  let _ = run(tbl, inout vis, inout gen, true)
}
"""),
        # #625 Bug 3a: unsafe fn addr_of(vis) aliasing
        ("r4_adv_dfs_unsafe_fn_addr", "module r4_adv_dfs_unsafe_fn_addr\nuse std.rt (addr_of, store_u32)\n" + dfs_hdr + """
@inline(never)
fn wipe(vp: RawPtr) unsafe {
  var i: USize = 0usize
  while i < 6usize {
    store_u32(vp, i * 4usize, 0u32)
    i += 1usize
  }
}
@inline(never)
fn run(ref tbl: [St; 6], inout vis: [U32; 6], gen: U32) unsafe -> USize {
  var cur: [USize; 6] = [0usize; 6]
  var cur_len: USize = 0usize
  let vp = addr_of(vis[0usize])
  add_st(tbl, inout cur, inout cur_len, inout vis, gen, 0usize)
  wipe(vp)
  add_st(tbl, inout cur, inout cur_len, inout vis, gen, 0usize)
  wipe(vp)
  add_st(tbl, inout cur, inout cur_len, inout vis, gen, 0usize)
  wipe(vp)
  add_st(tbl, inout cur, inout cur_len, inout vis, gen, 0usize)
  cur_len
}
fn main() io {
  let tbl = make_tbl()
  var vis: [U32; 6] = [0u32; 6]
  unsafe { let _ = run(tbl, inout vis, 1u32) }
}
"""),
        # #625 Bug 3b: sneaky ref-helper mutating vis via internal unsafe block
        ("r4_adv_dfs_ref_unsafe_wipe", "module r4_adv_dfs_ref_unsafe_wipe\nuse std.rt (addr_of, store_u32)\n" + dfs_hdr + """
@inline(never)
fn sneaky_wipe(ref v: [U32; 6]) {
  unsafe {
    let vp = addr_of(v[0usize])
    var i: USize = 0usize
    while i < 6usize {
      store_u32(vp, i * 4usize, 0u32)
      i += 1usize
    }
  }
}
@inline(never)
fn run(ref tbl: [St; 6], inout vis: [U32; 6], gen: U32) -> USize {
  var cur: [USize; 6] = [0usize; 6]
  var cur_len: USize = 0usize
  add_st(tbl, inout cur, inout cur_len, inout vis, gen, 0usize)
  sneaky_wipe(vis)
  add_st(tbl, inout cur, inout cur_len, inout vis, gen, 0usize)
  sneaky_wipe(vis)
  add_st(tbl, inout cur, inout cur_len, inout vis, gen, 0usize)
  sneaky_wipe(vis)
  add_st(tbl, inout cur, inout cur_len, inout vis, gen, 0usize)
  cur_len
}
fn main() io {
  let tbl = make_tbl()
  var vis: [U32; 6] = [0u32; 6]
  let _ = run(tbl, inout vis, 1u32)
}
"""),
    ]
    for adv_name, adv_src in adv_trap_cases:
        sf = os.path.join(td, f"{adv_name}.swt")
        bf = os.path.join(td, f"{adv_name}_bin")
        with open(sf, "w") as f:
            f.write(adv_src)
        rb = run_cmd([compiler, "build", sf, "--release", "--no-cache", "-o", bf])
        check(rb.returncode == 0, f"Adversarial trap {adv_name}: builds", rb.stderr)
        rr = run_cmd([bf])
        check(rr.returncode == 101, f"Adversarial trap {adv_name}: MUST trap with rc=101 (no OOB/SIGSEGV)", f"rc={rr.returncode}")

    # Bugs #10..#14: T2 Regalloc leaf RSI/RDI silent-clobber regressions (opt == no-opt + --verify-codegen)
    src_t2_adv = """module r4_adv_t2_leaf_clobbers
use std.io (println)
use std.rt (wrapping_add, wrapping_mul, f64_to_int)

struct Pair { a: U64, b: U64 }
struct Holder { arr: [U64; 16], p: Pair }
struct Big { a: U64, b: U64, c: U64 }

// Bug #10: [true; 4], [0.0; 4], [1.5; 4], ['\\0'; 16] hit nonzero array_rep clobbering RSI
@inline(never)
fn leaf_array_rep_types(x0: U64, x1: U64, x2: U64, x3: U64, x4: U64, x5: U64) -> U64 {
  var a = x0
  var b = x1
  var c = x2
  var d = x3
  var e = x4
  var f = x5
  var g = wrapping_add(x0, 1u64)
  var h = wrapping_add(x1, 2u64)
  var k = wrapping_add(x2, 3u64)
  var i = 0
  while i < 8 {
    let ba: [Bool; 4] = [true; 4]
    let bf: [Bool; 4] = [false; 4]
    let fa: [F64; 4] = [0.0; 4]
    let fb: [F64; 4] = [1.5; 4]
    let ca: [Char; 16] = ['\\0'; 16]
    a = wrapping_add(a, if ba[0usize] { 1u64 } else { 0u64 })
    b = wrapping_add(b, if bf[0usize] { 1u64 } else { 2u64 })
    c = wrapping_add(c, std.rt.to_u64(f64_to_int(fa[0usize] + fb[1usize] * 2.0)))
    d = wrapping_add(d, if ca[0usize] == '\\0' { 3u64 } else { 0u64 })
    e = wrapping_add(e, a ^ b)
    f = wrapping_add(f, c ^ d)
    g = wrapping_add(g, e ^ f)
    h = wrapping_add(h, g ^ k)
    k = wrapping_add(k, h ^ a)
    i += 1
  }
  a ^ wrapping_mul(b, 3u64) ^ wrapping_mul(c, 5u64) ^ wrapping_mul(d, 7u64) ^ wrapping_mul(e, 11u64) ^ wrapping_mul(f, 13u64) ^ wrapping_mul(g, 17u64) ^ wrapping_mul(h, 19u64) ^ wrapping_mul(k, 23u64)
}

// Bug #11: @align(64) var scratch = [0u64; 16] and @align(64) let p = Pair(...)
@inline(never)
fn leaf_overaligned(x0: U64, x1: U64, x2: U64, x3: U64, x4: U64, x5: U64) -> U64 {
  var a = x0
  var b = x1
  var c = x2
  var d = x3
  var e = x4
  var f = x5
  var g = wrapping_add(x0, 7u64)
  var h = wrapping_add(x1, 11u64)
  var k = wrapping_add(x2, 13u64)
  var i = 0
  while i < 8 {
    @align(64) var scratch: [U64; 16] = [0u64; 16]
    @align(64) let p = Pair(a: a, b: b)
    scratch[std.rt.to_usize(a & 15u64)] = p.a ^ p.b
    a = wrapping_add(a, scratch[std.rt.to_usize(a & 15u64)] ^ 1u64)
    b = wrapping_add(b, a ^ c)
    c = wrapping_add(c, b ^ d)
    d = wrapping_add(d, c ^ e)
    e = wrapping_add(e, d ^ f)
    f = wrapping_add(f, e ^ g)
    g = wrapping_add(g, f ^ h)
    h = wrapping_add(h, g ^ k)
    k = wrapping_add(k, h ^ a)
    i += 1
  }
  a ^ wrapping_mul(b, 3u64) ^ wrapping_mul(c, 5u64) ^ wrapping_mul(d, 7u64) ^ wrapping_mul(e, 11u64) ^ wrapping_mul(f, 13u64) ^ wrapping_mul(g, 17u64) ^ wrapping_mul(h, 19u64) ^ wrapping_mul(k, 23u64)
}

// Bug #12: Aggregate field assign h.arr = [0u64; 16] and h.p = Pair(...)
@inline(never)
fn leaf_agg_field_assign(x0: U64, x1: U64, x2: U64, x3: U64, x4: U64, x5: U64) -> U64 {
  var hld = Holder(arr: [0u64; 16], p: Pair(a: 0u64, b: 0u64))
  var a = x0
  var b = x1
  var c = x2
  var d = x3
  var e = x4
  var f = x5
  var g = wrapping_add(x0, 5u64)
  var h = wrapping_add(x1, 9u64)
  var k = wrapping_add(x2, 15u64)
  var i = 0
  while i < 8 {
    hld.arr = [0u64; 16]
    hld.p = Pair(a: a, b: b)
    hld.arr[0usize] = hld.p.a ^ hld.p.b
    a = wrapping_add(a, hld.arr[0usize] ^ 3u64)
    b = wrapping_add(b, a ^ c)
    c = wrapping_add(c, b ^ d)
    d = wrapping_add(d, c ^ e)
    e = wrapping_add(e, d ^ f)
    f = wrapping_add(f, e ^ g)
    g = wrapping_add(g, f ^ h)
    h = wrapping_add(h, g ^ k)
    k = wrapping_add(k, h ^ a)
    i += 1
  }
  a ^ wrapping_mul(b, 3u64) ^ wrapping_mul(c, 5u64) ^ wrapping_mul(d, 7u64) ^ wrapping_mul(e, 11u64) ^ wrapping_mul(f, 13u64) ^ wrapping_mul(g, 17u64) ^ wrapping_mul(h, 19u64) ^ wrapping_mul(k, 23u64)
}

// Bug #13: in_addr_only on NK_EX_FIELD(NK_EX_INDEX) with rvalue aggregate base
@inline(never)
fn leaf_rval_idx_field(x0: U64, x1: U64, x2: U64, x3: U64, x4: U64, x5: U64) -> U64 {
  let a1: [Big; 4] = [
    Big(a: 1u64, b: 10u64, c: 100u64),
    Big(a: 2u64, b: 20u64, c: 200u64),
    Big(a: 3u64, b: 30u64, c: 300u64),
    Big(a: 4u64, b: 40u64, c: 400u64)
  ]
  let a2: [Big; 4] = [
    Big(a: 5u64, b: 50u64, c: 500u64),
    Big(a: 6u64, b: 60u64, c: 600u64),
    Big(a: 7u64, b: 70u64, c: 700u64),
    Big(a: 8u64, b: 80u64, c: 800u64)
  ]
  var a = x0
  var b = x1
  var c = x2
  var d = x3
  var e = x4
  var f = x5
  var g = wrapping_add(x0, 1u64)
  var h = wrapping_add(x1, 2u64)
  var k = wrapping_add(x2, 3u64)
  var i: USize = 0usize
  while i < 8usize {
    let v = (if (a & 1u64) == 0u64 { a1 } else { a2 })[i & 3usize].b
    a = wrapping_add(a, v)
    b = wrapping_add(b, a ^ c)
    c = wrapping_add(c, b ^ d)
    d = wrapping_add(d, c ^ e)
    e = wrapping_add(e, d ^ f)
    f = wrapping_add(f, e ^ g)
    g = wrapping_add(g, f ^ h)
    h = wrapping_add(h, g ^ k)
    k = wrapping_add(k, h ^ a)
    i += 1usize
  }
  a ^ wrapping_mul(b, 3u64) ^ wrapping_mul(c, 5u64) ^ wrapping_mul(d, 7u64) ^ wrapping_mul(e, 11u64) ^ wrapping_mul(f, 13u64) ^ wrapping_mul(g, 17u64) ^ wrapping_mul(h, 19u64) ^ wrapping_mul(k, 23u64)
}

// Bug #14: pure_scalar_inl (>5 stmts) with direct ref agg arg + internal nonzero array_rep
fn long_pure_helper(ref arr: [U64; 16], idx: USize) -> U64 {
  let tmp: [U64; 16] = [7u64; 16]
  let v0 = arr[idx & 15usize]
  let v1 = tmp[idx & 15usize]
  let v2 = wrapping_add(v0, v1)
  let v3 = v2 ^ 0x55u64
  let v4 = wrapping_mul(v3, 3u64)
  wrapping_add(v4, v0)
}
@inline(never)
fn leaf_pure_inl_skip(x0: U64, x1: U64, x2: U64, x3: U64, x4: U64, x5: U64) -> U64 {
  var arr: [U64; 16] = [0u64; 16]
  arr[0usize] = x0
  arr[1usize] = x1
  var a = x0
  var b = x1
  var c = x2
  var d = x3
  var e = x4
  var f = x5
  var g = wrapping_add(x0, 2u64)
  var h = wrapping_add(x1, 4u64)
  var k = wrapping_add(x2, 6u64)
  var i: USize = 0usize
  while i < 8usize {
    let v = long_pure_helper(arr, i)
    a = wrapping_add(a, v)
    b = wrapping_add(b, a ^ c)
    c = wrapping_add(c, b ^ d)
    d = wrapping_add(d, c ^ e)
    e = wrapping_add(e, d ^ f)
    f = wrapping_add(f, e ^ g)
    g = wrapping_add(g, f ^ h)
    h = wrapping_add(h, g ^ k)
    k = wrapping_add(k, h ^ a)
    i += 1usize
  }
  a ^ wrapping_mul(b, 3u64) ^ wrapping_mul(c, 5u64) ^ wrapping_mul(d, 7u64) ^ wrapping_mul(e, 11u64) ^ wrapping_mul(f, 13u64) ^ wrapping_mul(g, 17u64) ^ wrapping_mul(h, 19u64) ^ wrapping_mul(k, 23u64)
}

fn main() io {
  let r10 = leaf_array_rep_types(11u64, 22u64, 33u64, 44u64, 55u64, 66u64)
  let r11 = leaf_overaligned(11u64, 22u64, 33u64, 44u64, 55u64, 66u64)
  let r12 = leaf_agg_field_assign(11u64, 22u64, 33u64, 44u64, 55u64, 66u64)
  let r13 = leaf_rval_idx_field(11u64, 22u64, 33u64, 44u64, 55u64, 66u64)
  let r14 = leaf_pure_inl_skip(11u64, 22u64, 33u64, 44u64, 55u64, 66u64)
  println("{r10}:{r11}:{r12}:{r13}:{r14}")
}
"""
    _, _, err = build_and_compare(
        compiler, td, "r4_adv_t2_leaf_clobbers", src_t2_adv,
        extra_opt=["--release", "--verify-codegen"],
    )
    check(err is None, "Adversarial T2 (#10..#14): leaf RSI/RDI clobbers opt==no-opt", err or "")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=os.path.join(ROOT, "build", "sweat-stage2"))
    args = ap.parse_args()
    compiler = os.path.abspath(args.compiler)
    if not os.path.exists(compiler):
        print(f"ERROR: compiler not found: {compiler}", file=sys.stderr)
        return 1

    print(f"Running test_opt_regalloc.py using {compiler}")
    with tempfile.TemporaryDirectory(prefix="sweat_opt_ra_") as td:
        test_hello_size_invariants(compiler, td)
        test_contract_capture_slots(compiler, td)
        test_assignment_ops(compiler, td)
        test_constant_comparisons(compiler, td)
        test_integer_fields(compiler, td)
        test_float_ops(compiler, td)
        test_float_inline_refs(compiler, td)
        test_float_reductions(compiler, td)
        test_result_buffer(compiler, td)
        test_bitwise_operands(compiler, td)
        test_wrapping_reductions(compiler, td)
        test_range_snapshot(compiler, td)
        test_counted_backedge(compiler, td)
        test_signed_difference(compiler, td)
        test_while_condition(compiler, td)
        test_guarded_updates(compiler, td)
        test_byte_loops(compiler, td)
        test_indexed_bindings(compiler, td)
        test_inline_locals(compiler, td)
        test_result_fields(compiler, td)
        test_indexed_callbacks(compiler, td)
        test_inline_list_result(compiler, td)
        test_callback_arguments(compiler, td)
        test_callback_ownership(compiler, td)
        test_wildcard_range(compiler, td)
        test_short_circuit_drop_order(compiler, td)
        test_linear_scan_regalloc(compiler, td)
        test_sroa(compiler, td)
        test_repeated_reduction(compiler, td)
        test_licm(compiler, td)
        test_simd_vectorization(compiler, td)
        test_simd_str_eq(compiler, td)
        test_incremental_cas_cache(compiler, td)
        test_hot_loop_zero_spill_and_traps(compiler, td)
        test_codegen_jtbl_rot_div_bce_and_clmul(compiler, td)
        test_shared_buffer_indices(compiler, td)
        test_loop_detach_order(compiler, td)
        test_adjacent_list_stores(compiler, td)
        test_drop_after_scalar_definition(compiler, td)
        test_integer_match(compiler, td)
        test_inline_cycles(compiler, td)
        test_inline_cleanup(compiler, td)
        test_deferred_intervals(compiler, td)
        test_deep_float_expr_scratch_regs(compiler, td)
        test_scaled_offsets(compiler, td)
        test_r4_regalloc_opt_invariants(compiler, td)

    print(f"\n=== Optimizer & RegAlloc Test Summary: {passed} passed, {failed} failed ===")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
