#!/usr/bin/env python3
"""Comprehensive test suite for Sweat's Linear-Scan Register Allocator,
SROA, LICM, Broader AVX2/FMA + AArch64 Vectorization, SIMD _SW_str_eq,
and CAS-Backed BLAKE3-256 Incremental Compilation Cache (--incremental).
"""

import argparse
import glob
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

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
        dis = run_cmd([OBJDUMP, "-d", b_opt]).stdout
        idx = dis.find("heavy_pressure")
        fn_dis = dis[idx:idx + 6000] if idx != -1 else dis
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

    # 7a. Cold build -> warm unchanged Tier-1 hit in < 5 ms
    rc_cold = run_cmd([compiler, "build", src_p, "-o", out_p, "--incremental"], env=env_trace, cwd=inc_dir)
    cold_bytes = open(out_p, "rb").read() if rc_cold.returncode == 0 else b""
    cold_run = run_cmd([out_p]).stdout.strip() if rc_cold.returncode == 0 else ""
    t1_times = []
    t1_traces = []
    for _ in range(5):
        t0 = time.perf_counter()
        r = run_cmd([compiler, "build", src_p, "-o", out_p, "--incremental"], env=env_trace, cwd=inc_dir)
        t1_times.append((time.perf_counter() - t0) * 1000.0)
        t1_traces.append(r.stderr.strip())
    t1_med = statistics.median(t1_times)
    warm_bytes = open(out_p, "rb").read() if os.path.exists(out_p) else b""
    check(
        rc_cold.returncode == 0
        and cold_run == "inc:67"
        and all("sweat: cache hit " in tr for tr in t1_traces)
        and warm_bytes == cold_bytes
        and t1_med < 5.0,
        f"Tier-1 unchanged --incremental cache hit in {t1_med:.2f} ms (< 5 ms), byte-identical artifact",
        f"cold_rc={rc_cold.returncode} med={t1_med:.2f}ms traces={t1_traces!r}",
    )

    # 7b. Relocate source lines once, then vary comments and indentation in place.
    t2_times = []
    t2_traces = []
    for k in range(6):
        with open(src_p, "w") as f:
            f.write(
                f"""/* Formatting + comment iteration {k} */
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
            )
        t0 = time.perf_counter()
        r = run_cmd([compiler, "build", src_p, "-o", out_p, "--incremental"], env=env_trace, cwd=inc_dir)
        if k == 0:
            check(r.returncode == 0 and "cache hit" not in r.stderr,
                  "Moving method bodies to new lines refreshes trap and debug information", r.stderr)
            continue
        t2_times.append((time.perf_counter() - t0) * 1000.0)
        t2_traces.append(r.stderr.strip())
    t2_med = statistics.median(t2_times)
    t2_run = run_cmd([out_p]).stdout.strip()
    check(
        t2_run == "inc:67"
        and all("sweat: cache hit ast " in tr for tr in t2_traces)
        and t2_med < 5.0,
        f"Tier-2 comment/formatting-only edit hits canonical AST BLAKE3 cache in {t2_med:.2f} ms (< 5 ms)",
        f"med={t2_med:.2f}ms traces={t2_traces!r} run={t2_run!r}",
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

fn main() io {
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
    with open(mac_src_p, "w") as f:
        f.write(mac_comment.replace("line 1", "first").replace("    (($x", "  (($x"))
    t0 = time.perf_counter()
    rm_ast = run_cmd([compiler, "build", mac_src_p, "-o", mac_out_p, "--incremental"], env=env_trace, cwd=mac_dir)
    rm_ast_ms = (time.perf_counter() - t0) * 1000.0
    rm_out2 = run_cmd([mac_out_p]).stdout.strip() if rm_ast.returncode == 0 else ""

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
        and rm_ast.returncode == 0
        and "sweat: cache hit ast " in rm_ast.stderr
        and rm_ast_ms < 5.0
        and rm_out2 == "mac:71"
        and rm_unused_miss.returncode == 0
        and "cache hit" not in rm_unused_miss.stderr
        and rm_used_miss.returncode == 0
        and "cache hit" not in rm_used_miss.stderr
        and rm_out3 == "mac:75",
        f"Macro Tier-2 AST comment/indentation hit ({rm_ast_ms:.2f} ms < 5 ms) + trailing-token invalidation (mac:71 -> mac:75)",
        f"cold={rm_cold.returncode}/{rm_out1!r} ast={rm_ast.stderr!r}/{rm_ast_ms:.2f}ms unused={rm_unused_miss.stderr!r} used={rm_used_miss.stderr!r}/{rm_out3!r}",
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
        import re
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
        f"All {len(trap_cases)} immediate ALU, 32-bit +=/-=, and shift-count traps preserved (rc=101)",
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


def test_deep_float_expr_scratch_regs(compiler, td):
    """Pure F64/F32 chains nest scratch XMM registers dst+1..XMM6; the spill path
    at XMM6+ must not reuse a lower scratch register that still holds a live LHS."""
    src = """use std.io (println)
use std.rt (to_f64)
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
  println("{f(0.5)} {g(0.5)} {h(0.5)} {to_f64(k(0.5f32))}")
}
"""
    want = "0.968750 1.664063 -0.418919 -0.418919"
    for flags, tag in ((None, "default"), (["--release"], "release")):
        _, _, err = build_and_compare(compiler, td, f"deep_float_{tag}", src, extra_opt=flags, expect_stdout=want)
        check(err is None, f"deep nested float literal expressions keep live scratch XMMs ({tag})", err or "")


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
        test_short_circuit_drop_order(compiler, td)
        test_linear_scan_regalloc(compiler, td)
        test_sroa(compiler, td)
        test_licm(compiler, td)
        test_simd_vectorization(compiler, td)
        test_simd_str_eq(compiler, td)
        test_incremental_cas_cache(compiler, td)
        test_hot_loop_zero_spill_and_traps(compiler, td)
        test_codegen_jtbl_rot_div_bce_and_clmul(compiler, td)
        test_shared_buffer_indices(compiler, td)
        test_drop_after_scalar_definition(compiler, td)
        test_deep_float_expr_scratch_regs(compiler, td)

    print(f"\n=== Optimizer & RegAlloc Test Summary: {passed} passed, {failed} failed ===")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
