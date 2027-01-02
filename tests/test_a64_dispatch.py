#!/usr/bin/env python3
"""AArch64 scalar dispatch, scoped index proofs and loop base registers.

Covers:
  * Scoped fixed-array bounds-check facts (reuse and overflow elision, no
    leakage across branches/arms/blocks, invalidation on writes).
  * Zero-extension GPR index lowering for unsigned narrow indices.
  * Register-only scalar match dispatch (literals, negative, OR, first-wins,
    wildcard, trap, guards/bindings fallback, single scrutinee evaluation).
  * Destination-register ternary lowering with indexed arms and trap order.
  * Loop-invariant fixed-array base registers (loop/while/for, nested and
    sibling loops, calls, zero-trip loops, fallback when no free registers).
  * Jump threading across branch-only join/backedge labels.
  * Differential x86-64 release, AArch64 release, AArch64 --no-opt outputs and
    exact trap location/kind parity.
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_COMPILER = os.path.join(ROOT, "build", "sweat-stage2")
QEMU = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")

passed = 0
failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}" + (f" ({detail})" if detail else ""))


def run(cmd, timeout=120):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def build(compiler, td, name, src, flags, a64=False):
    sf = os.path.join(td, name + ".swt")
    with open(sf, "w") as f:
        f.write(src)
    out = os.path.join(td, name + ("_a64" if a64 else "_x64"))
    cmd = [compiler, "build", sf, "--no-cache", "--human", "-o", out]
    if a64:
        cmd += ["--target", "aarch64-linux"]
    cmd += flags
    r = run(cmd)
    if r.returncode != 0:
        return None, (r.stdout + r.stderr).strip()[-800:]
    return out, ""


def run_bin(path, a64=False):
    cmd = ([QEMU] if a64 else []) + [path]
    return run(cmd, timeout=60)


def panic_head(text):
    for line in text.splitlines():
        if line.startswith("panic:") or line.startswith("error:"):
            line = line.strip()
            line = re.sub(r"/[^ ]+\.swt:", "FILE:", line)
            return line
    return text.strip()[:200]


MAIN_SRC = r'''module a64_dispatch
use std.io (println)
use std.rt (to_int, to_u32, to_usize)

var probe: Int = 0
var globals: [U32; 4] = [10u32, 20u32, 30u32, 40u32]

@inline(never)
fn global_value(cond: Bool, i: USize) -> U32 {
  var value = 5u32
  value = if cond { 7u32 } else { globals[i] }
  value
}

@inline(never)
fn capture(seed: U32) -> fn(Bool, USize) -> U32 {
  var a[4]: U32
  for j in 0usize..4usize { a[j] = seed + to_u32(j) }
  fn(cond: Bool, i: USize) -> U32 {
    var value = 5u32
    value = if cond { 7u32 } else { a[i] }
    value
  }
}

@inline(never)
fn measure(ref s: String) -> USize { s.len() }

@inline(never)
fn indexed_temporary(cond: Bool) -> U32 {
  var a: [U32; 4] = [10u32, 20u32, 30u32, 40u32]
  var value = 5u32
  value = if cond { a[measure(ref String.from_int(1))] } else { 9u32 }
  value
}

@inline(never)
fn match_temporary(v: Int) -> U32 {
  match measure(ref String.from_int(v)) {
    1usize { 11u32 }
    5usize { 22u32 }
    _ { 33u32 }
  }
}

@inline(never)
fn bump() -> Int {
  probe += 1
  3
}

@inline(never)
fn init8(inout a: [U32; 8]) {
  for j in 0usize..8usize { a[j] = to_u32(j) + 10u32 }
}

@inline(never)
fn init4(inout a: [U32; 4]) {
  for j in 0usize..4usize { a[j] = to_u32(j) + 100u32 }
}

// Bounds-check fact must not leak from one branch/iteration arm into another.
@inline(never)
fn mini(sel: Int, i: USize) -> U32 {
  var a[8]: U32
  var b[4]: U32
  init8(inout a)
  init4(inout b)
  var out = 0u32
  for _ in 0..3 {
    if sel == 0 {
      out = a[i]
    } else {
      out = b[i]
    }
  }
  out
}

// Fact must be invalidated by a write to the index.
@inline(never)
fn reassign_fact(i: USize) -> U32 {
  var a[8]: U32
  var b[4]: U32
  init8(inout a)
  init4(inout b)
  let x = a[i]
  var k = i
  k = 3usize
  x + b[k]
}

@inline(never)
fn set_to(inout x: USize, v: USize) { x = v }

@inline(never)
fn taken_index(i: USize, v: USize) -> U32 {
  var a[8]: U32
  var b[4]: U32
  init8(inout a)
  init4(inout b)
  var k = i
  let x = a[k]
  set_to(inout k, v)
  x + b[k]
}

@inline(never)
fn zext_index(i: U32) -> U32 {
  var a[4]: U32
  init4(inout a)
  a[to_usize(i)]
}

@inline(never)
fn zext_store(i: U32, v: U32) -> U32 {
  var a[4]: U32
  init4(inout a)
  a[to_usize(i)] = v
  a[to_usize(i)] + 1u32
}

@inline(never)
fn zext_u8(i: U8) -> U32 {
  var a[4]: U32
  init4(inout a)
  a[to_usize(i)]
}

@inline(never)
fn match_ops(op: U32) -> U32 {
  match op {
    7u32 { 1u32 }
    8u32 { 2u32 }
    9u32 { 3u32 }
    10u32 { 4u32 }
    _ { 9u32 }
  }
}

@inline(never)
fn match_or(x: Int) -> Int {
  match x {
    -1 { 10 }
    0 { 20 }
    1 | 2 | 3 { 30 }
    1 { 99 }
    _ { 40 }
  }
}

@inline(never)
fn match_guard(x: Int) -> Int {
  match x {
    1 if probe > 0 { 11 }
    1 { 12 }
    _ { 13 }
  }
}

@inline(never)
fn match_bind(x: U32) -> U32 {
  match x {
    y { y + 1u32 }
  }
}

@inline(never)
fn match_scrut() -> U32 {
  probe += 1
  8u32
}

@inline(never)
fn match_once() -> U32 {
  match match_scrut() {
    7u32 { 1u32 }
    8u32 { 2u32 }
    _ { 3u32 }
  }
}

@inline(never)
fn match_loop(n: Int, i: USize) -> U32 {
  var slots[4]: U32
  init4(inout slots)
  var sum = 0u32
  for _ in 0..n {
    sum = sum + match i {
      0usize { 5u32 }
      1usize { slots[to_usize(to_u32(i)) - 1usize] }
      2usize { 7u32 }
      _ { slots[to_usize(to_u32(i)) - 1usize] }
    }
  }
  sum
}

@inline(never)
fn ternary_pick(op: U32, i: USize) -> U32 {
  var slots[4]: U32
  init4(inout slots)
  var top: U32 = 0u32
  for _ in 0..3 {
    top = op == 0u32 ? 7u32 : slots[to_usize(op) - 1usize]
  }
  top
}

@inline(never)
fn ternary_self(cond: Bool, x: USize) -> USize {
  var a[4]: USize
  for j in 0usize..4usize { a[j] = to_usize(j) + 1usize }
  var k = x
  k = cond ? a[k] : 3usize
  k
}

@inline(never)
fn cond_true() -> Bool {
  probe += 1
  true
}

@inline(never)
fn ternary_once() -> U32 {
  var v: U32 = 0u32
  v = cond_true() ? 11u32 : 22u32
  v
}

@inline(never)
fn ternary_skip_trap(cond: Bool, i: USize) -> U32 {
  var a[4]: U32
  init4(inout a)
  var v: U32 = 5u32
  v = if cond { 9u32 } else { a[i] }
  v
}

@inline(never)
fn hoist_loop(n: Int) -> Int {
  var a[16]: Int
  var b[16]: Int
  var c[16]: Int
  for j in 0usize..16usize {
    let x = to_int(j)
    a[j] = x
    b[j] = x * 2
    c[j] = x * 3
  }
  var sum = 0
  for _ in 0..n {
    var i: USize = 0usize
    loop {
      if i >= 16usize { break }
      sum += a[i] + b[i] + c[i]
      i += 1usize
    }
  }
  sum
}

@inline(never)
fn hoist_while(n: Int, i: USize) -> Int {
  var a[8]: Int
  for j in 0usize..8usize { a[j] = to_int(j) + 5 }
  var k = 0
  while k < n {
    a[i] += k
    k += 1
  }
  a[i]
}

@inline(never)
fn hoist_siblings(n: Int, i: USize) -> Int {
  var a[8]: Int
  var b[8]: Int
  var c[8]: Int
  var d[8]: Int
  for j in 0usize..8usize {
    let x = to_int(j)
    a[j] = x
    b[j] = x + 10
    c[j] = x + 20
    d[j] = x + 30
  }
  var s = 0
  for _ in 0..n { s += a[i] + b[i] }
  for _ in 0..n { s += c[i] + d[i] }
  s
}

@inline(never)
fn hoist_nested(n: Int, i: USize) -> Int {
  var a[8]: Int
  var b[8]: Int
  for j in 0usize..8usize { a[j] = to_int(j) + 1; b[j] = to_int(j) + 2 }
  var s = 0
  for x in 0..n {
    for y in 0..n { s += a[i] + b[i] + x + y }
  }
  s
}

@inline(never)
fn helper3(x: Int) -> Int { x * 3 + 1 }

@inline(never)
fn hoist_call(n: Int, i: USize) -> Int {
  var a[8]: Int
  for j in 0usize..8usize { a[j] = to_int(j) + 4 }
  var s = 0
  for _ in 0..n { s += helper3(a[i]) }
  s
}

@inline(never)
fn hoist_many_locals(n: Int, i: USize) -> Int {
  var a[8]: Int
  for j in 0usize..8usize { a[j] = to_int(j) + 1 }
  var p0 = 1; var p1 = 2; var p2 = 3; var p3 = 4; var p4 = 5
  var p5 = 6; var p6 = 7; var p7 = 8; var p8 = 9; var p9 = 10
  var s = 0
  for _ in 0..n {
    s += a[i] + p0 + p1 + p2 + p3 + p4 + p5 + p6 + p7 + p8 + p9
  }
  p0 += p1 + p2 + p3 + p4 + p5 + p6 + p7 + p8 + p9
  s + p0
}

@inline(never)
fn jumpy(n: Int) -> Int {
  var s = 0
  for x in 0..n {
    if x == 2 { continue }
    var y = 0
    loop {
      if y > x { break }
      if y == 1 && x == 3 { y += 1; continue }
      s += x * 10 + y
      y += 1
    }
  }
  s
}

fn main() io {
  let get = capture(10u32)
  assert global_value(true, 2usize) == 7u32 && global_value(false, 2usize) == 30u32
  assert get(true, 2usize) == 7u32 && get(false, 2usize) == 12u32
  assert indexed_temporary(true) == 20u32 && indexed_temporary(false) == 9u32
  assert match_temporary(1) == 11u32 && match_temporary(12345) == 22u32 && match_temporary(99) == 33u32
  var a4 = [0u32; 4]
  var a8 = [0u32; 8]
  init4(inout a4)
  init8(inout a8)
  println("{mini(0, 7usize)} {mini(1, 3usize)}")
  println("{reassign_fact(3usize)}")
  println("{taken_index(3usize, 3usize)}")
  println("{zext_index(3u32)} {zext_store(2u32, 9u32)} {zext_u8(2u8)}")
  println("{match_ops(0u32)} {match_ops(7u32)} {match_ops(8u32)} {match_ops(9u32)} {match_ops(10u32)} {match_ops(11u32)}")
  println("{match_or(-1)} {match_or(0)} {match_or(1)} {match_or(2)} {match_or(3)} {match_or(4)}")
  println("{match_guard(1)} {match_bind(9u32)}")
  probe = 0
  let once = match_once()
  println("{once} {probe}")
  println("{match_loop(6, 0usize)} {match_loop(6, 1usize)} {match_loop(6, 2usize)} {match_loop(6, 3usize)}")
  println("{ternary_pick(0u32, 0usize)} {ternary_pick(1u32, 0usize)} {ternary_pick(4u32, 0usize)}")
  println("{ternary_self(true, 0usize)} {ternary_self(true, 3usize)} {ternary_self(false, 0usize)}")
  probe = 0
  let once2 = ternary_once()
  println("{once2} {probe}")
  println("{ternary_skip_trap(true, 99usize)} {ternary_skip_trap(false, 2usize)}")
  println("{hoist_loop(3)}")
  println("{hoist_while(0, 3usize)} {hoist_while(3, 3usize)}")
  println("{hoist_siblings(2, 3usize)}")
  println("{hoist_nested(2, 4usize)}")
  println("{hoist_call(2, 2usize)}")
  println("{hoist_many_locals(2, 5usize)}")
  println("{jumpy(5)}")
  println("{probe}")
}
'''

TRAPS = [
    ("overwrite_checked_index", r'''module t
@inline(never)
fn f() -> U32 {
  var a: [USize; 4] = [7usize; 4]
  var c: [U32; 4] = [1u32, 2u32, 3u32, 4u32]
  var k = 0usize
  k = a[k]
  c[k] = 99u32
  0u32
}
fn main() { let _ = f() }
''', "index out of bounds"),
    ("mini_fact_leak", r'''module t
use std.rt (to_u32, to_usize)
@inline(never)
fn mini(sel: Int, i: USize) -> U32 {
  var a[8]: U32
  var b[4]: U32
  for j in 0usize..8usize { a[j] = to_u32(j) + 10u32 }
  for j in 0usize..4usize { b[j] = to_u32(j) + 100u32 }
  var out = 0u32
  if sel == 0 {
    out = a[i]
  } else {
    out = b[i]
  }
  out
}
fn main() { let _ = mini(1, 7usize) }
''', "index out of bounds"),
    ("fact_invalidated_by_write", r'''module t
use std.rt (to_u32, to_usize)
@inline(never)
fn f(i: USize) -> U32 {
  var a[8]: U32
  var b[4]: U32
  for j in 0usize..8usize { a[j] = to_u32(j) + 10u32 }
  for j in 0usize..4usize { b[j] = to_u32(j) + 100u32 }
  let x = a[i]
  var k = i
  k = 7usize
  x + b[k]
}
fn main() { let _ = f(3usize) }
''', "index out of bounds"),
    ("zext_high_bit_traps", r'''module t
use std.rt (to_u32, to_usize)
@inline(never)
fn f(i: U32) -> U32 {
  var a[4]: U32
  for j in 0usize..4usize { a[j] = to_u32(j) + 1u32 }
  a[to_usize(i)]
}
fn main() { let _ = f(0x80000000u32) }
''', "index out of bounds"),
    ("zext_u8_oob_traps", r'''module t
use std.rt (to_u32, to_usize)
@inline(never)
fn f(i: U8) -> U32 {
  var a[4]: U32
  for j in 0usize..4usize { a[j] = to_u32(j) + 1u32 }
  a[to_usize(i)]
}
fn main() { let _ = f(4u8) }
''', "index out of bounds"),
    ("pop_underflow_before_bounds", r'''module t
use std.rt (to_u32, to_usize)
@inline(never)
fn f() -> U32 {
  var stk[8]: U32
  for j in 0usize..8usize { stk[j] = to_u32(j) }
  var sp: USize = 0usize
  sp -= 1usize
  stk[sp]
}
fn main() { let _ = f() }
''', "overflow"),
    ("decrement_underflow_traps", r'''module t
@inline(never)
fn f() -> USize {
  var sp: USize = 0usize
  sp -= 2usize
  sp
}
fn main() { let _ = f() }
''', "overflow"),
    ("taken_index_rechecked", r'''module t
use std.rt (to_u32, to_usize)
@inline(never)
fn set_to(inout x: USize, v: USize) { x = v }
@inline(never)
fn f(i: USize) -> U32 {
  var a[8]: U32
  var b[4]: U32
  for j in 0usize..8usize { a[j] = to_u32(j) + 10u32 }
  for j in 0usize..4usize { b[j] = to_u32(j) + 100u32 }
  var k = i
  let x = a[k]
  set_to(inout k, 7usize)
  x + b[k]
}
fn main() { let _ = f(3usize) }
''', "index out of bounds"),
    ("ternary_else_oob_traps", r'''module t
use std.rt (to_u32, to_usize)
@inline(never)
fn f(cond: Bool, i: USize) -> U32 {
  var a[4]: U32
  for j in 0usize..4usize { a[j] = to_u32(j) + 100u32 }
  var v: U32 = 5u32
  v = if cond { 9u32 } else { a[i] }
  v
}
fn main() { let _ = f(false, 9usize) }
''', "index out of bounds"),
    ("usize_inc_overflow_traps", r'''module t
@inline(never)
fn f() -> USize {
  var x: USize = USize.max
  x += 1usize
  x
}
fn main() { let _ = f() }
''', "overflow"),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=DEFAULT_COMPILER)
    args = ap.parse_args()
    compiler = os.path.abspath(args.compiler)
    print(f"Testing AArch64 dispatch and index lowering with {compiler}...")
    with tempfile.TemporaryDirectory(prefix="sweat_a64_dispatch_") as td:
        x64_rel, err = build(compiler, td, "main_x64", MAIN_SRC, ["--release", "--strip"])
        check("x86-64 reference builds", x64_rel is not None, err)
        if x64_rel is None:
            sys.exit(1)
        x64_out = run_bin(x64_rel)
        check("x86-64 reference runs", x64_out.returncode == 0, x64_out.stderr[:300])
        ref = x64_out.stdout
        if not QEMU:
            print("  [SKIP] qemu-aarch64 not installed")
        else:
            for tag, flags in [
                ("a64_rel", ["--release", "--strip"]),
                ("a64_noopt", ["--no-opt"]),
                ("a64_nosimd", ["--release", "--no-simd"]),
            ]:
                p, e = build(compiler, td, "main_" + tag, MAIN_SRC, flags, a64=True)
                check(f"{tag} builds", p is not None, e)
                if p is None:
                    continue
                r = run_bin(p, a64=True)
                check(f"{tag} matches x86-64 output",
                      r.returncode == 0 and r.stdout == ref,
                      f"rc={r.returncode} out={r.stdout[:200]!r} err={r.stderr[:200]!r}")
            for name, src, want in TRAPS:
                rel, e1 = build(compiler, td, name + "_rel", src, ["--release"], a64=True)
                no, e2 = build(compiler, td, name + "_no", src, ["--no-opt"], a64=True)
                check(f"{name} builds (release/no-opt)",
                      rel is not None and no is not None, e1 + e2)
                if rel is None or no is None:
                    continue
                r1 = run_bin(rel, a64=True)
                r2 = run_bin(no, a64=True)
                ok = (r1.returncode == r2.returncode == 101 and
                      want in r1.stderr.lower() and want in r2.stderr.lower())
                check(f"{name} traps ({want})", ok,
                      f"rel rc={r1.returncode} err={r1.stderr[:200]!r} | no rc={r2.returncode} err={r2.stderr[:200]!r}")
                if ok:
                    check(f"{name} panic kind/location matches --no-opt",
                          panic_head(r1.stderr) == panic_head(r2.stderr),
                          f"{panic_head(r1.stderr)!r} != {panic_head(r2.stderr)!r}")
    print(f"\n{passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
