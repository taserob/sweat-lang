#!/usr/bin/env python3
"""Tests for collection bulk/capacity primitives, loop CoW hoisting,
bounds-check deduplication, direct XMM float lowering, and const folding."""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile

NODE = shutil.which("node")
QEMU = shutil.which("qemu-aarch64") or shutil.which("qemu-aarch64-static")
WASI = r'''
const {WASI} = require("node:wasi");
const wasi = new WASI({version:"preview1"});
const mod = new WebAssembly.Module(require("node:fs").readFileSync(process.argv[1]));
wasi.start(new WebAssembly.Instance(mod, wasi.getImportObject()));
'''

PROGRAM = r'''
@forbid(unsafe)
module main

use std.io (print)
use std.rt (to_f32, to_f64, to_u8, to_u16, to_usize, f64_to_int)

const W: USize = 8usize
const H: USize = 6usize
const LAST_X: USize = W - 1usize
const MASK_BITS: USize = 1usize << 6usize
const SCALE_F: F64 = (10.0 + 2.0) * 0.25

struct Pair {
  a: I32
  b: String
}

fn make_temp_list() -> List[String] {
  var out: List[String] = List.with_capacity(2usize)
  out.push("tmp1")
  out.push("tmp2")
  out
}

fn make_temp_bytes() -> Bytes {
  var b = Bytes.with_capacity(4usize)
  b.push(65u8)
  b.push(66u8)
  b
}

fn test_with_capacity() -> Int {
  var xs: List[Int] = List.with_capacity(0usize)
  if xs.len() != 0usize { return 1 }
  xs.push(10)
  xs.push(20)
  if xs.len() != 2usize || xs[0usize] != 10 || xs[1usize] != 20 { return 2 }

  var ys = List.with_capacity.[F32](16usize)
  if ys.len() != 0usize { return 3 }
  for i in 0usize..16usize {
    ys.push(to_f32(i) * 1.5f32)
  }
  if ys.len() != 16usize || ys[4usize] != 6.0f32 { return 4 }

  var bs = Bytes.with_capacity(32usize)
  if bs.len() != 0usize { return 5 }
  bs.push(0x47u8)
  bs.push(0x49u8)
  bs.push(0x46u8)
  if bs.len() != 3usize || bs[0usize] != 0x47u8 || bs[2usize] != 0x46u8 { return 6 }
  0
}

fn test_filled() -> Int {
  let z0: List[Int] = List.filled(0usize, 99)
  if z0.len() != 0usize { return 10 }

  let b1: List[U8] = List.filled(13usize, 0x5au8)
  if b1.len() != 13usize || b1[0usize] != 0x5au8 || b1[12usize] != 0x5au8 { return 11 }

  let bf = Bytes.filled(9usize, 0xa5u8)
  if bf.len() != 9usize || bf[0usize] != 0xa5u8 || bf[8usize] != 0xa5u8 { return 12 }

  let f4 = List.filled(100usize, 3.25f32)
  if f4.len() != 100usize || f4[0usize] != 3.25f32 || f4[99usize] != 3.25f32 { return 13 }

  let i8 = List.filled.[Int](7usize, -42)
  if i8.len() != 7usize || i8[0usize] != -42 || i8[6usize] != -42 { return 14 }

  let u2: List[U16] = List.filled(5usize, 1234u16)
  if u2.len() != 5usize || u2[0usize] != 1234u16 || u2[4usize] != 1234u16 { return 15 }

  /* Droppable elements: count=0 and count=5 must both have zero leaks */
  let s0: List[String] = List.filled(0usize, "drop-me-" + "zero")
  if s0.len() != 0usize { return 16 }
  let ss: List[String] = List.filled(5usize, "hello-" + "sweat")
  if ss.len() != 5usize || ss[0usize] != "hello-sweat" || ss[4usize] != "hello-sweat" { return 17 }

  /* Droppable struct elements */
  let ps = List.filled(3usize, Pair(a: 7i32, b: "pair-" + "ok"))
  if ps.len() != 3usize || ps[2usize].a != 7i32 || ps[2usize].b != "pair-ok" { return 18 }
  0
}

fn test_from() -> Int {
  let a = List.from([10, 20, 30, 40])
  if a.len() != 4usize || a[0usize] != 10 || a[3usize] != 40 { return 20 }

  let b: List[U8] = List.from([1, 2, 3])
  if b.len() != 3usize || b[0usize] != 1u8 || b[2usize] != 3u8 { return 21 }

  let c = List.from.[F32]([0.5f32, 1.5f32, 2.5f32])
  if c.len() != 3usize || c[1usize] != 1.5f32 { return 22 }

  let hdr = Bytes.from([0x47, 0x49, 0x46, 0x38, 0x39, 0x61])
  if hdr.len() != 6usize || hdr[0usize] != 0x47u8 || hdr[5usize] != 0x61u8 { return 23 }

  let arr: [Int; 3] = [7, 8, 9]
  let from_var = List.from(arr)
  if from_var.len() != 3usize || from_var[1usize] != 8 || arr[1usize] != 8 { return 24 }

  let s_arr = ["one-" + "1", "two-" + "2"]
  let from_s = List.from(s_arr)
  if from_s.len() != 2usize || from_s[0usize] != "one-1" || from_s[1usize] != "two-2" { return 25 }

  let from_lit_s = List.from(["alpha-" + "a", "beta-" + "b"])
  if from_lit_s.len() != 2usize || from_lit_s[1usize] != "beta-b" { return 26 }
  0
}

fn test_reserve_and_extend_cow() -> Int {
  /* Basic reserve + CoW isolation */
  var a = List.from([1, 2, 3])
  let b = a
  a.reserve(0usize)
  a.reserve(50usize)
  a.push(4)
  if a.len() != 4usize || a[3usize] != 4 || b.len() != 3usize || b[2usize] != 3 { return 30 }

  /* Self-extend (aliasing dst == src) */
  a.extend(a)
  if a.len() != 8usize || a[0usize] != 1 || a[4usize] != 1 || a[7usize] != 4 { return 31 }

  /* CoW-shared extend (`c` shares `d`'s backing buffer) */
  var c = List.from(["x-" + "0", "y-" + "1"])
  let d = c
  c.extend(d)
  if c.len() != 4usize || d.len() != 2usize || c[2usize] != "x-0" || c[3usize] != "y-1" { return 32 }

  /* Self-extend with droppable Strings */
  c.extend(c)
  if c.len() != 8usize || c[4usize] != "x-0" || c[7usize] != "y-1" { return 33 }

  /* Extend from temporary expression (auto-dropped, 0 leaks) */
  c.extend(make_temp_list())
  if c.len() != 10usize || c[8usize] != "tmp1" || c[9usize] != "tmp2" { return 34 }

  /* Bytes reserve + extend + self-extend + temp */
  var buf = Bytes.from([0x47, 0x49, 0x46])
  let snap = buf
  buf.reserve(64usize)
  buf.extend(Bytes.from([0x38, 0x39, 0x61]))
  buf.extend(make_temp_bytes())
  buf.extend(buf)
  if snap.len() != 3usize || buf.len() != 16usize || buf[0usize] != 0x47u8 || buf[7usize] != 66u8 || buf[8usize] != 0x47u8 || buf[15usize] != 66u8 { return 35 }
  0
}

fn test_2d_loops_and_xmm() -> Int {
  var grid = List.filled(W * H, 0.0f32)
  let snap = grid
  /* Nested while loop with CoW hoisting + bounds-check dedup + direct XMM lowering */
  var y: USize = 0usize
  while y < H {
    let row = y * W
    var x: USize = 0usize
    while x < W {
      let idx = row + x
      grid[idx] = grid[idx] + to_f32(y) * 10.0f32 + to_f32(x)
      grid[idx] = -(-grid[idx])
      grid[idx] = 1.0f32 + grid[idx]
      x += 1usize
    }
    y += 1usize
  }
  /* Nested for loop with CoW hoisting */
  for fy in 0usize..H {
    for fx in 0usize..W {
      let p = fy * W + fx
      grid[p] += 0.5f32
    }
  }
  /* Verify snap was isolated by CoW and grid has exact expected values */
  if snap[0usize] != 0.0f32 || snap[W * H - 1usize] != 0.0f32 { return 40 }
  if grid[0usize] != 1.5f32 { return 41 }
  /* (5, 7) -> 50 + 7 + 1 + 0.5 = 58.5 */
  if grid[(H - 1usize) * W + LAST_X] != 58.5f32 { return 42 }
  if LAST_X != 7usize || MASK_BITS != 64usize || f64_to_int(SCALE_F) != 3 { return 43 }
  0
}

fn main() io -> Unit {
  let r1 = test_with_capacity()
  let r2 = test_filled()
  let r3 = test_from()
  let r4 = test_reserve_and_extend_cow()
  let r5 = test_2d_loops_and_xmm()
  if r1 != 0 || r2 != 0 || r3 != 0 || r4 != 0 || r5 != 0 {
    print("FAIL r1={r1} r2={r2} r3={r3} r4={r4} r5={r5}")
    return
  }
  print("OK")
}
'''

OVERFLOW_PROGRAM = r'''
@forbid(unsafe)
module main

use std.io (print)

const BIG: Int = 9223372036854775807

fn main() io -> Unit {
  /* Must NOT silently wrap in const folding: must trap at runtime! */
  let x = BIG + 1
  print("{x}")
}
'''

SIMD_F32_PROGRAM = r'''
@forbid(unsafe)
module main

use std.io (print)
use std.rt (to_f32, to_f64, f32_bits, f64_to_int)

fn f32_sum_for(ref a: List[F32]) -> F32 {
  var acc = 0.0f32
  for i in 0usize..a.len() {
    acc += a[i]
  }
  acc
}

fn f32_dot_for(ref a: List[F32], ref b: List[F32]) -> F32 {
  var acc = 0.0f32
  for i in 0usize..a.len() {
    acc += a[i] * b[i]
  }
  acc
}

fn f32_add_for(ref a: List[F32], ref b: List[F32], inout c: List[F32]) -> Unit {
  for i in 0usize..a.len() {
    c[i] = a[i] + b[i]
  }
}

fn f32_scale_for(ref a: List[F32], k: F32, inout c: List[F32]) -> Unit {
  for i in 0usize..a.len() {
    c[i] = a[i] * k
  }
}

fn f32_saxpy_for(ref a: List[F32], ref b: List[F32], k: F32, inout c: List[F32]) -> Unit {
  for i in 0usize..a.len() {
    c[i] = a[i] * k + b[i]
  }
}

fn f32_mix_for(ref a: List[F32], ref b: List[F32], k: F32, m: F32, inout c: List[F32]) -> Unit {
  for i in 0usize..a.len() {
    c[i] = a[i] * k + b[i] * m
  }
}

fn f32_compound_while(ref a: List[F32], k: F32, inout c: List[F32]) -> Unit {
  var i: USize = 0usize
  let n = a.len()
  while i < n {
    c[i] += a[i] * k
    i += 1usize
  }
}

fn f32_inplace_scale(k: F32, inout c: List[F32]) -> Unit {
  for i in 0usize..c.len() {
    c[i] *= k
  }
}

fn check_len(n: USize) -> Int {
  var a = List.with_capacity.[F32](n)
  var b = List.with_capacity.[F32](n)
  for i in 0usize..n {
    /* Exact dyadic values so strict and fast-math results are exact! */
    let ia = to_f32((i % 16usize) + 1usize) * 0.25f32
    let ib = to_f32((i % 8usize) + 1usize) * 0.5f32
    a.push(ia)
    b.push(ib)
  }
  var c = List.filled(n, 0.0f32)
  var exp_sum = 0.0f32
  var exp_dot = 0.0f32
  for i in 0usize..n {
    let ia = to_f32((i % 16usize) + 1usize) * 0.25f32
    let ib = to_f32((i % 8usize) + 1usize) * 0.5f32
    exp_sum += ia
    exp_dot += ia * ib
  }

  let got_sum = f32_sum_for(a)
  let got_dot = f32_dot_for(a, b)
  if got_sum != exp_sum { return 1 }
  if got_dot != exp_dot { return 2 }

  f32_add_for(a, b, inout c)
  for i in 0usize..n {
    if c[i] != a[i] + b[i] { return 3 }
  }

  f32_scale_for(a, 2.5f32, inout c)
  for i in 0usize..n {
    if c[i] != a[i] * 2.5f32 { return 4 }
  }

  f32_saxpy_for(a, b, 1.5f32, inout c)
  for i in 0usize..n {
    if c[i] != a[i] * 1.5f32 + b[i] { return 5 }
  }

  f32_mix_for(a, b, 0.75f32, 0.25f32, inout c)
  for i in 0usize..n {
    if c[i] != a[i] * 0.75f32 + b[i] * 0.25f32 { return 6 }
  }

  f32_compound_while(a, 0.5f32, inout c)
  for i in 0usize..n {
    let expected = (a[i] * 0.75f32 + b[i] * 0.25f32) + a[i] * 0.5f32
    if c[i] != expected { return 7 }
  }

  f32_inplace_scale(2.0f32, inout c)
  for i in 0usize..n {
    let expected = ((a[i] * 0.75f32 + b[i] * 0.25f32) + a[i] * 0.5f32) * 2.0f32
    if c[i] != expected { return 8 }
  }
  0
}

fn main() io -> Unit {
  let lens = [0usize, 1usize, 3usize, 4usize, 7usize, 8usize, 15usize, 16usize, 17usize, 63usize, 64usize, 257usize]
  for k in 0usize..12usize {
    let r = check_len(lens[k])
    if r != 0 {
      print("FAIL len={lens[k]} code={r}")
      return
    }
  }
  print("SIMD_F32_OK")
}
'''


def run(cmd, timeout=60):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="./build/sweat-stage2")
    args = ap.parse_args()
    comp = os.path.abspath(args.compiler)
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    passed = 0
    failed = 0

    def check(name, cond, detail=""):
        nonlocal passed, failed
        if cond:
            print(f"  PASS  {name}")
            passed += 1
        else:
            print(f"  FAIL  {name}: {detail}")
            failed += 1

    with tempfile.TemporaryDirectory(prefix="sweat-list-bulk-") as tmp:
        src = os.path.join(tmp, "main.swt")
        with open(src, "w") as f:
            f.write(PROGRAM)

        # 1. Native x86-64 debug + release + verify-codegen + check-leaks
        modes = [
            ("x86_64 debug", [], []),
            ("x86_64 release+verify", ["--release", "--verify-codegen"], []),
            ("x86_64 check-leaks", ["--release", "--check-leaks"], []),
        ]
        if QEMU:
            modes.append(("aarch64 release", ["--target", "aarch64-linux", "--release"], [QEMU]))
        if NODE:
            modes.append(("wasm32 release", ["--target", "wasm32", "--release"], [NODE, "--no-warnings", "-e", WASI]))

        for label, flags, runner in modes:
            ext = ".wasm" if "wasm32" in label else ""
            out_bin = os.path.join(tmp, label.replace(" ", "_").replace("+", "_") + ext)
            b = run([comp, "build", src, "-o", out_bin] + flags)
            if b.returncode != 0:
                check(f"{label} build", False, b.stderr.strip())
                continue
            r = run(runner + [out_bin])
            ok = r.returncode == 0 and r.stdout.strip() == "OK"
            if "check-leaks" in label:
                ok = ok and ("leak" not in r.stderr.lower())
            check(f"{label} run", ok, f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")

        # 2. Verify const folding preserves signed overflow traps
        ov_src = os.path.join(tmp, "overflow.swt")
        ov_bin = os.path.join(tmp, "overflow")
        with open(ov_src, "w") as f:
            f.write(OVERFLOW_PROGRAM)
        b = run([comp, "build", ov_src, "-o", ov_bin, "--release"])
        if b.returncode == 0:
            r = run([ov_bin])
            check("const-fold preserves overflow trap", r.returncode != 0, f"rc={r.returncode} out={r.stdout!r}")
        else:
            # Compile-time rejection of overflow is also acceptable
            check("const-fold preserves overflow trap", True)

        # 3. Verify 2D CoW hoisting eliminated _SW_cow_unique from inner loop of test_2d_loops_and_xmm
        rel_bin = os.path.join(tmp, "x86_64_release_verify")
        asm = run([comp, "asm", src, "--release", "--fn", "test_2d_loops_and_xmm"])
        if asm.returncode == 0:
            cow_calls = asm.stdout.count("_SW_cow_unique")
            # At most 2 hoisted calls (one before outer while, one before outer for) - NOT inside inner loops
            check("2D loop CoW hoisting (<=2 _SW_cow_unique calls)", cow_calls <= 2, f"found {cow_calls}")
        else:
            check("sweat asm inspection", False, asm.stderr.strip())

        # 4. F32 SIMD loop vectorization tests (x86-64 strict, fast-math, no-simd, opt-notes, AArch64 NEON)
        simd_src = os.path.join(tmp, "simd_f32.swt")
        with open(simd_src, "w") as f:
            f.write(SIMD_F32_PROGRAM)

        simd_modes = [
            ("f32 simd x86_64 release+verify", ["--release", "--verify-codegen", "--opt-notes"], []),
            ("f32 simd x86_64 fast-math", ["--release", "--fast-math", "--verify-codegen", "--opt-notes"], []),
            ("f32 simd x86_64 no-simd", ["--release", "--no-simd"], []),
        ]
        if QEMU:
            simd_modes.append(("f32 simd aarch64 neon", ["--target", "aarch64-linux", "--release"], [QEMU]))
            simd_modes.append(("f32 simd aarch64 neon fast-math", ["--target", "aarch64-linux", "--release", "--fast-math"], [QEMU]))

        for label, flags, runner in simd_modes:
            out_bin = os.path.join(tmp, label.replace(" ", "_").replace("+", "_"))
            b = run([comp, "build", simd_src, "-o", out_bin] + flags)
            if b.returncode != 0:
                check(f"{label} build", False, b.stderr.strip())
                continue
            r = run(runner + [out_bin])
            check(f"{label} run", r.returncode == 0 and r.stdout.strip() == "SIMD_F32_OK", f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
            if "--opt-notes" in flags:
                notes = b.stdout + b.stderr
                has_for = "avx2 f32 for loop" in notes
                has_while = "avx2 f32 while loop" in notes
                check(f"{label} opt-notes", has_for and has_while, f"notes={notes!r}")

        # 5. Verify examples/hello binary sizes stay exact (840 B x86-64, 792 B AArch64)
        hello_dir = os.path.join(repo, "examples", "hello")
        h_x64 = os.path.join(tmp, "hello_x64")
        b = run([comp, "build", hello_dir, "-o", h_x64, "--release", "--strip"])
        sz_x64 = os.path.getsize(h_x64) if b.returncode == 0 else -1
        check("examples/hello x86-64 == 840 B", sz_x64 == 840, f"got {sz_x64} B ({b.stderr.strip()})")

        h_a64 = os.path.join(tmp, "hello_a64")
        b = run([comp, "build", hello_dir, "-o", h_a64, "--target", "aarch64-linux", "--release", "--strip"])
        sz_a64 = os.path.getsize(h_a64) if b.returncode == 0 else -1
        check("examples/hello aarch64 == 792 B", sz_a64 == 792, f"got {sz_a64} B ({b.stderr.strip()})")

    print(f"\n{passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
