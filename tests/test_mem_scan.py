#!/usr/bin/env python3
"""End-to-end test for the std.rt byte-scan intrinsics.

`mem_find_byte`, `mem_find_byte2`, `mem_find_pair`, `mem_count_byte`,
`mem_find_range`, `mem_find_run_range` and `mem_first_diff` lower
to runtime helpers with AVX2, SSE2 and scalar paths behind the
CPUID guard, and to NEON and scalar loops on AArch64. A seeded fuzz compares each with
a byte-at-a-time reference over every alignment and tail length, in debug,
release, --no-simd and AArch64 (QEMU) builds.
"""
import argparse
import os
import shutil
import subprocess
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWEAT = os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2"))

PASS = 0
FAIL = 0

PROG = r"""
module memscan.main

use std.io (println)
use std.rt (heap_alloc, heap_free, store_u8, load_u8, mem_first_diff, copy_bytes, mem_find_byte, mem_find_byte2, mem_find_pair, mem_count_byte, mem_find_range, mem_find_run_range, ptr_from_int, int_from_ptr, to_u8, to_usize)
use std.core (ptr_off)

fn ref_find(p: RawPtr, n: USize, b: U8) unsafe -> USize {
  var i = 0usize
  while i < n {
    if load_u8(p, i) == b { return i }
    i += 1usize
  }
  n
}

fn ref_find2(p: RawPtr, n: USize, b: U8, c: U8) unsafe -> USize {
  var i = 0usize
  while i < n {
    let v = load_u8(p, i)
    if v == b || v == c { return i }
    i += 1usize
  }
  n
}

fn ref_pair(p: RawPtr, n: USize, b: U8, c: U8, gap: USize) unsafe -> USize {
  if gap >= n { return n }
  var i = 0usize
  while i + gap < n {
    if load_u8(p, i) == b && load_u8(p, i + gap) == c { return i }
    i += 1usize
  }
  n
}

fn ref_count(p: RawPtr, n: USize, b: U8) unsafe -> USize {
  var i = 0usize
  var k = 0usize
  while i < n {
    if load_u8(p, i) == b { k += 1usize }
    i += 1usize
  }
  k
}

fn ref_range(p: RawPtr, n: USize, lo: U8, hi: U8) unsafe -> USize {
  var i = 0usize
  while i < n {
    let v = load_u8(p, i)
    if v >= lo && v <= hi { return i }
    i += 1usize
  }
  n
}

fn ref_run_range(p: RawPtr, n: USize, lo: U8, hi: U8, run: USize) unsafe -> USize {
  if run == 0usize { return 0usize }
  if run > n { return n }
  var at = 0usize
  while at + run <= n {
    var i = 0usize
    while i < run {
      let v = load_u8(p, at + i)
      if v < lo || v > hi { break }
      i += 1usize
    }
    if i == run { return at }
    at += 1usize
  }
  n
}

fn main() io -> Unit {
  let total = 600usize
  let buf = unsafe { heap_alloc(total + 64usize) }
  let other = unsafe { heap_alloc(total + 64usize) }
  var seed = 12345usize
  var failures = 0
  var checks = 0
  var trial = 0usize
  while trial < 4000usize {
    // Fill with a small alphabet so matches are frequent and also absent.
    var i = 0usize
    let alpha = 2usize + (trial % 9usize)
    while i < total + 64usize {
      seed = (seed * 1103515245usize + 12345usize) % 2147483648usize
      let v = to_u8(97usize + (seed / 65536usize) % alpha)
      unsafe { store_u8(buf, i, v) }
      i += 1usize
    }
    seed = (seed * 1103515245usize + 12345usize) % 2147483648usize
    let off = seed % 33usize
    let n = (seed / 64usize) % (total - 40usize)
    let p = unsafe { ptr_off(buf, off) }
    let b = to_u8(97usize + (seed / 7usize) % 11usize)
    let c = to_u8(97usize + (seed / 13usize) % 11usize)
    let gap = (seed / 17usize) % 40usize
    let lo = to_u8((seed / 23usize) % 256usize)
    let hi = to_u8(to_usize(lo) + ((255usize - to_usize(lo)) * ((seed / 29usize) % 256usize)) / 255usize)
    let r1 = unsafe { mem_find_byte(p, n, b) }
    let e1 = unsafe { ref_find(p, n, b) }
    let r2 = unsafe { mem_find_byte2(p, n, b, c) }
    let e2 = unsafe { ref_find2(p, n, b, c) }
    let r3 = unsafe { mem_find_pair(p, n, b, c, gap) }
    let e3 = unsafe { ref_pair(p, n, b, c, gap) }
    let r4 = unsafe { mem_count_byte(p, n, b) }
    let e4 = unsafe { ref_count(p, n, b) }
    let r5 = unsafe { mem_find_range(p, n, lo, hi) }
    let e5 = unsafe { ref_range(p, n, lo, hi) }
    let run = (seed / 31usize) % 21usize
    let r6 = unsafe { mem_find_run_range(p, n, lo, hi, run) }
    let e6 = unsafe { ref_run_range(p, n, lo, hi, run) }
    let q = unsafe { ptr_off(other, 32usize - off) }
    unsafe { copy_bytes(q, p, n) }
    let equal = unsafe { mem_first_diff(p, q, n) }
    let index = trial % (n + 1usize)
    if index < n { unsafe { store_u8(q, index, load_u8(q, index) ^ 128u8) } }
    let diff = unsafe { mem_first_diff(p, q, n) }
    if equal != n || diff != index { failures += 1 }
    checks += 8
    if r1 != e1 || r2 != e2 || r3 != e3 || r4 != e4 || r5 != e5 || r6 != e6 {
      failures += 1
      if failures < 5 {
        println("FAIL n={n} off={off} gap={gap} range={lo}..{hi} run={run}: {r1}/{e1} {r2}/{e2} {r3}/{e3} {r4}/{e4} {r5}/{e5} {r6}/{e6}")
      }
    }
    trial += 1usize
  }
  // Exercise every first-hit lane and tail, including a second matching
  // lane in a later vector. Random inputs rarely reach the long loop.
  unsafe {
    let zeros = ptr_off(other, 3usize)
    for i in 0usize..514usize {
      store_u8(buf, i, 0u8)
      store_u8(zeros, i, 0u8)
    }
    for n in 1usize..514usize {
      if mem_find_byte(buf, n, 255u8) != n { failures += 1 }
      store_u8(buf, n - 1usize, 255u8)
      let gap = 1usize + n / 3usize
      let at = if gap < n { n - 1usize - gap } else { n }
      if mem_find_pair(buf, n, 0u8, 255u8, gap) != at { failures += 1 }
      // The final count vector can overlap a previous block. Every lane
      // before the marker matches zero and must be counted exactly once.
      if mem_count_byte(buf, n, 0u8) != n - 1usize { failures += 1 }
      if mem_count_byte(buf, n, 255u8) != 1usize { failures += 1 }
      checks += 4
      for i in 0usize..n {
        store_u8(buf, i, 255u8)
        if mem_find_byte(buf, n, 255u8) != i { failures += 1 }
        if mem_find_byte2(buf, n, 127u8, 255u8) != i { failures += 1 }
        // The marker at n - 1 remains live. Report i before a
        // mismatch in a later lane or the second half of a block.
        if mem_first_diff(buf, zeros, n) != i { failures += 1 }
        store_u8(buf, i, 0u8)
        checks += 3
      }
    }
  }
  // Byte values with the high bit set and zero must also work.
  unsafe { store_u8(buf, 0usize, 0u8) }
  unsafe { store_u8(buf, 100usize, 255u8) }
  let z = unsafe { mem_find_byte(buf, 200usize, 255u8) }
  if z != 100usize { failures += 1 }
  let zz = unsafe { mem_find_byte(buf, 200usize, 0u8) }
  if zz != 0usize { failures += 1 }
  let e = unsafe { mem_find_byte(buf, 0usize, 97u8) }
  if e != 0usize { failures += 1 }
  // Ascending bytes cover every first lane and all unsigned bounds,
  // including equal and reversed endpoints. A two-byte run needs lo < hi.
  for i in 0usize..256usize { unsafe { store_u8(buf, i, to_u8(i)) } }
  for lo in 0usize..256usize {
    for hi in 0usize..256usize {
      let one = if lo <= hi { lo } else { 256usize }
      let two = if lo < hi { lo } else { 256usize }
      unsafe {
        if mem_find_range(buf, 256usize, to_u8(lo), to_u8(hi)) != one { failures += 1 }
        if mem_find_run_range(buf, 256usize, to_u8(lo), to_u8(hi), 2usize) != two { failures += 1 }
      }
      checks += 2
    }
  }
  unsafe {
    if mem_find_range(buf, 0usize, 0u8, 255u8) != 0usize { failures += 1 }
    if mem_find_run_range(buf, 256usize, 255u8, 0u8, 0usize) != 0usize { failures += 1 }
  }
  checks += 2
  unsafe { heap_free(buf); heap_free(other) }
  println("checks={checks} failures={failures}")
}
"""


def ok(name):
    global PASS
    PASS += 1
    print(f"  [PASS] {name}")


def fail(name, detail=""):
    global FAIL
    FAIL += 1
    print(f"  [FAIL] {name}: {detail}")


def run(cmd, timeout=180):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def check_build(comp, src_dir, out, flags, runner, label):
    r = run([comp, "build", src_dir, *flags, "-o", out])
    if r.returncode != 0:
        fail(f"{label} builds", (r.stdout + r.stderr)[-1500:])
        return False
    r = run([*runner, out])
    if r.returncode != 0 or "failures=0" not in r.stdout:
        fail(f"{label} matches the reference scan", f"exit={r.returncode} {(r.stdout + r.stderr)[-800:]}")
        return False
    ok(f"{label} matches the reference scan")
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=SWEAT)
    comp = ap.parse_args().compiler

    tmp = tempfile.mkdtemp(prefix="sweat-mem-scan-")
    try:
        src_dir = os.path.join(tmp, "pkg")
        os.makedirs(os.path.join(src_dir, "src"))
        with open(os.path.join(src_dir, "sweat.json"), "w") as f:
            f.write('{ "name": "memscan", "version": "0.1.0", "src": "src" }\n')
        with open(os.path.join(src_dir, "src", "main.swt"), "w") as f:
            f.write(PROG)

        check_build(comp, src_dir, os.path.join(tmp, "debug"), [], [], "x86-64 debug")
        check_build(comp, src_dir, os.path.join(tmp, "release"), ["--release"], [], "x86-64 release")
        no_simd = os.path.join(tmp, "no-simd")
        if check_build(comp, src_dir, no_simd, ["--no-simd"], [], "x86-64 --no-simd"):
            dis = run(["objdump", "-d", no_simd])
            if dis.returncode != 0 or any(reg in dis.stdout for reg in ("%xmm", "%ymm", "%zmm")):
                fail("--no-simd scan helpers emit no SIMD instructions", dis.stderr[-800:])
            else:
                ok("--no-simd scan helpers emit no SIMD instructions")

        qemu = shutil.which("qemu-aarch64") or shutil.which("qemu-aarch64-static")
        if qemu:
            check_build(comp, src_dir, os.path.join(tmp, "a64"), ["--target", "aarch64-linux"], [qemu], "AArch64")
            check_build(comp, src_dir, os.path.join(tmp, "a64-release"), ["--target", "aarch64-linux", "--release"], [qemu], "AArch64 release")
        else:
            print("  [SKIP] AArch64 scan helpers (QEMU not installed)")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"\n{PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
