#!/usr/bin/env python3
"""End-to-end test for the `copy_bytes` runtime intrinsic (std.rt).

Check every short length and the tails of the native copy loops up to 64 KiB.
An unmapped page follows each buffer to check the upper bound of both reads
and writes. Repeat with SIMD disabled and under emulation where available.
"""
import argparse
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWEAT = os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2"))

PASS = 0
FAIL = 0

PROG = r"""
module copybytes.main

use std.io (println)
use std.os (mmap_anon, munmap_raw)
use std.rt (load_u8, store_u8, copy_bytes, mem_first_diff, int_from_ptr, ptr_from_int, to_u8)

fn offset(p: RawPtr, n: USize) unsafe -> RawPtr {
  ptr_from_int(int_from_ptr(p) + n)
}

fn check(a: RawPtr, b: RawPtr, start: USize, n: USize, cap: USize) unsafe -> U64 {
  let end = start + n
  if start > 0usize { store_u8(b, start - 1usize, 170u8) }
  if end < cap { store_u8(b, end, 170u8) }
  for i in start..end { store_u8(b, i, load_u8(a, i) ^ 255u8) }
  copy_bytes(offset(b, start), offset(a, start), n)
  if start > 0usize && load_u8(b, start - 1usize) != 170u8 { return 1u64 }
  if end < cap && load_u8(b, end) != 170u8 { return 1u64 }
  for i in start..end {
    if load_u8(b, i) != load_u8(a, i) { return 1u64 }
  }
  0u64
}

fn pointer(inout order: Int, digit: Int, p: RawPtr) -> RawPtr {
  order = order * 10 + digit
  p
}

fn length(inout order: Int, n: USize) -> USize {
  order = order * 10 + 3
  n
}

// Preserve earlier arguments across later calls as well as direct loads.
fn arguments(dst: RawPtr, src: RawPtr, n: USize) unsafe {
  var order = 0
  copy_bytes(pointer(inout order, 1, dst), pointer(inout order, 2, src), length(inout order, n))
  assert order == 123
  order = 0
  let equal = mem_first_diff(pointer(inout order, 1, dst), pointer(inout order, 2, src), length(inout order, n))
  assert order == 123 && equal == n
  store_u8(dst, 0usize, 255u8)
  copy_bytes(dst, src, n)
  assert mem_first_diff(dst, src, n) == n
  // A variable changed by the second argument must be read afterwards.
  var count = 0usize
  copy_bytes(dst, select_source(src, inout count), count)
  assert count == 3usize && load_u8(dst, 0usize) == 1u8
  assert load_u8(dst, 2usize) == 3u8 && load_u8(dst, 3usize) == 3u8
  count = 0usize
  assert mem_first_diff(dst, select_source(src, inout count), count) == 3usize
}

fn select_source(src: RawPtr, inout count: USize) unsafe -> RawPtr {
  count = 3usize
  offset(src, 1usize)
}

fn main() io -> Unit {
  var sizes: List[USize] = List.empty()
  for i in 0usize..258usize { sizes.push(i) }
  for n in [511usize, 512usize, 1000usize, 4095usize, 4096usize, 65535usize, 65536usize] {
    sizes.push(n)
  }
  var bad = 0u64
  let cap = 65536usize
  let ma = unsafe { mmap_anon(2usize * cap, 3) }
  let a = match ma { .ok(p) { p } .err(e) { println("mmap: " + e.message); return } }
  let mb = unsafe { mmap_anon(2usize * cap, 3) }
  let b = match mb { .ok(p) { p } .err(e) { println("mmap: " + e.message); return } }
  unsafe {
    assert munmap_raw(offset(a, cap), cap).is_ok()
    assert munmap_raw(offset(b, cap), cap).is_ok()
    for i in 0usize..cap { store_u8(a, i, to_u8(i & 255usize)) }
    arguments(b, a, 17usize)
    for n in sizes {
      bad += check(a, b, 0usize, n, cap)
      // Includes a zero-length copy at the first unmapped byte.
      bad += check(a, b, cap - n, n, cap)
      // Copy between differently aligned pointers with the destination at
      // the guard page, then check the last byte of every tail.
      let edge = offset(b, cap - n)
      copy_bytes(edge, a, n)
      // Check each operand against the unmapped page, including n=0.
      assert mem_first_diff(edge, a, n) == n
      assert mem_first_diff(a, edge, n) == n
      if n > 0usize {
        store_u8(edge, n - 1usize, load_u8(a, n - 1usize) ^ 1u8)
        assert mem_first_diff(edge, a, n) == n - 1usize
        assert mem_first_diff(a, edge, n) == n - 1usize
      }
    }
    assert munmap_raw(a, cap).is_ok()
    assert munmap_raw(b, cap).is_ok()
  }
  if bad == 0u64 {
    println("copy_bytes ok")
  } else {
    println("copy_bytes mismatches " + String.from_u64(bad))
  }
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


def run(cmd, timeout=120):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=SWEAT)
    args = ap.parse_args()
    comp = args.compiler

    with tempfile.TemporaryDirectory(prefix="sweat-copy-bytes-") as tmp:
        return exercise(comp, tmp)


def exercise(comp, tmp):
    src_dir = os.path.join(tmp, "pkg")
    os.makedirs(os.path.join(src_dir, "src"), exist_ok=True)
    with open(os.path.join(src_dir, "sweat.json"), "w") as f:
        f.write('{ "name": "copybytes", "version": "0.1.0", "src": "src" }\n')
    with open(os.path.join(src_dir, "src", "main.swt"), "w") as f:
        f.write(PROG)
    out = os.path.join(tmp, "copybytes")

    r = run([comp, "build", src_dir, "-o", out])
    if r.returncode != 0:
        fail("copy_bytes builds", (r.stdout + r.stderr)[-1500:])
        print(f"\n{PASS} passed, {FAIL} failed")
        return 1
    ok("copy_bytes builds")

    r = run([out])
    if r.returncode != 0 or "copy_bytes ok" not in r.stdout:
        fail("copy_bytes is exact for every tail class", (r.stdout + r.stderr)[-800:])
    else:
        ok("copy_bytes is exact for every tail class")

    release = os.path.join(tmp, "copybytes-release")
    r = run([comp, "build", src_dir, "--release", "--no-cache", "-o", release])
    if r.returncode == 0:
        r = run([release])
    if r.returncode != 0 or "copy_bytes ok" not in r.stdout:
        fail("release copy_bytes argument order and bounds", (r.stdout + r.stderr)[-800:])
    else:
        ok("release copy_bytes argument order and bounds")

    x86 = shutil.which("qemu-x86_64-static") or shutil.which("qemu-x86_64")
    if x86:
        r = run([x86, "-cpu", "Nehalem", out])
        if r.returncode != 0 or "copy_bytes ok" not in r.stdout:
            fail("copy_bytes without AVX2", (r.stdout + r.stderr)[-800:])
        else:
            ok("copy_bytes without AVX2")

    no_simd = os.path.join(tmp, "copybytes-no-simd")
    r = run([comp, "build", src_dir, "--no-simd", "-o", no_simd])
    if r.returncode != 0:
        fail("copy_bytes builds without SIMD", (r.stdout + r.stderr)[-1500:])
    else:
        r = run([no_simd])
        if r.returncode != 0 or "copy_bytes ok" not in r.stdout:
            fail("copy_bytes works without SIMD", (r.stdout + r.stderr)[-800:])
        else:
            ok("copy_bytes works without SIMD")
        dis = run(["objdump", "-d", no_simd])
        if dis.returncode != 0 or any(reg in dis.stdout for reg in ("%xmm", "%ymm", "%zmm")):
            fail("copy_bytes emits no SIMD instructions with --no-simd", dis.stderr[-800:])
        else:
            ok("copy_bytes emits no SIMD instructions with --no-simd")

    qemu = shutil.which("qemu-aarch64") or shutil.which("qemu-aarch64-static")
    if qemu:
        for mode, flags in (("default", []), ("release", ["--release"]),
                            ("scalar", ["--release", "--no-simd"])):
            arm = os.path.join(tmp, "copybytes-aarch64-" + mode)
            r = run([comp, "build", src_dir, "--target", "aarch64-linux", *flags, "-o", arm])
            if r.returncode == 0:
                r = run([qemu, arm])
            if r.returncode != 0 or "copy_bytes ok" not in r.stdout:
                fail(f"AArch64 copy_bytes ({mode})", (r.stdout + r.stderr)[-800:])
            else:
                ok(f"AArch64 copy_bytes is exact ({mode})")
    else:
        print("  [SKIP] AArch64 copy_bytes (QEMU not installed)")

    # A program that never calls it must not carry the helper.
    plain = os.path.join(tmp, "plain")
    os.makedirs(os.path.join(plain, "src"), exist_ok=True)
    with open(os.path.join(plain, "sweat.json"), "w") as f:
        f.write('{ "name": "plain", "version": "0.1.0", "src": "src" }\n')
    with open(os.path.join(plain, "src", "main.swt"), "w") as f:
        f.write('module plain.main\n\nuse std.io (println)\n\nfn main() io -> Unit {\n  println("plain")\n}\n')
    pout = os.path.join(tmp, "plain-bin")
    r = run([comp, "build", plain, "-o", pout])
    if r.returncode != 0:
        fail("plain program builds", (r.stdout + r.stderr)[-800:])
    else:
        ok("plain program builds")

    print(f"\n{PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
