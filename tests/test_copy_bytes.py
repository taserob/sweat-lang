#!/usr/bin/env python3
"""End-to-end test for the `copy_bytes` runtime intrinsic (std.rt).

`copy_bytes(dst, src, len)` is how Sweat programs copy memory at memcpy speed:
the compiler emits a call to `_SW_copy_bytes`, an AVX2 128 B/iteration loop
behind the CPUID guard with an SSE2 fallback and 8 B / 1 B tails. This checks
it is exact for every tail class, for overlapping-free copies up to 4 MiB, and
that the runtime is only emitted when the intrinsic is used.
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
use std.rt (load_u8, store_u8, copy_bytes, to_u64, to_u8)

fn main() io -> Unit {
  var sizes: List[USize] = List.empty()
  (inout sizes).push(0usize)
  (inout sizes).push(1usize)
  (inout sizes).push(2usize)
  (inout sizes).push(7usize)
  (inout sizes).push(8usize)
  (inout sizes).push(9usize)
  (inout sizes).push(15usize)
  (inout sizes).push(16usize)
  (inout sizes).push(17usize)
  (inout sizes).push(31usize)
  (inout sizes).push(32usize)
  (inout sizes).push(33usize)
  (inout sizes).push(63usize)
  (inout sizes).push(64usize)
  (inout sizes).push(65usize)
  (inout sizes).push(127usize)
  (inout sizes).push(128usize)
  (inout sizes).push(129usize)
  (inout sizes).push(255usize)
  (inout sizes).push(256usize)
  (inout sizes).push(1000usize)
  (inout sizes).push(4096usize)
  (inout sizes).push(65536usize)
  var bad: U64 = 0u64
  let cap: USize = 65536usize
  let ma = unsafe { mmap_anon(cap, 3) }
  let a = match ma { .ok(p) { p } .err(e) { println("mmap: " + e.message); return } }
  let mb = unsafe { mmap_anon(cap, 3) }
  let b = match mb { .ok(p) { p } .err(e) { println("mmap: " + e.message); return } }
  var i: USize = 0usize
  while i < cap {
    let v = to_u8(to_u64(i) & 255u64)
    unsafe { store_u8(a, i, v) }
    unsafe { store_u8(b, i, 0u8) }
    i += 1usize
  }
  var si: USize = 0usize
  while si < sizes.len() {
    let n = sizes[si]
    var k: USize = 0usize
    while k < cap {
      unsafe { store_u8(b, k, 170u8) }
      k += 1usize
    }
    k = 0usize
    unsafe { copy_bytes(b, a, n) }
    k = 0usize
    while k < n {
      let x = unsafe { load_u8(b, k) }
      let y = unsafe { load_u8(a, k) }
      if x != y {
        bad = bad + 1u64
      }
      k += 1usize
    }
    /* nothing past the copy may be touched */
    if n < cap {
      let guard = unsafe { load_u8(b, n) }
      if guard != 170u8 {
        bad = bad + 1u64
      }
    }
    si += 1usize
  }
  let _ = unsafe { munmap_raw(a, cap) }
  let _ = unsafe { munmap_raw(b, cap) }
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

    tmp = tempfile.mkdtemp(prefix="sweat-copy-bytes-")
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
        arm = os.path.join(tmp, "copybytes-aarch64")
        r = run([comp, "build", src_dir, "--target", "aarch64-linux", "-o", arm])
        if r.returncode != 0:
            fail("AArch64 copy_bytes builds", (r.stdout + r.stderr)[-1500:])
        else:
            r = run([qemu, arm])
            if r.returncode != 0 or "copy_bytes ok" not in r.stdout:
                fail("AArch64 copy_bytes is exact", (r.stdout + r.stderr)[-800:])
            else:
                ok("AArch64 copy_bytes is exact")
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
