#!/usr/bin/env python3
"""End-to-end test for the `fill_alpha` runtime intrinsic (std.rt).

`fill_alpha(dst, n_pixels, color)` is how Sweat fills RGBA8888 spans at SIMD
speed: the compiler emits a call to `_SW_fill_alpha`, an AVX2 8-pixel/iteration
loop behind the CPUID guard with an SSE2 4-pixel fallback and a scalar tail.
Every path must produce exactly the bytes std.image's scalar source-over loop
produced:

  sa = color & 255; sr = (color>>24)&255; sg = (color>>16)&255; sb = (color>>8)&255
  inv = 255 - sa;  sr_a = sr*sa+128;  sg_a = sg*sa+128;  sb_a = sb*sa+128
  d = pixel; dr = d&255; dg = (d>>8)&255; db = (d>>16)&255; da = d>>24
  nr = sr_a + dr*inv;  ng = sg_a + dg*inv;  nb = sb_a + db*inv;  na = da*inv+128
  out = ((nr+(nr>>8))>>8) | (((ng+(ng>>8))>>8)<<8)
      | (((nb+(nb>>8))>>8)<<16) | ((sa + ((na+(na>>8))>>8))<<24)

This checks that equality for all 256 alphas over a spread of RGB components on
randomised buffers (and every small length, so each tail class is hit), that
`--no-simd` builds are still exact and carry no vector instructions, that an
AArch64 build is exact too, and the `Image.replace_with` contract.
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


def scalar_body(indent):
    p = " " * indent
    q = " " * (indent + 2)
    return f"""{p}unsafe {{
{q}let sa = color & 255u32
{q}let sr = (color >> 24u32) & 255u32
{q}let sg = (color >> 16u32) & 255u32
{q}let sb = (color >> 8u32) & 255u32
{q}let inv = 255u32 - sa
{q}let sr_a = sr * sa + 128u32
{q}let sg_a = sg * sa + 128u32
{q}let sb_a = sb * sa + 128u32
{q}var off = 0usize
{q}let end_off = n * 4usize
{q}while off < end_off {{
{q}  let dpx = load_u32(ptr, off)
{q}  let dr = dpx & 255u32
{q}  let dg = (dpx >> 8u32) & 255u32
{q}  let db = (dpx >> 16u32) & 255u32
{q}  let da = dpx >> 24u32
{q}  let nr = sr_a + dr * inv
{q}  let ng = sg_a + dg * inv
{q}  let nb = sb_a + db * inv
{q}  let na = da * inv + 128u32
{q}  let or_ = (nr + (nr >> 8u32)) >> 8u32
{q}  let og = (ng + (ng >> 8u32)) >> 8u32
{q}  let ob = (nb + (nb >> 8u32)) >> 8u32
{q}  let oa = sa + ((na + (na >> 8u32)) >> 8u32)
{q}  store_u32(ptr, off, or_ | (og << 8u32) | (ob << 16u32) | (oa << 24u32))
{q}  off += 4usize
{q}}}
{p}}}"""


HARNESS = """
module fillalpha.main

use std.io (println)
use std.os (mmap_anon, munmap_raw)
use std.image (Image)
use std.rt (
  load_u8, store_u8, load_u32, store_u32, fill_alpha, copy_bytes,
  to_u64, to_u8, to_u32, to_i32, to_usize, heap_alloc_count
)

const BUFFERS: U32 = @BUFFERS@u32
const MAX_PX: USize = 4097usize

/// A xorshift64 so the buffers are deterministic but arbitrary.
fn xs_next(inout s: U64) -> U64 {
  var x = s
  x = x ^ (x << 13u64)
  x = x ^ (x >> 7u64)
  x = x ^ (x << 17u64)
  s = x
  x
}

/// The scalar source-over loop std.image used to run, byte for byte.
fn scalar_fill(ptr: RawPtr, n: USize, color: U32) -> Unit {
@SCALAR@
}

fn check_solid_fills() {
  // Exercise odd/even tails, short and bulk spans, and both clipped edges.
  for run in 1u32..68u32 {
    let width = run + 2u32
    let base = Image.new_rgba(width, 5u32, 0x10203040u32)
    var solid = base
    var opaque = base
    var mixed = base
    (inout solid).fill_rect(1u32, 1u32, run, 0xffffffffu32, 0x55667788u32)
    (inout opaque).fill_rect_alpha(-1i32, 1i32, to_i32(run + 1u32), 3i32, 0x556677ffu32)
    (inout mixed).fill_rect_alpha(-1i32, -1i32, 2i32, 2i32, 0x50607080u32)
    for y in 0u32..5u32 {
      for x in 0u32..width {
        let a = if y > 0u32 && x > 0u32 && x <= run { 0x55667788u32 } else { 0x10203040u32 }
        let b = if y > 0u32 && y < 4u32 && x < run { 0x556677ffu32 } else { 0x10203040u32 }
        let c = if x == 0u32 && y == 0u32 { 0x304050a0u32 } else { 0x10203040u32 }
        assert solid.get_pixel(x, y) == a
        assert opaque.get_pixel(x, y) == b
        assert mixed.get_pixel(x, y) == c
        assert base.get_pixel(x, y) == 0x10203040u32
      }
    }
  }
}

fn check_shared_images() {
  // A whole-frame write must preserve both Image and Bytes snapshots.
  // The odd-width rows exercise the aligned bulk copy and the tail.
  let original = Image.new_rgba(19u32, 3u32, 0x11223344u32)
  let saved = original.pixels
  var dst = original
  let src = Image.new_rgba(19u32, 3u32, 0xAABBCCDDu32)
  assert (inout dst).replace_with(src)
  for i in 0usize..dst.pixels.len() {
    assert dst.pixels[i] == src.pixels[i]
    assert saved[i] == original.pixels[i]
  }
  for y in 0u32..3u32 {
    for x in 0u32..19u32 {
      assert original.get_pixel(x, y) == 0x11223344u32
      assert dst.get_pixel(x, y) == 0xAABBCCDDu32
    }
  }
  // Replacing a unique destination does not allocate.
  let before = heap_alloc_count()
  assert (inout dst).replace_with(original)
  assert heap_alloc_count() == before
  assert src.get_pixel(0u32, 0u32) == 0xAABBCCDDu32

  // Replacing between aliases must preserve future value semantics.
  var alias = src
  assert (inout alias).replace_with(src)
  (inout alias).set_pixel(0u32, 0u32, 0u32)
  assert src.get_pixel(0u32, 0u32) == 0xAABBCCDDu32

  // A malformed public image is rejected before detaching or copying.
  let bad = Image(width: 0xffffffffu32, height: 0xffffffffu32, pixels: saved)
  var invalid = bad
  let mark = heap_alloc_count()
  assert !(inout invalid).replace_with(bad)
  (inout invalid).fill_rect(0u32, 0u32, 1u32, 1u32, 0u32)
  (inout invalid).fill_rect_alpha(0i32, 0i32, 1i32, 1i32, 0xffu32)
  assert heap_alloc_count() == mark
}

fn main() io -> Unit {
  check_shared_images()
  check_solid_fills()
  let cap = MAX_PX * 4usize
  let ma = unsafe { mmap_anon(cap, 3) }
  let a = match ma { .ok(p) { p } .err(e) { println("mmap: " + e.message); return } }
  let mb = unsafe { mmap_anon(cap, 3) }
  let b = match mb { .ok(p) { p } .err(e) { println("mmap: " + e.message); return } }

  var bad: U64 = 0u64
  var cases: U64 = 0u64
  var seed: U64 = 0x9E3779B97F4A7C15u64

  /* Every alpha, a spread of RGB components, randomised destinations. */
  var alpha: U32 = 0u32
  while alpha < 256u32 {
    var bi: U32 = 0u32
    while bi < BUFFERS {
      let n = 1024usize + (to_usize(bi) * 89usize) % 3000usize
      var i = 0usize
      unsafe {
        while i < n * 4usize {
          let r = xs_next(inout seed)
          store_u8(a, i, to_u8(r & 255u64))
          i += 1usize
        }
        copy_bytes(b, a, n * 4usize)
      }
      let cr = (to_u32(bi) * 37u32 + 11u32 * alpha) & 255u32
      let cg = (to_u32(bi) * 61u32 + 97u32) & 255u32
      let cb = (to_u32(bi) * 113u32 + 5u32 * alpha) & 255u32
      let color = (cr << 24u32) | (cg << 16u32) | (cb << 8u32) | alpha
      scalar_fill(b, n, color)
      unsafe { fill_alpha(a, n, color) }
      var j = 0usize
      unsafe {
        while j < n * 4usize {
          if load_u8(a, j) != load_u8(b, j) {
            bad += 1u64
          }
          j += 1usize
        }
      }
      cases += 1u64
      bi += 1u32
    }
    alpha += 1u32
  }

  /* Every small length: the 8/4/1 pixel tails, and counts below one block. */
  var len: USize = 1usize
  while len <= 17usize {
    var i = 0usize
    unsafe {
      while i < cap {
        let r = xs_next(inout seed)
        store_u8(a, i, to_u8(r & 255u64))
        i += 1usize
      }
      copy_bytes(b, a, cap)
    }
    var color = 0x3CA0E680u32
    scalar_fill(b, len, color)
    unsafe { fill_alpha(a, len, color) }
    /* `b` is a full copy of `a` with only the first `len` pixels rewritten, so
       comparing the whole buffer proves both the span and that nothing past
       the span was touched. */
    var j = 0usize
    unsafe {
      while j < cap {
        if load_u8(a, j) != load_u8(b, j) {
          bad += 1u64
        }
        j += 1usize
      }
    }
    cases += 1u64
    len += 1usize
  }

  /* replace_with: wholesale copy when the sizes match, false otherwise. */
  var rw_ok: Bool = true
  var one = Image.new_rgba(4u32, 3u32, 0x11223344u32)
  var two = Image.new_rgba(4u32, 3u32, 0xAABBCCDDu32)
  if !(inout one).replace_with(two) {
    rw_ok = false
  }
  var k = 0usize
  while k < one.pixels.len() {
    if one.pixels[k] != two.pixels[k] {
      rw_ok = false
    }
    k += 1usize
  }
  var wide = Image.new_rgba(5u32, 3u32, 0x11223344u32)
  if (inout one).replace_with(wide) {
    /* a size mismatch must decline and leave `one` as `two` left it */
    rw_ok = false
  }
  if one.pixels[0usize] != 0xAAu8 {
    rw_ok = false
  }
  var blank = Image.new_rgba(0u32, 0u32, 0u32)
  if (inout one).replace_with(blank) {
    rw_ok = false
  }
  var blank2 = Image.new_rgba(0u32, 0u32, 0u32)
  if (inout blank).replace_with(blank2) {
    /* empty on both sides: still no copy */
    rw_ok = false
  }

  let _ = unsafe { munmap_raw(a, cap) }
  let _ = unsafe { munmap_raw(b, cap) }
  if bad == 0u64 {
    println("fill_alpha ok " + String.from_u64(cases))
  } else {
    println("fill_alpha mismatches " + String.from_u64(bad))
  }
  if rw_ok {
    println("replace_with ok")
  } else {
    println("replace_with broken")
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


def run(cmd, timeout=300):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def write_pkg(tmp, dirname, pkgname, buffers):
    src_dir = os.path.join(tmp, dirname)
    os.makedirs(os.path.join(src_dir, "src"), exist_ok=True)
    with open(os.path.join(src_dir, "sweat.json"), "w") as f:
        f.write('{ "name": "%s", "version": "0.1.0", "src": "src" }\n' % pkgname)
    body = HARNESS.replace("@BUFFERS@", str(buffers)).replace("@SCALAR@", scalar_body(4))
    with open(os.path.join(src_dir, "src", "main.swt"), "w") as f:
        f.write(body)
    return src_dir


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=SWEAT)
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="sweat-fill-alpha-") as tmp:
        return run_checks(args.compiler, tmp)


def run_checks(comp, tmp):
    src_dir = write_pkg(tmp, "fillalpha", "fillalpha", 64)
    out = os.path.join(tmp, "fillalpha-bin")

    r = run([comp, "build", src_dir, "-o", out])
    if r.returncode != 0:
        fail("fill_alpha builds", (r.stdout + r.stderr)[-1500:])
        print(f"\n{PASS} passed, {FAIL} failed")
        return 1
    ok("fill_alpha builds")

    r = run([out])
    if r.returncode != 0 or "fill_alpha ok 16401" not in r.stdout:
        fail("fill_alpha is bit-identical to the scalar loop", (r.stdout + r.stderr)[-800:])
    else:
        ok("fill_alpha is bit-identical to the scalar loop (256 alphas x 64 buffers + every length 1..17)")
    if r.returncode != 0 or "replace_with ok" not in r.stdout:
        fail("Image.replace_with contract", (r.stdout + r.stderr)[-800:])
    else:
        ok("Image.replace_with contract (copy / size mismatch / empty)")

    no_simd = os.path.join(tmp, "fillalpha-no-simd")
    r = run([comp, "build", src_dir, "--no-simd", "-o", no_simd])
    if r.returncode != 0:
        fail("fill_alpha builds without SIMD", (r.stdout + r.stderr)[-1500:])
    else:
        r = run([no_simd])
        if r.returncode != 0 or "fill_alpha ok" not in r.stdout:
            fail("fill_alpha is exact without SIMD", (r.stdout + r.stderr)[-800:])
        else:
            ok("fill_alpha is exact without SIMD")
        dis = run(["objdump", "-d", no_simd])
        if dis.returncode != 0 or any(reg in dis.stdout for reg in ("%xmm", "%ymm", "%zmm")):
            fail("fill_alpha emits no SIMD instructions with --no-simd", dis.stderr[-800:])
        else:
            ok("fill_alpha emits no SIMD instructions with --no-simd")

    qemu = shutil.which("qemu-aarch64") or shutil.which("qemu-aarch64-static")
    if qemu:
        arm_src = write_pkg(tmp, "fillalpha_arm", "fillalpha", 4)
        arm = os.path.join(tmp, "fillalpha-aarch64")
        r = run([comp, "build", arm_src, "--target", "aarch64-linux", "-o", arm])
        if r.returncode != 0:
            fail("AArch64 fill_alpha builds", (r.stdout + r.stderr)[-1500:])
        else:
            r = run([qemu, arm])
            if r.returncode != 0 or "fill_alpha ok" not in r.stdout:
                fail("AArch64 fill_alpha is exact", (r.stdout + r.stderr)[-800:])
            else:
                ok("AArch64 fill_alpha is exact")
    else:
        print("  [SKIP] AArch64 fill_alpha (QEMU not installed)")

    # A pre-AVX2 x86-64 CPU (Nehalem has SSE2 but no AVX) takes the SSE2 path.
    qx = shutil.which("qemu-x86_64") or shutil.which("qemu-x86_64-static")
    if qx:
        sse_src = write_pkg(tmp, "fillalpha_sse2", "fillalpha", 4)
        sse = os.path.join(tmp, "fillalpha-sse2")
        r = run([comp, "build", sse_src, "-o", sse])
        if r.returncode != 0:
            fail("SSE2 build", (r.stdout + r.stderr)[-1500:])
        else:
            r = run([qx, "-cpu", "Nehalem", sse])
            if r.returncode != 0 or "fill_alpha ok" not in r.stdout:
                fail("SSE2-only CPU path is exact", (r.stdout + r.stderr)[-800:])
            else:
                ok("SSE2-only CPU path is exact (qemu -cpu Nehalem)")
    else:
        print("  [SKIP] SSE2 path (qemu-x86_64 not installed)")

    print(f"\n{PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
