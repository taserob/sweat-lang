#!/usr/bin/env python3
"""GAP-44 regression, bit-exactness, zero-alloc, worker-pool and benchmark tests for std.kms.

Covers:
  1. Exhaustive bit-exactness of kms_blend_xrgb_row, kms_blend_argb_row and
     kms_blur_v_row across x86-64 AVX2, x86-64 SSE2 (via qemu-x86_64-static -cpu qemu64),
     x86-64 --no-simd, AArch64 NEON, AArch64 --no-simd, and WASM32 build + node run.
  2. Full KmsScreen integration (spliced from compiler/src/stdlib_kms.swt):
     - 1:1 translucent XRGB & premult ARGB blits (alpha=255 and alpha<255),
     - Exact 3-pass blur_rect vs reference scalar prefix-sum blur (constant,
       screen edges, clip isolation, large radius, wide cnt>4095, parallel),
     - Clip-aware & reusable-scratch blit_xrgb_rounded / blit_argb_rounded,
     - Zero steady-state heap allocations on repeated blur_rect, rounded blit,
       and parallel 1:1 blits,
     - Persistent futex worker pool lazy spawn, reuse, set_worker_threads
       transitions, null rt_state fallback, and leak-free close()/Drop.
  3. Safe public std.kms API check (--forbid-unsafe, unchanged ref self signatures).
  4. Optional --bench micro-benchmarks comparing SIMD+pool vs 1T vs --no-simd.
"""
import argparse
import ast
import os
import shutil
import subprocess
import sys
import tempfile

from kms_fixture import native_kms_syscalls

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCE = os.path.join(ROOT, "compiler", "src", "stdlib_kms.swt")

failures = 0


def check(name, passed, detail=""):
    global failures
    print(f"  [{'PASS' if passed else 'FAIL'}] {name}")
    if not passed:
        failures += 1
        if detail:
            for line in detail.strip().splitlines()[:25]:
                print(f"         {line}")


def run(cmd, cwd=None, timeout=180):
    return subprocess.run(cmd, cwd=cwd, text=True, capture_output=True, timeout=timeout)


def generated_kms_source():
    output = []
    prefix = "bbuf_lit(inout a, inout b, "
    text = open(SOURCE, encoding="utf-8").read()
    i = 0
    n = len(text)
    while i < n:
        nl = text.find("\n", i)
        if nl < 0:
            nl = n
        raw_line = text[i:nl]
        line = raw_line.strip()
        i = nl + 1
        for pfx in (prefix, "str_lit("):
            if line.startswith(pfx):
                arg = line[len(pfx):]
                if arg.startswith("r#"):
                    hashes = 0
                    while 1 + hashes < len(arg) and arg[1 + hashes] == "#":
                        hashes += 1
                    if 1 + hashes < len(arg) and arg[1 + hashes] == '"':
                        close = '"' + ("#" * hashes) + ")"
                        start_col = raw_line.index(pfx) + len(pfx) + 2 + hashes
                        body_start = (i - len(raw_line) - 1) + start_col
                        if nl == n:
                            body_start = (n - len(raw_line)) + start_col
                        end = text.find(close, body_start)
                        if end >= 0:
                            output.append(text[body_start:end])
                            after = text.find("\n", end + len(close))
                            i = n if after < 0 else after + 1
                            break
                elif pfx == prefix and line.endswith(")"):
                    output.append(ast.literal_eval(arg[:-1]))
                    break
    return "".join(output)


def splice_kms(kms_src, mod_name, extra_uses, harness_body):
    assert kms_src.startswith("module std.kms\n")
    kms_src = native_kms_syscalls(kms_src)
    return f"module {mod_name}.main\n{extra_uses}\n" + kms_src[len("module std.kms\n"):] + "\n" + harness_body


INTRINSIC_TEST_SWT = r'''module intr_test.main
use std.rt (
  heap_alloc, heap_free, load_u32, store_u32, ptr_from_int, int_from_ptr,
  to_u32, to_u64, to_usize,
  kms_blend_xrgb_row, kms_blend_argb_row, kms_blur_v_row, kms_blur_h_row
)

fn ref_xrgb_pixel(p: U32, d: U32, alpha: U32) -> U32 {
  if alpha == 0u32 { return d }
  if alpha == 255u32 { return p | 0xff000000u32 }
  let ia = 255u32 - alpha
  let rb = (p & 0xff00ffu32) * alpha + (d & 0xff00ffu32) * ia + 0x800080u32
  let g = ((p >> 8u32) & 255u32) * alpha + ((d >> 8u32) & 255u32) * ia + 128u32
  let pair = (rb + ((rb >> 8u32) & 0xff00ffu32)) >> 8u32
  0xff000000u32 | (pair & 0xff00ffu32) | ((g + (g >> 8u32)) & 0xff00u32)
}

fn ref_over_channel(src: U32, dst: U32, alpha: U32, remaining: U32) -> U32 {
  let num = (src & 255u32) * alpha * 255u32 + (dst & 255u32) * remaining + 32512u32
  let v = num / 65025u32
  if v > 255u32 { 255u32 } else { v }
}

fn ref_argb_pixel(p: U32, d: U32, alpha: U32) -> U32 {
  if alpha == 0u32 { return d }
  let sa = p >> 24u32
  if sa == 0u32 { return d }
  if sa == 255u32 {
    if alpha == 255u32 { return p | 0xff000000u32 }
    return ref_xrgb_pixel(p, d, alpha)
  }
  let remaining = 65025u32 - sa * alpha
  let r = ref_over_channel(p >> 16u32, d >> 16u32, alpha, remaining)
  let g = ref_over_channel(p >> 8u32, d >> 8u32, alpha, remaining)
  let b = ref_over_channel(p, d, alpha, remaining)
  0xff000000u32 | (r << 16u32) | (g << 8u32) | b
}

fn ref_inv_half32(cnt: U64) -> U64 {
  let inv = ((1u64 << 32u64) + cnt - 1u64) / cnt
  let half = cnt / 2u64
  (inv & 0xffffffffu64) | (half << 32u64)
}

fn lcg(inout s: U32) -> U32 {
  s = s ^ (s << 13u32)
  s = s ^ (s >> 17u32)
  s = s ^ (s << 5u32)
  s
}

fn test_xrgb() -> Unit {
  let max_n: USize = 80usize
  let src = unsafe { heap_alloc((max_n + 2usize) * 4usize) }
  let dst = unsafe { heap_alloc((max_n + 2usize) * 4usize) }
  let exp = unsafe { heap_alloc((max_n + 2usize) * 4usize) }
  let edges: [U32; 9] = [0u32, 1u32, 2u32, 63u32, 127u32, 128u32, 191u32, 254u32, 255u32]
  let guard: U32 = 0x13579bdfu32

  let alphas: [U32; 14] = [0u32, 1u32, 2u32, 3u32, 63u32, 64u32, 127u32, 128u32, 129u32, 191u32, 237u32, 253u32, 254u32, 255u32]
  var seed: U32 = 0x12345678u32
  var ai: USize = 0usize
  while ai < 14usize {
    let alpha = alphas[ai]
    var n: USize = 0usize
    while n <= 66usize {
      var i: USize = 0usize
      while i < n {
        let sp = if i < 9usize {
          let e = edges[i]
          let e2 = edges[(i * 3usize + 1usize) % 9usize]
          let e3 = edges[(i * 5usize + 2usize) % 9usize]
          (to_u32(i * 29usize) << 24u32) | (e << 16u32) | (e2 << 8u32) | e3
        } else {
          lcg(inout seed)
        }
        let dp = if i < 9usize {
          let e = edges[8usize - i]
          let e2 = edges[(i * 7usize + 4usize) % 9usize]
          let e3 = edges[(i * 2usize + 5usize) % 9usize]
          (0x42u32 << 24u32) | (e << 16u32) | (e2 << 8u32) | e3
        } else {
          lcg(inout seed)
        }
        unsafe {
          store_u32(src, i * 4usize, sp)
          store_u32(dst, i * 4usize, dp)
          store_u32(exp, i * 4usize, ref_xrgb_pixel(sp, dp, alpha))
        }
        i += 1usize
      }
      unsafe { store_u32(dst, n * 4usize, guard) }
      unsafe { kms_blend_xrgb_row(dst, src, n, alpha) }
      let got_guard = unsafe { load_u32(dst, n * 4usize) }
      assert got_guard == guard
      var j: USize = 0usize
      while j < n {
        let got = unsafe { load_u32(dst, j * 4usize) }
        let want = unsafe { load_u32(exp, j * 4usize) }
        assert got == want
        j += 1usize
      }
      n += 1usize
    }
    ai += 1usize
  }

  /* Sweep ALL 256 alpha values over 33 random pixels */
  var a: U32 = 0u32
  while a <= 255u32 {
    var i: USize = 0usize
    while i < 33usize {
      let sp = lcg(inout seed)
      let dp = lcg(inout seed)
      unsafe {
        store_u32(src, i * 4usize, sp)
        store_u32(dst, i * 4usize, dp)
        store_u32(exp, i * 4usize, ref_xrgb_pixel(sp, dp, a))
      }
      i += 1usize
    }
    unsafe { kms_blend_xrgb_row(dst, src, 33usize, a) }
    var j: USize = 0usize
    while j < 33usize {
      let got = unsafe { load_u32(dst, j * 4usize) }
      let want = unsafe { load_u32(exp, j * 4usize) }
      assert got == want
      j += 1usize
    }
    a += 1u32
  }
  unsafe { heap_free(src); heap_free(dst); heap_free(exp) }
}

fn test_argb() -> Unit {
  let max_n: USize = 80usize
  let src = unsafe { heap_alloc((max_n + 2usize) * 4usize) }
  let dst = unsafe { heap_alloc((max_n + 2usize) * 4usize) }
  let exp = unsafe { heap_alloc((max_n + 2usize) * 4usize) }
  let guard: U32 = 0x2468ace0u32
  var seed: U32 = 0xdeadbeefu32

  let alphas: [U32; 15] = [0u32, 1u32, 2u32, 7u32, 63u32, 64u32, 127u32, 128u32, 129u32, 191u32, 200u32, 237u32, 253u32, 254u32, 255u32]
  var ai: USize = 0usize
  while ai < 15usize {
    let alpha = alphas[ai]
    var mode: U32 = 0u32
    while mode < 5u32 {
      var n: USize = 0usize
      while n <= 41usize {
        var i: USize = 0usize
        while i < n {
          var sp: U32 = 0u32
          if mode == 0u32 {
            sp = if (i % 2usize) == 0usize { 0u32 } else { 0x00abcdefu32 }
          } else if mode == 1u32 {
            sp = 0xff000000u32 | (lcg(inout seed) & 0x00ffffffu32)
          } else if mode == 2u32 {
            let sa = 1u32 + (lcg(inout seed) % 254u32)
            let r = lcg(inout seed) % (sa + 1u32)
            let g = lcg(inout seed) % (sa + 1u32)
            let b = lcg(inout seed) % (sa + 1u32)
            sp = (sa << 24u32) | (r << 16u32) | (g << 8u32) | b
          } else if mode == 3u32 {
            if i < 8usize {
              sp = 0u32
            } else if i < 16usize {
              sp = 0xff000000u32 | (lcg(inout seed) & 0x00ffffffu32)
            } else if (i % 5usize) == 0usize {
              sp = 0x00ffffffu32
            } else if (i % 5usize) == 1usize {
              sp = 0xff112233u32
            } else if (i % 5usize) == 2usize {
              sp = 0x40ffffffu32
            } else {
              sp = lcg(inout seed)
            }
          } else {
            let sa = 1u32 + (to_u32(i) * 7u32) % 254u32
            sp = (sa << 24u32) | 0x00ffffffu32
          }
          let dp = if mode == 4u32 { 0x55ffffffu32 } else { lcg(inout seed) }
          unsafe {
            store_u32(src, i * 4usize, sp)
            store_u32(dst, i * 4usize, dp)
            store_u32(exp, i * 4usize, ref_argb_pixel(sp, dp, alpha))
          }
          i += 1usize
        }
        unsafe { store_u32(dst, n * 4usize, guard) }
        unsafe { kms_blend_argb_row(dst, src, n, alpha) }
        let got_guard = unsafe { load_u32(dst, n * 4usize) }
        assert got_guard == guard
        var j: USize = 0usize
        while j < n {
          let got = unsafe { load_u32(dst, j * 4usize) }
          let want = unsafe { load_u32(exp, j * 4usize) }
          assert got == want
          j += 1usize
        }
        n += 1usize
      }
      mode += 1u32
    }
    ai += 1usize
  }

  /* Dense rounding boundary sweep */
  let dense_a: [U32; 4] = [1u32, 127u32, 237u32, 255u32]
  let vals: [U32; 8] = [0u32, 1u32, 2u32, 127u32, 128u32, 253u32, 254u32, 255u32]
  var dai: USize = 0usize
  while dai < 4usize {
    let alpha = dense_a[dai]
    var si: USize = 0usize
    while si < 8usize {
      var k: USize = 0usize
      var di: USize = 0usize
      while di < 8usize {
        var ci: USize = 0usize
        while ci < 8usize {
          let sa = vals[si]
          let c = vals[ci]
          let dv = vals[di]
          let sp = (sa << 24u32) | (c << 16u32) | ((255u32 - c) << 8u32) | ((c * 3u32) & 255u32)
          let dp = (0x33u32 << 24u32) | (dv << 16u32) | ((255u32 - dv) << 8u32) | ((dv * 5u32) & 255u32)
          unsafe {
            store_u32(src, k * 4usize, sp)
            store_u32(dst, k * 4usize, dp)
            store_u32(exp, k * 4usize, ref_argb_pixel(sp, dp, alpha))
          }
          k += 1usize
          ci += 1usize
        }
        di += 1usize
      }
      unsafe { kms_blend_argb_row(dst, src, 64usize, alpha) }
      var j: USize = 0usize
      while j < 64usize {
        let got = unsafe { load_u32(dst, j * 4usize) }
        let want = unsafe { load_u32(exp, j * 4usize) }
        assert got == want
        j += 1usize
      }
      si += 1usize
    }
    dai += 1usize
  }

  unsafe { heap_free(src); heap_free(dst); heap_free(exp) }
}

fn test_blur_v() -> Unit {
  let max_n: USize = 40usize
  let acc = unsafe { heap_alloc((max_n + 2usize) * 16usize) }
  let ref_acc = unsafe { heap_alloc((max_n + 2usize) * 16usize) }
  let add_r = unsafe { heap_alloc((max_n + 2usize) * 4usize) }
  let sub_r = unsafe { heap_alloc((max_n + 2usize) * 4usize) }
  let dst = unsafe { heap_alloc((max_n + 2usize) * 4usize) }
  let null_p = unsafe { ptr_from_int(0usize) }
  let guard: U32 = 0xfeedfaceu32
  var seed: U32 = 0x98765432u32

  let cnts: [U64; 10] = [2u64, 3u64, 5u64, 7u64, 15u64, 25u64, 63u64, 255u64, 1023u64, 4095u64]
  var ci: USize = 0usize
  while ci < 10usize {
    let cnt = cnts[ci]
    let ih = ref_inv_half32(cnt)
    var n: USize = 0usize
    while n <= 35usize {
      var z: USize = 0usize
      while z < n * 4usize {
        unsafe {
          store_u32(acc, z * 4usize, 0u32)
          store_u32(ref_acc, z * 4usize, 0u32)
        }
        z += 1usize
      }
      var i: USize = 0usize
      while i < n {
        let rv = lcg(inout seed) % 256u32
        let sb = if cnt > 10u64 { to_u32((cnt - 2u64) * to_u64(rv)) } else { 0u32 }
        let sg = if cnt > 10u64 { to_u32((cnt - 2u64) * 255u64) } else { 0u32 }
        let sr = if cnt > 10u64 { to_u32((cnt - 2u64) * (to_u64(i) % 256u64)) } else { 0u32 }
        unsafe {
          store_u32(acc, i * 16usize, sb)
          store_u32(acc, i * 16usize + 4usize, sg)
          store_u32(acc, i * 16usize + 8usize, sr)
          store_u32(acc, i * 16usize + 12usize, 0u32)
          store_u32(ref_acc, i * 16usize, sb)
          store_u32(ref_acc, i * 16usize + 4usize, sg)
          store_u32(ref_acc, i * 16usize + 8usize, sr)
        }
        let ap = lcg(inout seed)
        let sp = lcg(inout seed)
        unsafe {
          store_u32(add_r, i * 4usize, ap)
          store_u32(sub_r, i * 4usize, sp)
        }
        i += 1usize
      }

      /* Step 1: add-only */
      unsafe { kms_blur_v_row(acc, add_r, null_p, null_p, n, 0u64) }
      i = 0usize
      while i < n {
        let ap = unsafe { load_u32(add_r, i * 4usize) }
        unsafe {
          store_u32(ref_acc, i * 16usize, load_u32(ref_acc, i * 16usize) + (ap & 255u32))
          store_u32(ref_acc, i * 16usize + 4usize, load_u32(ref_acc, i * 16usize + 4usize) + ((ap >> 8u32) & 255u32))
          store_u32(ref_acc, i * 16usize + 8usize, load_u32(ref_acc, i * 16usize + 8usize) + ((ap >> 16u32) & 255u32))
        }
        i += 1usize
      }

      /* Step 2: add-only again so sub never underflows */
      unsafe { kms_blur_v_row(acc, sub_r, null_p, null_p, n, 0u64) }
      i = 0usize
      while i < n {
        let sp = unsafe { load_u32(sub_r, i * 4usize) }
        unsafe {
          store_u32(ref_acc, i * 16usize, load_u32(ref_acc, i * 16usize) + (sp & 255u32))
          store_u32(ref_acc, i * 16usize + 4usize, load_u32(ref_acc, i * 16usize + 4usize) + ((sp >> 8u32) & 255u32))
          store_u32(ref_acc, i * 16usize + 8usize, load_u32(ref_acc, i * 16usize + 8usize) + ((sp >> 16u32) & 255u32))
        }
        i += 1usize
      }

      /* Step 3: dst-only */
      unsafe { store_u32(dst, n * 4usize, guard) }
      unsafe { kms_blur_v_row(acc, null_p, null_p, dst, n, ih) }
      let g3 = unsafe { load_u32(dst, n * 4usize) }
      assert g3 == guard
      i = 0usize
      while i < n {
        let sb = unsafe { load_u32(ref_acc, i * 16usize) }
        let sg = unsafe { load_u32(ref_acc, i * 16usize + 4usize) }
        let sr = unsafe { load_u32(ref_acc, i * 16usize + 8usize) }
        let ab = unsafe { load_u32(acc, i * 16usize) }
        let ag = unsafe { load_u32(acc, i * 16usize + 4usize) }
        let ar = unsafe { load_u32(acc, i * 16usize + 8usize) }
        assert ab == sb
        assert ag == sg
        assert ar == sr
        let bb = to_u32((to_u64(sb) + cnt / 2u64) / cnt)
        let gg = to_u32((to_u64(sg) + cnt / 2u64) / cnt)
        let rr = to_u32((to_u64(sr) + cnt / 2u64) / cnt)
        let want = 0xff000000u32 | (rr << 16u32) | (gg << 8u32) | bb
        let got = unsafe { load_u32(dst, i * 4usize) }
        assert got == want
        i += 1usize
      }

      /* Step 4: add + sub + dst */
      unsafe { store_u32(dst, n * 4usize, guard) }
      unsafe { kms_blur_v_row(acc, add_r, sub_r, dst, n, ih) }
      let g4 = unsafe { load_u32(dst, n * 4usize) }
      assert g4 == guard
      i = 0usize
      while i < n {
        let ap = unsafe { load_u32(add_r, i * 4usize) }
        let sp = unsafe { load_u32(sub_r, i * 4usize) }
        let sb = unsafe { load_u32(ref_acc, i * 16usize) + (ap & 255u32) - (sp & 255u32) }
        let sg = unsafe { load_u32(ref_acc, i * 16usize + 4usize) + ((ap >> 8u32) & 255u32) - ((sp >> 8u32) & 255u32) }
        let sr = unsafe { load_u32(ref_acc, i * 16usize + 8usize) + ((ap >> 16u32) & 255u32) - ((sp >> 16u32) & 255u32) }
        unsafe {
          store_u32(ref_acc, i * 16usize, sb)
          store_u32(ref_acc, i * 16usize + 4usize, sg)
          store_u32(ref_acc, i * 16usize + 8usize, sr)
        }
        let ab = unsafe { load_u32(acc, i * 16usize) }
        let ag = unsafe { load_u32(acc, i * 16usize + 4usize) }
        let ar = unsafe { load_u32(acc, i * 16usize + 8usize) }
        assert ab == sb
        assert ag == sg
        assert ar == sr
        let bb = to_u32((to_u64(sb) + cnt / 2u64) / cnt)
        let gg = to_u32((to_u64(sg) + cnt / 2u64) / cnt)
        let rr = to_u32((to_u64(sr) + cnt / 2u64) / cnt)
        let want = 0xff000000u32 | (rr << 16u32) | (gg << 8u32) | bb
        let got = unsafe { load_u32(dst, i * 4usize) }
        assert got == want
        i += 1usize
      }

      /* Step 5: sub + dst (add=null) */
      unsafe { kms_blur_v_row(acc, null_p, add_r, dst, n, ih) }
      i = 0usize
      while i < n {
        let ap = unsafe { load_u32(add_r, i * 4usize) }
        let sb = unsafe { load_u32(ref_acc, i * 16usize) - (ap & 255u32) }
        let sg = unsafe { load_u32(ref_acc, i * 16usize + 4usize) - ((ap >> 8u32) & 255u32) }
        let sr = unsafe { load_u32(ref_acc, i * 16usize + 8usize) - ((ap >> 16u32) & 255u32) }
        let ab = unsafe { load_u32(acc, i * 16usize) }
        let ag = unsafe { load_u32(acc, i * 16usize + 4usize) }
        let ar = unsafe { load_u32(acc, i * 16usize + 8usize) }
        assert ab == sb
        assert ag == sg
        assert ar == sr
        let bb = to_u32((to_u64(sb) + cnt / 2u64) / cnt)
        let gg = to_u32((to_u64(sg) + cnt / 2u64) / cnt)
        let rr = to_u32((to_u64(sr) + cnt / 2u64) / cnt)
        let want = 0xff000000u32 | (rr << 16u32) | (gg << 8u32) | bb
        let got = unsafe { load_u32(dst, i * 4usize) }
        assert got == want
        i += 1usize
      }

      n += 1usize
    }
    ci += 1usize
  }
  unsafe { heap_free(acc); heap_free(ref_acc); heap_free(add_r); heap_free(sub_r); heap_free(dst) }
}

fn test_blur_h() -> Unit {
  let max_n: USize = 40usize
  let sums = unsafe { heap_alloc(16usize) }
  let add_r = unsafe { heap_alloc((max_n + 2usize) * 4usize) }
  let sub_r = unsafe { heap_alloc((max_n + 2usize) * 4usize) }
  let dst = unsafe { heap_alloc((max_n + 2usize) * 4usize) }
  let guard: U32 = 0xcafebabeu32
  var seed: U32 = 0x51515151u32
  let cnts: [U64; 8] = [2u64, 3u64, 5u64, 15u64, 25u64, 63u64, 255u64, 4095u64]
  var ci: USize = 0usize
  while ci < 8usize {
    let cnt = cnts[ci]
    let ih = ref_inv_half32(cnt)
    var n: USize = 0usize
    while n <= 35usize {
      var rb: U32 = to_u32(cnt * 128u64)
      var rg: U32 = to_u32((cnt - 1u64) * 255u64)
      var rr: U32 = to_u32(cnt * 10u64)
      unsafe {
        store_u32(sums, 0usize, rb)
        store_u32(sums, 4usize, rg)
        store_u32(sums, 8usize, rr)
        store_u32(sums, 12usize, 0u32)
      }
      var i: USize = 0usize
      while i < n {
        let ap = lcg(inout seed)
        let sp = lcg(inout seed)
        /* Keep sums safely in [0, 255*cnt] by clamping sub <= add when near 0 or max */
        let ab = ap & 255u32
        let ag = (ap >> 8u32) & 255u32
        let ar = (ap >> 16u32) & 255u32
        let sb0 = sp & 255u32
        let sg0 = (sp >> 8u32) & 255u32
        let sr0 = (sp >> 16u32) & 255u32
        let sb = if rb + ab < sb0 { ab } else if rb + ab - sb0 > to_u32(cnt * 255u64) { 255u32 } else { sb0 }
        let sg = if rg + ag < sg0 { ag } else if rg + ag - sg0 > to_u32(cnt * 255u64) { 255u32 } else { sg0 }
        let sr = if rr + ar < sr0 { ar } else if rr + ar - sr0 > to_u32(cnt * 255u64) { 255u32 } else { sr0 }
        let sp_clean = (0xffu32 << 24u32) | (sr << 16u32) | (sg << 8u32) | sb
        unsafe {
          store_u32(add_r, i * 4usize, ap)
          store_u32(sub_r, i * 4usize, sp_clean)
        }
        rb = rb + ab - sb
        rg = rg + ag - sg
        rr = rr + ar - sr
        i += 1usize
      }
      /* Reset reference sums to initial values for comparison */
      var cb: U32 = to_u32(cnt * 128u64)
      var cg: U32 = to_u32((cnt - 1u64) * 255u64)
      var cr: U32 = to_u32(cnt * 10u64)
      unsafe { store_u32(dst, n * 4usize, guard) }
      unsafe { kms_blur_h_row(sums, add_r, sub_r, dst, n, ih) }
      let gg = unsafe { load_u32(dst, n * 4usize) }
      assert gg == guard
      var j: USize = 0usize
      while j < n {
        let ap = unsafe { load_u32(add_r, j * 4usize) }
        let sp = unsafe { load_u32(sub_r, j * 4usize) }
        cb = cb + (ap & 255u32) - (sp & 255u32)
        cg = cg + ((ap >> 8u32) & 255u32) - ((sp >> 8u32) & 255u32)
        cr = cr + ((ap >> 16u32) & 255u32) - ((sp >> 16u32) & 255u32)
        let ob = to_u32((to_u64(cb) + cnt / 2u64) / cnt)
        let og = to_u32((to_u64(cg) + cnt / 2u64) / cnt)
        let or_ = to_u32((to_u64(cr) + cnt / 2u64) / cnt)
        let want = 0xff000000u32 | (or_ << 16u32) | (og << 8u32) | ob
        let got = unsafe { load_u32(dst, j * 4usize) }
        assert got == want
        j += 1usize
      }
      let out_b = unsafe { load_u32(sums, 0usize) }
      let out_g = unsafe { load_u32(sums, 4usize) }
      let out_r = unsafe { load_u32(sums, 8usize) }
      assert out_b == cb
      assert out_g == cg
      assert out_r == cr
      n += 1usize
    }
    ci += 1usize
  }
  unsafe { heap_free(sums); heap_free(add_r); heap_free(sub_r); heap_free(dst) }
}

fn main() -> Unit {
  test_xrgb()
  test_argb()
  test_blur_v()
  test_blur_h()
}
'''

KMS_INTEGRATION_USES = "use std.rt (heap_alloc_count, heap_live_count)"

KMS_INTEGRATION_HARNESS = r'''
fn make_mem_screen(w: U32, h: U32, with_rt: Bool) -> KmsScreen {
  let stride = w * 4u32
  let sz = to_usize(stride) * to_usize(h)
  let p0 = unsafe { heap_alloc(sz) }
  let p1 = unsafe { heap_alloc(sz) }
  unsafe { kms_zero(p0, sz); kms_zero(p1, sz) }
  var bufs: List[KmsBuffer] = List.empty()
  (inout bufs).push(KmsBuffer(handle: 1u32, fb: 1u32, ptr: p0, size: sz, stride: stride))
  (inout bufs).push(KmsBuffer(handle: 2u32, fb: 2u32, ptr: p1, size: sz, stride: stride))
  let null_p = unsafe { ptr_from_int(0usize) }
  var rt = null_p
  if with_rt {
    let rtp = unsafe { heap_alloc(KMS_RT_BYTES) }
    unsafe { kms_zero(rtp, KMS_RT_BYTES) }
    rt = rtp
  }
  let saved = KmsSavedCrtc(
    valid: false, fb: 0u32, x: 0u32, y: 0u32, mode_valid: false,
    mode_words: List.empty(), connectors: List.empty()
  )
  KmsScreen(
    fd: -1i32, card: "mem", connector: 0u32, crtc: 0u32,
    width: w, height: h, stride: stride, mode_words: List.empty(),
    bufs: bufs, front: 0usize, back: 1usize, scanout_active: false,
    dirty_frames: 0u64, flips: 0u64, setcrtcs: 0u64, flip_pending: false,
    cursor_spare: List.empty(), cur_handle: 0u32, cur_size: 0usize,
    cur_stride: 0u32, cur_ptr: null_p, hw_cursor: false,
    cursor_x: -1i32, cursor_y: -1i32, cursor_visible: false,
    clip_x: 0i32, clip_y: 0i32, clip_x1: to_i32(w), clip_y1: to_i32(h),
    saved: saved, restore_crtc: false, rt_state: rt
  )
}

fn free_mem_screen(inout s: KmsScreen) io -> Unit {
  (inout s).close()
  var i: USize = 0usize
  while i < s.bufs.len() {
    let p = s.bufs[i].ptr
    let addr = unsafe { int_from_ptr(p) }
    if addr != 0usize {
      unsafe { heap_free(p) }
      let z = unsafe { ptr_from_int(0usize) }
      s.bufs[i].ptr = z
    }
    i += 1usize
  }
}

fn fill_pattern(ptr: RawPtr, w: U32, h: U32, seed_in: U32, premult_mix: Bool) -> Unit {
  var st = if seed_in == 0u32 { 1u32 } else { seed_in }
  let total = to_usize(w) * to_usize(h)
  var i: USize = 0usize
  while i < total {
    st = st ^ (st << 13u32)
    st = st ^ (st >> 17u32)
    st = st ^ (st << 5u32)
    var pix = st
    if premult_mix {
      let m = i % 16usize
      if m < 4usize {
        pix = 0u32
      } else if m < 8usize {
        pix = 0xff000000u32 | (st & 0x00ffffffu32)
      } else {
        let sa = 1u32 + ((st >> 24u32) % 254u32)
        let r = ((st >> 16u32) & 255u32) % (sa + 1u32)
        let g = ((st >> 8u32) & 255u32) % (sa + 1u32)
        let b = (st & 255u32) % (sa + 1u32)
        pix = (sa << 24u32) | (r << 16u32) | (g << 8u32) | b
      }
    }
    unsafe { store_u32(ptr, i * 4usize, pix) }
    i += 1usize
  }
}

/* Independent scalar reference 3-pass prefix-sum box blur (exact spec). */
fn ref_blur_h(src: RawPtr, dst: RawPtr, pref: RawPtr, bw: I32, ex0: I32, ey0: I32, inx0: I32, inx1: I32, y0: I32, y1: I32, outx0: I32, outx1: I32, r: I32) -> Unit {
  let n = to_usize(inx1 - inx0)
  var y = y0
  while y < y1 {
    let rb = to_usize(y - ey0) * to_usize(bw)
    unsafe { store_u64(pref, 0usize, 0u64); store_u64(pref, 8usize, 0u64); store_u64(pref, 16usize, 0u64) }
    var ar: U64 = 0u64; var ag: U64 = 0u64; var ab: U64 = 0u64
    var i: USize = 0usize
    while i < n {
      let px = unsafe { load_u32(src, (rb + to_usize(inx0 - ex0) + i) * 4usize) }
      ar = ar + to_u64((px >> 16u32) & 255u32)
      ag = ag + to_u64((px >> 8u32) & 255u32)
      ab = ab + to_u64(px & 255u32)
      let po = (i + 1usize) * 24usize
      unsafe { store_u64(pref, po, ar); store_u64(pref, po + 8usize, ag); store_u64(pref, po + 16usize, ab) }
      i += 1usize
    }
    var x = outx0
    while x < outx1 {
      let lo = kms_max_int(to_int(x) - to_int(r), to_int(inx0)) - to_int(inx0)
      let hi = kms_min_int(to_int(x) + to_int(r), to_int(inx1) - 1) - to_int(inx0)
      let cnt = to_u64(hi - lo + 1)
      let half = cnt / 2u64
      let lp = to_usize(lo) * 24usize
      let hp = to_usize(hi + 1) * 24usize
      let sr = unsafe { load_u64(pref, hp) - load_u64(pref, lp) }
      let sg = unsafe { load_u64(pref, hp + 8usize) - load_u64(pref, lp + 8usize) }
      let sb = unsafe { load_u64(pref, hp + 16usize) - load_u64(pref, lp + 16usize) }
      let rr = to_u32((sr + half) / cnt)
      let gg = to_u32((sg + half) / cnt)
      let bb = to_u32((sb + half) / cnt)
      unsafe { store_u32(dst, (rb + to_usize(x - ex0)) * 4usize, 0xff000000u32 | (rr << 16u32) | (gg << 8u32) | bb) }
      x += 1i32
    }
    y += 1i32
  }
}

fn ref_blur_v(src: RawPtr, dst: RawPtr, pref: RawPtr, bw: I32, ex0: I32, ey0: I32, iny0: I32, iny1: I32, x0: I32, x1: I32, outy0: I32, outy1: I32, r: I32) -> Unit {
  let n = to_usize(iny1 - iny0)
  var x = x0
  while x < x1 {
    let co = to_usize(x - ex0)
    unsafe { store_u64(pref, 0usize, 0u64); store_u64(pref, 8usize, 0u64); store_u64(pref, 16usize, 0u64) }
    var ar: U64 = 0u64; var ag: U64 = 0u64; var ab: U64 = 0u64
    var i: USize = 0usize
    while i < n {
      let px = unsafe { load_u32(src, (to_usize(iny0 - ey0) + i) * to_usize(bw) * 4usize + co * 4usize) }
      ar = ar + to_u64((px >> 16u32) & 255u32)
      ag = ag + to_u64((px >> 8u32) & 255u32)
      ab = ab + to_u64(px & 255u32)
      let po = (i + 1usize) * 24usize
      unsafe { store_u64(pref, po, ar); store_u64(pref, po + 8usize, ag); store_u64(pref, po + 16usize, ab) }
      i += 1usize
    }
    var y = outy0
    while y < outy1 {
      let lo = kms_max_int(to_int(y) - to_int(r), to_int(iny0)) - to_int(iny0)
      let hi = kms_min_int(to_int(y) + to_int(r), to_int(iny1) - 1) - to_int(iny0)
      let cnt = to_u64(hi - lo + 1)
      let half = cnt / 2u64
      let lp = to_usize(lo) * 24usize
      let hp = to_usize(hi + 1) * 24usize
      let sr = unsafe { load_u64(pref, hp) - load_u64(pref, lp) }
      let sg = unsafe { load_u64(pref, hp + 8usize) - load_u64(pref, lp + 8usize) }
      let sb = unsafe { load_u64(pref, hp + 16usize) - load_u64(pref, lp + 16usize) }
      let rr = to_u32((sr + half) / cnt)
      let gg = to_u32((sg + half) / cnt)
      let bb = to_u32((sb + half) / cnt)
      unsafe { store_u32(dst, (to_usize(y - ey0) * to_usize(bw) + co) * 4usize, 0xff000000u32 | (rr << 16u32) | (gg << 8u32) | bb) }
      y += 1i32
    }
    x += 1i32
  }
}

fn ref_blur_rect(ref s: KmsScreen, x: I32, y: I32, w: I32, h: I32, radius_px: I32) -> Unit {
  if radius_px <= 0i32 || w <= 0i32 || h <= 0i32 { return }
  let sw = to_i32(s.width)
  let sh = to_i32(s.height)
  let x0 = kms_max_i32(kms_max_i32(x, 0i32), s.clip_x)
  let y0 = kms_max_i32(kms_max_i32(y, 0i32), s.clip_y)
  let x1 = kms_min_i32(kms_min_i32(x + w, sw), s.clip_x1)
  let y1 = kms_min_i32(kms_min_i32(y + h, sh), s.clip_y1)
  if x1 <= x0 || y1 <= y0 { return }
  var r = radius_px
  let maxdim = if sw > sh { sw } else { sh }
  if r > maxdim { r = maxdim }
  let grow = 3 * to_int(r)
  let ex0 = to_i32(kms_max_int(to_int(x0) - grow, 0))
  let ex1 = to_i32(kms_min_int(to_int(x1) + grow, to_int(sw)))
  let ey0 = to_i32(kms_max_int(to_int(y0) - grow, 0))
  let ey1 = to_i32(kms_min_int(to_int(y1) + grow, to_int(sh)))
  let ew = ex1 - ex0
  let eh = ey1 - ey0
  let bytes = to_usize(ew) * to_usize(eh) * 4usize
  let plen = (if ew > eh { to_usize(ew) } else { to_usize(eh) }) + 1usize
  var ba = unsafe { heap_alloc(bytes) }
  var bb = unsafe { heap_alloc(bytes) }
  let pref = unsafe { heap_alloc(plen * 24usize) }
  let dst = s.back_ptr()
  let drow = to_usize(s.stride)
  var fy = ey0
  while fy < ey1 {
    var fx = ex0
    while fx < ex1 {
      let px = unsafe { load_u32(dst, to_usize(fy) * drow + to_usize(fx) * 4usize) }
      unsafe { store_u32(ba, (to_usize(fy - ey0) * to_usize(ew) + to_usize(fx - ex0)) * 4usize, px) }
      fx += 1i32
    }
    fy += 1i32
  }
  var cx0 = ex0; var cx1 = ex1; var cy0 = ey0; var cy1 = ey1
  var k: I32 = 0i32
  while k < 3i32 {
    let rem = 2i32 - k
    let nx0 = to_i32(kms_max_int(to_int(x0) - to_int(rem) * to_int(r), 0))
    let nx1 = to_i32(kms_min_int(to_int(x1) + to_int(rem) * to_int(r), to_int(sw)))
    let ny0 = to_i32(kms_max_int(to_int(y0) - to_int(rem) * to_int(r), 0))
    let ny1 = to_i32(kms_min_int(to_int(y1) + to_int(rem) * to_int(r), to_int(sh)))
    ref_blur_h(ba, bb, pref, ew, ex0, ey0, cx0, cx1, cy0, cy1, nx0, nx1, r)
    let t1 = ba; ba = bb; bb = t1
    ref_blur_v(ba, bb, pref, ew, ex0, ey0, cy0, cy1, nx0, nx1, ny0, ny1, r)
    let t2 = ba; ba = bb; bb = t2
    cx0 = nx0; cx1 = nx1; cy0 = ny0; cy1 = ny1
    k += 1i32
  }
  var wy = y0
  while wy < y1 {
    var wx = x0
    while wx < x1 {
      let px = unsafe { load_u32(ba, (to_usize(wy - ey0) * to_usize(ew) + to_usize(wx - ex0)) * 4usize) }
      unsafe { store_u32(dst, to_usize(wy) * drow + to_usize(wx) * 4usize, px | 0xff000000u32) }
      wx += 1i32
    }
    wy += 1i32
  }
  unsafe { heap_free(pref); heap_free(ba); heap_free(bb) }
}

fn assert_bufs_equal(a: RawPtr, b: RawPtr, n_pixels: USize) -> Unit {
  var i: USize = 0usize
  while i < n_pixels {
    let pa = unsafe { load_u32(a, i * 4usize) }
    let pb = unsafe { load_u32(b, i * 4usize) }
    assert pa == pb
    i += 1usize
  }
}

fn test_blur_exactness() io -> Unit {
  /* 1. Constant region stays exact including borders */
  var s1 = make_mem_screen(97u32, 83u32, true)
  s1.fill(0x2277bb44u32)
  s1.blur_rect(0i32, 0i32, 97i32, 83i32, 9i32)
  var y: I32 = 0i32
  while y < 83i32 {
    var x: I32 = 0i32
    while x < 97i32 {
      assert s1.get_pixel(x, y) == 0xff77bb44u32
      x += 1i32
    }
    y += 1i32
  }
  free_mem_screen(inout s1)

  /* 2. Multiple radii, edges, clip-halo isolation, radius > dim, tiny strips */
  let radii: [I32; 6] = [1i32, 2i32, 3i32, 7i32, 19i32, 150i32]
  var ri: USize = 0usize
  while ri < 6usize {
    let rad = radii[ri]
    var got = make_mem_screen(113u32, 91u32, true)
    var want = make_mem_screen(113u32, 91u32, false)
    fill_pattern(got.back_ptr(), 113u32, 91u32, 0x100u32 + to_u32(rad), false)
    unsafe { copy_bytes(want.back_ptr(), got.back_ptr(), 113usize * 91usize * 4usize) }

    (inout got).set_clip(11i32, 9i32, 73i32, 61i32)
    (inout want).set_clip(11i32, 9i32, 73i32, 61i32)
    got.blur_rect(5i32, 3i32, 90i32, 80i32, rad)
    ref_blur_rect(want, 5i32, 3i32, 90i32, 80i32, rad)
    assert_bufs_equal(got.back_ptr(), want.back_ptr(), 113usize * 91usize)

    (inout got).clear_clip()
    (inout want).clear_clip()
    got.blur_rect(0i32, 0i32, 31i32, 29i32, rad)
    ref_blur_rect(want, 0i32, 0i32, 31i32, 29i32, rad)
    assert_bufs_equal(got.back_ptr(), want.back_ptr(), 113usize * 91usize)

    got.blur_rect(50i32, 10i32, 1i32, 40i32, rad)
    ref_blur_rect(want, 50i32, 10i32, 1i32, 40i32, rad)
    assert_bufs_equal(got.back_ptr(), want.back_ptr(), 113usize * 91usize)

    free_mem_screen(inout got)
    free_mem_screen(inout want)
    ri += 1usize
  }

  /* 3. Wide window (cnt > 4095 -> exercises kms_blur_v_row_wide) */
  var swide = make_mem_screen(3u32, 4500u32, true)
  var wwide = make_mem_screen(3u32, 4500u32, false)
  fill_pattern(swide.back_ptr(), 3u32, 4500u32, 0x5555u32, false)
  unsafe { copy_bytes(wwide.back_ptr(), swide.back_ptr(), 3usize * 4500usize * 4usize) }
  swide.blur_rect(0i32, 0i32, 3i32, 4500i32, 2200i32)
  ref_blur_rect(wwide, 0i32, 0i32, 3i32, 4500i32, 2200i32)
  assert_bufs_equal(swide.back_ptr(), wwide.back_ptr(), 3usize * 4500usize)
  free_mem_screen(inout swide)
  free_mem_screen(inout wwide)

  /* 4. Large parallel blur: 1T vs auto(4T) vs 2T vs 8T */
  var base = make_mem_screen(540u32, 520u32, true)
  fill_pattern(base.back_ptr(), 540u32, 520u32, 0x7777u32, false)
  let bsz = 540usize * 520usize * 4usize
  let snap = unsafe { heap_alloc(bsz) }
  unsafe { copy_bytes(snap, base.back_ptr(), bsz) }

  (inout base).set_worker_threads(1u32)
  base.blur_rect(17i32, 13i32, 505i32, 491i32, 12i32)
  let ref1 = unsafe { heap_alloc(bsz) }
  unsafe { copy_bytes(ref1, base.back_ptr(), bsz) }

  let tcounts: [U32; 3] = [0u32, 2u32, 8u32]
  var ti: USize = 0usize
  while ti < 3usize {
    unsafe { copy_bytes(base.back_ptr(), snap, bsz) }
    (inout base).set_worker_threads(tcounts[ti])
    base.blur_rect(17i32, 13i32, 505i32, 491i32, 12i32)
    assert_bufs_equal(base.back_ptr(), ref1, 540usize * 520usize)
    ti += 1usize
  }
  unsafe { heap_free(snap); heap_free(ref1) }
  free_mem_screen(inout base)
}

fn test_rounded_and_zero_alloc() io -> Unit {
  let w: U32 = 600u32
  let h: U32 = 500u32
  let sz = to_usize(w) * to_usize(h) * 4usize
  let src = unsafe { heap_alloc(sz) }
  fill_pattern(src, w, h, 0x3333u32, true)

  var s = make_mem_screen(w, h, true)
  fill_pattern(s.back_ptr(), w, h, 0x4444u32, false)

  /* 1. Clip strictly disjoint from all 4 corners (r=20):
        MUST skip corner scratch completely (0 allocs, KMS_RT_CORNER_SNAP == 0)! */
  (inout s).set_clip(25i32, 25i32, 550i32, 450i32)
  s.blit_argb_scaled(src, sz, 0usize, w * 4u32, w, h, 0i32, 0i32, to_i32(w), to_i32(h), 237u32)
  let a0 = heap_alloc_count()
  s.blit_argb_rounded(src, sz, 0usize, w * 4u32, w, h, 0i32, 0i32, to_i32(w), to_i32(h), 237u32, 20i32)
  let a1 = heap_alloc_count()
  assert a1 == a0
  let csnap0 = unsafe { load_u64(s.rt_state, KMS_RT_CORNER_SNAP) }
  assert csnap0 == 0u64

  var sref = make_mem_screen(w, h, false)
  fill_pattern(sref.back_ptr(), w, h, 0x4444u32, false)
  (inout sref).set_clip(25i32, 25i32, 550i32, 450i32)
  sref.blit_argb_scaled(src, sz, 0usize, w * 4u32, w, h, 0i32, 0i32, to_i32(w), to_i32(h), 237u32)
  sref.blit_argb_scaled(src, sz, 0usize, w * 4u32, w, h, 0i32, 0i32, to_i32(w), to_i32(h), 237u32)
  assert_bufs_equal(s.back_ptr(), sref.back_ptr(), to_usize(w) * to_usize(h))

  /* 2. Full unclipped rounded blit: 1st call allocates corner_snap, subsequent calls -> 0 allocs */
  (inout s).clear_clip()
  (inout sref).clear_clip()
  fill_pattern(s.back_ptr(), w, h, 0x8888u32, false)
  unsafe { copy_bytes(sref.back_ptr(), s.back_ptr(), sz) }
  s.blit_argb_rounded(src, sz, 0usize, w * 4u32, w, h, 0i32, 0i32, to_i32(w), to_i32(h), 210u32, 24i32)
  sref.blit_argb_rounded(src, sz, 0usize, w * 4u32, w, h, 0i32, 0i32, to_i32(w), to_i32(h), 210u32, 24i32)
  assert_bufs_equal(s.back_ptr(), sref.back_ptr(), to_usize(w) * to_usize(h))
  let csnap1 = unsafe { load_u64(s.rt_state, KMS_RT_CORNER_SNAP) }
  assert csnap1 != 0u64

  let ra0 = heap_alloc_count()
  var rep: Int = 0
  while rep < 5 {
    s.blit_argb_rounded(src, sz, 0usize, w * 4u32, w, h, 0i32, 0i32, to_i32(w), to_i32(h), 210u32, 24i32)
    s.blit_xrgb_rounded(src, sz, 0usize, w * 4u32, w, h, 0i32, 0i32, to_i32(w), to_i32(h), 180u32, 24i32)
    rep += 1
  }
  let ra1 = heap_alloc_count()
  assert ra1 == ra0

  /* 3. Partial clip hitting ONLY top-right corner */
  (inout s).set_clip(580i32, 0i32, 20i32, 20i32)
  (inout sref).set_clip(580i32, 0i32, 20i32, 20i32)
  fill_pattern(s.back_ptr(), w, h, 0x9999u32, false)
  unsafe { copy_bytes(sref.back_ptr(), s.back_ptr(), sz) }
  let pc0 = heap_alloc_count()
  s.blit_argb_rounded(src, sz, 0usize, w * 4u32, w, h, 0i32, 0i32, to_i32(w), to_i32(h), 255u32, 24i32)
  assert heap_alloc_count() == pc0
  sref.blit_argb_rounded(src, sz, 0usize, w * 4u32, w, h, 0i32, 0i32, to_i32(w), to_i32(h), 255u32, 24i32)
  assert_bufs_equal(s.back_ptr(), sref.back_ptr(), to_usize(w) * to_usize(h))

  /* 4. Zero-alloc steady state on repeated blur_rect */
  (inout s).clear_clip()
  s.blur_rect(10i32, 10i32, 560i32, 460i32, 12i32)
  let ba0 = heap_alloc_count()
  var br: Int = 0
  while br < 5 {
    s.blur_rect(10i32, 10i32, 560i32, 460i32, 12i32)
    br += 1
  }
  let ba1 = heap_alloc_count()
  assert ba1 == ba0

  /* 5. Zero-alloc steady state on repeated parallel 1:1 blits */
  let bl0 = heap_alloc_count()
  var bl: Int = 0
  while bl < 5 {
    s.blit_argb_scaled(src, sz, 0usize, w * 4u32, w, h, 0i32, 0i32, to_i32(w), to_i32(h), 237u32)
    s.blit_xrgb_scaled(src, sz, 0usize, w * 4u32, w, h, 0i32, 0i32, to_i32(w), to_i32(h), 128u32)
    bl += 1
  }
  let bl1 = heap_alloc_count()
  assert bl1 == bl0

  free_mem_screen(inout sref)
  free_mem_screen(inout s)
  unsafe { heap_free(src) }
}

fn pool_lifecycle_body() io -> Unit {
  let w: U32 = 600u32
  let h: U32 = 500u32
  let sz = to_usize(w) * to_usize(h) * 4usize
  let src = unsafe { heap_alloc(sz) }
  fill_pattern(src, w, h, 0x1111u32, true)
  var s = make_mem_screen(w, h, true)
  fill_pattern(s.back_ptr(), w, h, 0x2222u32, false)

  /* Fresh screen: 0 spawned workers */
  let sw0 = unsafe { load_u32(s.rt_state, KMS_RT_SPAWNED_WORKERS) }
  let ts0 = unsafe { load_u64(s.rt_state, KMS_RT_TOTAL_SPAWNS) }
  assert sw0 == 0u32
  assert ts0 == 0u64

  /* Small draws do NOT spawn workers */
  s.blit_argb_scaled(src, sz, 0usize, w * 4u32, 64u32, 64u32, 0i32, 0i32, 64i32, 64i32, 200u32)
  s.blur_rect(0i32, 0i32, 64i32, 64i32, 4i32)
  let sw1 = unsafe { load_u32(s.rt_state, KMS_RT_SPAWNED_WORKERS) }
  let ts1 = unsafe { load_u64(s.rt_state, KMS_RT_TOTAL_SPAWNS) }
  assert sw1 == 0u32
  assert ts1 == 0u64

  /* First large blit lazily spawns 3 background workers (auto=4 total) */
  s.blit_argb_scaled(src, sz, 0usize, w * 4u32, w, h, 0i32, 0i32, to_i32(w), to_i32(h), 200u32)
  let sw2 = unsafe { load_u32(s.rt_state, KMS_RT_SPAWNED_WORKERS) }
  let ts2 = unsafe { load_u64(s.rt_state, KMS_RT_TOTAL_SPAWNS) }
  assert sw2 == 3u32
  assert ts2 == 3u64

  /* 10 more large blits + 2 large blurs: 0 extra spawns! */
  var k: Int = 0
  while k < 10 {
    s.blit_argb_scaled(src, sz, 0usize, w * 4u32, w, h, 0i32, 0i32, to_i32(w), to_i32(h), 237u32)
    k += 1
  }
  s.blur_rect(0i32, 0i32, to_i32(w), to_i32(h), 8i32)
  s.blur_rect(0i32, 0i32, to_i32(w), to_i32(h), 8i32)
  let sw3 = unsafe { load_u32(s.rt_state, KMS_RT_SPAWNED_WORKERS) }
  let ts3 = unsafe { load_u64(s.rt_state, KMS_RT_TOTAL_SPAWNS) }
  assert sw3 == 3u32
  assert ts3 == 3u64

  /* set_worker_threads(1) shuts down workers cleanly */
  (inout s).set_worker_threads(1u32)
  let sw4 = unsafe { load_u32(s.rt_state, KMS_RT_SPAWNED_WORKERS) }
  assert sw4 == 0u32
  s.blit_argb_scaled(src, sz, 0usize, w * 4u32, w, h, 0i32, 0i32, to_i32(w), to_i32(h), 237u32)
  let sw5 = unsafe { load_u32(s.rt_state, KMS_RT_SPAWNED_WORKERS) }
  let ts5 = unsafe { load_u64(s.rt_state, KMS_RT_TOTAL_SPAWNS) }
  assert sw5 == 0u32
  assert ts5 == 3u64

  /* set_worker_threads(2) -> spawns 1 worker */
  (inout s).set_worker_threads(2u32)
  s.blit_xrgb_scaled(src, sz, 0usize, w * 4u32, w, h, 0i32, 0i32, to_i32(w), to_i32(h), 128u32)
  let sw6 = unsafe { load_u32(s.rt_state, KMS_RT_SPAWNED_WORKERS) }
  let ts6 = unsafe { load_u64(s.rt_state, KMS_RT_TOTAL_SPAWNS) }
  assert sw6 == 1u32
  assert ts6 == 4u64

  /* set_worker_threads(0) -> grows pool from 1 to 3 (+2 spawns = 6 total) */
  (inout s).set_worker_threads(0u32)
  s.blit_xrgb_scaled(src, sz, 0usize, w * 4u32, w, h, 0i32, 0i32, to_i32(w), to_i32(h), 128u32)
  let sw7 = unsafe { load_u32(s.rt_state, KMS_RT_SPAWNED_WORKERS) }
  let ts7 = unsafe { load_u64(s.rt_state, KMS_RT_TOTAL_SPAWNS) }
  assert sw7 == 3u32
  assert ts7 == 6u64

  /* Clamp check */
  (inout s).set_worker_threads(99u32)
  let tt = unsafe { load_u32(s.rt_state, KMS_RT_TARGET_THREADS) }
  assert tt == 16u32
  (inout s).set_worker_threads(0u32)

  /* Parallel 1:1 blit matches single-threaded bit-for-bit */
  let exp = unsafe { heap_alloc(sz) }
  fill_pattern(s.back_ptr(), w, h, 0xaaaau32, false)
  let init_bg = unsafe { heap_alloc(sz) }
  unsafe { copy_bytes(init_bg, s.back_ptr(), sz) }
  (inout s).set_worker_threads(1u32)
  s.blit_argb_scaled(src, sz, 0usize, w * 4u32, w, h, 0i32, 0i32, to_i32(w), to_i32(h), 237u32)
  unsafe { copy_bytes(exp, s.back_ptr(), sz) }
  unsafe { copy_bytes(s.back_ptr(), init_bg, sz) }
  (inout s).set_worker_threads(0u32)
  s.blit_argb_scaled(src, sz, 0usize, w * 4u32, w, h, 0i32, 0i32, to_i32(w), to_i32(h), 237u32)
  assert_bufs_equal(s.back_ptr(), exp, to_usize(w) * to_usize(h))
  unsafe { heap_free(exp); heap_free(init_bg) }

  /* Double close() is safe & idempotent */
  free_mem_screen(inout s)
  (inout s).close()
  let rt_after = unsafe { int_from_ptr(s.rt_state) }
  assert rt_after == 0usize

  /* Null rt_state fallback works cleanly without crash or leak */
  var snull = make_mem_screen(w, h, false)
  (inout snull).set_worker_threads(4u32)
  snull.blit_argb_scaled(src, sz, 0usize, w * 4u32, w, h, 0i32, 0i32, to_i32(w), to_i32(h), 237u32)
  snull.blur_rect(10i32, 10i32, 120i32, 120i32, 6i32)
  snull.blit_argb_rounded(src, sz, 0usize, w * 4u32, w, h, 0i32, 0i32, to_i32(w), to_i32(h), 200u32, 16i32)
  free_mem_screen(inout snull)

  unsafe { heap_free(src) }
}

fn test_pool_lifecycle_and_leaks() io -> Unit {
  let live_before = heap_live_count()
  pool_lifecycle_body()
  let live_after = heap_live_count()
  assert live_after == live_before
}

fn main() io -> Unit {
  test_blur_exactness()
  test_rounded_and_zero_alloc()
  test_pool_lifecycle_and_leaks()
}
'''

KMS_BENCH_USES = "use std.time (monotonic_ns)\nuse std.io (println)"

KMS_BENCH_HARNESS = r'''
fn make_mem_screen(w: U32, h: U32) -> KmsScreen {
  let stride = w * 4u32
  let sz = to_usize(stride) * to_usize(h)
  let p0 = unsafe { heap_alloc(sz) }
  let p1 = unsafe { heap_alloc(sz) }
  unsafe { kms_zero(p0, sz); kms_zero(p1, sz) }
  var bufs: List[KmsBuffer] = List.empty()
  (inout bufs).push(KmsBuffer(handle: 1u32, fb: 1u32, ptr: p0, size: sz, stride: stride))
  (inout bufs).push(KmsBuffer(handle: 2u32, fb: 2u32, ptr: p1, size: sz, stride: stride))
  let null_p = unsafe { ptr_from_int(0usize) }
  let rt = unsafe { heap_alloc(KMS_RT_BYTES) }
  unsafe { kms_zero(rt, KMS_RT_BYTES) }
  let saved = KmsSavedCrtc(
    valid: false, fb: 0u32, x: 0u32, y: 0u32, mode_valid: false,
    mode_words: List.empty(), connectors: List.empty()
  )
  KmsScreen(
    fd: -1i32, card: "mem", connector: 0u32, crtc: 0u32,
    width: w, height: h, stride: stride, mode_words: List.empty(),
    bufs: bufs, front: 0usize, back: 1usize, scanout_active: false,
    dirty_frames: 0u64, flips: 0u64, setcrtcs: 0u64, flip_pending: false,
    cursor_spare: List.empty(), cur_handle: 0u32, cur_size: 0usize,
    cur_stride: 0u32, cur_ptr: null_p, hw_cursor: false,
    cursor_x: -1i32, cursor_y: -1i32, cursor_visible: false,
    clip_x: 0i32, clip_y: 0i32, clip_x1: to_i32(w), clip_y1: to_i32(h),
    saved: saved, restore_crtc: false, rt_state: rt
  )
}

fn fill_buf(ptr: RawPtr, n: USize, seed_in: U32, kind: U32) -> Unit {
  var st = if seed_in == 0u32 { 1u32 } else { seed_in }
  var i: USize = 0usize
  while i < n {
    st = st ^ (st << 13u32)
    st = st ^ (st >> 17u32)
    st = st ^ (st << 5u32)
    var pix = st
    if kind == 1u32 {
      pix = 0xff000000u32 | (st & 0x00ffffffu32)
    } else if kind == 2u32 {
      let m = i & 3usize
      if m == 0usize {
        pix = 0u32
      } else if m == 1usize {
        let sa = 128u32
        pix = (sa << 24u32) | (((st >> 16u32) & 127u32) << 16u32) | (((st >> 8u32) & 127u32) << 8u32) | (st & 127u32)
      } else {
        pix = 0xff000000u32 | (st & 0x00ffffffu32)
      }
    }
    unsafe { store_u32(ptr, i * 4usize, pix) }
    i += 1usize
  }
}

fn run_suite(label: String, threads: U32) io -> Unit {
  let w: U32 = 1042u32
  let h: U32 = 1238u32
  let npix = to_usize(w) * to_usize(h)
  let sz = npix * 4usize
  let src_opq = unsafe { heap_alloc(sz) }
  let src_mix = unsafe { heap_alloc(sz) }
  fill_buf(src_opq, npix, 0x1111u32, 1u32)
  fill_buf(src_mix, npix, 0x2222u32, 2u32)

  var s = make_mem_screen(w, h)
  (inout s).set_worker_threads(threads)
  fill_buf(s.back_ptr(), npix, 0x3333u32, 1u32)

  /* Warmup */
  s.blit_argb_scaled(src_mix, sz, 0usize, w * 4u32, w, h, 0i32, 0i32, to_i32(w), to_i32(h), 237u32)
  s.blur_rect(0i32, 0i32, to_i32(w), to_i32(h), 12i32)
  s.blit_argb_rounded(src_mix, sz, 0usize, w * 4u32, w, h, 0i32, 0i32, to_i32(w), to_i32(h), 237u32, 16i32)

  let iters: Int = 20

  let t0 = monotonic_ns()
  var i: Int = 0
  while i < iters {
    s.blit_xrgb_scaled(src_opq, sz, 0usize, w * 4u32, w, h, 0i32, 0i32, to_i32(w), to_i32(h), 128u32)
    i += 1
  }
  let dt_xrgb = (monotonic_ns() - t0) / to_u64(iters)

  let t1 = monotonic_ns()
  i = 0
  while i < iters {
    s.blit_argb_scaled(src_opq, sz, 0usize, w * 4u32, w, h, 0i32, 0i32, to_i32(w), to_i32(h), 237u32)
    i += 1
  }
  let dt_argb_opq = (monotonic_ns() - t1) / to_u64(iters)

  let t2 = monotonic_ns()
  i = 0
  while i < iters {
    s.blit_argb_scaled(src_mix, sz, 0usize, w * 4u32, w, h, 0i32, 0i32, to_i32(w), to_i32(h), 237u32)
    i += 1
  }
  let dt_argb_mix = (monotonic_ns() - t2) / to_u64(iters)

  let t3 = monotonic_ns()
  i = 0
  while i < iters {
    s.blit_argb_scaled(src_mix, sz, 0usize, w * 4u32, w, h, 0i32, 0i32, to_i32(w), to_i32(h), 255u32)
    i += 1
  }
  let dt_argb_255 = (monotonic_ns() - t3) / to_u64(iters)

  let t4 = monotonic_ns()
  i = 0
  while i < 10 {
    s.blur_rect(0i32, 0i32, to_i32(w), to_i32(h), 12i32)
    i += 1
  }
  let dt_blur = (monotonic_ns() - t4) / 10u64

  let t5 = monotonic_ns()
  i = 0
  while i < iters {
    s.blit_argb_rounded(src_mix, sz, 0usize, w * 4u32, w, h, 0i32, 0i32, to_i32(w), to_i32(h), 237u32, 16i32)
    i += 1
  }
  let dt_rnd_full = (monotonic_ns() - t5) / to_u64(iters)

  (inout s).set_clip(20i32, 20i32, to_i32(w) - 40i32, to_i32(h) - 40i32)
  let t6 = monotonic_ns()
  i = 0
  while i < iters {
    s.blit_argb_rounded(src_mix, sz, 0usize, w * 4u32, w, h, 0i32, 0i32, to_i32(w), to_i32(h), 237u32, 16i32)
    i += 1
  }
  let dt_rnd_clip = (monotonic_ns() - t6) / to_u64(iters)

  println(
    label
    + " xrgb128=" + String.from_u64(dt_xrgb / 1000u64) + "us"
    + " argb_opq237=" + String.from_u64(dt_argb_opq / 1000u64) + "us"
    + " argb_mix237=" + String.from_u64(dt_argb_mix / 1000u64) + "us"
    + " argb_mix255=" + String.from_u64(dt_argb_255 / 1000u64) + "us"
    + " blur_r12=" + String.from_u64(dt_blur / 1000u64) + "us"
    + " rnd_full=" + String.from_u64(dt_rnd_full / 1000u64) + "us"
    + " rnd_clip=" + String.from_u64(dt_rnd_clip / 1000u64) + "us"
  )

  (inout s).close()
  unsafe {
    heap_free(s.bufs[0usize].ptr)
    heap_free(s.bufs[1usize].ptr)
    heap_free(src_opq)
    heap_free(src_mix)
  }
}

fn main() io -> Unit {
  run_suite("1T", 1u32)
  run_suite("4T", 0u32)
}
'''

SAFE_API_CHECK_SWT = r'''module safe_kms_api.main
use std.kms (KmsScreen, kms_open)

fn check_signatures(inout s: KmsScreen, p: RawPtr) -> Unit {
  (inout s).set_worker_threads(0u32)
  s.blit_xrgb_scaled(p, 0usize, 0usize, 0u32, 0u32, 0u32, 0i32, 0i32, 0i32, 0i32, 128u32)
  s.blit_argb_scaled(p, 0usize, 0usize, 0u32, 0u32, 0u32, 0i32, 0i32, 0i32, 0i32, 237u32)
  s.blur_rect(0i32, 0i32, 0i32, 0i32, 12i32)
  s.blit_xrgb_rounded(p, 0usize, 0usize, 0u32, 0u32, 0u32, 0i32, 0i32, 0i32, 0i32, 128u32, 16i32)
  s.blit_argb_rounded(p, 0usize, 0usize, 0u32, 0u32, 0u32, 0i32, 0i32, 0i32, 0i32, 237u32, 16i32)
}

fn main() io -> Unit {
  let _ = kms_open()
}
'''

WASM_NODE_RUNNER = r'''
const fs = require("fs");
const wasmBytes = fs.readFileSync(process.argv[2]);
let mem = null;
const wasi = {
  proc_exit(code) { process.exit(code); },
  fd_write(fd, iovs, iovs_len, nwritten) {
    const dv = new DataView(mem.buffer);
    let total = 0;
    for (let i = 0; i < iovs_len; i++) {
      const ptr = dv.getUint32(iovs + i * 8, true);
      const len = dv.getUint32(iovs + i * 8 + 4, true);
      const bytes = new Uint8Array(mem.buffer, ptr, len);
      if (fd === 1) process.stdout.write(bytes);
      else if (fd === 2) process.stderr.write(bytes);
      total += len;
    }
    dv.setUint32(nwritten, total, true);
    return 0;
  },
  fd_read() { return 0; },
  fd_close() { return 0; },
  fd_seek() { return 0; },
  args_sizes_get(argc, argv_buf_size) {
    const dv = new DataView(mem.buffer);
    dv.setUint32(argc, 0, true);
    dv.setUint32(argv_buf_size, 0, true);
    return 0;
  },
  args_get() { return 0; },
  environ_sizes_get(c, s) {
    const dv = new DataView(mem.buffer);
    dv.setUint32(c, 0, true);
    dv.setUint32(s, 0, true);
    return 0;
  },
  environ_get() { return 0; },
  clock_time_get(id, prec, out) {
    const dv = new DataView(mem.buffer);
    dv.setBigUint64(out, 0n, true);
    return 0;
  },
  random_get(buf, len) { return 0; }
};
WebAssembly.instantiate(wasmBytes, { wasi_snapshot_preview1: wasi }).then(({ instance }) => {
  mem = instance.exports.memory;
  instance.exports._start();
}).catch((e) => {
  console.error(e);
  process.exit(1);
});
'''


def make_pkg(tmp, name, src_text):
    pkg = os.path.join(tmp, name)
    os.makedirs(os.path.join(pkg, "src"), exist_ok=True)
    with open(os.path.join(pkg, "sweat.json"), "w", encoding="utf-8") as f:
        f.write(f'{{"name": "{name}", "version": "0.1.0", "entry": "src/main.swt"}}\n')
    with open(os.path.join(pkg, "src", "main.swt"), "w", encoding="utf-8") as f:
        f.write(src_text)
    return pkg


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=os.path.join(ROOT, "build", "sweat-stage2"))
    ap.add_argument("--bench", action="store_true", help="Run GAP-44 micro-benchmarks")
    args = ap.parse_args()
    compiler = os.path.abspath(args.compiler)
    kms_src = generated_kms_source()

    qemu_x64 = shutil.which("qemu-x86_64-static")
    qemu_a64 = shutil.which("qemu-aarch64-static")
    node = shutil.which("node")

    with tempfile.TemporaryDirectory() as tmp:
        # 1. Intrinsic bit-exactness across all backends & SIMD levels
        intr_pkg = make_pkg(tmp, "intr_test", INTRINSIC_TEST_SWT)

        # 1a. x86-64 default (AVX2 on AVX2 host)
        b_x64 = os.path.join(tmp, "intr_x64")
        r = run([compiler, "build", intr_pkg, "--no-cache", "--release", "-o", b_x64])
        check("intrinsics build (x86-64 AVX2/SSE2)", r.returncode == 0, r.stderr + r.stdout)
        if r.returncode == 0:
            rr = run([b_x64])
            check("intrinsics bit-exact (x86-64 native AVX2)", rr.returncode == 0, rr.stderr + rr.stdout)
            if qemu_x64:
                rq = run([qemu_x64, "-cpu", "qemu64", b_x64])
                check("intrinsics bit-exact (x86-64 SSE2-only via qemu64)", rq.returncode == 0, rq.stderr + rq.stdout)

        # 1b. x86-64 --no-simd
        b_x64_nosimd = os.path.join(tmp, "intr_x64_nosimd")
        r = run([compiler, "build", intr_pkg, "--no-cache", "--release", "--no-simd", "-o", b_x64_nosimd])
        check("intrinsics build (x86-64 --no-simd)", r.returncode == 0, r.stderr + r.stdout)
        if r.returncode == 0:
            rr = run([b_x64_nosimd])
            check("intrinsics bit-exact (x86-64 --no-simd scalar)", rr.returncode == 0, rr.stderr + rr.stdout)

        # 1c. AArch64 NEON
        b_a64 = os.path.join(tmp, "intr_a64")
        r = run([compiler, "build", intr_pkg, "--no-cache", "--release", "--target", "aarch64-linux", "-o", b_a64])
        check("intrinsics build (aarch64 NEON)", r.returncode == 0, r.stderr + r.stdout)
        if r.returncode == 0 and qemu_a64:
            rr = run([qemu_a64, b_a64])
            check("intrinsics bit-exact (aarch64 NEON via QEMU)", rr.returncode == 0, rr.stderr + rr.stdout)

        # 1d. AArch64 --no-simd
        b_a64_nosimd = os.path.join(tmp, "intr_a64_nosimd")
        r = run([compiler, "build", intr_pkg, "--no-cache", "--release", "--no-simd", "--target", "aarch64-linux", "-o", b_a64_nosimd])
        check("intrinsics build (aarch64 --no-simd)", r.returncode == 0, r.stderr + r.stdout)
        if r.returncode == 0 and qemu_a64:
            rr = run([qemu_a64, b_a64_nosimd])
            check("intrinsics bit-exact (aarch64 --no-simd via QEMU)", rr.returncode == 0, rr.stderr + rr.stdout)

        # 1e. WASM32
        b_wasm = os.path.join(tmp, "intr_wasm.wasm")
        r = run([compiler, "build", intr_pkg, "--no-cache", "--release", "--target", "wasm32-wasi", "-o", b_wasm])
        check("intrinsics build (wasm32-wasi)", r.returncode == 0, r.stderr + r.stdout)
        if r.returncode == 0 and node:
            runner = os.path.join(tmp, "run_wasm.js")
            with open(runner, "w", encoding="utf-8") as f:
                f.write(WASM_NODE_RUNNER)
            rr = run([node, runner, b_wasm])
            check("intrinsics bit-exact (wasm32-wasi via node)", rr.returncode == 0, rr.stderr + rr.stdout)

        # 2. Full std.kms integration (blur exactness, clip-aware rounded blit,
        #    zero-alloc steady state, persistent worker pool lifecycle & zero leaks)
        integ_src = splice_kms(kms_src, "kms_gap44_integ", KMS_INTEGRATION_USES, KMS_INTEGRATION_HARNESS)
        integ_pkg = make_pkg(tmp, "kms_gap44_integ", integ_src)

        b_int = os.path.join(tmp, "kms_integ_x64")
        r = run([compiler, "build", integ_pkg, "--no-cache", "--release", "-o", b_int])
        check("std.kms integration build (x86-64 SIMD+pool)", r.returncode == 0, r.stderr + r.stdout)
        if r.returncode == 0:
            rr = run([b_int])
            check("std.kms integration pass (blur exact, clip-rounded, 0-alloc, pool & leaks)", rr.returncode == 0, rr.stderr + rr.stdout)

        b_int_ns = os.path.join(tmp, "kms_integ_x64_nosimd")
        r = run([compiler, "build", integ_pkg, "--no-cache", "--release", "--no-simd", "-o", b_int_ns])
        check("std.kms integration build (x86-64 --no-simd)", r.returncode == 0, r.stderr + r.stdout)
        if r.returncode == 0:
            rr = run([b_int_ns])
            check("std.kms integration pass (x86-64 --no-simd)", rr.returncode == 0, rr.stderr + rr.stdout)

        b_int_a64 = os.path.join(tmp, "kms_integ_a64")
        r = run([compiler, "build", integ_pkg, "--no-cache", "--release", "--target", "aarch64-linux", "-o", b_int_a64])
        check("std.kms integration build (aarch64 NEON+pool)", r.returncode == 0, r.stderr + r.stdout)
        if r.returncode == 0 and qemu_a64:
            rr = run([qemu_a64, b_int_a64])
            check("std.kms integration pass (aarch64 NEON+pool via QEMU)", rr.returncode == 0, rr.stderr + rr.stdout)

        # 3. Public std.kms API check (--forbid-unsafe, unchanged ref self signatures)
        api_pkg = make_pkg(tmp, "safe_kms_api", SAFE_API_CHECK_SWT)
        r = run([compiler, "check", api_pkg, "--forbid-unsafe"])
        check("public std.kms API compiles with --forbid-unsafe (ref self unchanged)", r.returncode == 0, r.stderr + r.stdout)

        # 4. Micro-benchmarks
        if args.bench:
            bench_src = splice_kms(kms_src, "kms_gap44_bench", KMS_BENCH_USES, KMS_BENCH_HARNESS)
            bench_pkg = make_pkg(tmp, "kms_gap44_bench", bench_src)
            b_simd = os.path.join(tmp, "bench_simd")
            b_nosimd = os.path.join(tmp, "bench_nosimd")
            r1 = run([compiler, "build", bench_pkg, "--no-cache", "--release", "-o", b_simd])
            r2 = run([compiler, "build", bench_pkg, "--no-cache", "--release", "--no-simd", "-o", b_nosimd])
            check("benchmark build (SIMD)", r1.returncode == 0, r1.stderr + r1.stdout)
            check("benchmark build (--no-simd)", r2.returncode == 0, r2.stderr + r2.stdout)
            if r1.returncode == 0 and r2.returncode == 0:
                print("\n--- GAP-44 Micro-Benchmarks (1042x1238 = 1.29 MPix) ---")
                out_simd = run([b_simd])
                out_ns = run([b_nosimd])
                for line in out_simd.stdout.strip().splitlines():
                    print(f"  [SIMD]    {line}")
                for line in out_ns.stdout.strip().splitlines():
                    print(f"  [NO-SIMD] {line}")

    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
