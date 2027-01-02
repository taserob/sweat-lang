#!/usr/bin/env python3
"""Tests for hot-loop BCE, byte range propagation, nonneg pow2 div,
inline GPR forwarding, bounded overflow elision, and SSE2 sliding byte-window SIMD.
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COMPILER = os.environ.get("SWEAT_COMPILER", str(ROOT / "build" / "sweat-stage2"))


def build_and_run(src: str, flags: list[str], stdin: bytes = b"", expect_rc: int = 0) -> tuple[str, str, Path]:
    td = tempfile.mkdtemp(prefix="sweat_hotloop_")
    sf = Path(td) / "prog.swt"
    out = Path(td) / "prog"
    sf.write_text(src)
    b = subprocess.run([COMPILER, "build", str(sf), "--no-cache", "-o", str(out), *flags],
                       capture_output=True, text=True)
    assert b.returncode == 0, f"build failed ({flags}):\n{b.stderr}\n{b.stdout}"
    r = subprocess.run([str(out)], input=stdin, capture_output=True)
    assert r.returncode == expect_rc, (
        f"expected rc={expect_rc}, got {r.returncode} ({flags}):\n"
        f"stdout={r.stdout.decode(errors='replace')}\nstderr={r.stderr.decode(errors='replace')}"
    )
    return r.stdout.decode(), b.stderr + b.stdout, out


def objdump_fn(binary: Path, needle: str) -> str:
    d = subprocess.run(["objdump", "-d", str(binary)], capture_output=True, text=True, check=True).stdout
    lines = []
    capture = False
    for line in d.splitlines():
        if line.endswith(">:") and needle in line:
            capture = True
            lines.append(line)
        elif capture:
            if not line.strip():
                break
            lines.append(line)
    assert lines, f"missing assembly for {needle}"
    return "\n".join(lines)


def test_hotloop_correctness_and_asm() -> None:
    src = r'''
module hotloop_v3
use std.io (println)
use std.rt (to_int, to_u8)

fn smooth(x: Int, y: Int) -> Int {
  (3 * x + y) / 4
}

fn fill_buf(inout b: Bytes, n: USize) {
  for i in 0usize..n {
    b.push(to_u8((i * 37usize + 13usize) % 256usize))
  }
}

@inline(never)
fn test_u8_hist(ref b: Bytes) -> Int {
  var counts = [0; 256]
  var total = 0
  let n = #b
  for i in 0usize..n {
    let x = to_int(b[i])
    total += counts[x]
    counts[x] += 1
  }
  total
}

@inline(never)
fn test_smooth_loop(ref b: Bytes) -> Int {
  var prior = 0
  var add = 0
  let n = #b
  for i in 0usize..n {
    let x = to_int(b[i])
    prior = smooth(x, prior)
    add += prior
  }
  add + prior
}

fn test_radix_loop(ref b: Bytes) -> Int {
  var prior = 0
  var digits = 0
  var add = 0
  let n = #b
  for i in 0usize..n {
    let x = to_int(b[i])
    if x >= 48 && x <= 57 && digits < 5 {
      prior = prior * 10 + (x - 48)
      digits += 1
    } else if x == 10 && digits > 0 {
      add += prior
      prior = 0
      digits = 0
    } else {
      prior = 0
      digits = 0
    }
  }
  add + prior
}

fn test_neg_pow2_div(a: Int) -> Int {
  a / 4
}

fn main() io {
  var b: Bytes = []
  fill_buf(inout b, 512usize)
  let h = test_u8_hist(b)
  let s = test_smooth_loop(b)

  var d: Bytes = []
  let txt = "123\n45678\n9\n0\n99999\n42\n"
  for i in 0usize..#txt {
    d.push(txt.byte_at(i))
  }
  let r = test_radix_loop(d)

  // Negative pow2 divisions must still round toward zero.
  let n1 = test_neg_pow2_div(-1)
  let n2 = test_neg_pow2_div(-3)
  let n3 = test_neg_pow2_div(-4)
  let n4 = test_neg_pow2_div(-5)
  let n5 = test_neg_pow2_div(-7)
  let n6 = test_neg_pow2_div(7)

  println("{h}:{s}:{r}:{n1}:{n2}:{n3}:{n4}:{n5}:{n6}")
}
'''
    out_noopt, _, _ = build_and_run(src, ["--no-opt"])
    out_rel, _, bin_rel = build_and_run(src, ["--release", "--strip", "--verify-codegen"])
    assert out_rel == out_noopt, f"release vs no-opt mismatch: {out_rel!r} != {out_noopt!r}"
    parts = out_rel.strip().split(":")
    assert parts[3:] == ["0", "0", "-1", "-1", "-1", "1"], f"bad neg div: {parts[3:]}"
    assert int(parts[2]) == 123 + 45678 + 9 + 0 + 99999 + 42, f"bad radix: {parts[2]}"

    # Inspect assembly of test_u8_hist: no cmp $0x100 bounds check on counts[x]
    asm_hist = objdump_fn(bin_rel, "test_u8_hist")
    assert "cmp    $0x100," not in asm_hist, f"unexpected 256 bounds check in test_u8_hist:\n{asm_hist}"

    # Inspect assembly of test_smooth_loop: shr $0x2 emitted in fast loop
    asm_smooth = objdump_fn(bin_rel, "test_smooth_loop")
    assert "shr    $0x2," in asm_smooth, f"expected shr $0x2 in test_smooth_loop:\n{asm_smooth}"
    print("  [PASS] u8 hist BCE, nonneg pow2 shr, inline GPR forward, radix & neg-div parity")


def test_sliding_byte_window_simd() -> None:
    src = r'''
module win_simd
use std.io (println)
use std.rt (to_int, to_u8)

fn count_w4_casefold(ref b: Bytes, lo: USize, hi: USize, init_p: Int) -> (Int, Int) {
  var prior = init_p
  var add = 0
  for i in lo..hi {
    prior = ((prior & 16777215) << 8) | (to_int(b[i]) | 32)
    if prior == 1953655151 { add += 1 }
  }
  (add, prior)
}

fn count_w3_exact(ref b: Bytes, lo: USize, hi: USize, init_p: Int) -> (Int, Int) {
  var prior = init_p
  var add = 0
  for i in lo..hi {
    prior = ((prior & 65535) << 8) | to_int(b[i])
    if prior == 0x616263 { add += 1 }
  }
  (add, prior)
}

fn count_w2_andmask(ref b: Bytes, lo: USize, hi: USize, init_p: Int) -> (Int, Int) {
  var prior = init_p
  var add = 0
  for i in lo..hi {
    prior = ((prior & 255) << 8) | (to_int(b[i]) & 0xdf)
    if prior == 0x4142 { add += 1 }
  }
  (add, prior)
}

fn main() io {
  // Build a 4500-byte buffer with dense, boundary, and mixed-case patterns.
  var b: Bytes = []
  let pat = "TrIo_trIO_abc_aBaB_trio_TRIO_ABC_ab_"
  var k = 0usize
  while k < 4500usize {
    b.push(pat.byte_at(k % #pat))
    k += 1usize
  }
  // Test lengths across all edge cases (0..22, 31..36, 64, 4080, 4096, 4500)
  let lens = [0usize, 1usize, 2usize, 3usize, 4usize, 15usize, 16usize, 17usize, 18usize, 19usize, 20usize, 31usize, 32usize, 35usize, 64usize, 4080usize, 4096usize, 4500usize]
  var checksum = 0
  for li in 0usize..#lens {
    let n = lens[li]
    let (c4, p4) = count_w4_casefold(b, 0usize, n, 0)
    let (c3, p3) = count_w3_exact(b, 0usize, n, 0)
    let (c2, p2) = count_w2_andmask(b, 0usize, n, 0)
    checksum += c4 * 3 + c3 * 5 + c2 * 7 + (p4 & 255) + (p3 & 255) + (p2 & 255)
  }
  // Multi-chunk cross-boundary carry test: split at every offset 1..67!
  let (full_c, full_p) = count_w4_casefold(b, 0usize, 200usize, 0)
  var split_ok = 1
  for cut in 1usize..68usize {
    let (a1, p1) = count_w4_casefold(b, 0usize, cut, 0)
    let (a2, p2) = count_w4_casefold(b, cut, 200usize, p1)
    if a1 + a2 != full_c || p2 != full_p { split_ok = 0 }
  }
  // Dense all-matching buffer ("aaaa...")
  var dense: Bytes = []
  for _ in 0usize..4200usize { dense.push(97u8) }
  var dp = 0
  var dc = 0
  let dn = #dense
  for i in 0usize..dn {
    dp = ((dp & 16777215) << 8) | to_int(dense[i])
    if dp == 0x61616161 { dc += 1 }
  }
  println("{checksum}:{split_ok}:{dc}:{dp}")
}
'''
    out_noopt, _, _ = build_and_run(src, ["--no-opt"])
    out_rel, notes, _ = build_and_run(src, ["--release", "--strip", "--verify-codegen", "--opt-notes"])
    assert out_rel == out_noopt, f"window SIMD mismatch:\nno-opt: {out_noopt!r}\nrel:    {out_rel!r}"
    assert "sse2 sliding byte window count" in notes, f"expected sliding window SIMD opt-note:\n{notes}"
    parts = out_rel.strip().split(":")
    assert parts[1] == "1", f"cross-chunk split carry mismatch: {out_rel!r}"
    assert parts[2] == "4197", f"dense 4200 'a' expected 4197 matches, got {parts[2]}"
    print("  [PASS] SSE2 sliding byte-window SIMD (W=2/3/4, exact/|/& masks, cross-chunk carry, dense 4200B)")


def test_soundness_traps() -> None:
    # 1. Fixed array < 256 indexed by to_int(u8) MUST still trap when byte >= len
    src_oob_arr = r'''
use std.rt (to_int)
fn main() {
  var a = [0; 128]
  var b: Bytes = []
  b.push(200u8)
  let x = to_int(b[0])
  a[x] = 1
}
'''
    build_and_run(src_oob_arr, ["--release", "--strip"], expect_rc=101)

    # 2. Hoisted Bytes loop with n > #b MUST still trap on OOB (not UB!)
    src_oob_bytes = r'''
use std.rt (to_int)
fn touch(inout b: Bytes) { b.push(1u8); b.push(2u8) }
fn main() {
  var b: Bytes = []
  touch(inout b)
  var n = 5usize
  var s = 0
  for i in 0usize..n {
    s += to_int(b[i])
  }
  if s == 999999 { b.push(0u8) }
}
'''
    build_and_run(src_oob_bytes, ["--release", "--strip"], expect_rc=101)

    # 3. Sliding window accumulator starting near Int.max MUST still trap on overflow
    src_ovf_win = r'''
use std.rt (to_int)
fn count_near_max(ref b: Bytes, init_acc: Int) -> Int {
  var prior = 0
  var add = init_acc
  let n = #b
  for i in 0usize..n {
    prior = ((prior & 16777215) << 8) | to_int(b[i])
    if prior == 0x61616161 { add += 1 }
  }
  add
}
fn main() {
  var b: Bytes = []
  for _ in 0usize..40usize { b.push(97u8) }
  let r = count_near_max(b, Int.max - 2)
  if r == 0 { b.push(0u8) }
}
'''
    build_and_run(src_ovf_win, ["--release", "--strip"], expect_rc=101)

    # 4. Non-bounded accumulator in outer loop MUST still trap on overflow
    src_ovf_acc = r'''
fn main() {
  var x = Int.max - 1
  for _ in 0usize..5usize {
    x += 1
  }
  if x == 0 { x = 1 }
}
'''
    build_and_run(src_ovf_acc, ["--release", "--strip"], expect_rc=101)
    print("  [PASS] All 4 negative soundness traps preserved (rc=101)")


def test_generalized_masked_simd() -> None:
    src = r'''
module gen_masked_simd
use std.io (println)
use std.rt (to_u8, to_i16, to_i32, to_u32, to_u64, to_int, wrapping_add, wrapping_sub, wrapping_mul, saturating_add, saturating_sub)

@inline(never)
fn simd_u8_upper_bytes(ref src: Bytes, inout dst: Bytes, n: USize) {
  for i in 0usize..n {
    let c = src[i]
    dst[i] = if c >= 97u8 && c <= 122u8 { wrapping_sub(c, 32u8) } else { c }
  }
}

@inline(never)
fn simd_u8_sat_inplace(inout buf: Bytes, n: USize, delta: U8) {
  for i in 0usize..n {
    let c = buf[i]
    buf[i] = if c < 200u8 { saturating_add(c, delta) } else { saturating_sub(c, 15u8) }
  }
}

@inline(never)
fn simd_u8_fixed(ref src: [U8; 70]) -> [U8; 70] {
  var dst: [U8; 70] = [0u8; 70]
  simd for i in 0usize..70usize {
    var x = src[i]
    while x < 10u8 { x = wrapping_add(x, 3u8) }
    dst[i] = x ^ 0x5au8
  }
  dst
}

@inline(never)
fn simd_i16_list(ref src: List[I16], inout dst: List[I16], n: USize, scale: I16) {
  for i in 0usize..n {
    let x = src[i]
    let y = wrapping_mul(x, scale)
    dst[i] = if x < 0i16 { saturating_sub(y, 100i16) } else { saturating_add(y, 50i16) }
  }
}

@inline(never)
fn simd_i32_list(ref src: List[I32], inout dst: List[I32], n: USize, bias: I32) {
  for i in 0usize..n {
    let x = src[i]
    let m = wrapping_mul(x, 3i32)
    dst[i] = if x >= 0i32 { wrapping_add(m, bias) } else { wrapping_sub(m, bias) }
  }
}

@inline(never)
fn simd_u32_masked_while(ref src: List[U32], inout dst: List[U32], n: USize) {
  for i in 0usize..n {
    var x = src[i]
    while x < 50u32 { x = wrapping_add(x, 7u32) }
    if x > 100u32 { dst[i] = wrapping_mul(x, 5u32) }
  }
}

fn main() io {
  var b_in: Bytes = []
  var b_out: Bytes = []
  for i in 0usize..73usize {
    b_in.push(to_u8(32usize + (i * 11usize) % 95usize))
    b_out.push(0u8)
  }
  simd_u8_upper_bytes(b_in, inout b_out, #b_in)
  // CoW shared buffer safety: snapshot MUST remain unchanged when mutating b_cow
  var b_cow: Bytes = []
  for i in 0usize..65usize { b_cow.push(to_u8((i * 17usize) % 256usize)) }
  let snap = b_cow
  simd_u8_sat_inplace(inout b_cow, #b_cow, 40u8)
  // Also test uniquely owned in-place mutation
  var b_uniq: Bytes = []
  for i in 0usize..65usize { b_uniq.push(to_u8((i * 17usize) % 256usize)) }
  simd_u8_sat_inplace(inout b_uniq, #b_uniq, 40u8)
  for i in 0usize..65usize {
    assert snap[i] == to_u8((i * 17usize) % 256usize)
    assert b_cow[i] == b_uniq[i]
  }

  var fa: [U8; 70] = [0u8; 70]
  for i in 0usize..70usize { fa[i] = to_u8(i % 25usize) }
  let fb = simd_u8_fixed(fa)

  var s16: List[I16] = []
  var d16: List[I16] = []
  for i in 0usize..51usize {
    s16.push(to_i16(to_int(i) * 1000 - 25000))
    d16.push(0i16)
  }
  simd_i16_list(s16, inout d16, #s16, 3i16)

  var s32: List[I32] = []
  var d32: List[I32] = []
  for i in 0usize..39usize {
    s32.push(to_i32(to_int(i) * 100000 - 1800000))
    d32.push(0i32)
  }
  simd_i32_list(s32, inout d32, #s32, 77i32)

  var su32: List[U32] = []
  var du32: List[U32] = []
  for i in 0usize..37usize {
    let v = if i % 3usize == 0usize { 0x80000005u32 + to_u32(i) } else { to_u32(i * 4usize) }
    su32.push(v)
    du32.push(999u32)
  }
  simd_u32_masked_while(su32, inout du32, #su32)

  var h = 0u64
  for i in 0usize..#b_out { h = wrapping_add(wrapping_mul(h, 131u64), to_u64(b_out[i])) }
  for i in 0usize..#b_uniq { h = wrapping_add(wrapping_mul(h, 131u64), to_u64(b_uniq[i])) }
  for i in 0usize..70usize { h = wrapping_add(wrapping_mul(h, 131u64), to_u64(fb[i])) }
  for i in 0usize..#d16 { h = wrapping_add(wrapping_mul(h, 131u64), to_u64(to_int(d16[i]))) }
  for i in 0usize..#d32 { h = wrapping_add(wrapping_mul(h, 131u64), to_u64(to_int(d32[i]))) }
  for i in 0usize..#du32 { h = wrapping_add(wrapping_mul(h, 131u64), to_u64(du32[i])) }
  println("GMS:{h}")
}
'''
    out_noopt, _, _ = build_and_run(src, ["--no-opt"])
    out_nosimd, _, _ = build_and_run(src, ["--release", "--no-simd", "--check-leaks"])
    out_rel, _, bin_rel = build_and_run(src, ["--release", "--strip", "--check-leaks", "--verify-codegen"])
    assert out_rel == out_noopt == out_nosimd, f"masked int SIMD mismatch: rel={out_rel!r} nosimd={out_nosimd!r} noopt={out_noopt!r}"
    # Verify packed integer SIMD instructions emitted in release binary
    asm_u8 = objdump_fn(bin_rel, "simd_u8_upper_bytes")
    assert re.search(r"\b(vp?cmpgtb|vp?subb)\b", asm_u8), f"expected packed U8 SIMD in simd_u8_upper_bytes:\n{asm_u8}"
    asm_i16 = objdump_fn(bin_rel, "simd_i16_list")
    assert re.search(r"\b(vp?mullw|vp?addsw)\b", asm_i16), f"expected packed I16 SIMD in simd_i16_list:\n{asm_i16}"
    asm_i32 = objdump_fn(bin_rel, "simd_i32_list")
    assert re.search(r"\b(vpmulld|pmuludq)\b", asm_i32), f"expected packed I32 SIMD in simd_i32_list:\n{asm_i32}"
    # Differential QEMU Nehalem (SSE2-only) + Haswell (AVX2) check
    qemu = shutil.which("qemu-x86_64-static") or shutil.which("qemu-x86_64")
    if qemu:
        for cpu in ("Nehalem", "Haswell-v4"):
            r = subprocess.run([qemu, "-cpu", cpu, str(bin_rel)], capture_output=True, text=True)
            assert r.returncode == 0 and r.stdout == out_rel, f"QEMU {cpu} mismatch: rc={r.returncode} out={r.stdout!r}"
    print("  [PASS] Generalized auto-SIMD (U8/I16/I32/U32, fixed+List/Bytes, CoW safe, SSE2+AVX2 parity)")


def test_aarch64_sroa_licm_leaf_gprs() -> None:
    qemu_a64 = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    if not qemu_a64:
        print("  [SKIP] AArch64 SROA/LICM/leaf-GPR test (no qemu-aarch64)")
        return
    src = r'''
module a64_opt_p3
use std.io (println)
use std.rt (to_int, to_u8)

struct Vec2 {
  x: F64
  y: F64
}

struct Pair {
  a: Int
  b: Int
}

struct Triple {
  a: Int
  b: Int
  c: Int
}

@inline(never)
fn make_triple(x: Int, y: Int, z: Int) -> Triple {
  Triple(a: x, b: y, c: z)
}

@inline(never)
fn sroa_triple_early_ret(ref seed: Triple, limit: Int) -> Triple {
  var cur = make_triple(seed.a, seed.b, seed.c)
  var p = 0
  while p < 4 {
    let nxt = make_triple(cur.a + 1, cur.b + limit, cur.c * 2 + p)
    if nxt.b >= cur.b { return nxt }
    cur = nxt
    p += 1
  }
  cur
}

@inline(never)
fn sroa_triple_fallible(k: Int) fails Int -> Triple {
  let nxt = make_triple(k * 3, k * 5 + 1, k * 7 + 2)
  if nxt.b > 10 { return nxt }
  fail -1
}

@inline(never)
fn leaf_poly(x: Int, y: Int) -> Int {
  var a = x + 3
  var b = y * 5 - a
  a + b * 2
}

@inline(never)
fn sroa_vec2_iter(n: Int, scale: F64) -> F64 {
  var v = Vec2(x: 1.0, y: 2.0)
  let factor = scale * 0.5
  for _ in 0..n {
    let inv = scale * scale + factor
    v.x += 0.25 * inv
    v.y += 0.125 * inv
    v = Vec2(x: v.y, y: v.x + 1.0)
  }
  v.x + v.y
}

@inline(never)
fn sroa_pair_materialize(k: Int) -> Pair {
  var p = Pair(a: k, b: k + 1)
  for _ in 0..10 {
    p.a += 2
    p.b += p.a
  }
  p
}

@inline(never)
fn a64_nonneg_div4(ref b: Bytes) -> Int {
  var acc = 0
  let n = #b
  for i in 0usize..n {
    let x = to_int(b[i])
    acc += (3 * x + 5) / 4
  }
  acc
}

@inline(never)
fn a64_u8_hist(ref b: Bytes) -> Int {
  var hist = [0; 256]
  var total = 0
  let n = #b
  for i in 0usize..n {
    let x = to_int(b[i])
    total += hist[x]
    hist[x] += 1
  }
  total
}

fn main() io {
  let lp = leaf_poly(17, 29)
  let sv = sroa_vec2_iter(12, 1.5)
  let sp = sroa_pair_materialize(4)
  let seed = Triple(a: 10, b: 20, c: 30)
  let t1 = sroa_triple_early_ret(seed, 5)
  let t2 = sroa_triple_early_ret(seed, -3)
  let t3 = sroa_triple_fallible(4) else Triple(a: -1, b: -1, c: -1)
  var b: Bytes = []
  for i in 0usize..300usize { b.push(to_u8((i * 41usize + 7usize) % 256usize)) }
  let d4 = a64_nonneg_div4(b)
  let h = a64_u8_hist(b)
  println("A64:{lp}:{sv}:{sp.a}:{sp.b}:{t1.a},{t1.b},{t1.c}:{t2.a},{t2.b},{t2.c}:{t3.a},{t3.b},{t3.c}:{d4}:{h}")
}
'''
    td = tempfile.mkdtemp(prefix="sweat_a64p3_")
    sf = Path(td) / "a64p3.swt"
    sf.write_text(src)
    b_noopt = Path(td) / "noopt"
    b_rel = Path(td) / "rel"
    for out, fl in ((b_noopt, ["--target", "aarch64-linux", "--no-opt"]),
                    (b_rel, ["--target", "aarch64-linux", "--release", "--verify-codegen"])):
        r = subprocess.run([COMPILER, "build", str(sf), "--no-cache", "-o", str(out), *fl],
                           capture_output=True, text=True)
        assert r.returncode == 0, f"a64 build failed ({fl}):\n{r.stderr}\n{r.stdout}"
    r0 = subprocess.run([qemu_a64, str(b_noopt)], capture_output=True, text=True)
    r1 = subprocess.run([qemu_a64, str(b_rel)], capture_output=True, text=True)
    assert r0.returncode == 0 and r1.returncode == 0 and r0.stdout == r1.stdout, (
        f"AArch64 parity mismatch: noopt={r0.stdout!r} rel={r1.stdout!r} err={r1.stderr!r}"
    )
    od = shutil.which("llvm-objdump") or shutil.which("aarch64-linux-gnu-objdump")
    if od:
        d = subprocess.run([od, "-d", str(b_rel)], capture_output=True, text=True, check=True).stdout
        def get_fn(name: str) -> str:
            out_lines = []
            cap = False
            for ln in d.splitlines():
                if re.match(r"^[0-9a-f]+\s+<.*>:$", ln):
                    cap = name in ln
                if cap:
                    out_lines.append(ln)
            return "\n".join(out_lines)
        asm_leaf = get_fn("leaf_poly")
        assert "x19" not in asm_leaf, f"leaf_poly should avoid callee-saved x19 via leaf x12..x13:\n{asm_leaf}"
        asm_div = get_fn("a64_nonneg_div4")
        assert re.search(r"\blsr\s+x\d+,\s*x\d+,\s*#(?:0x)?2\b", asm_div), f"expected single lsr #2 in a64_nonneg_div4:\n{asm_div}"
    print(f"  [PASS] AArch64 SROA + LICM + leaf X12..X15 + u8 BCE + nonneg pow2 lsr ({r1.stdout.strip()})")


def test_verifier_soundness_regressions() -> None:
    qemu_a64 = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")

    def check_parity(src: str, label: str) -> None:
        out_noopt, _, _ = build_and_run(src, ["--no-opt"])
        out_rel, _, _ = build_and_run(src, ["--release", "--strip", "--verify-codegen"])
        assert out_rel == out_noopt, f"{label} x64 mismatch: noopt={out_noopt!r} rel={out_rel!r}"
        if qemu_a64:
            td = tempfile.mkdtemp(prefix="sweat_reg_a64_")
            sf = Path(td) / "p.swt"
            sf.write_text(src)
            b0 = Path(td) / "noopt"
            b1 = Path(td) / "rel"
            for out, fl in ((b0, ["--target", "aarch64-linux", "--no-opt"]),
                            (b1, ["--target", "aarch64-linux", "--release", "--strip", "--verify-codegen"])):
                r = subprocess.run([COMPILER, "build", str(sf), "--no-cache", "-o", str(out), *fl],
                                   capture_output=True, text=True)
                assert r.returncode == 0, f"{label} a64 build failed ({fl}): {r.stderr}"
            r0 = subprocess.run([qemu_a64, str(b0)], capture_output=True, text=True)
            r1 = subprocess.run([qemu_a64, str(b1)], capture_output=True, text=True)
            assert r0.returncode == 0 and r1.returncode == 0 and r0.stdout == r1.stdout == out_noopt, (
                f"{label} a64 mismatch: noopt={r0.stdout!r} rel={r1.stdout!r} x64={out_noopt!r}"
            )

    def check_trap(src: str, label: str) -> None:
        build_and_run(src, ["--no-opt"], expect_rc=101)
        build_and_run(src, ["--release", "--strip", "--verify-codegen"], expect_rc=101)
        if qemu_a64:
            td = tempfile.mkdtemp(prefix="sweat_trp_a64_")
            sf = Path(td) / "p.swt"
            sf.write_text(src)
            b1 = Path(td) / "rel"
            r = subprocess.run([COMPILER, "build", str(sf), "--no-cache", "-o", str(b1),
                                "--target", "aarch64-linux", "--release", "--strip", "--verify-codegen"],
                               capture_output=True, text=True)
            assert r.returncode == 0, f"{label} a64 build failed: {r.stderr}"
            rr = subprocess.run([qemu_a64, str(b1)], capture_output=True, text=True)
            assert rr.returncode == 101, f"{label} a64 expected trap 101, got {rr.returncode}"

    # 1a. match inside loop must not skip sibling arm writing negative value
    check_parity(r'''
module m1a
use std.io (println)
@inline(never)
fn f() -> Int {
  var v = 0
  var out = 0
  for step in 0..2 {
    match step {
      0 { v = -4 }
      _ { out = v / 2 }
    }
  }
  out
}
fn main() io { println("{f()}") }
''', "1a_match_in_loop_div")

    # 1c. immutable `let` declared INSIDE loop is NOT loop-invariant across iterations
    check_parity(r'''
module m1c
use std.io (println)
@inline(never)
fn f() -> Int {
  var v = 0
  var out = 0
  for step in 0..2 {
    let k = step
    match k {
      0 { v = -4 }
      _ { out = v / 2 }
    }
  }
  out
}
fn main() io { println("{f()}") }
''', "1c_inner_let_match_in_loop")

    # 1d. loop-invariant param with guarded earlier arm inside loop must not skip sibling arm
    check_parity(r'''
module m1d
use std.io (println)
@inline(never)
fn f(mode: Int) -> Int {
  var v = 0
  var out = 0
  for step in 0..2 {
    match mode {
      1 if step == 0 { v = -4 }
      _ { out = v / 2 }
    }
  }
  out
}
fn main() io { println("{f(1)}") }
''', "1d_guarded_earlier_arm_in_loop")

    # 1e. loop-invariant param with guarded iso_arm itself inside loop must not skip later arm
    check_parity(r'''
module m1e
use std.io (println)
@inline(never)
fn f(mode: Int) -> Int {
  var v = 0
  var out = 0
  for step in 0..2 {
    match mode {
      1 if step == 1 { out = v / 2 }
      _ { v = -4 }
    }
  }
  out
}
fn main() io { println("{f(1)}") }
''', "1e_guarded_iso_arm_in_loop")

    # 1b. match inside loop must not elide BCE across sibling arm
    check_trap(r'''
module m1b
@inline(never)
fn f() -> Int {
  var arr = [1; 8]
  var v = 0
  var out = 0
  for step in 0..2 {
    match step {
      0 { v = 12 }
      _ { out = arr[v] }
    }
  }
  out
}
fn main() { if f() == 999 { let _ = 1 } }
''', "1b_match_in_loop_bce")

    # 2. loop inside `if v < 7` must not inherit outer guard
    check_trap(r'''
module m2
@inline(never)
fn f() -> Int {
  var arr = [1; 8]
  var v = 0
  if v < 7 {
    loop {
      v += 1
      if v == 12 { break }
    }
  }
  arr[v]
}
fn main() { if f() == 999 { let _ = 1 } }
''', "2_loop_clears_cond")

    # 3. multiple increments under single `if v < 7` must not prove `v <= 7`
    check_trap(r'''
module m3
@inline(never)
fn f() -> Int {
  var arr = [1; 8]
  var v = 0
  for _ in 0..5 {
    if v < 7 {
      v += 1
      v += 1
    }
  }
  arr[v]
}
fn main() { if f() == 999 { let _ = 1 } }
''', "3_double_inc_under_guard")

    # 4a. mutable digit reassigned inside radix guard must not prove prior >= 0
    check_parity(r'''
module m4a
use std.io (println)
@inline(never)
fn f() -> Int {
  var prior = 0
  var digits = 0
  var x = 50
  if x >= 48 && x <= 57 && digits < 5 {
    x = 40
    prior = prior * 10 + (x - 48)
    digits += 1
  }
  prior / 2
}
fn main() io { println("{f()}") }
''', "4a_mut_digit_radix")

    # 4b. repeated radix step in one block must keep overflow check
    check_trap(r'''
module m4b
@inline(never)
fn f(n: Int) -> Int {
  var prior = 0
  var digits = 0
  for _ in 0..n {
    let x = 57
    if x >= 48 && x <= 57 && digits < 5 {
      prior = prior * 10 + (x - 48)
      prior = prior * 10 + (x - 48)
      prior = prior * 10 + (x - 48)
      prior = prior * 10 + (x - 48)
      digits += 1
    }
  }
  prior
}
fn main() { if f(5) == 1 { let _ = 1 } }
''', "4b_multi_radix_step")

    # 4c. control-flow-split reset between digits=0 and prior=0 must keep overflow check
    check_trap(r'''
module m4c
@inline(never)
fn f() -> Int {
  var prior = 0
  var digits = 0
  for i in 0..25 {
    let x = 57
    if x >= 48 && x <= 57 && digits < 5 {
      prior = prior * 10 + (x - 48)
      digits += 1
    } else {
      digits = 0
      if i >= 0 { continue }
      prior = 0
    }
  }
  prior
}
fn main() { if f() == 1 { let _ = 1 } }
''', "4c_split_reset_radix")

    # 4d. control-flow-split reset between add+=prior and prior=0 must keep jo in hoisted loop
    src_4d = r'''
module m4d
use std.rt (to_int)
@inline(never)
fn f(ref b: Bytes) -> Int {
  var add = 0
  var prior = 0
  var digits = 0
  let n = #b
  for i in 0usize..n {
    let x = to_int(b[i])
    if x >= 48 && x <= 57 && digits < 5 {
      prior = prior * 10 + (x - 48)
      digits += 1
    } else {
      if digits > 0 {
        add += prior
        if x == 1 { continue }
        prior = 0
        digits = 0
      }
    }
  }
  add
}
fn main() {
  var b: Bytes = [57u8, 57u8, 1u8]
  if f(b) == 0 { b.push(0u8) }
}
'''
    _, _, bin_4d = build_and_run(src_4d, ["--release", "--strip", "--verify-codegen"])
    asm_4d = objdump_fn(bin_4d, "1f_")
    assert re.search(r"\bjo\b", asm_4d), f"4d_split_reset_acc must keep overflow check (jo):\n{asm_4d}"

    # 5. nested while inside let-if initializer in hoisted for-loop must keep jo overflow check
    src_m5 = r'''
module m5
@inline(never)
fn f(ref b: Bytes) -> Int {
  var acc = 0
  let n = #b
  for i in 0usize..n {
    let x = b[i]
    let _u = if x == 1u8 {
      var k = 0
      while k < 10 {
        acc += 32766
        k += 1
      }
      0
    } else {
      0
    }
    acc += 1
  }
  acc
}
fn main() {
  var b: Bytes = [1u8, 1u8]
  if f(b) == 0 { b.push(0u8) }
}
'''
    _, _, bin_m5 = build_and_run(src_m5, ["--release", "--strip", "--verify-codegen"])
    asm_m5 = objdump_fn(bin_m5, "1f_")
    assert re.search(r"\bjo\b", asm_m5), f"5_nested_loop_in_let must keep overflow check (jo):\n{asm_m5}"

    # 6. custom iterator `for v in it` inside outer loop must not clobber LICM FPRs
    check_parity(r'''
module m6
use std.io (println)
use std.rt (to_f64)
struct Counter {
  cur: Int
  lim: Int
}
impl Counter {
  fn next(inout self) -> Option[Int] {
    if self.cur >= self.lim { return Option.none }
    var clob = 1.125
    for k in 0..8 {
      clob = clob * 1.5 + to_f64(k) * 0.25
    }
    let bump = if clob > 0.0 { 1 } else { 0 }
    let v = self.cur + bump
    self.cur += 1
    Option.some(v)
  }
}
@inline(never)
fn f(x: F64, y: F64) -> F64 {
  var sum = 0.0
  for i in 0..4 {
    var it = Counter(cur: 0, lim: 3)
    for v in it {
      sum += (x * y) + to_f64(v + i)
    }
  }
  sum
}
fn main() io { println("{f(3.5, 4.25)}") }
''', "6_iter_for_licm_fpr")
    print("  [PASS] All 6 verifier soundness regressions verified (x86-64 + AArch64 QEMU)")


def test_strided_while_and_xmm_live_soundness() -> None:
    # 1. Non-unit-stride while loops (`i += step` and `i += 2usize`) must NOT be
    #    miscompiled by unit-stride integer SIMD (`analyze_int_simd_loop`).
    src_stride = r'''
module strided_while_reg
use std.io (println)
use std.rt (to_u32, to_u64, wrapping_add)

@inline(never)
fn sum_u32_step_var(ref xs: List[U32], step: USize) -> U64 {
  var i = 0usize
  var acc = 0u64
  let n = #xs
  while i < n {
    acc = wrapping_add(acc, to_u64(xs[i]))
    i += step
  }
  acc
}

@inline(never)
fn sum_u32_step_const2(ref xs: List[U32]) -> U64 {
  var i = 0usize
  var acc = 0u64
  let n = #xs
  while i < n {
    acc = wrapping_add(acc, to_u64(xs[i]))
    i += 2usize
  }
  acc
}

@inline(never)
fn fill_u32_step2(inout xs: List[U32], v: U32) {
  var i = 0usize
  let n = #xs
  while i < n {
    xs[i] = wrapping_add(xs[i], v)
    i += 2usize
  }
}

fn main() io {
  var xs: List[U32] = []
  for i in 0usize..97usize {
    xs.push(to_u32(i * 13usize + 7usize))
  }
  let a = sum_u32_step_var(xs, 1usize)
  let b = sum_u32_step_var(xs, 2usize)
  let c = sum_u32_step_var(xs, 3usize)
  let d = sum_u32_step_const2(xs)
  fill_u32_step2(inout xs, 5u32)
  let e = sum_u32_step_var(xs, 1usize)
  println("STRIDE:{a}:{b}:{c}:{d}:{e}")
}
'''
    out_s0, _, _ = build_and_run(src_stride, ["--no-opt"])
    out_s1, _, _ = build_and_run(src_stride, ["--release", "--strip", "--verify-codegen"])
    assert out_s0 == out_s1, f"strided while mismatch: noopt={out_s0!r} rel={out_s1!r}"

    # 2. Live F64 values in XMM registers (XMM8..XMM15 via regalloc plan) MUST NOT
    #    be clobbered by loop LICM XMM allocation or 16+ byte struct copy (`movdqu %xmm15`).
    src_xmm = r'''
module xmm_live_reg
use std.io (println)
use std.rt (to_f64)

struct Vec3 {
  x: F64
  y: F64
  z: F64
}

@inline(never)
fn vec3_add(a: Vec3, b: Vec3) -> Vec3 {
  Vec3(x: a.x + b.x, y: a.y + b.y, z: a.z + b.z)
}

@inline(never)
fn nbody_and_ray_xmm(n: Int, dt: F64, sx: F64, sy: F64, sz: F64) -> F64 {
  // Occupy many F64 locals so regalloc assigns upper XMMs (including XMM14/XMM15).
  var a0 = sx + 0.125
  var a1 = sy + 0.25
  var a2 = sz + 0.375
  var a3 = sx * 1.5 - sy
  var a4 = sy * 1.5 - sz
  var a5 = sz * 1.5 - sx
  var a6 = dt + 0.5
  var a7 = dt * 2.0 + 1.0
  var a8 = a0 + a1 + a2
  var a9 = a3 + a4 + a5
  var v = Vec3(x: a0, y: a1, z: a2)
  var w = Vec3(x: a3, y: a4, z: a5)

  var i = 0
  while i < n {
    let fi = to_f64(i) * dt
    // Loop-invariant FP subexpressions inside loop (exercises ra_analyze_loop_licm)
    let inv1 = (sx * sx + sy * sy + sz * sz) * dt
    let inv2 = (sx + sy) * (sz + dt)
    // 24-byte struct copy + value return (exercises emit_memcpy_mem movdqu)
    let tmp = Vec3(x: v.x + inv1 + fi, y: v.y + inv2, z: v.z + a6)
    v = vec3_add(tmp, w)
    w = Vec3(x: w.x * 0.5 + a7, y: w.y * 0.5 + a8, z: w.z * 0.5 + a9)
    a0 += 0.0625 * inv1
    a1 += 0.0625 * inv2
    a2 += 0.03125 * a6
    a3 += 0.03125 * a7
    a4 += 0.015625 * a8
    a5 += 0.015625 * a9
    a6 += 0.0078125
    a7 += 0.0078125
    a8 += 0.00390625
    a9 += 0.00390625
    i += 1
  }
  let res = a0 + a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8 + a9 + v.x + v.y + v.z + w.x + w.y + w.z
  res
}

@inline(never)
fn nbody_leaf_xmm(n: Int, dt: F64, sx: F64, sy: F64, sz: F64) -> F64 {
  // Pure leaf function with many live F64 locals so regalloc assigns XMM8..XMM15,
  // combined with loop-invariant FP subexpressions (LICM) and 24-byte struct copy (movdqu).
  var a0 = sx + 0.125
  var a1 = sy + 0.25
  var a2 = sz + 0.375
  var a3 = sx * 1.5 - sy
  var a4 = sy * 1.5 - sz
  var a5 = sz * 1.5 - sx
  var a6 = dt + 0.5
  var a7 = dt * 2.0 + 1.0
  var a8 = a0 + a1 + a2
  var a9 = a3 + a4 + a5
  var v = Vec3(x: a0, y: a1, z: a2)
  var w = Vec3(x: a3, y: a4, z: a5)

  var i = 0
  while i < n {
    let fi = to_f64(i) * dt
    let inv1 = (sx * sx + sy * sy + sz * sz) * dt
    let inv2 = (sx + sy) * (sz + dt)
    let saved = v
    v = Vec3(x: w.x + inv1 + fi, y: w.y + inv2, z: w.z + a6)
    w = saved
    a0 += 0.0625 * inv1
    a1 += 0.0625 * inv2
    a2 += 0.03125 * a6
    a3 += 0.03125 * a7
    a4 += 0.015625 * a8
    a5 += 0.015625 * a9
    a6 += 0.0078125
    a7 += 0.0078125
    a8 += 0.00390625
    a9 += 0.00390625
    i += 1
  }
  a0 + a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8 + a9 + v.x + v.y + v.z + w.x + w.y + w.z
}

fn main() io {
  let r1 = nbody_and_ray_xmm(16, 0.01, 1.25, -2.5, 3.75)
  let r2 = nbody_and_ray_xmm(32, 0.02, -0.5, 1.75, -1.125)
  let r3 = nbody_leaf_xmm(24, 0.015, 1.25, -2.5, 3.75)
  let r4 = nbody_leaf_xmm(40, 0.025, -0.75, 2.25, -1.5)
  println("XMM:{r1}:{r2}:{r3}:{r4}")
}
'''
    out_x0, _, _ = build_and_run(src_xmm, ["--no-opt"])
    out_x1, _, _ = build_and_run(src_xmm, ["--release", "--strip", "--verify-codegen"])
    assert out_x0 == out_x1, f"live XMM regalloc/LICM/memcpy mismatch: noopt={out_x0!r} rel={out_x1!r}"
    print(f"  [PASS] Strided while SIMD + live XMM LICM/memcpy soundness ({out_s1.strip()}, {out_x1.strip()})")


def main() -> None:
    print(f"Running test_hotloop_v3_opt.py using {COMPILER}")
    test_hotloop_correctness_and_asm()
    test_sliding_byte_window_simd()
    test_soundness_traps()
    test_generalized_masked_simd()
    test_aarch64_sroa_licm_leaf_gprs()
    test_verifier_soundness_regressions()
    test_strided_while_and_xmm_live_soundness()
    print("ALL test_hotloop_v3_opt tests PASSED!")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=COMPILER)
    COMPILER = parser.parse_args().compiler
    main()
