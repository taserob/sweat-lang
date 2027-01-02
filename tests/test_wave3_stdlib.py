#!/usr/bin/env python3
"""Comprehensive Wave 3 stdlib test suite and micro-benchmarks.

Verifies all Wave 3 additions across:
  - std.mem (replace + swap, align_up/down, is_aligned, zero_bytes, fill_bytes,
    eq_bytes, cmp_bytes, copy_bytes_slice)
  - std.math (popcount, clz/ctz, bswap, bit_reverse, power-of-two, ilog2/ilog10,
    isqrt_u64, gcd/lcm, clamp, midpoint, sign_int, powi)
  - std.simd (horizontal reductions on F32x4/F64x2/I32x4/U8x16, new U32x4/I64x2/F32x8,
    bulk f32/i32/u8 kernels including u8_avg, u8_sad, u8_popcount)
  - std.collections (BitSet, BinaryHeap.from_list, sort_stable, sort_strings,
    LruCache / StringLruCache, BloomFilter)
  - std.compress (CRC32/CRC32C/Adler32/xxHash32 + pure zero-libc LZ4 Block & Frame codec,
    plus interoperability with system `lz4` CLI when available)
  - std.path (glob_match with ReDoS resistance, file_stem, parent, components, relative_to)
  - std.strings (split_once, rsplit_once, count_substr, trim_ascii,
    Builder.append_int / append_u64 / append_hex_u64 / append_json_quoted)

Targets tested:
  - x86_64-linux (--release, --no-opt, --release --no-simd)
  - aarch64-linux (--release, executed via qemu-aarch64-static if available)
  - wasm32 (--release, executed via Node WASI if available)
"""
import argparse
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SWEAT = ROOT / "build" / "sweat-stage2"
sys.path.insert(0, str(ROOT / "tests"))
from test_backends import QEMU, NODE, run_wasm_wasi

LZ4_CLI = shutil.which("lz4")


TEST_SRC = r'''@forbid(unsafe)
module test_wave3

use std.io (println)
use std.rt (heap_alloc_count, heap_live_count, to_int, to_i32, to_u8, to_u16, to_u32, to_u64, to_usize, to_f32, to_f64, wrapping_add, wrapping_mul)
use std.mem (
  replace, swap, align_up, align_down, is_aligned,
  zero_bytes, fill_bytes, eq_bytes, cmp_bytes, copy_bytes_slice
)
use std.math (
  popcount_u64, popcount_u32, leading_zeros_u64, trailing_zeros_u64,
  bswap_u16, bswap_u32, bswap_u64, bit_reverse_u32, bit_reverse_u64,
  is_power_of_two, next_power_of_two, prev_power_of_two,
  ilog2_u64, ilog10_u64, isqrt_u64,
  gcd_u64, lcm_u64, gcd_int,
  clamp_int, clamp_u64, clamp_usize,
  midpoint_u64, midpoint_int, sign_int, powi
)
use std.simd (
  F32x4, F64x2, I32x4, U8x16, U32x4, I64x2, F32x8,
  f32_min, f32_max, f32_clamp, f32_sub, f32_abs, f32_fma, f32_reduce_min, f32_reduce_max,
  i32_sum, i32_dot, i32_min, i32_max, i32_add, i32_reduce_min, i32_reduce_max,
  u8_xor, u8_and, u8_or, u8_avg, u8_sad, u8_popcount
)
use std.collections (
  BitSet, BinaryHeap, sort_stable, sort_strings, LruCache, StringLruCache, BloomFilter
)
use std.compress (
  crc32, crc32c, adler32, xxh32,
  lz4_compress_block, lz4_decompress_block,
  lz4_compress_frame, lz4_decompress_frame
)
use std.path (
  glob_match, file_stem, parent, components, relative_to
)
use std.strings (
  Builder, split_once, rsplit_once, count_substr, trim_ascii
)
use std.time (monotonic_ns)

var DROP_COUNT: Int = 0

struct TrackedRes {
  id: Int
  label: String
}

impl Drop for TrackedRes {
  fn drop(inout self) -> Unit {
    DROP_COUNT += 1
  }
}

struct OddStruct {
  a: U8
  b: U8
  c: U8
}

struct StablePair {
  key: Int
  seq: Int
}

fn cmp_stable_pair(a: StablePair, b: StablePair) -> Int {
  if a.key < b.key { -1 } else if a.key > b.key { 1 } else { 0 }
}

fn cmp_int_asc(a: Int, b: Int) -> Int {
  if a < b { -1 } else if a > b { 1 } else { 0 }
}

fn run_drop_swap_scope() {
  var r1 = TrackedRes(id: 1, label: "first-" + "res")
  var r2 = TrackedRes(id: 2, label: "second-" + "res")
  swap(inout r1, inout r2)
  assert DROP_COUNT == 0
  assert r1.id == 2 && r1.label == "second-res"
  assert r2.id == 1 && r2.label == "first-res"
}

/* =========================================================================
   1. std.mem tests
   ========================================================================= */
fn test_std_mem() {
  // Verify existing `replace` intrinsic still works cleanly alongside new helpers.
  var s_rep = "old-" + "val"
  let got = replace(inout s_rep, "new-" + "val")
  assert got == "old-val"
  assert s_rep == "new-val"

  // swap on scalars, odd structs, Unit, Strings, Lists, Boxes, and Drop resources!
  var a_i = 10
  var b_i = -42
  swap(inout a_i, inout b_i)
  assert a_i == -42 && b_i == 10

  var a_u8: U8 = 7u8
  var b_u8: U8 = 250u8
  swap(inout a_u8, inout b_u8)
  assert a_u8 == 250u8 && b_u8 == 7u8

  var a_u32: U32 = 0x11223344u32
  var b_u32: U32 = 0xaabbccddu32
  swap(inout a_u32, inout b_u32)
  assert a_u32 == 0xaabbccddu32 && b_u32 == 0x11223344u32

  var a_odd = OddStruct(a: 1u8, b: 2u8, c: 3u8)
  var b_odd = OddStruct(a: 9u8, b: 8u8, c: 7u8)
  swap(inout a_odd, inout b_odd)
  assert a_odd.a == 9u8 && a_odd.b == 8u8 && a_odd.c == 7u8
  assert b_odd.a == 1u8 && b_odd.b == 2u8 && b_odd.c == 3u8

  var u1: Unit = ()
  var u2: Unit = ()
  swap(inout u1, inout u2)

  var sa = "alpha-" + "one"
  var sb = "beta-" + "two"
  swap(inout sa, inout sb)
  assert sa == "beta-two" && sb == "alpha-one"

  var bx1 = Box.new(100)
  var bx2 = Box.new(200)
  swap(inout bx1, inout bx2)
  assert bx1.get() == 200 && bx2.get() == 100

  DROP_COUNT = 0
  run_drop_swap_scope()
  assert DROP_COUNT == 2

  // align_up / align_down / is_aligned
  assert align_up(0usize, 16usize) == 0usize
  assert align_up(1usize, 16usize) == 16usize
  assert align_up(16usize, 16usize) == 16usize
  assert align_up(17usize, 16usize) == 32usize
  assert align_up(17usize, 0usize) == 17usize
  assert align_up(17usize, 1usize) == 17usize
  assert align_up(10usize, 3usize) == 12usize
  assert align_up(12usize, 3usize) == 12usize
  assert align_up(USize.max, 16usize) == USize.max
  assert align_up(USize.max - 3usize, 16usize) == USize.max
  assert align_up(USize.max - 1usize, 7usize) == USize.max - 1usize
  assert align_up(USize.max, 7usize) == USize.max

  assert align_down(0usize, 16usize) == 0usize
  assert align_down(15usize, 16usize) == 0usize
  assert align_down(16usize, 16usize) == 16usize
  assert align_down(31usize, 16usize) == 16usize
  assert align_down(17usize, 0usize) == 17usize
  assert align_down(17usize, 1usize) == 17usize
  assert align_down(14usize, 5usize) == 10usize

  assert !is_aligned(0usize, 0usize)
  assert is_aligned(13usize, 1usize)
  assert is_aligned(0usize, 4096usize)
  assert is_aligned(4096usize, 4096usize)
  assert !is_aligned(4097usize, 4096usize)
  assert is_aligned(15usize, 5usize)
  assert !is_aligned(14usize, 5usize)
  // Qualified call without explicit import
  assert std.mem.align_up(5usize, 8usize) == 8usize

  // fill_bytes / zero_bytes + CoW isolation
  var empty_b = Bytes.empty()
  fill_bytes(inout empty_b, 0xabu8)
  zero_bytes(inout empty_b)
  assert empty_b.len() == 0usize

  for n in [1usize, 7usize, 8usize, 9usize, 31usize, 32usize, 33usize, 100usize] {
    var buf = Bytes.filled(n, 0x11u8)
    let snap = buf
    fill_bytes(inout buf, 0x5au8)
    for i in 0usize..n {
      assert buf[i] == 0x5au8
      assert snap[i] == 0x11u8
    }
    zero_bytes(inout buf)
    for i in 0usize..n {
      assert buf[i] == 0u8
      assert snap[i] == 0x11u8
    }
  }

  // eq_bytes / cmp_bytes
  let e1 = Bytes.empty()
  let e2 = Bytes.empty()
  assert eq_bytes(e1, e2)
  assert cmp_bytes(e1, e2) == 0

  var x = Bytes.filled(70usize, 0x41u8)
  var y = Bytes.filled(70usize, 0x41u8)
  assert eq_bytes(x, y)
  assert cmp_bytes(x, y) == 0
  y[69usize] = 0x42u8
  assert !eq_bytes(x, y)
  assert cmp_bytes(x, y) == -1
  assert cmp_bytes(y, x) == 1
  // Unsigned byte order check: 0x80 > 0x7f
  var lo_b = Bytes.filled(1usize, 0x7fu8)
  var hi_b = Bytes.filled(1usize, 0x80u8)
  assert cmp_bytes(lo_b, hi_b) == -1
  assert cmp_bytes(hi_b, lo_b) == 1
  // Prefix length check
  let short_b = Bytes.filled(10usize, 0x41u8)
  assert !eq_bytes(short_b, x)
  assert cmp_bytes(short_b, x) == -1
  assert cmp_bytes(x, short_b) == 1

  // copy_bytes_slice (bounds, CoW, zero-len, offset)
  var src = Bytes.with_capacity(64usize)
  for i in 0usize..64usize { src.push(to_u8(i)) }
  var dst = Bytes.filled(64usize, 0xffu8)
  let dst_snap = dst
  assert copy_bytes_slice(inout dst, 10usize, src, 20usize, 30usize)
  for i in 0usize..10usize { assert dst[i] == 0xffu8 }
  for i in 0usize..30usize { assert dst[10usize + i] == to_u8(20usize + i) }
  for i in 40usize..64usize { assert dst[i] == 0xffu8 }
  for i in 0usize..64usize { assert dst_snap[i] == 0xffu8 }
  assert copy_bytes_slice(inout dst, 64usize, src, 64usize, 0usize)
  assert !copy_bytes_slice(inout dst, 60usize, src, 0usize, 5usize)
  assert !copy_bytes_slice(inout dst, 0usize, src, 60usize, 5usize)
  assert !copy_bytes_slice(inout dst, USize.max, src, 0usize, 1usize)
}

/* =========================================================================
   2. std.math tests
   ========================================================================= */
fn test_std_math() {
  assert popcount_u64(0u64) == 0u32
  assert popcount_u64(1u64) == 1u32
  assert popcount_u64(0x5555555555555555u64) == 32u32
  assert popcount_u64(0xffffffffffffffffu64) == 64u32
  assert popcount_u32(0u32) == 0u32
  assert popcount_u32(0xffffffffu32) == 32u32
  assert popcount_u32(0x12345678u32) == 13u32

  assert leading_zeros_u64(0u64) == 64u32
  assert leading_zeros_u64(1u64) == 63u32
  assert leading_zeros_u64(0x8000000000000000u64) == 0u32
  assert trailing_zeros_u64(0u64) == 64u32
  assert trailing_zeros_u64(1u64) == 0u32
  assert trailing_zeros_u64(0x8000000000000000u64) == 63u32
  assert trailing_zeros_u64(48u64) == 4u32

  assert bswap_u16(0x1234u16) == 0x3412u16
  assert bswap_u32(0x12345678u32) == 0x78563412u32
  assert bswap_u64(0x0123456789abcdefu64) == 0xefcdab8967452301u64

  assert bit_reverse_u32(0x80000001u32) == 0x80000001u32
  assert bit_reverse_u32(0x12345678u32) == 0x1e6a2c48u32
  assert bit_reverse_u32(bit_reverse_u32(0xdeadbeefu32)) == 0xdeadbeefu32
  assert bit_reverse_u64(1u64) == 0x8000000000000000u64
  assert bit_reverse_u64(bit_reverse_u64(0x0123456789abcdefu64)) == 0x0123456789abcdefu64

  assert !is_power_of_two(0u64)
  assert is_power_of_two(1u64)
  assert is_power_of_two(2u64)
  assert !is_power_of_two(3u64)
  assert is_power_of_two(0x8000000000000000u64)
  assert !is_power_of_two(U64.max)

  assert next_power_of_two(0u64) == 1u64
  assert next_power_of_two(1u64) == 1u64
  assert next_power_of_two(2u64) == 2u64
  assert next_power_of_two(3u64) == 4u64
  assert next_power_of_two(5u64) == 8u64
  assert next_power_of_two(0x8000000000000000u64) == 0x8000000000000000u64
  assert next_power_of_two(0x8000000000000001u64) == 0u64
  assert next_power_of_two(U64.max) == 0u64

  assert prev_power_of_two(0u64) == 0u64
  assert prev_power_of_two(1u64) == 1u64
  assert prev_power_of_two(2u64) == 2u64
  assert prev_power_of_two(3u64) == 2u64
  assert prev_power_of_two(7u64) == 4u64
  assert prev_power_of_two(8u64) == 8u64
  assert prev_power_of_two(U64.max) == 0x8000000000000000u64

  assert ilog2_u64(0u64) == 0u32
  assert ilog2_u64(1u64) == 0u32
  assert ilog2_u64(2u64) == 1u32
  assert ilog2_u64(3u64) == 1u32
  assert ilog2_u64(4u64) == 2u32
  assert ilog2_u64(U64.max) == 63u32

  assert ilog10_u64(0u64) == 0u32
  assert ilog10_u64(1u64) == 0u32
  assert ilog10_u64(9u64) == 0u32
  assert ilog10_u64(10u64) == 1u32
  assert ilog10_u64(99u64) == 1u32
  assert ilog10_u64(100u64) == 2u32
  var p10: U64 = 10u64
  for k in 1u32..20u32 {
    assert ilog10_u64(p10 - 1u64) == k - 1u32
    assert ilog10_u64(p10) == k
    if k < 19u32 { p10 = p10 * 10u64 }
  }
  assert ilog10_u64(U64.max) == 19u32

  // Exact isqrt_u64 exhaustive small + huge boundary cases
  for n in 0u64..1025u64 {
    let r = isqrt_u64(n)
    assert r * r <= n
    assert (r + 1u64) * (r + 1u64) > n
  }
  assert isqrt_u64(U64.max) == 4294967295u64
  let big_sq = 4294967295u64 * 4294967295u64
  assert isqrt_u64(big_sq) == 4294967295u64
  assert isqrt_u64(big_sq - 1u64) == 4294967294u64
  assert isqrt_u64(1000000000000000000u64) == 1000000000u64
  assert isqrt_u64(999999999999999999u64) == 999999999u64

  assert gcd_u64(0u64, 0u64) == 0u64
  assert gcd_u64(0u64, 42u64) == 42u64
  assert gcd_u64(42u64, 0u64) == 42u64
  assert gcd_u64(48u64, 18u64) == 6u64
  assert gcd_u64(1071u64, 462u64) == 21u64
  assert gcd_u64(17u64, 19u64) == 1u64
  assert gcd_u64(1000000000000u64, 750000000000u64) == 250000000000u64

  assert lcm_u64(0u64, 5u64).unwrap_or(99u64) == 0u64
  assert lcm_u64(12u64, 18u64).unwrap_or(0u64) == 36u64
  assert lcm_u64(U64.max, 2u64).is_none()
  assert lcm_u64(10000000000u64, 10000000001u64).is_none()

  assert gcd_int(-48, 18) == 6
  assert gcd_int(-48, -18) == 6
  assert gcd_int(0, -7) == 7
  assert gcd_int(Int.min, 4) == 4

  assert clamp_int(-5, 0, 10) == 0
  assert clamp_int(5, 0, 10) == 5
  assert clamp_int(15, 0, 10) == 10
  assert clamp_u64(5u64, 10u64, 20u64) == 10u64
  assert clamp_usize(25usize, 10usize, 20usize) == 20usize

  assert midpoint_u64(0u64, 0u64) == 0u64
  assert midpoint_u64(3u64, 4u64) == 3u64
  assert midpoint_u64(U64.max, U64.max) == U64.max
  assert midpoint_u64(U64.max, U64.max - 2u64) == U64.max - 1u64

  assert midpoint_int(Int.max, Int.max) == Int.max
  assert midpoint_int(Int.min, Int.min) == Int.min
  assert midpoint_int(Int.min, Int.max) == -1
  assert midpoint_int(-10, 4) == -3
  assert midpoint_int(-3, -4) == -4

  assert sign_int(-100) == -1
  assert sign_int(0) == 0
  assert sign_int(100) == 1
  assert sign_int(Int.min) == -1
  assert sign_int(Int.max) == 1

  assert powi(2.0, 0i32) == 1.0
  assert powi(0.0, 0i32) == 1.0
  assert powi(2.0, 10i32) == 1024.0
  assert powi(2.0, -3i32) == 0.125
  assert powi(-3.0, 3i32) == -27.0
  assert powi(-3.0, 4i32) == 81.0
  assert powi(2.0, -2147483648i32) == 0.0
}

/* =========================================================================
   3. std.simd tests
   ========================================================================= */
fn test_std_simd() {
  // Horizontal reductions on existing vector types
  let f4 = F32x4.new(2.0f32, -5.0f32, 4.0f32, 3.0f32)
  assert f4.hmin() == -5.0f32
  assert f4.hmax() == 4.0f32
  assert f4.hprod() == -120.0f32

  let d2 = F64x2.new(3.5, -2.0)
  assert d2.hmin() == -2.0
  assert d2.hmax() == 3.5
  assert d2.hprod() == -7.0

  let i4 = I32x4.new(6i32, 3i32, 10i32, -2i32)
  assert i4.hmin() == -2i32
  assert i4.hmax() == 10i32
  assert i4.hprod() == -360i32
  let ib = I32x4.new(0b1110i32, 0b1010i32, 0b1111i32, 0b1011i32)
  assert ib.hand() == 0b1010i32
  assert ib.hor() == 0b1111i32
  assert ib.hxor() == (0b1110i32 ^ 0b1010i32 ^ 0b1111i32 ^ 0b1011i32)

  let u16v = U8x16.from_array([
    2u8, 3u8, 1u8, 1u8, 1u8, 1u8, 1u8, 1u8,
    5u8, 1u8, 1u8, 1u8, 1u8, 1u8, 1u8, 7u8
  ])
  assert u16v.hmin() == 1u8
  assert u16v.hmax() == 7u8
  assert u16v.hprod() == 210u32
  assert U8x16.splat(0x0fu8).hand() == 0x0fu8
  assert U8x16.splat(0x0fu8).hor() == 0x0fu8
  assert U8x16.splat(0x0fu8).hxor() == 0u8

  // New U32x4
  var u32_list: List[U32] = List.from([10u32, 20u32, 30u32, 40u32])
  let uv1 = U32x4.load(u32_list, 0usize)
  let uv2 = U32x4.new(1u32, 2u32, 3u32, 4u32)
  assert uv1.add(uv2).hsum() == 110u32
  assert uv1.sub(uv2).hmin() == 9u32
  assert uv1.mul(uv2).hmax() == 160u32
  assert uv1.dot(uv2) == 300u32
  assert uv1.min(U32x4.splat(25u32)).hmax() == 25u32
  assert uv1.max(U32x4.splat(25u32)).hmin() == 25u32
  uv1.add(uv2).store(inout u32_list, 0usize)
  assert u32_list[3usize] == 44u32

  // New I64x2
  var i64_list: List[I64] = List.from([-100, 250])
  let iv1 = I64x2.load(i64_list, 0usize)
  let iv2 = I64x2.new(3, 4)
  assert iv1.add(iv2).hsum() == 157
  assert iv1.sub(iv2).hmin() == -103
  assert iv1.mul(iv2).hsum() == 700
  assert iv1.dot(iv2) == 700
  assert iv1.hmax() == 250
  iv1.mul(iv2).store(inout i64_list, 0usize)
  assert i64_list[0usize] == -300 && i64_list[1usize] == 1000

  // New F32x8
  var f8_data: List[F32] = List.from([1.0f32, 2.0f32, 3.0f32, 4.0f32, 5.0f32, 6.0f32, 7.0f32, 8.0f32])
  let fv1 = F32x8.load(f8_data, 0usize)
  let fv2 = F32x8.splat(2.0f32)
  let fv3 = F32x8.splat(1.0f32)
  assert fv1.hsum() == 36.0f32
  assert fv1.hmin() == 1.0f32
  assert fv1.hmax() == 8.0f32
  assert fv1.dot(fv2) == 72.0f32
  let ffma = fv1.fma(fv2, fv3)
  assert ffma.hsum() == 80.0f32
  ffma.store(inout f8_data, 0usize)
  assert f8_data[0usize] == 3.0f32 && f8_data[7usize] == 17.0f32

  // Bulk F32 kernels
  let fa: List[F32] = List.from([-4.0f32, 2.0f32, -1.5f32, 9.0f32, 0.5f32])
  let fb: List[F32] = List.from([1.0f32, 5.0f32, -3.0f32, 2.0f32, 4.0f32])
  let fc: List[F32] = List.from([10.0f32, 10.0f32, 10.0f32, 10.0f32, 10.0f32])
  var fo: List[F32] = List.filled(5usize, 0.0f32)
  f32_min(inout fo, fa, fb)
  assert fo[0usize] == -4.0f32 && fo[1usize] == 2.0f32 && fo[2usize] == -3.0f32
  f32_max(inout fo, fa, fb)
  assert fo[0usize] == 1.0f32 && fo[1usize] == 5.0f32 && fo[3usize] == 9.0f32
  f32_clamp(inout fo, fa, 0.0f32, 5.0f32)
  assert fo[0usize] == 0.0f32 && fo[1usize] == 2.0f32 && fo[3usize] == 5.0f32
  f32_sub(inout fo, fa, fb)
  assert fo[0usize] == -5.0f32 && fo[3usize] == 7.0f32
  f32_abs(inout fo, fa)
  assert fo[0usize] == 4.0f32 && fo[2usize] == 1.5f32 && fo[3usize] == 9.0f32
  f32_fma(inout fo, fa, fb, fc)
  assert fo[0usize] == 6.0f32 && fo[1usize] == 20.0f32 && fo[3usize] == 28.0f32
  assert f32_reduce_min(fa).unwrap_or(0.0f32) == -4.0f32
  assert f32_reduce_max(fa).unwrap_or(0.0f32) == 9.0f32
  let empty_f32: List[F32] = List.empty()
  assert f32_reduce_min(empty_f32).is_none()

  // Bulk I32 kernels
  let ia: List[I32] = List.from([-10i32, 20i32, -30i32, 40i32, 50i32, -60i32, 70i32])
  let ib2: List[I32] = List.from([5i32, -5i32, 10i32, 10i32, -2i32, 3i32, 1i32])
  var io_l: List[I32] = List.filled(7usize, 0i32)
  assert i32_sum(ia) == 80
  assert i32_dot(ia, ib2) == (-50 - 100 - 300 + 400 - 100 - 180 + 70)
  i32_min(inout io_l, ia, ib2)
  assert io_l[0usize] == -10i32 && io_l[1usize] == -5i32
  i32_max(inout io_l, ia, ib2)
  assert io_l[0usize] == 5i32 && io_l[1usize] == 20i32
  i32_add(inout io_l, ia, ib2)
  assert io_l[0usize] == -5i32 && io_l[6usize] == 71i32
  assert i32_reduce_min(ia).unwrap_or(0i32) == -60i32
  assert i32_reduce_max(ia).unwrap_or(0i32) == 70i32

  // Bulk U8 kernels across boundary lengths (0, 1, 7, 8, 9, 31, 32, 33, 255, 256, 257, 600)
  for n in [0usize, 1usize, 7usize, 8usize, 9usize, 31usize, 32usize, 33usize, 255usize, 256usize, 257usize, 600usize] {
    var ba = Bytes.with_capacity(n)
    var bb = Bytes.with_capacity(n)
    var bo = Bytes.filled(n, 0u8)
    var expected_sad: U64 = 0u64
    var expected_pop: USize = 0usize
    for i in 0usize..n {
      let va = to_u8((i * 73usize + 17usize) & 255usize)
      let vb = to_u8((i * 197usize + 231usize) & 255usize)
      ba.push(va)
      bb.push(vb)
      expected_sad += to_u64(if va >= vb { va - vb } else { vb - va })
      expected_pop += to_usize(popcount_u32(to_u32(va)))
    }
    u8_xor(inout bo, ba, bb)
    for i in 0usize..n { assert bo[i] == (ba[i] ^ bb[i]) }
    u8_and(inout bo, ba, bb)
    for i in 0usize..n { assert bo[i] == (ba[i] & bb[i]) }
    u8_or(inout bo, ba, bb)
    for i in 0usize..n { assert bo[i] == (ba[i] | bb[i]) }
    u8_avg(inout bo, ba, bb)
    for i in 0usize..n {
      let exp = to_u8((to_u32(ba[i]) + to_u32(bb[i]) + 1u32) >> 1u32)
      assert bo[i] == exp
    }
    assert u8_sad(ba, bb) == expected_sad
    assert u8_popcount(ba) == expected_pop
  }
  // Max-diff SAD overflow boundary check (255 diff across 1024 bytes)
  let zeros = Bytes.filled(1024usize, 0u8)
  let ones = Bytes.filled(1024usize, 255u8)
  assert u8_sad(zeros, ones) == 1024u64 * 255u64
  assert u8_sad(ones, zeros) == 1024u64 * 255u64
  assert u8_popcount(ones) == 1024usize * 8usize
}

/* =========================================================================
   4. std.collections tests
   ========================================================================= */
fn test_std_collections() {
  // BitSet edge sizes & full algebra
  for nbits in [0usize, 1usize, 63usize, 64usize, 65usize, 130usize, 513usize, 8321usize] {
    var bs = BitSet.new(nbits)
    assert bs.len() == nbits
    assert bs.is_empty()
    assert !bs.any()
    assert bs.count_ones() == 0usize
    assert bs.count_zeros() == nbits
    assert bs.first_set_bit().is_none()
    if nbits == 0usize { assert bs.all() } else { assert !bs.all() }

    var all_bs = BitSet.with_ones(nbits)
    assert all_bs.all()
    assert all_bs.count_ones() == nbits
    assert all_bs.count_zeros() == 0usize
    if nbits > 0usize {
      assert all_bs.first_set_bit().unwrap_or(999usize) == 0usize
      assert all_bs.contains(nbits - 1usize)
      assert !all_bs.contains(nbits)
      assert all_bs.is_set(nbits - 1usize)
    }
    all_bs.clear_all()
    assert all_bs.is_empty()
    all_bs.set_all()
    assert all_bs.all()
    assert all_bs.count_ones() == nbits
    for start in [0usize, 1usize, 63usize, 64usize, nbits, USize.max] {
      for step in [1usize, 2usize, 7usize, 10usize, 63usize, 64usize, 65usize, 128usize, 192usize, USize.max] {
        var marked = all_bs
        marked.clear_stride(start, step)
        marked.clear_stride(start, step)
        var iter = marked.set_bits()
        marked.clear_all()
        for i in 0usize..nbits {
          if i < start || (i - start) % step != 0usize {
            assert iter.next().unwrap_or(USize.max) == i
          }
        }
        assert iter.next().is_none() && iter.next().is_none()
        assert all_bs.all() && marked.is_empty()
      }
    }
  }

  var b1 = BitSet.new(200usize)
  b1.set(0usize)
  b1.set(63usize)
  b1.set(64usize)
  b1.set(199usize)
  b1.set(200usize) // out-of-bounds ignored safely
  assert b1.count_ones() == 4usize
  assert b1.contains(0usize) && b1.contains(63usize) && b1.contains(64usize) && b1.contains(199usize)
  assert !b1.contains(1usize) && !b1.contains(200usize)
  // next_set_bit traversal
  var found: List[USize] = List.empty()
  var cur = b1.first_set_bit()
  while cur.is_some() {
    let idx = cur.unwrap_or(0usize)
    found.push(idx)
    cur = b1.next_set_bit(idx + 1usize)
  }
  assert found.len() == 4usize
  assert found[0usize] == 0usize && found[1usize] == 63usize && found[2usize] == 64usize && found[3usize] == 199usize
  var visited = 0usize
  for index in b1.set_bits() {
    assert index == found[visited]
    visited += 1usize
  }
  assert visited == found.len()

  var words = b1.to_words()
  assert #words == 4usize && words[0] == 0x8000000000000001u64
  assert words[1] == 1u64 && words[2] == 0u64 && words[3] == 128u64
  words[1] = 0u64
  assert b1.contains(64usize)
  var striped = BitSet.with_ones(8193usize)
  let snapshot = striped.to_words()
  striped.clear_stride(61usize, 6usize)
  striped.clear_stride(63usize, 10usize)
  assert snapshot[0] == U64.max && snapshot[128] == 1u64
  for i in 8193usize {
    let strike = (i >= 61usize && (i - 61usize) % 6usize == 0usize) ||
                 (i >= 63usize && (i - 63usize) % 10usize == 0usize)
    assert striped.contains(i) != strike
  }

  b1.toggle(64usize)
  assert !b1.contains(64usize)
  b1.toggle(64usize)
  assert b1.contains(64usize)
  b1.clear(63usize)
  assert b1.count_ones() == 3usize

  var b2 = BitSet.new(200usize)
  b2.set(64usize)
  b2.set(128usize)
  let b1_snap = b1
  assert !b1.is_subset(b2)

  var bu = b1
  bu.union_with(b2)
  assert bu.count_ones() == 4usize
  assert b1.is_subset(bu) && b2.is_subset(bu)
  assert b1.equals(b1_snap) // CoW isolation

  var bi = b1
  bi.intersect_with(b2)
  assert bi.count_ones() == 1usize && bi.contains(64usize)

  var bd = b1
  bd.diff_with(b2)
  assert bd.count_ones() == 2usize && bd.contains(0usize) && bd.contains(199usize)

  var bx = b1
  bx.xor_with(b2)
  assert bx.count_ones() == 3usize && !bx.contains(64usize) && bx.contains(128usize)

  // BinaryHeap.from_list (Floyd O(N) heapify)
  var raw_h: List[Int] = List.from([42, -5, 19, 100, 0, -99, 19, 7])
  var min_h = BinaryHeap.from_list(raw_h, true)
  var prev_h = -1000
  while !min_h.is_empty() {
    let v = min_h.pop().unwrap_or(0)
    assert v >= prev_h
    prev_h = v
  }
  var max_h = BinaryHeap.from_list(raw_h, false)
  assert max_h.pop().unwrap_or(0) == 100

  // sort_stable: edge sizes + strict stability check!
  for n in [0usize, 1usize, 2usize, 15usize, 32usize, 33usize, 100usize, 400usize] {
    var ps: List[StablePair] = List.with_capacity(n)
    var seed = 1337 + to_int(n)
    for i in 0usize..n {
      seed = (seed * 48271) % 2147483647
      ps.push(StablePair(key: seed % 11, seq: to_int(i)))
    }
    sort_stable(inout ps, cmp_stable_pair)
    assert ps.len() == n
    for i in 1usize..n {
      assert ps[i - 1usize].key <= ps[i].key
      if ps[i - 1usize].key == ps[i].key {
        assert ps[i - 1usize].seq < ps[i].seq
      }
    }
  }
  // Already sorted and strictly reversed stability
  var rev_p: List[StablePair] = List.empty()
  for i in 0usize..80usize {
    rev_p.push(StablePair(key: 100 - to_int(i / 2usize), seq: to_int(i)))
  }
  sort_stable(inout rev_p, cmp_stable_pair)
  for i in 1usize..80usize {
    assert rev_p[i - 1usize].key <= rev_p[i].key
    if rev_p[i - 1usize].key == rev_p[i].key {
      assert rev_p[i - 1usize].seq < rev_p[i].seq
    }
  }

  // sort_strings: edge cases, long common prefixes, empty strings, CoW isolation
  var s_empty: List[String] = List.empty()
  sort_strings(inout s_empty)
  assert s_empty.len() == 0usize

  var s_one: List[String] = List.from(["only"])
  sort_strings(inout s_one)
  assert s_one[0usize] == "only"

  var ss: List[String] = List.empty()
  ss.push("")
  ss.push("zebra")
  ss.push("apple")
  ss.push("")
  ss.push("app")
  ss.push("application")
  // Long common prefix (> 128 bytes)
  let long_pfx = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  var seed = 42
  for i in 0usize..200usize {
    seed = (seed * 48271) % 2147483647
    let k = seed % 50
    if i % 3usize == 0usize {
      ss.push("{long_pfx}_{k}_{i}")
    } else {
      ss.push("word_{k}_{seed}")
    }
  }
  let ss_snap = ss
  sort_strings(inout ss)
  assert ss.len() == ss_snap.len()
  assert ss[0usize] == "" && ss[1usize] == ""
  for i in 1usize..ss.len() {
    assert !(ss[i] < ss[i - 1usize])
  }
  assert ss_snap[1usize] == "zebra" // CoW snapshot preserved!

  // LruCache / StringLruCache
  var zc: LruCache[String, Int] = LruCache.new(0usize)
  assert zc.put("a", 1).is_none()
  assert zc.len() == 0usize && zc.get("a").is_none()

  var c1: StringLruCache[Int] = LruCache.new(1usize)
  assert c1.put("a", 10).is_none()
  assert c1.get("a").unwrap_or(0) == 10
  assert c1.put("b", 20).is_none()
  assert c1.get("a").is_none()
  assert c1.get("b").unwrap_or(0) == 20
  assert c1.len() == 1usize

  var lru: StringLruCache[Int] = LruCache.new(3usize)
  let _ = lru.put("k1", 1)
  let _ = lru.put("k2", 2)
  let _ = lru.put("k3", 3)
  assert lru.len() == 3usize
  // peek does NOT promote k1
  assert lru.peek("k1").unwrap_or(0) == 1
  // get DOES promote k1 -> order MRU..LRU is k1, k3, k2
  assert lru.get("k1").unwrap_or(0) == 1
  // inserting k4 evicts k2 (LRU)!
  let _ = lru.put("k4", 4)
  assert !lru.contains_key("k2")
  assert lru.contains_key("k1") && lru.contains_key("k3") && lru.contains_key("k4")
  // update existing key returns old value
  assert lru.put("k3", 33).unwrap_or(0) == 3
  assert lru.get("k3").unwrap_or(0) == 33
  // pop_lru pops k1 (since k4 then k3 were touched)
  let popped = lru.pop_lru()
  assert popped.is_some()
  let (pk, pv) = popped.unwrap_or(("", 0))
  assert pk == "k1" && pv == 1
  assert lru.remove("k4").unwrap_or(0) == 4
  assert lru.len() == 1usize
  lru.clear()
  assert lru.is_empty()

  // Generic Int keys
  var ilru: LruCache[Int, String] = LruCache.new(4usize)
  for i in 0..20 { let _ = ilru.put(i, "v{i}") }
  assert ilru.len() == 4usize
  assert ilru.get(16).unwrap_or("") == "v16"
  assert ilru.get(15).is_none()

  // BloomFilter: zero false negatives, low FP rate, accurate cardinality, zero-alloc queries
  var bf = BloomFilter.new(16384usize, 7u32)
  assert bf.bit_count() == 16384usize && bf.num_hashes() == 7u32
  for i in 0..500 {
    let s = "bloom-item-{i}"
    bf.insert_str(s)
    // Duplicate insert shouldn't inflate distinct estimate
    if i % 2 == 0 { bf.insert_str(s) }
  }
  let b_probe = b"raw-bytes-key"
  bf.insert_bytes(b_probe)
  assert bf.contains_bytes(b_probe)
  let a0 = heap_alloc_count()
  for _ in 0..500 {
    assert bf.contains_bytes(b_probe)
  }
  let a1 = heap_alloc_count()
  assert a1 == a0 // zero allocations during queries!

  for i in 0..500 {
    let s = "bloom-item-{i}"
    assert bf.contains_str(s) // 0% false negatives!
  }
  var fps = 0
  for i in 500..1500 {
    let s = "unseen-key-{i}"
    if bf.contains_str(s) { fps += 1 }
  }
  assert fps < 25 // Expected FP rate ~0.1%, <2.5% strict bound
  let est = bf.estimated_count()
  assert est >= 420u64 && est <= 580u64
  bf.clear()
  assert bf.count_ones() == 0usize && bf.estimated_count() == 0u64
}

/* =========================================================================
   5. std.compress tests (CRC32/CRC32C/Adler32/xxHash32 + LZ4 Block & Frame)
   ========================================================================= */
fn make_lz4_payload(kind: Int, n: USize) -> Bytes {
  var out = Bytes.with_capacity(n)
  var seed = 0x12345678u32
  for i in 0usize..n {
    let b: U8 = if kind == 0 {
      65u8 // RLE offset=1
    } else if kind == 1 {
      to_u8(65usize + (i % 3usize)) // offset=3 overlap
    } else if kind == 2 {
      to_u8(65usize + (i % 7usize)) // offset=7 overlap
    } else if kind == 3 {
      to_u8(32usize + ((i * 13usize) % 90usize)) // offset=90 (>= 8)
    } else {
      seed = wrapping_add(wrapping_mul(seed, 1664525u32), 1013904223u32)
      to_u8((seed >> 24u32) & 255u32) // incompressible pseudo-random
    }
    out.push(b)
  }
  out
}

fn lz4_block_must_fail(ref bad: Bytes, max_out: USize) {
  match lz4_decompress_block(bad, max_out) {
    .ok(_) { panic("expected lz4_decompress_block failure") }
    .err(_) {}
  }
}

fn lz4_frame_must_fail(ref bad: Bytes, max_out: USize) {
  match lz4_decompress_frame(bad, max_out) {
    .ok(_) { panic("expected lz4_decompress_frame failure") }
    .err(_) {}
  }
}

fn test_std_compress() {
  // Standard RFC / IEEE / Castagnoli / xxHash32 test vectors
  let v123 = b"123456789"
  assert crc32(v123) == 0xCBF43926u32
  assert crc32c(v123) == 0xE3069283u32
  assert adler32(v123) == 0x091E01DEu32
  assert adler32(b"Wikipedia") == 0x11E60398u32
  assert xxh32(Bytes.empty(), 0u32) == 0x02CC5D05u32
  assert xxh32(v123, 0u32) == 0x937BAD67u32

  // Also verify slicing-by-8 path and xxh32 stripe path on >= 64 byte messages (1000 'a' bytes)
  let a1000 = Bytes.filled(1000usize, 97u8)
  assert crc32(a1000) == 0x9A38DA03u32
  assert crc32c(a1000) == 0x9F19EF6Au32
  assert xxh32(a1000, 0u32) == 0x37E82B86u32

  // LZ4 Block round-trips across every short length 0..20 and all payload patterns
  for n in 0usize..21usize {
    let raw = make_lz4_payload(3, n)
    let comp = lz4_compress_block(raw)
    let dec = lz4_decompress_block(comp, n + 64usize) else panic("short block dec")
    assert eq_bytes(raw, dec)
  }
  for kind in 0..5 {
    for n in [64usize, 500usize, 4096usize, 70000usize] {
      let raw = make_lz4_payload(kind, n)
      let comp = lz4_compress_block(raw)
      if kind < 4 && n >= 500usize {
        assert comp.len() < raw.len() / 2usize
      }
      let dec = lz4_decompress_block(comp, n) else panic("block dec")
      assert eq_bytes(raw, dec)
      // Strict max_output cap (1 byte too small MUST fail!)
      lz4_block_must_fail(comp, n - 1usize)
    }
  }

  // LZ4 Block corruption rejection
  // 1. Truncated literal length (0xF0 with no extension byte)
  var b_trunc_ll = Bytes.from([0xf0u8])
  lz4_block_must_fail(b_trunc_ll, 1024usize)
  // 2. Truncated literals (claims 5 literals, only 2 present)
  var b_trunc_lit = Bytes.from([0x50u8, 65u8, 66u8])
  lz4_block_must_fail(b_trunc_lit, 1024usize)
  // 3. Truncated match at end of block (low nibble != 0 when ip == slen)
  var b_trunc_m = Bytes.from([0x11u8, 65u8])
  lz4_block_must_fail(b_trunc_m, 1024usize)
  // 4. Offset == 0 (illegal)
  var b_zero_off = Bytes.from([0x10u8, 65u8, 0u8, 0u8, 0x10u8, 66u8])
  lz4_block_must_fail(b_zero_off, 1024usize)
  // 5. Offset > output length
  var b_oob_off = Bytes.from([0x10u8, 65u8, 2u8, 0u8, 0x10u8, 66u8])
  lz4_block_must_fail(b_oob_off, 1024usize)
  // 6. Block ending immediately after match (missing trailing literal sequence)
  var b_no_trail = Bytes.from([0x10u8, 65u8, 1u8, 0u8])
  lz4_block_must_fail(b_no_trail, 1024usize)

  // LZ4 Frame round-trips (empty, short, repetitive, incompressible, large)
  let empty_f = lz4_compress_frame(Bytes.empty())
  let empty_dec = lz4_decompress_frame(empty_f, 1024usize) else panic("empty frame dec")
  assert empty_dec.len() == 0usize

  for kind in 0..5 {
    for n in [1usize, 13usize, 256usize, 8192usize] {
      let raw = make_lz4_payload(kind, n)
      let frame = lz4_compress_frame(raw)
      assert frame[0usize] == 0x04u8 && frame[1usize] == 0x22u8 && frame[2usize] == 0x4du8 && frame[3usize] == 0x18u8
      let dec = lz4_decompress_frame(frame, n) else panic("frame dec")
      assert eq_bytes(raw, dec)
      lz4_frame_must_fail(frame, n - 1usize)
    }
  }

  // Concatenated LZ4 frames + skippable frame
  let f_a = lz4_compress_frame(b"hello ")
  let f_b = lz4_compress_frame(b"lz4 world!")
  var concat = Bytes.empty()
  // Prepend a valid skippable frame (magic 0x184D2A50, size 3, payload "XYZ")
  concat.push(0x50u8); concat.push(0x2au8); concat.push(0x4du8); concat.push(0x18u8)
  concat.push(3u8); concat.push(0u8); concat.push(0u8); concat.push(0u8)
  concat.push(88u8); concat.push(89u8); concat.push(90u8)
  concat.extend(f_a)
  concat.extend(f_b)
  let dec_concat = lz4_decompress_frame(concat, 1024usize) else panic("concat frame")
  assert eq_bytes(dec_concat, b"hello lz4 world!")

  // Frame corruption checks: bad magic, bad header checksum, bad content checksum
  var bad_magic = f_a
  bad_magic[0usize] = 0x05u8
  lz4_frame_must_fail(bad_magic, 1024usize)

  var bad_hc = f_a
  bad_hc[14usize] = bad_hc[14usize] ^ 1u8
  lz4_frame_must_fail(bad_hc, 1024usize)

  var bad_cc = f_a
  let last_idx = bad_cc.len() - 1usize
  bad_cc[last_idx] = bad_cc[last_idx] ^ 1u8
  lz4_frame_must_fail(bad_cc, 1024usize)
}

/* =========================================================================
   6. std.path tests
   ========================================================================= */
fn test_std_path() {
  assert file_stem("") == ""
  assert file_stem("/") == ""
  assert file_stem("foo.txt") == "foo"
  assert file_stem("/a/b/foo.tar.gz") == "foo.tar"
  assert file_stem("/a/b/.bashrc") == ".bashrc"
  assert file_stem("/a/b/.foo.txt") == ".foo"
  assert file_stem("foo.") == "foo."
  assert file_stem("/a/b/file/") == "file"

  assert parent("").is_none()
  assert parent("/").is_none()
  assert parent("///").is_none()
  assert parent("foo").is_none()
  assert parent("/foo").unwrap_or("") == "/"
  assert parent("/a/b/c").unwrap_or("") == "/a/b"
  assert parent("/a/b/c/").unwrap_or("") == "/a/b"
  assert parent("a/b").unwrap_or("") == "a"

  let c0 = components("")
  assert c0.len() == 0usize
  let c1 = components("/")
  assert c1.len() == 1usize && c1[0usize] == "/"
  let c2 = components("/a//b/./c/")
  assert c2.len() == 4usize && c2[0usize] == "/" && c2[1usize] == "a" && c2[2usize] == "b" && c2[3usize] == "c"
  let c3 = components("a/./b/../c")
  assert c3.len() == 4usize && c3[0usize] == "a" && c3[1usize] == "b" && c3[2usize] == ".." && c3[3usize] == "c"
  let c4 = components(".")
  assert c4.len() == 1usize && c4[0usize] == "."

  assert relative_to("/a/b/c", "/a/b").unwrap_or("") == "c"
  assert relative_to("/a/b/c", "/a/d").unwrap_or("") == "../b/c"
  assert relative_to("/a/b", "/a/b").unwrap_or("") == "."
  assert relative_to("/", "/a/b").unwrap_or("") == "../.."
  assert relative_to("/a/b", "/").unwrap_or("") == "a/b"
  assert relative_to("a/b/c", "a/d/e").unwrap_or("") == "../../b/c"
  assert relative_to("../a/b", "../a").unwrap_or("") == "b"
  assert relative_to("/a/b", "a/b").is_none()
  assert relative_to("a/b", "../c").is_none()
  assert relative_to("", "/a").is_none()

  // glob_match
  assert glob_match("", "")
  assert !glob_match("", "a")
  assert glob_match("*.swt", "main.swt")
  assert !glob_match("*.swt", "src/main.swt")
  assert glob_match("src/*.swt", "src/main.swt")
  assert !glob_match("src/*.swt", "src/a/main.swt")
  assert glob_match("src/**/*.swt", "src/main.swt")
  assert glob_match("src/**/*.swt", "src/a/main.swt")
  assert glob_match("src/**/*.swt", "src/a/b/c/main.swt")
  assert !glob_match("src/**/main.swt", "src/xmain.swt")
  assert glob_match("**/main.swt", "main.swt")
  assert glob_match("**/main.swt", "a/b/main.swt")
  assert !glob_match("**/main.swt", "xmain.swt")
  assert glob_match("a/**", "a/b/c")
  assert !glob_match("a/**", "a")
  assert glob_match("file?.txt", "file1.txt")
  assert !glob_match("file?.txt", "file/.txt")
  assert glob_match("file[0-9].txt", "file5.txt")
  assert !glob_match("file[0-9].txt", "filea.txt")
  assert glob_match("file[!0-9].txt", "filea.txt")
  assert !glob_match("file[!0-9].txt", "file5.txt")
  assert !glob_match("file[!0-9].txt", "file/.txt")
  assert glob_match("[]a]", "]")
  assert glob_match("[abc", "[abc")

  // ReDoS resistance: catastrophic backtracking patterns MUST finish in O(N*M)
  var long_a = Bytes.filled(200usize, 97u8)
  let s_a = String.from_bytes(long_a)
  assert !glob_match("a*a*a*a*a*a*a*a*a*a*a*a*a*b", s_a)
  var long_dirs = Builder.with_capacity(256usize)
  for _ in 0..80 { long_dirs.push_str("/a") }
  assert !glob_match("**/**/**/**/**/**/b", long_dirs.as_string())
}

/* =========================================================================
   7. std.strings tests
   ========================================================================= */
fn test_std_strings() {
  let sp1 = split_once("key=val=extra", "=")
  assert sp1.is_some()
  let (k1, v1) = sp1.unwrap_or(("", ""))
  assert k1 == "key" && v1 == "val=extra"
  assert split_once("no-delim", "=").is_none()

  let rsp1 = rsplit_once("a/b/c.swt", "/")
  assert rsp1.is_some()
  let (rk, rv) = rsp1.unwrap_or(("", ""))
  assert rk == "a/b" && rv == "c.swt"
  assert rsplit_once("plain", "/").is_none()

  assert count_substr("banana", "an") == 2usize
  assert count_substr("aaaa", "aa") == 2usize
  assert count_substr("aaa", "aa") == 1usize
  assert count_substr("hello world", "l") == 3usize
  assert count_substr("hello", "") == 0usize
  assert count_substr("", "a") == 0usize

  assert trim_ascii("  \t\r\nhello world\x0b\x0c  ") == "hello world"
  assert trim_ascii("   \t\n  ") == ""
  assert trim_ascii("") == ""
  let clean = "already-clean"
  let a0 = heap_alloc_count()
  let t = trim_ascii(clean)
  let a1 = heap_alloc_count()
  assert t == clean && a1 == a0

  // Builder append_int / append_u64 / append_hex_u64 / append_json_quoted (zero allocs!)
  var b = Builder.with_capacity(512usize)
  let ba0 = heap_alloc_count()
  b.push_str("i=")
  b.append_int(0)
  b.push_str(",")
  b.append_int(-42)
  b.push_str(",")
  b.append_int(Int.min)
  b.push_str(" u=")
  b.append_u64(0u64)
  b.push_str(",")
  b.append_u64(U64.max)
  b.push_str(" h=")
  b.append_hex_u64(0u64)
  b.push_str(",")
  b.append_hex_u64(0xdeadbeefu64)
  b.push_str(",")
  b.append_hex_u64(U64.max)
  b.push_str(" j=")
  b.append_json_quoted("hi \"world\"\n\\ok")
  let ba1 = heap_alloc_count()
  assert ba1 == ba0 // ZERO allocations inside Builder.append_*!
  let res = b.as_string()
  assert res == "i=0,-42,-9223372036854775808 u=0,18446744073709551615 h=0,deadbeef,ffffffffffffffff j=\"hi \\\"world\\\"\\n\\\\ok\""
}

fn main() io {
  test_std_mem()
  test_std_math()
  test_std_simd()
  test_std_collections()
  test_std_compress()
  test_std_path()
  test_std_strings()
  assert heap_live_count() == 0
  println("WAVE3_ALL_OK")
}
'''


LZ4_INTEROP_SRC = r'''@forbid(unsafe)
module lz4_interop
use std.env (args)
use std.fs (read_bounded, write_string)
use std.compress (lz4_compress_frame, lz4_decompress_frame)
use std.io (println)

fn main() io fails String {
  let av = args()
  let mode = av[1usize]
  let in_path = av[2usize]
  let out_path = av[3usize]
  let raw_s = read_bounded(in_path, 33554432usize) else { fail "read failed" }
  var data = Bytes.with_capacity(raw_s.len())
  data.extend(raw_s)
  if mode == "enc" {
    let comp = lz4_compress_frame(data)
    write_string(out_path, String.from_bytes(comp)) else { fail "write failed" }
  } else {
    let dec = lz4_decompress_frame(data, 33554432usize)?
    write_string(out_path, String.from_bytes(dec)) else { fail "write failed" }
  }
  println("OK")
}
'''


BENCH_SRC = r'''@forbid(unsafe)
module wave3_bench
use std.io (println)
use std.time (monotonic_ns)
use std.rt (to_u8, to_u32, to_u64, to_usize, to_f64, wrapping_add, wrapping_mul)
use std.compress (crc32, crc32c, adler32, lz4_compress_block, lz4_decompress_block, lz4_compress_frame, lz4_decompress_frame)
use std.simd (u8_popcount, u8_sad)
use std.collections (BitSet, sort_strings, sort_unstable)

fn main() io {
  // 1. 4 MiB compressible structured text payload for LZ4 & Checksums
  let sz: USize = 4194304usize
  var text_buf = Bytes.with_capacity(sz)
  let tmpl = b"2026-12-24T00:00:00Z INFO sweat.runtime request_id=00001234 path=/api/v1/metrics status=200 latency_us=42 bytes=1024\n"
  let tlen = tmpl.len()
  for i in 0usize..sz {
    var b = tmpl[i % tlen]
    if (i % tlen) == 54usize { b = to_u8(48usize + ((i / tlen) % 10usize)) }
    text_buf.push(b)
  }

  var rand_buf = Bytes.with_capacity(sz)
  var rng = 0x9e3779b9u32
  for _ in 0usize..sz {
    rng = wrapping_add(wrapping_mul(rng, 1664525u32), 1013904223u32)
    rand_buf.push(to_u8(rng >> 24u32))
  }

  // Warmup + LZ4 Block compress/decompress (structured text)
  let c_blk = lz4_compress_block(text_buf)
  let _ = lz4_decompress_block(c_blk, sz) else Bytes.empty()
  let iters_lz4 = 10usize
  let t0 = monotonic_ns()
  var c_len = 0usize
  for _ in 0usize..iters_lz4 {
    let cb = lz4_compress_block(text_buf)
    c_len = cb.len()
  }
  let t1 = monotonic_ns()
  var d_len = 0usize
  for _ in 0usize..iters_lz4 {
    let db = lz4_decompress_block(c_blk, sz) else Bytes.empty()
    d_len = db.len()
  }
  let t2 = monotonic_ns()
  let lz4_c_mbps = (to_u64(sz * iters_lz4) * 1000u64) / (t1 - t0)
  let lz4_d_mbps = (to_u64(sz * iters_lz4) * 1000u64) / (t2 - t1)
  println("BENCH lz4_block_compress(4MiB text, ratio={c_len}/{sz}): {lz4_c_mbps} MB/s")
  println("BENCH lz4_block_decompress(4MiB text, out={d_len}): {lz4_d_mbps} MB/s")

  // LZ4 Frame compress/decompress
  let c_frm = lz4_compress_frame(text_buf)
  let t3 = monotonic_ns()
  for _ in 0usize..iters_lz4 {
    let cf = lz4_compress_frame(text_buf)
    c_len = cf.len()
  }
  let t4 = monotonic_ns()
  for _ in 0usize..iters_lz4 {
    let df = lz4_decompress_frame(c_frm, sz) else Bytes.empty()
    d_len = df.len()
  }
  let t5 = monotonic_ns()
  let f_c_mbps = (to_u64(sz * iters_lz4) * 1000u64) / (t4 - t3)
  let f_d_mbps = (to_u64(sz * iters_lz4) * 1000u64) / (t5 - t4)
  println("BENCH lz4_frame_compress(4MiB text, out={c_len}): {f_c_mbps} MB/s")
  println("BENCH lz4_frame_decompress(4MiB text, out={d_len}): {f_d_mbps} MB/s")

  // LZ4 Block incompressible random data
  let t6 = monotonic_ns()
  for _ in 0usize..iters_lz4 {
    let cr = lz4_compress_block(rand_buf)
    c_len = cr.len()
  }
  let t7 = monotonic_ns()
  let r_c_mbps = (to_u64(sz * iters_lz4) * 1000u64) / (t7 - t6)
  println("BENCH lz4_block_compress(4MiB random, out={c_len}): {r_c_mbps} MB/s")

  // Checksums: CRC32, CRC32C, Adler-32
  let iters_ck = 20usize
  let _ = crc32(text_buf)
  let tc0 = monotonic_ns()
  var ck_sink: U32 = 0u32
  for _ in 0usize..iters_ck { ck_sink = ck_sink ^ crc32(text_buf) }
  let tc1 = monotonic_ns()
  for _ in 0usize..iters_ck { ck_sink = ck_sink ^ crc32c(text_buf) }
  let tc2 = monotonic_ns()
  for _ in 0usize..iters_ck { ck_sink = ck_sink ^ adler32(text_buf) }
  let tc3 = monotonic_ns()
  let crc32_mbps = (to_u64(sz * iters_ck) * 1000u64) / (tc1 - tc0)
  let crc32c_mbps = (to_u64(sz * iters_ck) * 1000u64) / (tc2 - tc1)
  let adler_mbps = (to_u64(sz * iters_ck) * 1000u64) / (tc3 - tc2)
  println("BENCH crc32(4MiB): {crc32_mbps} MB/s (sink={ck_sink})")
  println("BENCH crc32c(4MiB): {crc32c_mbps} MB/s")
  println("BENCH adler32(4MiB): {adler_mbps} MB/s")

  // SIMD u8_popcount & u8_sad
  let iters_simd = 40usize
  let ts0 = monotonic_ns()
  var pop_sink: USize = 0usize
  for _ in 0usize..iters_simd { pop_sink += u8_popcount(rand_buf) }
  let ts1 = monotonic_ns()
  var sad_sink: U64 = 0u64
  for _ in 0usize..iters_simd { sad_sink += u8_sad(text_buf, rand_buf) }
  let ts2 = monotonic_ns()
  let pop_mbps = (to_u64(sz * iters_simd) * 1000u64) / (ts1 - ts0)
  let sad_mbps = (to_u64(sz * iters_simd) * 1000u64) / (ts2 - ts1)
  println("BENCH u8_popcount(4MiB): {pop_mbps} MB/s (sink={pop_sink})")
  println("BENCH u8_sad(4MiB): {sad_mbps} MB/s (sink={sad_sink})")

  // BitSet ops (1M bits)
  var bs1 = BitSet.new(1048576usize)
  var bs2 = BitSet.new(1048576usize)
  for i in 0usize..1048576usize by 3usize { bs1.set(i) }
  for i in 0usize..1048576usize by 5usize { bs2.set(i) }
  let tb0 = monotonic_ns()
  var ones_sink: USize = 0usize
  for _ in 0usize..200usize {
    bs1.union_with(bs2)
    ones_sink += bs1.count_ones()
  }
  let tb1 = monotonic_ns()
  let bs_us = (tb1 - tb0) / 1000u64
  println("BENCH BitSet(1M bits x 200 union+popcnt): {bs_us} us (sink={ones_sink})")

  // sort_strings vs sort_unstable (50,000 strings)
  let nstr: USize = 50000usize
  var base_strs: List[String] = List.with_capacity(nstr)
  var s_rng = 71
  for i in 0usize..nstr {
    s_rng = (s_rng * 48271) % 2147483647
    let k1 = s_rng % 1000
    let k2 = (s_rng / 1000) % 1000
    base_strs.push("pkg/service_{k1}/handler_{k2}/item_{i}")
  }
  var s_msd = base_strs
  var s_std = base_strs
  let tss0 = monotonic_ns()
  sort_strings(inout s_msd)
  let tss1 = monotonic_ns()
  sort_unstable(inout s_std)
  let tss2 = monotonic_ns()
  assert s_msd[0usize] == s_std[0usize] && s_msd[nstr - 1usize] == s_std[nstr - 1usize]
  let msd_us = (tss1 - tss0) / 1000u64
  let std_us = (tss2 - tss1) / 1000u64
  println("BENCH sort_strings(50k): {msd_us} us vs sort_unstable(50k): {std_us} us")
}
'''


def test_lz4_cli_interop(compiler: Path, td: Path):
    if not LZ4_CLI:
        print("  [SKIP] system `lz4` CLI not found")
        return
    src = td / "lz4_interop.swt"
    src.write_text(LZ4_INTEROP_SRC)
    exe = td / "lz4_interop"
    subprocess.run(
        [str(compiler), "build", "--no-cache", "--release", "-o", str(exe), str(src)],
        check=True,
    )
    payloads = [
        ("empty", b""),
        ("tiny", b"abc"),
        ("text", b"The quick brown fox jumps over the lazy dog. " * 2000),
        ("binary_random", os.urandom(150000)),
        ("multiblock_200k", (b"Sweat zero-libc LZ4 frame interop test line!\n" * 5000)),
    ]
    for name, data in payloads:
        in_f = td / f"in_{name}.bin"
        sw_lz4 = td / f"sw_{name}.lz4"
        cli_dec = td / f"cli_dec_{name}.bin"
        in_f.write_bytes(data)

        # 1. Sweat compress -> official `lz4 -d` decompress
        subprocess.run([str(exe), "enc", str(in_f), str(sw_lz4)], check=True, capture_output=True)
        subprocess.run([LZ4_CLI, "-f", "-d", str(sw_lz4), str(cli_dec)], check=True, capture_output=True)
        assert cli_dec.read_bytes() == data, f"Sweat->lz4 mismatch on {name}"

        # 2. Official `lz4` compress (various block sizes, dependent blocks, block checksums, no frame crc) -> Sweat decompress
        for flags_name, flags in [
            ("default", []),
            ("B4_64k_indep", ["-B4"]),
            ("B4_64k_dep_BD", ["-B4", "-BD"]),
            ("B5_256k_BX", ["-B5", "-BX"]),
            ("no_frame_crc", ["--no-frame-crc"]),
        ]:
            cli_lz4 = td / f"cli_{name}_{flags_name}.lz4"
            sw_dec = td / f"sw_dec_{name}_{flags_name}.bin"
            subprocess.run([LZ4_CLI, "-f", *flags, str(in_f), str(cli_lz4)], check=True, capture_output=True)
            subprocess.run([str(exe), "dec", str(cli_lz4), str(sw_dec)], check=True, capture_output=True)
            assert sw_dec.read_bytes() == data, f"lz4({flags_name})->Sweat mismatch on {name}"
    print("[PASS] Official /usr/bin/lz4 CLI bidirectional interoperability (all modes: default, -B4, -BD dependent, -B5 -BX block checksum, --no-frame-crc)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(DEFAULT_SWEAT))
    ap.add_argument("--bench", action="store_true", help="Run micro-benchmarks")
    ap.add_argument("--no-simd-bench", action="store_true", help="Also benchmark --no-simd software CRC32/CRC32C")
    args = ap.parse_args()
    compiler = Path(args.compiler)
    assert compiler.exists(), f"compiler not found: {compiler}"

    with tempfile.TemporaryDirectory() as td_str:
        td = Path(td_str)
        src = td / "test_wave3.swt"
        src.write_text(TEST_SRC)

        targets = [
            ("x86_64-linux", ["--release"]),
            ("x86_64-linux", ["--no-opt"]),
            ("x86_64-linux", ["--release", "--no-simd"]),
        ]
        if QEMU and Path(QEMU).exists():
            targets.append(("aarch64-linux", ["--release"]))
            targets.append(("aarch64-linux", ["--no-opt"]))
        if NODE and Path(NODE).exists():
            targets.append(("wasm32", ["--release"]))
            targets.append(("wasm32", ["--no-opt"]))

        for target, extra in targets:
            tag = "_".join(f.strip("-") for f in extra)
            out = td / f"wave3_{target}_{tag}"
            if target == "wasm32":
                out = out.with_suffix(".wasm")
            cmd = [str(compiler), "build", "--no-cache", *extra, "--target", target, "-o", str(out), str(src)]
            res_b = subprocess.run(cmd, capture_output=True, text=True)
            assert res_b.returncode == 0, f"Build failed ({target} {extra}):\n{res_b.stdout}\n{res_b.stderr}"
            if target == "wasm32":
                res = run_wasm_wasi(str(out))
                assert res.returncode == 0, f"WASM run failed: {res.stderr}"
                stdout = res.stdout
            elif target == "aarch64-linux":
                res = subprocess.run([QEMU, str(out)], capture_output=True, text=True)
                assert res.returncode == 0, f"AArch64 QEMU failed: rc={res.returncode}\n{res.stdout}\n{res.stderr}"
                stdout = res.stdout
            else:
                res = subprocess.run([str(out)], capture_output=True, text=True)
                assert res.returncode == 0, f"x86_64 run failed: rc={res.returncode}\n{res.stdout}\n{res.stderr}"
                stdout = res.stdout
            assert "WAVE3_ALL_OK" in stdout, f"Missing marker on {target} {extra}: {stdout}"
            print(f"[PASS] {target} {' '.join(extra)}")

        # Official lz4 CLI bidirectional interop
        test_lz4_cli_interop(compiler, td)

        # Verify examples/hello --release --strip binary size invariants
        hello = ROOT / "examples" / "hello"
        if hello.exists():
            h_x64 = td / "hello_x64"
            h_a64 = td / "hello_a64"
            subprocess.run([str(compiler), "build", "--no-cache", "--release", "--strip", "--target", "x86_64-linux", "-o", str(h_x64), str(hello)], check=True)
            subprocess.run([str(compiler), "build", "--no-cache", "--release", "--strip", "--target", "aarch64-linux", "-o", str(h_a64), str(hello)], check=True)
            sz_x64 = h_x64.stat().st_size
            sz_a64 = h_a64.stat().st_size
            assert sz_x64 == 840, f"hello x86-64 size regressed: {sz_x64} != 840"
            assert sz_a64 == 792, f"hello AArch64 size regressed: {sz_a64} != 792"
            print(f"[PASS] examples/hello --strip size invariant: x86-64={sz_x64} B, AArch64={sz_a64} B")

        if args.bench:
            bsrc = td / "wave3_bench.swt"
            bsrc.write_text(BENCH_SRC)
            bexe = td / "wave3_bench"
            subprocess.run([str(compiler), "build", "--no-cache", "--release", "-o", str(bexe), str(bsrc)], check=True)
            bres = subprocess.run([str(bexe)], capture_output=True, text=True, check=True)
            print("\n=== Wave 3 Micro-Benchmarks (x86-64 --release) ===")
            print(bres.stdout.strip())
            if args.no_simd_bench:
                bexe_ns = td / "wave3_bench_nosimd"
                subprocess.run([str(compiler), "build", "--no-cache", "--release", "--no-simd", "-o", str(bexe_ns), str(bsrc)], check=True)
                bres_ns = subprocess.run([str(bexe_ns)], capture_output=True, text=True, check=True)
                print("\n=== Wave 3 Micro-Benchmarks (x86-64 --release --no-simd, software slicing-by-8 CRC32/CRC32C) ===")
                for line in bres_ns.stdout.splitlines():
                    if "crc32" in line or "adler32" in line:
                        print(line)


if __name__ == "__main__":
    main()
