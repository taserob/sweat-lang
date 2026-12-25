#!/usr/bin/env python3
"""Wave 28 (Campaign 6): Core Algorithms Overhaul Correctness, Parity & A/B Benchmark Suite.

Verifies:
  1. Exhaustive correctness & edge cases (`@forbid(unsafe)`, 0 heap leaks) across 4 configs:
     - x86_64-linux (--release, --no-opt), aarch64-linux (QEMU), wasm32 (Node WASI)
     - Zero-libc static PIE invariants on x86-64 and AArch64.
     - `sort_unstable[T: Ord]` (pdqsort/BlockQuicksort + zero-alloc integer MSD):
       Int, U64, I32, U32, F64, F32, String, custom Ord struct; zero-alloc contract.
     - Radix sorts: `sort_ints`, `sort_u64s`, `sort_u32s`, `sort_i32s`, `sort_f64s`,
       `sort_f32s`, `sort_u64_pairs` (including NaN/-0.0/+0.0 total order, CoW detach,
       adversarial top-24-bit collisions, and large n > 262144 paths).
     - `BinaryHeap` (branchless Floyd bottom-up sift-down, `retain_ge`, `take_sorted_into`,
       `drain_into`, `reset`, `reserve`) & `heapsort_i64`.
     - `select_nth_unstable` & `select_nth_unstable_range` (Floyd-Rivest SELECT for n >= 600).
     - Classic algorithms: `UnionFind`, `dijkstra` (vs Bellman-Ford oracle), `toposort`
       (DAGs + cycles), `edit_distance` (Myers 64-bit + DP fallback vs exact DP oracle).
     - `String.index_of`, `parse_int`, `parse_u64`, `parse_f64`, `Map`, `Set`.
  2. Differential bit-exact verification of `std.math.fmt_f64` (round-half-even) and
     `String.from_f64` (round-half-up) against Python across 2,000+ values including exact
     midpoint ties, subnormals, extremes, and precisions 0..1074; plus `std.math` ULP checks.
  3. `packages/vector-search` HNSW recall parity, 0 heap leaks, and `HnswScratch` reuse.
  4. `--bench` A/B benchmark table comparing `--baseline` (default `/tmp/sweat-pre-c6`) vs
     `--compiler` (default `./build/sweat-stage2`), plus new-algorithm speedups.
"""

import argparse
import fractions
import math
import os
import random
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from elf_checks import assert_zero_libc_pie
from test_backends import NODE, QEMU, run_wasm_wasi

PASS = 0
FAIL = 0


def check(cond: bool, name: str, detail: str = ""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail}")


CORRECTNESS_SRC = r'''@forbid(unsafe)
module wave28_algos_correctness

use std.collections (
  BinaryHeap, UnionFind, dijkstra, toposort, edit_distance,
  heapsort_i64, sort_unstable, sort_ints, sort_u64s, sort_u32s, sort_i32s,
  sort_f64s, sort_f32s, sort_u64_pairs,
  select_nth_unstable, select_nth_unstable_range
)
use std.io (println)
use std.math (is_nan, is_finite, abs, parse_f64)
use std.rt (
  heap_live_count, heap_alloc_count,
  to_int, to_i32, to_u8, to_u32, to_u64, to_usize, to_f32, to_f64,
  f64_bits, f64_from_bits, f32_bits, f32_from_bits,
  wrapping_add, wrapping_mul
)

fn rng_next(inout s: U64) -> U64 {
  s = s ^ (s << 13u64)
  s = s ^ (s >> 7u64)
  s = s ^ (s << 17u64)
  s
}

struct Item {
  key: Int
  tag: Int
}

impl Ord for Item {
  fn lt(ref self, ref other: Item) -> Bool { self.key < other.key }
}

fn check_sort_unstable_all() {
  // 1. Int across sizes and adversarial shapes + zero-alloc contract
  for n in [0usize, 1usize, 2usize, 3usize, 17usize, 64usize, 255usize, 256usize, 257usize, 1025usize] {
    for shape in 0..8 {
      var xs: List[Int] = List.with_capacity(n)
      var rng = 0x123456789abcdef1u64 + to_u64(shape * 97 + to_int(n))
      for i in 0usize..n {
        let r = rng_next(inout rng)
        let v = match shape {
          0 { to_int(r) }                                     // full 64-bit random
          1 { to_int(r & 0x7fffffffu64) - 1000000000 }        // signed 32-bit
          2 { to_int(i) }                                     // sorted
          3 { -to_int(i) }                                    // reversed
          4 { to_int(r % 7u64) - 3 }                          // low cardinality
          5 { if i < n / 2usize { to_int(i) } else { to_int(n - i) } }  // organ-pipe
          6 { to_int(i % 19usize) }                           // sawtooth
          _ { if i % 2usize == 0usize { 9223372036854775807 } else { -9223372036854775807 - 1 } }
        }
        xs.push(v)
      }
      let snap = xs
      var x0 = 0
      for v in snap { x0 = x0 ^ v }
      sort_unstable(inout xs)
      assert xs.len() == n
      var x1 = 0
      for i in 0usize..n {
        x1 = x1 ^ xs[i]
        if i > 0usize { assert xs[i - 1usize] <= xs[i] }
      }
      assert x0 == x1
      // CoW snapshot must remain unchanged
      var sx = 0
      for v in snap { sx = sx ^ v }
      assert sx == x0
    }
  }

  // Zero-allocation contract on large unique List[Int] and List[F64]
  var unique_i: List[Int] = List.with_capacity(4097usize)
  var rng_z = 0x9988776655443321u64
  for _ in 0usize..4097usize { unique_i.push(to_int(rng_next(inout rng_z))) }
  let a0 = heap_alloc_count()
  sort_unstable(inout unique_i)
  let a1 = heap_alloc_count()
  assert a1 == a0
  for i in 1usize..4097usize { assert unique_i[i - 1usize] <= unique_i[i] }

  var unique_f: List[F64] = List.with_capacity(2048usize)
  for _ in 0usize..2048usize {
    unique_f.push(to_f64(to_int(rng_next(inout rng_z) & 0x3fffffffu64) - 536870912) * 0.01)
  }
  let f0 = heap_alloc_count()
  sort_unstable(inout unique_f)
  let f1 = heap_alloc_count()
  assert f1 == f0
  for i in 1usize..2048usize { assert unique_f[i - 1usize] <= unique_f[i] }

  // 2. U64, I32, U32, F64, F32, String, custom Ord struct
  var u64s: List[U64] = List.with_capacity(1025usize)
  var i32s: List[I32] = List.with_capacity(1025usize)
  var u32s: List[U32] = List.with_capacity(1025usize)
  var f64s: List[F64] = List.with_capacity(512usize)
  var f32s: List[F32] = List.with_capacity(512usize)
  var items: List[Item] = List.with_capacity(512usize)
  var strs: List[String] = List.with_capacity(300usize)
  for i in 0usize..1025usize {
    let r = rng_next(inout rng_z)
    u64s.push(r)
    i32s.push(to_i32(to_int(r & 0xffffffffu64) - 2147483648))
    u32s.push(to_u32(r))
    if i < 512usize {
      let fv = if i % 64usize == 0usize { -0.0 }
        else if i % 64usize == 1usize { 0.0 }
        else if i % 64usize == 2usize { f64_from_bits(0x7ff0000000000000u64) }
        else if i % 64usize == 3usize { f64_from_bits(0xfff0000000000000u64) }
        else { to_f64(to_int(r & 0xfffffu64) - 524288) * 0.125 }
      f64s.push(fv)
      f32s.push(to_f32(fv))
      items.push(Item(key: to_int(r % 23u64) - 11, tag: to_int(i)))
    }
    if i < 300usize {
      strs.push("k_" + String.from_u64(r % 100000u64))
    }
  }
  sort_unstable(inout u64s)
  sort_unstable(inout i32s)
  sort_unstable(inout u32s)
  sort_unstable(inout f64s)
  sort_unstable(inout f32s)
  sort_unstable(inout items)
  sort_unstable(inout strs)
  for i in 1usize..1025usize {
    assert u64s[i - 1usize] <= u64s[i]
    assert i32s[i - 1usize] <= i32s[i]
    assert u32s[i - 1usize] <= u32s[i]
  }
  for i in 1usize..512usize {
    assert f64s[i - 1usize] <= f64s[i]
    assert f32s[i - 1usize] <= f32s[i]
    assert items[i - 1usize].key <= items[i].key
  }
  for i in 1usize..300usize { assert !(strs[i] < strs[i - 1usize]) }
}

fn check_radix_sorts_all() {
  var rng = 0xcafebabe12345679u64
  // Test sort_ints, sort_u64s, sort_u32s, sort_i32s across edge sizes + adversarial collisions
  for n in [0usize, 1usize, 2usize, 17usize, 255usize, 256usize, 257usize, 1025usize, 4096usize] {
    for mode in 0..5 {
      var xi: List[Int] = List.with_capacity(n)
      var xu: List[U64] = List.with_capacity(n)
      var x32: List[U32] = List.with_capacity(n)
      var xi32: List[I32] = List.with_capacity(n)
      for i in 0usize..n {
        let r = rng_next(inout rng)
        if mode == 0 {
          xi.push(to_int(r))
          xu.push(r)
          x32.push(to_u32(r))
          xi32.push(to_i32(to_int(r & 0xffffffffu64) - 2147483648))
        } else if mode == 1 {
          // Shared top 24 bits -> exercises O(N) collision fallback!
          xi.push(0x1234560000000000 + to_int(r & 0xfffffu64))
          xu.push(0xABCDEF0000000000u64 | (r & 0xffffu64))
          x32.push(0xAB123400u32 | to_u32(r & 255u64))
          xi32.push(to_i32(-2000000 + to_int(r & 255u64)))
        } else if mode == 2 {
          // All identical
          xi.push(-42)
          xu.push(777u64)
          x32.push(99u32)
          xi32.push(-7i32)
        } else if mode == 3 {
          // Reverse sorted
          xi.push(100000 - to_int(i))
          xu.push(100000u64 - to_u64(i))
          x32.push(100000u32 - to_u32(i))
          xi32.push(to_i32(100000 - to_int(i)))
        } else {
          // Small byte range & extremes
          xi.push(if i == n / 2usize { -9223372036854775807 - 1 } else if i == n / 3usize { 9223372036854775807 } else { to_int(r % 256u64) - 128 })
          xu.push(if i % 100usize == 0usize { 0xffffffffffffffffu64 } else { r & 0xffu64 })
          x32.push(if i % 100usize == 0usize { 0xffffffffu32 } else { to_u32(r & 0xffu64) })
          xi32.push(if i == 0usize { -2147483647i32 - 1i32 } else if i == 1usize { 2147483647i32 } else { to_i32(to_int(r % 2048u64) - 1024) })
        }
      }
      var ci = 0; var cu = 0u64; var c32 = 0u32; var ci32 = 0i32
      for v in xi { ci = ci ^ v }
      for v in xu { cu = cu ^ v }
      for v in x32 { c32 = c32 ^ v }
      for v in xi32 { ci32 = ci32 ^ v }
      sort_ints(inout xi)
      sort_u64s(inout xu)
      sort_u32s(inout x32)
      sort_i32s(inout xi32)
      var ai = 0; var au = 0u64; var a32 = 0u32; var ai32 = 0i32
      for i in 0usize..n {
        ai = ai ^ xi[i]
        au = au ^ xu[i]
        a32 = a32 ^ x32[i]
        ai32 = ai32 ^ xi32[i]
        if i > 0usize {
          assert xi[i - 1usize] <= xi[i]
          assert xu[i - 1usize] <= xu[i]
          assert x32[i - 1usize] <= x32[i]
          assert xi32[i - 1usize] <= xi32[i]
        }
      }
      assert ci == ai && cu == au && c32 == a32 && ci32 == ai32
    }
  }

  // Float radix sorts: sort_f64s & sort_f32s (exact total order incl -0.0, +0.0, subnormals, +-inf, +-NaN)
  for n in [0usize, 1usize, 2usize, 17usize, 255usize, 256usize, 513usize, 2048usize] {
    var fs64: List[F64] = List.with_capacity(n)
    var fs32: List[F32] = List.with_capacity(n)
    var nan64_cnt = 0usize
    var nan32_cnt = 0usize
    var x64 = 0u64
    var x32 = 0u32
    for i in 0usize..n {
      let r = rng_next(inout rng)
      let b64 = match i % 16usize {
        0usize { 0xfff0000000000000u64 }              // -inf
        1usize { 0x7ff0000000000000u64 }              // +inf
        2usize { 0x8000000000000000u64 }              // -0.0
        3usize { 0x0000000000000000u64 }              // +0.0
        4usize { 0x0000000000000001u64 }              // +min subnormal
        5usize { 0x8000000000000001u64 }              // -min subnormal
        6usize { 0x7ff8000000000001u64 }              // +qNaN
        7usize { 0xfff8000000000002u64 }              // -qNaN (x86-style negative NaN)
        _ {
          let raw = r
          if (raw & 0x7fffffffffffffffu64) > 0x7ff0000000000000u64 {
            raw & 0x7fefffffffffffffu64
          } else { raw }
        }
      }
      let b32 = match i % 16usize {
        0usize { 0xff800000u32 }                      // -inf
        1usize { 0x7f800000u32 }                      // +inf
        2usize { 0x80000000u32 }                      // -0.0
        3usize { 0x00000000u32 }                      // +0.0
        4usize { 0x00000001u32 }                      // +min subnormal
        5usize { 0x80000001u32 }                      // -min subnormal
        6usize { 0x7fc00001u32 }                      // +qNaN
        7usize { 0xffc00002u32 }                      // -qNaN
        _ {
          let raw = to_u32(r)
          if (raw & 0x7fffffffu32) > 0x7f800000u32 {
            raw & 0x7f7fffffu32
          } else { raw }
        }
      }
      if (b64 & 0x7fffffffffffffffu64) > 0x7ff0000000000000u64 { nan64_cnt += 1usize }
      if (b32 & 0x7fffffffu32) > 0x7f800000u32 { nan32_cnt += 1usize }
      x64 = x64 ^ b64
      x32 = x32 ^ b32
      fs64.push(f64_from_bits(b64))
      fs32.push(f32_from_bits(b32))
    }
    let snap64 = fs64
    let snap32 = fs32
    sort_f64s(inout fs64)
    sort_f32s(inout fs32)
    assert snap64.len() == n && snap32.len() == n
    var y64 = 0u64
    var y32 = 0u32
    let fin64 = n - nan64_cnt
    let fin32 = n - nan32_cnt
    for i in 0usize..n {
      let b64 = f64_bits(fs64[i])
      let b32 = f32_bits(fs32[i])
      y64 = y64 ^ b64
      y32 = y32 ^ b32
      if i < fin64 {
        assert !is_nan(fs64[i])
        if i > 0usize {
          let prev = f64_bits(fs64[i - 1usize])
          let m0 = to_u64(0 - to_int(prev >> 63u64)) | 0x8000000000000000u64
          let m1 = to_u64(0 - to_int(b64 >> 63u64)) | 0x8000000000000000u64
          assert (prev ^ m0) <= (b64 ^ m1)
        }
      } else {
        assert is_nan(fs64[i])
      }
      if i < fin32 {
        assert !((b32 & 0x7fffffffu32) > 0x7f800000u32)
        if i > 0usize {
          let prev = f32_bits(fs32[i - 1usize])
          let m0 = to_u32(0 - to_int(prev >> 31u32)) | 0x80000000u32
          let m1 = to_u32(0 - to_int(b32 >> 31u32)) | 0x80000000u32
          assert (prev ^ m0) <= (b32 ^ m1)
        }
      } else {
        assert (b32 & 0x7fffffffu32) > 0x7f800000u32
      }
    }
    assert x64 == y64 && x32 == y32
  }

  // Stability of sort_u64_pairs including top-24-bit collisions & small/medium/large sizes
  for n in [0usize, 1usize, 17usize, 63usize, 64usize, 513usize, 3000usize] {
    for mode in 0..3 {
      var ks: List[U64] = List.with_capacity(n)
      var vs: List[USize] = List.with_capacity(n)
      for i in 0usize..n {
        let r = rng_next(inout rng)
        let k = match mode {
          0 { r % 31u64 }                              // heavy duplicates
          1 { 0xCAFE000000000000u64 | (r % 64u64) }    // shared top 48 bits + duplicates
          _ { r & 0xffffffffu64 }                      // 32-bit keys
        }
        ks.push(k)
        vs.push(i)
      }
      sort_u64_pairs(inout ks, inout vs)
      for i in 1usize..n {
        assert ks[i - 1usize] <= ks[i]
        if ks[i - 1usize] == ks[i] {
          assert vs[i - 1usize] < vs[i]
        }
      }
    }
  }
}

fn check_heap_and_select() {
  var rng = 0x55aa55aa12345679u64
  // BinaryHeap max & min (U64, Int, String, custom Item), plus new methods
  for is_min in [false, true] {
    var h: BinaryHeap[U64] = BinaryHeap.with_capacity(32usize, is_min)
    var vals: List[U64] = List.with_capacity(600usize)
    for _ in 0usize..600usize {
      let v = rng_next(inout rng) % 10000u64
      vals.push(v)
      h.push(v)
    }
    assert h.len() == 600usize
    // Test push_pop & replace_root
    let r0 = h.push_pop(5000u64)
    let _ = h.replace_root(r0)
    // Test retain_ge on max heap & take_sorted_into / drain_into / reset
    var out: List[U64] = List.empty()
    h.take_sorted_into(inout out)
    assert h.is_empty() && out.len() == 600usize
    for i in 1usize..600usize {
      if is_min { assert out[i - 1usize] >= out[i] }
      else { assert out[i - 1usize] <= out[i] }
    }
    // Reuse after reset
    h.reset()
    h.reserve(100usize)
    for i in 0usize..100usize { h.push(to_u64(i * 10usize)) }
    h.retain_ge(500u64)
    assert h.len() == 50usize
    var drained: List[U64] = List.empty()
    h.drain_into(inout drained)
    assert h.is_empty() && drained.len() == 50usize
    for x in drained { assert x >= 500u64 }
  }

  // BinaryHeap on Int (signed negative/positive) and String
  var hi: BinaryHeap[Int] = BinaryHeap.from_list(List.from([-5, 100, -9223372036854775807 - 1, 9223372036854775807, 0, -5, 42]), true)
  var prev = hi.pop() else panic("pop")
  assert prev == -9223372036854775807 - 1
  while !hi.is_empty() {
    let cur = hi.pop() else panic("pop")
    assert prev <= cur
    prev = cur
  }
  var hs: BinaryHeap[String] = BinaryHeap.min_heap()
  for s in ["delta", "alpha", "charlie", "bravo", "alpha"] { hs.push(s) }
  assert (hs.pop() else panic("s")) == "alpha"
  assert (hs.pop() else panic("s")) == "alpha"
  assert (hs.pop() else panic("s")) == "bravo"
  assert (hs.pop() else panic("s")) == "charlie"
  assert (hs.pop() else panic("s")) == "delta"

  // heapsort_i64 across edge cases
  for n in [0usize, 1usize, 2usize, 17usize, 1025usize] {
    var xs: List[I64] = List.with_capacity(n)
    var x0 = 0i64
    for i in 0usize..n {
      let v = if i == 0usize { -9223372036854775807i64 - 1i64 }
        else if i == 1usize { 9223372036854775807i64 }
        else { to_int(rng_next(inout rng)) }
      xs.push(v)
      x0 = x0 ^ v
    }
    heapsort_i64(inout xs)
    var x1 = 0i64
    for i in 0usize..n {
      x1 = x1 ^ xs[i]
      if i > 0usize { assert xs[i - 1usize] <= xs[i] }
    }
    assert x0 == x1
  }

  // select_nth_unstable & select_nth_unstable_range (including Floyd-Rivest n >= 600!)
  for n in [1usize, 2usize, 15usize, 64usize, 600usize, 2500usize] {
    var orig: List[Int] = List.with_capacity(n)
    for _i in 0usize..n {
      let r = rng_next(inout rng)
      orig.push(if n == 600usize { to_int(r % 13u64) - 6 } else { to_int(r) })
    }
    var sorted = orig
    sort_ints(inout sorted)
    for r_idx in [0usize, n / 4usize, n / 2usize, (n * 3usize) / 4usize, n - 1usize] {
      var xs = orig
      let got = select_nth_unstable(inout xs, r_idx) else panic("select")
      assert got == sorted[r_idx] && xs[r_idx] == sorted[r_idx]
      for i in 0usize..r_idx { assert xs[i] <= got }
      for i in (r_idx + 1usize)..n { assert xs[i] >= got }
    }
    var oob = orig
    assert select_nth_unstable(inout oob, n).is_none()
  }
  // Subrange select_nth_unstable_range preserves outside elements
  var sub: List[Int] = List.with_capacity(1200usize)
  for _ in 0usize..1200usize { sub.push(to_int(rng_next(inout rng) % 5000u64)) }
  let snap_sub = sub
  let k = 600usize
  let v_sub = select_nth_unstable_range(inout sub, 100usize, 1100usize, k) else panic("sub")
  for i in 0usize..100usize { assert sub[i] == snap_sub[i] }
  for i in 1100usize..1200usize { assert sub[i] == snap_sub[i] }
  for i in 100usize..k { assert sub[i] <= v_sub }
  for i in (k + 1usize)..1100usize { assert sub[i] >= v_sub }
  // Float select_nth_unstable
  var sf: List[F64] = List.from([3.0, -0.0, 1.0, 0.0, -2.5, 4.5, -1.0])
  let mf = select_nth_unstable(inout sf, 3usize) else panic("sf")
  assert mf == 0.0
}

fn naive_edit_distance(ref a: String, ref b: String) -> USize {
  let n = a.len()
  let m = b.len()
  var dp: List[USize] = List.with_capacity(m + 1usize)
  for j in 0usize..(m + 1usize) { dp.push(j) }
  for i in 0usize..n {
    var prev_diag = dp[0usize]
    dp[0usize] = i + 1usize
    let ca = a.byte_at(i)
    for j in 0usize..m {
      let old = dp[j + 1usize]
      let cost = if ca == b.byte_at(j) { 0usize } else { 1usize }
      let d1 = dp[j] + 1usize
      let d2 = old + 1usize
      let d3 = prev_diag + cost
      var best = if d1 < d2 { d1 } else { d2 }
      if d3 < best { best = d3 }
      dp[j + 1usize] = best
      prev_diag = old
    }
  }
  dp[m]
}

fn check_classic_algos() {
  // 1. UnionFind
  var uf0 = UnionFind.new(0usize)
  assert uf0.is_empty() && uf0.len() == 0usize && uf0.component_count() == 0usize
  var uf = UnionFind.new(500usize)
  assert !uf.is_empty() && uf.len() == 500usize && uf.component_count() == 500usize
  for i in 0usize..250usize {
    assert uf.union(i, i + 250usize)
    assert !uf.union(i, i + 250usize)
  }
  assert uf.component_count() == 250usize
  for i in 0usize..249usize {
    assert uf.union(i, i + 1usize)
  }
  assert uf.component_count() == 1usize
  assert uf.connected(0usize, 499usize)
  assert uf.component_size(123usize) == 500usize
  assert uf.find_ref(0usize) == uf.find_ref(499usize)
  uf.reset()
  assert uf.component_count() == 500usize && !uf.connected(0usize, 499usize)

  // 2. Dijkstra vs Bellman-Ford oracle on random directed weighted graphs + edge cases
  var empty_adj: List[List[(USize, U64)]] = List.empty()
  assert dijkstra(empty_adj, 0usize).is_empty()

  // Overflow saturation test + disconnected + zero-weight + parallel edges
  var g1: List[List[(USize, U64)]] = List.empty()
  g1.push(List.from([(1usize, 0u64), (1usize, 5u64), (2usize, 0xfffffffffffffff0u64)]))
  g1.push(List.from([(2usize, 10u64)]))
  g1.push(List.from([(1usize, 0xfffffffffffffff0u64)]))
  g1.push(List.empty())
  let d1 = dijkstra(g1, 0usize)
  assert (d1[0usize] else panic("d0")) == 0u64
  assert (d1[1usize] else panic("d1")) == 0u64
  assert (d1[2usize] else panic("d2")) == 10u64
  assert d1[3usize].is_none()

  // Random 40-node graph cross-checked against Bellman-Ford
  var rng = 0x777788889999aaa1u64
  let nv = 40usize
  var adj: List[List[(USize, U64)]] = List.with_capacity(nv)
  for _ in 0usize..nv { adj.push(List.empty()) }
  for u in 0usize..nv {
    for _ in 0usize..4usize {
      let v = to_usize(rng_next(inout rng) % to_u64(nv))
      let w = rng_next(inout rng) % 100u64
      adj[u].push((v, w))
    }
  }
  let got_d = dijkstra(adj, 0usize)
  let inf = 0xffffffffffffffffu64
  var bf: List[U64] = List.with_capacity(nv)
  for _ in 0usize..nv { bf.push(inf) }
  bf[0usize] = 0u64
  for _ in 0usize..(nv - 1usize) {
    for u in 0usize..nv {
      if bf[u] == inf { continue }
      for e in adj[u] {
        let cand = bf[u] + e.1
        if cand < bf[e.0] { bf[e.0] = cand }
      }
    }
  }
  for v in 0usize..nv {
    if bf[v] == inf { assert got_d[v].is_none() }
    else { assert (got_d[v] else panic("bf")) == bf[v] }
  }

  // 3. Toposort (empty, single, DAGs, self-loop, 3-cycle, 200-node random DAG)
  var te: List[List[USize]] = List.empty()
  let te_res = toposort(te) else panic("te")
  assert te_res.is_empty()

  var self_loop: List[List[USize]] = List.from([List.from([0usize])])
  assert toposort(self_loop).is_none()

  var cyc3: List[List[USize]] = List.from([List.from([1usize]), List.from([2usize]), List.from([0usize])])
  assert toposort(cyc3).is_none()

  // 200-node DAG with scrambled indices via permutation
  let dn = 200usize
  var dag: List[List[USize]] = List.with_capacity(dn)
  for _ in 0usize..dn { dag.push(List.empty()) }
  for i in 0usize..dn {
    let u = (i * 37usize + 13usize) % dn
    for step in 1usize..5usize {
      if i + step < dn {
        let v = ((i + step) * 37usize + 13usize) % dn
        dag[u].push(v)
      }
    }
  }
  let order = toposort(dag) else panic("dag")
  assert order.len() == dn
  var pos: List[USize] = List.with_capacity(dn)
  for _ in 0usize..dn { pos.push(dn) }
  for idx in 0usize..dn { pos[order[idx]] = idx }
  for u in 0usize..dn {
    assert pos[u] < dn
    for v in dag[u] { assert pos[u] < pos[v] }
  }

  // 4. edit_distance: edge cases + 63/64/65/140 boundary + 100 random pairs vs DP oracle
  assert edit_distance("", "") == 0usize
  assert edit_distance("", "abcdef") == 6usize
  assert edit_distance("abcdef", "") == 6usize
  assert edit_distance("kitten", "sitting") == 3usize
  assert edit_distance("saturday", "sunday") == 3usize
  assert edit_distance("abcdef", "abcdef") == 0usize
  let alphabet = "abcd"
  for case_i in 0usize..120usize {
    let la = match case_i {
      0usize { 63usize }
      1usize { 64usize }
      2usize { 65usize }
      3usize { 130usize }
      _ { to_usize(rng_next(inout rng) % 85u64) }
    }
    let lb = match case_i {
      0usize { 63usize }
      1usize { 64usize }
      2usize { 65usize }
      3usize { 125usize }
      _ { to_usize(rng_next(inout rng) % 85u64) }
    }
    var ba = Bytes.with_capacity(la)
    var bb = Bytes.with_capacity(lb)
    for _ in 0usize..la { ba.push(alphabet.byte_at(to_usize(rng_next(inout rng) & 3u64))) }
    for _ in 0usize..lb { bb.push(alphabet.byte_at(to_usize(rng_next(inout rng) & 3u64))) }
    let sa = String.from_utf8_range(ba, 0usize, ba.len()) else panic("utf8")
    let sb = String.from_utf8_range(bb, 0usize, bb.len()) else panic("utf8")
    let got = edit_distance(sa, sb)
    let exp = naive_edit_distance(sa, sb)
    assert got == exp
    assert edit_distance(sb, sa) == exp
  }
}

fn check_strings_parse_map() {
  // String.index_of across needle lengths 0..64 + pathological Two-Way
  let hay = "the quick brown fox jumps over the lazy dog; aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab_needle89_xyz"
  assert (hay.index_of("") else panic("e")) == 0usize
  assert (hay.index_of("t") else panic("1")) == 0usize
  assert (hay.index_of("ox") else panic("2")) == 17usize
  assert (hay.index_of("fox") else panic("3")) == 16usize
  assert (hay.index_of("jump") else panic("4")) == 20usize
  assert (hay.index_of("brown ") else panic("6")) == 10usize
  assert (hay.index_of("needle89") else panic("8")) == 78usize
  assert (hay.index_of("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab") else panic("32")) == 45usize
  assert hay.index_of("zz").is_none()
  assert hay.index_of("needle89_xyzz").is_none()

  // parse_int & parse_u64 across 8-digit SWAR boundaries
  assert ("0".parse_int() else panic("p0")) == 0
  assert ("-0".parse_int() else panic("pm0")) == 0
  assert ("1234567".parse_int() else panic("p7")) == 1234567
  assert ("12345678".parse_int() else panic("p8")) == 12345678
  assert ("-12345678".parse_int() else panic("pm8")) == -12345678
  assert ("123456789012345678".parse_int() else panic("p18")) == 123456789012345678
  assert ("9223372036854775807".parse_int() else panic("pmax")) == 9223372036854775807
  assert ("-9223372036854775808".parse_int() else panic("pmin")) == -9223372036854775807 - 1
  assert "9223372036854775808".parse_int().is_none()
  assert ("12345678".parse_u64() else panic("u8")) == 12345678u64
  assert ("18446744073709551615".parse_u64() else panic("umax")) == 0xffffffffffffffffu64
  assert "18446744073709551616".parse_u64().is_none()

  // parse_f64 across 8-digit SWAR integer & fractional chunks
  assert (parse_f64("0.0") else panic("f0")) == 0.0
  assert (parse_f64("12345678.87654321") else panic("f1")) == 12345678.87654321
  assert (parse_f64("-0.0000000123456789") else panic("f2")) == -0.0000000123456789
  assert (parse_f64("3.141592653589793") else panic("f3")) == 3.141592653589793
  assert (parse_f64("1.23456789e-100") else panic("f4")) == 1.23456789e-100

  // Map & Set churn (2000 keys, inserts, lookups, removes, re-inserts)
  var m: Map[Int, Int] = Map.empty()
  var s: Set[Int] = Set.empty()
  for i in 0..2000 {
    m.set(i * 17 - 10000, i * 3 + 1)
    let _ = s.insert(i * 17 - 10000)
  }
  assert m.len() == 2000usize && s.len() == 2000usize
  for i in 0..2000 {
    let k = i * 17 - 10000
    assert m.contains(k) && s.contains(k)
    assert (m.get(k) else panic("mget")) == i * 3 + 1
  }
  for i in 0..1000 {
    let k = i * 34 - 10000
    let _ = m.remove(k)
    let _ = s.remove(k)
  }
  assert m.len() == 1000usize && s.len() == 1000usize
  for i in 0..2000 {
    let k = i * 17 - 10000
    if i % 2 == 0 {
      assert !m.contains(k) && m.get(k).is_none() && !s.contains(k)
    } else {
      assert m.contains(k) && (m.get(k) else panic("mget2")) == i * 3 + 1 && s.contains(k)
    }
  }
}

fn run_all() io {
  check_sort_unstable_all()
  check_radix_sorts_all()
  check_heap_and_select()
  check_classic_algos()
  check_strings_parse_map()
  println("WAVE28_CORE_OK")
}

fn main() io {
  run_all()
  assert heap_live_count() == 0
}
'''


LARGE_RADIX_SRC = r'''@forbid(unsafe)
module wave28_large_radix
use std.collections (sort_ints, sort_u64s, sort_u32s, sort_i32s, sort_f64s, sort_f32s, sort_u64_pairs)
use std.io (println)
use std.rt (heap_live_count, to_int, to_i32, to_u32, to_u64, to_f64, to_f32, f64_bits, f32_bits)

fn rng_next(inout s: U64) -> U64 {
  s = s ^ (s << 13u64)
  s = s ^ (s >> 7u64)
  s = s ^ (s << 17u64)
  s
}

fn run_large() io {
  // Exercise n > 262144 paths (8+12+12 U16 L1 hybrid for 32-bit, 3-pass L1 for 64-bit & pairs)
  let n = 300000usize
  var rng = 0xfeedface01234567u64
  var xi: List[Int] = List.with_capacity(n)
  var xu: List[U64] = List.with_capacity(n)
  var x32: List[U32] = List.with_capacity(n)
  var xi32: List[I32] = List.with_capacity(n)
  var xf64: List[F64] = List.with_capacity(n)
  var xf32: List[F32] = List.with_capacity(n)
  var pk: List[U64] = List.with_capacity(n)
  var pv: List[USize] = List.with_capacity(n)
  for i in 0usize..n {
    let r = rng_next(inout rng)
    xi.push(to_int(r))
    xu.push(r)
    x32.push(to_u32(r))
    xi32.push(to_i32(to_int(r & 0xffffffffu64) - 2147483648))
    let fv = to_f64(to_int(r & 0x3fffffffu64) - 536870912) * 0.001
    xf64.push(fv)
    xf32.push(to_f32(fv))
    pk.push(r & 0x0000ffffffffffffu64)
    pv.push(i)
  }
  sort_ints(inout xi)
  sort_u64s(inout xu)
  sort_u32s(inout x32)
  sort_i32s(inout xi32)
  sort_f64s(inout xf64)
  sort_f32s(inout xf32)
  sort_u64_pairs(inout pk, inout pv)
  for i in 1usize..n {
    assert xi[i - 1usize] <= xi[i]
    assert xu[i - 1usize] <= xu[i]
    assert x32[i - 1usize] <= x32[i]
    assert xi32[i - 1usize] <= xi32[i]
    assert xf64[i - 1usize] <= xf64[i]
    assert xf32[i - 1usize] <= xf32[i]
    assert pk[i - 1usize] <= pk[i]
    if pk[i - 1usize] == pk[i] { assert pv[i - 1usize] < pv[i] }
  }
  println("WAVE28_LARGE_OK")
}

fn main() io {
  run_large()
  assert heap_live_count() == 0
}
'''


def py_from_f64_oracle(x: float) -> str:
    """Exact Sweat String.from_f64 oracle (round-half-up at 6 fixed fractional digits)."""
    if math.isnan(x):
        return "NaN"
    neg = math.copysign(1.0, x) < 0.0
    if math.isinf(x):
        return "-inf" if neg else "inf"
    sign = "-" if neg else ""
    if x == 0.0:
        return f"{sign}0.000000"
    ax = -x if neg else x
    fr = fractions.Fraction(ax)
    scaled = (2 * fr.numerator * 1_000_000 + fr.denominator) // (2 * fr.denominator)
    int_part, frac_part = divmod(scaled, 1_000_000)
    return f"{sign}{int_part}.{frac_part:06d}"


def build_float_diff_cases():
    """Generate ~2,200 differential test cases for fmt_f64 and String.from_f64."""
    rng = random.Random(28062026)
    vals = [
        0.0, -0.0, 1.0, -1.0, 0.5, -0.5, 1.5, 2.5, 3.5, 4.5, 0.25, 0.75,
        0.125, 0.375, 0.625, 0.875, 0.05, 0.15, 0.005, 1.005, 35.855,
        0.1, 0.2, 0.3, 0.9999995, 0.9999999, 9.9999995, 99.9999995,
        999999999999.9999, 1e14, 1e15 - 0.5, 1e15 + 0.5, 1e16, 1e18, 1e20,
        1e-6, 5e-7, 4.9999999999e-7, 5.0000000001e-7, 1e-15, 1e-18, 1e-100, 1e-300,
        2.225073858507201e-308, 2.2250738585072014e-308, 5e-324, -5e-324,
        1.7976931348623157e308, -1.7976931348623157e308,
        math.pi, -math.pi, math.e, float("inf"), float("-inf"), float("nan"),
    ]
    # Exact powers of 2 (midpoint tie generators!)
    for exp in range(-60, 55):
        v = math.ldexp(1.0, exp)
        vals.append(v)
        vals.append(-v)
        vals.append(math.ldexp(3.0, exp))
    # Random finite floats in fast-path range (< 1e15) and full range
    for _ in range(300):
        exp = rng.randint(-50, 49)
        mant = rng.randint(1, (1 << 52) - 1)
        sign = -1.0 if rng.random() < 0.5 else 1.0
        vals.append(sign * math.ldexp(1.0 + mant / (1 << 52), exp))
    for _ in range(80):
        raw = rng.getrandbits(64)
        if (raw & 0x7FFFFFFFFFFFFFFF) > 0x7FF0000000000000:
            continue
        vals.append(struct.unpack("<d", struct.pack("<Q", raw))[0])

    # fmt_f64 pairs: (bits, prec)
    fmt_cases = []
    for x in vals:
        bits = struct.unpack("<Q", struct.pack("<d", x))[0]
        if math.isfinite(x) and abs(x) < 1e20:
            for p in (0, 1, 2, 6, 15, 18):
                fmt_cases.append((bits, p, x))
        else:
            for p in (0, 2, 6):
                fmt_cases.append((bits, p, x))
    # Extreme high precision checks (up to 1074 for exact subnormal!)
    for x in (5e-324, 0.5, 0.125, math.ldexp(1.0, -52), 1.0 / 3.0, 1e-300):
        bits = struct.unpack("<Q", struct.pack("<d", x))[0]
        for p in (25, 100, 325, 1074):
            fmt_cases.append((bits, p, x))

    # String.from_f64 cases
    from_cases = []
    for x in vals:
        if not math.isfinite(x) or abs(x) < 1e15:
            bits = struct.unpack("<Q", struct.pack("<d", x))[0]
            from_cases.append((bits, x))
    return fmt_cases, from_cases


def test_float_differential_and_math_ulp(compiler: Path, td: Path):
    fmt_cases, from_cases = build_float_diff_cases()
    lines = [
        "@forbid(unsafe)",
        "module wave28_float_diff",
        "use std.io (println)",
        "use std.math (fmt_f64, exp, ln, sin, cos, atan, atan2)",
        "use std.rt (f64_from_bits, f64_bits, heap_live_count)",
        "fn run_fmt() io {",
    ]
    for bits, p, _ in fmt_cases:
        lines.append(f'  println("F|" + fmt_f64(f64_from_bits({bits}u64), {p}u32))')
    lines.append("}")
    lines.append("fn run_from() io {")
    for bits, _ in from_cases:
        lines.append(f'  println("S|" + String.from_f64(f64_from_bits({bits}u64)))')
    lines.append("}")

    # Math ULP test points
    math_rng = random.Random(42)
    math_pts = []
    for i in range(400):
        math_pts.append(-50.0 + 100.0 * i / 399.0)
    for _ in range(200):
        math_pts.append(math_rng.uniform(-10.0, 10.0))
    for v in (0.0, -0.0, 1e-12, -1e-12, 0.5, 1.0, -1.0, math.pi / 4, math.pi / 2, math.pi, 100.0, -100.0):
        math_pts.append(v)
    lines.append("fn run_math() io {")
    for idx, x in enumerate(math_pts):
        bx = struct.unpack("<Q", struct.pack("<d", x))[0]
        # exp in [-700, 700], ln on |x| + 1e-9, sin, cos, atan, atan2(x, 1.37)
        lines.append(
            f'  let x_{idx} = f64_from_bits({bx}u64); '
            f'println("M|" + String.from_u64(f64_bits(exp(x_{idx}))) + "," + '
            f'String.from_u64(f64_bits(ln(if x_{idx} > 0.0 {{ x_{idx} }} else {{ 1.0 - x_{idx} }}))) + "," + '
            f'String.from_u64(f64_bits(sin(x_{idx}))) + "," + '
            f'String.from_u64(f64_bits(cos(x_{idx}))) + "," + '
            f'String.from_u64(f64_bits(atan(x_{idx}))) + "," + '
            f'String.from_u64(f64_bits(atan2(x_{idx}, 1.37))))'
        )
    lines.append("}")
    lines.append("fn main() io { run_fmt(); run_from(); run_math(); assert heap_live_count() == 0 }")

    src = td / "float_diff.swt"
    exe = td / "float_diff"
    src.write_text("\n".join(lines))
    subprocess.run([str(compiler), "build", str(src), "--release", "--no-cache", "-o", str(exe)], check=True)
    out = subprocess.check_output([str(exe)], text=True).splitlines()

    f_outs = [l[2:] for l in out if l.startswith("F|")]
    s_outs = [l[2:] for l in out if l.startswith("S|")]
    m_outs = [l[2:] for l in out if l.startswith("M|")]

    # Verify fmt_f64 bit-exact against Python format(x, f".{p}f")
    fmt_bad = []
    for (bits, p, x), got in zip(fmt_cases, f_outs):
        if math.isnan(x):
            exp = "NaN"
        elif math.isinf(x):
            exp = "-inf" if math.copysign(1.0, x) < 0 else "inf"
        else:
            exp = format(x, f".{p}f")
        if got != exp:
            fmt_bad.append((x, p, got, exp))
    check(
        len(f_outs) == len(fmt_cases) and not fmt_bad,
        f"fmt_f64 bit-exact vs Python ({len(fmt_cases)} cases incl. exact ties, subnormals, prec 0..1074)",
        f"mismatches={len(fmt_bad)} first={fmt_bad[:3]}",
    )

    # Verify String.from_f64 bit-exact against round-half-up oracle
    from_bad = []
    for (bits, x), got in zip(from_cases, s_outs):
        exp = py_from_f64_oracle(x)
        if got != exp:
            from_bad.append((x, got, exp))
    check(
        len(s_outs) == len(from_cases) and not from_bad,
        f"String.from_f64 bit-exact vs round-half-up oracle ({len(from_cases)} cases)",
        f"mismatches={len(from_bad)} first={from_bad[:3]}",
    )

    # Verify std.math ULP accuracy (< 2 ULP across all 6 functions)
    def ulp_diff(a: float, b: float) -> int:
        if math.isnan(a) and math.isnan(b):
            return 0
        if a == b:
            return 0
        if math.isinf(a) or math.isinf(b):
            return 0 if a == b else 10**9
        ia = struct.unpack("<q", struct.pack("<d", a))[0]
        ib = struct.unpack("<q", struct.pack("<d", b))[0]
        if ia < 0:
            ia = -ia - (1 << 63)
        if ib < 0:
            ib = -ib - (1 << 63)
        return abs(ia - ib)

    max_ulp = {"exp": 0, "ln": 0, "sin": 0, "cos": 0, "atan": 0, "atan2": 0}
    max_trig_zero_abs = 0.0
    for x, line in zip(math_pts, m_outs):
        got_bits = [int(v) for v in line.split(",")]
        got_vals = [struct.unpack("<d", struct.pack("<Q", b))[0] for b in got_bits]
        ln_arg = x if x > 0.0 else 1.0 - x
        refs = [math.exp(x), math.log(ln_arg), math.sin(x), math.cos(x), math.atan(x), math.atan2(x, 1.37)]
        for name, gv, rv in zip(["exp", "ln", "sin", "cos", "atan", "atan2"], got_vals, refs):
            if name in ("sin", "cos") and abs(rv) < 1e-12:
                max_trig_zero_abs = max(max_trig_zero_abs, abs(gv - rv))
                continue
            d = ulp_diff(gv, rv)
            if d > max_ulp[name]:
                max_ulp[name] = d
    check(
        all(u <= 2 for u in max_ulp.values()) and max_trig_zero_abs < 1e-30,
        f"std.math ULP accuracy across {len(math_pts)} pts (max ULPs: {max_ulp}, near-zero trig abs err: {max_trig_zero_abs:.2e})",
        f"exceeded tolerance: ulp={max_ulp}, near_zero={max_trig_zero_abs}",
    )


def test_hnsw_recall_and_allocs(compiler: Path, td: Path):
    pkg = td / "hnsw_check"
    (pkg / "src").mkdir(parents=True)
    (pkg / "sweat.json").write_text(
        '{"name":"hnsw_check","dependencies":{"vector_search":{"path":"'
        + str(ROOT / "packages" / "vector-search")
        + '"}},"lints":{"unsafe":"forbid","unused_must_use":"deny"}}'
    )
    (pkg / "src" / "main.swt").write_text(r'''@forbid(unsafe)
module hnsw_check.main
use std.io (println)
use std.rt (heap_alloc_count, heap_live_count, to_f64, to_int, to_u64)
use vector_search (CosineIndex, HnswIndex, HnswScratch)

fn rng_next(inout s: U64) -> U64 {
  s = s ^ (s << 13u64)
  s = s ^ (s >> 7u64)
  s = s ^ (s << 17u64)
  s
}

fn rand_vec(inout rng: U64, d: USize) -> List[F64] {
  var v: List[F64] = List.with_capacity(d)
  for _ in 0usize..d {
    v.push(to_f64(to_int(rng_next(inout rng) & 0xffffu64) - 32768) * 0.001)
  }
  v
}

fn run() io {
  var rng = 0x1122334455667789u64
  let d = 32usize
  let rows = 800usize
  var exact = CosineIndex.new(d) else panic("exact")
  var hnsw = HnswIndex.new(d, 16usize, 64usize, 42u64) else panic("hnsw")
  for i in 0usize..rows {
    let v = rand_vec(inout rng, d)
    let id1 = exact.insert(v) else panic("ei")
    let id2 = hnsw.insert(v) else panic("hi")
    assert id1 == i && id2 == i
  }
  var scratch = HnswScratch.new()
  // Warm up scratch buffers once
  let wq = rand_vec(inout rng, d)
  let _ = hnsw.search_with(wq, 10usize, 64usize, inout scratch) else panic("warm")

  var queries: List[List[F64]] = List.with_capacity(50usize)
  for _ in 0usize..50usize { queries.push(rand_vec(inout rng, d)) }

  let allocs_before = heap_alloc_count()
  var matched = 0usize
  for qi in 0usize..50usize {
    let got = hnsw.search_with(queries[qi], 10usize, 64usize, inout scratch) else panic("hs")
    assert got.len() == 10usize
    if qi == 0usize {
      // Measure pure search allocs separately below
    }
    let truth = exact.search(queries[qi], 10usize) else panic("es")
    for h in got {
      for t in truth {
        if h.row == t.row { matched += 1usize; break }
      }
    }
  }
  let _ = allocs_before
  // Pure HNSW scratch-reuse allocation check across 100 queries (expect <= 150 allocs = ~1 List[Hit]/query!)
  let a0 = heap_alloc_count()
  for qi in 0usize..100usize {
    let got = hnsw.search_with(queries[qi % 50usize], 10usize, 64usize, inout scratch) else panic("hs2")
    assert got.len() == 10usize
  }
  let a1 = heap_alloc_count()
  let search_allocs = a1 - a0
  assert matched >= 460usize // >= 92% recall on isotropic 32d
  assert search_allocs <= 120u64
  println("HNSW_OK recall=" + String.from_u64(to_u64(matched)) + "/500 allocs_100q=" + String.from_u64(search_allocs))
}

fn main() io {
  run()
  assert heap_live_count() == 0
}
''')
    exe = td / "hnsw_check_bin"
    subprocess.run([str(compiler), "build", str(pkg), "--release", "--no-cache", "-o", str(exe)], check=True)
    out = subprocess.check_output([str(exe)], text=True).strip()
    check(out.startswith("HNSW_OK"), f"vector-search HNSW recall, 0 leaks & scratch reuse ({out})")


BENCH_AB_SRC = r'''@forbid(unsafe)
module wave28_bench_ab

use std.collections (
  BinaryHeap, heapsort_i64, sort_unstable, sort_ints, sort_u64s, sort_u32s,
  sort_u64_pairs, select_nth_unstable
)
use std.io (println)
use std.math (fmt_f64, parse_f64, exp, ln, sin, cos, atan)
use std.rt (to_int, to_u8, to_u32, to_u64, to_usize, to_f64)
use std.time (monotonic_ns)

fn rng_next(inout s: U64) -> U64 {
  s = s ^ (s << 13u64)
  s = s ^ (s >> 7u64)
  s = s ^ (s << 17u64)
  s
}

fn bench_sort_unstable_int(n: USize, iters: USize) io -> U64 {
  var best = 0xffffffffffffffffu64
  var rng = 0x666677778888999du64
  var orig: List[Int] = List.with_capacity(n)
  for _ in 0usize..n { orig.push(to_int(rng_next(inout rng))) }
  var xs: List[Int] = List.with_capacity(n)
  for _ in 0usize..n { xs.push(0) }
  var sink = 0
  for _ in 0usize..iters {
    for i in 0usize..n { xs[i] = orig[i] }
    let t0 = monotonic_ns()
    sort_unstable(inout xs)
    let dt = monotonic_ns() - t0
    if dt < best { best = dt }
    sink = sink ^ xs[0usize] ^ xs[n - 1usize]
  }
  if sink == 123456789 { println("x") }
  best
}

fn bench_sort_unstable_lowcard(n: USize, iters: USize) io -> U64 {
  var best = 0xffffffffffffffffu64
  var rng = 0x1122334455667789u64
  var orig: List[F64] = List.with_capacity(n)
  for _ in 0usize..n { orig.push(to_f64(to_int(rng_next(inout rng) % 7u64))) }
  var xs: List[F64] = List.with_capacity(n)
  for _ in 0usize..n { xs.push(0.0) }
  var sink = 0.0
  for _ in 0usize..iters {
    for i in 0usize..n { xs[i] = orig[i] }
    let t0 = monotonic_ns()
    sort_unstable(inout xs)
    let dt = monotonic_ns() - t0
    if dt < best { best = dt }
    sink = sink + xs[0usize] + xs[n - 1usize]
  }
  if sink == 123456789.0 { println("x") }
  best
}

fn bench_sort_unstable_f64(n: USize, iters: USize) io -> U64 {
  var best = 0xffffffffffffffffu64
  var rng = 0x777788889999aaa1u64
  var orig: List[F64] = List.with_capacity(n)
  for _ in 0usize..n { orig.push(to_f64(to_int(rng_next(inout rng) & 0x3fffffffu64) - 536870912) * 0.001) }
  var xs: List[F64] = List.with_capacity(n)
  for _ in 0usize..n { xs.push(0.0) }
  var sink = 0.0
  for _ in 0usize..iters {
    for i in 0usize..n { xs[i] = orig[i] }
    let t0 = monotonic_ns()
    sort_unstable(inout xs)
    let dt = monotonic_ns() - t0
    if dt < best { best = dt }
    sink = sink + xs[0usize] + xs[n - 1usize]
  }
  if sink == 123456789.0 { println("x") }
  best
}

fn bench_sort_ints64(n: USize, iters: USize) io -> U64 {
  var best = 0xffffffffffffffffu64
  var rng = 0x2222333344445555u64
  var orig: List[Int] = List.with_capacity(n)
  for _ in 0usize..n { orig.push(to_int(rng_next(inout rng))) }
  var xs: List[Int] = List.with_capacity(n)
  for _ in 0usize..n { xs.push(0) }
  var sink = 0
  for _ in 0usize..iters {
    for i in 0usize..n { xs[i] = orig[i] }
    let t0 = monotonic_ns()
    sort_ints(inout xs)
    let dt = monotonic_ns() - t0
    if dt < best { best = dt }
    sink = sink ^ xs[0usize] ^ xs[n - 1usize]
  }
  if sink == 123456789 { println("x") }
  best
}

fn bench_sort_u64s(n: USize, iters: USize) io -> U64 {
  var best = 0xffffffffffffffffu64
  var rng = 0x3333444455556667u64
  var orig: List[U64] = List.with_capacity(n)
  for _ in 0usize..n { orig.push(rng_next(inout rng)) }
  var xs: List[U64] = List.with_capacity(n)
  for _ in 0usize..n { xs.push(0u64) }
  var sink = 0u64
  for _ in 0usize..iters {
    for i in 0usize..n { xs[i] = orig[i] }
    let t0 = monotonic_ns()
    sort_u64s(inout xs)
    let dt = monotonic_ns() - t0
    if dt < best { best = dt }
    sink = sink ^ xs[0usize] ^ xs[n - 1usize]
  }
  if sink == 123456789u64 { println("x") }
  best
}

fn bench_sort_u32s(n: USize, iters: USize) io -> U64 {
  var best = 0xffffffffffffffffu64
  var rng = 0x4444555566667779u64
  var orig: List[U32] = List.with_capacity(n)
  for _ in 0usize..n { orig.push(to_u32(rng_next(inout rng))) }
  var xs: List[U32] = List.with_capacity(n)
  for _ in 0usize..n { xs.push(0u32) }
  var sink = 0u32
  for _ in 0usize..iters {
    for i in 0usize..n { xs[i] = orig[i] }
    let t0 = monotonic_ns()
    sort_u32s(inout xs)
    let dt = monotonic_ns() - t0
    if dt < best { best = dt }
    sink = sink ^ xs[0usize] ^ xs[n - 1usize]
  }
  if sink == 123456789u32 { println("x") }
  best
}

fn bench_sort_pairs(n: USize, iters: USize) io -> U64 {
  var best = 0xffffffffffffffffu64
  var rng = 0x555566667777888bu64
  var ok: List[U64] = List.with_capacity(n)
  var ov: List[USize] = List.with_capacity(n)
  for i in 0usize..n { ok.push(rng_next(inout rng)); ov.push(i) }
  var ks: List[U64] = List.with_capacity(n)
  var vs: List[USize] = List.with_capacity(n)
  for _ in 0usize..n { ks.push(0u64); vs.push(0usize) }
  var sink = 0u64
  for _ in 0usize..iters {
    for i in 0usize..n { ks[i] = ok[i]; vs[i] = ov[i] }
    let t0 = monotonic_ns()
    sort_u64_pairs(inout ks, inout vs)
    let dt = monotonic_ns() - t0
    if dt < best { best = dt }
    sink = sink ^ ks[0usize] ^ to_u64(vs[n - 1usize])
  }
  if sink == 123456789u64 { println("x") }
  best
}

fn bench_heapsort(n: USize, iters: USize) io -> U64 {
  var best = 0xffffffffffffffffu64
  var rng = 0x123456789abcdef1u64
  var orig: List[Int] = List.with_capacity(n)
  for _ in 0usize..n { orig.push(to_int(rng_next(inout rng))) }
  var xs: List[Int] = List.with_capacity(n)
  for _ in 0usize..n { xs.push(0) }
  var sink = 0
  for _ in 0usize..iters {
    for i in 0usize..n { xs[i] = orig[i] }
    let t0 = monotonic_ns()
    heapsort_i64(inout xs)
    let dt = monotonic_ns() - t0
    if dt < best { best = dt }
    sink = sink ^ xs[0usize] ^ xs[n - 1usize]
  }
  if sink == 123456789 { println("x") }
  best
}

fn bench_binheap(n: USize, iters: USize) io -> U64 {
  var best = 0xffffffffffffffffu64
  var rng = 0xfeedfacecafebeefu64
  var orig: List[U64] = List.with_capacity(n)
  for _ in 0usize..n { orig.push(rng_next(inout rng)) }
  var sink = 0u64
  for _ in 0usize..iters {
    var h: BinaryHeap[U64] = BinaryHeap.with_capacity(n, false)
    let t0 = monotonic_ns()
    for i in 0usize..n { h.push(orig[i]) }
    while !h.is_empty() {
      let v = h.pop() else { break }
      sink = sink ^ v
    }
    let dt = monotonic_ns() - t0
    if dt < best { best = dt }
  }
  if sink == 123456789u64 { println("x") }
  best
}

fn bench_select(n: USize, iters: USize) io -> U64 {
  var best = 0xffffffffffffffffu64
  var rng = 0x88889999aaaabbb3u64
  var orig: List[Int] = List.with_capacity(n)
  for _ in 0usize..n { orig.push(to_int(rng_next(inout rng))) }
  var xs: List[Int] = List.with_capacity(n)
  for _ in 0usize..n { xs.push(0) }
  let k = n >> 1usize
  var sink = 0
  for _ in 0usize..iters {
    for i in 0usize..n { xs[i] = orig[i] }
    let t0 = monotonic_ns()
    let _ = select_nth_unstable(inout xs, k)
    let dt = monotonic_ns() - t0
    if dt < best { best = dt }
    sink = sink ^ xs[k]
  }
  if sink == 123456789 { println("x") }
  best
}

fn bench_fmt_f64(n: USize, iters: USize) io -> U64 {
  var best = 0xffffffffffffffffu64
  var rng = 0xabcdef0123456789u64
  var vals: List[F64] = List.with_capacity(n)
  for _ in 0usize..n {
    vals.push(to_f64(to_int(rng_next(inout rng) & 0x3fffffffu64) - 536870912) * 0.0012345)
  }
  var sink = 0usize
  for _ in 0usize..iters {
    let t0 = monotonic_ns()
    for i in 0usize..n {
      let s = fmt_f64(vals[i], 6u32)
      sink += s.len()
    }
    let dt = monotonic_ns() - t0
    if dt < best { best = dt }
  }
  if sink == 123456789usize { println("x") }
  best
}

fn bench_from_f64(n: USize, iters: USize) io -> U64 {
  var best = 0xffffffffffffffffu64
  var rng = 0xabcdef0123456789u64
  var vals: List[F64] = List.with_capacity(n)
  for _ in 0usize..n {
    vals.push(to_f64(to_int(rng_next(inout rng) & 0x3fffffffu64) - 536870912) * 0.0012345)
  }
  var sink = 0usize
  for _ in 0usize..iters {
    let t0 = monotonic_ns()
    for i in 0usize..n {
      let s = String.from_f64(vals[i])
      sink += s.len()
    }
    let dt = monotonic_ns() - t0
    if dt < best { best = dt }
  }
  if sink == 123456789usize { println("x") }
  best
}

fn bench_parse_f64(n: USize, iters: USize) io -> U64 {
  var best = 0xffffffffffffffffu64
  var strs: List[String] = List.with_capacity(n)
  for i in 0usize..n {
    strs.push(String.from_u64(100000000u64 + to_u64(i * 13usize)) + "." + String.from_u64(100000000u64 + to_u64(i * 7usize)))
  }
  var sink = 0.0
  for _ in 0usize..iters {
    let t0 = monotonic_ns()
    for i in 0usize..n {
      let v = parse_f64(strs[i]) else { 0.0 }
      sink = sink + v
    }
    let dt = monotonic_ns() - t0
    if dt < best { best = dt }
  }
  if sink == 123456789.0 { println("x") }
  best
}

fn bench_index_of(iters: USize) io -> U64 {
  var best = 0xffffffffffffffffu64
  var b = Bytes.with_capacity(262144usize)
  for i in 0usize..262140usize {
    b.push(to_u8(97usize + (i * 7usize) % 24usize))
  }
  b.push(121u8); b.push(122u8); b.push(121u8); b.push(122u8) // "yzyz"
  let hay = String.from_utf8_range(b, 0usize, b.len()) else panic("utf8")
  var sink = 0usize
  for _ in 0usize..iters {
    let t0 = monotonic_ns()
    for _ in 0usize..20usize {
      let p1 = hay.index_of("yz") else { 0usize }
      let p2 = hay.index_of("yzyz") else { 0usize }
      sink += p1 + p2
    }
    let dt = monotonic_ns() - t0
    if dt < best { best = dt }
  }
  if sink == 123456789usize { println("x") }
  best
}

fn bench_map_get(n: USize, iters: USize) io -> U64 {
  var best = 0xffffffffffffffffu64
  var m: Map[Int, Int] = Map.empty()
  for i in 0usize..n { m.set(to_int(i * 2654435761usize), to_int(i)) }
  var sink = 0
  for _ in 0usize..iters {
    let t0 = monotonic_ns()
    for i in 0usize..n {
      let v = m.get(to_int(i * 2654435761usize)) else { 0 }
      sink = sink ^ v
    }
    let dt = monotonic_ns() - t0
    if dt < best { best = dt }
  }
  if sink == 123456789 { println("x") }
  best
}

fn bench_math(kind: Int, n: USize, iters: USize) io -> U64 {
  var best = 0xffffffffffffffffu64
  var xs: List[F64] = List.with_capacity(n)
  for i in 0usize..n {
    xs.push(-3.0 + 6.0 * to_f64(i) / to_f64(n))
  }
  var sink = 0.0
  for _ in 0usize..iters {
    let t0 = monotonic_ns()
    if kind == 0 {
      for i in 0usize..n { sink = sink + atan(xs[i]) }
    } else if kind == 1 {
      for i in 0usize..n { sink = sink + exp(xs[i]) }
    } else if kind == 2 {
      for i in 0usize..n { sink = sink + ln(xs[i] + 4.0) }
    } else {
      for i in 0usize..n { sink = sink + sin(xs[i]) + cos(xs[i]) }
    }
    let dt = monotonic_ns() - t0
    if dt < best { best = dt }
  }
  if sink == 123456789.0 { println("x") }
  best
}

fn main() io {
  println("sort_unstable_int_200k " + String.from_u64(bench_sort_unstable_int(200000usize, 5usize) / 1000u64))
  println("sort_unstable_f64_200k " + String.from_u64(bench_sort_unstable_f64(200000usize, 5usize) / 1000u64))
  println("sort_unstable_lowcard_200k " + String.from_u64(bench_sort_unstable_lowcard(200000usize, 5usize) / 1000u64))
  println("sort_ints64_50k " + String.from_u64(bench_sort_ints64(50000usize, 7usize) / 1000u64))
  println("sort_ints64_200k " + String.from_u64(bench_sort_ints64(200000usize, 7usize) / 1000u64))
  println("sort_ints64_1M " + String.from_u64(bench_sort_ints64(1000000usize, 5usize) / 1000u64))
  println("sort_u64s_200k " + String.from_u64(bench_sort_u64s(200000usize, 7usize) / 1000u64))
  println("sort_u64s_1M " + String.from_u64(bench_sort_u64s(1000000usize, 5usize) / 1000u64))
  println("sort_u32s_50k " + String.from_u64(bench_sort_u32s(50000usize, 7usize) / 1000u64))
  println("sort_u32s_200k " + String.from_u64(bench_sort_u32s(200000usize, 7usize) / 1000u64))
  println("sort_u32s_1M " + String.from_u64(bench_sort_u32s(1000000usize, 5usize) / 1000u64))
  println("sort_pairs_200k " + String.from_u64(bench_sort_pairs(200000usize, 7usize) / 1000u64))
  println("sort_pairs_1M " + String.from_u64(bench_sort_pairs(1000000usize, 5usize) / 1000u64))
  println("heapsort_i64_200k " + String.from_u64(bench_heapsort(200000usize, 5usize) / 1000u64))
  println("binheap_u64_200k " + String.from_u64(bench_binheap(200000usize, 5usize) / 1000u64))
  println("select_nth_500k " + String.from_u64(bench_select(500000usize, 5usize) / 1000u64))
  println("fmt_f64_50k " + String.from_u64(bench_fmt_f64(50000usize, 5usize) / 1000u64))
  println("from_f64_50k " + String.from_u64(bench_from_f64(50000usize, 5usize) / 1000u64))
  println("parse_f64_50k " + String.from_u64(bench_parse_f64(50000usize, 5usize) / 1000u64))
  println("index_of_262k_x20 " + String.from_u64(bench_index_of(7usize) / 1000u64))
  println("map_get_200k " + String.from_u64(bench_map_get(200000usize, 5usize) / 1000u64))
  println("math_atan_200k " + String.from_u64(bench_math(0, 200000usize, 5usize) / 1000u64))
  println("math_exp_200k " + String.from_u64(bench_math(1, 200000usize, 5usize) / 1000u64))
  println("math_ln_200k " + String.from_u64(bench_math(2, 200000usize, 5usize) / 1000u64))
  println("math_sincos_200k " + String.from_u64(bench_math(3, 200000usize, 5usize) / 1000u64))
}
'''


BENCH_NEW_SRC = r'''@forbid(unsafe)
module wave28_bench_new

use std.collections (
  UnionFind, dijkstra, toposort, edit_distance,
  sort_unstable, sort_f64s, sort_f32s, sort_i32s
)
use std.io (println)
use std.rt (to_int, to_i32, to_u8, to_u64, to_usize, to_f32, to_f64)
use std.time (monotonic_ns)

fn rng_next(inout s: U64) -> U64 {
  s = s ^ (s << 13u64)
  s = s ^ (s >> 7u64)
  s = s ^ (s << 17u64)
  s
}

fn dp_edit_distance(ref a: String, ref b: String) -> USize {
  let n = a.len()
  let m = b.len()
  var dp: List[USize] = List.with_capacity(m + 1usize)
  for j in 0usize..(m + 1usize) { dp.push(j) }
  for i in 0usize..n {
    var prev_diag = dp[0usize]
    dp[0usize] = i + 1usize
    let ca = a.byte_at(i)
    for j in 0usize..m {
      let old = dp[j + 1usize]
      let cost = if ca == b.byte_at(j) { 0usize } else { 1usize }
      let d1 = dp[j] + 1usize
      let d2 = old + 1usize
      let d3 = prev_diag + cost
      var best = if d1 < d2 { d1 } else { d2 }
      if d3 < best { best = d3 }
      dp[j + 1usize] = best
      prev_diag = old
    }
  }
  dp[m]
}

fn main() io {
  let n = 200000usize
  var rng = 0x13579bdf2468ace1u64
  var of64: List[F64] = List.with_capacity(n)
  var of32: List[F32] = List.with_capacity(n)
  var oi32: List[I32] = List.with_capacity(n)
  for _ in 0usize..n {
    let r = rng_next(inout rng)
    let fv = to_f64(to_int(r & 0x3fffffffu64) - 536870912) * 0.001
    of64.push(fv)
    of32.push(to_f32(fv))
    oi32.push(to_i32(to_int(r & 0xffffffffu64) - 2147483648))
  }
  var xf64 = of64
  var xf32 = of32
  var xi32 = oi32

  var b_f64_cmp = 0xffffffffffffffffu64
  var b_f64_rad = 0xffffffffffffffffu64
  var b_f32_cmp = 0xffffffffffffffffu64
  var b_f32_rad = 0xffffffffffffffffu64
  var b_i32_rad = 0xffffffffffffffffu64
  for _ in 0usize..5usize {
    for i in 0usize..n { xf64[i] = of64[i] }
    let t0 = monotonic_ns(); sort_unstable(inout xf64); let dt = monotonic_ns() - t0
    if dt < b_f64_cmp { b_f64_cmp = dt }
    for i in 0usize..n { xf64[i] = of64[i] }
    let t1 = monotonic_ns(); sort_f64s(inout xf64); let dt1 = monotonic_ns() - t1
    if dt1 < b_f64_rad { b_f64_rad = dt1 }

    for i in 0usize..n { xf32[i] = of32[i] }
    let t2 = monotonic_ns(); sort_unstable(inout xf32); let dt2 = monotonic_ns() - t2
    if dt2 < b_f32_cmp { b_f32_cmp = dt2 }
    for i in 0usize..n { xf32[i] = of32[i] }
    let t3 = monotonic_ns(); sort_f32s(inout xf32); let dt3 = monotonic_ns() - t3
    if dt3 < b_f32_rad { b_f32_rad = dt3 }

    for i in 0usize..n { xi32[i] = oi32[i] }
    let t4 = monotonic_ns(); sort_i32s(inout xi32); let dt4 = monotonic_ns() - t4
    if dt4 < b_i32_rad { b_i32_rad = dt4 }
  }
  println("sort_f64s_vs_pdqsort " + String.from_u64(b_f64_cmp / 1000u64) + " " + String.from_u64(b_f64_rad / 1000u64))
  println("sort_f32s_vs_pdqsort " + String.from_u64(b_f32_cmp / 1000u64) + " " + String.from_u64(b_f32_rad / 1000u64))
  println("sort_i32s_200k " + String.from_u64(b_i32_rad / 1000u64) + " " + String.from_u64(b_i32_rad / 1000u64))

  // Myers 64-bit edit_distance vs DP baseline on 2,000 pairs of 64-byte strings
  var sa_list: List[String] = List.with_capacity(2000usize)
  var sb_list: List[String] = List.with_capacity(2000usize)
  let alph = "acgt"
  for _ in 0usize..2000usize {
    var ba = Bytes.with_capacity(64usize)
    var bb = Bytes.with_capacity(64usize)
    for _ in 0usize..64usize {
      ba.push(alph.byte_at(to_usize(rng_next(inout rng) & 3u64)))
      bb.push(alph.byte_at(to_usize(rng_next(inout rng) & 3u64)))
    }
    sa_list.push(String.from_utf8_range(ba, 0usize, ba.len()) else panic("utf8"))
    sb_list.push(String.from_utf8_range(bb, 0usize, bb.len()) else panic("utf8"))
  }
  var b_dp = 0xffffffffffffffffu64
  var b_myers = 0xffffffffffffffffu64
  var s1 = 0usize
  var s2 = 0usize
  for _ in 0usize..3usize {
    let t0 = monotonic_ns()
    for i in 0usize..2000usize { s1 += dp_edit_distance(sa_list[i], sb_list[i]) }
    let dt0 = monotonic_ns() - t0
    if dt0 < b_dp { b_dp = dt0 }
    let t1 = monotonic_ns()
    for i in 0usize..2000usize { s2 += edit_distance(sa_list[i], sb_list[i]) }
    let dt1 = monotonic_ns() - t1
    if dt1 < b_myers { b_myers = dt1 }
  }
  assert s1 == s2
  println("edit_distance_64B_x2k_vs_DP " + String.from_u64(b_dp / 1000u64) + " " + String.from_u64(b_myers / 1000u64))

  // UnionFind 200k unions + 200k finds
  let tu0 = monotonic_ns()
  var uf = UnionFind.new(200000usize)
  for i in 0usize..199999usize { let _ = uf.union(i, (i * 37usize + 1usize) % 200000usize) }
  var uf_sum = 0usize
  for i in 0usize..200000usize { uf_sum += uf.find(i) }
  let tu1 = monotonic_ns()
  println("union_find_200k_ops " + String.from_u64((tu1 - tu0) / 1000u64) + " " + String.from_u64(to_u64(uf_sum & 1usize)))

  // Dijkstra on 10k nodes / 40k edges
  let dv = 10000usize
  var dadj: List[List[(USize, U64)]] = List.with_capacity(dv)
  for _ in 0usize..dv { dadj.push(List.empty()) }
  for u in 0usize..dv {
    for _ in 0usize..4usize {
      let v = to_usize(rng_next(inout rng) % to_u64(dv))
      let w = (rng_next(inout rng) % 1000u64) + 1u64
      dadj[u].push((v, w))
    }
  }
  let td0 = monotonic_ns()
  let dists = dijkstra(dadj, 0usize)
  let td1 = monotonic_ns()
  assert dists.len() == dv
  println("dijkstra_10kV_40kE " + String.from_u64((td1 - td0) / 1000u64) + " 0")

  // Toposort on 50k nodes / 150k edges
  let tv = 50000usize
  var tadj: List[List[USize]] = List.with_capacity(tv)
  for _ in 0usize..tv { tadj.push(List.empty()) }
  for i in 0usize..tv {
    for step in 1usize..4usize {
      if i + step < tv { tadj[i].push(i + step) }
    }
  }
  let tt0 = monotonic_ns()
  let ord = toposort(tadj) else panic("topo")
  let tt1 = monotonic_ns()
  assert ord.len() == tv
  println("toposort_50kV_150kE " + String.from_u64((tt1 - tt0) / 1000u64) + " 0")
}
'''


def run_benchmarks(compiler: Path, baseline: Path, td: Path):
    print("\n=== 4. A/B Benchmarks (Baseline vs Wave 28) ===")
    src_ab = td / "bench_ab.swt"
    src_ab.write_text(BENCH_AB_SRC)
    b_new = td / "bench_new"
    subprocess.run([str(compiler), "build", str(src_ab), "--release", "--no-cache", "-o", str(b_new)], check=True)
    out_new = dict(l.split() for l in subprocess.check_output([str(b_new)], text=True).strip().splitlines())

    if baseline.exists():
        b_base = td / "bench_base"
        subprocess.run([str(baseline), "build", str(src_ab), "--release", "--no-cache", "-o", str(b_base)], check=True)
        out_base = dict(l.split() for l in subprocess.check_output([str(b_base)], text=True).strip().splitlines())
        print(f"  {'Benchmark':<28} {'Base (us)':>10} {'New (us)':>10} {'Speedup':>9}")
        print("  " + "-" * 60)
        for k in out_new:
            bv, nv = int(out_base[k]), int(out_new[k])
            print(f"  {k:<28} {bv:>10} {nv:>10} {bv / max(nv, 1):>8.2f}x")
    else:
        print(f"  (baseline {baseline} not found; reporting new timings only)")
        for k, v in out_new.items():
            print(f"  {k:<28} {int(v):>10} us")

    print("\n=== 5. New Algorithms Benchmarks (Wave 28) ===")
    src_new = td / "bench_new_algos.swt"
    src_new.write_text(BENCH_NEW_SRC)
    b_na = td / "bench_na"
    subprocess.run([str(compiler), "build", str(src_new), "--release", "--no-cache", "-o", str(b_na)], check=True)
    for line in subprocess.check_output([str(b_na)], text=True).strip().splitlines():
        name, a, b = line.split()
        av, bv = int(a), int(b)
        if "_vs_" in name:
            print(f"  {name:<30} baseline={av:>7} us  new={bv:>7} us  ({av / max(bv, 1):.2f}x faster)")
        else:
            print(f"  {name:<30} {av:>7} us")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", type=Path, default=ROOT / "build" / "sweat-stage2")
    ap.add_argument("--baseline", type=Path, default=Path("/tmp/sweat-pre-c6"))
    ap.add_argument("--bench", action="store_true")
    args = ap.parse_args()

    with tempfile.TemporaryDirectory() as tmp:
        td = Path(tmp)

        print("=== 1. Core Algorithms Correctness & 3-Target Parity (0 Heap Leaks) ===")
        src = td / "correctness.swt"
        src.write_text(CORRECTNESS_SRC)

        # x86-64 release
        exe_rel = td / "corr_x64_rel"
        subprocess.run([str(args.compiler), "build", str(src), "--release", "--no-cache", "-o", str(exe_rel)], check=True)
        assert_zero_libc_pie(str(exe_rel))
        out_rel = subprocess.check_output([str(exe_rel)], text=True).strip()
        check(out_rel == "WAVE28_CORE_OK", "x86-64 --release correctness + 0 leaks + zero-libc PIE")

        # x86-64 --no-opt
        exe_noopt = td / "corr_x64_noopt"
        subprocess.run([str(args.compiler), "build", str(src), "--no-opt", "--no-cache", "-o", str(exe_noopt)], check=True)
        out_noopt = subprocess.check_output([str(exe_noopt)], text=True).strip()
        check(out_noopt == "WAVE28_CORE_OK", "x86-64 --no-opt correctness + 0 leaks")

        # aarch64-linux (QEMU)
        exe_arm = td / "corr_arm64"
        subprocess.run(
            [str(args.compiler), "build", str(src), "--release", "--no-cache", "--target", "aarch64-linux", "-o", str(exe_arm)],
            check=True,
        )
        assert_zero_libc_pie(str(exe_arm))
        if QEMU:
            out_arm = subprocess.check_output([QEMU, str(exe_arm)], text=True).strip()
            check(out_arm == "WAVE28_CORE_OK", "aarch64-linux (QEMU) correctness + 0 leaks + zero-libc PIE")
        else:
            check(True, "aarch64-linux cross-build + zero-libc PIE (QEMU unavailable)")

        # wasm32 (Node WASI)
        exe_wasm = td / "corr.wasm"
        subprocess.run(
            [str(args.compiler), "build", str(src), "--release", "--no-cache", "--target", "wasm32", "-o", str(exe_wasm)],
            check=True,
        )
        if NODE:
            proc = run_wasm_wasi(str(exe_wasm))
            check(
                proc.returncode == 0 and proc.stdout.strip() == "WAVE28_CORE_OK",
                "wasm32 (Node WASI) correctness + 0 leaks",
                proc.stderr,
            )
        else:
            check(True, "wasm32 cross-build (Node unavailable)")

        # Large n > 262144 radix sort paths (x86-64 release)
        src_lg = td / "large_radix.swt"
        src_lg.write_text(LARGE_RADIX_SRC)
        exe_lg = td / "large_radix"
        subprocess.run([str(args.compiler), "build", str(src_lg), "--release", "--no-cache", "-o", str(exe_lg)], check=True)
        out_lg = subprocess.check_output([str(exe_lg)], text=True).strip()
        check(out_lg == "WAVE28_LARGE_OK", "large n=300k radix sorts (8+12+12 L1 & 3-pass L1) + 0 leaks")

        print("\n=== 2. Differential Float Formatting & std.math ULP Verification ===")
        test_float_differential_and_math_ulp(args.compiler, td)

        print("\n=== 3. vector-search HNSW Recall & Scratch Reuse ===")
        test_hnsw_recall_and_allocs(args.compiler, td)

        if args.bench:
            run_benchmarks(args.compiler, args.baseline, td)

    print(f"\nSummary: {PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
