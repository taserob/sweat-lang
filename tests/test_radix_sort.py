#!/usr/bin/env python3
"""Verify upgraded std.collections radix sorts (sort_ints, sort_u64s, sort_u32s, sort_u64_pairs)
across x86-64, AArch64, and WASM32, plus measure throughput."""
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SWEAT = ROOT / "build" / "sweat-stage2"
sys.path.insert(0, str(ROOT / "tests"))
from test_backends import QEMU, run_wasm_wasi

TEST_SRC = r'''@forbid(unsafe)
module test_radix
use std.collections (sort_ints, sort_u64s, sort_u32s, sort_u64_pairs)
use std.rt (heap_live_count, to_int, to_u32, to_u64, to_usize, wrapping_add, wrapping_mul)
use std.time (monotonic_ns)
use std.io (println)

fn check_ints() {
  for n in [0usize, 1usize, 2usize, 17usize, 255usize, 256usize, 257usize, 1025usize] {
    for shape in 0..8 {
      var xs: List[Int] = List.empty()
      var seed = 1337 + shape * 97 + to_int(n)
      for i in 0usize..n {
        seed = (seed * 48271) % 2147483647
        let v = match shape {
          0 { seed - 1073741824 }
          1 { (seed % 256) - 128 }
          2 { to_int(i) }
          3 { -to_int(i) }
          // Trigger 32-bit -> 64-bit adaptive backfill mid-array!
          4 { if i == n / 2usize { (seed << 33) ^ 1234567 } else { seed - 1073741824 } }
          // Negative 64-bit promotion at very last element
          5 { if i + 1usize == n { -9223372036854775807 - 1 } else { (seed % 500) - 250 } }
          // Constant upper/middle bytes (skip optimization)
          6 { 0x123400000000 + (seed % 65536) }
          _ { if i % 2usize == 0usize { 9223372036854775807 } else { -9223372036854775807 - 1 } }
        }
        xs.push(v)
      }
      // Keep shared CoW snapshot to prove sort_ints detaches safely
      let snap = xs
      var sum_before = 0
      for x in snap { sum_before = sum_before ^ x }
      sort_ints(inout xs)
      assert xs.len() == n
      var sum_after = 0
      for i in 0usize..n {
        sum_after = sum_after ^ xs[i]
        if i > 0usize { assert xs[i - 1usize] <= xs[i] }
      }
      assert sum_before == sum_after
      // Ensure snapshot was untouched
      var snap_xor = 0
      for x in snap { snap_xor = snap_xor ^ x }
      assert snap_xor == sum_before
    }
  }
}

fn check_u64s() {
  for n in [0usize, 1usize, 255usize, 256usize, 257usize, 1025usize] {
    for shape in 0..6 {
      var xs: List[U64] = List.empty()
      var seed = 4242u64 + to_u64(shape * 31) + to_u64(n)
      for i in 0usize..n {
        seed = wrapping_add(wrapping_mul(seed, 6364136223846793005u64), 1442695040888963407u64)
        let v = match shape {
          0 { seed & 0xFFFFFFFFu64 }
          1 { seed & 0xFFu64 }
          2 { to_u64(i) }
          3 { 1000000u64 - to_u64(i) }
          // Mid-array 32->64 bit transition
          4 { if i == n / 2usize { 0xFFFFFFFFFFFFFFFFu64 } else { seed & 0xFFFFu64 } }
          _ { seed }
        }
        xs.push(v)
      }
      let snap = xs
      var x0 = 0u64
      for v in snap { x0 = x0 ^ v }
      sort_u64s(inout xs)
      assert xs.len() == n
      var x1 = 0u64
      for i in 0usize..n {
        x1 = x1 ^ xs[i]
        if i > 0usize { assert xs[i - 1usize] <= xs[i] }
      }
      assert x0 == x1
    }
  }
}

fn check_u32s() {
  for n in [0usize, 1usize, 255usize, 256usize, 257usize, 1025usize] {
    for shape in 0..5 {
      var xs: List[U32] = List.empty()
      var seed = 9191u32 + to_u32(shape * 17) + to_u32(n)
      for i in 0usize..n {
        seed = wrapping_add(wrapping_mul(seed, 1664525u32), 1013904223u32)
        let v = match shape {
          0 { seed }
          1 { seed & 0xFFu32 }
          2 { to_u32(i) }
          3 { 500000u32 - to_u32(i) }
          _ { 0xAB000000u32 | (seed & 0xFFFFu32) }
        }
        xs.push(v)
      }
      var x0 = 0u32
      for v in xs { x0 = x0 ^ v }
      sort_u32s(inout xs)
      var x1 = 0u32
      for i in 0usize..n {
        x1 = x1 ^ xs[i]
        if i > 0usize { assert xs[i - 1usize] <= xs[i] }
      }
      assert x0 == x1
    }
  }
}

fn check_u64_pairs_stability() {
  // Verify stability: duplicate keys MUST preserve exact original index order!
  for n in [0usize, 1usize, 32usize, 64usize, 65usize, 513usize, 2048usize] {
    var keys: List[U64] = List.empty()
    var vals: List[USize] = List.empty()
    var seed = 777u64 + to_u64(n)
    for i in 0usize..n {
      seed = wrapping_add(wrapping_mul(seed, 6364136223846793005u64), 1u64)
      // Deliberately create collisions AND 64-bit keys
      let k = if i % 7usize == 0usize { (seed & 0xFFu64) | 0xCAFE000000000000u64 } else { seed & 0x3Fu64 }
      keys.push(k)
      vals.push(i)
    }
    let k_snap = keys
    sort_u64_pairs(inout keys, inout vals)
    assert keys.len() == n && vals.len() == n
    for i in 0usize..n {
      assert keys[i] == k_snap[vals[i]]
      if i > 0usize {
        assert keys[i - 1usize] <= keys[i]
        if keys[i - 1usize] == keys[i] {
          // Strict stability check
          assert vals[i - 1usize] < vals[i]
        }
      }
    }
  }
}

fn bench_radix() io {
  let n = 200000usize
  var ints: List[Int] = List.with_capacity(n)
  var u64s: List[U64] = List.with_capacity(n)
  var u32s: List[U32] = List.with_capacity(n)
  var pk: List[U64] = List.with_capacity(n)
  var pv: List[USize] = List.with_capacity(n)
  var seed = 71
  for i in 0usize..n {
    seed = (seed * 48271) % 2147483647
    ints.push(seed - 1073741824)
    u64s.push((to_u64(seed) << 32u64) ^ to_u64(i))
    u32s.push(to_u32(seed))
    pk.push(to_u64(seed))
    pv.push(i)
  }
  let t0 = monotonic_ns()
  sort_ints(inout ints)
  let t1 = monotonic_ns()
  sort_u64s(inout u64s)
  let t2 = monotonic_ns()
  sort_u32s(inout u32s)
  let t3 = monotonic_ns()
  sort_u64_pairs(inout pk, inout pv)
  let t4 = monotonic_ns()
  let d0 = (t1 - t0) / 1000u64
  let d1 = (t2 - t1) / 1000u64
  let d2 = (t3 - t2) / 1000u64
  let d3 = (t4 - t3) / 1000u64
  println("BENCH sort_ints(200k): {d0} us")
  println("BENCH sort_u64s(200k): {d1} us")
  println("BENCH sort_u32s(200k): {d2} us")
  println("BENCH sort_u64_pairs(200k): {d3} us")
}

fn main() io {
  check_ints()
  check_u64s()
  check_u32s()
  check_u64_pairs_stability()
  bench_radix()
  assert heap_live_count() == 0
  println("RADIX_ALL_OK")
}
'''


def main():
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "test_radix.swt"
        src.write_text(TEST_SRC)
        for target, extra in [
            ("x86_64-linux", ["--release"]),
            ("x86_64-linux", ["--no-opt"]),
            ("aarch64-linux", ["--release"]),
            ("wasm32", ["--release"]),
        ]:
            out = Path(td) / f"radix_{target}_{extra[0].strip('-')}"
            if target == "wasm32":
                out = out.with_suffix(".wasm")
            cmd = [str(SWEAT), "build", "--no-cache", *extra, "--target", target, "-o", str(out), str(src)]
            subprocess.run(cmd, check=True)
            if target == "wasm32":
                res = run_wasm_wasi(str(out))
                stdout = res.stdout
                assert res.returncode == 0, res.stderr
            elif target == "aarch64-linux":
                res = subprocess.run([QEMU, str(out)], capture_output=True, text=True, check=True)
                stdout = res.stdout
            else:
                res = subprocess.run([str(out)], capture_output=True, text=True)
                assert res.returncode == 0, f"rc={res.returncode} stdout={res.stdout} stderr={res.stderr}"
                stdout = res.stdout
            assert "RADIX_ALL_OK" in stdout, stdout
            print(f"[PASS] {target} {extra[0]}")
            if target == "x86_64-linux" and extra[0] == "--release":
                for line in stdout.splitlines():
                    if line.startswith("BENCH"):
                        print(" ", line)


if __name__ == "__main__":
    main()
