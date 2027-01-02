#!/usr/bin/env python3
"""Verify std.collections.sort_u32_indices stability, tie order, key widths,
edge sizes, compact allocations, and multi-target parity."""
import argparse
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SWEAT = ROOT / "build" / "sweat-stage2"
sys.path.insert(0, str(ROOT / "tests"))
from test_backends import QEMU, run_wasm_wasi

TEST_SRC = r'''@forbid(unsafe)
module test_sort_u32_indices
use std.collections (sort_u32_indices)
use std.io (println)
use std.rt (heap_alloc_count, heap_live_count, to_int, to_u32, to_usize, wrapping_add, wrapping_mul, wrapping_sub)

fn mask_for(bits: U32) -> U32 {
  if bits == 0u32 { 0u32 }
  else if bits >= 32u32 { 0xffffffffu32 }
  else { (1u32 << bits) - 1u32 }
}

fn check_case(keys: List[U32], desc: Bool) {
  let n = keys.len()
  let snap = keys
  let order = sort_u32_indices(keys, desc)
  assert order.len() == n
  for i in 0usize..n { assert keys[i] == snap[i] }
  if n == 0usize { return }
  var seen: List[U8] = List.filled(n, 0u8)
  for idx in order {
    let u = to_usize(idx)
    assert u < n
    assert seen[u] == 0u8
    seen[u] = 1u8
  }
  for i in 1usize..n {
    let a = order[i - 1usize]
    let b = order[i]
    let ka = keys[to_usize(a)]
    let kb = keys[to_usize(b)]
    assert ka <= kb
    if ka == kb {
      if desc { assert a > b } else { assert a < b }
    }
  }
}

fn build_case(bits: U32, n: USize, shape: Int, seed0: U32) -> List[U32] {
  let mask = mask_for(bits)
  var keys: List[U32] = List.with_capacity(n)
  var seed = seed0
  let maxv = mask
  for i in 0usize..n {
    seed = wrapping_add(wrapping_mul(seed, 1664525u32), 1013904223u32)
    let v = match shape {
      0 { seed & mask }
      1 { maxv }
      2 { to_u32(i) & mask }
      3 { wrapping_sub(maxv, to_u32(i)) & mask }
      4 { (seed % 5u32) & mask }
      5 { if i % 2usize == 0usize { 0u32 } else { maxv } }
      6 { (to_u32(i) / 7u32) & mask }
      _ { wrapping_sub(maxv, to_u32(i / 7usize)) & mask }
    }
    keys.push(v)
  }
  keys
}

fn check_widths() {
  let widths = [0u32, 1u32, 2u32, 4u32, 7u32, 8u32, 11u32, 12u32, 13u32, 15u32, 16u32, 17u32, 20u32, 24u32, 25u32, 31u32, 32u32]
  let sizes = [0usize, 1usize, 2usize, 3usize, 7usize, 16usize, 31usize, 32usize, 63usize, 64usize, 65usize, 255usize, 256usize, 257usize, 1024usize]
  for w in widths {
    for n in sizes {
      for shape in 0..8 {
        let keys = build_case(w, n, shape, 0x9e3779b9u32 ^ w ^ to_u32(n))
        check_case(keys, false)
        check_case(keys, true)
      }
    }
  }
}

fn check_small_16() {
  var keys: List[U32] = List.empty()
  keys.push(0xffffu32)
  keys.push(1u32)
  let a0 = heap_alloc_count()
  let asc = sort_u32_indices(keys, false)
  let a1 = heap_alloc_count()
  assert a1 - a0 <= 2u64
  assert asc.len() == 2usize
  assert asc[0usize] == 1u32 && asc[1usize] == 0u32
  let desc = sort_u32_indices(keys, true)
  assert desc[0usize] == 1u32 && desc[1usize] == 0u32
  var eq: List[U32] = List.empty()
  eq.push(0xffffu32)
  eq.push(0xffffu32)
  let ea = sort_u32_indices(eq, false)
  assert ea[0usize] == 0u32 && ea[1usize] == 1u32
  let ed = sort_u32_indices(eq, true)
  assert ed[0usize] == 1u32 && ed[1usize] == 0u32
}

// First size past insertion sort. Include high bits that alias low histogram
// buckets, both sides of each counting threshold and non-distinct indices.
fn check_bucket_boundaries() {
  for high in [0u32, 1u32, 4095u32, 4096u32, 65535u32, 65536u32, 0xffffffffu32] {
    var keys: List[U32] = List.filled(65usize, high)
    check_case(keys, false)
    check_case(keys, true)
    for i in 0usize..keys.len() {
      if i % 3usize == 0usize { keys[i] = 0u32 }
      if i % 3usize == 1usize { keys[i] = high & 4095u32 }
    }
    check_case(keys, false)
    check_case(keys, true)
  }
}

fn check_large_12() {
  let n = 100000usize
  var keys: List[U32] = List.with_capacity(n)
  var seed = 0x12345u32
  for _ in 0usize..n {
    seed = wrapping_add(wrapping_mul(seed, 1664525u32), 1013904223u32)
    keys.push(seed >> 20u32)
  }
  let a0 = heap_alloc_count()
  let asc = sort_u32_indices(keys, false)
  let a1 = heap_alloc_count()
  assert a1 - a0 <= 4u64
  assert asc.len() == n
  for i in 1usize..n {
    let a = asc[i - 1usize]
    let b = asc[i]
    let ka = keys[to_usize(a)]
    let kb = keys[to_usize(b)]
    assert ka <= kb
    if ka == kb { assert a < b }
  }
  let desc = sort_u32_indices(keys, true)
  assert desc.len() == n
  for i in 1usize..n {
    let a = desc[i - 1usize]
    let b = desc[i]
    let ka = keys[to_usize(a)]
    let kb = keys[to_usize(b)]
    assert ka <= kb
    if ka == kb { assert a > b }
  }
}

fn check_large_16() {
  let n = 100000usize
  var keys: List[U32] = List.with_capacity(n)
  var seed = 0x54321u32
  for _ in 0usize..n {
    seed = wrapping_add(wrapping_mul(seed, 1664525u32), 1013904223u32)
    keys.push(seed >> 16u32)
  }
  let a0 = heap_alloc_count()
  let order = sort_u32_indices(keys, false)
  let a1 = heap_alloc_count()
  assert a1 - a0 <= 4u64
  assert order.len() == n
  for i in 1usize..n {
    let a = order[i - 1usize]
    let b = order[i]
    let ka = keys[to_usize(a)]
    let kb = keys[to_usize(b)]
    assert ka <= kb
    if ka == kb { assert a < b }
  }
}

fn check_large_32() {
  let n = 100000usize
  var keys: List[U32] = List.with_capacity(n)
  var seed = 0xabcdef01u32
  for _ in 0usize..n {
    seed = wrapping_add(wrapping_mul(seed, 1664525u32), 1013904223u32)
    keys.push(seed)
  }
  let order = sort_u32_indices(keys, true)
  assert order.len() == n
  for i in 1usize..n {
    let a = order[i - 1usize]
    let b = order[i]
    let ka = keys[to_usize(a)]
    let kb = keys[to_usize(b)]
    assert ka <= kb
    if ka == kb { assert a > b }
  }
}

fn main() io {
  check_widths()
  check_small_16()
  check_bucket_boundaries()
  check_large_12()
  check_large_16()
  check_large_32()
  assert heap_live_count() == 0
  println("SORT_U32_INDICES_ALL_OK")
}
'''


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=SWEAT)
    compiler = parser.parse_args().compiler.resolve()
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "test_sort_u32_indices.swt"
        src.write_text(TEST_SRC)
        for target, extra in [
            ("x86_64-linux", ["--release"]),
            ("x86_64-linux", ["--no-opt"]),
            ("aarch64-linux", ["--release"]),
            ("wasm32", ["--release"]),
        ]:
            out = Path(td) / f"sortidx_{target}_{extra[0].strip('-')}"
            if target == "wasm32":
                out = out.with_suffix(".wasm")
            cmd = [str(compiler), "build", "--no-cache", *extra, "--target", target, "-o", str(out), str(src)]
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
            assert "SORT_U32_INDICES_ALL_OK" in stdout, stdout
            print(f"[PASS] {target} {extra[0]}")


if __name__ == "__main__":
    main()
