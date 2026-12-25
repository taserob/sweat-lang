#!/usr/bin/env python3
"""Round 1-C (WASM32 Round 2) verification & A/B benchmark suite.

Tests & benchmarks:
  1. Portable zero-frame register-promoted Self-TCO (loop + br, zero 0x12 tail-call):
     500,000-deep recursion (gcd, sum_tail, fib_tail, 3-way parallel swap,
     match-arm TCO, direct-export i32 TCO, ref-param TCO), non-tail/mutual
     fallback, defer & owned-drop preservation, bytecode calls==0 & globals==0,
     exact x86-64 / --release / --no-opt parity.
  2. WASM32 Integer SIMD128 auto-vectorization (i8x16 / i32x4 / i64x2 / v128):
     I32, U32, I64, U64, U8 elementwise xor/and/or (binary + scalar),
     wrapping_add/sub/mul, wrapping sum & xor/or/and reductions, for + while,
     List + fixed array, empty/odd/unaligned lengths, in-place aliasing,
     OOB & negative-start traps, --no-simd disable, bit-exact x86-64 parity.
  3. Peephole i32 memop offset folding, statement-form `if` -> `select` with
     trap preservation, 4x unrolled bit-exact rt_hash_bytes, minimal binary
     size invariants (add.wasm <= 83 B, hello.wasm <= 226 B), and chess.wasm
     size & interleaved speed vs pre-C7 baseline AND Clang -O3.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_COMPILER = ROOT / "build" / "sweat-stage2"
sys.path.insert(0, str(ROOT / "tests"))
import test_wasm_l4_speed_size as l4  # noqa: E402
import test_wave26_wasm_speed_size as w26  # noqa: E402


def build_bin(compiler: pathlib.Path, src: pathlib.Path, out: pathlib.Path, extra: list[str]) -> bytes:
    cmd = [str(compiler), "build", str(src), "--no-cache", "-o", str(out), *extra]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"build failed ({' '.join(cmd)}):\n{r.stdout}\n{r.stderr}")
    return out.read_bytes()


def run_node(js: str) -> str:
    r = subprocess.run(["node", "-e", js], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"node failed:\n{r.stdout}\n{r.stderr}")
    return r.stdout.strip()


TCO_EXPORT_SRC = r"""
module r1c_tco
use std.rt (wrapping_add, wrapping_mul, to_u64)

export "C" fn gcd_tco(a: U64, b: U64) -> U64 {
  if b == 0u64 { a } else { gcd_tco(b, a % b) }
}

export "C" fn sum_tail(n: U64, acc: U64) -> U64 {
  if n == 0u64 { return acc }
  sum_tail(n - 1u64, wrapping_add(acc, n))
}

export "C" fn fib_tail(n: U64, a: U64, b: U64) -> U64 {
  if n == 0u64 { a } else { fib_tail(n - 1u64, b, wrapping_add(a, b)) }
}

export "C" fn swap3(n: U64, a: U64, b: U64, c: U64) -> U64 {
  if n == 0u64 {
    wrapping_add(wrapping_add(wrapping_mul(a, 100u64), wrapping_mul(b, 10u64)), c)
  } else {
    swap3(n - 1u64, b, c, a)
  }
}

export "C" fn match_tail(n: U64, acc: U64) -> U64 {
  match n {
    0u64 { acc }
    1u64 { wrapping_add(acc, 1u64) }
    _ { match_tail(n - 1u64, wrapping_add(acc, n)) }
  }
}

export "C" fn gcd_i32(a: I32, b: I32) -> I32 {
  if b == 0i32 { a } else { gcd_i32(b, a % b) }
}

export "C" fn sum_i32_tco(n: I32, acc: I32) -> I32 {
  if n <= 0i32 { acc } else { sum_i32_tco(n - 1i32, wrapping_add(acc, n)) }
}

fn ref_sum_tco(ref arr: [U64; 8], idx: U64, acc: U64) -> U64 {
  if idx >= 8u64 { acc } else { ref_sum_tco(arr, idx + 1u64, wrapping_add(acc, arr[idx])) }
}

export "C" fn run_ref_tco(base: U64) -> U64 {
  let arr: [U64; 8] = [base, base + 1u64, base + 2u64, base + 3u64, base + 4u64, base + 5u64, base + 6u64, base + 7u64]
  ref_sum_tco(arr, 0u64, 0u64)
}

fn is_even(n: U64) -> U64 {
  if n == 0u64 { 1u64 } else { is_odd(n - 1u64) }
}

fn is_odd(n: U64) -> U64 {
  if n == 0u64 { 0u64 } else { is_even(n - 1u64) }
}

export "C" fn mutual_even(n: U64) -> U64 {
  is_even(n)
}

export "C" fn fact_nontail(n: U64) -> U64 {
  if n <= 1u64 { 1u64 } else { wrapping_mul(n, fact_nontail(n - 1u64)) }
}

fn defer_rec(n: U64, inout log: U64) -> U64 {
  defer { log = wrapping_add(wrapping_mul(log, 10u64), n) }
  if n == 0u64 { return 0u64 }
  defer_rec(n - 1u64, inout log)
}

export "C" fn test_defer_order(n: U64) -> U64 {
  var log: U64 = 0u64
  let _ = defer_rec(n, inout log)
  log
}
"""

TCO_DROP_SRC = r"""
module r1c_tco_drop
use std.io (println)
use std.rt (wrapping_add, to_int)

fn str_tco(n: Int, s: String, acc: Int) -> Int {
  if n <= 0 { return acc + to_int(s.len()) }
  let next_s = if (n & 1) == 0 { "ab" } else { "cde" }
  str_tco(n - 1, next_s, wrapping_add(acc, to_int(s.len())))
}

fn main() io {
  println("{str_tco(200, \"start\", 0)}")
}
"""

INT_SIMD_PARITY_SRC = r"""
module r1c_int_simd
use std.rt (wrapping_add, wrapping_sub, wrapping_mul, to_u8, to_i32, to_u32, to_u64, to_int)
use std.io (println)

fn u8_xor_bin(ref a: List[U8], ref b: List[U8], inout c: List[U8], lo: USize, hi: USize) {
  for i in lo..hi { c[i] = a[i] ^ b[i] }
}

fn u8_and_k(inout a: List[U8], k: U8, n: USize) {
  var i: USize = 0usize
  while i < n { a[i] = a[i] & k; i += 1usize }
}

fn u8_or_alias(inout a: List[U8], k: U8, n: USize) {
  for i in 0usize..n { a[i] = a[i] | k }
}

fn u8_wadd_bin(ref a: List[U8], ref b: List[U8], inout c: List[U8], n: USize) {
  for i in 0usize..n { c[i] = wrapping_add(a[i], b[i]) }
}

fn u8_wsub_k(inout a: List[U8], k: U8, n: USize) {
  for i in 0usize..n { a[i] = wrapping_sub(a[i], k) }
}

fn u8_red_wadd(ref a: List[U8], n: USize) -> U8 {
  var acc: U8 = 7u8
  for i in 0usize..n { acc = wrapping_add(acc, a[i]) }
  acc
}

fn u8_red_xor(ref a: List[U8], n: USize) -> U8 {
  var acc: U8 = 0x5au8
  var i: USize = 0usize
  while i < n { acc = acc ^ a[i]; i += 1usize }
  acc
}

fn u8_red_and_or(ref a: List[U8], n: USize) -> U64 {
  var ra: U8 = 0xffu8
  var ro: U8 = 0u8
  for i in 0usize..n { ra = ra & a[i] }
  for i in 0usize..n { ro = ro | a[i] }
  to_u64(ra) * 256u64 + to_u64(ro)
}

fn i32_wadd_bin(ref a: List[I32], ref b: List[I32], inout c: List[I32], lo: Int, hi: Int) {
  for i in lo..hi { c[i] = wrapping_add(a[i], b[i]) }
}

fn i32_wsub_bin(ref a: List[I32], ref b: List[I32], inout c: List[I32], n: USize) {
  var i: USize = 0usize
  while i < n { c[i] = wrapping_sub(a[i], b[i]); i += 1usize }
}

fn i32_xor_k(inout a: List[I32], k: I32, n: USize) {
  for i in 0usize..n { a[i] = a[i] ^ k }
}

fn i32_red_wadd(ref a: List[I32], n: USize) -> I32 {
  var acc: I32 = -17i32
  for i in 0usize..n { acc = wrapping_add(acc, a[i]) }
  acc
}

fn i32_red_xor(ref a: List[I32], n: USize) -> I32 {
  var acc: I32 = 0x12345678i32
  var i: USize = 0usize
  while i < n { acc = acc ^ a[i]; i += 1usize }
  acc
}

fn u32_wmul_bin(ref a: List[U32], ref b: List[U32], inout c: List[U32], n: USize) {
  for i in 0usize..n { c[i] = wrapping_mul(a[i], b[i]) }
}

fn u32_red_wadd(ref a: List[U32], n: USize) -> U32 {
  var acc: U32 = 0xfffffff0u32
  for i in 0usize..n { acc = wrapping_add(acc, a[i]) }
  acc
}

fn i64_wadd_alias(inout a: List[Int], ref b: List[Int], n: USize) {
  for i in 0usize..n { a[i] = wrapping_add(a[i], b[i]) }
}

fn i64_red_wadd(ref a: List[Int], n: USize) -> Int {
  var acc: Int = 123
  var i: USize = 0usize
  while i < n { acc = wrapping_add(acc, a[i]); i += 1usize }
  acc
}

fn u64_xor_bin(ref a: List[U64], ref b: List[U64], inout c: List[U64], n: USize) {
  for i in 0usize..n { c[i] = a[i] ^ b[i] }
}

fn u64_wsub_bin(ref a: List[U64], ref b: List[U64], inout c: List[U64], n: USize) {
  for i in 0usize..n { c[i] = wrapping_sub(a[i], b[i]) }
}

fn u64_red_xor(ref a: List[U64], n: USize) -> U64 {
  var acc: U64 = 0xdeadbeefcafebabeu64
  for i in 0usize..n { acc = acc ^ a[i] }
  acc
}

fn u64_red_wadd(ref a: List[U64], n: USize) -> U64 {
  var acc: U64 = 0xfffffffffffffff0u64
  for i in 0usize..n { acc = wrapping_add(acc, a[i]) }
  acc
}

fn arr_u32_xor_wadd(ref a: [U32; 19], ref b: [U32; 19], inout c: [U32; 19]) -> U32 {
  for i in 0usize..19usize { c[i] = wrapping_add(a[i], b[i]) }
  for i in 0usize..19usize { c[i] = c[i] ^ 0xa5a55a5au32 }
  var acc: U32 = 0u32
  for i in 0usize..19usize { acc = wrapping_add(acc, c[i]) }
  acc
}

fn main() io {
  let lens: [USize; 11] = [0usize, 1usize, 2usize, 3usize, 4usize, 7usize, 8usize, 15usize, 16usize, 17usize, 65usize]
  for li in 0usize..11usize {
    let n = lens[li]
    var a8: List[U8] = []
    var b8: List[U8] = []
    var c8: List[U8] = []
    var ai32: List[I32] = []
    var bi32: List[I32] = []
    var ci32: List[I32] = []
    var au32: List[U32] = []
    var bu32: List[U32] = []
    var cu32: List[U32] = []
    var ai64: List[Int] = []
    var bi64: List[Int] = []
    var au64: List[U64] = []
    var bu64: List[U64] = []
    var cu64: List[U64] = []
    for i in 0usize..n {
      let ui = to_u64(i)
      a8.push(to_u8((ui * 37u64 + 13u64) & 255u64))
      b8.push(to_u8((ui * 73u64 + 211u64) & 255u64))
      c8.push(0u8)
      ai32.push(to_i32(wrapping_sub(wrapping_mul(ui, 1000003u64), 0x40000000u64)))
      bi32.push(to_i32(wrapping_add(wrapping_mul(ui, 2000003u64), 0x3fffffffu64)))
      ci32.push(0i32)
      au32.push(to_u32(wrapping_add(wrapping_mul(ui, 2654435761u64), 17u64)))
      bu32.push(to_u32(wrapping_add(wrapping_mul(ui, 2246822519u64), 99u64)))
      cu32.push(0u32)
      ai64.push(to_int(wrapping_mul(ui + 1u64, 0x1000000000000003u64)))
      bi64.push(to_int(wrapping_mul(ui + 2u64, 0x7000000000000005u64)))
      au64.push(wrapping_mul(ui + 1u64, 0x9e3779b97f4a7c15u64))
      bu64.push(wrapping_mul(ui + 3u64, 0xbf58476d1ce4e5b9u64))
      cu64.push(0u64)
    }
    let lo = if n > 2usize { 1usize } else { 0usize }
    u8_xor_bin(a8, b8, inout c8, lo, n)
    let r8_1 = u8_red_wadd(c8, n)
    u8_wadd_bin(a8, b8, inout c8, n)
    let r8_2 = u8_red_xor(c8, n)
    u8_and_k(inout c8, 0xf3u8, n)
    u8_or_alias(inout c8, 0x04u8, n)
    u8_wsub_k(inout c8, 19u8, n)
    let r8_3 = u8_red_and_or(c8, n)

    i32_wadd_bin(ai32, bi32, inout ci32, 0, to_int(n))
    let ri32_1 = i32_red_wadd(ci32, n)
    i32_wsub_bin(ai32, bi32, inout ci32, n)
    i32_xor_k(inout ci32, to_i32(0x55aa33ccu32), n)
    let ri32_2 = i32_red_xor(ci32, n)

    u32_wmul_bin(au32, bu32, inout cu32, n)
    let ru32_1 = u32_red_wadd(cu32, n)

    i64_wadd_alias(inout ai64, bi64, n)
    let ri64_1 = i64_red_wadd(ai64, n)

    u64_xor_bin(au64, bu64, inout cu64, n)
    let ru64_1 = u64_red_wadd(cu64, n)
    u64_wsub_bin(au64, bu64, inout cu64, n)
    let ru64_2 = u64_red_xor(cu64, n)

    println("{n}:{r8_1}:{r8_2}:{r8_3}:{ri32_1}:{ri32_2}:{ru32_1}:{ri64_1}:{ru64_1}:{ru64_2}")
  }
  var fa: [U32; 19] = [0u32; 19]
  var fb: [U32; 19] = [0u32; 19]
  var fc: [U32; 19] = [0u32; 19]
  for i in 0usize..19usize {
    fa[i] = to_u32(i * 1000001usize + 7usize)
    fb[i] = to_u32(i * 2000003usize + 19usize)
  }
  println("arr:{arr_u32_xor_wadd(fa, fb, inout fc)}")
}
"""

INT_SIMD_OOB_SRC = r"""
module r1c_simd_oob
use std.rt (wrapping_add)
fn bad(ref a: List[I32], n: USize) -> I32 {
  var acc: I32 = 0i32
  for i in 0usize..n { acc = wrapping_add(acc, a[i]) }
  acc
}
fn main() io {
  var a: List[I32] = [1i32, 2i32, 3i32, 4i32]
  let _ = bad(a, 5usize)
}
"""

INT_SIMD_NEG_SRC = r"""
module r1c_simd_neg
fn bad(ref a: List[U64], lo: Int, hi: Int) -> U64 {
  var acc: U64 = 0u64
  for i in lo..hi { acc = acc ^ a[i] }
  acc
}
fn main() io {
  var a: List[U64] = [1u64, 2u64, 3u64, 4u64]
  let _ = bad(a, -1, 4)
}
"""

PEEPHOLE_SELECT_SRC = r"""
module r1c_peep_sel
use std.rt (load_u64, store_u64, ptr_from_int, int_from_ptr, wrapping_add, to_u64, to_usize)

export "C" fn stmt_select_arith(c: U64, a: U64, b: U64) -> U64 {
  var x: U64 = a
  if c != 0u64 {
    x = wrapping_add(a, b)
  } else {
    x = a ^ b
  }
  if (c & 2u64) != 0u64 {
    x = wrapping_add(x, 17u64)
  }
  x
}

export "C" fn stmt_select_trap_safe(cond: Bool, a: Int, b: Int) -> Int {
  var x: Int = 99
  if cond {
    x = a / b
  } else {
    x = 42
  }
  x
}

export "C" fn offset_fold_rw(a: U64, b: U64, c: U64) -> U64 {
  var arr: [U64; 4] = [a, b, c, a ^ b]
  let s0 = unsafe {
    let p = int_from_ptr(addr_of(arr))
    store_u64(ptr_from_int(p + 16usize), 0usize, c ^ 123u64)
    wrapping_add(
      load_u64(ptr_from_int(p + 8usize), 0usize),
      load_u64(ptr_from_int(p + 16usize), 0usize)
    )
  }
  wrapping_add(s0, arr[3u64])
}
"""

HASH_PARITY_SRC = r"""
module r1c_hash
use std.io (println)

fn main() io {
  var m: Map[String, Int] = Map.empty()
  var s = ""
  var i = 0
  while i < 36 {
    (inout m).set(s, i * 17 + 3)
    s = s + "a"
    i += 1
  }
  (inout m).set("hello", 101)
  (inout m).set("hello_world_long_key_for_unrolled_fnv1a_hash", 202)
  var sum = 0
  var q = ""
  i = 0
  while i < 36 {
    sum += m.get(q).unwrap_or(-1000)
    q = q + "a"
    i += 1
  }
  sum += m.get("hello").unwrap_or(-1000)
  sum += m.get("hello_world_long_key_for_unrolled_fnv1a_hash").unwrap_or(-1000)
  sum += m.get("missing").unwrap_or(7)
  println("{sum}")
}
"""

BENCH_SRC = r"""
module r1c_bench
use std.rt (wrapping_add, wrapping_sub, wrapping_mul, to_u8, to_i32, to_u64, to_int)
use std.io (println)

fn sum_t(n: U64, acc: U64) -> U64 {
  if n == 0u64 { acc } else { sum_t(n - 1u64, wrapping_add(acc, n)) }
}

export fn bench_tco_sum() -> Int {
  to_int(sum_t(4000000u64, 0u64))
}

fn gcd_t(a: U64, b: U64) -> U64 {
  if b == 0u64 { a } else { gcd_t(b, a % b) }
}

export fn bench_tco_gcd() -> Int {
  var acc: U64 = 0u64
  var i: U64 = 1u64
  while i <= 200000u64 {
    acc = wrapping_add(acc, gcd_t(i * 997u64 + 13u64, i * 613u64 + 7u64))
    i += 1u64
  }
  to_int(acc)
}

export fn bench_simd_xor_u8() -> Int {
  let n: USize = 8192usize
  var a: List[U8] = []
  var b: List[U8] = []
  var c: List[U8] = []
  for i in 0usize..n {
    a.push(to_u8(i & 255usize))
    b.push(to_u8((i * 7usize + 3usize) & 255usize))
    c.push(0u8)
  }
  for _ in 0..4000 {
    for i in 0usize..n { c[i] = a[i] ^ b[i] }
    for i in 0usize..n { a[i] = c[i] ^ 0x5au8 }
  }
  var acc: U8 = 0u8
  for i in 0usize..n { acc = wrapping_add(acc, a[i]) }
  to_int(acc)
}

export fn bench_simd_wadd_i32() -> Int {
  let n: USize = 4096usize
  var a: List[I32] = []
  var b: List[I32] = []
  var c: List[I32] = []
  for i in 0usize..n {
    a.push(to_i32(i * 13usize + 5usize))
    b.push(to_i32(i * 29usize + 11usize))
    c.push(0i32)
  }
  for _ in 0..5000 {
    for i in 0usize..n { c[i] = wrapping_add(a[i], b[i]) }
    for i in 0usize..n { a[i] = wrapping_sub(c[i], b[i]) }
  }
  var acc: I32 = 0i32
  for i in 0usize..n { acc = wrapping_add(acc, c[i]) }
  to_int(acc)
}

export fn bench_simd_wsum_u64() -> Int {
  let n: USize = 4096usize
  var a: List[U64] = []
  for i in 0usize..n {
    a.push(wrapping_add(wrapping_mul(to_u64(i), 0x9e3779b97f4a7c15u64), 1u64))
  }
  var total: U64 = 0u64
  for _ in 0..6000 {
    var s: U64 = 0u64
    for i in 0usize..n { s = wrapping_add(s, a[i]) }
    total = total ^ s
  }
  to_int(total)
}

fn main() io {
  println("{bench_tco_sum()}")
}
"""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", type=pathlib.Path, default=DEFAULT_COMPILER)
    ap.add_argument("--baseline", type=pathlib.Path, default=None)
    ap.add_argument("--bench", action="store_true")
    args = ap.parse_args()
    compiler = args.compiler.resolve()

    with tempfile.TemporaryDirectory(prefix="sweat_r1c_") as td:
        tmp = pathlib.Path(td)
        runner = tmp / "wasi.js"
        runner.write_text(w26.WASI_JS)

        # ------------------------------------------------------------------
        # 1. Self-TCO (500,000-deep recursion, zero calls, zero 0x12, zero globals)
        # ------------------------------------------------------------------
        tco_swt = tmp / "tco.swt"
        tco_swt.write_text(TCO_EXPORT_SRC)
        tco_rel = tmp / "tco_rel.wasm"
        tco_noopt = tmp / "tco_noopt.wasm"
        rel_bytes = build_bin(compiler, tco_swt, tco_rel, ["--target", "wasm32", "--release"])
        build_bin(compiler, tco_swt, tco_noopt, ["--target", "wasm32", "--no-opt"])

        tco_ops = w26.scan_wasm_opcodes(rel_bytes)
        assert tco_ops.get(0x12, 0) == 0, "must NOT emit non-standard tail-call 0x12 opcode!"
        tco_info = l4.inspect_wasm(tco_rel)
        for fn_name in ("gcd_tco", "sum_tail", "fib_tail", "swap3", "match_tail"):
            assert tco_info[fn_name]["calls"] == [], f"{fn_name} still has calls: {tco_info[fn_name]}"
        # Direct i32 exports may have a thin 1-call ABI adapter calling the internal 0-call TCO body
        import test_wave11_wasm_opt as w11_tco
        tco_bodies = w11_tco.decode_code_bodies(rel_bytes)
        for fn_name in ("gcd_i32", "sum_i32_tco"):
            calls = tco_info[fn_name]["calls"]
            assert len(calls) <= 1, f"{fn_name} unexpected calls: {calls}"
            if len(calls) == 1:
                _, inner_insns = tco_bodies[calls[0]]
                inner_calls = [arg for op, arg in inner_insns if op == 0x10]
                assert inner_calls == [], f"{fn_name} inner TCO body still has calls: {inner_calls}"
        for fn_name in ("gcd_tco", "sum_tail", "fib_tail"):
            assert tco_info[fn_name]["globals_ops"] == 0, f"{fn_name} touched shadow stack: {tco_info[fn_name]}"
            assert tco_info[fn_name]["locals"] == 0, f"{fn_name} allocated extra locals: {tco_info[fn_name]}"

        tco_js = r"""
const fs = require('fs');
const b = fs.readFileSync(process.argv[1]);
if (!WebAssembly.validate(b)) throw new Error('invalid wasm');
const e = new WebAssembly.Instance(new WebAssembly.Module(b)).exports;
const out = {
  gcd1: e.gcd_tco(1071n, 462n).toString(),
  gcd2: e.gcd_tco(0n, 99n).toString(),
  sum500k: e.sum_tail(500000n, 0n).toString(),
  fib500k: BigInt.asUintN(64, e.fib_tail(500000n, 0n, 1n)).toString(),
  swap500k: e.swap3(500000n, 1n, 2n, 3n).toString(),
  match500k: e.match_tail(500000n, 0n).toString(),
  gcd_i32: e.gcd_i32(48, 18),
  sum_i32_500k: e.sum_i32_tco(500000, 0),
  ref_tco: e.run_ref_tco(10n).toString(),
  even: e.mutual_even(200n).toString(),
  odd: e.mutual_even(201n).toString(),
  fact10: e.fact_nontail(10n).toString(),
  defer5: e.test_defer_order(5n).toString(),
};
console.log(JSON.stringify(out));
"""
        res_rel = json.loads(
            subprocess.run(["node", "-e", tco_js, str(tco_rel)], capture_output=True, text=True, check=True).stdout
        )
        res_noopt = json.loads(
            subprocess.run(["node", "-e", tco_js, str(tco_noopt)], capture_output=True, text=True, check=True).stdout
        )
        assert res_rel == res_noopt, f"TCO --release != --no-opt: {res_rel} vs {res_noopt}"
        assert res_rel["gcd1"] == "21"
        assert res_rel["gcd2"] == "99"
        assert res_rel["sum500k"] == str(500000 * 500001 // 2)
        assert res_rel["swap500k"] == "312"  # 500000 % 3 == 2 -> (3, 1, 2)
        assert res_rel["match500k"] == str(500000 * 500001 // 2)
        assert res_rel["gcd_i32"] == 6
        exp_i32 = (500000 * 500001 // 2) & 0xFFFFFFFF
        if exp_i32 >= 0x80000000:
            exp_i32 -= 0x100000000
        assert res_rel["sum_i32_500k"] == exp_i32, f"sum_i32_500k: {res_rel['sum_i32_500k']} vs {exp_i32}"
        assert res_rel["ref_tco"] == str(sum(range(10, 18)))
        assert res_rel["even"] == "1" and res_rel["odd"] == "0"
        assert res_rel["fact10"] == "3628800"
        # defer unwinds from innermost n=0 -> 1 -> 2 -> 3 -> 4 -> 5 => 012345 => 12345
        assert res_rel["defer5"] == "12345", f"bad defer order: {res_rel['defer5']}"

        # Owned-drop (String) TCO parity vs native x86-64
        tdrop_swt = tmp / "tco_drop.swt"
        tdrop_swt.write_text(TCO_DROP_SRC)
        tdrop_nat = tmp / "tco_drop_nat"
        tdrop_wasm = tmp / "tco_drop.wasm"
        build_bin(compiler, tdrop_swt, tdrop_nat, ["--release"])
        build_bin(compiler, tdrop_swt, tdrop_wasm, ["--target", "wasm32", "--release"])
        out_td_nat = subprocess.run([str(tdrop_nat)], capture_output=True, text=True, check=True).stdout.strip()
        out_td_w = w26.run_wasi(tdrop_wasm, runner).strip()
        assert out_td_w == out_td_nat, f"TCO drop mismatch: {out_td_w} vs {out_td_nat}"
        print(
            f"[PASS] 1. Portable Self-TCO (500k depth, 0 calls, 0x12=0, zero-frame gcd={tco_info['gcd_tco']['bytes']}B/"
            f"sum={tco_info['sum_tail']['bytes']}B/fib={tco_info['fib_tail']['bytes']}B, defer/drop/mutual/nontail ok)"
        )

        # ------------------------------------------------------------------
        # 2. Integer SIMD128 Auto-Vectorization (U8/I32/U32/I64/U64)
        # ------------------------------------------------------------------
        is_src = tmp / "int_simd.swt"
        is_src.write_text(INT_SIMD_PARITY_SRC)
        is_nat = tmp / "int_simd_nat"
        is_rel = tmp / "int_simd_rel.wasm"
        is_nosimd = tmp / "int_simd_nosimd.wasm"
        is_noopt = tmp / "int_simd_noopt.wasm"
        build_bin(compiler, is_src, is_nat, ["--release"])
        b_is_rel = build_bin(compiler, is_src, is_rel, ["--target", "wasm32", "--release"])
        b_is_ns = build_bin(compiler, is_src, is_nosimd, ["--target", "wasm32", "--release", "--no-simd"])
        build_bin(compiler, is_src, is_noopt, ["--target", "wasm32", "--no-opt"])

        nat_out = subprocess.run([str(is_nat)], capture_output=True, text=True, check=True).stdout
        rel_out = w26.run_wasi(is_rel, runner)
        ns_out = w26.run_wasi(is_nosimd, runner)
        noopt_out = w26.run_wasi(is_noopt, runner)
        assert rel_out == nat_out, f"Int SIMD --release != x86-64!\nWASM:\n{rel_out}\nx86-64:\n{nat_out}"
        assert ns_out == nat_out, f"Int SIMD --no-simd != x86-64!"
        assert noopt_out == nat_out, f"Int SIMD --no-opt != x86-64!"

        ops_is_rel = w26.scan_wasm_opcodes(b_is_rel)
        ops_is_ns = w26.scan_wasm_opcodes(b_is_ns)
        assert ops_is_rel.get(0xFD, 0) >= 60, f"expected >=60 SIMD128 ops in int_simd.wasm, got {ops_is_rel.get(0xFD, 0)}"
        assert ops_is_ns.get(0xFD, 0) == 0, f"expected 0 SIMD128 ops under --no-simd, got {ops_is_ns.get(0xFD, 0)}"

        for lbl, txt in (("oob", INT_SIMD_OOB_SRC), ("neg", INT_SIMD_NEG_SRC)):
            tp = tmp / f"is_trap_{lbl}.swt"
            tw = tmp / f"is_trap_{lbl}.wasm"
            tp.write_text(txt)
            build_bin(compiler, tp, tw, ["--target", "wasm32", "--release"])
            w26.run_wasi(tw, runner, expect_trap=True)
        print(
            f"[PASS] 2. Integer SIMD128 auto-vec (U8/I32/U32/I64/U64 xor/and/or/wadd/wsub/wmul/reductions, "
            f"for+while, List+array, alias, OOB/neg traps): bit-exact vs x86-64 & --no-simd (simd_ops={ops_is_rel.get(0xFD, 0)})"
        )

        # ------------------------------------------------------------------
        # 3. Peephole offset folding, statement select, hash parity & size invariants
        # ------------------------------------------------------------------
        ps_src = tmp / "peep_sel.swt"
        ps_src.write_text(PEEPHOLE_SELECT_SRC)
        ps_wasm = tmp / "peep_sel.wasm"
        ps_bytes = build_bin(compiler, ps_src, ps_wasm, ["--target", "wasm32", "--release"])
        ps_ops = w26.scan_wasm_opcodes(ps_bytes)
        assert ps_ops.get(0x1B, 0) >= 2, f"expected >=2 select ops for statement if, got {ps_ops.get(0x1B, 0)}"
        # Verify offset folding eliminated `i32.const K; i32.add; load` in offset_fold_rw
        import test_wave11_wasm_opt as w11
        for _, insns in w11.decode_code_bodies(ps_bytes):
            for j in range(len(insns) - 2):
                if insns[j][0] == 0x41 and isinstance(insns[j][1], int) and insns[j][1] >= 0 and insns[j + 1][0] == 0x6A and 0x28 <= insns[j + 2][0] <= 0x35:
                    raise AssertionError(f"unfolded i32.const {insns[j][1]}; i32.add; load at insn {j}")
        ps_out = run_node(
            f"""
const fs = require('fs');
const b = fs.readFileSync({str(ps_wasm)!r});
if (!WebAssembly.validate(b)) throw new Error('invalid');
const e = new WebAssembly.Instance(new WebAssembly.Module(b)).exports;
const r1 = e.stmt_select_arith(0n, 10n, 3n);
const r2 = e.stmt_select_arith(1n, 10n, 3n);
const r3 = e.stmt_select_arith(3n, 10n, 3n);
const r4 = e.stmt_select_trap_safe(0, 10n, 0n);
const r5 = e.stmt_select_trap_safe(1, 84n, 2n);
let trapped = false;
try {{ e.stmt_select_trap_safe(1, 10n, 0n); }} catch (_) {{ trapped = true; }}
if (!trapped) throw new Error('expected div0 trap');
const r6 = e.offset_fold_rw(5n, 100n, 200n);
console.log(JSON.stringify([r1.toString(), r2.toString(), r3.toString(), r4.toString(), r5.toString(), r6.toString()]));
"""
        )
        # r1: 10^3 = 9; r2: 10+3 = 13; r3: (10+3)+17 = 30; r4: 42; r5: 42; r6: 100 + (200^123=179) + (5^100=97) = 376
        assert json.loads(ps_out) == ["9", "13", "30", "42", "42", "376"], f"peep_sel mismatch: {ps_out}"

        # Hash parity (4x unrolled FNV-1a vs x86-64)
        h_src = tmp / "hash.swt"
        h_src.write_text(HASH_PARITY_SRC)
        h_nat = tmp / "hash_nat"
        h_wasm = tmp / "hash.wasm"
        build_bin(compiler, h_src, h_nat, ["--release"])
        build_bin(compiler, h_src, h_wasm, ["--target", "wasm32", "--release"])
        assert w26.run_wasi(h_wasm, runner).strip() == subprocess.run([str(h_nat)], capture_output=True, text=True, check=True).stdout.strip()

        # Hard size invariants
        add_swt = tmp / "add.swt"
        add_swt.write_text(l4.MIN_ADD_SRC)
        add_b = build_bin(compiler, add_swt, tmp / "add.wasm", ["--target", "wasm32", "--release"])
        assert len(add_b) <= 83, f"add.wasm regression: {len(add_b)} B > 83 B"

        hello_b = build_bin(compiler, ROOT / "examples" / "hello", tmp / "hello.wasm", ["--target", "wasm32", "--release", "--strip"])
        assert len(hello_b) <= 226, f"hello.wasm regression: {len(hello_b)} B > 226 B"

        chess_swt = tmp / "chess.swt"
        chess_swt.write_text(l4.CHESS_SWT_SRC)
        chess_w = tmp / "chess_new.wasm"
        chess_b = build_bin(compiler, chess_swt, chess_w, ["--target", "wasm32", "--release"])
        assert len(chess_b) < 12607, f"chess.wasm not smaller than pre-C7: {len(chess_b)} B >= 12607 B"
        print(
            f"[PASS] 3. Peephole offset-folding, stmt select ({ps_ops.get(0x1B, 0)} emitted) + div0 trap safety, "
            f"4x FNV-1a hash parity, sizes: add={len(add_b)}B (<=83B), hello={len(hello_b)}B (<=226B), chess={len(chess_b)}B (<12607B)"
        )

        # ------------------------------------------------------------------
        # 4. Optional A/B Benchmark vs baseline & Clang -O3
        # ------------------------------------------------------------------
        if args.bench:
            print("\n=== Round 1-C (WASM32 Round 2) A/B Benchmark ===")
            bench_swt = tmp / "bench.swt"
            bench_swt.write_text(BENCH_SRC)
            bench_new = tmp / "bench_new.wasm"
            build_bin(compiler, bench_swt, bench_new, ["--target", "wasm32", "--release", "--strip"])
            bench_old = None
            if args.baseline is not None:
                bench_old = tmp / "bench_old.wasm"
                build_bin(args.baseline, bench_swt, bench_old, ["--target", "wasm32", "--release", "--strip"])
                print(f"  bench.wasm size  : {bench_old.stat().st_size} B -> {bench_new.stat().st_size} B")

            for fn in ("bench_tco_sum", "bench_tco_gcd", "bench_simd_xor_u8", "bench_simd_wadd_i32", "bench_simd_wsum_u64"):
                rn = json.loads(
                    subprocess.run(["node", str(runner), str(bench_new), "bench", fn], capture_output=True, text=True, check=True).stdout
                )
                if bench_old is not None:
                    ro = json.loads(
                        subprocess.run(["node", str(runner), str(bench_old), "bench", fn], capture_output=True, text=True, check=True).stdout
                    )
                    assert rn["result"] == ro["result"], f"{fn} mismatch: {rn} vs {ro}"
                    sp = ro["ms"] / max(rn["ms"], 1e-6)
                    print(f"  {fn:20s}: {ro['ms']:7.2f} ms -> {rn['ms']:7.2f} ms ({sp:.2f}x)")
                else:
                    print(f"  {fn:20s}: {rn['ms']:7.2f} ms (res={rn['result']})")

            # Interleaved Chess A/B vs baseline and Clang -O3
            targets = []
            if args.baseline is not None:
                chess_old = tmp / "chess_old.wasm"
                build_bin(args.baseline, chess_swt, chess_old, ["--target", "wasm32", "--release"])
                targets.append(["pre-C7 baseline", str(chess_old)])
            targets.append(["R1-C WASM32", str(chess_w)])
            clang = shutil.which("clang")
            lld = l4.find_rust_lld()
            if clang and lld:
                c_src = tmp / "chess.c"
                c_obj = tmp / "chess.o"
                c_wasm = tmp / "chess_clang.wasm"
                c_src.write_text(l4.CHESS_C_SRC)
                if subprocess.run([clang, "--target=wasm32", "-O3", "-c", str(c_src), "-o", str(c_obj)], capture_output=True).returncode == 0:
                    lcmd = [lld] + (["-flavor", "wasm"] if pathlib.Path(lld).name == "rust-lld" else []) + [
                        "--no-entry", "--strip-all", "--export=perft_startpos", "--export=perft_kiwipete", str(c_obj), "-o", str(c_wasm)
                    ]
                    if subprocess.run(lcmd, capture_output=True).returncode == 0:
                        targets.append(["Clang -O3 (C oracle)", str(c_wasm)])

            chess_js = f"""
const fs = require('fs');
const targets = {json.dumps(targets)};
const ms = targets.map(([name, p]) => {{
  const b = fs.readFileSync(p);
  const e = new WebAssembly.Instance(new WebAssembly.Module(b)).exports;
  return {{ name, size: b.length, e, sp: [], kw: [] }};
}});
for (const m of ms) {{
  for (let i = 0; i < 4; i++) {{ m.e.perft_startpos(5n); m.e.perft_kiwipete(4n); }}
}}
for (let r = 0; r < 11; r++) {{
  for (const m of ms) {{
    let t0 = performance.now(); const a = m.e.perft_startpos(5n); m.sp.push(performance.now() - t0);
    if (BigInt(a) !== 4865609n) throw new Error('bad sp5');
    t0 = performance.now(); const b = m.e.perft_kiwipete(4n); m.kw.push(performance.now() - t0);
    if (BigInt(b) !== 4085603n) throw new Error('bad kw4');
  }}
}}
for (const m of ms) {{
  m.sp.sort((x,y)=>x-y); m.kw.sort((x,y)=>x-y);
  const sp = m.sp[5], kw = m.kw[5];
  console.log(`  ${{m.name.padEnd(22)}} | ${{String(m.size).padStart(6)}} B | sp5: ${{sp.toFixed(2).padStart(6)}} ms | kw4: ${{kw.toFixed(2).padStart(6)}} ms`);
}}
"""
            print("\n=== Chess Perft Interleaved A/B (11 runs, median) ===")
            print("  " + run_node(chess_js))

    print("ALL r1_wasm_r2 tests PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
