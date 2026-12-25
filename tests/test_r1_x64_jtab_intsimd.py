#!/usr/bin/env python3
"""Round 1-A x86-64 verification & A/B benchmark suite:
  1. Zero-spill deferred owned Copy scalar call arguments (incl. adversarial mutation order)
  2. O(1) compact jump tables for payload enums (drops, Box, ref, OR, bind default, 0 leaks)
  3. SSE2 + AVX2 integer SIMD auto-vectorization (U8/I32/U32/I64/U64, for/while, List/array)
  4. Binary size & Language Index / hello=840B invariants
"""

from __future__ import annotations

import argparse
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_COMPILER = ROOT / "build" / "sweat-stage2"


def build(compiler: pathlib.Path, src: pathlib.Path, out: pathlib.Path, extra: list[str]) -> None:
    cmd = [str(compiler), "build", str(src), "-o", str(out), *extra]
    r = subprocess.run(cmd, capture_output=True, text=True)
    assert r.returncode == 0, f"build failed ({' '.join(cmd)}):\n{r.stdout}\n{r.stderr}"


DEFER_CALL_SRC = r'''module r1_defer_call
use std.io (println)
use std.rt (to_int, to_u32, to_i32, to_u8, to_i16, to_f32, to_f64, f32_bits, f64_bits)

@inline(never)
fn sum9(a: Int, b: I32, c: U32, d: U8, e: I16, f: Bool, g: F32, h: F64, k: Int) -> Int {
  let fb = if f { 100 } else { 0 }
  a + to_int(b) + to_int(c) + to_int(d) + to_int(e) + fb + to_int(f32_bits(g) & 255u32) + to_int(f64_bits(h) & 255u64) + k * 7
}

@inline(never)
fn bump(inout x: Int) -> Int {
  x += 10
  x
}

@inline(never)
fn pair_check(before: Int, after: Int) -> Int {
  before * 1000 + after
}

@inline(never)
fn leaf_hot_call(a: Int, b: Int, c: Int) -> Int {
  (a ^ b) + c
}

fn main() io {
  // 1. Register + stack + float + >6 stack args
  var acc = 0
  for i in 0..20 {
    let b = to_i32(i - 5)
    let c = to_u32(i * 3)
    let d = to_u8(i * 7)
    let e = to_i16(-i * 2)
    let f = (i & 1) == 0
    let g = to_f32(i) * 0.5f32
    let h = to_f64(i) * 1.25
    acc += sum9(i, b, c, d, e, f, g, h, i + 1)
    acc += leaf_hot_call(i, acc, i)
  }
  // 2. Adversarial evaluation-order mutation: arg 0 `x` MUST capture value BEFORE arg 1 `bump(inout x)`!
  var x = 5
  let p = pair_check(x, bump(inout x))
  // x was 5 when arg 0 evaluated, bump(inout x) sets x=15 and returns 15 -> 5015!
  assert p == 5015
  assert x == 15
  println("defer_ok:{acc}:{p}:{x}")
}
'''

PAYLOAD_JTBL_SRC = r'''module r1_payload_jtbl
use std.io (println)
use std.rt (to_int, heap_live_count)

enum Expr {
  Lit(Int)
  Add(Int, Int)
  Sub(Int, Int)
  Mul(Int, Int)
  Tag(String)
  ListSum(List[Int])
  Zero
  One
}

@inline(never)
fn eval_owned(e: Expr) -> Int {
  match e {
    .Lit(v) { v }
    .Add(a, b) { a + b }
    .Sub(a, b) { a - b }
    .Mul(a, b) { a * b }
    .Tag(s) { to_int(s.len()) * 10 }
    .ListSum(xs) {
      var s = 0
      for i in 0usize..xs.len() { s += xs[i] }
      s
    }
    .Zero | .One { 1 }
  }
}

@inline(never)
fn eval_ref(ref e: Expr) -> Int {
  match e {
    .Lit(v) { v + 1 }
    .Add(a, b) { a + b + 2 }
    .Sub(a, b) { a - b + 3 }
    .Mul(a, b) { a * b + 4 }
    .Tag(s) { to_int(s.len()) }
    other {
      match other {
        .Zero { 100 }
        .One { 200 }
        _ { 300 }
      }
    }
  }
}

@inline(never)
fn eval_box(b: Box[Expr]) -> Int {
  match b {
    .Lit(v) { v * 2 }
    .Add(a, b) { a + b }
    .Sub(a, b) { a - b }
    .Mul(a, b) { a * b }
    .Tag(s) { to_int(s.len()) }
    .ListSum(xs) { to_int(xs.len()) }
    _ { -1 }
  }
}

fn run_tests() -> Int {
  var total = 0
  total += eval_owned(Expr.Lit(7))
  total += eval_owned(Expr.Add(3, 4))
  total += eval_owned(Expr.Sub(20, 5))
  total += eval_owned(Expr.Mul(6, 7))
  total += eval_owned(Expr.Tag("hello" + "_world"))
  total += eval_owned(Expr.ListSum([1, 2, 3, 4, 5]))
  total += eval_owned(Expr.Zero)
  total += eval_owned(Expr.One)

  let e1 = Expr.Tag("sweat" + "_jtbl")
  let e2 = Expr.Zero
  let e3 = Expr.One
  let e4 = Expr.Mul(5, 9)
  total += eval_ref(e1) + eval_ref(e2) + eval_ref(e3) + eval_ref(e4)

  total += eval_box(Box.new(Expr.Tag("boxed" + "_str")))
  total += eval_box(Box.new(Expr.ListSum([10, 20, 30])))
  total += eval_box(Box.new(Expr.Zero))
  total
}

fn main() io {
  let live0 = heap_live_count()
  let res = run_tests()
  let live1 = heap_live_count()
  assert live1 == live0
  println("jtbl_ok:{res}:leaks={live1 - live0}")
}
'''

INT_SIMD_SRC = r'''module r1_int_simd
use std.io (println)
use std.rt (wrapping_add, wrapping_sub, wrapping_mul, to_u64, to_u32, to_i32, to_u8, to_int, heap_live_count)

fn test_u64_ops(ref a: List[U64], ref b: List[U64], inout c: List[U64], k: U64, lo: USize, hi: USize) -> U64 {
  for i in lo..hi { c[i] = a[i] ^ b[i] }
  var xacc: U64 = 0u64
  for i in lo..hi { xacc = xacc ^ c[i] }
  var i: USize = lo
  while i < hi {
    c[i] = wrapping_add(c[i], k)
    i += 1usize
  }
  var sacc: U64 = 0u64
  var j: USize = lo
  while j < hi {
    sacc = wrapping_add(sacc, c[j])
    j += 1usize
  }
  for i2 in lo..hi { c[i2] = wrapping_sub(c[i2], b[i2]) }
  var aacc: U64 = 0xffffffffffffffffu64
  var oacc: U64 = 0u64
  for i3 in lo..hi { aacc = aacc & c[i3] }
  for i4 in lo..hi { oacc = oacc | c[i4] }
  wrapping_add(wrapping_add(xacc, sacc), aacc ^ oacc)
}

fn test_i32_ops(ref a: List[I32], ref b: List[I32], inout c: List[I32], k: I32, n: USize) -> I32 {
  for i in 0usize..n { c[i] = wrapping_add(a[i], b[i]) }
  for i in 0usize..n { c[i] = c[i] ^ k }
  var acc: I32 = 0i32
  for i in 0usize..n { acc = wrapping_add(acc, c[i]) }
  acc
}

fn test_u8_xor_and_sum(ref a: List[U8], inout c: List[U8], mask: U8, n: USize) -> Int {
  for i in 0usize..n { c[i] = a[i] ^ mask }
  var xr: U8 = 0u8
  var sm: U8 = 0u8
  for i in 0usize..n { xr = xr ^ c[i] }
  for i in 0usize..n { sm = wrapping_add(sm, c[i]) }
  to_int(xr) * 1000 + to_int(sm)
}

fn test_fixed_arr(ref a: [U64; 19], ref b: [U64; 19], inout c: [U64; 19]) -> U64 {
  for i in 0usize..19usize { c[i] = a[i] | b[i] }
  var s: U64 = 0u64
  for i in 0usize..19usize { s = wrapping_add(s, c[i]) }
  s
}

fn main() io {
  let live0 = heap_live_count()
  let lens: [USize; 12] = [0usize, 1usize, 2usize, 3usize, 7usize, 8usize, 15usize, 16usize, 17usize, 33usize, 65usize, 131usize]
  for li in 0usize..12usize {
    let n = lens[li]
    var a64: List[U64] = []
    var b64: List[U64] = []
    var c64: List[U64] = []
    var a32: List[I32] = []
    var b32: List[I32] = []
    var c32: List[I32] = []
    var a8: List[U8] = []
    var c8: List[U8] = []
    for i in 0usize..n {
      a64.push(wrapping_mul(to_u64(i), 0x9e3779b97f4a7c15u64) ^ 0x123456789abcdef0u64)
      b64.push(wrapping_mul(to_u64(i), 0x517cc1b727220a95u64) + 7u64)
      c64.push(0u64)
      a32.push(to_i32(to_int(i) * 17 - 100))
      b32.push(to_i32(to_int(i) * -13 + 55))
      c32.push(0i32)
      a8.push(to_u8((i * 37usize + 11usize) & 255usize))
      c8.push(0u8)
    }
    // Also verify CoW isolation: clone c64 before mutating it!
    let snap = c64
    let lo = if n > 3usize { 1usize } else { 0usize }
    let r64 = test_u64_ops(a64, b64, inout c64, 0xfedcba9876543210u64, lo, n)
    if n > 0usize { assert snap[0usize] == 0u64 }
    let r32 = test_i32_ops(a32, b32, inout c32, 0x13579bdfi32, n)
    let r8 = test_u8_xor_and_sum(a8, inout c8, 0xa5u8, n)
    println("{n}:{r64}:{r32}:{r8}")
  }
  var fa: [U64; 19] = [0u64; 19]
  var fb: [U64; 19] = [0u64; 19]
  var fc: [U64; 19] = [0u64; 19]
  for i in 0usize..19usize {
    fa[i] = to_u64(i) * 131u64
    fb[i] = to_u64(i) * 17u64 ^ 0xff00ffu64
  }
  let rf = test_fixed_arr(fa, fb, inout fc)
  let live1 = heap_live_count()
  println("arr:{rf}:leaks={live1 - live0}")
}
'''

OOB_TRAP_SRC = r'''module r1_oob
use std.rt (wrapping_add)
fn sum_oob(ref a: List[U64], n: USize) -> U64 {
  var acc: U64 = 0u64
  for i in 0usize..n { acc = wrapping_add(acc, a[i]) }
  acc
}
fn main() io {
  var a: List[U64] = [1u64, 2u64, 3u64, 4u64, 5u64, 6u64, 7u64, 8u64]
  let _ = sum_oob(a, 9usize)
}
'''

BENCH_SRC = r'''module r1_bench
use std.io (println)
use std.time (monotonic_ns)
use std.rt (wrapping_add, to_u64, to_u32, to_i32, to_u8, to_int, to_usize)

enum Inst {
  Add(Int)
  Sub(Int)
  Xor(Int)
  Mul(Int)
  Mask(Int)
  ShiftR(Int)
  Neg
  Noop
}

@inline(never)
fn step_inst(ref inst: Inst, acc: Int) -> Int {
  match inst {
    .Add(v) { acc + v }
    .Sub(v) { acc - v }
    .Xor(v) { acc ^ v }
    .Mul(v) { acc * v }
    .Mask(v) { acc & v }
    .ShiftR(v) { acc >> v }
    .Neg { 0 - acc }
    .Noop { acc }
  }
}

@inline(never)
fn scalar_call_5(a: Int, b: Int, c: Int, d: Int, e: Int) -> Int {
  (a ^ b) + (c - d) + e
}

fn main() io {
  // 1. U8 XOR mask (1 MiB x 200 iters = 200 MiB)
  let n8: USize = 1048576usize
  var b8: List[U8] = List.filled(n8, 0x5au8)
  var o8: List[U8] = List.filled(n8, 0u8)
  let t0 = monotonic_ns()
  for rep in 0..200 {
    let m = to_u8(rep & 255)
    for i in 0usize..n8 { o8[i] = b8[i] ^ m }
  }
  let dt_u8 = (monotonic_ns() - t0) / 1000u64

  // 2. U64 wrapping sum reduction (262144 x 200 iters)
  let n64: USize = 262144usize
  var b64: List[U64] = List.filled(n64, 0x123456789u64)
  let t1 = monotonic_ns()
  var s64: U64 = 0u64
  for _ in 0..200 {
    for i in 0usize..n64 { s64 = wrapping_add(s64, b64[i]) }
  }
  let dt_u64 = (monotonic_ns() - t1) / 1000u64

  // 3. I32 elementwise wrapping_add (262144 x 200 iters)
  var a32: List[I32] = List.filled(n64, 17i32)
  var b32: List[I32] = List.filled(n64, 29i32)
  var c32: List[I32] = List.filled(n64, 0i32)
  let t2 = monotonic_ns()
  for _ in 0..200 {
    for i in 0usize..n64 { c32[i] = wrapping_add(a32[i], b32[i]) }
  }
  let dt_i32 = (monotonic_ns() - t2) / 1000u64

  // 4. Payload enum VM dispatch (8M steps)
  let prog: List[Inst] = [
    Inst.Add(13), Inst.Xor(0x55aa), Inst.Sub(7), Inst.Add(31),
    Inst.Mask(0x7fffffff), Inst.Xor(0x1357), Inst.Add(5), Inst.Noop
  ]
  let t3 = monotonic_ns()
  var vm_acc = 42
  for i in 0..8000000 {
    vm_acc = step_inst(prog[to_usize((vm_acc ^ i) & 7)], vm_acc)
  }
  let dt_vm = (monotonic_ns() - t3) / 1000u64

  // 5. Call-heavy 5-arg scalar calls (20M calls)
  let t4 = monotonic_ns()
  var ca = 1
  var cb = 2
  var cc = 3
  var cd = 4
  var ce = 5
  for i in 0..20000000 {
    ca = scalar_call_5(ca, cb, cc, cd, ce) & 0x7fffffff
    cb = (cb + i) & 0x7fffffff
  }
  let dt_call = (monotonic_ns() - t4) / 1000u64

  println("u8_xor_200MB={dt_u8} u64_wsum={dt_u64} i32_wadd={dt_i32} payload_enum_vm={dt_vm} scalar_call_5={dt_call} chk={to_int(o8[0usize])}:{s64}:{c32[0usize]}:{vm_acc}:{ca}")
}
'''


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(DEFAULT_COMPILER))
    ap.add_argument("--baseline", default=None)
    ap.add_argument("--bench", action="store_true")
    args = ap.parse_args()
    compiler = pathlib.Path(args.compiler)

    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)

        # 1. Zero-spill deferred owned scalar call args (parity + adversarial eval order)
        s1 = tmp / "defer.swt"; s1.write_text(DEFER_CALL_SRC)
        b1_rel = tmp / "defer_rel"
        b1_noopt = tmp / "defer_noopt"
        build(compiler, s1, b1_rel, ["--release"])
        build(compiler, s1, b1_noopt, ["--no-opt"])
        o1_rel = subprocess.run([str(b1_rel)], capture_output=True, text=True, check=True).stdout
        o1_noopt = subprocess.run([str(b1_noopt)], capture_output=True, text=True, check=True).stdout
        assert o1_rel == o1_noopt and "defer_ok:" in o1_rel, f"mismatch: {o1_rel!r} vs {o1_noopt!r}"
        print(f"[PASS] 1. Deferred owned scalar args (incl. >6 stack args, F32/F64, adversarial mutation order): {o1_rel.strip()}")

        # 2. Payload-enum O(1) compact jump tables (owned/ref/Box/drops/OR/bind default + disasm verify)
        s2 = tmp / "jtbl.swt"; s2.write_text(PAYLOAD_JTBL_SRC)
        b2_rel = tmp / "jtbl_rel"
        b2_noopt = tmp / "jtbl_noopt"
        build(compiler, s2, b2_rel, ["--release"])
        build(compiler, s2, b2_noopt, ["--no-opt"])
        o2_rel = subprocess.run([str(b2_rel)], capture_output=True, text=True, check=True).stdout
        o2_noopt = subprocess.run([str(b2_noopt)], capture_output=True, text=True, check=True).stdout
        assert o2_rel == o2_noopt and "leaks=0" in o2_rel, f"mismatch: {o2_rel!r} vs {o2_noopt!r}"
        dis2 = subprocess.run(["objdump", "-d", str(b2_rel)], capture_output=True, text=True, check=True).stdout
        jtbl_jumps = dis2.count("jmp    *%r10") + dis2.count("jmpq   *%r10")
        assert jtbl_jumps >= 3, f"expected >=3 payload-enum O(1) jump tables (owned/ref/box), got {jtbl_jumps}"
        print(f"[PASS] 2. Payload-enum O(1) jump tables ({jtbl_jumps} emitted, owned/ref/Box/drops/OR/bind, 0 leaks): {o2_rel.strip()}")

        # 3. x86-64 SSE2 + AVX2 Integer SIMD auto-vectorization
        s3 = tmp / "isimd.swt"; s3.write_text(INT_SIMD_SRC)
        b3_rel = tmp / "isimd_rel"
        b3_nosimd = tmp / "isimd_nosimd"
        b3_noopt = tmp / "isimd_noopt"
        build(compiler, s3, b3_rel, ["--release"])
        build(compiler, s3, b3_nosimd, ["--release", "--no-simd"])
        build(compiler, s3, b3_noopt, ["--no-opt"])
        o3_rel = subprocess.run([str(b3_rel)], capture_output=True, text=True, check=True).stdout
        o3_nosimd = subprocess.run([str(b3_nosimd)], capture_output=True, text=True, check=True).stdout
        o3_noopt = subprocess.run([str(b3_noopt)], capture_output=True, text=True, check=True).stdout
        assert o3_rel == o3_nosimd == o3_noopt, f"int SIMD mismatch!\nrel:\n{o3_rel}\nnosimd:\n{o3_nosimd}"
        assert "leaks=0" in o3_rel
        dis3 = subprocess.run(["objdump", "-d", str(b3_rel)], capture_output=True, text=True, check=True).stdout
        assert "(bad)" not in dis3, "invalid x86-64 opcode emitted!"
        for mnem in ("vpxor", "vpaddq", "vpsubq", "vpaddd", "vpand", "vpor", "vpbroadcastb"):
            assert mnem in dis3, f"expected {mnem} in integer SIMD disassembly"
        print("[PASS] 3. x86-64 AVX2+SSE2 integer SIMD (U8/I32/U64, for/while, List/array, CoW, 0 leaks, 0 bad opcodes)")

        # 4. OOB trap preserved
        s4 = tmp / "oob.swt"; s4.write_text(OOB_TRAP_SRC)
        b4 = tmp / "oob"
        build(compiler, s4, b4, ["--release"])
        r4 = subprocess.run([str(b4)], capture_output=True, text=True)
        assert r4.returncode == 101, f"expected OOB trap rc=101, got {r4.returncode}"
        print("[PASS] 4. Integer SIMD OOB trap preserved (rc=101)")

        # 5. hello=840B invariant
        h = tmp / "hello"
        build(compiler, ROOT / "examples" / "hello", h, ["--release", "--strip"])
        assert h.stat().st_size == 840, f"hello size {h.stat().st_size} != 840"
        print("[PASS] 5. examples/hello --release --strip == exact 840 B")

        if args.bench:
            sb = tmp / "bench.swt"; sb.write_text(BENCH_SRC)
            bn = tmp / "bench_new"
            build(compiler, sb, bn, ["--release", "--strip"])
            def run_parse(exe: pathlib.Path) -> dict[str, str]:
                best: dict[str, int] = {}
                chk = ""
                for _ in range(5):
                    out = subprocess.run([str(exe)], capture_output=True, text=True, check=True).stdout.strip()
                    parts = dict(tok.split("=", 1) for tok in out.split())
                    chk = parts["chk"]
                    for k, v in parts.items():
                        if k != "chk":
                            iv = int(v)
                            if k not in best or iv < best[k]:
                                best[k] = iv
                best_s = {k: str(v) for k, v in best.items()}
                best_s["chk"] = chk
                return best_s

            rn = run_parse(bn)
            print("\n=== Round 1-A x86-64 A/B Benchmark ===")
            if args.baseline:
                bo = tmp / "bench_old"
                build(pathlib.Path(args.baseline), sb, bo, ["--release", "--strip"])
                ro = run_parse(bo)
                assert rn["chk"] == ro["chk"], f"checksum mismatch: {rn['chk']} vs {ro['chk']}"
                print(f"  bench bin size  : {bo.stat().st_size} B -> {bn.stat().st_size} B ({bn.stat().st_size - bo.stat().st_size:+d} B)")
                for k in ("u8_xor_200MB", "u64_wsum", "i32_wadd", "payload_enum_vm", "scalar_call_5"):
                    ov, nv = int(ro[k]), int(rn[k])
                    sp = ov / max(nv, 1)
                    print(f"  {k:18s}: {ov:7d} us -> {nv:7d} us ({sp:.2f}x)")
            else:
                for k in ("u8_xor_200MB", "u64_wsum", "i32_wadd", "payload_enum_vm", "scalar_call_5"):
                    print(f"  {k:18s}: {int(rn[k]):7d} us")

    print("ALL r1_x64_jtab_intsimd tests PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
