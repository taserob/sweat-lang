#!/usr/bin/env python3
"""Wave 26 WASM32 speed, SIMD128 auto-vec, dot_f32_blocks, br_table, select & peephole suite."""

from __future__ import annotations

import argparse
import os
import pathlib
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_COMPILER = ROOT / "build" / "sweat-stage2"


def read_uleb(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7


def read_sleb(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        shift += 7
        if (b & 0x80) == 0:
            if b & 0x40:
                val -= 1 << shift
            return val, pos


def scan_wasm_opcodes(data: bytes) -> dict[int, int]:
    """Count top-level opcodes (and 0xFD SIMD prefix) across all code bodies."""
    assert data[:8] == b"\x00asm\x01\x00\x00\x00", "invalid wasm header"
    pos = 8
    code = b""
    while pos < len(data):
        sid = data[pos]
        pos += 1
        slen, pos = read_uleb(data, pos)
        if sid == 10:
            code = data[pos : pos + slen]
        pos += slen
    counts: dict[int, int] = {}
    if not code:
        return counts
    p = 0
    nf, p = read_uleb(code, p)
    for _ in range(nf):
        blen, p = read_uleb(code, p)
        body = code[p : p + blen]
        p += blen
        q = 0
        ng, q = read_uleb(body, q)
        for _ in range(ng):
            _, q = read_uleb(body, q)
            q += 1
        while q < len(body):
            op = body[q]
            q += 1
            counts[op] = counts.get(op, 0) + 1
            if op in (0x02, 0x03, 0x04):
                q += 1
            elif op in (0x0C, 0x0D, 0x10, 0x20, 0x21, 0x22, 0x23, 0x24):
                _, q = read_uleb(body, q)
            elif op == 0x0E:
                cnt, q = read_uleb(body, q)
                for _ in range(cnt + 1):
                    _, q = read_uleb(body, q)
            elif op == 0x11:
                _, q = read_uleb(body, q)
                _, q = read_uleb(body, q)
            elif 0x28 <= op <= 0x3E:
                _, q = read_uleb(body, q)
                _, q = read_uleb(body, q)
            elif op in (0x3F, 0x40):
                q += 1
            elif op in (0x41, 0x42):
                _, q = read_sleb(body, q)
            elif op == 0x43:
                q += 4
            elif op == 0x44:
                q += 8
            elif op == 0xFC:
                sub, q = read_uleb(body, q)
                if sub == 0x0A:
                    q += 2
                elif sub == 0x0B:
                    q += 1
            elif op == 0xFD:
                sub, q = read_uleb(body, q)
                if sub <= 0x0B:
                    _, q = read_uleb(body, q)
                    _, q = read_uleb(body, q)
                elif sub in (0x0C, 0x0D):
                    q += 16
                elif 0x15 <= sub <= 0x22:
                    q += 1
                elif 0x54 <= sub <= 0x5B:
                    _, q = read_uleb(body, q)
                    _, q = read_uleb(body, q)
                    q += 1
    return counts


WASI_JS = r"""
const fs = require('fs');
const { WASI } = require('wasi');
const wasmPath = process.argv[2];
const mode = process.argv[3] || 'run';
const bytes = fs.readFileSync(wasmPath);
const wasi = new WASI({ version: 'preview1', args: [wasmPath], env: {} });
const mod = new WebAssembly.Module(bytes);
const inst = new WebAssembly.Instance(mod, wasi.getImportObject());
if (mode === 'bench') {
  // Warm up JIT once, then time 5 runs and print median ms
  const fnName = process.argv[4];
  const fn = inst.exports[fnName];
  if (typeof fn !== 'function') throw new Error('missing export ' + fnName);
  const w0 = fn();
  const times = [];
  for (let i = 0; i < 7; i++) {
    const t0 = process.hrtime.bigint();
    const r = fn();
    const t1 = process.hrtime.bigint();
    if (r !== w0) throw new Error('nondeterministic result');
    times.push(Number(t1 - t0) / 1e6);
  }
  times.sort((a, b) => a - b);
  console.log(JSON.stringify({ ms: times[3], result: w0.toString() }));
} else {
  try {
    wasi.start(inst);
  } catch (e) {
    process.stderr.write(String(e) + '\n');
    process.exit(101);
  }
}
"""


def run_wasi(wasm_path: pathlib.Path, runner_js: pathlib.Path, expect_trap: bool = False) -> str:
    res = subprocess.run(
        ["node", str(runner_js), str(wasm_path), "run"],
        capture_output=True,
        text=True,
    )
    if expect_trap:
        assert res.returncode != 0, f"expected trap for {wasm_path}, got rc=0 stdout={res.stdout!r}"
        return res.stderr
    assert res.returncode == 0, f"wasm run failed ({res.returncode}): {res.stderr}"
    return res.stdout


def build_bin(compiler: pathlib.Path, src: pathlib.Path, out: pathlib.Path, extra: list[str]) -> None:
    cmd = [str(compiler), "build", str(src), "-o", str(out), *extra]
    res = subprocess.run(cmd, capture_output=True, text=True)
    assert res.returncode == 0, f"build failed ({' '.join(cmd)}):\n{res.stdout}\n{res.stderr}"


SIMD_PARITY_SRC = r'''module wave26_simd
use std.rt (f32_bits, f64_bits, to_f32, to_f64, to_u8, to_int)
use std.io (println)
use std.math (dot_f32)

fn run_f32_sum_for(ref a: List[F32], lo: USize, hi: USize) -> F32 {
  var acc: F32 = 0.0f32
  for i in lo..hi {
    acc += a[i]
  }
  acc
}

fn run_f32_dot_while(ref a: List[F32], ref b: List[F32], n: USize) -> F32 {
  var acc: F32 = -0.0f32
  var i: USize = 0usize
  while i < n {
    acc += a[i] * b[i]
    i += 1usize
  }
  acc
}

fn run_f64_sum_for(ref a: List[F64], lo: Int, hi: Int) -> F64 {
  var acc: F64 = 0.0
  for i in lo..hi {
    acc += a[i]
  }
  acc
}

fn run_f64_dot_while(ref a: List[F64], ref b: List[F64], n: USize) -> F64 {
  var acc: F64 = 0.0
  var i: USize = 0usize
  while i < n {
    acc += a[i] * b[i]
    i += 1usize
  }
  acc
}

fn run_f32_saxpy(ref a: List[F32], ref b: List[F32], inout c: List[F32], k: F32, n: USize) {
  for i in 0usize..n {
    c[i] = a[i] * k + b[i]
  }
}

fn run_f32_mix_while(ref a: List[F32], ref b: List[F32], inout c: List[F32], k: F32, m: F32, n: USize) {
  var i: USize = 0usize
  while i < n {
    c[i] = a[i] * k + b[i] * m
    i += 1usize
  }
}

fn run_f64_scale_alias(inout a: List[F64], k: F64, n: USize) {
  for i in 0usize..n {
    a[i] = a[i] * k
  }
}

fn run_f64_pair_sub(ref a: List[F64], ref b: List[F64], inout c: List[F64], n: USize) {
  for i in 0usize..n {
    c[i] = a[i] - b[i]
  }
}

fn run_f64_mix_arr(ref a: [F64; 11], ref b: [F64; 11], inout c: [F64; 11], k: F64, m: F64) {
  for i in 0usize..11usize {
    c[i] = a[i] * k + b[i] * m
  }
}

fn run_u8_counts(ref bytes: List[U8], n: USize) -> Int {
  var nz: Int = 0
  for i in 0usize..n {
    if bytes[i] != 0u8 { nz += 1 }
  }
  var z: Int = 0
  var j: USize = 0usize
  while j < n {
    if bytes[j] == 0u8 { z += 1 }
    j += 1usize
  }
  nz * 100000 + z
}

fn main() io {
  let lens: [USize; 8] = [0usize, 1usize, 3usize, 4usize, 7usize, 8usize, 17usize, 65usize]
  for li in 0usize..8usize {
    let n = lens[li]
    var a32: List[F32] = []
    var b32: List[F32] = []
    var c32: List[F32] = []
    var a64: List[F64] = []
    var b64: List[F64] = []
    var c64: List[F64] = []
    var u8s: List[U8] = []
    for i in 0usize..n {
      let fi = to_f32(i)
      let di = to_f64(i)
      a32.push((fi * 0.375f32) - 4.125f32)
      b32.push((fi * -0.25f32) + 2.5f32)
      c32.push(0.0f32)
      a64.push((di * 0.3125) - 3.75)
      b64.push((di * -0.1875) + 1.25)
      c64.push(0.0)
      u8s.push(if i % 3usize == 0usize { 0u8 } else { to_u8((i % 251usize) + 1usize) })
    }
    let s32 = run_f32_sum_for(a32, if n > 2usize { 1usize } else { 0usize }, n)
    let d32 = run_f32_dot_while(a32, b32, n)
    let df32 = dot_f32(a32, 0usize, b32, 0usize, n)
    let df32_off = if n >= 5usize { dot_f32(a32, 2usize, b32, 1usize, n - 2usize) } else { 0.0f32 }
    let s64 = run_f64_sum_for(a64, 0, to_int(n))
    let d64 = run_f64_dot_while(a64, b64, n)
    run_f32_saxpy(a32, b32, inout c32, 1.75f32, n)
    let c32_1 = run_f32_sum_for(c32, 0usize, n)
    run_f32_mix_while(a32, b32, inout c32, 0.5f32, -1.25f32, n)
    let c32_2 = run_f32_sum_for(c32, 0usize, n)
    run_f64_pair_sub(a64, b64, inout c64, n)
    run_f64_scale_alias(inout c64, -0.75, n)
    let c64_1 = run_f64_sum_for(c64, 0, to_int(n))
    let cnt = run_u8_counts(u8s, n)
    println("{n}:{f32_bits(s32)}:{f32_bits(d32)}:{f32_bits(df32)}:{f32_bits(df32_off)}:{f64_bits(s64)}:{f64_bits(d64)}:{f32_bits(c32_1)}:{f32_bits(c32_2)}:{f64_bits(c64_1)}:{cnt}")
  }
  var fa: [F64; 11] = [1.0, -2.0, 3.5, 4.25, -5.5, 6.75, 7.125, -8.25, 9.5, 10.0, -11.25]
  var fb: [F64; 11] = [0.5, 1.5, -2.0, 3.0, 4.0, -5.0, 6.0, 7.0, -8.0, 9.0, 10.5]
  var fc: [F64; 11] = [0.0; 11]
  run_f64_mix_arr(fa, fb, inout fc, 2.25, -0.5)
  var arr_sum = 0.0
  for i in 0usize..11usize { arr_sum += fc[i] }
  println("arr:{f64_bits(arr_sum)}")
}
'''

BR_TABLE_SELECT_SRC = r'''module wave26_ctrl
use std.rt (to_u64, to_int)
use std.io (println)

enum Op {
  Add(Int)
  Sub(Int)
  Mul(Int)
  Xor(Int)
  Reset
  Dup
  Label(String)
}

fn dispatch_signed(x: Int) -> Int {
  match x {
    -3 | -2 { 100 }
    -1 { 200 }
    0 { 300 }
    1 { 400 }
    2 | 3 { 500 }
    4 { 600 }
    _ { -999 }
  }
}

fn dispatch_u64_antiwrap(x: U64) -> Int {
  match x {
    0u64 { 10 }
    1u64 { 20 }
    2u64 { 30 }
    3u64 { 40 }
    4u64 { 50 }
    _ { 777 }
  }
}

fn dispatch_char(ch: Char) -> Int {
  match ch {
    '+' { 1 }
    '-' { 2 }
    '*' { 3 }
    '/' { 4 }
    '%' { 5 }
    _ { 0 }
  }
}

fn eval_op(op: Op, acc: Int) -> Int {
  match op {
    .Add(v) { acc + v }
    .Sub(v) { acc - v }
    .Mul(v) { acc * v }
    .Xor(v) { acc ^ v }
    .Reset { 0 }
    .Dup { acc + acc }
    .Label(s) { acc + to_int(s.len()) }
  }
}

@inline(never)
fn clamp_select(x: Int, lo: Int, hi: Int) -> Int {
  if x < lo { lo } else if x > hi { hi } else { x }
}

@inline(never)
fn trap_guarded_if(cond: Bool, a: Int, b: Int) -> Int {
  // MUST NOT compile to eager `select` because `a / b` can trap when b == 0!
  if cond { a / b } else { 42 }
}

@inline(never)
fn peephole_identities(x: Int, y: Int) -> Int {
  let a = (x + 0) - 0
  let b = (a << 0) >> 0
  let c = b * 1
  let d = if !(c == y) { c ^ 0 } else { c | 0 }
  d
}

fn main() io {
  var s1 = 0
  for i in -5..7 {
    s1 += dispatch_signed(i)
  }
  let w0 = dispatch_u64_antiwrap(0u64)
  let w1 = dispatch_u64_antiwrap(4294967296u64)   // 1 << 32 MUST hit default 777, not arm 0!
  let w2 = dispatch_u64_antiwrap(4294967297u64)   // (1 << 32) + 1 MUST hit default 777, not arm 1!
  let w3 = dispatch_u64_antiwrap(4u64)
  let cs = dispatch_char('+') + dispatch_char('-') * 10 + dispatch_char('*') * 100 + dispatch_char('/') * 1000 + dispatch_char('%') * 10000 + dispatch_char('?') * 100000
  var acc = 5
  acc = eval_op(Op.Add(10), acc)
  acc = eval_op(Op.Mul(3), acc)
  acc = eval_op(Op.Sub(7), acc)
  acc = eval_op(Op.Dup, acc)
  acc = eval_op(Op.Xor(15), acc)
  acc = eval_op(Op.Label("hello"), acc)
  let cl = clamp_select(-5, 0, 10) + clamp_select(5, 0, 10) * 100 + clamp_select(99, 0, 10) * 10000
  let tg = trap_guarded_if(false, 10, 0) + trap_guarded_if(true, 84, 2)
  let ph = peephole_identities(17, 17) + peephole_identities(17, 9) * 100
  println("{s1}:{w0}:{w1}:{w2}:{w3}:{cs}:{acc}:{cl}:{tg}:{ph}")
}
'''

SIMD_OOB_TRAP_SRC = r'''module wave26_oob
fn bad(ref a: List[F32], n: USize) -> F32 {
  var acc: F32 = 0.0f32
  for i in 0usize..n { acc += a[i] }
  acc
}
fn main() io {
  var a: List[F32] = [1.0f32, 2.0f32, 3.0f32, 4.0f32]
  let _ = bad(a, 5usize)
}
'''

SIMD_NEG_TRAP_SRC = r'''module wave26_neg
fn bad(ref a: List[F32], lo: Int, hi: Int) -> F32 {
  var acc: F32 = 0.0f32
  for i in lo..hi { acc += a[i] }
  acc
}
fn main() io {
  var a: List[F32] = [1.0f32, 2.0f32, 3.0f32, 4.0f32]
  let _ = bad(a, -1, 4)
}
'''

BENCH_SRC = r'''module wave26_bench
use std.rt (f32_bits, f64_bits, to_f32, to_f64, to_u8, to_int)
use std.io (println)
use std.math (dot_f32)

export fn bench_dot_f32() -> Int {
  let n: USize = 1536usize
  var a: List[F32] = []
  var b: List[F32] = []
  for i in 0usize..n {
    a.push(to_f32(i % 17usize) * 0.125f32 - 0.5f32)
    b.push(to_f32(i % 13usize) * 0.25f32 - 1.0f32)
  }
  var acc: F32 = 0.0f32
  for _ in 0..8000 {
    acc += dot_f32(a, 0usize, b, 0usize, n)
  }
  to_int(f32_bits(acc))
}

export fn bench_simd_saxpy_f32() -> Int {
  let n: USize = 4096usize
  var a: List[F32] = []
  var b: List[F32] = []
  var c: List[F32] = []
  for i in 0usize..n {
    a.push(to_f32(i % 31usize) * 0.0625f32)
    b.push(to_f32(i % 19usize) * 0.125f32)
    c.push(0.0f32)
  }
  for rep in 0..2500 {
    let k = 0.5f32 + to_f32(rep % 5) * 0.125f32
    for i in 0usize..n {
      c[i] = a[i] * k + b[i]
    }
  }
  var s: F32 = 0.0f32
  for i in 0usize..n { s += c[i] }
  to_int(f32_bits(s))
}

export fn bench_simd_dot_f64() -> Int {
  let n: USize = 2048usize
  var a: List[F64] = []
  var b: List[F64] = []
  for i in 0usize..n {
    a.push(to_f64(i % 29usize) * 0.125 - 1.0)
    b.push(to_f64(i % 23usize) * 0.25 - 2.0)
  }
  var acc: F64 = 0.0
  for _ in 0..3000 {
    var s: F64 = 0.0
    var i: USize = 0usize
    while i < n {
      s += a[i] * b[i]
      i += 1usize
    }
    acc += s
  }
  to_int(f64_bits(acc))
}

export fn bench_br_table_vm() -> Int {
  var acc: Int = 12345
  var i: Int = 0
  while i < 2000000 {
    let op = (acc ^ i) & 15
    acc = match op {
      0 { acc + 3 }
      1 { acc - 5 }
      2 { acc ^ 0x55aa }
      3 { acc + (i & 7) }
      4 { acc - (i & 15) }
      5 { acc ^ 0x1357 }
      6 { acc + 11 }
      7 { acc - 13 }
      8 { acc ^ (i & 31) }
      9 { acc + 17 }
      10 { acc - 19 }
      11 { acc ^ 0x2468 }
      12 { acc + 23 }
      13 { acc - 29 }
      14 { acc ^ 0x369c }
      _ { acc + 1 }
    }
    i += 1
  }
  acc
}

export fn bench_select_clamp() -> Int {
  var acc: Int = 0
  var rng: U64 = 0x9e3779b97f4a7c15u64
  var i: Int = 0
  while i < 3000000 {
    rng = rng ^ (rng << 13u64)
    rng = rng ^ (rng >> 7u64)
    rng = rng ^ (rng << 17u64)
    let x = to_int(rng & 255u64) - 128
    let lo = (i & 31) - 64
    let hi = lo + 96
    let v = if x < lo { lo } else if x > hi { hi } else { x }
    acc += v
    i += 1
  }
  acc
}

fn main() io {
  println("{bench_br_table_vm()}")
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
        runner = tmp / "wasi.js"
        runner.write_text(WASI_JS)

        # 1. All 14 SIMD128 auto-vec patterns + dot_f32_blocks exact IEEE-754 bit parity
        simd_src = tmp / "simd.swt"
        simd_src.write_text(SIMD_PARITY_SRC)
        simd_native = tmp / "simd_native"
        simd_wasm_rel = tmp / "simd_rel.wasm"
        simd_wasm_nosimd = tmp / "simd_nosimd.wasm"
        build_bin(compiler, simd_src, simd_native, ["--release"])
        build_bin(compiler, simd_src, simd_wasm_rel, ["--target", "wasm32", "--release"])
        build_bin(compiler, simd_src, simd_wasm_nosimd, ["--target", "wasm32", "--release", "--no-simd"])

        out_native = subprocess.run([str(simd_native)], capture_output=True, text=True, check=True).stdout
        out_rel = run_wasi(simd_wasm_rel, runner)
        out_nosimd = run_wasi(simd_wasm_nosimd, runner)
        assert out_rel == out_native, f"WASM SIMD != x86-64!\nWASM:\n{out_rel}\nx86-64:\n{out_native}"
        assert out_nosimd == out_native, f"WASM --no-simd != x86-64!\nNO-SIMD:\n{out_nosimd}\nx86-64:\n{out_native}"

        ops_rel = scan_wasm_opcodes(simd_wasm_rel.read_bytes())
        ops_nosimd = scan_wasm_opcodes(simd_wasm_nosimd.read_bytes())
        assert ops_rel.get(0xFD, 0) >= 25, f"expected >=25 SIMD128 ops in release wasm, got {ops_rel.get(0xFD, 0)}"
        assert ops_nosimd.get(0xFD, 0) == 0, f"expected 0 SIMD128 ops under --no-simd, got {ops_nosimd.get(0xFD, 0)}"
        print(f"[PASS] 1. SIMD128 auto-vec (for/while, USize/Int, ref/inout, array/List, dot_f32_blocks): 100% IEEE-754 bit-exact vs x86-64 & --no-simd (simd_ops={ops_rel.get(0xFD, 0)})")

        # 2. SIMD bounds & negative start traps preserved
        for label, src_txt in [("oob", SIMD_OOB_TRAP_SRC), ("neg_start", SIMD_NEG_TRAP_SRC)]:
            p = tmp / f"trap_{label}.swt"
            w = tmp / f"trap_{label}.wasm"
            p.write_text(src_txt)
            build_bin(compiler, p, w, ["--target", "wasm32", "--release"])
            run_wasi(w, runner, expect_trap=True)
        print("[PASS] 2. SIMD128 OOB and negative-start traps preserved")

        # 3. O(1) br_table match, branchless select, trap preservation, peepholes
        ctrl_src = tmp / "ctrl.swt"
        ctrl_src.write_text(BR_TABLE_SELECT_SRC)
        ctrl_native = tmp / "ctrl_native"
        ctrl_wasm_rel = tmp / "ctrl_rel.wasm"
        ctrl_wasm_noopt = tmp / "ctrl_noopt.wasm"
        build_bin(compiler, ctrl_src, ctrl_native, ["--release"])
        build_bin(compiler, ctrl_src, ctrl_wasm_rel, ["--target", "wasm32", "--release"])
        build_bin(compiler, ctrl_src, ctrl_wasm_noopt, ["--target", "wasm32", "--no-opt"])

        c_nat = subprocess.run([str(ctrl_native)], capture_output=True, text=True, check=True).stdout
        c_rel = run_wasi(ctrl_wasm_rel, runner)
        c_noopt = run_wasi(ctrl_wasm_noopt, runner)
        assert c_rel == c_nat, f"ctrl wasm != native: {c_rel!r} vs {c_nat!r}"
        assert c_noopt == c_nat, f"ctrl no-opt != native: {c_noopt!r} vs {c_nat!r}"
        c_ops = scan_wasm_opcodes(ctrl_wasm_rel.read_bytes())
        assert c_ops.get(0x0E, 0) >= 4, f"expected >=4 br_table ops (signed/u64/char/enum), got {c_ops.get(0x0E, 0)}"
        assert c_ops.get(0x1B, 0) >= 3, f"expected >=3 select ops (clamp + antiwrap), got {c_ops.get(0x1B, 0)}"
        print(f"[PASS] 3. O(1) br_table ({c_ops.get(0x0E, 0)} emitted), branchless select ({c_ops.get(0x1B, 0)} emitted), 64-bit antiwrap & div-by-0 trap preservation verified")

        # 4. Binary size invariants
        hello_wasm = tmp / "hello.wasm"
        build_bin(compiler, ROOT / "examples" / "hello", hello_wasm, ["--target", "wasm32", "--release", "--strip"])
        hsz = hello_wasm.stat().st_size
        assert hsz <= 226, f"hello.wasm size regression: {hsz} B > 226 B"
        print(f"[PASS] 4. examples/hello wasm32 --release --strip = {hsz} B (<= 226 B)")

        # 5. Optional A/B Benchmark
        if args.bench:
            bench_src = tmp / "bench.swt"
            bench_src.write_text(BENCH_SRC)
            new_wasm = tmp / "bench_new.wasm"
            build_bin(compiler, bench_src, new_wasm, ["--target", "wasm32", "--release", "--strip"])
            benches = [
                "bench_dot_f32",
                "bench_simd_saxpy_f32",
                "bench_simd_dot_f64",
                "bench_br_table_vm",
                "bench_select_clamp",
            ]
            print("\n=== Wave 26 WASM32 A/B Benchmark ===")
            old_wasm = None
            if args.baseline:
                old_wasm = tmp / "bench_old.wasm"
                build_bin(pathlib.Path(args.baseline), bench_src, old_wasm, ["--target", "wasm32", "--release", "--strip"])
                print(f"  bench.wasm size : {old_wasm.stat().st_size} B -> {new_wasm.stat().st_size} B")
            import json
            for fn in benches:
                r_new = json.loads(
                    subprocess.run(["node", str(runner), str(new_wasm), "bench", fn], capture_output=True, text=True, check=True).stdout
                )
                if old_wasm is not None:
                    r_old = json.loads(
                        subprocess.run(["node", str(runner), str(old_wasm), "bench", fn], capture_output=True, text=True, check=True).stdout
                    )
                    assert r_new["result"] == r_old["result"], f"{fn} mismatch: {r_new} vs {r_old}"
                    sp = r_old["ms"] / max(r_new["ms"], 1e-6)
                    print(f"  {fn:22s}: {r_old['ms']:7.2f} ms -> {r_new['ms']:7.2f} ms ({sp:.2f}x)")
                else:
                    print(f"  {fn:22s}: {r_new['ms']:7.2f} ms (res={r_new['result']})")

    print("ALL wave26_wasm_speed_size tests PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
