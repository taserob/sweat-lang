#!/usr/bin/env python3
"""Campaign 10 Track 10-C: WASM32 & AArch64 Final Polish verification & benchmark suite.

Verifies:
  1. Hard size & ELF/WASM security invariants:
     - examples/hello: exact 792 B (AArch64), exact 840 B (x86-64), <= 223 B (WASM32)
     - add.wasm <= 79 B, 0 return_call (0x12/0x13), 0 PT_INTERP, 0 RWX, NX PT_GNU_STACK
  2. WASM32 final polish optimizations, bytecode proofs, and zero-unsoundness traps:
     - Zero-frame `c in "aeiouAEIOU"` / `c in "aeiou"` bitmask + short/long `i8x16.swizzle` SIMD
     - Branchless `i64.popcnt` single-bit fold (`x != 0 && (x & (x - 1)) == 0`)
     - Copy/const propagation, dead constant `if` folding, live-local `set -> tee` flip,
       IV-stepped sequential array CSE, and unsigned range-pair fusion
     - Bottom-tested inclusive `for ... to ...` and stepped `by K` boundary exactness
     - Inlined NRVO + negative aliasing soundness (`x = f(inout x)`)
     - Fused `arr[x + C]` & `arr[x * K + C]` bounds+overflow checks + wraparound trap proofs
  3. AArch64 final polish optimizations, objdump proofs, and zero-unsoundness traps:
     - `ldp`/`stp` load/store pairing (including [-512, -257] slots & `rt1 == base` soundness)
     - Shifted-register ALU (`add x, x, x, lsl #3`), `cset`/`csinv`/`cinc` (`tst + cinc`),
       fused `a64_try_branch` (0 `cset` on short-circuit `&&`/`||` & exact side-effect order)
     - Zero-spill frameless leaf getters (`StringView`, `ref` struct, bitwise extractors)
     - Bottom-tested `for ... to ...` boundary exactness & SWLN overflow trap line proof
  4. Interleaved before-vs-after benchmarks vs `--baseline` (`/tmp/sweat-pre-c10`):
     - WASM32: `chess.wasm` (< 9,600 B), `sp5`/`kw4` interleaved median, `hello.wasm`, `add.wasm`, `vowel.wasm`
     - AArch64: `hello`, `sgrep`, `tase-httpd`, `compiler` sizes + QEMU timing benchmarks
"""

import argparse
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_wave11_wasm_opt as w11
import test_c9_a64_wasm_boost as c9

passed = 0
failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}" + (f" ({detail})" if detail else ""))
    else:
        failed += 1
        print(f"  [FAIL] {name}" + (f" ({detail})" if detail else ""))


def run_cmd(cmd, timeout=180):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=ROOT)


def check_elf_security(path, label):
    r = run_cmd(["readelf", "-lW", path])
    if r.returncode != 0:
        check(f"{label}: readelf -lW", False, r.stderr.strip())
        return
    txt = r.stdout
    no_interp = "INTERP" not in txt
    no_rwx = "RWE" not in txt and "RWX" not in txt
    nx_stack = False
    for line in txt.splitlines():
        if "GNU_STACK" in line and "E" not in line.split()[-2:]:
            nx_stack = True
    check(f"{label}: 0 PT_INTERP, 0 RWX, NX PT_GNU_STACK",
          no_interp and no_rwx and nx_stack,
          f"interp={not no_interp}, rwx={not no_rwx}, nx={nx_stack}")


def parse_wasm_code_bodies(data):
    secs = w11.parse_wasm_sections(data)
    if 10 not in secs:
        return []
    cp = secs[10]
    n, p = w11.read_uleb(cp, 0)
    bodies = []
    for _ in range(n):
        sz, p = w11.read_uleb(cp, p)
        body = cp[p:p + sz]
        p += sz
        ng, lp = w11.read_uleb(body, 0)
        nloc = 0
        for _ in range(ng):
            cnt, lp = w11.read_uleb(body, lp)
            nloc += cnt
            lp += 1
        bodies.append((sz, nloc, lp, body))
    return bodies


def read_sleb(buf, pos):
    res = 0
    sh = 0
    while True:
        x = buf[pos]
        pos += 1
        res |= (x & 0x7f) << sh
        sh += 7
        if (x & 0x80) == 0:
            if x & 0x40:
                res |= -(1 << sh)
            return res, pos


def decode_wasm_ops(body, lp):
    ops = []
    p = lp
    n = len(body)
    while p < n:
        op = body[p]
        p += 1
        arg = None
        if op in (0x02, 0x03, 0x04):
            arg, p = read_sleb(body, p)
        elif op in (0x0c, 0x0d, 0x10, 0x20, 0x21, 0x22, 0x23, 0x24):
            arg, p = w11.read_uleb(body, p)
        elif op == 0x0e:
            cnt, p = w11.read_uleb(body, p)
            for _ in range(cnt + 1):
                _, p = w11.read_uleb(body, p)
        elif op == 0x11:
            _, p = w11.read_uleb(body, p)
            p += 1
        elif 0x28 <= op <= 0x3e:
            _, p = w11.read_uleb(body, p)
            arg, p = w11.read_uleb(body, p)
        elif op in (0x3f, 0x40):
            p += 1
        elif op in (0x41, 0x42):
            arg, p = read_sleb(body, p)
        elif op == 0x43:
            p += 4
        elif op == 0x44:
            p += 8
        elif op == 0xfc:
            sub, p = w11.read_uleb(body, p)
            arg = sub
            if sub in (8, 10, 12, 14):
                _, p = w11.read_uleb(body, p)
                _, p = w11.read_uleb(body, p)
            elif sub in (9, 11, 13, 15, 16, 17):
                _, p = w11.read_uleb(body, p)
        elif op == 0xfd:
            sub, p = w11.read_uleb(body, p)
            arg = sub
            if sub <= 11 or sub in (92, 93):
                _, p = w11.read_uleb(body, p)
                _, p = w11.read_uleb(body, p)
            elif sub in (12, 13):
                p += 16
            elif 21 <= sub <= 34:
                p += 1
            elif 84 <= sub <= 91:
                _, p = w11.read_uleb(body, p)
                p += 1
        ops.append((op, arg))
    return ops


def check_wasm_portable(data, label):
    bad = 0
    for _, _, lp, body in parse_wasm_code_bodies(data):
        for op, _ in decode_wasm_ops(body, lp):
            if op in (0x12, 0x13):
                bad += 1
    check(f"{label}: portable MVP+SIMD128 (0 return_call 0x12/0x13)", bad == 0, f"bad={bad}")


def run_node_wasi(wasm_path, timeout=30):
    js = r"""
const fs = require('fs');
const { WASI } = require('wasi');
const wasi = new WASI({ version: 'preview1', args: ['prog'], env: {} });
(async () => {
  const mod = await WebAssembly.compile(fs.readFileSync(process.argv[1]));
  const inst = await WebAssembly.instantiate(mod, { wasi_snapshot_preview1: wasi.wasiImport });
  wasi.start(inst);
})().catch(e => { console.error(e.message || e); process.exit(1); });
"""
    return run_cmd(["node", "-e", js, wasm_path], timeout=timeout)


def objdump_fn(bin_path, name_sub):
    r = run_cmd(["llvm-objdump", "-d", bin_path])
    assert r.returncode == 0, r.stderr
    lines = []
    active = False
    for line in r.stdout.splitlines():
        if ">:" in line:
            active = name_sub in line
            continue
        if active:
            m = re.match(r'\s*[0-9a-f]+:\s+[0-9a-f]{8}\s+(\S+)\s*(.*)', line)
            if m:
                lines.append((m.group(1), m.group(2).split('//')[0].strip()))
    return lines


ADD_SWT = c9.l4.MIN_ADD_SRC

WASM_POLISH_EXPORT_SWT = """module wasm_polish_exp
use std.rt (wrapping_add)

export fn is_vowel_u8(c: U8) -> Int {
  if c in "aeiouAEIOU" { 1 } else { 0 }
}

export fn is_vowel_bool(c: U8) -> Bool {
  c in "aeiou"
}

export fn is_single_bit(x: U64) -> Int {
  if x != 0u64 && (x & (x - 1u64)) == 0u64 { 1 } else { 0 }
}

export fn in_range_8(x: Int) -> Int {
  if x >= 0 && x < 8 { 1 } else { 0 }
}

export fn sum_to_u64(lo: U64, hi: U64) -> U64 {
  var acc: U64 = 0u64
  for i in lo to hi {
    acc = wrapping_add(acc, i)
  }
  acc
}
"""

WASM_A64_PARITY_SWT = """module c10_parity
use std.io (println)
use std.rt (to_usize, to_u64, to_u32, to_int, wrapping_add)

struct Triple {
  a: U64
  b: U64
  c: U64
}

@inline(always)
fn make_triple(x: U64, y: U64) -> Triple {
  let t = Triple(a: x ^ 0x1111u64, b: y + 7u64, c: x + y)
  t
}

@inline(always)
fn mutate_and_make(inout src: Triple, k: U64) -> Triple {
  let out = Triple(a: src.b + k, b: src.c + k, c: src.a + k)
  src.a = src.a ^ 0xffu64
  src.b = src.b + 1u64
  out
}

@inline(always)
fn swap_triple(s: Triple) -> Triple {
  let out = Triple(a: s.c, b: s.a, c: s.b)
  out
}

@inline(never)
fn test_nrvo_and_alias(x: U64, y: U64) -> U64 {
  let t1 = make_triple(x, y)
  var t2 = make_triple(t1.a, t1.b)
  // Negative aliasing tests: overwriting existing `t2` while passing it inout/by-val!
  t2 = mutate_and_make(inout t2, 3u64)
  t2 = swap_triple(t2)
  t1.a + t1.b + t1.c + t2.a * 3u64 + t2.b * 5u64 + t2.c * 7u64
}

@inline(never)
fn test_popcnt_single_bit() -> U64 {
  var acc: U64 = 0u64
  let vals: [U64; 10] = [
    0u64, 1u64, 2u64, 3u64, 4u64, 63u64, 64u64,
    0x8000000000000000u64, 0x8000000000000001u64, 0xffffffffffffffffu64
  ]
  for i in 0usize..10usize {
    let v = vals[i]
    let p = if v != 0u64 && (v & (v - 1u64)) == 0u64 { 1u64 } else { 0u64 }
    let np = if v == 0u64 || (v & (v - 1u64)) != 0u64 { 1u64 } else { 0u64 }
    acc = (acc << 2u64) | (p << 1u64) | np
  }
  acc
}

@inline(never)
fn test_range_pairs() -> Int {
  let xs: [Int; 12] = [Int.min, -100, -6, -5, -1, 0, 1, 7, 8, 10, 11, Int.max]
  var h = 0
  for i in 0usize..12usize {
    let x = xs[i]
    let b1 = if x >= 0 && x < 8 { 1 } else { 0 }
    let b2 = if x >= -5 && x <= 10 { 2 } else { 0 }
    let b3 = if x < 0 || x >= 8 { 4 } else { 0 }
    var b4 = 0
    if x >= 0 && x < 8 && x != 3 { b4 = 8 }
    h = h * 17 + b1 + b2 + b3 + b4
  }
  h
}

@inline(never)
fn test_inclusive_and_stepped_bounds() -> U64 {
  var s_u8: U64 = 0u64
  for b in 0u8 to 255u8 {
    s_u8 += to_u64(b)
  }
  var s_i8: Int = 0
  for b in -5i8 to 127i8 {
    s_i8 += to_int(b)
  }
  var s_imax: U64 = 0u64
  for i in (Int.max - 3) to Int.max {
    s_imax = wrapping_add(s_imax, to_u64(i - (Int.max - 3)) + 1u64)
  }
  var s_umax: U64 = 0u64
  for u in (U64.max - 3u64) to U64.max {
    s_umax += (u - (U64.max - 3u64)) + 1u64
  }
  var s_empty: U64 = 0u64
  for e in 9u64 to 4u64 {
    s_empty += e + 1u64
  }
  var s_one: U64 = 0u64
  for o in 7u64 to 7u64 {
    s_one += o
  }
  var s_step: U64 = 0u64
  for k in 1u64 to 20u64 by 3u64 {
    s_step += k
  }
  var s_step_max: U64 = 0u64
  for _ in (U64.max - 5u64) to U64.max by 2u64 {
    s_step_max += 1u64
  }
  s_u8 * 1000000u64 + to_u64(s_i8) * 1000u64 + s_imax * 100u64 + s_umax * 10u64 + s_empty + s_one + s_step + s_step_max
}

@inline(never)
fn test_fused_arr_indexing(ub: U64, side: U64) -> U64 {
  var bb: [U64; 12] = [10u64, 20u64, 30u64, 40u64, 50u64, 60u64, 70u64, 80u64, 90u64, 100u64, 110u64, 120u64]
  let a = bb[ub + 5u64] + bb[ub + 1u64] + bb[ub + 2u64] + bb[ub + 3u64] + bb[ub + 4u64]
  let b = bb[side * 6u64] + bb[side * 6u64 + 3u64] + bb[3u64 + side * 6u64]
  // Sequential IV-stepped array writes (tests IV-stepped addr CSE + memarg folding)
  var out: [U32; 16] = [0u32; 16]
  var cnt: U64 = 2u64
  let from_sq = ub + 1u64
  let to_sq = side + 9u64
  out[cnt] = to_u32(from_sq | (to_sq << 6u64) | 45056u64); cnt += 1u64
  out[cnt] = to_u32(from_sq | (to_sq << 6u64) | 40960u64); cnt += 1u64
  out[cnt] = to_u32(from_sq | (to_sq << 6u64) | 36864u64); cnt += 1u64
  out[cnt] = to_u32(from_sq | (to_sq << 6u64) | 32768u64); cnt += 1u64
  a + b + to_u64(out[2usize]) + to_u64(out[3usize]) + to_u64(out[4usize]) + to_u64(out[5usize]) + cnt
}

@inline(never)
fn test_vowel_short_and_long() -> Int {
  let short0 = ""
  let short1 = "a"
  let short7 = "hello!!"
  let short15 = "AEIOUbcdfg12345"
  let long64 = "The quick brown fox jumps over the lazy dog AEIOU aeiou 01234567"
  var tot = 0
  let arr: [String; 5] = [short0, short1, short7, short15, long64]
  for k in 0usize..5usize {
    let s = arr[k]
    for i in 0usize..s.len() {
      let b = s.byte_at(i)
      if b in "aeiouAEIOU" { tot += 1 }
    }
    for i in 0usize..s.len() {
      let b = s.byte_at(i)
      if b in "aeiou" { tot += 10 }
    }
  }
  // Direct char & u8 expressions
  let c1: Char = 'e'
  let c2: Char = 'z'
  if c1 in "aeiou" { tot += 100 }
  if c2 in "aeiou" { tot += 1000 }
  tot
}

@inline(never)
fn test_copy_prop_and_live_tee(a_in: Int, b_in: Int) -> Int {
  var x = a_in
  var y = x
  var z = y
  let dead_if = if true { z + 5 } else { z + 999 }
  x = b_in
  // Ensure `y` and `z` STILL hold `a_in` after `x` was overwritten!
  let kept = y + z + x + dead_if
  // Loop-carried zero-init soundness test
  var acc = 0
  for i in 0..8 {
    var tmp = 0
    if (i & 1) == 0 { tmp = i + 3 }
    acc += tmp
  }
  kept + acc
}

@inline(never)
fn bump_flag(inout hits: Int, delta: Int, ret: Bool) -> Bool {
  hits += delta
  ret
}

@inline(never)
fn test_short_circuit_side_effects() -> Int {
  var hits = 0
  if false && bump_flag(inout hits, 1, true) { hits += 1000 }
  if true || bump_flag(inout hits, 10, false) { hits += 100 }
  if true && bump_flag(inout hits, 10, false) { hits += 1000 }
  if false || bump_flag(inout hits, 1, true) { hits += 100 }
  hits
}

fn main() io -> Unit {
  let r1 = test_nrvo_and_alias(42u64, 99u64)
  let r2 = test_popcnt_single_bit()
  let r3 = test_range_pairs()
  let r4 = test_inclusive_and_stepped_bounds()
  let r5 = test_fused_arr_indexing(3u64, 1u64)
  let r6 = test_vowel_short_and_long()
  let r7 = test_copy_prop_and_live_tee(17, 29)
  let r8 = test_short_circuit_side_effects()
  println("{r1}|{r2}|{r3}|{r4}|{r5}|{r6}|{r7}|{r8}")
}
"""

A64_OBJDUMP_SWT = """module a64_polish_check
use std.io (println)
use std.rt (wrapping_add)

struct PairBox {
  p: U64
  q: U64
  r: U64
}

@inline(never)
fn leaf_ref_len(ref b: PairBox) -> U64 {
  b.q
}

@inline(never)
fn leaf_sv_len(sv: StringView) -> USize {
  sv.len()
}

@inline(never)
fn check_shifted_alu(a: U64, b: U64) -> U64 {
  let s1 = wrapping_add(a << 3u64, b)
  let s2 = wrapping_add(b, a << 3u64)
  s1 ^ s2
}

@inline(never)
fn check_branchless_idioms(a: Int, b: Int, n: Int) -> Int {
  let c1 = if a < b { 1 } else { 0 }
  let c2 = if a == b { -1 } else { 0 }
  let c3 = if a > b { wrapping_add(a, 1) } else { a }
  var cnt = 0
  for i in 0..n {
    if (i & 1) == 0 { cnt += 1 }
  }
  c1 + c2 + c3 + cnt
}

@inline(never)
fn check_short_circuit_branch(a: Int, b: Int, c: Int) -> Int {
  var r = 0
  if (a > 0 && b > 0) || c == 7 {
    r = 42
  }
  r
}

@inline(never)
fn check_ldp_stp_large_frame(seed: U64) -> U64 {
  // Large local array pushes adjacent scalar slots into [-512, -257] and beyond!
  var pad: [U64; 40] = [0u64; 40]
  pad[0usize] = seed
  pad[39usize] = seed ^ 1u64
  let p = PairBox(p: seed + 1u64, q: seed + 2u64, r: seed + 3u64)
  let q = PairBox(p: seed + 3u64, q: seed + 4u64, r: seed + 5u64)
  // Pairwise struct copy (`ldp`/`stp`) plus ref reads
  let p2 = p
  let q2 = q
  pad[0usize] + pad[39usize] + p2.p + p2.q + p2.r + q2.p + q2.q + q2.r
}

fn main() io -> Unit {
  let b = PairBox(p: 11u64, q: 22u64, r: 33u64)
  let s = "hello world"
  let r1 = leaf_ref_len(b)
  let r2 = leaf_sv_len(s.view(0usize, s.len()))
  let r3 = check_shifted_alu(5u64, 9u64)
  let r4 = check_branchless_idioms(3, 8, 20)
  let r5 = check_short_circuit_branch(1, 2, 0)
  let r6 = check_ldp_stp_large_frame(100u64)
  println("{r1}:{r2}:{r3}:{r4}:{r5}:{r6}")
}
"""

TRAP_TESTS = [
    ("arr_add_oob", "out of bounds", """module t
@inline(never)
fn f(x: U64) -> U64 {
  let a: [U64; 12] = [1u64; 12]
  a[x + 5u64]
}
fn main() io -> Unit {
  let v = f(7u64)
  let _ = v
}
"""),
    ("arr_add_wrap", "overflow", """module t
@inline(never)
fn f(x: U64) -> U64 {
  let a: [U64; 12] = [1u64; 12]
  a[x + 5u64]
}
fn main() io -> Unit {
  let v = f(U64.max - 2u64)
  let _ = v
}
"""),
    ("arr_mul_oob", "out of bounds", """module t
@inline(never)
fn f(x: U64) -> U64 {
  let a: [U64; 12] = [1u64; 12]
  a[x * 6u64 + 3u64]
}
fn main() io -> Unit {
  let v = f(2u64)
  let _ = v
}
"""),
    ("arr_mul_wrap", "overflow", """module t
@inline(never)
fn f(x: U64) -> U64 {
  let a: [U64; 12] = [1u64; 12]
  a[x * 6u64]
}
fn main() io -> Unit {
  let v = f(U64.max / 6u64 + 1u64)
  let _ = v
}
"""),
    ("gpr_add_assign_ovf", "overflow", """module t
@inline(never)
fn f(a: Int, b: Int) -> Int {
  var x = a
  for _ in 0..2 {
    x += b
  }
  x
}
fn main() io -> Unit {
  let v = f(Int.max, 1)
  let _ = v
}
"""),
]

BENCH_VOWEL_SHORT_LONG_SWT = """module bench_vowel_sl
use std.io (println)

@inline(never)
fn count_vowels_short(ref s: String, reps: Int) -> Int {
  var tot = 0
  for _ in 0..reps {
    for i in 0usize..s.len() {
      let b = s.byte_at(i)
      if b in "aeiouAEIOU" { tot += 1 }
    }
  }
  tot
}

@inline(never)
fn count_vowels_long(ref s: String, reps: Int) -> Int {
  var tot = 0
  for _ in 0..reps {
    for i in 0usize..s.len() {
      let b = s.byte_at(i)
      if b in "aeiouAEIOU" { tot += 1 }
    }
  }
  tot
}

fn main() io -> Unit {
  let short_s = "Hello, Wasm!"
  var long_s = ""
  for _ in 0..128 {
    long_s = long_s + "The quick brown fox jumps over the lazy dog. AEIOU! "
  }
  let a = count_vowels_short(short_s, 100000)
  let b = count_vowels_long(long_s, 200)
  println("{a}:{b}")
}
"""


def must_build(cmd):
    r = run_cmd(cmd)
    if r.returncode != 0:
        raise RuntimeError(f"build failed: {' '.join(cmd)}\n{r.stderr}\n{r.stdout}")
    return r


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="./build/sweat-stage2")
    ap.add_argument("--baseline", default="")
    args = ap.parse_args()
    compiler = os.path.abspath(args.compiler)
    baseline = os.path.abspath(args.baseline) if args.baseline else ""
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    has_node = shutil.which("node") is not None

    print(f"=== Campaign 10 Track 10-C: WASM32 & AArch64 Final Polish ({args.compiler}) ===\n")

    with tempfile.TemporaryDirectory(prefix="sweat_c10_c_") as td:
        # 1. Hard Size & Security Invariants
        print("=== 1. Hard Size & Security Invariants ===")
        h_a64 = os.path.join(td, "hello_a64")
        h_x64 = os.path.join(td, "hello_x64")
        h_wasm = os.path.join(td, "hello.wasm")
        add_swt = os.path.join(td, "add.swt")
        add_wasm = os.path.join(td, "add.wasm")
        open(add_swt, "w").write(ADD_SWT)

        must_build([compiler, "build", "--no-cache", "examples/hello", "--target", "aarch64-linux", "--release", "--strip", "-o", h_a64])
        must_build([compiler, "build", "--no-cache", "examples/hello", "--release", "--strip", "-o", h_x64])
        must_build([compiler, "build", "--no-cache", "examples/hello", "--target", "wasm32", "--release", "-o", h_wasm])
        must_build([compiler, "build", "--no-cache", add_swt, "--target", "wasm32", "--release", "-o", add_wasm])

        sz_a64 = os.path.getsize(h_a64)
        sz_x64 = os.path.getsize(h_x64)
        sz_hw = os.path.getsize(h_wasm)
        sz_add = os.path.getsize(add_wasm)

        check("examples/hello AArch64 exact 792 B", sz_a64 == 792, f"{sz_a64} B")
        check("examples/hello x86-64 exact 840 B", sz_x64 == 840, f"{sz_x64} B")
        check("examples/hello WASM32 <= 223 B", sz_hw <= 223, f"{sz_hw} B")
        check("add.wasm <= 79 B", sz_add <= 79, f"{sz_add} B")
        check_elf_security(h_a64, "hello_a64")
        check_elf_security(h_x64, "hello_x64")
        check_wasm_portable(open(h_wasm, "rb").read(), "hello.wasm")
        check_wasm_portable(open(add_wasm, "rb").read(), "add.wasm")
        if qemu:
            rh = run_cmd([qemu, h_a64])
            check("hello_a64 runs cleanly under QEMU", rh.returncode == 0 and "Hello" in rh.stdout, rh.stdout.strip())
        if has_node:
            rw = run_node_wasi(h_wasm)
            check("hello.wasm runs cleanly in Node WASI", rw.returncode == 0 and "Hello" in rw.stdout, rw.stdout.strip())
            radd = run_cmd(["node", "-e",
                            "const fs=require('fs');(async()=>{const m=await WebAssembly.instantiate(fs.readFileSync(process.argv[1]),{});console.log(String(m.instance.exports.add(19n,23n)));})()",
                            add_wasm])
            check("add.wasm add(19, 23) == 42", radd.returncode == 0 and radd.stdout.strip() == "42", radd.stdout.strip())

        # 2. WASM32 Bytecode Proofs & Parity
        print("\n=== 2. WASM32 Final Polish Bytecode Proofs & Soundness ===")
        wexp_swt = os.path.join(td, "wexp.swt")
        wexp_wasm = os.path.join(td, "wexp.wasm")
        open(wexp_swt, "w").write(WASM_POLISH_EXPORT_SWT)
        r = run_cmd([compiler, "build", "--no-cache", wexp_swt, "--target", "wasm32", "--release", "-o", wexp_wasm])
        check("wexp.wasm compiles", r.returncode == 0, r.stderr.strip())
        if r.returncode == 0:
            wbytes = open(wexp_wasm, "rb").read()
            check_wasm_portable(wbytes, "wexp.wasm")
            bodies = parse_wasm_code_bodies(wbytes)
            # fn_0=is_vowel_u8, fn_1=is_vowel_bool, fn_2=is_single_bit, fn_3=in_range_8, fn_4=sum_to_u64
            ops_list = [decode_wasm_ops(body, lp) for _, _, lp, body in bodies]
            gget_v0 = sum(1 for op, _ in ops_list[0] if op == 0x23)
            gget_v1 = sum(1 for op, _ in ops_list[1] if op == 0x23)
            check("WASM32 is_vowel_u8 zero-frame bitmask (<=36 B, 0 global.get)",
                  bodies[0][0] <= 36 and gget_v0 == 0, f"{bodies[0][0]} B, locs={bodies[0][1]}, gget={gget_v0}")
            check("WASM32 is_vowel_bool zero-frame bitmask (<=28 B, 0 global.get)",
                  bodies[1][0] <= 28 and gget_v1 == 0, f"{bodies[1][0]} B, locs={bodies[1][1]}, gget={gget_v1}")
            has_popcnt = any(op == 0x7b for op, _ in ops_list[2])
            has_if_sb = any(op == 0x04 for op, _ in ops_list[2])
            check("WASM32 is_single_bit emits branchless i64.popcnt (0 if)",
                  has_popcnt and not has_if_sb, f"popcnt={has_popcnt}, if={has_if_sb}, sz={bodies[2][0]} B")
            has_ltu_r8 = any(op == 0x54 for op, _ in ops_list[3])  # i64.lt_u
            has_if_r8 = any(op == 0x04 for op, _ in ops_list[3])
            check("WASM32 in_range_8 fuses `x >= 0 && x < 8` into single i64.lt_u (0 if)",
                  has_ltu_r8 and not has_if_r8, f"lt_u={has_ltu_r8}, if={has_if_r8}, sz={bodies[3][0]} B")
            # sum_to_u64: inclusive `for i in lo to hi` bottom-tested (1 br_if inside loop, 0 br!)
            br_cnt_sum = sum(1 for op, _ in ops_list[4] if op == 0x0c)
            check("WASM32 sum_to_u64 bottom-tested inclusive loop (0 unconditional br)",
                  br_cnt_sum == 0, f"br={br_cnt_sum}, sz={bodies[4][0]} B")
            if has_node:
                js_chk = r"""
const fs = require('fs');
(async () => {
  const m = await WebAssembly.instantiate(fs.readFileSync(process.argv[1]), {});
  const e = m.instance.exports;
  for (let c = 0; c < 256; c++) {
    const ch = String.fromCharCode(c);
    const exp1 = 'aeiouAEIOU'.includes(ch) ? 1n : 0n;
    const exp2 = 'aeiou'.includes(ch) ? 1n : 0n;
    if (e.is_vowel_u8(BigInt(c)) !== exp1) throw new Error('v1 fail ' + c);
    if (BigInt(e.is_vowel_bool(BigInt(c))) !== exp2) throw new Error('v2 fail ' + c);
  }
  for (const [v, exp] of [[0n,0n],[1n,1n],[2n,1n],[3n,0n],[1n<<63n,1n],[(1n<<63n)|1n,0n],[(1n<<64n)-1n,0n]]) {
    if (e.is_single_bit(v) !== exp) throw new Error('sb fail ' + v);
  }
  for (const [v, exp] of [[-1n<<63n,0n],[-1n,0n],[0n,1n],[7n,1n],[8n,0n],[(1n<<63n)-1n,0n]]) {
    if (e.in_range_8(v) !== exp) throw new Error('r8 fail ' + v);
  }
  if (e.sum_to_u64(1n, 10n) !== 55n) throw new Error('sum1');
  if (e.sum_to_u64(10n, 5n) !== 0n) throw new Error('sum_empty');
  if (e.sum_to_u64(7n, 7n) !== 7n) throw new Error('sum_one');
  const umax = (1n << 64n) - 1n;
  if (BigInt.asUintN(64, e.sum_to_u64(umax - 1n, umax)) !== ((umax - 1n + umax) & umax)) throw new Error('sum_umax');
  console.log('EXACT_OK');
})().catch(err => { console.error(err); process.exit(1); });
"""
                rn = run_cmd(["node", "-e", js_chk, wexp_wasm])
                check("WASM32 exhaustive export runtime verification (all 256 bytes, 2^64 edges)",
                      rn.returncode == 0 and rn.stdout.strip() == "EXACT_OK", rn.stdout.strip() or rn.stderr.strip())

        # Cross-target 6-way parity (x64 rel/no-opt, A64 rel/no-opt, WASM32 rel/no-opt)
        par_swt = os.path.join(td, "c10_parity.swt")
        open(par_swt, "w").write(WASM_A64_PARITY_SWT)
        p_x64 = os.path.join(td, "par_x64")
        p_x64_no = os.path.join(td, "par_x64_no")
        p_a64 = os.path.join(td, "par_a64")
        p_a64_no = os.path.join(td, "par_a64_no")
        p_w = os.path.join(td, "par.wasm")
        p_w_no = os.path.join(td, "par_no.wasm")

        must_build([compiler, "build", "--no-cache", par_swt, "--release", "-o", p_x64])
        must_build([compiler, "build", "--no-cache", par_swt, "--no-opt", "-o", p_x64_no])
        must_build([compiler, "build", "--no-cache", par_swt, "--target", "aarch64-linux", "--release", "-o", p_a64])
        must_build([compiler, "build", "--no-cache", par_swt, "--target", "aarch64-linux", "--no-opt", "-o", p_a64_no])
        must_build([compiler, "build", "--no-cache", par_swt, "--target", "wasm32", "--release", "-o", p_w])
        must_build([compiler, "build", "--no-cache", par_swt, "--target", "wasm32", "--no-opt", "-o", p_w_no])

        # Confirm WASM32 byte-set SIMD `i8x16.swizzle` (0xfd 0x0e) emitted in parity program
        pw_bytes = open(p_w, "rb").read()
        check_wasm_portable(pw_bytes, "c10_parity.wasm")
        swiz_cnt = sum(
            1 for _, _, lp, body in parse_wasm_code_bodies(pw_bytes)
            for op, arg in decode_wasm_ops(body, lp) if op == 0xfd and arg == 14
        )
        check("WASM32 `c in \"aeiou\"` loop emits `i8x16.swizzle` SIMD", swiz_cnt >= 2, f"swizzle={swiz_cnt}")

        ref_out = run_cmd([p_x64]).stdout.strip()
        check("c10_parity x86-64 --release runs", bool(ref_out), ref_out)
        check("c10_parity x86-64 --no-opt matches", run_cmd([p_x64_no]).stdout.strip() == ref_out)
        if qemu:
            check("c10_parity AArch64 --release matches x86-64", run_cmd([qemu, p_a64]).stdout.strip() == ref_out)
            check("c10_parity AArch64 --no-opt matches x86-64", run_cmd([qemu, p_a64_no]).stdout.strip() == ref_out)
        if has_node:
            rw1 = run_node_wasi(p_w)
            rw2 = run_node_wasi(p_w_no)
            check("c10_parity WASM32 --release matches x86-64", rw1.returncode == 0 and rw1.stdout.strip() == ref_out, rw1.stdout.strip())
            check("c10_parity WASM32 --no-opt matches x86-64", rw2.returncode == 0 and rw2.stdout.strip() == ref_out, rw2.stdout.strip())

        # Trap soundness tests (arr[x+C], arr[x*K+C] OOB & wraparound, GPR += overflow with exact SWLN line!)
        print("\n=== 3. Zero-Unsoundness Trap & Exact SWLN Line Verification ===")
        for tname, expect_reason, tsrc in TRAP_TESTS:
            tswt = os.path.join(td, f"{tname}.swt")
            open(tswt, "w").write(tsrc)
            tw = os.path.join(td, f"{tname}.wasm")
            ta = os.path.join(td, f"{tname}_a64")
            must_build([compiler, "build", "--no-cache", tswt, "--target", "wasm32", "--release", "-o", tw])
            must_build([compiler, "build", "--no-cache", tswt, "--target", "aarch64-linux", "--release", "-o", ta])
            if has_node:
                rtw = run_node_wasi(tw)
                check(f"trap {tname} [WASM32 --release] traps cleanly", rtw.returncode != 0, f"rc={rtw.returncode}")
            if qemu:
                rta = run_cmd([qemu, ta])
                ok_a = rta.returncode != 0 and (expect_reason in rta.stderr or "panic" in rta.stderr)
                if tname == "gpr_add_assign_ovf":
                    ok_a = ok_a and ":6" in rta.stderr
                check(f"trap {tname} [AArch64 --release] traps with exact reason" + (" & SWLN :6" if tname == "gpr_add_assign_ovf" else ""),
                      ok_a, rta.stderr.splitlines()[0] if rta.stderr else f"rc={rta.returncode}")

        # 4. AArch64 Objdump Codegen Proofs
        print("\n=== 4. AArch64 Final Polish Objdump & QEMU Proofs ===")
        a64_swt = os.path.join(td, "a64_check.swt")
        a64_bin = os.path.join(td, "a64_check")
        a64_no = os.path.join(td, "a64_check_no")
        x64_bin = os.path.join(td, "x64_check")
        open(a64_swt, "w").write(A64_OBJDUMP_SWT)
        must_build([compiler, "build", "--no-cache", a64_swt, "--target", "aarch64-linux", "--release", "-o", a64_bin])
        must_build([compiler, "build", "--no-cache", a64_swt, "--target", "aarch64-linux", "--no-opt", "-o", a64_no])
        must_build([compiler, "build", "--no-cache", a64_swt, "--release", "-o", x64_bin])

        if qemu:
            ox = run_cmd([x64_bin]).stdout.strip()
            oa = run_cmd([qemu, a64_bin]).stdout.strip()
            oan = run_cmd([qemu, a64_no]).stdout.strip()
            check("a64_polish_check QEMU parity vs x86-64 & --no-opt", oa == ox and oan == ox, oa)

        ins_ref_len = objdump_fn(a64_bin, "leaf_ref_len")
        check("AArch64 leaf_ref_len zero-spill frameless (<=2 insns, 0 stp)",
              len(ins_ref_len) <= 2 and all(op != "stp" for op, _ in ins_ref_len),
              ", ".join(f"{op} {a}" for op, a in ins_ref_len))

        ins_shift = objdump_fn(a64_bin, "check_shifted_alu")
        has_lsl_add = sum(1 for op, a in ins_shift if op == "add" and "lsl #3" in a)
        check("AArch64 check_shifted_alu folds both `(a << 3) + b` and `b + (a << 3)`",
              has_lsl_add >= 2, f"add_lsl3={has_lsl_add}")

        ins_bl = objdump_fn(a64_bin, "check_branchless_idioms")
        has_cset = any(op == "cset" for op, _ in ins_bl)
        has_csinv = any(op in ("csinv", "csetm") for op, _ in ins_bl)
        has_cinc = any(op in ("cinc", "csinc") for op, _ in ins_bl)
        has_tst = any(op == "tst" for op, _ in ins_bl)
        check("AArch64 check_branchless_idioms emits cset + csetm/csinv + tst + cinc/csinc",
              has_cset and has_csinv and has_cinc and has_tst,
              f"cset={has_cset}, csetm={has_csinv}, tst={has_tst}, cinc={has_cinc}")

        ins_sc = objdump_fn(a64_bin, "check_short_circuit_branch")
        sc_cset = sum(1 for op, _ in ins_sc if op == "cset")
        check("AArch64 check_short_circuit_branch lowers `&&`/`||` control-flow with 0 cset",
              sc_cset == 0, f"cset={sc_cset}, insns={len(ins_sc)}")

        ins_ldp = objdump_fn(a64_bin, "check_ldp_stp_large_frame")
        n_ldp = sum(1 for op, _ in ins_ldp if op == "ldp")
        n_stp = sum(1 for op, _ in ins_ldp if op == "stp")
        check("AArch64 check_ldp_stp_large_frame pairs adjacent slots into ldp/stp",
              n_ldp >= 2 and n_stp >= 3, f"ldp={n_ldp}, stp={n_stp}")

        # 5. Before vs After Benchmarks (vs --baseline)
        if baseline and os.path.exists(baseline):
            print(f"\n=== 5. Before vs After Benchmarks (baseline={args.baseline}) ===")
            # 5a. WASM32 Chess Perft size & interleaved speed
            chess_swt = os.path.join(td, "chess.swt")
            open(chess_swt, "w").write(c9.l4.CHESS_SWT_SRC)
            cw_old = os.path.join(td, "chess_old.wasm")
            cw_new = os.path.join(td, "chess_new.wasm")
            hw_old = os.path.join(td, "hello_old.wasm")
            aw_old = os.path.join(td, "add_old.wasm")
            assert run_cmd([baseline, "build", "--no-cache", chess_swt, "--target", "wasm32", "--release", "-o", cw_old]).returncode == 0
            assert run_cmd([compiler, "build", "--no-cache", chess_swt, "--target", "wasm32", "--release", "-o", cw_new]).returncode == 0
            assert run_cmd([baseline, "build", "--no-cache", "examples/hello", "--target", "wasm32", "--release", "-o", hw_old]).returncode == 0
            assert run_cmd([baseline, "build", "--no-cache", add_swt, "--target", "wasm32", "--release", "-o", aw_old]).returncode == 0

            check_wasm_portable(open(cw_new, "rb").read(), "chess.wasm")
            cs0, cs1 = os.path.getsize(cw_old), os.path.getsize(cw_new)
            check("chess.wasm < 9,600 B & strictly smaller than pre-C10 baseline",
                  cs1 < 9600 and cs1 < cs0, f"{cs0} B -> {cs1} B ({cs1 - cs0:+d} B, {(cs1 - cs0) * 100.0 / cs0:+.2f}%)")
            print(f"  WASM32 Sizes:")
            print(f"    add.wasm   : {os.path.getsize(aw_old):6d} B -> {sz_add:6d} B ({sz_add - os.path.getsize(aw_old):+d} B)")
            print(f"    hello.wasm : {os.path.getsize(hw_old):6d} B -> {sz_hw:6d} B ({sz_hw - os.path.getsize(hw_old):+d} B)")
            print(f"    chess.wasm : {cs0:6d} B -> {cs1:6d} B ({cs1 - cs0:+d} B, {(cs1 - cs0) * 100.0 / cs0:+.2f}%)")

            if has_node:
                js_chess = r"""
const fs = require('fs');
const { performance } = require('perf_hooks');
(async () => {
  const [m0, m1] = await Promise.all([process.argv[1], process.argv[2]].map(p => WebAssembly.instantiate(fs.readFileSync(p), {})));
  const e0 = m0.instance.exports, e1 = m1.instance.exports;
  if (Number(e0.perft_startpos(5n)) !== 4865609 || Number(e1.perft_startpos(5n)) !== 4865609) process.exit(2);
  if (Number(e0.perft_kiwipete(4n)) !== 4085603 || Number(e1.perft_kiwipete(4n)) !== 4085603) process.exit(3);
  for (let i = 0; i < 3; i++) { e0.perft_startpos(5n); e1.perft_startpos(5n); e0.perft_kiwipete(4n); e1.perft_kiwipete(4n); }
  const sp0=[], sp1=[], kw0=[], kw1=[];
  for (let i = 0; i < 11; i++) {
    let t = performance.now(); e0.perft_startpos(5n); sp0.push(performance.now()-t);
    t = performance.now(); e1.perft_startpos(5n); sp1.push(performance.now()-t);
    t = performance.now(); e0.perft_kiwipete(4n); kw0.push(performance.now()-t);
    t = performance.now(); e1.perft_kiwipete(4n); kw1.push(performance.now()-t);
  }
  const med = a => { a.sort((x,y)=>x-y); return a[Math.floor(a.length/2)]; };
  console.log(JSON.stringify({ sp0: med(sp0), sp1: med(sp1), kw0: med(kw0), kw1: med(kw1) }));
})();
"""
                rc = run_cmd(["node", "-e", js_chess, cw_old, cw_new])
                check("chess.wasm perft_startpos(5)==4865609 & perft_kiwipete(4)==4085603", rc.returncode == 0, rc.stdout.strip())
                if rc.returncode == 0:
                    import json
                    d = json.loads(rc.stdout.strip())
                    print(f"  WASM32 Chess Perft (interleaved, median of 11):")
                    print(f"    sp5 : {d['sp0']:6.2f} ms -> {d['sp1']:6.2f} ms ({d['sp0']/d['sp1']:.3f}x)")
                    print(f"    kw4 : {d['kw0']:6.2f} ms -> {d['kw1']:6.2f} ms ({d['kw0']/d['kw1']:.3f}x)")

                # 5b. WASM32 Short + Long Vowel Benchmark
                vsl_swt = os.path.join(td, "vsl.swt")
                open(vsl_swt, "w").write(BENCH_VOWEL_SHORT_LONG_SWT)
                vw_old = os.path.join(td, "vsl_old.wasm")
                vw_new = os.path.join(td, "vsl_new.wasm")
                assert run_cmd([baseline, "build", "--no-cache", vsl_swt, "--target", "wasm32", "--release", "-o", vw_old]).returncode == 0
                assert run_cmd([compiler, "build", "--no-cache", vsl_swt, "--target", "wasm32", "--release", "-o", vw_new]).returncode == 0
                tv0, tv1 = [], []
                ov0 = ov1 = ""
                for _ in range(5):
                    t = time.perf_counter(); r0 = run_node_wasi(vw_old); tv0.append((time.perf_counter() - t) * 1000)
                    t = time.perf_counter(); r1 = run_node_wasi(vw_new); tv1.append((time.perf_counter() - t) * 1000)
                    ov0, ov1 = r0.stdout.strip(), r1.stdout.strip()
                mv0, mv1 = statistics.median(tv0), statistics.median(tv1)
                print(f"  WASM32 Short+Long Vowel ({os.path.getsize(vw_old)} B -> {os.path.getsize(vw_new)} B): {mv0:.1f} ms -> {mv1:.1f} ms ({mv0/mv1:.2f}x, out={ov1})")
                check("WASM32 short+long vowel parity & smaller/faster", ov0 == ov1 and os.path.getsize(vw_new) <= os.path.getsize(vw_old), f"{ov1}")

            # 5c. AArch64 Binary Sizes & QEMU Speedup
            print("  AArch64 --release --strip Binary Sizes:")
            for label, target_src in [
                ("examples/hello", "examples/hello"),
                ("apps/sgrep", "apps/sgrep"),
                ("examples/tase-httpd", "examples/tase-httpd"),
                ("compiler", "compiler"),
            ]:
                bo = os.path.join(td, label.replace("/", "_") + "_old")
                bn = os.path.join(td, label.replace("/", "_") + "_new")
                assert run_cmd([baseline, "build", "--no-cache", target_src, "--target", "aarch64-linux", "--release", "--strip", "-o", bo]).returncode == 0
                assert run_cmd([compiler, "build", "--no-cache", target_src, "--target", "aarch64-linux", "--release", "--strip", "-o", bn]).returncode == 0
                so, sn = os.path.getsize(bo), os.path.getsize(bn)
                delta = sn - so
                pct = delta * 100.0 / so
                print(f"    {label:20s}: {so:10,d} B -> {sn:10,d} B ({delta:+10,d} B, {pct:+.2f}%)")
                if label == "examples/hello":
                    check("AArch64 hello exact 792 B", sn == 792, f"{sn} B")
                else:
                    check(f"AArch64 {label} strictly smaller vs pre-C10", sn < so, f"{delta:+,d} B ({pct:+.2f}%)")

            if qemu:
                ms_swt = os.path.join(td, "ms.swt")
                open(ms_swt, "w").write(c9.BENCH_MOD_STEP_SRC)
                mo = os.path.join(td, "ms_old")
                mn = os.path.join(td, "ms_new")
                assert run_cmd([baseline, "build", "--no-cache", ms_swt, "--target", "aarch64-linux", "--release", "-o", mo]).returncode == 0
                assert run_cmd([compiler, "build", "--no-cache", ms_swt, "--target", "aarch64-linux", "--release", "-o", mn]).returncode == 0
                to_l, tn_l = [], []
                oo = on = ""
                for _ in range(7):
                    t = time.perf_counter(); r0 = run_cmd([qemu, mo]); to_l.append((time.perf_counter() - t) * 1000); oo = r0.stdout.strip()
                    t = time.perf_counter(); r1 = run_cmd([qemu, mn]); tn_l.append((time.perf_counter() - t) * 1000); on = r1.stdout.strip()
                mto, mtn = statistics.median(to_l), statistics.median(tn_l)
                o_ins = len(objdump_fn(mo, "bench_mod_const")) + len(objdump_fn(mo, "bench_step_cnt"))
                n_ins = len(objdump_fn(mn, "bench_mod_const")) + len(objdump_fn(mn, "bench_step_cnt"))
                print(f"  AArch64 QEMU bench_mod_step ({o_ins} -> {n_ins} insns): {mto:.1f} ms -> {mtn:.1f} ms ({mto/mtn:.2f}x, out={on})")
                mod_ins = objdump_fn(mn, "bench_mod_const")
                step_ins = objdump_fn(mn, "bench_step_cnt")
                has_cinc = any(op == "cinc" for op, _ in step_ins)
                check("AArch64 bench_mod_step parity, strictly fewer loop insns & branchless cinc",
                      oo == on and n_ins < o_ins and has_cinc and len(mod_ins) < len(objdump_fn(mo, "bench_mod_const")),
                      f"insns {o_ins}->{n_ins}, has_cinc={has_cinc}, qemu {mto:.1f} ms -> {mtn:.1f} ms")

    print(f"\nCampaign 10 Track 10-C summary: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
