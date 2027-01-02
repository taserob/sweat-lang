#!/usr/bin/env python3
"""AArch64 integer lowering optimizations: correctness, traps and objdump checks.

Covers:
  - Masked 32-bit modular expressions (xorshift/LCG/FNV) and overflow-check elision
  - Narrow U8/I8/U16/I16/U32/I32 add/sub/mul and immediate arithmetic
  - Power-of-two checked multiplication and multiply-by-zero side effects
  - Range endpoint snapshots and loop constants across calls and nested loops
  - Shift, negative-value, and mixed signed/unsigned edge semantics
  - Trap preservation for every optimized checked operation
  - Optional --baseline-compiler parity check against the pre-change backend
"""
import argparse
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run_cmd(cmd, timeout=180):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def disasm_fn(objdump, bin_path, substr):
    r = run_cmd([objdump, "-d", "--no-show-raw-insn", bin_path])
    if r.returncode != 0:
        r = run_cmd([objdump, "-d", bin_path])
    assert r.returncode == 0, r.stderr
    lines = r.stdout.splitlines()
    collecting = False
    out = []
    for line in lines:
        if re.match(r"^[0-9a-f]+\s+<.*>:$", line):
            collecting = substr in line
        if collecting:
            out.append(line)
    return "\n".join(out)


def inner_loop(asm):
    """Return the first complete backward branch and its target instructions."""
    insns = {}
    for line in asm.splitlines():
        instr = re.match(r"^\s*([0-9a-f]+):\s+(?:[0-9a-f]{8}\s+)?(.*)$", line)
        if not instr:
            continue
        pc, text = int(instr[1], 16), instr[2]
        insns[pc] = text
        branch = re.match(r"b(?:\.\w+)?\s+(?:0x)?([0-9a-f]+)\b", text)
        if branch:
            start = int(branch[1], 16)
            if start < pc and start in insns:
                return "\n".join(op for addr, op in insns.items() if addr >= start)
    raise AssertionError(asm)


SAFE_SRC = r"""module a64_int_opt
use std.io (println)
use std.rt (to_int, to_u8, to_u16, to_u32, to_i16, to_i32, to_u64, wrapping_add, wrapping_sub, wrapping_mul,
            saturating_add, saturating_sub, saturating_mul)

const MASK: Int = 0xFFFFFFFF

var bumps: Int = 0

@inline(never)
fn bump() -> Int {
  bumps += 1
  7
}

@inline(never)
fn mix_loop(seed: Int, steps: Int) -> x: Int = seed & MASK {
  for i in steps {
    x = ((x ^ (x >> 13)) * 1597334677) & MASK
    x = ((x ^ (x >> 15)) + (i ^ 2654435761)) & MASK
  }
}

const FACTOR: U64 = 6364136223846793005u64

@inline(never)
fn word_loop(seed: U64, steps: Int) -> x: U64 = seed {
  for i in steps {
    x = wrapping_add(wrapping_mul(x, FACTOR), 1442695040888963407u64)
    x = x ^ (x >> 27u64)
    x = x ^ 0x9e3779b97f4a7c15u64
  }
}

@inline(always)
fn next_word(x: U32) -> U32 {
  wrapping_add(wrapping_mul(x, 10989179u32), 0x8da6b343u32)
}

@inline(never)
fn inline_loop(seed: U32, steps: Int) -> x: U32 = seed {
  for _ in steps { x = next_word(x) }
}

@inline(never)
fn difference(x: U32, y: U32, z: U32) -> U64 {
  to_u64(wrapping_sub(z, wrapping_mul(x, y)))
}

@inline(never)
fn masked_shifts(x: Int, n: Int) -> Int {
  (x << (n & 63)) ^ (x >> (63 & n))
}

@inline(never)
fn replace(inout x: Int) -> Int { x = 99; 3 }

@inline(never)
fn shift_order(seed: Int) {
  var x = seed
  let shifted = x << (replace(inout x) & 63)
  assert shifted == seed << 3 && x == 99
}

@inline(never)
fn mask32(x: U32, y: U32, high: U64) -> U64 {
  // Both inputs to the nested operation are truncated by the W instruction.
  let a = x ^ (to_u32(high) | 0xff00ff00u32)
  let b = x | (0x00ff00ffu32 & y)
  to_u64(a) ^ to_u64(b)
}

@inline(never)
fn change_limit(inout n: Int) { n = 1 }

@inline(never)
fn range_snapshots(n: Int) {
  var limit = n
  var sum = 0
  for i in 0..limit {
    sum += i
    limit = 0
  }
  assert sum == 45
  limit = n
  for i in 0..=limit by 2 {
    change_limit(inout limit)
    if i == 4 { continue }
    sum += i
  }
  assert sum == 71
  limit = n
  for _ in limit {
    sum += limit
    limit -= 1
  }
  assert sum == 126
  for i in 0..(n * 3 + 1) { sum += i }
  assert sum == 591
  var z = 0u64
  for i in 0xfffffffffffffffd_u64..=0xffffffffffffffff_u64 { z = wrapping_add(z, i) }
  assert to_int(z) == -6
}

// Keep more live values across the call than there are callee-saved GPRs.
@inline(never)
fn pressured(seed: U64, n: Int) -> U64 {
  var a = seed; var b = seed; var c = seed; var d = seed; var e = seed
  var f = seed; var g = seed; var h = seed; var j = seed; var k = seed
  for i in n {
    a = wrapping_add(a, b); b = c ^ a; c = wrapping_add(c, d)
    d = e ^ c; e = wrapping_mul(e, FACTOR)
    for t in i { f = wrapping_add(f ^ e, to_u64(t) ^ 0x2545f4914f6cdd1du64) }
    g = word_loop(f ^ g, i)
    h = wrapping_mul(h ^ g, 0xbf58476d1ce4e5b9u64)
    j = wrapping_add(h, j); k = k ^ j
  }
  a ^ b ^ c ^ d ^ e ^ f ^ g ^ h ^ j ^ k
}

@inline(never)
fn masked_fnv(ref data: Bytes) -> h: Int = 2166136261 {
  for b = data h = ((h ^ to_int(b)) * 16777619) & MASK
}

@inline(never)
fn masked_mix(x: Int) -> Int {
  let a = (x & 0xffffffff) * 3
  let b = (x & 0xffffffff) ^ 0x80000001
  let c = ((x & 0xffffffff) + 7) & 0xffffffff
  a ^ b ^ c
}

@inline(never)
fn pow2_mul(x: Int) -> Int { x * 8 }

@inline(never)
fn pow2_mul2(x: Int) -> Int { x * 2 }

@inline(never)
fn pow2_mul_u(x: U64) -> U64 { x * 16u64 }

@inline(never)
fn zero_mul(x: Int) -> Int { x * 0 }

@inline(never)
fn zero_mul_call() -> Int { bump() * 0 }

@inline(never) fn u8_add(a: U8, b: U8) -> U8 { a + b }
@inline(never) fn u8_sub(a: U8, b: U8) -> U8 { a - b }
@inline(never) fn u8_mul(a: U8, b: U8) -> U8 { a * b }
@inline(never) fn u8_addk(a: U8) -> U8 { a + 17u8 }
@inline(never) fn u8_subk(a: U8) -> U8 { a - 17u8 }

@inline(never) fn i8_add(a: I8, b: I8) -> I8 { a + b }
@inline(never) fn i8_sub(a: I8, b: I8) -> I8 { a - b }
@inline(never) fn i8_mul(a: I8, b: I8) -> I8 { a * b }
@inline(never) fn i8_addk(a: I8) -> I8 { a + 17i8 }
@inline(never) fn i8_subk(a: I8) -> I8 { a - 17i8 }
@inline(never) fn i8_or(a: I8, b: I8) -> I8 { a | b }

@inline(never) fn u16_add(a: U16, b: U16) -> U16 { a + b }
@inline(never) fn u16_sub(a: U16, b: U16) -> U16 { a - b }
@inline(never) fn u16_mul(a: U16, b: U16) -> U16 { a * b }
@inline(never) fn u16_addk(a: U16) -> U16 { a + 17u16 }
@inline(never) fn u16_subk(a: U16) -> U16 { a - 17u16 }

@inline(never) fn i16_add(a: I16, b: I16) -> I16 { a + b }
@inline(never) fn i16_sub(a: I16, b: I16) -> I16 { a - b }
@inline(never) fn i16_mul(a: I16, b: I16) -> I16 { a * b }
@inline(never) fn i16_addk(a: I16) -> I16 { a + 17i16 }
@inline(never) fn i16_subk(a: I16) -> I16 { a - 17i16 }

@inline(never) fn u32_add(a: U32, b: U32) -> U32 { a + b }
@inline(never) fn u32_sub(a: U32, b: U32) -> U32 { a - b }
@inline(never) fn u32_mul(a: U32, b: U32) -> U32 { a * b }
@inline(never) fn u32_addk(a: U32) -> U32 { a + 17u32 }
@inline(never) fn u32_subk(a: U32) -> U32 { a - 17u32 }

@inline(never) fn i32_add(a: I32, b: I32) -> I32 { a + b }
@inline(never) fn i32_sub(a: I32, b: I32) -> I32 { a - b }
@inline(never) fn i32_mul(a: I32, b: I32) -> I32 { a * b }
@inline(never) fn i32_addk(a: I32) -> I32 { a + 17i32 }
@inline(never) fn i32_subk(a: I32) -> I32 { a - 17i32 }

@inline(never)
fn shifts(x: Int) -> Int {
  ((x >> 3) ^ (x << 5)) + ((x & 0xffffffff) >> 1)
}

@inline(never)
fn shifted_words(seed: U32, high: Int) -> U64 {
  var x = seed
  for i in 0..31 {
    x = wrapping_mul(x ^ (x >> 9u32), 0x94d049bbu32)
    x = wrapping_add(x ^ (x << 11u32), to_u32(i) ^ 0xcda4b512u32)
    x = wrapping_sub(x, to_u32(high) >> 19u32)
  }
  to_u64(x)
}

@inline(never)
fn shifted_checked(x: U32, y: U32) -> U64 {
  // The left shift discards bit 31 before the checked addition.
  let a = x + (y << 1u32)
  let b = (y << 1u32) + x
  assert a == b
  assert (a >= (x >> 1u32)) && (x <= (a | 0x80000000u32))
  to_u64(a - (y >> 31u32))
}

@inline(never)
fn narrow_ops() -> Int {
  var h = 0
  h = (h * 31 + to_int(u8_add(200u8, 55u8))) & 0x7fffffff
  h = (h * 31 + to_int(u8_sub(200u8, 55u8))) & 0x7fffffff
  h = (h * 31 + to_int(u8_mul(15u8, 17u8))) & 0x7fffffff
  h = (h * 31 + to_int(u8_addk(200u8))) & 0x7fffffff
  h = (h * 31 + to_int(u8_subk(200u8))) & 0x7fffffff
  h = (h * 31 + to_int(i8_add(-100i8, 50i8))) & 0x7fffffff
  h = (h * 31 + to_int(i8_sub(-100i8, 25i8))) & 0x7fffffff
  h = (h * 31 + to_int(i8_mul(-11i8, 11i8))) & 0x7fffffff
  h = (h * 31 + to_int(i8_addk(-100i8))) & 0x7fffffff
  h = (h * 31 + to_int(i8_subk(-100i8))) & 0x7fffffff
  h = (h * 31 + to_int(i8_or(-1i8, 64i8))) & 0x7fffffff
  h = (h * 31 + to_int(u16_add(60000u16, 5535u16))) & 0x7fffffff
  h = (h * 31 + to_int(u16_sub(60000u16, 5535u16))) & 0x7fffffff
  h = (h * 31 + to_int(u16_mul(255u16, 257u16))) & 0x7fffffff
  h = (h * 31 + to_int(u16_addk(60000u16))) & 0x7fffffff
  h = (h * 31 + to_int(u16_subk(60000u16))) & 0x7fffffff
  h = (h * 31 + to_int(i16_add(-30000i16, 25000i16))) & 0x7fffffff
  h = (h * 31 + to_int(i16_sub(-30000i16, 2000i16))) & 0x7fffffff
  h = (h * 31 + to_int(i16_mul(-181i16, 181i16))) & 0x7fffffff
  h = (h * 31 + to_int(i16_addk(-30000i16))) & 0x7fffffff
  h = (h * 31 + to_int(i16_subk(-30000i16))) & 0x7fffffff
  h = (h * 31 + to_int(u32_add(4000000000u32, 294967295u32))) & 0x7fffffff
  h = (h * 31 + to_int(u32_sub(4000000000u32, 294967295u32))) & 0x7fffffff
  h = (h * 31 + to_int(u32_mul(65535u32, 65535u32))) & 0x7fffffff
  h = (h * 31 + to_int(u32_addk(4000000000u32))) & 0x7fffffff
  h = (h * 31 + to_int(u32_subk(4000000000u32))) & 0x7fffffff
  h = (h * 31 + to_int(i32_add(-2000000000i32, 1000000000i32))) & 0x7fffffff
  h = (h * 31 + to_int(i32_sub(-2000000000i32, 100000000i32))) & 0x7fffffff
  h = (h * 31 + to_int(i32_mul(-46340i32, 46340i32))) & 0x7fffffff
  h = (h * 31 + to_int(i32_addk(-2000000000i32))) & 0x7fffffff
  h = (h * 31 + to_int(i32_subk(-2000000000i32))) & 0x7fffffff
  h
}

@inline(never)
fn pow2_ops() -> Int {
  var h = 0
  h = (h * 31 + pow2_mul(1234567)) & 0x7fffffff
  h = (h * 31 + pow2_mul(-1234567)) & 0x7fffffff
  h = (h * 31 + pow2_mul2(1000000000)) & 0x7fffffff
  h = (h * 31 + pow2_mul2(-1000000000)) & 0x7fffffff
  h = (h * 31 + to_int(pow2_mul_u(123456789u64))) & 0x7fffffff
  h = (h * 31 + zero_mul(9223372036854775807)) & 0x7fffffff
  h = (h * 31 + zero_mul_call()) & 0x7fffffff
  h = (h * 31 + bumps) & 0x7fffffff
  h
}

// Exercise both ends of the shifted-immediate range and the first value
// outside it. Force comparisons against runtime values on both backends.
@inline(never)
fn compare_edges(x: Int) -> Int {
  to_int(x < 4096) + 2 * to_int(x >= -4096) + 4 * to_int(x > 0xfff000) +
    8 * to_int(x <= -0xfff000) + 16 * to_int(x == 0xfff001) + 32 * to_int(x == Int.min)
}

@inline(never)
fn narrow_edges(s: I8, u: U32) {
  assert saturating_add(s, -1i8) == I8.min
  assert saturating_mul(s, -1i8) == I8.max
  assert saturating_sub(u, U32.max) == 0u32
  assert saturating_mul(u, 2u32) == U32.max
  assert wrapping_mul(s, 3i8) == I8.min
  assert wrapping_add(wrapping_mul(u, 5u32), 7u32) == 2u32
}

fn main() io -> Unit {
  assert compare_edges(Int.min) == 41
  assert compare_edges(-0xfff000) == 9 && compare_edges(-0xffefff) == 1
  assert compare_edges(-4096) == 3 && compare_edges(-4097) == 1
  assert compare_edges(4095) == 3 && compare_edges(4096) == 2
  assert compare_edges(0xfff000) == 2 && compare_edges(0xfff001) == 22
  assert compare_edges(Int.max) == 6
  narrow_edges(I8.min, U32.max)
  assert inline_loop(0xadedbeefu32, 512) == 0xaa364aefu32
  assert difference(U32.max, 3, U32.max) == 2u64
  assert difference(2, 1, 1) == 0xffffffffu64
  assert masked_shifts(-1, -1) == Int.max
  assert masked_shifts(123, 64) == 0
  assert masked_shifts(-16, 2) == 60
  shift_order(47)
  assert mask32(0x1010u32, U32.max, 0xfefefefedeadbeefu64) == 0xff52ff00u64
  range_snapshots(10)
  assert word_loop(123456789u64, 0) == 123456789u64
  assert to_int(word_loop(123456789u64, 1000)) == -6999315610153479392
  println("{pressured(1321u64, 19)}")
  assert mix_loop(1, 50) == 0x18d7f22c
  assert mix_loop(9, 50) == 0xa3033a3c
  assert mix_loop(2026, 50) == 0x8ba33c0d
  let empty = "".as_bytes()
  let data = "hello, world".as_bytes()
  let h1 = mix_loop(-1, 7) ^ mix_loop(0, 3) ^ mix_loop(42, 0)
  let h2 = masked_fnv(data) ^ masked_fnv(empty)
  let h3 = masked_mix(-1) ^ masked_mix(9223372036854775807) ^ masked_mix(123456789)
  let h4 = narrow_ops()
  let h5 = pow2_ops()
  let h6 = shifts(-123456789) ^ shifts(123456789) ^ shifts(-1)
  let h7 = shifted_words(U32.max, -41) ^ shifted_words(0x80000000u32, 0x5a5a0000ffffffff)
  assert shifted_checked(1u32, 0x80000000u32) == 0u64
  assert shifted_checked(5u32, 0xfffffffcu32) == 0xfffffffcu64
  println("{h1}:{h2}:{h3}:{h4}:{h5}:{h6}:{bumps}:{h7}")
}
"""


TRAP_CASES = [
    (
        "u32_shifted_add_overflow",
        "overflow",
        r"""module t_u32_shifted_add
@inline(never)
fn f(a: U32, b: U32) -> U32 { a + (b << 5u32) }
fn main() -> Unit { let _ = f(32u32, 0x7ffffffu32) }
""",
    ),
    (
        "u32_shifted_sub_underflow",
        "overflow",
        r"""module t_u32_shifted_sub
@inline(never)
fn f(a: U32, b: U32) -> U32 { a - (b >> 31u32) }
fn main() -> Unit { let _ = f(0u32, 0x80000000u32) }
""",
    ),
    (
        "u8_add_overflow",
        "overflow",
        r"""module t_u8_add
@inline(never)
fn f(a: U8, b: U8) -> U8 { a + b }
fn main() -> Unit { let _ = f(200u8, 100u8) }
""",
    ),
    (
        "u8_sub_underflow",
        "overflow",
        r"""module t_u8_sub
@inline(never)
fn f(a: U8, b: U8) -> U8 { a - b }
fn main() -> Unit { let _ = f(3u8, 4u8) }
""",
    ),
    (
        "u8_mul_overflow",
        "overflow",
        r"""module t_u8_mul
@inline(never)
fn f(a: U8, b: U8) -> U8 { a * b }
fn main() -> Unit { let _ = f(16u8, 16u8) }
""",
    ),
    (
        "i8_add_overflow",
        "overflow",
        r"""module t_i8_add
@inline(never)
fn f(a: I8, b: I8) -> I8 { a + b }
fn main() -> Unit { let _ = f(127i8, 1i8) }
""",
    ),
    (
        "i8_sub_underflow",
        "overflow",
        r"""module t_i8_sub
@inline(never)
fn f(a: I8, b: I8) -> I8 { a - b }
fn main() -> Unit { let _ = f(-128i8, 1i8) }
""",
    ),
    (
        "i8_mul_overflow",
        "overflow",
        r"""module t_i8_mul
@inline(never)
fn f(a: I8, b: I8) -> I8 { a * b }
fn main() -> Unit { let _ = f(12i8, 12i8) }
""",
    ),
    (
        "u16_add_overflow",
        "overflow",
        r"""module t_u16_add
@inline(never)
fn f(a: U16, b: U16) -> U16 { a + b }
fn main() -> Unit { let _ = f(65535u16, 1u16) }
""",
    ),
    (
        "u16_sub_underflow",
        "overflow",
        r"""module t_u16_sub
@inline(never)
fn f(a: U16, b: U16) -> U16 { a - b }
fn main() -> Unit { let _ = f(0u16, 1u16) }
""",
    ),
    (
        "u16_mul_overflow",
        "overflow",
        r"""module t_u16_mul
@inline(never)
fn f(a: U16, b: U16) -> U16 { a * b }
fn main() -> Unit { let _ = f(256u16, 256u16) }
""",
    ),
    (
        "i16_add_overflow",
        "overflow",
        r"""module t_i16_add
@inline(never)
fn f(a: I16, b: I16) -> I16 { a + b }
fn main() -> Unit { let _ = f(32767i16, 1i16) }
""",
    ),
    (
        "i16_sub_underflow",
        "overflow",
        r"""module t_i16_sub
@inline(never)
fn f(a: I16, b: I16) -> I16 { a - b }
fn main() -> Unit { let _ = f(-32768i16, 1i16) }
""",
    ),
    (
        "i16_mul_overflow",
        "overflow",
        r"""module t_i16_mul
@inline(never)
fn f(a: I16, b: I16) -> I16 { a * b }
fn main() -> Unit { let _ = f(200i16, 200i16) }
""",
    ),
    (
        "u32_add_overflow",
        "overflow",
        r"""module t_u32_add
@inline(never)
fn f(a: U32, b: U32) -> U32 { a + b }
fn main() -> Unit { let _ = f(4294967295u32, 1u32) }
""",
    ),
    (
        "u32_sub_underflow",
        "overflow",
        r"""module t_u32_sub
@inline(never)
fn f(a: U32, b: U32) -> U32 { a - b }
fn main() -> Unit { let _ = f(0u32, 1u32) }
""",
    ),
    (
        "u32_mul_overflow",
        "overflow",
        r"""module t_u32_mul
@inline(never)
fn f(a: U32, b: U32) -> U32 { a * b }
fn main() -> Unit { let _ = f(65536u32, 65536u32) }
""",
    ),
    (
        "i32_add_overflow",
        "overflow",
        r"""module t_i32_add
@inline(never)
fn f(a: I32, b: I32) -> I32 { a + b }
fn main() -> Unit { let _ = f(2147483647i32, 1i32) }
""",
    ),
    (
        "i32_sub_underflow",
        "overflow",
        r"""module t_i32_sub
@inline(never)
fn f(a: I32, b: I32) -> I32 { a - b }
fn main() -> Unit { let _ = f(-2147483648i32, 1i32) }
""",
    ),
    (
        "i32_mul_overflow",
        "overflow",
        r"""module t_i32_mul
@inline(never)
fn f(a: I32, b: I32) -> I32 { a * b }
fn main() -> Unit { let _ = f(65536i32, 65536i32) }
""",
    ),
    (
        "u8_addk_overflow",
        "overflow",
        r"""module t_u8_addk
@inline(never)
fn f(a: U8) -> U8 { a + 17u8 }
fn main() -> Unit { let _ = f(240u8) }
""",
    ),
    (
        "u8_subk_underflow",
        "overflow",
        r"""module t_u8_subk
@inline(never)
fn f(a: U8) -> U8 { a - 17u8 }
fn main() -> Unit { let _ = f(16u8) }
""",
    ),
    (
        "i8_addk_overflow",
        "overflow",
        r"""module t_i8_addk
@inline(never)
fn f(a: I8) -> I8 { a + 17i8 }
fn main() -> Unit { let _ = f(120i8) }
""",
    ),
    (
        "i8_subk_underflow",
        "overflow",
        r"""module t_i8_subk
@inline(never)
fn f(a: I8) -> I8 { a - 17i8 }
fn main() -> Unit { let _ = f(-120i8) }
""",
    ),
    (
        "u16_addk_overflow",
        "overflow",
        r"""module t_u16_addk
@inline(never)
fn f(a: U16) -> U16 { a + 17u16 }
fn main() -> Unit { let _ = f(65530u16) }
""",
    ),
    (
        "i16_subk_underflow",
        "overflow",
        r"""module t_i16_subk
@inline(never)
fn f(a: I16) -> I16 { a - 17i16 }
fn main() -> Unit { let _ = f(-32760i16) }
""",
    ),
    (
        "pow2_signed_overflow",
        "overflow",
        r"""module t_pow2_s
@inline(never)
fn f(a: Int) -> Int { a * 8 }
fn main() -> Unit { let _ = f(1152921504606846976) }
""",
    ),
    (
        "pow2_signed2_overflow",
        "overflow",
        r"""module t_pow2_s2
@inline(never)
fn f(a: Int) -> Int { a * 2 }
fn main() -> Unit { let _ = f(-9223372036854775808) }
""",
    ),
    (
        "pow2_unsigned_overflow",
        "overflow",
        r"""module t_pow2_u
@inline(never)
fn f(a: U64) -> U64 { a * 16u64 }
fn main() -> Unit { let _ = f(1152921504606846976u64) }
""",
    ),
    (
        "zero_mul_evaluates_lhs",
        "overflow",
        r"""module t_zero_mul
@inline(never)
fn f(a: Int) -> Int { (a + 1) * 0 }
fn main() -> Unit { let _ = f(9223372036854775807) }
""",
    ),
    (
        "negative_unmasked_mul",
        "overflow",
        r"""module t_neg_mul
@inline(never)
fn f(x: Int) -> Int { ((x ^ (x >> 13)) * 1597334677) & 0xFFFFFFFF }
fn main() -> Unit { let _ = f(-9223372036854775808) }
""",
    ),
    (
        "u32_shift_overflow",
        "overflow",
        r"""module t_shift
@inline(never)
fn f(a: U32, s: U32) -> U32 { a << s }
fn main() -> Unit { let _ = f(1u32, 32u32) }
""",
    ),
]


def boundary_traps():
    """Keep operands in parameters to test emitted instructions, not constant folding."""
    for ty in ("I8", "I16", "I32", "Int"):
        for name, expr in (("neg", "-a"), ("mul", "a * b"), ("div", "a / b"), ("rem", "a % b")):
            yield f"{name}_{ty}_min", "overflow", f"""module trap
@inline(never) fn f(a: {ty}, b: {ty}) -> {ty} {{ {expr} }}
fn main() {{ let _ = f({ty}.min, -1) }}
"""
    for name, ty, expr, value in (
        ("abs_method", "Int", "a.abs()", "Int.min"),
        ("abs_if", "Int", "if a < 0 { -a } else { a }", "Int.min"),
        ("mul3_max", "Int", "a * 3", "Int.max"),
        ("mul5_min", "Int", "a * 5", "Int.min"),
        ("mul3_i8", "I8", "a * 3", "43i8"),
    ):
        yield name, "overflow", f"""module trap
@inline(never) fn f(a: {ty}) -> {ty} {{ {expr} }}
fn main() {{ let _ = f({value}) }}
"""
    for ty, op, count in (("I8", "<<", 8), ("U16", ">>", 16), ("I32", "<<", 32),
                          ("U64", ">>", 64), ("Int", "<<", -1)):
        yield f"shift_{ty}", "shift out of range", f"""module trap
@inline(never) fn f(x: {ty}, n: {ty}) -> {ty} {{ x {op} n }}
fn main() {{ let _ = f(1, {count}) }}
"""
    for ty, width in (("I8", 8), ("U16", 16), ("U32", 32), ("Int", 64)):
        yield f"wide_mask_{ty}", "shift out of range", f"""module trap
@inline(never) fn f(x: {ty}, n: {ty}) -> {ty} {{ x << (n & {width | 1}) }}
fn main() {{ let _ = f(1, {width}) }}
"""
    yield "masked_count_evaluates", "overflow", """module trap
@inline(never) fn f(x: Int, n: Int) -> Int { x >> ((n + 1) & 63) }
fn main() { let _ = f(1, Int.max) }
"""
    for ty, op in (("Int", "/"), ("Int", "%"), ("I8", "/"), ("U32", "/")):
        yield f"{'div' if op == '/' else 'rem'}_{ty}_zero", "division by zero", f"""module trap
@inline(never) fn f(a: {ty}, b: {ty}) -> {ty} {{ a {op} b }}
fn main() {{ let _ = f(1, 0) }}
"""


TRAP_CASES.extend(boundary_traps())


def find_tools():
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    objdump = shutil.which("llvm-objdump") or shutil.which("objdump")
    return qemu, objdump


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--baseline-compiler", type=Path, default=None)
    args = parser.parse_args()
    compiler = args.compiler.resolve()
    qemu, objdump = find_tools()
    if not qemu:
        print("SKIP: qemu-aarch64-static not found")
        return
    if not objdump:
        print("SKIP: objdump not found")
        return

    with tempfile.TemporaryDirectory(prefix="sweat-a64-int-") as tmp:
        td = Path(tmp)
        src = td / "a64_int_opt.swt"
        src.write_text(SAFE_SRC)
        builds = {}
        for tag, flags in (
            ("x64", ["--release"]),
            ("x64_noopt", ["--no-opt"]),
            ("a64", ["--target", "aarch64-linux", "--release"]),
            ("a64_strip", ["--target", "aarch64-linux", "--release", "--strip"]),
            ("a64_noopt", ["--target", "aarch64-linux", "--no-opt"]),
        ):
            out = td / f"safe_{tag}"
            r = run_cmd([str(compiler), "build", "--no-cache", "--verify-codegen", str(src), *flags, "-o", str(out)])
            assert r.returncode == 0, (tag, r.stdout, r.stderr)
            builds[tag] = out

        ref = run_cmd([str(builds["x64"])])
        assert ref.returncode == 0, ref.stderr
        for tag in ("x64_noopt", "a64", "a64_strip", "a64_noopt"):
            runner = [] if tag.startswith("x64") else [qemu]
            got = run_cmd([*runner, str(builds[tag])])
            assert got.returncode == 0, (tag, got.stderr)
            assert got.stdout == ref.stdout, (tag, ref.stdout, got.stdout)

        if args.baseline_compiler is not None:
            base = args.baseline_compiler.resolve()
            base_out = td / "safe_base_a64"
            r = run_cmd([str(base), "build", "--no-cache", str(src),
                         "--target", "aarch64-linux", "--release", "-o", str(base_out)])
            assert r.returncode == 0, r.stderr
            bgot = run_cmd([qemu, str(base_out)])
            assert bgot.returncode == 0 and bgot.stdout == ref.stdout, bgot.stderr

        # Objdump checks on AArch64 release.
        body = inner_loop(disasm_fn(objdump, builds["a64_strip"], "word_loop"))
        assert re.search(r"\bmadd\b", body), body
        assert not re.search(r"\bmovk\b|\[(?:x29|sp)\b", body), body
        body = inner_loop(disasm_fn(objdump, builds["a64_strip"], "inline_loop"))
        assert re.search(r"\bmadd\s+w\d+", body) and "movk" not in body, body
        sub = disasm_fn(objdump, builds["a64"], "difference")
        assert re.search(r"\bmsub\s+w\d+", sub), sub
        masked = disasm_fn(objdump, builds["a64_strip"], "masked_shifts")
        assert "cmp" not in masked and re.search(r"\band\s+x\d+,\s*x\d+,\s*#0x3f\b", masked), masked
        asm_mix = disasm_fn(objdump, builds["a64"], "mix_loop")
        assert "smulh" not in asm_mix and "umulh" not in asm_mix, asm_mix
        assert re.search(r"\bb\.ne\b", asm_mix) is None, asm_mix

        asm_fnv = disasm_fn(objdump, builds["a64"], "masked_fnv")
        assert "smulh" not in asm_fnv and "umulh" not in asm_fnv, asm_fnv
        asm_words = disasm_fn(objdump, builds["a64"], "shifted_words")
        for side in ("lsr", "lsl"):
            assert re.search(rf"\beor\s+w\d+,\s*w\d+,\s*w\d+,\s*{side}", asm_words), asm_words
        assert re.search(r"\bmul\s+w\d+", asm_words), asm_words

        asm_u32_add = disasm_fn(objdump, builds["a64"], "u32_add")
        assert re.search(r"\badds\s+w\d+,\s*w\d+,\s*w\d+", asm_u32_add), asm_u32_add
        asm_u32_sub = disasm_fn(objdump, builds["a64"], "u32_sub")
        assert re.search(r"\bsubs\s+w\d+,\s*w\d+,\s*w\d+", asm_u32_sub), asm_u32_sub

        for name in ("u8_mul", "i16_mul", "u32_mul", "i32_mul"):
            asm_n = disasm_fn(objdump, builds["a64"], name)
            assert "smulh" not in asm_n and "umulh" not in asm_n, (name, asm_n)

        asm_pow2 = disasm_fn(objdump, builds["a64"], "pow2_mul")
        assert "smulh" not in asm_pow2 and re.search(r"\blsl\s+x\d+", asm_pow2) and re.search(r"\basr\b", asm_pow2), asm_pow2
        asm_pow2_u = disasm_fn(objdump, builds["a64"], "pow2_mul_u")
        assert "umulh" not in asm_pow2_u and re.search(r"\blsr\b", asm_pow2_u), asm_pow2_u
        asm_pow2_2 = disasm_fn(objdump, builds["a64"], "pow2_mul2")
        assert "smulh" not in asm_pow2_2 and re.search(r"\badds\s+x\d+,\s*x\d+,\s*x\d+", asm_pow2_2), asm_pow2_2

        asm_u8_addk = disasm_fn(objdump, builds["a64"], "u8_addk")
        assert re.search(r"\badds\s+x\d+,\s*x\d+,\s*#0x11\b", asm_u8_addk), asm_u8_addk
        asm_i16_subk = disasm_fn(objdump, builds["a64"], "i16_subk")
        assert re.search(r"\bsubs\s+x\d+,\s*x\d+,\s*#0x11\b", asm_i16_subk), asm_i16_subk

        # Trap preservation: every optimized checked operation must still trap.
        for name, reason, tsrc in TRAP_CASES:
            tp = td / f"{name}.swt"
            tp.write_text(tsrc)
            for tag, flags in (
                ("rel", ["--target", "aarch64-linux", "--release"]),
                ("noopt", ["--target", "aarch64-linux", "--no-opt"]),
            ):
                bp = td / f"{name}_{tag}"
                rb = run_cmd([str(compiler), "build", "--no-cache", str(tp), *flags, "-o", str(bp)])
                assert rb.returncode == 0, (name, tag, rb.stdout, rb.stderr)
                rr = run_cmd([qemu, str(bp)])
                comb = (rr.stdout + rr.stderr).lower()
                assert rr.returncode != 0 and reason in comb, (name, tag, comb[:300])
            if args.baseline_compiler is not None:
                bp = td / f"{name}_base"
                rb = run_cmd([str(args.baseline_compiler.resolve()), "build", "--no-cache", str(tp),
                              "--target", "aarch64-linux", "--release", "-o", str(bp)])
                assert rb.returncode == 0, (name, "base", rb.stderr)
                rr = run_cmd([qemu, str(bp)])
                comb = (rr.stdout + rr.stderr).lower()
                assert rr.returncode != 0 and reason in comb, (name, "base", comb[:300])

    print(f"AArch64 integer lowering passed: {len(TRAP_CASES)} trap cases, "
          f"safe parity across x86-64/aarch64/no-opt, and objdump checks")


if __name__ == "__main__":
    main()
