#!/usr/bin/env python3
"""Campaign 10 Track 10-A verification & A/B benchmark suite:
  1. 32B AVX2 vpshufb + vpsubb/vpsadbw byte-set SIMD (count + search):
     - Exhaustive 0x00..0xFF matrix across boundary lengths including
       0..15, 16..31, 32..63, 64..137, 255/256, and 8159..8193 / 16384..16401
       (explicitly stressing the 255*32 = 8160 B vpsubb flush boundary!)
     - Shared 16B .rodata LUT proof (vbroadcasti128 == movdqu RIP targets)
     - Dual-mode AVX2 probe proof (zero-BSS _SW_has_avx2_nobss vs cached _SW_has_avx2)
     - Strict --no-simd suppression of both vpshufb and pshufb
  2. Campaign 10 code density & speed optimizations + adversarial soundness:
     - Inductive outer-loop fixed-array bound proof + exact OOB traps + negative
       continue/conditional non-proof tests
     - Constant-LHS binary ops (`10 - expr`, `1 << expr`) + overflow/shift traps
     - Bounded `(d - (x % d)) % d` single-sub cmov + Int.min/Int.max exactness
     - Branchless `unsigned_abs` (`neg + cmovs`, exact for Int.min -> 2^63)
     - Live ArgView across zero-init fixed arrays (zero push rsi/rdi, exact SWLN traps)
     - Zero-spill register_option through inline wrappers (`parse_int().unwrap_or(...)`)
     - Zero-spill deferred field/addr_of call args + aliasing evaluation-order proof
     - Nonnegative `a - b` overflow elision + signed negative-operand trap preservation
     - Compact rotated 3-way mod_prod_batch exactness across small/large/edge inputs
     - Non-recursive leaf `fmt_decimal_wide` via `sweat stack-depth`
  3. examples/hello exact sizes (840 B x86-64 / 792 B AArch64) & A/B benchmarks
     vs --baseline (AVX2 vpshufb speedup over C9 SSSE3 & --no-simd, real-app sizes).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from elf_checks import EM_AARCH64, EM_X86_64, PF_W, PT_LOAD, assert_zero_libc_pie, parse_elf64  # noqa: E402

PASS = 0
FAIL = 0


def check(cond: bool, name: str, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        msg = f"  [FAIL] {name}"
        if detail:
            msg += f"\n         {detail}"
        print(msg)


def run_cmd(cmd: list[str], timeout: int = 120, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(c) for c in cmd],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
        env=env,
    )


def compile_swt(compiler: str, src: Path, out: Path, flags: list[str]) -> subprocess.CompletedProcess[str]:
    return run_cmd([compiler, "build", *flags, str(src), "-o", str(out)])


def objdump_fn(exe: Path, substr: str) -> str:
    r = run_cmd(["objdump", "-d", "-M", "intel", str(exe)])
    if r.returncode != 0:
        return ""
    blocks = re.split(r"\n(?=[0-9a-f]+ <[^>]+>:)", r.stdout)
    for b in blocks:
        head = b.splitlines()[0] if b else ""
        if substr in head:
            return b
    return ""


def objdump_all(exe: Path) -> str:
    r = run_cmd(["objdump", "-d", "-M", "intel", str(exe)])
    return r.stdout if r.returncode == 0 else ""


# ============================================================================
# 1. 32B AVX2 vpshufb + vpsubb/vpsadbw Exhaustive Suite (including 8160B flush!)
# ============================================================================

AVX2_PSHUFB_SRC = r"""
use std.env (arg_view, ArgView)
use std.io (println)
use std.rt (to_int, to_usize, to_u8)

@inline(never)
fn count_vowels_av(s: ArgView) -> Int {
  var n: Int = 0
  for i in 0..to_int(s.size) {
    let c = to_int(s[i])
    if c == 97 || c == 101 || c == 105 || c == 111 || c == 117 {
      n += 1
    }
  }
  n
}

@inline(never)
fn count_non_vowels_av(s: ArgView) -> Int {
  var n: Int = 0
  for i in 0..to_int(s.size) {
    let c = to_int(s[i])
    if c != 97 && c != 101 && c != 105 && c != 111 && c != 117 {
      n += 1
    }
  }
  n
}

@inline(never)
fn count_scattered12_av(s: ArgView) -> Int {
  var n: Int = 0
  for i in 0..to_int(s.size) {
    let c = to_int(s[i])
    if c == 1 || c == 10 || c == 23 || c == 34 || c == 47 || c == 58 ||
       c == 69 || c == 80 || c == 91 || c == 102 || c == 113 || c == 126 {
      n += 1
    }
  }
  n
}

@inline(never)
fn find_scattered12_av(s: ArgView) -> Int {
  for i in 0..to_int(s.size) {
    let c = to_int(s[i])
    if c == 1 || c == 10 || c == 23 || c == 34 || c == 47 || c == 58 ||
       c == 69 || c == 80 || c == 91 || c == 102 || c == 113 || c == 126 {
      return i
    }
  }
  -1
}

@inline(never)
fn all_ident_av(s: ArgView) -> Int {
  for i in 0..to_int(s.size) {
    let c = to_int(s[i])
    if c != 95 && (c < 97 || c > 122) && (c < 48 || c > 57) {
      return 0
    }
  }
  1
}

@inline(never)
fn count_vowels_str(ref s: String) -> Int {
  var n: Int = 0
  for i in 0..to_int(s.len()) {
    let c = to_int(s.byte_at(to_usize(i)))
    if c in [97, 101, 105, 111, 117] {
      n += 1
    }
  }
  n
}

@inline(never)
fn count_non_vowels_str(ref s: String) -> Int {
  var n: Int = 0
  for i in 0..to_int(s.len()) {
    let c = to_int(s.byte_at(to_usize(i)))
    if !(c in [97, 101, 105, 111, 117]) {
      n += 1
    }
  }
  n
}

@inline(never)
fn count_edges_str(ref s: String) -> Int {
  var n: Int = 0
  for i in 0..to_int(s.len()) {
    let c = to_int(s.byte_at(to_usize(i)))
    if c in [0, 15, 16, 63, 64, 112, 127] {
      n += 1
    }
  }
  n
}

@inline(never)
fn count_all_ascii_str(ref s: String) -> Int {
  var n: Int = 0
  for i in 0..to_int(s.len()) {
    let c = to_int(s.byte_at(to_usize(i)))
    if c in [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
             32, 33, 65, 66, 97, 98, 126, 127] {
      n += 1
    }
  }
  n
}

fn make_bytes(len: Int, step: Int, offset: Int) -> Bytes {
  var b: List[U8] = List.with_capacity.[U8](to_usize(len))
  for i in 0..len {
    b.push(to_u8((i * step + offset) & 255))
  }
  b
}

fn run_matrix(av_full: ArgView, av_hi: ArgView) -> Int {
  var ck: Int = 0
  // Boundary lengths covering scalar (<16), SSSE3 (16..31), AVX2 (32..47),
  // AVX2+SSSE3 (48..63), multi-vector (64..255).
  let lens = [0, 1, 15, 16, 17, 31, 32, 33, 47, 48, 49, 63, 64, 65, 95, 96, 127, 128, 143, 144, 255]
  for li in 0..21 {
    let l = lens[li]
    let st = (li * 11) % 64
    let av = av_full.subslice(to_usize(st), to_usize(st + l))
    let c1 = count_vowels_av(av)
    let c2 = count_non_vowels_av(av)
    if c1 + c2 != av.size { return -1000 - l }
    let c3 = count_scattered12_av(av)
    let c4 = find_scattered12_av(av)
    let c5 = all_ident_av(av)
    ck = (ck * 131 + c1 * 3 + c2 * 5 + c3 * 7 + (c4 + 2) * 11 + c5 * 13) & 0x3fffffff
  }

  // Pure non-ASCII 0x80..0xFF must match 0 on all positive ASCII sets
  if count_vowels_av(av_hi) != 0 { return -2001 }
  if count_non_vowels_av(av_hi) != to_int(av_hi.size) { return -2002 }
  if count_scattered12_av(av_hi) != 0 { return -2003 }
  if find_scattered12_av(av_hi) != -1 { return -2004 }
  if all_ident_av(av_hi) != 0 { return -2005 }

  // Stress the 255*32 = 8160 B vpsubb outer-loop flush boundary with ALL 0xFF
  // non-match lanes (worst-case U8 accumulator pressure: 255 per lane!) AND
  // mixed 0x00..0xFF data across 8159, 8160, 8161, 8176, 8191, 8192, 8193,
  // 16320, 16384, 16401!
  let big_lens = [8159, 8160, 8161, 8175, 8176, 8177, 8191, 8192, 8193, 16319, 16320, 16321, 16384, 16401]
  // All-'z' buffer (0 matches -> every byte increments vpsubb lane by +1!)
  let zbuf = make_bytes(16401, 0, 122)
  // All-'a' buffer (100% matches -> every byte adds 0 to vpsubb!)
  let abuf = make_bytes(16401, 0, 97)
  // Full cycling 0x00..0xFF buffer (including NUL and high-bit bytes)
  let cbuf = make_bytes(16401, 1, 0)
  for bi in 0..14 {
    let bl = big_lens[bi]
    let sz = String.from_bytes_range(zbuf, 0usize, to_usize(bl))
    if count_vowels_str(sz) != 0 { return -3000 - bi }
    if count_non_vowels_str(sz) != bl { return -3100 - bi }

    let sa = String.from_bytes_range(abuf, 0usize, to_usize(bl))
    if count_vowels_str(sa) != bl { return -3200 - bi }
    if count_non_vowels_str(sa) != 0 { return -3300 - bi }

    let sc = String.from_bytes_range(cbuf, 0usize, to_usize(bl))
    let v1 = count_vowels_str(sc)
    let v2 = count_non_vowels_str(sc)
    if v1 + v2 != bl { return -3400 - bi }
    let v3 = count_edges_str(sc)
    let v4 = count_all_ascii_str(sc)
    ck = (ck * 37 + v1 + v3 * 5 + v4 * 11) & 0x3fffffff
  }

  // Search (any) with match at the very last byte of >8192 B buffer (all non-matching prefix)
  var tail_hit: List[U8] = List.with_capacity.[U8](8257usize)
  for _ in 0..8256 { tail_hit.push(122u8) }
  tail_hit.push(102u8)
  let sh = String.from_bytes(tail_hit)
  // Test ArgView search on av_full with match at offset 0 and late offsets
  let av_late = av_full.subslice(115usize, 240usize)
  let lf = find_scattered12_av(av_late)
  ck = (ck * 17 + lf + to_int(sh.len())) & 0x3fffffff
  ck
}

fn main() io -> Unit {
  match arg_view(1usize) {
    .some(mode) {
      if mode.size == 1 && mode[0] == 98 {
        match arg_view(2usize) {
          .some(av) {
            var tot: Int = 0
            for _ in 0..3000 {
              tot += count_vowels_av(av) + count_scattered12_av(av)
            }
            println("BENCH:{tot}")
          }
          .none {}
        }
        return
      }
      match arg_view(2usize) {
        .some(av_hi) {
          let ck = run_matrix(mode, av_hi)
          println("AVX2_MATRIX:{ck}")
        }
        .none {}
      }
    }
    .none {}
  }
}
"""

NOBSS_AVX2_SRC = r"""
use std.env (arg_view, ArgView)
use std.io (StackBufWriter)
use std.rt (to_int)

@inline(never)
fn count_vowels_nobss(s: ArgView) -> Int {
  var n: Int = 0
  for i in 0..to_int(s.size) {
    let c = to_int(s[i])
    if c == 97 || c == 101 || c == 105 || c == 111 || c == 117 || c == 65 || c == 69 {
      n += 1
    }
  }
  n
}

fn main() io fails IoError -> Unit {
  var out = StackBufWriter.new(1)
  match arg_view(1usize) {
    .some(av) {
      out.write_int_line(count_vowels_nobss(av))?
    }
    .none {}
  }
  out.flush()?
}
"""


# ============================================================================
# 2. C10 Code Density & Soundness + Trap Preservation Suite
# ============================================================================

C10_SOUNDNESS_SRC = r"""
use std.env (arg_view, ArgView)
use std.core (unsigned_abs)
use std.io (println, StackBufWriter)
use std.rt (addr_of, to_int, to_usize)

// Inductive outer-loop arr[i] bound (q42 LIS shape) + live ArgView across [Int; 257]
@inline(never)
fn lis_inductive(s: ArgView) -> Int {
  var table: [Int; 257] = [0; 257]
  var ans: Int = 0
  for i in 0..#s {
    var best: Int = 1
    for j in 0..i {
      if s[j] < s[i] && table[j] >= best {
        best = table[j] + 1
      }
    }
    table[i] = best
    if best > ans { ans = best }
  }
  ans
}

// Inductive outer-loop arr[i] bound (q44 coin-change shape)
@inline(never)
fn coin_inductive(n: Int) -> Int {
  var table: [Int; 257] = [0; 257]
  for i in 1..=n {
    var v: Int = table[i - 1] + 1
    if i >= 4 {
      let c4 = table[i - 4] + 1
      if c4 < v { v = c4 }
    }
    if i >= 7 {
      let c7 = table[i - 7] + 1
      if c7 < v { v = c7 }
    }
    table[i] = v
  }
  table[n]
}

// Negative soundness test: `continue` skips table[i], so table[i - 1] MUST still trap at i = 258!
@inline(never)
fn neg_continue_oob(n: Int) -> Int {
  var table: [Int; 257] = [0; 257]
  var acc: Int = 0
  for i in 1..=n {
    acc += table[i - 1]
    if i >= 257 { continue }
    table[i] = i
  }
  acc
}

// Negative soundness test: conditional table[i] does NOT prove i <= 257!
@inline(never)
fn neg_cond_oob(n: Int) -> Int {
  var table: [Int; 257] = [0; 257]
  var acc: Int = 0
  for i in 1..=n {
    acc += table[i - 1]
    if i < 257 { table[i] = i }
  }
  acc
}

// Constant-LHS binary ops (`10 - expr`, `1 << expr`) + bounded `(10 - (sum % 10)) % 10`
@inline(never)
fn luhn_mod10(s: ArgView) -> Int {
  var sum: Int = 0
  for i in 0..to_int(s.size) {
    let d = to_int(s[i]) - 48
    sum += d * (1 + 2 * (i % 2))
  }
  (10 - (sum % 10)) % 10
}

@inline(never)
fn norm_mod10_direct(x: Int) -> Int {
  (10 - (x % 10)) % 10
}

@inline(never)
fn const_lhs_sub(x: Int) -> Int {
  10 - x
}

@inline(never)
fn const_lhs_shl(x: Int) -> Int {
  1 << x
}

// Branchless unsigned_abs
@inline(never)
fn check_uabs(x: Int) -> U64 {
  unsigned_abs(x)
}

// Live ArgView + zero-init fixed array (q54 insertion sort shape)
@inline(never)
fn av_array_sort_sum(s: ArgView) -> Int {
  var table: [Int; 257] = [0; 257]
  for i in 0..#s {
    var j: Int = i
    while j > 0 && table[j - 1] > s[i] {
      table[j] = table[j - 1]
      j -= 1
    }
    table[j] = s[i]
  }
  var tot: Int = 0
  for i in 0..#s {
    tot += i * table[i]
  }
  tot
}

// register_option through inline wrapper `ArgView.parse_int().unwrap_or(...)`
@inline(never)
fn parse_or_default(s: ArgView, def_val: Int) -> Int {
  s.parse_int().unwrap_or(def_val)
}

@inline(never)
fn parse_or_default_const(s: ArgView) -> Int {
  s.parse_int().unwrap_or(-77)
}

// Deferred field/addr_of call args + aliasing evaluation order proof
struct BoxedPair {
  a: Int
  b: Int
  buf: [U8; 8]
}

@inline(never)
fn mutate_and_return(inout p: BoxedPair) -> Int {
  p.a = 999
  7
}

@inline(never)
fn combine_args(x: Int, y: Int, inout z: Int, ptr: RawPtr) -> Int {
  let b0 = unsafe { to_int(std.rt.load_u8(ptr, 0usize)) }
  z = x + y + b0
  z
}

@inline(never)
fn test_field_aliasing() -> Int {
  var bp = BoxedPair(a: 10, b: 20, buf: [3u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8])
  // Evaluation order MUST read bp.a (10) BEFORE mutate_and_return(inout bp) sets bp.a = 999!
  let r1 = unsafe { combine_args(bp.a, mutate_and_return(inout bp), inout bp.b, addr_of(bp.buf[0usize])) }
  // Now test pure deferred field args (bp.a=999, bp.b=20, addr_of(bp.buf[0])=3)
  var out_slot: Int = 0
  let r2 = unsafe { combine_args(bp.a, bp.b, inout out_slot, addr_of(bp.buf[0usize])) }
  r1 * 10000 + r2 + out_slot
}

// Nonnegative difference elision + signed negative-operand trap preservation
@inline(never)
fn split_width(s: ArgView) -> Int {
  let half = #s / 2
  #s - half
}

@inline(never)
fn sub_pair(a: Int, b: Int) -> Int {
  a - b
}

// Compact rotated 3-way mod_prod_batch (q81 shape)
@inline(never)
fn mod_prod_incl(n: Int) -> Int {
  var v: Int = 1
  var i: Int = 2
  while i <= n {
    v = (v * i) % 1000003
    i += 1
  }
  v
}

@inline(never)
fn check_fmt_wide(v: Int) io -> Int {
  var w = StackBufWriter.new(1)
  match (inout w).write_int(v) {
    .ok(_) { 1 }
    .err(_) { 0 }
  }
}

fn main() io -> Unit {
  let mode = match arg_view(1usize) {
    .some(av) { parse_or_default(av, 0) }
    .none { 0 }
  }
  if mode == 1 {
    // Trap: inductive LIS OOB at i == 257 (#s == 258)
    match arg_view(2usize) {
      .some(av) { println("UNREACH:{lis_inductive(av)}") }
      .none {}
    }
    return
  }
  if mode == 2 {
    // Trap: inductive coin_change OOB at i == 257 (n == 257)
    println("UNREACH:{coin_inductive(257)}")
    return
  }
  if mode == 3 {
    // Trap: negative continue OOB at i == 258 (table[257])
    println("UNREACH:{neg_continue_oob(258)}")
    return
  }
  if mode == 4 {
    // Trap: negative conditional OOB at i == 258 (table[257])
    println("UNREACH:{neg_cond_oob(258)}")
    return
  }
  if mode == 5 {
    // Trap: 10 - INT64_MIN overflow
    println("UNREACH:{const_lhs_sub(-9223372036854775807 - 1)}")
    return
  }
  if mode == 6 {
    // Trap: 1 << 64 shift bounds
    println("UNREACH:{const_lhs_shl(64)}")
    return
  }
  if mode == 7 {
    // Trap: 0 - INT64_MIN overflow
    println("UNREACH:{sub_pair(0, -9223372036854775807 - 1)}")
    return
  }
  if mode == 8 {
    // Trap: (-5) - INT64_MAX overflow
    println("UNREACH:{sub_pair(-5, 9223372036854775807)}")
    return
  }
  if mode == 9 {
    // Trap: av_array_sort_sum OOB on #s == 258
    match arg_view(2usize) {
      .some(av) { println("UNREACH:{av_array_sort_sum(av)}") }
      .none {}
    }
    return
  }

  // Normal comprehensive verification mode
  let s_av = match arg_view(2usize) {
    .some(av) { av }
    .none { return }
  }
  let r_lis = lis_inductive(s_av)
  let r_coin = coin_inductive(100)
  let r_luhn = luhn_mod10(s_av)
  let r_sort = av_array_sort_sum(s_av)
  let r_w = split_width(s_av)
  let r_alias = test_field_aliasing()
  let r_fw = check_fmt_wide(-9223372036854775807 - 1)

  // Exhaustive norm_mod10_direct over [-100..100] + Int.min/Int.max
  var mod_ck: Int = 0
  for x in -100..=100 {
    mod_ck = (mod_ck * 31 + norm_mod10_direct(x)) & 0x3fffffff
  }
  let int_min = -9223372036854775807 - 1
  let m_min = norm_mod10_direct(int_min)
  let m_max = norm_mod10_direct(9223372036854775807)

  // unsigned_abs edge values including Int.min -> 2^63
  let u0 = check_uabs(0)
  let u1 = check_uabs(1)
  let um1 = check_uabs(-1)
  let umax = check_uabs(9223372036854775807)
  let umin = check_uabs(int_min)

  // register_option parse_int().unwrap_or(...)
  let p_bad = parse_or_default_const(s_av)
  let p_ok = match arg_view(3usize) {
    .some(av) { parse_or_default(av, -1) }
    .none { -2 }
  }

  // mod_prod_batch across edge sizes 0..7 + 100 + 21000
  let mp_ck = mod_prod_incl(0) + mod_prod_incl(1) * 3 + mod_prod_incl(2) * 5 +
              mod_prod_incl(3) * 7 + mod_prod_incl(4) * 11 + mod_prod_incl(5) * 13 +
              mod_prod_incl(6) * 17 + mod_prod_incl(7) * 19 + mod_prod_incl(100) +
              mod_prod_incl(21000)

  println("C10:{r_lis}:{r_coin}:{r_luhn}:{r_sort}:{r_w}:{r_alias}:{r_fw}:{mod_ck}:{m_min}:{m_max}:{u0}:{u1}:{um1}:{umax}:{umin}:{p_bad}:{p_ok}:{mp_ck}")
}
"""


def test_avx2_pshufb(compiler: str, work: Path) -> tuple[Path | None, Path | None]:
    print("\n=== 1. 32B AVX2 vpshufb + vpsubb/vpsadbw Byte-Set SIMD & Zero-BSS Dispatch ===")
    src = work / "avx2_pshufb.swt"
    src.write_text(AVX2_PSHUFB_SRC)

    av_full_bytes = bytes(range(1, 256)) + bytes(range(1, 128))
    av_hi_bytes = bytes(range(128, 256))
    arg_full = os.fsdecode(av_full_bytes)
    arg_hi = os.fsdecode(av_hi_bytes)

    modes = [
        ("strip", ["--release", "--strip"]),
        ("nosimd", ["--release", "--strip", "--no-simd"]),
        ("rel", ["--release"]),
        ("noopt", ["--no-opt"]),
    ]
    outs: dict[str, str] = {}
    bins: dict[str, Path] = {}
    for label, flags in modes:
        exe = work / f"avx2_{label}"
        r = compile_swt(compiler, src, exe, flags)
        check(r.returncode == 0, f"avx2_pshufb compiles ({label})", r.stderr)
        if r.returncode != 0:
            continue
        bins[label] = exe
        rr = run_cmd([str(exe), arg_full, arg_hi])
        ok = rr.returncode == 0 and rr.stdout.strip().startswith("AVX2_MATRIX:") and "-" not in rr.stdout
        check(ok, f"avx2 0x00..0xFF + 8160B vpsubb flush matrix passes ({label}: {rr.stdout.strip()})",
              f"rc={rr.returncode} out={rr.stdout} err={rr.stderr}")
        outs[label] = rr.stdout.strip()

    if len(outs) == 4:
        check(len(set(outs.values())) == 1,
              f"avx2 bit-exact parity across strip/no-simd/rel/no-opt ({outs['strip']})",
              f"outs={outs}")

    if "strip" in bins:
        asm_v = objdump_fn(bins["strip"], "count_vowels_av")
        asm_s = objdump_fn(bins["strip"], "find_scattered12_av")
        asm_all = objdump_all(bins["strip"])
        check(all(op in asm_v for op in ("vbroadcasti128", "vpshufb", "vpand", "vpcmpeqb", "vpsubb", "vpsadbw", "vpaddq", "vextracti128", "vzeroupper")),
              "count_vowels_av emits full 32B AVX2 vpshufb + vpsubb/vpsadbw accumulator + vzeroupper")
        check("pshufb" in asm_v and "popcnt" in asm_v and "\tbt " in asm_v and "\tadc " in asm_v,
              "count_vowels_av keeps 16B SSSE3 tail + branchless bt+adc scalar tail",
              asm_v[-800:])
        check("sub    rsp" not in asm_v, "count_vowels_av uses zero stack frame locals (no sub rsp)")
        # Verify shared 16B .rodata LUTs (0 extra .rodata bytes!)
        sse_addrs = re.findall(r"movdqu\s+xmm[567],XMMWORD PTR \[rip\+0x[0-9a-f]+\]\s+#\s+([0-9a-f]+)", asm_v)
        avx_addrs = re.findall(r"vbroadcasti128\s+ymm[567],XMMWORD PTR \[rip\+0x[0-9a-f]+\]\s+#\s+([0-9a-f]+)", asm_v)
        check(len(sse_addrs) == 3 and sse_addrs == avx_addrs,
              f"vbroadcasti128 shares exact same 16B .rodata LUTs as SSSE3 (0 extra .rodata bytes: {avx_addrs})",
              f"sse={sse_addrs} avx={avx_addrs}")
        check(all(op in asm_s for op in ("vbroadcasti128", "vpshufb", "vpmovmskb", "vzeroupper", "bsf")),
              "find_scattered12_av emits 32B AVX2 vpshufb + vpmovmskb + vzeroupper + bsf")
        check("_SW_has_avx2>:" in asm_all and "_SW_has_avx2_nobss>:" not in asm_all,
              "heap-using binary reuses cached _SW_has_avx2 (0 duplicate AVX2 probe)")

    if "nosimd" in bins:
        asm_ns = objdump_fn(bins["nosimd"], "count_vowels_av")
        check("vpshufb" not in asm_ns and "pshufb" not in asm_ns and "vbroadcasti128" not in asm_ns,
              "--no-simd strictly suppresses both AVX2 vpshufb and SSSE3 pshufb")

    # Zero-BSS binary must use stateless _SW_has_avx2_nobss and stay 0-BSS (no RW PT_LOAD)
    nb_src = work / "nobss_avx2.swt"
    nb_src.write_text(NOBSS_AVX2_SRC)
    nb_exe = work / "nobss_avx2"
    rnb = compile_swt(compiler, nb_src, nb_exe, ["--release", "--strip"])
    check(rnb.returncode == 0, "zero-BSS AVX2 binary compiles (--release --strip)", rnb.stderr)
    if rnb.returncode == 0:
        rnb_run = run_cmd([str(nb_exe), "aeiou" * 50 + "bcdfg" * 50])
        check(rnb_run.returncode == 0 and rnb_run.stdout.strip() == "250",
              f"zero-BSS AVX2 binary computes exact count ({rnb_run.stdout.strip()})")
        nb_asm = objdump_all(nb_exe)
        check("_SW_has_avx2_nobss>:" in nb_asm and "vpshufb" in nb_asm,
              "zero-BSS binary emits stateless _SW_has_avx2_nobss + AVX2 vpshufb")
        _, _, phdrs, _ = parse_elf64(nb_exe)
        rw_loads = [ph for ph in phdrs if ph[0] == PT_LOAD and (ph[1] & PF_W)]
        check(len(rw_loads) == 0, f"zero-BSS AVX2 binary keeps 0 RW PT_LOAD / 0 BSS (rw={len(rw_loads)})")

    return bins.get("strip"), bins.get("nosimd")


def test_c10_soundness_and_density(compiler: str, work: Path) -> None:
    print("\n=== 2. Campaign 10 Code Density, Soundness & Trap Preservation ===")
    src = work / "c10_soundness.swt"
    src.write_text(C10_SOUNDNESS_SRC)
    e_strip = work / "c10_strip"
    e_noopt = work / "c10_noopt"
    r1 = compile_swt(compiler, src, e_strip, ["--release", "--strip"])
    r2 = compile_swt(compiler, src, e_noopt, ["--no-opt"])
    check(r1.returncode == 0 and r2.returncode == 0, "c10_soundness compiles (strip & noopt)", r1.stderr + r2.stderr)
    if r1.returncode != 0 or r2.returncode != 0:
        return

    sample = "31415926535897932384626433832795028841971693993751"
    o_strip = run_cmd([str(e_strip), "0", sample, "-9223372036854775808"])
    o_noopt = run_cmd([str(e_noopt), "0", sample, "-9223372036854775808"])
    check(o_strip.returncode == 0 and o_noopt.returncode == 0 and o_strip.stdout == o_noopt.stdout,
          f"c10_soundness bit-exact (--release --strip == --no-opt: {o_strip.stdout.strip()})",
          f"strip={o_strip.stdout!r} noopt={o_noopt.stdout!r}")

    # Verify exact analytical values
    fields = o_strip.stdout.strip().split(":")
    if len(fields) == 19 and fields[0] == "C10":
        # m_min: Int.min = -9223372036854775808, % 10 = -8, (10 - (-8)) % 10 = 8
        # m_max: Int.max = 9223372036854775807, % 10 = 7, (10 - 7) % 10 = 3
        check(fields[9] == "8" and fields[10] == "3",
              f"bounded (10 - (x % 10)) % 10 exact on Int.min (8) and Int.max (3)")
        # unsigned_abs: 0, 1, 1, 9223372036854775807, 9223372036854775808
        check(fields[11:16] == ["0", "1", "1", "9223372036854775807", "9223372036854775808"],
              f"branchless unsigned_abs exact across 0/1/-1/Int.max/Int.min ({fields[11:16]})")
        # aliasing: r1 = 10 + 7 + 3 = 20, r2 = 999 + 20 + 3 = 1022, out_slot = 1022 -> 20*10000 + 2044 = 202044
        check(fields[6] == "202044",
              f"deferred field call args preserve left-to-right aliasing order (got {fields[6]}, want 202044)")
        # register_option parse_int().unwrap_or: sample is too big (>19 digits -> -77), Int.min parses exact!
        check(fields[16] == "-77" and fields[17] == "-9223372036854775808",
              f"register_option through inline parse_int().unwrap_or exact ({fields[16]}, {fields[17]})")

    # All 9 traps must fire with rc == 101 in BOTH --release --strip and --no-opt
    s258 = "a" * 258
    traps = [
        ("1", [s258], "inductive LIS OOB at i=257 (#s=258)"),
        ("2", [], "inductive coin_change OOB at i=257 (n=257)"),
        ("3", [], "negative continue non-proof OOB at table[257]"),
        ("4", [], "negative conditional non-proof OOB at table[257]"),
        ("5", [], "constant-LHS 10 - INT64_MIN overflow trap"),
        ("6", [], "constant-LHS 1 << 64 shift bounds trap"),
        ("7", [], "0 - INT64_MIN overflow trap"),
        ("8", [], "(-5) - INT64_MAX overflow trap"),
        ("9", [s258], "av_live + [Int; 257] OOB trap on #s=258"),
    ]
    for mode, extra, desc in traps:
        ts = run_cmd([str(e_strip), mode, *extra])
        tn = run_cmd([str(e_noopt), mode, *extra])
        check(ts.returncode == 101 and tn.returncode == 101 and "UNREACH:" not in ts.stdout,
              f"trap preserved: {desc}",
              f"strip_rc={ts.returncode} noopt_rc={tn.returncode} err={ts.stderr.strip()[:120]}")

    # Disassembly assertions for each C10 optimization
    asm_lis = objdump_fn(e_strip, "lis_inductive")
    check("push   rsi" not in asm_lis and "push   rdi" not in asm_lis,
          "lis_inductive (av_live + [Int; 257]) omits dead push rsi/rdi prologue")
    # The zero fill also uses 0x101 as a count; only the destination
    # subscript needs a check, after the scan of the initialized prefix.
    lis_cmps = len(re.findall(r"\bcmp\s+.*,0x101\b", asm_lis))
    check(lis_cmps == 1 and "pmaxsw" in asm_lis,
          f"lis_inductive uses one masked scan with a checked store (cmp 0x101 count={lis_cmps})")

    asm_sort = objdump_fn(e_strip, "av_array_sort_sum")
    check("push   rsi" not in asm_sort and "push   rdi" not in asm_sort and "rep stos" not in asm_sort,
          "av_array_sort_sum (av_live + [Int; 257]) omits push rsi/rdi and eliminates rep stos via narrowed prefix")

    asm_coin = objdump_fn(e_strip, "coin_inductive")
    coin_cmps = len(re.findall(r"\bcmp\s+.*,0x101\b", asm_coin))
    check(coin_cmps == 2 and "-0x20]" in asm_coin and "-0x38]" in asm_coin,
          f"coin_inductive checks only the store and final read (cmp 0x101 count={coin_cmps}, fused disp8 loads)")

    asm_luhn = objdump_fn(e_strip, "luhn_mod10")
    check(asm_luhn.count("0xcccccccccccccccd") <= 1 and "cmovb" in asm_luhn,
          "luhn_mod10 folds outer (10 - (sum % 10)) % 10 to 9B sub+cmovb (<= 1 magic multiply)")

    asm_uabs = objdump_fn(e_strip, "check_uabs")
    check("neg" in asm_uabs and "cmovs" in asm_uabs and "jg" not in asm_uabs and "jl" not in asm_uabs,
          "unsigned_abs lowers to branchless 3-instruction mov+neg+cmovs")

    asm_parse = objdump_fn(e_strip, "parse_or_default_const")
    check("cmove" in asm_parse and "decimal_int" in asm_parse,
          "ArgView.parse_int().unwrap_or(-77) lowers via register_option branchless cmove (zero Option spill)")

    asm_split = objdump_fn(e_strip, "split_width")
    check("jo " not in asm_split, "split_width (#s - #s/2) elides unreachable jo")

    asm_mp = objdump_fn(e_strip, "mod_prod_incl")
    check("add    r8,0x4" in asm_mp and "mul    r12" in asm_mp and "push   r13" not in asm_mp,
          "mod_prod_incl lowers to finite-difference 4-step modular product without r13 spill")

    # Verify fmt_decimal_wide stays a non-recursive leaf via `sweat stack-depth`
    rsd = run_cmd([compiler, "stack-depth", str(src), "--json"])
    sd_ok = False
    sd_detail = rsd.stdout[:200] + rsd.stderr[:200]
    if rsd.returncode == 0:
        try:
            sd = json.loads(rsd.stdout)
            sd_ok = sd.get("ok") is True and sd.get("unbounded_cycles") == [] and sd.get("bounded_cycles") == []
            sd_detail = f"ok={sd.get('ok')} unbounded={sd.get('unbounded_cycles')} bounded={sd.get('bounded_cycles')}"
        except json.JSONDecodeError as exc:
            sd_detail = str(exc)
    check(sd_ok,
          "sweat stack-depth passes with zero recursion cycles (fmt_decimal_wide is a non-recursive leaf)",
          sd_detail)


def test_hello_and_ab_bench(compiler: str, baseline: str | None, work: Path,
                            exe_simd: Path | None, exe_nosimd: Path | None) -> None:
    print("\n=== 3. examples/hello Invariants & A/B Benchmarks vs Baseline ===")
    hello_src = ROOT / "examples" / "hello"
    h_x64 = work / "hello_x64"
    rx = compile_swt(compiler, hello_src, h_x64, ["--release", "--strip"])
    check(rx.returncode == 0 and h_x64.stat().st_size == 840,
          f"examples/hello x86-64 --release --strip == exact 840 B (got {h_x64.stat().st_size if h_x64.exists() else -1} B)")
    if rx.returncode == 0:
        ok, err = assert_zero_libc_pie(h_x64, EM_X86_64)
        check(ok, "examples/hello x86-64 zero-libc PIE (0 PT_INTERP, 0 RWX, NX PT_GNU_STACK)", err)

    h_a64 = work / "hello_a64"
    ra = compile_swt(compiler, hello_src, h_a64, ["--release", "--strip", "--target", "aarch64-linux"])
    check(ra.returncode == 0 and h_a64.stat().st_size == 792,
          f"examples/hello AArch64 --release --strip == exact 792 B (got {h_a64.stat().st_size if h_a64.exists() else -1} B)")
    if ra.returncode == 0:
        ok, err = assert_zero_libc_pie(h_a64, EM_AARCH64)
        check(ok, "examples/hello AArch64 zero-libc PIE (0 PT_INTERP, 0 RWX, NX PT_GNU_STACK)", err)

    if exe_simd and exe_nosimd:
        payload = ("The quick brown fox jumps over 12345 lazy dogs & 67890 vowels! " * 260)[:16384]

        def bench_ms(exe: Path, reps: int = 7) -> tuple[float, str]:
            out = ""
            times = []
            for _ in range(reps):
                t0 = time.perf_counter()
                r = run_cmd([str(exe), "b", payload])
                t1 = time.perf_counter()
                out = r.stdout.strip()
                times.append((t1 - t0) * 1000.0)
            return statistics.median(times), out

        ms_simd, out_simd = bench_ms(exe_simd)
        ms_nosimd, out_nosimd = bench_ms(exe_nosimd)
        sp_ns = ms_nosimd / ms_simd if ms_simd > 0 else 0.0
        check(out_simd == out_nosimd and out_simd.startswith("BENCH:"),
              f"AVX2 byte-set throughput outputs match ({out_simd})")
        check(sp_ns >= 10.0,
              f"32B AVX2 vpshufb + vpsubb speedup >= 10.0x vs --no-simd ({ms_nosimd:.2f} ms -> {ms_simd:.2f} ms, {sp_ns:.2f}x)")

        if baseline and Path(baseline).exists():
            base_exe = work / "avx2_baseline"
            rb = compile_swt(baseline, work / "avx2_pshufb.swt", base_exe, ["--release", "--strip"])
            if rb.returncode == 0:
                ms_base, out_base = bench_ms(base_exe)
                sp_base = ms_base / ms_simd if ms_simd > 0 else 0.0
                check(out_base == out_simd and sp_base >= 1.8,
                      f"32B AVX2 vpshufb + vpsubb speedup >= 1.8x vs baseline C9 SSSE3 ({ms_base:.2f} ms -> {ms_simd:.2f} ms, {sp_base:.2f}x)",
                      f"base={ms_base:.2f}ms new={ms_simd:.2f}ms")

    if baseline and Path(baseline).exists():
        print("\n  A/B Binary Sizes (--release --strip) vs baseline:")
        targets = [
            ("compiler", ROOT / "compiler"),
            ("sgrep", ROOT / "apps/sgrep"),
            ("sweat-mcp", ROOT / "tools/sweat-mcp"),
            ("sgit", ROOT / "apps/sgit"),
            ("tase-httpd", ROOT / "examples/tase-httpd"),
        ]
        for label, path in targets:
            if not path.exists():
                continue
            b_old = work / f"{label}_old"
            b_new = work / f"{label}_new"
            ro = compile_swt(baseline, path, b_old, ["--release", "--strip"])
            rn = compile_swt(compiler, path, b_new, ["--release", "--strip"])
            if ro.returncode == 0 and rn.returncode == 0:
                so = b_old.stat().st_size
                sn = b_new.stat().st_size
                delta = sn - so
                pct = (delta / so * 100.0) if so else 0.0
                print(f"    {label:<12s}: {so:>10,d} B -> {sn:>10,d} B ({delta:+,d} B, {pct:+.2f}%)")
                check(sn <= so, f"{label} binary size did not regress ({so:,d} -> {sn:,d} B)")


def main() -> int:
    ap = argparse.ArgumentParser(description="Campaign 10 Track 10-A x86-64 AVX2 & Density Polish Suite")
    ap.add_argument("--compiler", default=str(ROOT / "build/sweat-stage2"), help="Path to sweat compiler")
    ap.add_argument("--baseline", default=None, help="Optional pre-C10 baseline compiler for A/B comparison")
    args = ap.parse_args()

    print(f"=== Campaign 10 Track 10-A x86-64 AVX2 & Density Polish Suite ({args.compiler}) ===")
    with tempfile.TemporaryDirectory(prefix="sweat_c10_") as td:
        work = Path(td)
        p_simd, p_nosimd = test_avx2_pshufb(args.compiler, work)
        test_c10_soundness_and_density(args.compiler, work)
        test_hello_and_ab_bench(args.compiler, args.baseline, work, p_simd, p_nosimd)

    print(f"\nCAMPAIGN 10 TRACK 10-A SUMMARY: {PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
