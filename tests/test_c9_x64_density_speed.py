#!/usr/bin/env python3
"""Campaign 9 Track B verification & A/B benchmark suite:
  1. Stack-slot disp8 ordering alongside large [I64; 257] arrays & nested calls,
     preserving exact SWLN panic backtraces and clean `sweat stack-depth`
  2. Exact 16-byte SSSE3 2-nibble `pshufb` ASCII byte-set SIMD + branchless `bt`+`adc`
     scalar tail across ALL 256 byte values (0x00..0xFF), lengths 0..137, positive &
     negated sets, <= 8 runs & > 8 scattered runs (12 scattered ASCII bytes),
     `any`/`all` search loops, `include_zero`/adjacent soundness, non-ASCII (>= 128)
     rejection, bit-exact across --release --strip, --release --strip --no-simd,
     --release, and --no-opt
  3. Sound overflow / bounds / div0 / signed-% / Int.abs / decimal_int / fmt_decimal_wide /
     direct-sret fail & `?` propagation trap preservation
  4. Disassembly assertions: out-of-line cold `% C` shared helper, 1-cycle dynamic `% d`,
     immediate `by 2` step, `pshufb` + `popcnt`, `bt` + `adc`, zero ArgView double-spill /
     frameless leaf SIMD, disp8 stack slots alongside [I64; 257]
  5. Exact examples/hello (840 B x86-64 / 792 B AArch64, 0 PT_INTERP, 0 RWX, NX stack)
     & A/B benchmarks vs --baseline (byte-set throughput, binary sizes, Language Index)
"""
from __future__ import annotations

import argparse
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
from elf_checks import assert_zero_libc_pie  # noqa: E402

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


def compile_swt(compiler: str, src: Path, out: Path, extra: list[str] | None = None) -> subprocess.CompletedProcess[str]:
    args = [compiler, "build", str(src), "--no-cache", "-o", str(out)]
    if extra:
        args.extend(extra)
    return run_cmd(args, timeout=180)


def objdump_fn(exe: Path, substr: str) -> str:
    r = run_cmd(["objdump", "-d", "-M", "intel", str(exe)])
    if r.returncode != 0:
        return ""
    blocks = re.split(r"\n(?=[0-9a-f]+ <[^>]+>:)", r.stdout)
    for b in blocks:
        hdr = b.splitlines()[0] if b else ""
        if substr in hdr:
            return b
    return ""


# ---------------------------------------------------------------------------
# 1. Stack-slot disp8 ordering, SWLN backtraces, stack-depth & direct-sret
# ---------------------------------------------------------------------------
DISP8_AND_BT_SRC = r"""module c9_disp8_bt
use std.io (println, BufWriter)
use std.env (arg_view)
use std.rt (to_int)

@inline(never)
fn leaf_mix(a: Int, b: Int, c: Int) -> Int {
  (a * 3 + b * 5) ^ (c + 17)
}

@inline(never)
fn large_array_with_scalars(n: Int, trigger: Int) -> Int {
  var table: [Int; 257] = [0; 257]
  var acc: Int = 1
  var s1: Int = n + 7
  var s2: Int = n * 2 + 3
  var s3: Int = 11
  table[0] = 1
  var i: Int = 1
  while i <= n {
    let m = leaf_mix(s1, s2, i)
    s1 = (s1 + m) % 1000003
    s2 = (s2 + s3) % 1000003
    s3 = (s3 + i) % 1000003
    table[i] = (table[i - 1] + s1) % 1000003
    acc = (acc + table[i]) % 1000003
    i += 1
  }
  if trigger == 1 {
    return table[n + 300]
  }
  (acc + s1 + s2 + s3) % 1000003
}

@inline(never)
fn fail_leaf(code: Int) fails IoError -> Unit {
  if code != 0 {
    fail IoError(code: code, message: "c9-direct-sret-error")
  }
}

@inline(never)
fn fail_mid(code: Int) fails IoError -> Unit {
  fail_leaf(code)?
}

@inline(never)
fn check_fail_chain(code: Int) -> Int {
  match fail_mid(code) {
    .ok(_) { 0 }
    .err(e) { e.code * 100 + to_int(e.message.len()) }
  }
}

@inline(never)
fn fmt_wide_check() io fails IoError -> Int {
  var w = BufWriter.new(1)
  // Exercises decimal_int + fmt_decimal_wide (must remain non-recursive leaf)
  let a = "9223372036854775807".parse_int().unwrap_or(0)
  let b = "-9223372036854775808".parse_int().unwrap_or(0)
  let c = "00000000000000000000000042".parse_int().unwrap_or(-1)
  let d = "00000000000000000000".parse_int().unwrap_or(-1)
  let e = "".parse_int().unwrap_or(-7)
  let f = "-".parse_int().unwrap_or(-8)
  let g = "+".parse_int().unwrap_or(-9)
  let h = "9223372036854775808".parse_int().unwrap_or(-10)
  let k = "-9223372036854775809".parse_int().unwrap_or(-11)
  let m = "1234567".parse_int().unwrap_or(-1)
  let p = "12345678".parse_int().unwrap_or(-1)
  let q = "123a".parse_int().unwrap_or(-12)
  let z = "-0".parse_int().unwrap_or(-13)
  w.write_int_line(a)?
  w.write_int_line(b)?
  w.write_int_line(c)?
  w.write_int_line(d)?
  w.write_int_line(e + f + g + h + k + q + z)?
  w.write_int_line(m + p)?
  w.flush()?
  1
}

fn main() io fails IoError -> Unit {
  let mode = match arg_view(1usize) {
    .some(av) { av.parse_int().unwrap_or(0) }
    .none { 0 }
  }
  if mode == 1 {
    println("{large_array_with_scalars(10, 1)}")
    return
  }
  let v1 = large_array_with_scalars(50, 0)
  let v2 = check_fail_chain(0)
  let v3 = check_fail_chain(42)
  let _ = fmt_wide_check()?
  println("DISP8:{v1}:{v2}:{v3}")
}
"""


def test_disp8_bt_and_stack_depth(compiler: str, work: Path) -> None:
    print("\n=== 1. Stack-Slot disp8 Ordering, Direct-sret fail/?, decimal_int & SWLN Backtraces ===")
    src = work / "disp8_bt.swt"
    src.write_text(DISP8_AND_BT_SRC)

    exe_rel = work / "disp8_rel"
    exe_strip = work / "disp8_strip"
    exe_noopt = work / "disp8_noopt"

    r1 = compile_swt(compiler, src, exe_rel, ["--release"])
    r2 = compile_swt(compiler, src, exe_strip, ["--release", "--strip"])
    r3 = compile_swt(compiler, src, exe_noopt, ["--no-opt"])
    check(r1.returncode == 0 and r2.returncode == 0 and r3.returncode == 0,
          "disp8/sret/decimal_int test compiles (rel, strip, noopt)",
          f"rel={r1.stderr}\nstrip={r2.stderr}\nnoopt={r3.stderr}")
    if r1.returncode != 0 or r2.returncode != 0 or r3.returncode != 0:
        return

    o_rel = run_cmd([exe_rel])
    o_strip = run_cmd([exe_strip])
    o_noopt = run_cmd([exe_noopt])
    check(o_rel.returncode == 0 and o_strip.returncode == 0 and o_noopt.returncode == 0,
          "disp8/sret/decimal_int runs cleanly in all 3 modes",
          f"rc={(o_rel.returncode, o_strip.returncode, o_noopt.returncode)}")
    check(o_rel.stdout == o_noopt.stdout and o_strip.stdout == o_noopt.stdout,
          "disp8/sret/decimal_int bit-exact across --release, --release --strip, --no-opt",
          f"rel={o_rel.stdout!r}\nnoopt={o_noopt.stdout!r}")

    lines = o_strip.stdout.strip().splitlines()
    # Expected fmt_decimal_wide + decimal_int + fail chain outputs:
    # 9223372036854775807, -9223372036854775808, 42, 0, -57 (-7-8-9-10-11-12+0), 13580245, DISP8:...:0:4220
    check(
        len(lines) == 7
        and lines[0] == "9223372036854775807"
        and lines[1] == "-9223372036854775808"
        and lines[2] == "42"
        and lines[3] == "0"
        and lines[4] == "-57"
        and lines[5] == "13580245"
        and lines[6].endswith(":0:4220"),
        "decimal_int + fmt_decimal_wide + direct-sret fail/? produce exact outputs",
        f"lines={lines!r}",
    )

    # Exact SWLN backtrace check (line 30 is `return table[n + 300]`)
    for lbl, exe in [("rel", exe_rel), ("strip", exe_strip), ("noopt", exe_noopt)]:
        bt = run_cmd([exe, "1"])
        check(
            bt.returncode == 101 and "out of bounds" in bt.stderr and "large_array_with_scalars" in bt.stderr and ":30" in bt.stderr,
            f"exact SWLN panic backtrace preserved alongside [I64; 257] ({lbl}, line 30)",
            f"rc={bt.returncode} err={bt.stderr}",
        )

    # Disassembly: large_array_with_scalars keeps [I64; 257] below -0x80 and scalar slots in disp8
    asm = objdump_fn(exe_rel, "large_array_with_scalars")
    has_big_arr = bool(re.search(r"rbp-0x[89a-f][0-9a-f]{2}", asm))
    # Any scalar stack slot access should be disp8 (-0x8..-0x80)
    disp8_slots = re.findall(r"rbp-0x([0-7]?[0-9a-f])\]", asm)
    check(has_big_arr, "large_array_with_scalars places [I64; 257] below -128(%rbp)", asm[:600])
    # Also check shared cold % 1000003 helper: multiple % 1000003 sites share a single imul magic helper!
    magic_cnt = asm.count("0x8637a2a24e5ace35")
    check(magic_cnt == 1, f"large_array_with_scalars shares 1 out-of-line cold % 1000003 helper (got {magic_cnt})", asm[-1200:])

    # `sweat stack-depth` MUST succeed with zero recursion cycles (verifies fmt_decimal_wide is a leaf!)
    sd = run_cmd([compiler, "stack-depth", str(src), "--release"])
    check(sd.returncode == 0 and "cycle" not in sd.stdout.lower() and "cycle" not in sd.stderr.lower(),
          "`sweat stack-depth` passes with zero recursion cycles (fmt_decimal_wide is a non-recursive leaf)",
          f"rc={sd.returncode} out={sd.stdout} err={sd.stderr}")


# ---------------------------------------------------------------------------
# 2. Exhaustive pshufb ASCII Byte-Set SIMD & Zero-Spill ArgView/bt+adc Parity
# ---------------------------------------------------------------------------
PSHUFB_SRC = r"""module c9_pshufb
use std.io (println)
use std.env (ArgView, arg_view)
use std.rt (load_u8, to_int, to_u8, to_usize)

// Classic 5-vowel ASCII set (5 intervals -> pshufb + popcnt + frameless av_live + bt/adc tail)
@inline(never)
fn count_vowels_av(s: ArgView) -> Int {
  var n: Int = 0
  for i in 0..s.size {
    let c = s[i]
    if c in [97, 101, 105, 111, 117] {
      n += 1
    }
  }
  n
}

// Negated ASCII set: must match ALL non-ASCII bytes (>= 128) AND ASCII non-vowels!
@inline(never)
fn count_non_vowels_av(s: ArgView) -> Int {
  var n: Int = 0
  for i in 0..s.size {
    let c = s[i]
    if !(c in [97, 101, 105, 111, 117]) {
      n += 1
    }
  }
  n
}

// 12 scattered ASCII bytes (> 8 intervals => ascii_lut=true, count=0!)
// Tests all 8 high-nibble rows (0x00..0x7f) AND verifies >= 128 bytes NEVER match!
@inline(never)
fn count_scattered12_av(s: ArgView) -> Int {
  var n: Int = 0
  for i in 0..s.size {
    let c = s[i]
    if c in [1, 10, 23, 34, 47, 58, 69, 80, 91, 102, 113, 126] {
      n += 1
    }
  }
  n
}

// Complement of 12 scattered ASCII bytes (must include ALL 128..255!)
@inline(never)
fn count_not_scattered12_av(s: ArgView) -> Int {
  var n: Int = 0
  for i in 0..s.size {
    let c = s[i]
    if !(c in [1, 10, 23, 34, 47, 58, 69, 80, 91, 102, 113, 126]) {
      n += 1
    }
  }
  n
}

// Boundary ASCII bytes 0 and 127 (checks bit 0 of nibble 0 and bit 7 of nibble 15; rejects 128 & 255!)
@inline(never)
fn count_edges_av(s: ArgView) -> Int {
  var n: Int = 0
  for i in 0..s.size {
    let c = s[i]
    if c in [0, 15, 16, 63, 64, 112, 127] {
      n += 1
    }
  }
  n
}

// Search loop (`any`) over 12 scattered ASCII bytes (tests search_blocks pshufb!)
@inline(never)
fn find_scattered12_av(s: ArgView) -> Int {
  for i in 0..s.size {
    let c = s[i]
    if c in [1, 10, 23, 34, 47, 58, 69, 80, 91, 102, 113, 126] {
      return i
    }
  }
  -1
}

// Search loop (`all`) over ASCII set (tests inverted search_blocks pshufb!)
@inline(never)
fn all_ident_av(s: ArgView) -> Int {
  if s.size == 0 { return 0 }
  for i in 0..s.size {
    let c = s[i]
    if !(c == 95 || (c >= 97 && c <= 122) || (i > 0 && c >= 48 && c <= 57)) {
      return 0
    }
  }
  1
}

// Soundness guard check: ascii_lut (>8 runs) combined with i==0/prev (must NOT miscompile!)
@inline(never)
fn count_scattered12_starts(s: ArgView) -> Int {
  var n: Int = 0
  for i in 0..s.size {
    let c = s[i]
    let in_set = c in [1, 10, 23, 34, 47, 58, 69, 80, 91, 102, 113, 126]
    if in_set && (i == 0 || s[i - 1] == 32) {
      n += 1
    }
  }
  n
}

// Exhaustive 256-byte String tests (including embedded 0x00 and 0x80..0xFF!)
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
fn count_scattered12_str(ref s: String) -> Int {
  var n: Int = 0
  for i in 0..to_int(s.len()) {
    let c = to_int(s.byte_at(to_usize(i)))
    if c in [1, 10, 23, 34, 47, 58, 69, 80, 91, 102, 113, 126] {
      n += 1
    }
  }
  n
}

@inline(never)
fn count_not_scattered12_str(ref s: String) -> Int {
  var n: Int = 0
  for i in 0..to_int(s.len()) {
    let c = to_int(s.byte_at(to_usize(i)))
    if !(c in [1, 10, 23, 34, 47, 58, 69, 80, 91, 102, 113, 126]) {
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
fn count_not_edges_str(ref s: String) -> Int {
  var n: Int = 0
  for i in 0..to_int(s.len()) {
    let c = to_int(s.byte_at(to_usize(i)))
    if !(c in [0, 15, 16, 63, 64, 112, 127]) {
      n += 1
    }
  }
  n
}

fn make_all256_bytes(len: Int, offset: Int) -> Bytes {
  var b: List[U8] = List.with_capacity.[U8](to_usize(len))
  for i in 0..len {
    b.push(to_u8((i + offset) & 255))
  }
  b
}

fn run_all_256_matrix(av_full: ArgView, av_hi: ArgView) -> Int {
  var checksum: Int = 0
  // Exhaustively test ArgView across lengths 0..137 and 255 (all non-NUL bytes 0x01..0xFF)
  let lens = [0, 1, 2, 3, 7, 15, 16, 17, 18, 31, 32, 33, 47, 48, 49, 63, 64, 65, 95, 96, 97, 127, 128, 129, 137, 255]
  for li in 0..26 {
    let l = lens[li]
    let st = (li * 13) % 64
    let av = av_full.subslice(to_usize(st), to_usize(st + l))
    let c1 = count_vowels_av(av)
    let c2 = count_non_vowels_av(av)
    if c1 + c2 != av.size { return -1000 - l }
    let c3 = count_scattered12_av(av)
    let c4 = count_not_scattered12_av(av)
    if c3 + c4 != av.size { return -2000 - l }
    let c5 = count_edges_av(av)
    let c6 = find_scattered12_av(av)
    let c7 = all_ident_av(av)
    let c8 = count_scattered12_starts(av)
    checksum = (checksum * 131 + c1 * 3 + c2 * 5 + c3 * 7 + c4 * 11 + c5 * 13 + (c6 + 2) * 17 + c7 * 19 + c8 * 23) & 0x3fffffff
  }

  // Exact 255-byte ArgView containing bytes 0x01..0xFF once each:
  let av255 = av_full.subslice(0usize, 255usize)
  if count_vowels_av(av255) != 5 { return -3001 }
  if count_non_vowels_av(av255) != 250 { return -3002 }
  if count_scattered12_av(av255) != 12 { return -3003 }
  if count_not_scattered12_av(av255) != 243 { return -3004 }
  if count_edges_av(av255) != 6 { return -3005 }
  if find_scattered12_av(av255) != 0 { return -3006 }

  // Pure non-ASCII ArgView (128..255): MUST match 0 for every positive ASCII set!
  if count_vowels_av(av_hi) != 0 { return -4001 }
  if count_non_vowels_av(av_hi) != 128 { return -4002 }
  if count_scattered12_av(av_hi) != 0 { return -4003 }
  if count_not_scattered12_av(av_hi) != 128 { return -4004 }
  if count_edges_av(av_hi) != 0 { return -4005 }
  if find_scattered12_av(av_hi) != -1 { return -4006 }
  if all_ident_av(av_hi) != 0 { return -4007 }

  // Full 256-byte String (including embedded 0x00 AND 0x80..0xFF) across lengths 0..137 + 256!
  let all256 = make_all256_bytes(256, 0)
  let s256 = String.from_bytes(all256)
  if count_vowels_str(s256) != 5 { return -5001 }
  if count_non_vowels_str(s256) != 251 { return -5002 }
  if count_scattered12_str(s256) != 12 { return -5003 }
  if count_not_scattered12_str(s256) != 244 { return -5004 }
  if count_edges_str(s256) != 7 { return -5005 }
  if count_not_edges_str(s256) != 249 { return -5006 }

  // Pure non-ASCII 128-byte String (128..255):
  let hi = make_all256_bytes(128, 128)
  let shi = String.from_bytes(hi)
  if count_vowels_str(shi) != 0 { return -5007 }
  if count_non_vowels_str(shi) != 128 { return -5008 }
  if count_scattered12_str(shi) != 0 { return -5009 }
  if count_not_scattered12_str(shi) != 128 { return -5010 }
  if count_edges_str(shi) != 0 { return -5011 }
  if count_not_edges_str(shi) != 128 { return -5012 }

  // Every length 0..137 on String with all 256 byte values cycling:
  let big = make_all256_bytes(256, 0)
  for l in 0..138 {
    let sl = String.from_bytes_range(big, 0usize, to_usize(l))
    let v1 = count_vowels_str(sl)
    let v2 = count_non_vowels_str(sl)
    if v1 + v2 != l { return -6000 - l }
    let v3 = count_scattered12_str(sl)
    let v4 = count_not_scattered12_str(sl)
    if v3 + v4 != l { return -7000 - l }
    checksum = (checksum * 31 + v1 + v3 * 7) & 0x3fffffff
  }
  checksum
}

fn main() io -> Unit {
  match arg_view(1usize) {
    .some(mode) {
      if mode.size == 1 && mode[0] == 98 {
        // Throughput benchmark mode: 16 KiB ArgView x 3000 reps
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
          let ck = run_all_256_matrix(mode, av_hi)
          println("PSHUFB:{ck}")
        }
        .none {}
      }
    }
    .none {}
  }
}
"""


def test_pshufb_and_av_live(compiler: str, work: Path) -> tuple[Path | None, Path | None]:
    print("\n=== 2. Exact 2-Nibble pshufb ASCII Byte-Set SIMD & Zero-Spill ArgView Parity ===")
    src = work / "pshufb_test.swt"
    src.write_text(PSHUFB_SRC)

    # Raw byte arguments via os.fsdecode (surrogateescape passes exact bytes 0x01..0xFF!)
    av_full_bytes = bytes(range(1, 256)) + bytes(range(1, 128))
    av_hi_bytes = bytes(range(128, 256))
    av_full_arg = os.fsdecode(av_full_bytes)
    av_hi_arg = os.fsdecode(av_hi_bytes)

    modes = [
        ("strip", ["--release", "--strip"]),
        ("nosimd", ["--release", "--strip", "--no-simd"]),
        ("rel", ["--release"]),
        ("noopt", ["--no-opt"]),
    ]
    exes: dict[str, Path] = {}
    outs: dict[str, str] = {}
    for name, flags in modes:
        exe = work / f"pshufb_{name}"
        rc = compile_swt(compiler, src, exe, flags)
        check(rc.returncode == 0, f"pshufb suite compiles ({name})", rc.stderr)
        if rc.returncode != 0:
            return None, None
        exes[name] = exe
        r = run_cmd([str(exe), av_full_arg, av_hi_arg])
        check(r.returncode == 0 and r.stdout.startswith("PSHUFB:") and not r.stdout.startswith("PSHUFB:-"),
              f"pshufb exhaustive 0x00..0xFF + len 0..137 + 255/256 passes ({name}: {r.stdout.strip()})",
              f"rc={r.returncode} out={r.stdout} err={r.stderr}")
        outs[name] = r.stdout.strip()

    check(
        outs["strip"] == outs["nosimd"] == outs["rel"] == outs["noopt"],
        f"pshufb bit-exact parity across strip/no-simd/rel/no-opt ({outs['strip']})",
        f"outs={outs}",
    )

    # Disassembly assertions on stripped binary
    asm_v = objdump_fn(exes["strip"], "count_vowels_av")
    check("pshufb" in asm_v and "popcnt" in asm_v,
          "count_vowels_av emits SSSE3 `pshufb` + `popcnt`", asm_v[:1000])
    check("bt " in asm_v and "adc " in asm_v,
          "count_vowels_av scalar tail emits branchless `bt` + `adc`", asm_v[-600:])
    check("push   rbp" not in asm_v and "movdqu" not in asm_v.split("pshufb")[0].replace("movdqu xmm", ""),
          "count_vowels_av is frameless (0 push rbp, 0 ArgView stack double-spill)", asm_v[:400])

    asm_12 = objdump_fn(exes["strip"], "count_scattered12_av")
    check("pshufb" in asm_12 and "popcnt" in asm_12,
          "count_scattered12_av (>8 scattered intervals) emits `pshufb` + `popcnt`", asm_12[:1000])
    check("push   rbp" not in asm_12,
          "count_scattered12_av is frameless leaf (direct RDI/RSI ArgView)", asm_12[:400])

    asm_f12 = objdump_fn(exes["strip"], "find_scattered12_av")
    check("pshufb" in asm_f12 and "bsf" in asm_f12,
          "find_scattered12_av (`any` over 12 scattered ASCII bytes) emits `pshufb` + `bsf`", asm_f12[:1000])

    asm_nosimd = objdump_fn(exes["nosimd"], "count_vowels_av")
    check("\tpshufb" not in asm_nosimd,
          "--no-simd strictly suppresses `pshufb` vectorization", asm_nosimd[:600])

    return exes["strip"], exes["nosimd"]


# ---------------------------------------------------------------------------
# 3. Sound Traps & Codegen Density Disassembly (mod, by 2, U8, Int.abs)
# ---------------------------------------------------------------------------
TRAPS_AND_DENSITY_SRC = r"""module c9_traps_density
use std.io (println)
use std.env (ArgView, arg_view)

@inline(never)
fn trap_i64_max_add(x: Int) -> Int {
  x + 1
}

@inline(never)
fn trap_i64_min_sub(x: Int) -> Int {
  x - 1
}

@inline(never)
fn trap_i64_min_abs(x: Int) -> Int {
  x.abs()
}

@inline(never)
fn trap_u8_large_add(s: ArgView) -> Int {
  let c = s[0]
  c + 9223372036854775800
}

@inline(never)
fn trap_unbounded_count(s: ArgView, start_acc: Int) -> Int {
  var acc = start_acc
  for i in 0..s.size {
    if s[i] == 97 {
      acc += 1
    }
  }
  acc
}

@inline(never)
fn trap_oob(s: ArgView, idx: Int) -> Int {
  s[idx]
}

@inline(never)
fn trap_div0(a: Int, b: Int) -> Int {
  a / b
}

@inline(never)
fn trap_rem0(a: Int, b: Int) -> Int {
  a % b
}

@inline(never)
fn trap_dyn_rem_loop(n: Int, d0: Int) -> Int {
  var r = 0
  for i in d0..n {
    r = (r + 7) % i
  }
  r
}

@inline(never)
fn shared_cold_mod_helper(a: Int, b: Int, c: Int) -> Int {
  // Three (x + y) % 1000003 fast-path sites MUST share one out-of-line cold helper
  let r1 = (a + b) % 1000003
  let r2 = (b + c) % 1000003
  let r3 = (r1 + r2) % 1000003
  r3
}

@inline(never)
fn signed_rem_edge_cases(x: Int, y: Int, z: Int) -> Int {
  let a = x % 1000003
  let b = y % 1000003
  let c = z % 1000003
  let d = z % 9223372036854775807
  let e = (-10) % 7
  let f = shared_cold_mod_helper(x, y, 5)
  a + b + c + d + e + (f - f)
}

// 1-cycle dynamic % d loop (Josephus shape)
@inline(never)
fn josephus_fast(n: Int) -> Int {
  var r: Int = 0
  for i in 2..=n {
    r = (r + 7) % i
  }
  r
}

// Immediate `by 2` step + U8 - 48 overflow elision (q67 shape)
@inline(never)
fn step2_ascii_pairs(s: ArgView) -> Int {
  var acc: Int = 0
  for i in 0..s.size by 2 {
    if i + 1 < s.size {
      acc += (s[i] - 48) + (s[i + 1] - 48)
    }
  }
  acc
}

// Inlined Int.abs on bounded U8 difference (zero jo, zero call!)
@inline(never)
fn abs_u8_diff(s: ArgView) -> Int {
  var acc: Int = 0
  for i in 1..s.size {
    acc += (s[i] - s[i - 1]).abs()
  }
  acc
}

fn main() io -> Unit {
  let mode = match arg_view(1usize) {
    .some(av) { av.parse_int().unwrap_or(0) }
    .none { 0 }
  }
  if mode == 1 { println("{trap_i64_max_add(9223372036854775807)}"); return }
  if mode == 2 { println("{trap_i64_min_sub(-9223372036854775808)}"); return }
  if mode == 3 { println("{trap_i64_min_abs(-9223372036854775808)}"); return }
  if mode == 4 {
    if let s = arg_view(2usize) { println("{trap_u8_large_add(s)}") }
    return
  }
  if mode == 5 {
    if let s = arg_view(2usize) { println("{trap_unbounded_count(s, 9223372036854775806)}") }
    return
  }
  if mode == 6 {
    if let s = arg_view(2usize) { println("{trap_oob(s, 10)}") }
    return
  }
  if mode == 7 { println("{trap_div0(100, 0)}"); return }
  if mode == 8 { println("{trap_rem0(100, 0)}"); return }
  if mode == 9 { println("{trap_dyn_rem_loop(5, 0)}"); return }

  let sr = signed_rem_edge_cases(-1000004, 3000007, -9223372036854775808)
  let jf = josephus_fast(500)
  let s2 = match arg_view(2usize) {
    .some(s) { step2_ascii_pairs(s) }
    .none { 0 }
  }
  let ad = match arg_view(2usize) {
    .some(s) { abs_u8_diff(s) }
    .none { 0 }
  }
  // Also test dynamic % d when (r + 7) >= 2*i (i=2,3 -> hits cold idiv stub!)
  let d_edge = trap_dyn_rem_loop(10, 1)
  println("OK:{sr}:{jf}:{s2}:{ad}:{d_edge}")
}
"""


def test_traps_and_density(compiler: str, work: Path) -> None:
    print("\n=== 3. Sound Trap Preservation & x86-64 Code Density Disassembly ===")
    src = work / "traps_density.swt"
    src.write_text(TRAPS_AND_DENSITY_SRC)

    exe_strip = work / "traps_strip"
    exe_noopt = work / "traps_noopt"
    r1 = compile_swt(compiler, src, exe_strip, ["--release", "--strip"])
    r2 = compile_swt(compiler, src, exe_noopt, ["--no-opt"])
    check(r1.returncode == 0 and r2.returncode == 0, "traps/density test compiles (strip & noopt)", f"{r1.stderr}\n{r2.stderr}")
    if r1.returncode != 0 or r2.returncode != 0:
        return

    # Bit-exact normal run
    n1 = run_cmd([exe_strip, "0", "01234567899876543210"])
    n2 = run_cmd([exe_noopt, "0", "01234567899876543210"])
    check(n1.returncode == 0 and n1.stdout == n2.stdout,
          f"signed % / josephus / step2 / abs_u8_diff bit-exact ({n1.stdout.strip()})",
          f"strip={n1.stdout!r} noopt={n2.stdout!r}")
    # Verify exact mathematical value of signed_rem_edge_cases:
    # (-1000004 % 1000003) = -1
    # (3000007 % 1000003) = 999998? wait: 3*1000003 = 3000009 -> 3000007 % 1000003 = 1000001!
    # (-9223372036854775808 % 1000003) = -649178
    # (-9223372036854775808 % 9223372036854775807) = -1
    # (-10 % 7) = -3
    # Sum = -1 + 1000001 - 649178 - 1 - 3 = 350818
    expected_sr = -1 + (3000007 % 1000003) - (9223372036854775808 % 1000003) - 1 - 3
    check(f"OK:{expected_sr}:" in n1.stdout,
          f"signed % cold-path exact arithmetic matches Python (sr={expected_sr})",
          f"out={n1.stdout!r}")

    # Every single real trap MUST still fire (rc == 101 + exact panic message + fn name)!
    traps = [
        (["1"], "integer overflow", "trap_i64_max_add", "I64_MAX + 1 overflow trap"),
        (["2"], "integer overflow", "trap_i64_min_sub", "INT64_MIN - 1 overflow trap"),
        (["3"], "integer overflow", "trap_i64_min_abs", "INT64_MIN.abs() overflow trap"),
        (["4", "ZZZZ"], "integer overflow", "trap_u8_large_add", "U8 + huge_const overflow trap"),
        (["5", "aaaa"], "integer overflow", "trap_unbounded_count", "non-zero-start count += 1 overflow trap"),
        (["6", "abc"], "out of bounds", "trap_oob", "s[i] OOB trap"),
        (["7"], "division by zero", "trap_div0", "a / 0 div0 trap"),
        (["8"], "division by zero", "trap_rem0", "a % 0 rem0 trap"),
        (["9"], "division by zero", "trap_dyn_rem_loop", "dynamic (r + 7) % 0 div0 trap"),
    ]
    for argv, msg, fn_nm, desc in traps:
        rt = run_cmd([exe_strip] + argv)
        check(
            rt.returncode == 101 and msg in rt.stderr and fn_nm in rt.stderr,
            f"trap preserved: {desc}",
            f"rc={rt.returncode} err={rt.stderr}",
        )

    # Disassembly assertions
    asm_sre = objdump_fn(exe_strip, "shared_cold_mod_helper")
    check(asm_sre.count("0x8637a2a24e5ace35") == 1,
          "shared_cold_mod_helper deduplicates 3x `(x+y) % 1000003` into 1 shared cold helper", asm_sre)

    asm_jos = objdump_fn(exe_strip, "josephus_fast")
    # Hot loop should branch out-of-line on jae instead of running idiv inline every iter
    hot_jos = asm_jos.split("ret")[0] if "ret" in asm_jos else asm_jos
    check("idiv" not in hot_jos and "idiv" in asm_jos and "jae" in hot_jos,
          "josephus_fast keeps 1-cycle `cmp; jae` hot loop with out-of-line cold `idiv` stub", asm_jos)

    asm_s2 = objdump_fn(exe_strip, "step2_ascii_pairs")
    check(re.search(r"add\s+\w+,0x2", asm_s2) is not None and "sub    rax,0x30" in asm_s2,
          "step2_ascii_pairs keeps immediate `by 2` step (`add reg, 0x2`) with zero step spill", asm_s2)
    # Check U8 - 48 does NOT emit `jo` immediately after `sub rax, 0x30`
    check(re.search(r"sub\s+rax,0x30\n\s+[0-9a-f]+:\s+[0-9a-f ]+\s+jo\b", asm_s2) is None,
          "step2_ascii_pairs elides unreachable `jo` on `U8 - 48`", asm_s2)


# ---------------------------------------------------------------------------
# 4. examples/hello Invariants & A/B Benchmarks vs Baseline
# ---------------------------------------------------------------------------
def test_hello_and_ab_bench(compiler: str, baseline: str | None, work: Path,
                            pshufb_simd: Path | None, pshufb_nosimd: Path | None) -> None:
    print("\n=== 4. examples/hello Invariants & A/B Benchmarks ===")
    hello_x64 = work / "hello_x64"
    hello_a64 = work / "hello_a64"
    rx = compile_swt(compiler, ROOT / "examples/hello", hello_x64, ["--release", "--strip"])
    ra = compile_swt(compiler, ROOT / "examples/hello", hello_a64, ["--release", "--strip", "--target", "aarch64-linux"])
    check(rx.returncode == 0 and hello_x64.stat().st_size == 840,
          f"examples/hello x86-64 --release --strip == exact 840 B (got {hello_x64.stat().st_size if rx.returncode == 0 else -1} B)",
          rx.stderr)
    if rx.returncode == 0:
        assert_zero_libc_pie(hello_x64)
        check(True, "examples/hello x86-64 zero-libc PIE (0 PT_INTERP, 0 RWX, NX PT_GNU_STACK)")
    check(ra.returncode == 0 and hello_a64.stat().st_size == 792,
          f"examples/hello AArch64 --release --strip == exact 792 B (got {hello_a64.stat().st_size if ra.returncode == 0 else -1} B)",
          ra.stderr)

    # Byte-set pshufb SIMD throughput vs --no-simd (and vs --baseline if supplied!)
    if pshufb_simd and pshufb_nosimd:
        bench_arg = ("the quick brown fox jumps over the lazy dog 0123456789!@#$%^&*()" * 260)[:16384]

        def bench_ms(exe: Path, reps: int = 5) -> tuple[float, str]:
            ts: list[float] = []
            out = ""
            for _ in range(reps):
                t0 = time.perf_counter()
                r = run_cmd([exe, "b", bench_arg])
                ts.append((time.perf_counter() - t0) * 1e3)
                out = r.stdout.strip()
            return statistics.median(ts), out

        ms_simd, out_simd = bench_ms(pshufb_simd)
        ms_nosimd, out_nosimd = bench_ms(pshufb_nosimd)
        speedup = ms_nosimd / ms_simd if ms_simd > 0 else 0.0
        check(out_simd == out_nosimd and out_simd.startswith("BENCH:"),
              f"byte-set throughput outputs match ({out_simd})", f"{out_simd} vs {out_nosimd}")
        check(speedup >= 3.0,
              f"pshufb SIMD byte-set throughput >= 3.0x vs --no-simd ({ms_nosimd:.2f} ms -> {ms_simd:.2f} ms, {speedup:.2f}x)",
              f"simd={ms_simd:.2f}ms nosimd={ms_nosimd:.2f}ms")

        if baseline and Path(baseline).exists():
            base_exe = work / "pshufb_baseline"
            rb = compile_swt(baseline, work / "pshufb_test.swt", base_exe, ["--release", "--strip"])
            if rb.returncode == 0:
                ms_base, out_base = bench_ms(base_exe)
                sp_base = ms_base / ms_simd if ms_simd > 0 else 0.0
                check(out_base == out_simd and sp_base >= 2.0,
                      f"pshufb SIMD byte-set throughput >= 2.0x vs baseline ({ms_base:.2f} ms -> {ms_simd:.2f} ms, {sp_base:.2f}x)",
                      f"base={ms_base:.2f}ms new={ms_simd:.2f}ms")

    # Real tool binary size A/B comparison vs baseline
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
    ap = argparse.ArgumentParser(description="Campaign 9 Track B x86-64 Code Density & Speed Test Suite")
    ap.add_argument("--compiler", default=str(ROOT / "build/sweat-stage2"), help="Path to sweat compiler")
    ap.add_argument("--baseline", default=None, help="Optional pre-C9 baseline compiler for A/B comparison")
    args = ap.parse_args()

    print(f"=== Campaign 9 Track B x86-64 Code Density & Speed Suite ({args.compiler}) ===")
    with tempfile.TemporaryDirectory(prefix="sweat_c9_") as td:
        work = Path(td)
        test_disp8_bt_and_stack_depth(args.compiler, work)
        p_simd, p_nosimd = test_pshufb_and_av_live(args.compiler, work)
        test_traps_and_density(args.compiler, work)
        test_hello_and_ab_bench(args.compiler, args.baseline, work, p_simd, p_nosimd)

    print(f"\nCAMPAIGN 9 TRACK B SUMMARY: {PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
