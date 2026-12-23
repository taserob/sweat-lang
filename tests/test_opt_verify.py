"""Verify --verify-codegen, --opt-notes, and `columns` constant-match lookup table optimization."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from elf_checks import assert_zero_libc_pie


def run(cmd, cwd=None, timeout=60):
    return subprocess.run(
        cmd,
        cwd=cwd or str(ROOT),
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def require_ok(res, label):
    if res.returncode != 0:
        raise AssertionError(
            f"{label} failed (rc={res.returncode}):\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )


MULTI_FEATURE_VERIFY_SRC = r"""module verify_suite

use std.io (println)
use std.rt (to_f64)

struct Vec2 {
  x: F64
  y: F64
}

struct Pair {
  a: Int
  b: Int
}

@inline(never)
fn helper_mix(x: Int, y: Int) -> Int {
  x * 3 + y - 7
}

@inline(never)
fn helper_float(a: F64, b: F64) -> F64 {
  a * 1.25 + b * 0.5
}

@cfg(target_arch = "x86_64")
@inline(never)
fn asm_add(a: U64, b: U64) -> U64 {
  var out: U64 = a
  var clob_rbx: U64 = 0u64
  unsafe {
    asm!(
      "add {0}, {1}",
      "mov {2}, {0}",
      inout(reg) out,
      in(reg) b,
      out("rbx") clob_rbx,
      options(nomem, nostack)
    )
  }
  out + (clob_rbx & 0u64)
}

@cfg(target_arch = "aarch64")
@inline(never)
fn asm_add(a: U64, b: U64) -> U64 {
  var out: U64 = a
  var clob_x19: U64 = 0u64
  unsafe {
    asm!(
      "add {0}, {0}, {1}",
      "add {2}, {0}, #0",
      inout(reg) out,
      in(reg) b,
      out("x19") clob_x19,
      options(nomem, nostack)
    )
  }
  out + (clob_x19 & 0u64)
}

@inline(never)
fn sroa_and_calls(n: Int) -> Int {
  var p = Pair(a: 1, b: 2)
  var v = Vec2(x: 1.5, y: 2.5)
  var acc: Int = 0
  var i: Int = 0
  while i < n {
    p.a = p.a + i
    p.b = p.b + 1
    let m = helper_mix(p.a, p.b)
    v.x = helper_float(v.x, to_f64(i))
    v.y = v.y + 0.25
    acc = acc + m
    i += 1
  }
  let bonus = if v.x > 0.0 && v.y > 0.0 { 1 } else { 0 }
  acc + p.a + p.b + bonus
}

@inline(never)
fn closure_capture_test(seed: Int) -> Int {
  let base = seed + 10
  let f = fn(x: Int) -> Int { x + base }
  let r1 = f(5)
  let r2 = f(9)
  r1 + r2 + base
}

fn main() io -> Unit {
  let a = sroa_and_calls(12)
  let b = closure_capture_test(7)
  let c = asm_add(100u64, 23u64)
  println("a={a} b={b} c={c}")
}
"""


OPT_NOTES_SRC = r"""module opt_notes_suite

use std.io (println)
use std.rt (to_f64)

struct Point {
  x: Int
  y: Int
}

fn tiny_add(a: Int, b: Int) -> Int {
  a + b + 1
}

@inline(never)
fn no_inline_fn(x: Int) -> Int {
  x * 2 + 3
}

fn fact(n: Int) -> Int {
  if n <= 1 { return 1 }
  n * fact(n - 1)
}

fn big_fn(n: Int) -> Int {
  var s: Int = 0
  var i: Int = 0
  while i < n {
    s += i * 3 + 1
    i += 1
  }
  s
}

@inline(never)
fn high_pressure(a: Int, b: Int) -> Int {
  var v0 = a + 1
  var v1 = b + 2
  var v2 = a + b
  var v3 = a - b
  var v4 = v0 + v1
  var v5 = v2 + v3
  var v6 = v4 + v5
  var v7 = v6 + a
  var v8 = v7 + b
  var v9 = v8 + v0
  var i = 0
  while i < 8 {
    v0 += 1
    v1 += 2
    v2 += 3
    v3 += 4
    v4 += 5
    v5 += 6
    v6 += 7
    v7 += 8
    v8 += 9
    v9 += 10
    i += 1
  }
  v0 + v1 + v2 + v3 + v4 + v5 + v6 + v7 + v8 + v9
}

@inline(never)
fn sroa_work(n: Int) -> Int {
  var pt = Point(x: 1, y: 2)
  var i = 0
  while i < n {
    pt.x += i
    pt.y += 2
    i += 1
  }
  pt.x + pt.y
}

fn escape_pred(cr: F64, ci: F64) -> Int {
  var zr: F64 = 0.0
  var zi: F64 = 0.0
  for _ in 0..16 {
    let nr = zr * zr - zi * zi + cr
    let ni = 2.0 * zr * zi + ci
    zr = nr
    zi = ni
    if zr * zr + zi * zi > 4.0 {
      return 0
    }
  }
  1
}

@inline(never)
fn run_simd_classifier(n: Int, ci: F64) -> Int {
  var count: Int = 0
  for i in 0..n {
    let cr = to_f64(i) * 0.01 - 1.5
    count += escape_pred(cr, ci)
  }
  count
}

@inline(never)
fn run_non_simd_loop(n: Int) -> Int {
  var total: Int = 0
  for i in 1..n {
    total += no_inline_fn(i)
  }
  total
}

@inline(never)
fn match_cols(x: Int) -> Int {
  match x {
    -2 { 100 }
    -1 { 200 }
    0 { 300 }
    1 { 400 }
    2 { 500 }
    3 { 600 }
    _ { -9 }
  }
}

fn main() io -> Unit {
  let r1 = tiny_add(10, 20)
  let r2 = no_inline_fn(r1)
  let r3 = fact(6)
  let r4 = big_fn(10)
  let r5 = high_pressure(3, 5)
  let r6 = sroa_work(10)
  let r7 = run_simd_classifier(32, 0.1)
  let r8 = run_non_simd_loop(10)
  let r9 = match_cols(1) + match_cols(99)
  println("{r1} {r2} {r3} {r4} {r5} {r6} {r7} {r8} {r9}")
}
"""


COLUMNS_SRC = r"""module columns_suite

use std.io (println)

enum Color {
  Red
  Green
  Blue
  Yellow
  Cyan
  Magenta
}

const FALLBACK_I32: I32 = -77i32

// 1. Signed Int with negative min_key, holes (-3, 2), and wildcard -> 8B table
@inline(never)
fn signed_neg_holes(k: Int) -> Int {
  match k {
    -5 { -5000000000 }
    -4 { -400 }
    -2 { -200 }
    -1 { -1 }
    0 { 0 }
    1 { 100 }
    3 { 3000000000 }
    4 { 400 }
    _ { -9999999999 }
  }
}

// 2. Signed I8 scrutinee -> I8 result (1B signed table, negative literals incl -128i8)
@inline(never)
fn signed_i8_table(k: I8) -> I8 {
  match k {
    -2i8 { -128i8 }
    -1i8 { -1i8 }
    0i8 { 0i8 }
    1i8 { 42i8 }
    2i8 { 127i8 }
    _ { -7i8 }
  }
}

// 3. Signed I16 -> I16 result (2B signed table)
@inline(never)
fn signed_i16_table(k: I16) -> I16 {
  match k {
    10i16 { -30000i16 }
    11i16 { -123i16 }
    13i16 { 456i16 }
    14i16 { 30000i16 }
    _ { -5i16 }
  }
}

// 4. Signed I32 -> I32 result (4B signed table, plus const default)
@inline(never)
fn signed_i32_table(k: I32) -> I32 {
  match k {
    -1i32 { -100000i32 }
    0i32 { 0i32 }
    1i32 { 100000i32 }
    2i32 { 200000i32 }
    _ { FALLBACK_I32 }
  }
}

// 5. Unsigned U8 scrutinee with non-zero min_key & holes -> U8 result (1B unsigned)
@inline(never)
fn unsigned_u8_table(k: U8) -> U8 {
  match k {
    10u8 { 250u8 }
    11u8 { 200u8 }
    12u8 { 150u8 }
    14u8 { 100u8 }
    15u8 { 50u8 }
    _ { 7u8 }
  }
}

// 6. Unsigned U64 scrutinee -> Bool result (1B bool table)
@inline(never)
fn unsigned_u64_bool(k: U64) -> Bool {
  match k {
    100u64 { true }
    101u64 { false }
    102u64 { true }
    104u64 { true }
    105u64 { false }
    _ { false }
  }
}

// 7. Unsigned USize scrutinee -> U32 result (4B unsigned)
@inline(never)
fn unsigned_usize_u32(k: USize) -> U32 {
  match k {
    20usize { 0xdeadbeefu32 }
    21usize { 10u32 }
    22usize { 20u32 }
    23usize { 30u32 }
    _ { 99u32 }
  }
}

// 7b. Large U64 min_key (>32-bit, near U64.max) -> U16 result (2B unsigned table)
@inline(never)
fn unsigned_u64_high_u16(k: U64) -> U16 {
  match k {
    0xfffffffffffffff0u64 { 60000u16 }
    0xfffffffffffffff1u64 { 50000u16 }
    0xfffffffffffffff2u64 { 40000u16 }
    0xfffffffffffffff4u64 { 30000u16 }
    _ { 1234u16 }
  }
}

// 7c. Signed Int with large negative min_key (-5000, beyond AArch64 imm12) -> I64
@inline(never)
fn signed_large_neg(k: Int) -> Int {
  match k {
    -5000 { 11 }
    -4999 { 22 }
    -4998 { 33 }
    -4997 { 44 }
    _ { -88 }
  }
}

// 8. Exhaustive unit-only enum match (NO wildcard!) -> I32 (4B)
@inline(never)
fn enum_exhaustive(c: Color) -> I32 {
  match c {
    .Red { 11i32 }
    .Green { 22i32 }
    .Blue { 33i32 }
    .Yellow { 44i32 }
    .Cyan { 55i32 }
    .Magenta { 66i32 }
  }
}

// 9. Unit-only enum match WITH wildcard and holes -> Int (8B)
@inline(never)
fn enum_wildcard(c: Color) -> Int {
  match c {
    .Red { 1 }
    .Blue { 3 }
    .Cyan { 5 }
    .Magenta { 6 }
    _ { -1 }
  }
}

// 10. Shadowed duplicate pattern arm: first arm MUST win!
@inline(never)
fn shadowed_dup(k: Int) -> Int {
  match k {
    0 { 10 }
    1 { 20 }
    0 { 999 }
    2 { 30 }
    3 { 40 }
    _ { -1 }
  }
}

// 11. Guarded match (NOT eligible for columns, must still run accurately)
@inline(never)
fn guarded_match(k: Int, flag: Bool) -> Int {
  match k {
    0 if flag { 111 }
    0 { 222 }
    1 { 333 }
    2 { 444 }
    3 { 555 }
    _ { 0 }
  }
}

fn main() io -> Unit {
  for k in [-1000, -6, -5, -4, -3, -2, -1, 0, 1, 2, 3, 4, 5, 1000] {
    let r = signed_neg_holes(k)
    println("s64({k})={r}")
  }
  let rmin = signed_neg_holes(-9223372036854775807)
  let rmax = signed_neg_holes(9223372036854775807)
  println("s64_ext={rmin},{rmax}")

  for k in [-128i8, -3i8, -2i8, -1i8, 0i8, 1i8, 2i8, 3i8, 127i8] {
    let r = signed_i8_table(k)
    println("i8({k})={r}")
  }
  for k in [9i16, 10i16, 11i16, 12i16, 13i16, 14i16, 15i16] {
    let r = signed_i16_table(k)
    println("i16({k})={r}")
  }
  for k in [-2i32, -1i32, 0i32, 1i32, 2i32, 3i32] {
    let r = signed_i32_table(k)
    println("i32({k})={r}")
  }
  for k in [0u8, 9u8, 10u8, 11u8, 12u8, 13u8, 14u8, 15u8, 16u8, 255u8] {
    let r = unsigned_u8_table(k)
    println("u8({k})={r}")
  }
  for k in [0u64, 99u64, 100u64, 101u64, 102u64, 103u64, 104u64, 105u64, 106u64, 18446744073709551615u64] {
    let r = unsigned_u64_bool(k)
    println("u64b({k})={r}")
  }
  for k in [0usize, 19usize, 20usize, 21usize, 22usize, 23usize, 24usize] {
    let r = unsigned_usize_u32(k)
    println("usize({k})={r}")
  }
  for k in [0u64, 0xffffffffffffffefu64, 0xfffffffffffffff0u64, 0xfffffffffffffff1u64, 0xfffffffffffffff2u64, 0xfffffffffffffff3u64, 0xfffffffffffffff4u64, 0xfffffffffffffff5u64] {
    let r = unsigned_u64_high_u16(k)
    println("u64hi({k})={r}")
  }
  for k in [-5001, -5000, -4999, -4998, -4997, -4996, 0] {
    let r = signed_large_neg(k)
    println("sneg({k})={r}")
  }
  let colors = [Color.Red, Color.Green, Color.Blue, Color.Yellow, Color.Cyan, Color.Magenta]
  var ci: USize = 0usize
  while ci < 6usize {
    let e1 = enum_exhaustive(colors[ci])
    let e2 = enum_wildcard(colors[ci])
    println("enum({ci})={e1},{e2}")
    ci += 1usize
  }
  for k in [-1, 0, 1, 2, 3, 4] {
    let r = shadowed_dup(k)
    println("dup({k})={r}")
  }
  let g1 = guarded_match(0, true)
  let g2 = guarded_match(0, false)
  println("guard={g1},{g2}")
}
"""


def count_cond_branches_x64(asm_text):
    # Count jcc instructions (je, jne, jae, jb, jl, jg, jle, jge, ja, jbe, etc.)
    return len(re.findall(r"\b(j(?:e|ne|z|nz|a|ae|b|be|g|ge|l|le|s|ns|o|no))\b", asm_text))


def count_cond_branches_a64(asm_text):
    return len(re.findall(r"\b(b\.(?:eq|ne|cs|hs|cc|lo|hi|ls|ge|lt|gt|le)|cbz|cbnz)\b", asm_text))


def test_validator_selftest(compiler):
    print("1. Testing validator injected-conflict self-test...")
    res = run([compiler, "test", "compiler", "--filter", "opt_verify", "--verify-codegen"])
    require_ok(res, "opt_verify self-test")
    assert "[PASS]" in res.stdout, f"expected [PASS] in self-test stdout:\n{res.stdout}"
    print("   OK: validator caught injected conflicts (overlap, call_pt, clob_pt, banned, saved_mask, SROA, integer sets, byte intervals)")


def test_verify_codegen_multi_feature(compiler, qemu, tmpdir):
    print("2. Testing --verify-codegen on multi-feature program (x86-64 & AArch64)...")
    src = Path(tmpdir) / "verify_multi.swt"
    src.write_text(MULTI_FEATURE_VERIFY_SRC)

    x64_bin = Path(tmpdir) / "verify_multi_x64"
    a64_bin = Path(tmpdir) / "verify_multi_a64"

    r_x64 = run([compiler, "build", str(src), "--release", "--verify-codegen", "-o", str(x64_bin)])
    require_ok(r_x64, "build x64 --verify-codegen")
    r_a64 = run([compiler, "build", str(src), "--release", "--verify-codegen", "--target", "aarch64-linux", "-o", str(a64_bin)])
    require_ok(r_a64, "build a64 --verify-codegen")

    out_x64 = run([str(x64_bin)])
    require_ok(out_x64, "run x64 multi-feature")
    assert "c=123" in out_x64.stdout, f"unexpected x64 output: {out_x64.stdout}"

    if qemu:
        out_a64 = run([qemu, str(a64_bin)])
        require_ok(out_a64, "run a64 multi-feature under qemu")
        assert out_a64.stdout == out_x64.stdout, f"x64 vs a64 mismatch:\nx64: {out_x64.stdout}\na64: {out_a64.stdout}"

    # Verify CLI wiring on `run` and `asm`
    r_run = run([compiler, "run", str(src), "--release", "--verify-codegen"])
    require_ok(r_run, "sweat run --verify-codegen")
    assert r_run.stdout == out_x64.stdout

    r_asm = run([compiler, "asm", str(src), "--fn", "sroa_and_calls", "--release", "--verify-codegen"])
    require_ok(r_asm, "sweat asm --verify-codegen")
    assert "sroa_and_calls" in r_asm.stdout
    print("   OK: --verify-codegen succeeded on x86-64, AArch64, run, and asm")


def test_function_storage(compiler, qemu, tmpdir):
    """Reuse allocator plans and cross two RC escape generation boundaries."""
    src = Path(tmpdir) / "many_functions.swt"
    lines = ["use std.rt (heap_live_count)", "struct Pair { x: Int, y: Int }"]
    calls = []
    for i in range(260):
        lines.append(f"""@inline(never)
fn keep{i}(s: String) -> String {{
  let alias = s
  alias
}}
@inline(never)
fn work{i}(s: String, x: Int) -> Int {{
  let alias = s
  var p = Pair(x: x, y: {i})
  for _ in 0..3 {{ p.x += p.y }}
  assert alias.len() == 3usize
  p.x
}}""")
        calls.append(f"  assert work{i}(keep{i}(s), 1) == {1 + i * 3}")
    lines.extend(["fn exercise() {", "  let s = String.from_int(123)", *calls, "}",
                  "fn main() { exercise(); assert heap_live_count() == 0 }"])
    src.write_text("\n".join(lines) + "\n")
    for arch in ("x86_64", "aarch64"):
        exe = Path(tmpdir) / ("many_" + arch)
        common = [str(src), "--no-cache", "--json", "--timings", "--target", arch + "-linux"]
        check = run([compiler, "check", *common])
        require_ok(check, "check many functions")
        build = run([compiler, "build", *common, "--release", "--strip", "--verify-codegen", "-o", str(exe)])
        require_ok(build, "verify many functions")
        peak = json.loads(build.stdout)["arena_peak_bytes"] - json.loads(check.stdout)["arena_peak_bytes"]
        # A private 16 KiB register allocator per function alone would add
        # more than 8 MiB. Include code, fixups and verification in this cap.
        assert 0 < peak < 8 * 1024 * 1024, (arch, peak)
        if arch == "x86_64" or qemu:
            require_ok(run([str(exe)] if arch == "x86_64" else [qemu, str(exe)]), "run many functions")
        print(f"   OK: {arch} repeated RC and allocator plans ({peak} bytes above check)")


def test_real_packages_and_sizes(compiler, tmpdir):
    print("3. Testing examples/hello sizes (840 B x64 / 792 B a64) & packages/simulation...")
    hello_x64 = Path(tmpdir) / "hello_x64"
    hello_a64 = Path(tmpdir) / "hello_a64"

    r1 = run([compiler, "build", "examples/hello", "--release", "--strip", "--no-cache", "--verify-codegen", "-o", str(hello_x64)])
    require_ok(r1, "hello x64 build")
    sz_x64 = hello_x64.stat().st_size
    assert sz_x64 == 840, f"expected 840 bytes for x86-64 hello, got {sz_x64}"
    ok_elf, err_elf = assert_zero_libc_pie(str(hello_x64))
    assert ok_elf, f"x64 hello ELF check failed: {err_elf}"

    r2 = run([compiler, "build", "examples/hello", "--release", "--strip", "--no-cache", "--verify-codegen", "--target", "aarch64-linux", "-o", str(hello_a64)])
    require_ok(r2, "hello a64 build")
    sz_a64 = hello_a64.stat().st_size
    assert sz_a64 == 792, f"expected 792 bytes for AArch64 hello, got {sz_a64}"
    ok_elf2, err_elf2 = assert_zero_libc_pie(str(hello_a64))
    assert ok_elf2, f"a64 hello ELF check failed: {err_elf2}"

    r_sim = run([compiler, "test", "packages/simulation", "--verify-codegen"])
    require_ok(r_sim, "packages/simulation tests --verify-codegen")
    assert "[PASS]" in r_sim.stdout
    print(f"   OK: hello x64={sz_x64}B, a64={sz_a64}B (0 PT_INTERP, 0 RWX, NX stack), packages/simulation passed")


def test_opt_notes(compiler, tmpdir):
    print("4. Testing --opt-notes (human, --json, and silent when omitted)...")
    src = Path(tmpdir) / "opt_notes.swt"
    src.write_text(OPT_NOTES_SRC)
    out_bin = Path(tmpdir) / "opt_notes_bin"

    # 4a. Zero notes when --opt-notes is omitted
    r_quiet = run([compiler, "build", str(src), "--release", "--strip", "--no-cache", "-o", str(out_bin)])
    require_ok(r_quiet, "build without --opt-notes")
    assert "opt-note[" not in r_quiet.stderr, f"unexpected opt-notes when flag omitted:\n{r_quiet.stderr}"
    assert '"opt_note"' not in r_quiet.stderr, f"unexpected JSON opt-notes when flag omitted:\n{r_quiet.stderr}"

    # 4b. Human format (--strip enables loop_simd classifier too)
    r_human = run([compiler, "build", str(src), "--release", "--strip", "--opt-notes", "-o", str(out_bin)])
    require_ok(r_human, "build --opt-notes (human)")
    err = r_human.stderr
    assert "opt-note[inline]" in err, f"missing inline note:\n{err}"
    assert "applied (inlined)" in err and "callee=tiny_add" in err, f"missing inline applied note:\n{err}"
    assert "declined (attr)" in err and "callee=no_inline_fn" in err, f"missing inline attr decline:\n{err}"
    assert "declined (recursive)" in err and "callee=fact" in err, f"missing inline recursive decline:\n{err}"
    assert "declined (size_limit)" in err and "callee=big_fn" in err, f"missing inline size_limit decline:\n{err}"
    assert "opt-note[regalloc]" in err, f"missing regalloc note:\n{err}"
    assert "SROA fields" in err, f"missing SROA regalloc detail:\n{err}"
    assert "spilled_" in err, f"missing spilled regalloc note:\n{err}"
    assert "opt-note[simd]" in err and "applied (vectorized)" in err, f"missing simd vectorized note:\n{err}"
    assert "opt-note[simd]" in err and "declined (" in err, f"missing simd declined note:\n{err}"
    assert "opt-note[columns] match_cols: applied (lookup_table) 6 arms, range=-2..3, width=8B" in err, (
        f"missing expected columns note:\n{err}"
    )

    # 4c. --no-opt regalloc decline note
    r_noopt = run([compiler, "build", str(src), "--no-opt", "--opt-notes", "-o", str(out_bin)])
    require_ok(r_noopt, "build --no-opt --opt-notes")
    assert "opt-note[regalloc]" in r_noopt.stderr and "declined (no_opt)" in r_noopt.stderr, (
        f"missing no_opt regalloc decline:\n{r_noopt.stderr}"
    )

    # 4d. NDJSON format with --json
    r_json = run([compiler, "build", str(src), "--release", "--strip", "--opt-notes", "--json", "-o", str(out_bin)])
    require_ok(r_json, "build --opt-notes --json")
    lines = [ln for ln in r_json.stderr.splitlines() if ln.strip()]
    assert len(lines) >= 8, f"expected multiple NDJSON note lines, got {len(lines)}"
    passes_seen = set()
    for ln in lines:
        obj = json.loads(ln)
        assert obj["kind"] == "opt_note", f"unexpected JSON object: {obj}"
        for k in ("pass", "fn", "status", "reason", "detail"):
            assert k in obj, f"missing key {k} in {obj}"
        passes_seen.add(obj["pass"])
    assert {"inline", "regalloc", "simd", "columns"}.issubset(passes_seen), (
        f"missing expected passes in NDJSON: {passes_seen}"
    )

    # 4e. AArch64 --opt-notes
    out_a64 = Path(tmpdir) / "opt_notes_a64"
    r_a64 = run([compiler, "build", str(src), "--release", "--opt-notes", "--target", "aarch64-linux", "-o", str(out_a64)])
    require_ok(r_a64, "build a64 --opt-notes")
    assert "opt-note[columns] match_cols:" in r_a64.stderr
    assert "opt-note[regalloc]" in r_a64.stderr
    assert "opt-note[inline]" in r_a64.stderr

    # 4f. `sweat asm --opt-notes`
    r_asm = run([compiler, "asm", str(src), "--fn", "match_cols", "--release", "--opt-notes"])
    require_ok(r_asm, "sweat asm --opt-notes")
    assert "opt-note[columns] match_cols:" in r_asm.stderr
    print("   OK: --opt-notes human, NDJSON, --no-opt, AArch64, asm, and silent-by-default verified")


def test_subscript_notes(compiler, tmpdir):
    # Quoted paths must still give exactly one JSON object per line.
    src = Path(tmpdir) / 'bounds"sites.swt'
    src.write_text("""module bounds_sites
struct Row { v: Int }
impl Row { fn index(ref self, i: Int) -> Int { self.v + i } }
@inline(never) fn read_at(ref xs: List[Int], i: USize) -> Int {
  xs[i]
}
@inline(never) fn write_at(inout xs: [Int; 8], i: USize) {
  xs[i] = 1
}
@inline(never) fn first(ref xs: [Int; 8]) -> Int { xs[0] }
@inline(never) fn custom(ref row: Row, i: Int) -> Int { row[i] }
fn main() {
  let xs: List[Int] = [1, 2]
  var data = [0; 8]
  write_at(inout data, 0usize)
  assert read_at(xs, 1usize) == 2 && first(data) == 1 && custom(Row(v: 1), 1) == 2
}
""")
    out = Path(tmpdir) / "subscript"
    for target in ("x86_64-linux", "aarch64-linux"):
        for mode in ("--release", "--no-opt"):
            cmd = [compiler, "build", str(src), "--target", target, mode, "--strip",
                   "--no-cache", "-o", str(out)]
            quiet = run(cmd)
            require_ok(quiet, "subscript without notes")
            assert "bounds-check" not in quiet.stderr
            expected_code = out.read_bytes()
            human = run([*cmd, "--opt-notes"])
            require_ok(human, "subscript human notes")
            assert 'opt-note[bounds-check] read_at: emitted (subscript)' in human.stderr
            assert json.dumps(str(src)) + ":5:3" in human.stderr
            assert out.read_bytes() == expected_code
            result = run([*cmd, "--opt-notes", "--json"])
            require_ok(result, "subscript JSON notes")
            assert out.read_bytes() == expected_code
            notes = [json.loads(line) for line in result.stderr.splitlines()]
            checks = [n for n in notes if n["pass"] == "bounds-check"]
            assert all(n["status"] == "emitted" and n["reason"] == "subscript" for n in checks)
            for name, line in (("read_at", 5), ("write_at", 8)):
                assert any(n["fn"] == name and n["evidence"] == {
                    "file": str(src), "line": line, "column": 3
                } for n in checks), checks
            assert not any(n["fn"] == "custom" for n in checks), checks
            if target == "x86_64-linux":
                # The release backend proves this literal index in range.
                assert any(n["fn"] == "first" for n in checks) == (mode == "--no-opt"), checks
    print("   OK: native subscript locations, proven access, custom indexing and binary parity")


def test_a64_output_modes(compiler, tmpdir):
    src = Path(tmpdir) / "modes.swt"
    src.write_text("""module modes
export "C" fn adjust(x: Int) -> Int { x * 3 + 1 }
fn main() { assert adjust(3) == 10 }
""")
    for target, flag in (("macos-aarch64", "--desktop-runtime"),
                         ("ios-arm64", "--emit-obj"),
                         ("ios-simulator-arm64", "--emit-obj"),
                         ("aarch64-linux", "--dylib")):
        cmd = [compiler, "build", str(src), "--no-cache", "--target", target, flag,
               "--verify-codegen", "-o", str(Path(tmpdir) / "out")]
        for mode in ("--release", "--no-opt"):
            result = run([*cmd, mode, "--opt-notes", "--json"])
            require_ok(result, f"{target} {flag} {mode}")
            notes = [json.loads(line) for line in result.stderr.splitlines() if line.strip()]
            regs = [n for n in notes if n["kind"] == "opt_note" and n["pass"] == "regalloc"
                    and n["fn"] == "adjust"]
            assert len(regs) == 1, (target, mode, result.stderr)
            assert (regs[0]["reason"] == "no_opt") == (mode == "--no-opt"), (target, mode, regs)


def test_columns_correctness_and_asm(compiler, qemu, tmpdir):
    print("5. Testing `columns` lookup table correctness & disassembly (x86-64 & AArch64)...")
    src = Path(tmpdir) / "columns_test.swt"
    src.write_text(COLUMNS_SRC)

    x64_rel = Path(tmpdir) / "cols_x64_rel"
    x64_noopt = Path(tmpdir) / "cols_x64_noopt"
    a64_rel = Path(tmpdir) / "cols_a64_rel"
    a64_noopt = Path(tmpdir) / "cols_a64_noopt"

    r_xr = run([compiler, "build", str(src), "--release", "--verify-codegen", "--opt-notes", "-o", str(x64_rel)])
    require_ok(r_xr, "build columns x64 --release")
    r_xn = run([compiler, "build", str(src), "--no-opt", "--verify-codegen", "-o", str(x64_noopt)])
    require_ok(r_xn, "build columns x64 --no-opt")
    r_ar = run([compiler, "build", str(src), "--release", "--verify-codegen", "--opt-notes", "--target", "aarch64-linux", "-o", str(a64_rel)])
    require_ok(r_ar, "build columns a64 --release")
    r_an = run([compiler, "build", str(src), "--no-opt", "--verify-codegen", "--target", "aarch64-linux", "-o", str(a64_noopt)])
    require_ok(r_an, "build columns a64 --no-opt")

    # Confirm all 10 eligible matches fired `columns` (1B, 2B, 4B, 8B!) and guarded_match did NOT!
    expected_col_fns = [
        ("signed_neg_holes", "width=8B"),
        ("signed_i8_table", "width=1B"),
        ("signed_i16_table", "width=2B"),
        ("signed_i32_table", "width=4B"),
        ("unsigned_u8_table", "width=1B"),
        ("unsigned_u64_bool", "width=1B"),
        ("unsigned_usize_u32", "width=4B"),
        ("unsigned_u64_high_u16", "width=2B"),
        ("signed_large_neg", "width=8B"),
        ("enum_exhaustive", "width=4B"),
        ("enum_wildcard", "width=8B"),
        ("shadowed_dup", "width=8B"),
    ]
    for label, notes in [("x86-64", r_xr.stderr), ("aarch64", r_ar.stderr)]:
        for fn_name, wtag in expected_col_fns:
            needle = f"opt-note[columns] {fn_name}:"
            assert needle in notes and wtag in notes, f"expected {needle} ({wtag}) in {label} notes:\n{notes}"
        assert "opt-note[columns] guarded_match:" not in notes, f"guarded_match must NOT use columns ({label})"

    # Compare execution outputs: x64 --release == x64 --no-opt == a64 --release == a64 --no-opt
    o_xr = run([str(x64_rel)])
    require_ok(o_xr, "run columns x64 --release")
    o_xn = run([str(x64_noopt)])
    require_ok(o_xn, "run columns x64 --no-opt")
    assert o_xr.stdout == o_xn.stdout, f"x64 release vs no-opt mismatch!\nREL:\n{o_xr.stdout}\nNOOPT:\n{o_xn.stdout}"

    # Spot-check key values
    assert "s64(-5)=-5000000000\n" in o_xr.stdout
    assert "s64(-3)=-9999999999\n" in o_xr.stdout
    assert "s64(-6)=-9999999999\n" in o_xr.stdout
    assert "s64(5)=-9999999999\n" in o_xr.stdout
    assert "s64_ext=-9999999999,-9999999999\n" in o_xr.stdout
    assert "i8(-2)=-128\n" in o_xr.stdout
    assert "i8(2)=127\n" in o_xr.stdout
    assert "i8(-3)=-7\n" in o_xr.stdout
    assert "i16(10)=-30000\n" in o_xr.stdout
    assert "i16(12)=-5\n" in o_xr.stdout
    assert "i32(-1)=-100000\n" in o_xr.stdout
    assert "i32(3)=-77\n" in o_xr.stdout
    assert "u8(10)=250\n" in o_xr.stdout
    assert "u8(13)=7\n" in o_xr.stdout
    assert "u64b(100)=true\n" in o_xr.stdout
    assert "u64b(103)=false\n" in o_xr.stdout
    assert "u64hi(18446744073709551600)=60000\n" in o_xr.stdout
    assert "u64hi(18446744073709551603)=1234\n" in o_xr.stdout
    assert "u64hi(18446744073709551605)=1234\n" in o_xr.stdout
    assert "sneg(-5000)=11\n" in o_xr.stdout
    assert "sneg(-5001)=-88\n" in o_xr.stdout
    assert "enum(0)=11,1\n" in o_xr.stdout
    assert "enum(1)=22,-1\n" in o_xr.stdout
    assert "dup(0)=10\n" in o_xr.stdout
    assert "guard=111,222\n" in o_xr.stdout

    if not qemu:
        raise AssertionError("qemu-aarch64-static / qemu-aarch64 is required to verify AArch64 execution")
    o_ar = run([qemu, str(a64_rel)])
    require_ok(o_ar, "run columns a64 --release under qemu")
    o_an = run([qemu, str(a64_noopt)])
    require_ok(o_an, "run columns a64 --no-opt under qemu")
    assert o_ar.stdout == o_an.stdout, f"a64 release vs no-opt mismatch!\nREL:\n{o_ar.stdout}\nNOOPT:\n{o_an.stdout}"
    assert o_ar.stdout == o_xr.stdout, f"a64 vs x64 mismatch!\nA64:\n{o_ar.stdout}\nX64:\n{o_xr.stdout}"

    # Inspect `sweat asm` on BOTH x86-64 and AArch64 to confirm table load & fewer branches
    asm_x_rel = run([compiler, "asm", str(src), "--fn", "signed_neg_holes", "--release"])
    require_ok(asm_x_rel, "sweat asm x64 --release")
    asm_x_no = run([compiler, "asm", str(src), "--fn", "signed_neg_holes", "--no-opt"])
    require_ok(asm_x_no, "sweat asm x64 --no-opt")
    bx_rel = count_cond_branches_x64(asm_x_rel.stdout)
    bx_no = count_cond_branches_x64(asm_x_no.stdout)
    assert bx_rel < bx_no and bx_rel <= 2, (
        f"expected fewer x64 conditional branches with columns: release={bx_rel}, no-opt={bx_no}\n{asm_x_rel.stdout}"
    )
    assert "r10+rax*8" in asm_x_rel.stdout or "r10 + rax*8" in asm_x_rel.stdout or "lea" in asm_x_rel.stdout, (
        f"expected .rodata table load in x64 asm:\n{asm_x_rel.stdout}"
    )

    asm_a_rel = run([compiler, "asm", str(src), "--fn", "signed_neg_holes", "--release", "--target", "aarch64-linux"])
    require_ok(asm_a_rel, "sweat asm a64 --release")
    asm_a_no = run([compiler, "asm", str(src), "--fn", "signed_neg_holes", "--no-opt", "--target", "aarch64-linux"])
    require_ok(asm_a_no, "sweat asm a64 --no-opt")
    ba_rel = count_cond_branches_a64(asm_a_rel.stdout)
    ba_no = count_cond_branches_a64(asm_a_no.stdout)
    assert ba_rel < ba_no and ba_rel <= 2, (
        f"expected fewer a64 conditional branches with columns: release={ba_rel}, no-opt={ba_no}\n{asm_a_rel.stdout}"
    )
    assert ("adr" in asm_a_rel.stdout or "adrp" in asm_a_rel.stdout) and (
        "ldr" in asm_a_rel.stdout or "ldur" in asm_a_rel.stdout
    ), f"expected .rodata adr/ldr table load in a64 asm:\n{asm_a_rel.stdout}"

    print(
        f"   OK: all {len(expected_col_fns)} columns tables verified (x64 branches {bx_no}->{bx_rel}, "
        f"a64 branches {ba_no}->{ba_rel}), x64==a64==no-opt exact match"
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = parser.parse_args()
    compiler = str(Path(args.compiler).resolve())
    if not os.path.exists(compiler):
        raise SystemExit(f"compiler not found: {compiler}")
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")

    with tempfile.TemporaryDirectory(prefix="sweat-opt-verify-") as tmpdir:
        test_validator_selftest(compiler)
        test_verify_codegen_multi_feature(compiler, qemu, tmpdir)
        test_function_storage(compiler, qemu, tmpdir)
        test_real_packages_and_sizes(compiler, tmpdir)
        test_opt_notes(compiler, tmpdir)
        test_subscript_notes(compiler, tmpdir)
        test_a64_output_modes(compiler, tmpdir)
        test_columns_correctness_and_asm(compiler, qemu, tmpdir)

    print("ALL opt_verify tests PASSED!")


if __name__ == "__main__":
    main()
