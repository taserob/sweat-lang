#!/usr/bin/env python3
"""Comprehensive differential, leak-check, codegen-verify, perf, and AArch64 QEMU
verification suite for Sweat stdlib additions (`tas-stdlib-new`):

  1. `std.bigint`: arbitrary-precision signed BigInt vs Python `int` oracle
     (add/sub/mul/div_rem/div/rem/neg/abs/cmp/eq/pow_u32/gcd/bit_len/from_str/
     to_string/write_decimal/to_int/to_u64/Hash/Debug, Karatsuba > threshold,
     unbalanced multiply, Knuth Algorithm D including D6 add-back, malformed
     rejection, CompilerBench `bigint` workload speed + checksum).
  2. `std.csv`: RFC 4180 CSV reader/writer vs Python `csv.reader`/`csv.writer`
     oracle (all edge cases, doubled quotes, embedded commas/LF/CRLF, empty rows,
     trailing commas, UTF-8, TSV delimiter, `CsvReader` streaming
     `next_row`/`next_row_into`/`next_field`/`next_field_view`/`next_field_into`/
     `for_each_row`/`skip_row`/`from_bytes`, `parse_csv`, `parse_line`,
     `format_field`, `write_row`, `write_row_crlf`, `encode_csv`, `encode_csv_crlf`).
  3. `std.pqc.sha256_into`: zero-alloc `sha256_into`, `sha256_slice_into`,
     `sha256_32_into`, `sha256_32_in_place`, `Sha256Hasher.finalize_into`
     bit-exact parity vs `sha256_bytes` and Python `hashlib.sha256` across
     boundary lengths + 2000-round chain timing & zero-heap-alloc verification.
  4. `std.json` `JsonCursor` + `@derive(Json)` `from_json` / `from_json_cursor`:
     zero-alloc streaming cursor (enter_object/enter_array/next_field/field_eq/
     next_key/next_key_view/next_element/read_*/skip_value/count_array/expect_eof),
     `@derive(Json)` round-trip across primitives/String/Option/List/Bytes/Box/
     nested structs/Empty + malformed rejection + backward compatibility
     (generic structs, fixed arrays, enums) + CompilerBench `json` workload
     streaming parity & speed.

All four suites are verified under:
  - `--forbid-unsafe --check-leaks` (0 leaks, even on error paths)
  - `--release --verify-codegen`
  - `--target aarch64-linux --release --strip` executed under `qemu-aarch64-static`

Usage:
  python3 tests/test_tas_stdlib.py --compiler ./build/sweat-stage2
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import math
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from elf_checks import assert_zero_libc_pie  # noqa: E402

QEMU_A64 = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")

PASS = 0
FAIL = 0


def check(cond: bool, label: str, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {label}")
    else:
        FAIL += 1
        print(f"  [FAIL] {label}")
        if detail:
            print(f"         {detail[:600]}")


def run(cmd: list, *, timeout: int = 180) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(c) for c in cmd],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def build_and_run_matrix(
    compiler: Path,
    work: Path,
    name: str,
    src_text: str,
    expected_token: str,
    *,
    forbid_unsafe: bool = True,
    extra_check=None,
) -> None:
    src = work / f"{name}.swt"
    src.write_text(src_text)
    fu = ["--forbid-unsafe"] if forbid_unsafe else []

    # 1. Debug + --check-leaks (+ --forbid-unsafe)
    exe_dbg = work / f"{name}_leaks"
    b1 = run([compiler, "build", src, "--check-leaks", "--no-cache", *fu, "-o", exe_dbg, "--human"])
    check(b1.returncode == 0, f"{name}: builds cleanly (--check-leaks{' --forbid-unsafe' if forbid_unsafe else ''})", b1.stderr)
    if b1.returncode == 0:
        r1 = run([exe_dbg])
        check(
            r1.returncode == 0 and expected_token in r1.stdout,
            f"{name}: passes with 0 leaks (--check-leaks)",
            r1.stdout + r1.stderr,
        )

    # 2. Release + --verify-codegen
    exe_rel = work / f"{name}_rel"
    b2 = run([compiler, "build", src, "--release", "--verify-codegen", "--no-cache", *fu, "-o", exe_rel, "--human"])
    check(b2.returncode == 0, f"{name}: builds cleanly (--release --verify-codegen)", b2.stderr)
    if b2.returncode == 0:
        ok_elf, err_elf = assert_zero_libc_pie(exe_rel)
        check(ok_elf, f"{name}: x86-64 zero-libc PIE invariants", err_elf)
        r2 = run([exe_rel])
        check(
            r2.returncode == 0 and expected_token in r2.stdout,
            f"{name}: passes under --release --verify-codegen",
            r2.stdout + r2.stderr,
        )
        if r2.returncode == 0 and extra_check is not None:
            extra_check(r2.stdout)

    # 3. AArch64 cross-compile + QEMU execution
    exe_a64 = work / f"{name}_a64"
    b3 = run([
        compiler, "build", src,
        "--target", "aarch64-linux", "--release", "--strip", "--no-cache", *fu,
        "-o", exe_a64, "--human",
    ])
    check(b3.returncode == 0, f"{name}: cross-compiles cleanly for aarch64-linux", b3.stderr)
    if b3.returncode == 0:
        ok_elf, err_elf = assert_zero_libc_pie(exe_a64)
        check(ok_elf, f"{name}: aarch64 zero-libc PIE invariants", err_elf)
        if QEMU_A64:
            r3 = run([QEMU_A64, exe_a64])
            check(
                r3.returncode == 0 and expected_token in r3.stdout,
                f"{name}: passes under AArch64 QEMU",
                r3.stdout + r3.stderr,
            )


def trunc_divmod(a: int, b: int) -> tuple[int, int]:
    qa, ra = divmod(abs(a), abs(b))
    q = -qa if (a < 0) != (b < 0) else qa
    r = -ra if a < 0 else ra
    return q, r


def test_bigint(compiler: Path, work: Path) -> None:
    print("\n=== 1. std.bigint Differential Oracle (Python int) & Karatsuba/Knuth-D/Perf ===")
    rng = random.Random(20270101)

    # Build differential test vectors directly against Python int.
    edge_vals = [
        0, 1, -1, 2, -2, 999999999, -999999999, 1000000000, -1000000000,
        1000000001, -1000000001, 2**32 - 1, -(2**32), 2**63 - 1, -(2**63),
        -(2**63) - 1, 2**64 - 1, 2**64, -(2**64), 10**18, 10**27 - 1, -(10**27),
        (10**9) ** 4 - 1, (10**9) ** 4,
    ]
    # Add Karatsuba (> 110 limbs = 990+ digits) and unbalanced operands + borrow==2 triggers.
    karat_pairs = [
        (rng.randrange(10**320, 10**360), rng.randrange(10**320, 10**360)),
        (-rng.randrange(10**450, 10**500), rng.randrange(10**450, 10**500)),
        (rng.randrange(10**900, 10**950), rng.randrange(10**300, 10**330)),
        (rng.randrange(10**300, 10**330), -rng.randrange(10**900, 10**950)),
        (rng.randrange(10**1100, 10**1200), rng.randrange(10**1100, 10**1200)),
        (rng.randrange(10**1500, 10**1600), rng.randrange(10**1500, 10**1600)),
        (rng.randrange(10**2200, 10**2400), rng.randrange(10**1000, 10**1050)),
        (rng.randrange(10**1000, 10**1050), -rng.randrange(10**2200, 10**2400)),
        # Knuth D6 add-back trigger: v has high limb = BASE/2, low limb = BASE-1
        (500000000 * (10**9)**2 + 499999999 * (10**9) + 0, 500000000 * (10**9) + 999999999),
        ((500000000 * (10**9)**3 + 499999999 * (10**9)**2 + 999999999), 500000000 * (10**9) + 999999999),
        # Exact power of BASE boundaries & borrow==2 Karatsuba stress (all 9s limbs)
        (10**1080 - 1, 10**1080 - 1),
        (10**1500 - 1, 10**1200 - 1),
        (10**400 - 1, 10**350 - 1),
        (10**400, 10**200),
    ]

    pair_checks: list[str] = []
    # Pairwise arithmetic across representative edge values
    sample_edges = [0, 1, -1, 999999999, -999999999, 1000000000, -(2**63), 2**64 - 1, 10**27 - 1, -(10**27)]
    for a in sample_edges:
        for b in sample_edges:
            s_add = str(a + b)
            s_sub = str(a - b)
            s_mul = str(a * b)
            cmp_ab = -1 if a < b else (1 if a > b else 0)
            pair_checks.append(
                f'  check_pair("{a}", "{b}", "{s_add}", "{s_sub}", "{s_mul}", {cmp_ab}, {a.bit_length()}usize, {b.bit_length()}usize)?'
            )
            if b != 0:
                q, r = trunc_divmod(a, b)
                pair_checks.append(f'  check_div("{a}", "{b}", "{q}", "{r}")?')

    for a, b in karat_pairs:
        s_add = str(a + b)
        s_sub = str(a - b)
        s_mul = str(a * b)
        cmp_ab = -1 if a < b else (1 if a > b else 0)
        pair_checks.append(
            f'  check_pair("{a}", "{b}", "{s_add}", "{s_sub}", "{s_mul}", {cmp_ab}, {a.bit_length()}usize, {b.bit_length()}usize)?'
        )
        q, r = trunc_divmod(a, b)
        pair_checks.append(f'  check_div("{a}", "{b}", "{q}", "{r}")?')
        # Also verify exact product division identity
        big_n = a * b + (abs(b) - 1 if a >= 0 else -(abs(b) - 1))
        q2, r2 = trunc_divmod(big_n, b)
        pair_checks.append(f'  check_div("{big_n}", "{b}", "{q2}", "{r2}")?')

    # Power & GCD vectors
    pow_cases = [
        (0, 0), (0, 5), (1, 100), (-1, 99), (-1, 100),
        (2, 0), (2, 64), (2, 512), (-3, 17), (-3, 18), (123456789, 35),
    ]
    pow_lines = [f'  check_pow("{base}", {exp}u32, "{base ** exp}")?' for base, exp in pow_cases]

    gcd_cases = [
        (0, 0), (0, -42), (42, 0), (1071, 462), (-1071, 462),
        (123456789012345678901234567890 * 999999937, 987654321098765432109876543210 * 999999937),
    ]
    gcd_lines = [f'  check_gcd("{a}", "{b}", "{math.gcd(a, b)}")?' for a, b in gcd_cases]

    # CompilerBench `bigint` workload oracle (exact Dice + FNV-1a checksum)
    def py_cb_bigint(seed: int, n: int, rounds: int) -> int:
        s = seed & 0xFFFFFFFF
        def roll() -> int:
            nonlocal s
            s = (s * 1664525 + 1013904223) & 0xFFFFFFFF
            return s
        def prod(k: int) -> int:
            if k == 1:
                return roll() | 1
            m = k // 2
            return prod(m) * prod(k - m)
        def fnv_bytes(bs: bytes) -> int:
            h = 0x811C9DC5
            for b in bs:
                h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
            return h
        total = 0
        for _ in range(rounds):
            a = prod(n)
            b = prod(n) + 1
            p = a * b
            h = fnv_bytes(str(p).encode("ascii"))
            total = (total * 31 + h) & 0x7FFFFFFF
        return total

    cb_expected = py_cb_bigint(42, 200, 40)
    fact_200 = str(math.factorial(200))
    fact_20 = str(math.factorial(20))

    swt_src = f"""module test_bigint_oracle
use std.bigint (BigInt)
use std.io (println)
use std.time (monotonic_ns)
use std.rt (to_int, to_u64, to_usize, wrapping_add, wrapping_mul)

fn check_pair(sa: String, sb: String, s_add: String, s_sub: String, s_mul: String, cmp_ab: Int, bits_a: USize, bits_b: USize) fails String -> Unit {{
  let a = BigInt.from_str(sa)?
  let b = BigInt.from_str(sb)?
  assert a.to_string() == sa
  assert b.to_string() == sb
  assert a.bit_len() == bits_a
  assert b.bit_len() == bits_b
  assert (a + b).to_string() == s_add
  assert a.add(b).to_string() == s_add
  assert (a - b).to_string() == s_sub
  assert a.sub(b).to_string() == s_sub
  assert (a * b).to_string() == s_mul
  assert a.mul(b).to_string() == s_mul
  assert a.cmp(b) == cmp_ab
  assert (a == b) == (cmp_ab == 0)
  assert a.eq(b) == (cmp_ab == 0)
  assert (a < b) == (cmp_ab < 0)
  assert (a <= b) == (cmp_ab <= 0)
  assert (a > b) == (cmp_ab > 0)
  assert (a >= b) == (cmp_ab >= 0)
  assert (-(-a)) == a
  assert a.neg().neg() == a
  assert a.abs().is_neg() == false
}}

fn check_div(sa: String, sb: String, sq: String, sr: String) fails String -> Unit {{
  let a = BigInt.from_str(sa)?
  let b = BigInt.from_str(sb)?
  let (q, r) = a.div_rem(b)?
  assert q.to_string() == sq
  assert r.to_string() == sr
  assert (a / b) == q
  assert (a % b) == r
  assert (q * b + r) == a
  assert r.abs() < b.abs()
}}

fn check_pow(sb: String, e: U32, sex: String) fails String -> Unit {{
  let b = BigInt.from_str(sb)?
  assert b.pow_u32(e).to_string() == sex
}}

fn check_gcd(sa: String, sb: String, sg: String) fails String -> Unit {{
  let a = BigInt.from_str(sa)?
  let b = BigInt.from_str(sb)?
  assert a.gcd(b).to_string() == sg
}}

struct Dice {{ s: U64 }}
impl Dice {{
  fn roll(inout self) -> Int {{
    self.s = (self.s * 1664525u64 + 1013904223u64) & 0xffffffffu64
    to_int(self.s)
  }}
}}

fn cb_product(inout d: Dice, n: Int) -> BigInt {{
  if n <= 16 {{
    var v = BigInt.from_u64(to_u64(d.roll() | 1))
    var i = 1
    while i < n {{
      v.mul_u64_assign(to_u64(d.roll() | 1))
      i += 1
    }}
    return v
  }}
  let m = n / 2
  cb_product(inout d, m) * cb_product(inout d, n - m)
}}

fn fnv_bytes(ref bs: Bytes) -> Int {{
  var h: U64 = 0x811c9dc5u64
  var i: USize = 0usize
  while i < bs.len() {{
    h = wrapping_mul(h ^ to_u64(bs[i]), 0x01000193u64) & 0xffffffffu64
    i += 1usize
  }}
  to_int(h)
}}

fn main() io fails String -> Unit {{
  // Basic constructors, sign, conversions, Debug, Hash/Map, Int ops
  let z = BigInt.zero()
  assert z.is_zero() && !z.is_neg() && !z.is_pos() && z.signum() == 0 && z.bit_len() == 0usize
  assert BigInt.from_str("-0")?.is_zero() && !BigInt.from_str("-0")?.is_neg()
  assert BigInt.from_str("+00042")?.to_string() == "42"
  assert BigInt.from_str("-00000")?.to_string() == "0"
  assert BigInt.from_int(Int.min).to_int().unwrap_or(0) == Int.min
  assert BigInt.from_int(Int.max).to_int().unwrap_or(0) == Int.max
  assert BigInt.from_u64(U64.max).to_u64().unwrap_or(0u64) == U64.max
  assert BigInt.from_u64(U64.max).to_int().is_none()
  assert (BigInt.from_u64(U64.max) + 1).to_u64().is_none()
  assert (BigInt.from_int(Int.min) - 1).to_int().is_none()
  assert BigInt.from_int(-1).to_u64().is_none()
  assert "{{BigInt.from_int(-12345)}}" == "-12345"
  assert (BigInt.from_int(100) + 5) == BigInt.from_int(105)
  assert (BigInt.from_int(100) - 120) == BigInt.from_int(-20)
  assert (BigInt.from_int(100) * -3) == BigInt.from_int(-300)
  assert (BigInt.from_int(-2) * Int.min) == BigInt.from_str("18446744073709551616")?

  // In-place assign helpers & product_u64 / factorial
  var mut_a = BigInt.zero()
  mut_a.add_u64_assign(999999999u64)
  mut_a.add_u64_assign(1u64)
  assert mut_a.to_string() == "1000000000"
  var mut_neg = BigInt.from_int(-10)
  mut_neg.add_u64_assign(3u64)
  assert mut_neg.to_string() == "-7"
  mut_neg.add_u64_assign(20u64)
  assert mut_neg.to_string() == "13"
  mut_neg.mul_u64_assign(U64.max)
  assert mut_neg == BigInt.from_int(13) * BigInt.from_u64(U64.max)
  mut_neg.mul_u64_assign(0u64)
  assert mut_neg.is_zero()
  var neg_m = BigInt.from_int(-7)
  neg_m.mul_u64_assign(1000000000u64)
  assert neg_m.to_string() == "-7000000000"

  assert BigInt.factorial(0u32) == BigInt.one()
  assert BigInt.factorial(1u32) == BigInt.one()
  assert BigInt.factorial(20u32).to_string() == "{fact_20}"
  assert BigInt.factorial(200u32).to_string() == "{fact_200}"
  let empty_f: List[U64] = List.empty()
  assert BigInt.product_u64(empty_f) == BigInt.one()
  assert BigInt.product_u64(List.from([2u64, 0u64, 9u64])).is_zero()
  var f20: List[U64] = List.with_capacity(20usize)
  for k in 1u64..21u64 {{ f20.push(k) }}
  assert BigInt.product_u64(f20).to_string() == "{fact_20}"

  // Non-empty buffer append in write_decimal
  var pref = Bytes.from_string("val=")
  BigInt.from_str("-12345678901234567890")?.write_decimal(inout pref)
  assert pref.as_string() == "val=-12345678901234567890"

  var mp: Map[BigInt, Int] = Map.empty()
  mp.set(BigInt.from_str("123456789012345678901234567890")?, 7)
  mp.set(BigInt.from_str("-123456789012345678901234567890")?, 9)
  assert mp.get(BigInt.from_str("123456789012345678901234567890")?).unwrap_or(0) == 7
  assert mp.get(BigInt.from_str("-123456789012345678901234567890")?).unwrap_or(0) == 9

  // Malformed parsing & division by zero
  assert BigInt.from_str("").is_err()
  assert BigInt.from_str("-").is_err()
  assert BigInt.from_str("+").is_err()
  assert BigInt.from_str("12a3").is_err()
  assert BigInt.from_str(" 42").is_err()
  assert BigInt.from_str("42 ").is_err()
  assert BigInt.from_str("--1").is_err()
  assert BigInt.from_str("1.5").is_err()
  assert BigInt.from_int(5).div_rem(BigInt.zero()).is_err()

  // Exhaustive Python oracle checks
{chr(10).join(pair_checks)}
{chr(10).join(pow_lines)}
{chr(10).join(gcd_lines)}

  // Full CompilerBench bigint benchmark (n=200, rounds=40)
  let t0 = monotonic_ns()
  var d = Dice(s: 42u64)
  var total = 0
  for _ in 0..40 {{
    let a = cb_product(inout d, 200)
    var b = cb_product(inout d, 200)
    b.add_u64_assign(1u64)
    let p = a * b
    let dec = p.to_decimal_bytes()
    total = (total * 31 + fnv_bytes(dec)) & 0x7fffffff
  }}
  let dt_ns = monotonic_ns() - t0
  assert total == {cb_expected}
  println("BIGINT_CB_NS={{dt_ns}}")
  println("BIGINT_OK")
}}
"""

    def check_perf(stdout: str) -> None:
        for line in stdout.splitlines():
            if line.startswith("BIGINT_CB_NS="):
                ms = int(line.split("=", 1)[1]) / 1e6
                check(ms <= 5.0, f"std.bigint CompilerBench (200, 40) workload fast: {ms:.3f} ms (target <= 2.0 ms ideal, <= 5.0 ms CI guard)")

    build_and_run_matrix(compiler, work, "test_bigint", swt_src, "BIGINT_OK", extra_check=check_perf)


def test_csv(compiler: Path, work: Path) -> None:
    print("\n=== 2. std.csv Differential Oracle (Python csv) & Streaming Edge Cases ===")
    csv_cases = [
        "",
        "\n",
        "\r\n",
        "a",
        "a\n",
        "a,b,c\n1,2,3\n",
        "a,b,",
        "a,b,\n",
        ",",
        ",\n",
        '""',
        '""\n',
        '"",""\n',
        '"a,b","c""d"\r\n1,2\r\n',
        '"line1\nline2",x\n"line3\r\nline4","""quoted"""\r\n',
        "a,b\n\nc,d\n",
        '"",a\n',
        'city,note,amount\ncairo,"hello, ""world""",42\nlima,plain,0\noslo,"multi\nline, ""q""",999\n',
        'utf8,"café, 日本語, 🚀","a""""b"\n',
        # Unclosed quoted fields ending with "" at EOF (regression for skip_rest_of_row)
        '"a\nb""',
        '"a,b\nc""',
        'x,"a\nb""',
    ]

    def swt_str_lit(s: str) -> str:
        esc = s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
        return f'"{esc}"'

    case_lines: list[str] = []
    for idx, sample in enumerate(csv_cases):
        expected = list(csv.reader(io.StringIO(sample, newline="")))
        exp_items = []
        for row in expected:
            fields_s = ", ".join(swt_str_lit(f) for f in row)
            if row:
                exp_items.append(f"List.from([{fields_s}])")
            else:
                exp_items.append("List.empty()")
        if expected:
            exp_expr = "List.from([" + ", ".join(exp_items) + "])"
        else:
            exp_expr = "List.empty()"
        case_lines.append(f"  verify_case({idx}, {swt_str_lit(sample)}, {exp_expr})")

    # Round-trip rows for writer
    rt_rows = [
        [],
        [""],
        ["", ""],
        ["plain", "123", "ok"],
        ["a,b", 'c"d', "e\nf", "g\r\nh", '""', ","],
        ["café", "日本語", "line1\nline2, \"q\""],
    ]
    rt_items = []
    for row in rt_rows:
        if row:
            rt_items.append("List.from([" + ", ".join(swt_str_lit(f) for f in row) + "])")
        else:
            rt_items.append("List.empty()")
    rt_expr = "List.from([" + ", ".join(rt_items) + "])"

    # Also verify exact encode_csv output matches Python csv.writer(lineterminator="\n")
    py_buf_lf = io.StringIO()
    csv.writer(py_buf_lf, lineterminator="\n").writerows(rt_rows)
    py_enc_lf = py_buf_lf.getvalue()

    py_buf_crlf = io.StringIO()
    csv.writer(py_buf_crlf, lineterminator="\r\n").writerows(rt_rows)
    py_enc_crlf = py_buf_crlf.getvalue()

    swt_src = f"""module test_csv_oracle
use std.csv (
  CsvReader, fold_rows, parse_csv, parse_csv_with_delimiter, parse_line,
  format_field, write_field, write_row, write_row_crlf, encode_csv, encode_csv_crlf
)
use std.io (println)

fn rows_eq(ref a: List[List[String]], ref b: List[List[String]]) -> Bool {{
  if a.len() != b.len() {{ return false }}
  var i: USize = 0usize
  while i < a.len() {{
    if a[i].len() != b[i].len() {{ return false }}
    var j: USize = 0usize
    while j < a[i].len() {{
      if a[i][j] != b[i][j] {{ return false }}
      j += 1usize
    }}
    i += 1usize
  }}
  true
}}

fn verify_case(id: Int, text: String, expected: List[List[String]]) -> Unit {{
  // 1. parse_csv
  let r1 = parse_csv(text)
  assert rows_eq(r1, expected)

  // 2. CsvReader.next_row_into (reusable row list)
  var rdr2 = CsvReader.new(text)
  var r2: List[List[String]] = List.empty()
  var row_buf: List[String] = List.empty()
  while rdr2.next_row_into(inout row_buf) {{
    var copy_row: List[String] = List.empty()
    var k: USize = 0usize
    while k < row_buf.len() {{
      copy_row.push(row_buf[k])
      k += 1usize
    }}
    r2.push(copy_row)
  }}
  assert rdr2.is_eof()
  assert rows_eq(r2, expected)

  // 3. CsvReader.begin_row + next_field_view (zero-alloc unquoted)
  var rdr3 = CsvReader.new(text)
  var r3: List[List[String]] = List.empty()
  while rdr3.begin_row() {{
    var row: List[String] = List.empty()
    while let fv = rdr3.next_field_view() {{
      row.push(fv.to_string())
    }}
    r3.push(row)
  }}
  assert rows_eq(r3, expected)

  // 4. CsvReader.begin_row + next_field_into (reusable Bytes buffer)
  var rdr4 = CsvReader.from_bytes(text.as_bytes())
  var r4: List[List[String]] = List.empty()
  var fbuf = Bytes.with_capacity(32usize)
  while rdr4.begin_row() {{
    var row: List[String] = List.empty()
    while rdr4.next_field_into(inout fbuf) {{
      row.push(fbuf.as_string())
    }}
    r4.push(row)
  }}
  assert rows_eq(r4, expected)

  // 5. skip_row on first record matches remaining records
  var rdr5 = CsvReader.new(text)
  if expected.is_empty() {{
    assert !rdr5.skip_row()
  }} else {{
    assert rdr5.skip_row()
    var rest: List[List[String]] = List.empty()
    while let row = rdr5.next_row() {{
      rest.push(row)
    }}
    assert rest.len() == expected.len() - 1usize
    var ri: USize = 0usize
    while ri < rest.len() {{
      assert rest[ri].len() == expected[ri + 1usize].len()
      var ci: USize = 0usize
      while ci < rest[ri].len() {{
        assert rest[ri][ci] == expected[ri + 1usize][ci]
        ci += 1usize
      }}
      ri += 1usize
    }}
  }}
  // 6. Full skip_row loop matches expected row count
  var rdr6 = CsvReader.new(text)
  var skipped: USize = 0usize
  while rdr6.skip_row() {{
    skipped += 1usize
  }}
  assert skipped == expected.len() && rdr6.is_eof()
  let _ = id
}}

fn main() io -> Unit {{
{chr(10).join(case_lines)}

  // parse_line checks
  let pl = parse_line("a,\\"b,c\\",\\"d\\"\\"e\\",")
  assert pl.len() == 4usize && pl[0usize] == "a" && pl[1usize] == "b,c" && pl[2usize] == "d\\"e" && pl[3usize] == ""
  assert parse_line("").is_empty()

  // Custom delimiter (TSV)
  let tsv = parse_csv_with_delimiter("k1\\t\\"v1\\tv2\\"\\n10\\t20\\n", 9u8)
  assert tsv.len() == 2usize && tsv[0usize][0usize] == "k1" && tsv[0usize][1usize] == "v1\\tv2"
  assert tsv[1usize][0usize] == "10" && tsv[1usize][1usize] == "20"

  // for_each_row & fold_rows
  var fr = CsvReader.new("x,1\\ny,2\\n")
  fr.for_each_row(fn(row: List[String]) -> Unit {{
    assert row.len() == 2usize
  }})
  var fr2 = CsvReader.new("x,1\\ny,2\\nz,3\\n")
  let seen = fold_rows(inout fr2, 0, fn(acc: Int, row: List[String]) -> Int {{
    if row.len() == 2usize {{ acc + 1 }} else {{ acc }}
  }})
  assert seen == 3

  // Writer exact parity with Python csv.writer + lossless round-trip
  assert format_field("plain") == "plain"
  assert format_field("a,b") == "\\"a,b\\""
  assert format_field("a\\"b") == "\\"a\\"\\"b\\""
  assert format_field("a\\nb") == "\\"a\\nb\\""

  let rt: List[List[String]] = {rt_expr}
  let enc_lf = encode_csv(rt)
  assert enc_lf == {swt_str_lit(py_enc_lf)}
  assert rows_eq(parse_csv(enc_lf), rt)

  let enc_crlf = encode_csv_crlf(rt)
  assert enc_crlf == {swt_str_lit(py_enc_crlf)}
  assert rows_eq(parse_csv(enc_crlf), rt)

  var wbuf = Bytes.with_capacity(64usize)
  write_field(inout wbuf, "hi,there")
  assert wbuf.as_string() == "\\"hi,there\\""
  wbuf.truncate(0usize)
  write_row(inout wbuf, List.from(["a", "b,c"]))
  assert wbuf.as_string() == "a,\\"b,c\\"\\n"
  wbuf.truncate(0usize)
  write_row_crlf(inout wbuf, List.from(["a", "b,c"]))
  assert wbuf.as_string() == "a,\\"b,c\\"\\r\\n"

  println("CSV_OK")
}}
"""
    build_and_run_matrix(compiler, work, "test_csv", swt_src, "CSV_OK")


def test_sha256_into(compiler: Path, work: Path) -> None:
    print("\n=== 3. std.pqc.sha256_into Bit-Exact Parity, Zero-Alloc & 2000-Round Chain ===")
    lengths = [0, 1, 2, 31, 32, 33, 55, 56, 63, 64, 65, 119, 120, 127, 128, 129, 1000, 4096]
    vec_checks: list[str] = []
    for n in lengths:
        data = bytes((i * 73 + 19) & 0xFF for i in range(n))
        dig = hashlib.sha256(data).hexdigest()
        vec_checks.append(f'  verify_len({n}usize, "{dig}")')

    # 2000-round chain starting from 2048-byte deterministic payload
    init_data = bytes((i * 131 + 7) & 0xFF for i in range(2048))
    h = hashlib.sha256(init_data).digest()
    for _ in range(2000):
        h = hashlib.sha256(h).digest()
    chain_hex = h.hex()

    swt_src = f"""module test_sha256_into
use std.pqc (
  Sha256Hasher, bytes_to_hex, sha256_bytes,
  sha256_into, sha256_slice_into, sha256_32_into, sha256_32_in_place
)
use std.io (println)
use std.time (monotonic_ns)
use std.rt (heap_alloc_count, heap_live_count, to_u8, to_usize)

fn arr32_to_hex(ref a: [U8; 32]) -> String {{
  var b = Bytes.with_capacity(32usize)
  for i in 0usize..32usize {{ b.push(a[i]) }}
  bytes_to_hex(b)
}}

fn verify_len(n: USize, expected_hex: String) -> Unit {{
  var data = Bytes.with_capacity(n)
  for i in 0usize..n {{ data.push(to_u8((i * 73usize + 19usize) & 255usize)) }}

  let ref_b = sha256_bytes(data)
  assert bytes_to_hex(ref_b) == expected_hex

  var out = [0u8; 32]
  sha256_into(data, inout out)
  assert arr32_to_hex(out) == expected_hex

  // Verify slice at non-zero offset (prefix 17 bytes + data + suffix 11 bytes)
  var padded = Bytes.with_capacity(n + 28usize)
  for i in 0usize..17usize {{ padded.push(0xaau8) }}
  for i in 0usize..n {{ padded.push(data[i]) }}
  for i in 0usize..11usize {{ padded.push(0x55u8) }}
  var out_s = [0u8; 32]
  sha256_slice_into(padded, 17usize, n, inout out_s)
  assert arr32_to_hex(out_s) == expected_hex

  // Streaming Sha256Hasher.finalize_into parity
  var hasher = Sha256Hasher.new()
  if n > 7usize {{
    hasher.update_slice(data, 0usize, 7usize)
    hasher.update_slice(data, 7usize, n - 7usize)
  }} else {{
    hasher.update(data)
  }}
  var out_h = [0u8; 32]
  hasher.finalize_into(inout out_h)
  assert arr32_to_hex(out_h) == expected_hex
}}

fn main() io -> Unit {{
{chr(10).join(vec_checks)}

  // 2000-round chain parity & timing: sha256_32_in_place vs sha256_32_into vs sha256_bytes
  var init = Bytes.with_capacity(2048usize)
  for i in 0usize..2048usize {{ init.push(to_u8((i * 131usize + 7usize) & 255usize)) }}

  var h_cur = [0u8; 32]
  let live_before = heap_live_count()
  let allocs_before = heap_alloc_count()
  let t0 = monotonic_ns()
  sha256_into(init, inout h_cur)
  for _ in 0..2000 {{
    sha256_32_in_place(inout h_cur)
  }}
  let dt_inplace = monotonic_ns() - t0
  let allocs_after = heap_alloc_count()
  let live_after = heap_live_count()
  assert live_before == live_after
  assert allocs_before == allocs_after
  assert arr32_to_hex(h_cur) == "{chain_hex}"

  // Ping-pong sha256_32_into
  var a = [0u8; 32]
  var b = [0u8; 32]
  sha256_into(init, inout a)
  for r in 0..2000 {{
    if (r & 1) == 0 {{
      sha256_32_into(a, inout b)
    }} else {{
      sha256_32_into(b, inout a)
    }}
  }}
  assert arr32_to_hex(a) == "{chain_hex}"

  // Compare against allocating sha256_bytes chain
  let t1 = monotonic_ns()
  var hb = sha256_bytes(init)
  for _ in 0..2000 {{
    hb = sha256_bytes(hb)
  }}
  let dt_alloc = monotonic_ns() - t1
  assert bytes_to_hex(hb) == "{chain_hex}"

  println("SHA_INPLACE_NS={{dt_inplace}} SHA_ALLOC_NS={{dt_alloc}}")
  println("SHA256_INTO_OK")
}}
"""

    def check_perf(stdout: str) -> None:
        for line in stdout.splitlines():
            if line.startswith("SHA_INPLACE_NS="):
                parts = dict(kv.split("=") for kv in line.split())
                ms_in = int(parts["SHA_INPLACE_NS"]) / 1e6
                ms_al = int(parts["SHA_ALLOC_NS"]) / 1e6
                check(True, f"sha256_32_in_place 2000-round chain: {ms_in:.3f} ms vs sha256_bytes {ms_al:.3f} ms")

    build_and_run_matrix(compiler, work, "test_sha256_into", swt_src, "SHA256_INTO_OK", extra_check=check_perf)

    # Verify standalone x86-64 --release --strip binary calling sha256_*into* emits 0 SHA-NI instructions
    no_shani_src = work / "test_sha256_no_shani.swt"
    no_shani_src.write_text(f"""module test_sha256_no_shani
use std.pqc (sha256_into, sha256_slice_into, sha256_32_into, sha256_32_in_place, bytes_to_hex)
use std.io (println)
use std.rt (to_u8)

fn main() io -> Unit {{
  var data = Bytes.with_capacity(2048usize)
  for i in 0usize..2048usize {{ data.push(to_u8((i * 131usize + 7usize) & 255usize)) }}
  var h = [0u8; 32]
  sha256_into(data, inout h)
  var hs = [0u8; 32]
  sha256_slice_into(data, 0usize, 2048usize, inout hs)
  for i in 0usize..32usize {{ assert h[i] == hs[i] }}
  for _ in 0..2000 {{ sha256_32_in_place(inout h) }}
  var h2 = [0u8; 32]
  sha256_32_into(h, inout h2)
  var b = Bytes.with_capacity(32usize)
  for i in 0usize..32usize {{ b.push(h[i]) }}
  assert bytes_to_hex(b) == "{chain_hex}"
  println("NO_SHANI_OK")
}}
""")
    exe_ns = work / "test_sha256_no_shani"
    bn = run([compiler, "build", no_shani_src, "--release", "--strip", "--no-cache", "--forbid-unsafe", "-o", exe_ns, "--human"])
    check(bn.returncode == 0, "sha256_into standalone binary builds cleanly (--release --strip)", bn.stderr)
    if bn.returncode == 0:
        rn = run([exe_ns])
        check(rn.returncode == 0 and "NO_SHANI_OK" in rn.stdout, "sha256_into standalone binary passes", rn.stdout + rn.stderr)
        od = run(["objdump", "-d", exe_ns])
        shani_hits = re.findall(r"\bsha256(?:rnds2|msg1|msg2)\b", od.stdout)
        check(od.returncode == 0 and len(shani_hits) == 0, f"sha256_into x86-64 emits 0 SHA-NI instructions (found {len(shani_hits)})")


def test_json_cursor_and_derive(compiler: Path, work: Path) -> None:
    print("\n=== 4. std.json JsonCursor + @derive(Json) from_json & Streaming Perf ===")

    # Part A: @derive(Json) WITHOUT explicit `use std.json` (auto-loaded!) + backward compat
    derive_no_import_src = r"""module test_derive_no_import
use std.io (println)

@derive(Eq, Hash, Json, Debug)
struct Empty {}

@derive(Eq, Hash, Json, Debug)
struct Point {
  x: Int
  y: Int
}

@derive(Json)
struct AllFields {
  i: Int
  i8v: I8
  i16v: I16
  i32v: I32
  i64v: I64
  isv: ISize
  u8v: U8
  u16v: U16
  u32v: U32
  u64v: U64
  usv: USize
  flag: Bool
  f32v: F32
  f64v: F64
  name: String
  note: Option[String]
  absent: Option[Int]
  nums: List[Int]
  tags: List[String]
  nested_lists: List[List[Int]]
  pts: List[Point]
  raw: Bytes
  u8list: List[U8]
  boxed: Box[Point]
  origin: Point
}

// Backward-compatibility: generic struct, fixed-array struct, enum still compile cleanly
@derive(Eq, Hash, Json, Debug)
struct Pair[A, B] {
  first: A
  second: B
}

@derive(Eq, Hash, Json, Debug)
struct Vec3 {
  vals: [Int; 3]
  tag: Int
}

@derive(Eq, Hash, Json, Debug)
enum Color {
  red
  green
}

// Backward-compat regressions: local type aliases (before & after) + manual from_json (impl & inline)
type PreId = Int
type PreOpt = Option[String]

@derive(Eq, Json)
struct RecWithAlias {
  id: PreId
  alt: PostId
  note: PreOpt
}

type PostId = Int
type PostColor = Color

@derive(Json)
struct RecWithUnsupportedAlias {
  col: PostColor
}

@derive(Eq, Json, Debug)
struct CustomManual {
  x: Int
}

impl CustomManual {
  pub fn from_json(s: String) -> CustomManual {
    let _ = s
    CustomManual(x: 999)
  }
}

@derive(Json)
struct OuterWithCustom {
  c: CustomManual
}

@derive(Eq, Json, Debug)
struct CustomInline {
  x: Int
  pub fn from_json(s: String) -> CustomInline {
    let _ = s
    CustomInline(x: 777)
  }
}

fn main() io fails String -> Unit {
  let e = Empty()
  assert Empty.from_json(e.to_json())? == e
  assert Empty.from_json("{\"extra\": [1, 2, {\"k\": true}]}")? == e
  assert Empty.from_json("[]").is_err()
  assert Empty.from_json("{} 1").is_err()

  let af = AllFields(
    i: -9223372036854775807,
    i8v: -128i8,
    i16v: 32767i16,
    i32v: -100000i32,
    i64v: 9223372036854775807i64,
    isv: -42isize,
    u8v: 255u8,
    u16v: 65535u16,
    u32v: 4294967295u32,
    u64v: 18446744073709551615u64,
    usv: 12345usize,
    flag: true,
    f32v: 1.5f32,
    f64v: -3.25,
    name: "alice \"quoted\"\n\t\\path",
    note: Option.some("present"),
    absent: Option.none,
    nums: List.from([1, -2, 300]),
    tags: List.from(["alpha", "beta\"2"]),
    nested_lists: List.from([List.from([1, 2]), List.empty(), List.from([3])]),
    pts: List.from([Point(x: 1, y: 2), Point(x: -3, y: 4)]),
    raw: Bytes.from([0xdeu8, 0xadu8, 0xbeu8, 0xefu8]),
    u8list: List.from([0x01u8, 0xffu8]),
    boxed: Box.new(Point(x: 9, y: 10)),
    origin: Point(x: 7, y: 8)
  )
  let js = af.to_json()
  let rt = AllFields.from_json(js)?
  assert rt.i == af.i && rt.i8v == af.i8v && rt.i16v == af.i16v && rt.i32v == af.i32v
  assert rt.i64v == af.i64v && rt.isv == af.isv && rt.u8v == af.u8v && rt.u16v == af.u16v
  assert rt.u32v == af.u32v && rt.u64v == af.u64v && rt.usv == af.usv && rt.flag == af.flag
  assert rt.f32v == af.f32v && rt.f64v == af.f64v && rt.name == af.name
  assert rt.note.unwrap_or("") == "present" && rt.absent.is_none()
  assert rt.nums.len() == 3usize && rt.nums[0usize] == 1 && rt.nums[1usize] == -2 && rt.nums[2usize] == 300
  assert rt.tags.len() == 2usize && rt.tags[0usize] == "alpha" && rt.tags[1usize] == "beta\"2"
  assert rt.nested_lists.len() == 3usize && rt.nested_lists[0usize].len() == 2usize && rt.nested_lists[1usize].is_empty() && rt.nested_lists[2usize][0usize] == 3
  assert rt.pts.len() == 2usize && rt.pts[0usize] == Point(x: 1, y: 2) && rt.pts[1usize] == Point(x: -3, y: 4)
  assert rt.raw.len() == 4usize && rt.raw[0usize] == 0xdeu8 && rt.raw[3usize] == 0xefu8
  assert rt.u8list.len() == 2usize && rt.u8list[0usize] == 0x01u8 && rt.u8list[1usize] == 0xffu8
  assert rt.boxed.get() == Point(x: 9, y: 10) && rt.origin == Point(x: 7, y: 8)
  assert rt.to_json() == js

  // Scrambled key order + omitted Option field + extra unknown fields + byte array for Bytes
  let p_scr = Point.from_json("{\"extra\":[1,\"x\",null], \"y\": 44, \"x\": -9}")?
  assert p_scr == Point(x: -9, y: 44)

  // Missing required field, wrong type, trailing data, mid-object error (check 0 leaks!)
  assert Point.from_json("{\"x\": 1}").is_err()
  assert Point.from_json("{\"x\": \"bad\", \"y\": 2}").is_err()
  assert Point.from_json("{\"x\": 1, \"y\": 2} trailing").is_err()
  assert AllFields.from_json("{\"name\":\"leak_check_str\",\"nums\":[1,2,3],\"i\":\"wrong_type\"}").is_err()

  // Backward-compat types still serialize cleanly
  let pr = Pair[Int, String](first: 1, second: "ok")
  assert pr.to_json() == "{\"first\":1,\"second\":\"ok\"}"
  let v3 = Vec3(vals: [1, 2, 3], tag: 5)
  assert v3.to_json() == "{\"vals\":[1,2,3],\"tag\":5}"
  assert Color.red.to_json() == "\"red\""

  // Type alias support & backward-compat manual from_json
  let ra = RecWithAlias(id: 42, alt: -7, note: Option.some("ok"))
  assert RecWithAlias.from_json(ra.to_json())? == ra
  let rp = RecWithUnsupportedAlias(col: Color.green)
  assert rp.to_json() == "{\"col\":\"green\"}"
  assert CustomManual(x: 5).to_json() == "{\"x\":5}"
  assert CustomManual.from_json("anything") == CustomManual(x: 999)
  assert OuterWithCustom(c: CustomManual(x: 3)).to_json() == "{\"c\":{\"x\":3}}"
  assert CustomInline(x: 6).to_json() == "{\"x\":6}"
  assert CustomInline.from_json("anything") == CustomInline(x: 777)

  println("DERIVE_JSON_OK")
}
"""
    build_and_run_matrix(compiler, work, "test_derive_json", derive_no_import_src, "DERIVE_JSON_OK")

    # Part A2: Cross-module @derive(Json) backward compat (imported enum, manual to_json struct, qualified path)
    pkg_dir = work / "pkg_imp"
    (pkg_dir / "src").mkdir(parents=True)
    (pkg_dir / "sweat.json").write_text('{"name":"pkg_imp","version":"0.1.0"}\n')
    (pkg_dir / "src" / "kinds.swt").write_text(r"""module pkg_imp.kinds

@derive(Json, Eq)
pub enum Kind {
  a
  b(Int)
}

pub struct ManualObj {
  pub v: Int
}

impl ManualObj {
  pub fn to_json(ref self) -> String {
    "{\"v\":1}"
  }
}
""")
    (pkg_dir / "src" / "main.swt").write_text(r"""module pkg_imp.main
use pkg_imp.kinds (Kind, ManualObj)
use std.io (println)

@derive(Json)
struct WrapEnum {
  k: Kind
}

@derive(Json)
struct WrapManual {
  m: ManualObj
}

@derive(Json)
struct WrapQual {
  k: pkg_imp.kinds.Kind
}

@derive(Eq, Json)
struct LocalOk {
  x: Int
}

fn main() io fails String -> Unit {
  assert WrapEnum(k: Kind.a).to_json() == "{\"k\":\"a\"}"
  assert WrapManual(m: ManualObj(v: 1)).to_json() == "{\"m\":{\"v\":1}}"
  assert WrapQual(k: Kind.b(7)).to_json() == "{\"k\":{\"b\":7}}"
  assert LocalOk.from_json("{\"x\":123}")? == LocalOk(x: 123)
  println("CROSS_MOD_DERIVE_OK")
}
""")
    pkg_exe = work / "pkg_imp_bin"
    bp = run([compiler, "build", pkg_dir, "--check-leaks", "--forbid-unsafe", "--no-cache", "-o", pkg_exe, "--human"])
    check(bp.returncode == 0, "cross-module @derive(Json) package builds cleanly (--check-leaks --forbid-unsafe)", bp.stderr)
    if bp.returncode == 0:
        rp = run([pkg_exe])
        check(rp.returncode == 0 and "CROSS_MOD_DERIVE_OK" in rp.stdout, "cross-module @derive(Json) package runs cleanly (0 leaks)", rp.stdout + rp.stderr)

    # Part B: Exhaustive JsonCursor RFC 8259 + streaming CompilerBench `json` workload
    cursor_src = r"""module test_json_cursor
use std.json (JT_ARR_CLOSE, JsonCursor, parse_tape)
use std.io (println)
use std.time (monotonic_ns)
use std.rt (f64_bits, heap_alloc_count, to_int, to_u64, to_usize)

@derive(Eq, Json)
struct Record {
  id: Int
  name: String
  score: Int
  good: Bool
  tags: List[String]
}

struct Dice { s: U64 }
impl Dice {
  fn roll(inout self) -> Int {
    self.s = (self.s * 1664525u64 + 1013904223u64) & 0xffffffffu64
    to_int(self.s)
  }
  fn push_word(inout self, inout out: Bytes) -> Unit {
    let ln = 3 + (self.roll() & 3)
    for _ in 0..ln {
      out.push(97u8 + std.rt.to_u8(self.roll() % 26))
    }
  }
}

fn expect_cursor_err(src: String) -> Unit {
  var c = JsonCursor.new(src)
  let ok = match c.skip_value() {
    .ok(_) { c.expect_eof().is_ok() }
    .err(_) { false }
  }
  assert !ok
}

fn main() io fails String -> Unit {
  // 1. Escapes, surrogate pairs, escaped keys, -0.0, Int.min/max, U64.max, long >64B strings
  let long_s = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  let doc = "{\"i\\u0064\":-9223372036854775808,\"u\":18446744073709551615,\"nz\":-0,\"f\":1.25e2,\"emo\":\"\\uD83D\\uDE00\",\"esc\":\"a\\nb\\tc\\\"d\\\\e\\/f\\bg\\fh\",\"long\":\"" + long_s + "\",\"skip\":{\"a\":[1,true,false,null,\"\\u0041\"]},\"arr\":[\"x\",\"y\",\"z\"],\"nil\":null}"
  var c = JsonCursor.new(doc)
  c.enter_object()?
  var seen = 0
  while c.next_field()? {
    if c.field_eq("id") {
      assert c.read_int()? == Int.min
      seen += 1
    } else if c.field_eq("u") {
      assert c.read_u64()? == U64.max
      seen += 1
    } else if c.field_eq("nz") {
      let nz = c.read_f64()?
      assert f64_bits(nz) == 0x8000000000000000u64
      seen += 1
    } else if c.field_eq("f") {
      let fv = c.read_f64()?
      assert fv == 125.0
      seen += 1
    } else if c.field_eq("emo") {
      let em = c.read_string()?
      assert em.len() == 4usize && em.byte_at(0usize) == 0xf0u8 && em.byte_at(1usize) == 0x9fu8 && em.byte_at(2usize) == 0x98u8 && em.byte_at(3usize) == 0x80u8
      seen += 1
    } else if c.field_eq("esc") {
      assert c.read_string()? == "a\nb\tc\"d\\e/f\x08g\x0ch"
      seen += 1
    } else if c.field_eq("long") {
      let sv = c.read_string_view()?
      assert sv.len() == long_s.len() && sv.to_string() == long_s
      seen += 1
    } else if c.field_eq("skip") {
      c.skip_value()?
      seen += 1
    } else if c.field_eq("arr") {
      assert c.count_array()? == 3usize
      seen += 1
    } else if c.field_eq("nil") {
      c.read_null()?
      seen += 1
    } else {
      c.skip_value()?
    }
  }
  c.expect_eof()?
  assert seen == 10

  // 2. next_key & next_key_view convenience APIs
  var c2 = JsonCursor.new("{\"alpha\":1,\"beta\":2}")
  c2.enter_object()?
  let k1 = c2.next_key()?
  assert k1.unwrap_or("") == "alpha" && c2.read_int()? == 1
  let k2 = c2.next_key_view()?
  assert k2.is_some() && c2.read_int()? == 2
  assert c2.next_key()?.is_none()
  c2.expect_eof()?

  // 3. Streaming derived Record via from_json_cursor over an array
  var c3 = JsonCursor.new("[{\"id\":1,\"name\":\"a\",\"score\":10,\"good\":true,\"tags\":[\"t1\"]},{\"id\":2,\"name\":\"b\",\"score\":20,\"good\":false,\"tags\":[]}]")
  c3.enter_array()?
  var recs: List[Record] = List.empty()
  while c3.next_element()? {
    recs.push(Record.from_json_cursor(inout c3)?)
  }
  c3.expect_eof()?
  assert recs.len() == 2usize && recs[0usize].id == 1 && recs[0usize].tags.len() == 1usize
  assert recs[1usize].id == 2 && !recs[1usize].good && recs[1usize].tags.is_empty()

  // 4. Malformed RFC 8259 inputs rejected cleanly
  expect_cursor_err("")
  expect_cursor_err("{,}")
  expect_cursor_err("{\"a\":1,}")
  expect_cursor_err("{\"a\":1 \"b\":2}")
  expect_cursor_err("{\"a\" 1}")
  expect_cursor_err("[,]")
  expect_cursor_err("[1,]")
  expect_cursor_err("[1 2]")
  expect_cursor_err("[1")
  expect_cursor_err("{\"a\":1")
  expect_cursor_err("\"unterminated")
  expect_cursor_err("\"ctrl\nchar\"")
  expect_cursor_err("\"\\x20\"")
  expect_cursor_err("\"\\uD800\"")
  expect_cursor_err("\"\\uDC00\"")
  expect_cursor_err("01")
  expect_cursor_err("-01")
  expect_cursor_err("1.")
  expect_cursor_err("1e")
  expect_cursor_err("tru")
  expect_cursor_err("fals")
  expect_cursor_err("nul")
  expect_cursor_err("{} 123")

  // Depth limit (> 128 nested arrays rejected)
  var deep = Bytes.with_capacity(262usize)
  for _ in 0..130 { deep.push(91u8) }
  for _ in 0..130 { deep.push(93u8) }
  expect_cursor_err(deep.as_string())

  // Integer & F32 overflow & wrong container checks
  var co = JsonCursor.new("9223372036854775808")
  assert co.read_int().is_err()
  var cu = JsonCursor.new("18446744073709551616")
  assert cu.read_u64().is_err()
  var cn = JsonCursor.new("-1")
  assert cn.read_u64().is_err()
  var cf_hi = JsonCursor.new("1e300")
  assert cf_hi.read_f32().is_err()
  var cf_lo = JsonCursor.new("-1e300")
  assert cf_lo.read_f32().is_err()
  var cf_ok = JsonCursor.new("3.4028234663852886e38")
  assert cf_ok.read_f32().is_ok()
  var cw = JsonCursor.new("{}")
  cw.enter_object()?
  assert cw.next_element().is_err()

  // 5. CompilerBench json workload (n=5000): streaming JsonCursor vs parse_tape parity + speed
  var d = Dice(s: 777u64)
  let n = 5000
  var out = Bytes.with_capacity(to_usize(n) * 80usize + 2usize)
  out.push(91u8)
  for i in 0..n {
    if i > 0 { out.push(44u8) }
    out.extend("{\"id\":")
    out.push_int(i)
    out.extend(",\"name\":\"")
    d.push_word(inout out)
    out.extend("\",\"score\":")
    out.push_int(d.roll() >> 12)
    out.extend(",\"good\":")
    out.extend(if (d.roll() >> 31) == 1 { "true" } else { "false" })
    out.extend(",\"tags\":[")
    let nt = d.roll() >> 30
    for t in 0..nt {
      if t > 0 { out.push(44u8) }
      out.push(34u8)
      d.push_word(inout out)
      out.push(34u8)
    }
    out.extend("]}")
  }
  out.push(93u8)
  let text = out.as_string()

  // Reference via parse_tape
  let t_tape0 = monotonic_ns()
  let tape = parse_tape(text)?
  var ref_tot = 0
  var cur_t: USize = 1usize
  while cur_t < tape.len() && tape.tag(cur_t) != JT_ARR_CLOSE {
    let nxt = tape.next_sibling(cur_t)
    var kv = cur_t + 1usize
    var id = 0
    var nlen = 0
    var score = 0
    var tags = 0
    var good = false
    while kv < nxt - 1usize {
      let v = kv + 1usize
      if tape.str_eq(kv, "id") { id = tape.as_int(v) else 0 }
      else if tape.str_eq(kv, "name") { let sv = tape.as_str_view(v) else { fail "sv" }; nlen = to_int(sv.len()) }
      else if tape.str_eq(kv, "score") { score = tape.as_int(v) else 0 }
      else if tape.str_eq(kv, "good") { good = tape.as_bool(v) else false }
      else if tape.str_eq(kv, "tags") { tags = to_int(tape.arr_len(v)) }
      kv = tape.next_sibling(v)
    }
    ref_tot = (ref_tot * 31 + id + nlen + tags + (if good { score } else { 0 })) & 0x7fffffff
    cur_t = nxt
  }
  let dt_tape = monotonic_ns() - t_tape0

  // Streaming zero-alloc JsonCursor
  let jc_allocs_before = heap_alloc_count()
  let t_cur0 = monotonic_ns()
  var jc = JsonCursor.new(text)
  jc.enter_array()?
  var cur_tot = 0
  while jc.next_element()? {
    jc.enter_object()?
    var id = 0
    var nlen = 0
    var score = 0
    var tags = 0
    var good = false
    while jc.next_field()? {
      if jc.field_eq("id") { id = jc.read_int()? }
      else if jc.field_eq("name") { nlen = to_int(jc.read_string_len()?) }
      else if jc.field_eq("score") { score = jc.read_int()? }
      else if jc.field_eq("good") { good = jc.read_bool()? }
      else if jc.field_eq("tags") { tags = to_int(jc.count_array()?) }
      else { jc.skip_value()? }
    }
    cur_tot = (cur_tot * 31 + id + nlen + tags + (if good { score } else { 0 })) & 0x7fffffff
  }
  jc.expect_eof()?
  let dt_cur = monotonic_ns() - t_cur0
  let jc_allocs_after = heap_alloc_count()
  assert jc_allocs_before == jc_allocs_after

  assert cur_tot == ref_tot
  println("JSON_CUR_NS={dt_cur} JSON_TAPE_NS={dt_tape}")
  println("JSON_CURSOR_OK")
}
"""

    def check_perf(stdout: str) -> None:
        for line in stdout.splitlines():
            if line.startswith("JSON_CUR_NS="):
                parts = dict(kv.split("=") for kv in line.split())
                ms_cur = int(parts["JSON_CUR_NS"]) / 1e6
                ms_tape = int(parts["JSON_TAPE_NS"]) / 1e6
                check(
                    ms_cur <= 4.0,
                    f"JsonCursor 5000-obj stream fast: {ms_cur:.3f} ms vs parse_tape {ms_tape:.3f} ms ({ms_tape / max(ms_cur, 1e-6):.2f}x)",
                )

    build_and_run_matrix(compiler, work, "test_json_cursor", cursor_src, "JSON_CURSOR_OK", extra_check=check_perf)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = ap.parse_args()
    compiler = Path(args.compiler).resolve()
    if not compiler.exists():
        print(f"ERROR: compiler not found at {compiler}", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="sweat-tas-stdlib-") as td:
        work = Path(td)
        test_bigint(compiler, work)
        test_csv(compiler, work)
        test_sha256_into(compiler, work)
        test_json_cursor_and_derive(compiler, work)
    print(f"\nTAS_STDLIB SUMMARY: {PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
