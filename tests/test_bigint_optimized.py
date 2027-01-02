#!/usr/bin/env python3
"""Differential and portability checks for optimized std.bigint arithmetic and
decimal conversion (in-place Karatsuba ranges, wrapping limb arithmetic, fast
decimal output/parse, and Knuth division).

Builds one generated Sweat program against the compiler under test, then runs
it with:
  - debug + --check-leaks + --forbid-unsafe
  - release + --verify-codegen + --forbid-unsafe
  - AArch64 release --strip under qemu-aarch64-static (when available)

Usage:
  python3 tests/test_bigint_optimized.py [--compiler ./build/sweat-stage2]
"""
from __future__ import annotations

import argparse
import math
import random
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

if hasattr(sys, "set_int_max_str_digits"):
    sys.set_int_max_str_digits(0)

ROOT = Path(__file__).resolve().parents[1]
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
            print(f"         {detail[:1200]}")


def run(cmd: list, *, timeout: int = 240) -> subprocess.CompletedProcess[str]:
    return subprocess.run([str(c) for c in cmd], capture_output=True, text=True, timeout=timeout)


def trunc_divmod(a: int, b: int) -> tuple[int, int]:
    qa, ra = divmod(abs(a), abs(b))
    q = -qa if (a < 0) != (b < 0) else qa
    r = -ra if a < 0 else ra
    return q, r


def build_program() -> str:
    rng = random.Random(20270101)
    lines: list[str] = []
    add = lines.append

    add("module test_bigint_opt")
    add("use std.bigint (BigInt)")
    add("use std.io (println)")
    add("use std.rt (to_int, to_u64, to_usize, wrapping_mul)")
    add("")
    add("fn check_pair(sa: String, sb: String, s_add: String, s_sub: String, s_mul: String, cmp_ab: Int, bits_a: USize, bits_b: USize) fails String -> Unit {")
    add("  let a = BigInt.from_str(sa)?")
    add("  let b = BigInt.from_str(sb)?")
    add("  assert a.to_string() == sa")
    add("  assert b.to_string() == sb")
    add("  assert a.to_decimal_bytes().as_string() == sa")
    add("  assert a.bit_len() == bits_a")
    add("  assert b.bit_len() == bits_b")
    add("  assert (a + b).to_string() == s_add")
    add("  assert (a - b).to_string() == s_sub")
    add("  assert (a * b).to_string() == s_mul")
    add("  assert a.cmp(b) == cmp_ab")
    add("  assert (-(-a)) == a")
    add("}")
    add("")
    add("fn check_div(sa: String, sb: String, sq: String, sr: String) fails String -> Unit {")
    add("  let a = BigInt.from_str(sa)?")
    add("  let b = BigInt.from_str(sb)?")
    add("  let (q, r) = a.div_rem(b)?")
    add("  assert q.to_string() == sq")
    add("  assert r.to_string() == sr")
    add("  assert (a / b) == q")
    add("  assert (a % b) == r")
    add("  assert (q * b + r) == a")
    add("  assert r.abs() < b.abs()")
    add("}")
    add("")
    add("fn check_dec(sa: String) fails String -> Unit {")
    add("  let a = BigInt.from_str(sa)?")
    add("  let dec = a.to_decimal_bytes()")
    add("  assert dec.as_string() == sa")
    add("  assert dec.len() == #sa")
    add("  var pref = Bytes.from_string(\"x=\")")
    add("  a.write_decimal(inout pref)")
    add("  assert pref.as_string() == \"x=\" + sa")
    add("}")
    add("")
    add("fn check_pow(sb: String, e: U32, sex: String) fails String -> Unit {")
    add("  let b = BigInt.from_str(sb)?")
    add("  assert b.pow_u32(e).to_string() == sex")
    add("}")
    add("")
    add("fn check_gcd(sa: String, sb: String, sg: String) fails String -> Unit {")
    add("  let a = BigInt.from_str(sa)?")
    add("  let b = BigInt.from_str(sb)?")
    add("  assert a.gcd(b).to_string() == sg")
    add("}")
    add("")
    add("fn main() io fails String -> Unit {")
    add("  // Decimal parse edge cases and malformed rejection.")
    add("  assert BigInt.from_str(\"000\")?.is_zero()")
    add("  assert BigInt.from_str(\"-0000\")?.is_zero()")
    add("  assert BigInt.from_str(\"+00042\")?.to_string() == \"42\"")
    add("  assert BigInt.from_str(\"-00042\")?.to_string() == \"-42\"")
    add("  assert BigInt.from_str(\"\").is_err()")
    add("  assert BigInt.from_str(\"-\").is_err()")
    add("  assert BigInt.from_str(\"+\").is_err()")
    add("  assert BigInt.from_str(\"000x\").is_err()")
    add("  assert BigInt.from_str(\"12a3\").is_err()")
    add("  assert BigInt.from_str(\" 42\").is_err()")
    add("  assert BigInt.from_str(\"42 \").is_err()")
    add("  assert BigInt.from_int(5).div_rem(BigInt.zero()).is_err()")

    edge_vals = [
        0, 1, -1, 2, -2, 9, -9, 10, -10,
        999999999, -999999999, 1000000000, -1000000000,
        1000000001, -1000000001,
        10**18 - 1, -(10**18), 10**27 - 1, -(10**27),
        (10**9) ** 4 - 1, (10**9) ** 4,
        2**64 - 1, -(2**64), 2**64,
    ]
    sample_edges = [0, 1, -1, 999999999, -999999999, 1000000000, -(2**63), 2**64 - 1, 10**27 - 1, -(10**27)]
    for a in sample_edges:
        for b in sample_edges:
            add(f'  check_pair("{a}", "{b}", "{a + b}", "{a - b}", "{a * b}", {-1 if a < b else (1 if a > b else 0)}, {a.bit_length()}usize, {b.bit_length()}usize)?')
            if b != 0:
                q, r = trunc_divmod(a, b)
                add(f'  check_div("{a}", "{b}", "{q}", "{r}")?')

    # Random varied sizes, signed, including Karatsuba (>110 limbs), unbalanced,
    # borrow==2 all-9s limbs, and Knuth D6 add-back triggers.
    pairs: list[tuple[int, int]] = [
        (rng.randrange(10**980, 10**1000), rng.randrange(10**980, 10**1000)),
        (-rng.randrange(10**1100, 10**1300), rng.randrange(10**1100, 10**1300)),
        (rng.randrange(10**1600, 10**1800), rng.randrange(10**600, 10**650)),
        (rng.randrange(10**600, 10**650), -rng.randrange(10**1600, 10**1800)),
        (10**1080 - 1, 10**1080 - 1),
        (10**1500 - 1, 10**1200 - 1),
        (500000000 * (10**9) ** 2 + 499999999 * (10**9), 500000000 * (10**9) + 999999999),
        ((500000000 * (10**9) ** 3 + 499999999 * (10**9) ** 2 + 999999999), 500000000 * (10**9) + 999999999),
    ]
    for _ in range(16):
        da = rng.choice([15, 80, 320, 700, 1150, 1900, 2600])
        db = rng.choice([15, 80, 320, 700, 1150, 1900, 2600])
        a = rng.randrange(10 ** (da - 1), 10**da)
        b = rng.randrange(10 ** (db - 1), 10**db)
        if rng.randrange(2):
            a = -a
        if rng.randrange(2):
            b = -b
        pairs.append((a, b))
    for a, b in pairs:
        add(f'  check_pair("{a}", "{b}", "{a + b}", "{a - b}", "{a * b}", {-1 if a < b else (1 if a > b else 0)}, {a.bit_length()}usize, {b.bit_length()}usize)?')
        if b != 0:
            q, r = trunc_divmod(a, b)
            add(f'  check_div("{a}", "{b}", "{q}", "{r}")?')
            big_n = a * b + (abs(b) - 1 if a >= 0 else -(abs(b) - 1))
            q2, r2 = trunc_divmod(big_n, b)
            add(f'  check_div("{big_n}", "{b}", "{q2}", "{r2}")?')

    # Decimal formatting/parsing round-trips across boundary sizes and signs.
    dec_vals = [
        0, 1, -1, 999999999, 1000000000, 10**9 - 1, 10**9,
        10**18 - 1, 10**18, 10**27 - 1, -(10**27),
        10**3000 - 1, -(10**3000),
        rng.randrange(10**7999, 10**8000),
        -rng.randrange(10**5000, 10**5001),
        rng.randrange(10**100, 10**101),
    ]
    for v in dec_vals:
        add(f'  check_dec("{v}")?')

    # Products/factorials and division over large operands.
    fact_200 = str(math.factorial(200))
    fact_1000 = str(math.factorial(1000))
    add(f'  assert BigInt.factorial(0u32) == BigInt.one()')
    add(f'  assert BigInt.factorial(1u32) == BigInt.one()')
    add(f'  assert BigInt.factorial(200u32).to_string() == "{fact_200}"')
    add(f'  assert BigInt.factorial(1000u32).to_string() == "{fact_1000}"')
    factors = [rng.randrange(1, 1 << 32) | 1 for _ in range(200)]
    prod = math.prod(factors)
    add(f'  var fs: List[U64] = List.with_capacity(200usize)')
    for f in factors:
        add(f'  fs.push({f}u64)')
    add(f'  assert BigInt.product_u64(fs).to_string() == "{prod}"')
    add(f'  assert BigInt.product_u64(List.from([2u64, 0u64, 9u64])).is_zero()')

    # Large decimal parse + div_rem with Python oracle.
    a = rng.randrange(10**1999, 10**2000)
    b = rng.randrange(10**999, 10**1000)
    q, r = trunc_divmod(a, b)
    add(f'  let big_a = BigInt.from_str("{a}")?')
    add(f'  let big_b = BigInt.from_str("{b}")?')
    add(f'  let (big_q, big_r) = big_a.div_rem(big_b)?')
    add(f'  assert big_q.to_string() == "{q}"')
    add(f'  assert big_r.to_string() == "{r}"')
    add(f'  assert (big_q * big_b + big_r) == big_a')

    # Powers, GCD, conversions.
    add(f'  check_pow("2", 512u32, "{2**512}")?')
    add(f'  check_pow("-3", 17u32, "{-3**17}")?')
    add(f'  check_gcd("123456789012345678901234567890", "987654321098765432109876543210", "{math.gcd(123456789012345678901234567890, 987654321098765432109876543210)}")?')
    add('  assert BigInt.from_u64(U64.max).to_u64().unwrap_or(0u64) == U64.max')
    add('  assert BigInt.from_int(Int.min).to_int().unwrap_or(0) == Int.min')
    add('  assert BigInt.from_int(Int.min).to_string() == "-9223372036854775808"')
    add('  assert BigInt.from_u64(U64.max).to_decimal_bytes().as_string() == "18446744073709551615"')

    # CompilerBench bigint workload checksum (matches tests/test_tas_stdlib.py).
    add("  var s: U64 = 42u64")
    add("  var total: Int = 0")
    add("  for _ in 0..40 {")
    add("    var fa: List[U64] = List.with_capacity(200usize)")
    add("    for _ in 0..200 { s = (s * 1664525u64 + 1013904223u64) & 0xffffffffu64; fa.push(s | 1u64) }")
    add("    let pa = BigInt.product_u64(fa)")
    add("    var fb: List[U64] = List.with_capacity(200usize)")
    add("    for _ in 0..200 { s = (s * 1664525u64 + 1013904223u64) & 0xffffffffu64; fb.push(s | 1u64) }")
    add("    var pb = BigInt.product_u64(fb)")
    add("    pb.add_u64_assign(1u64)")
    add("    let prod = pa * pb")
    add("    let dec = prod.to_decimal_bytes()")
    add("    var h: U64 = 0x811c9dc5u64")
    add("    var i: USize = 0usize")
    add("    while i < dec.len() {")
    add("      h = wrapping_mul(h ^ to_u64(dec[i]), 0x01000193u64) & 0xffffffffu64")
    add("      i += 1usize")
    add("    }")
    add("    total = (total * 31 + to_int(h)) & 0x7fffffff")
    add("  }")
    add("  assert total == 239434588")
    add('  println("BIGINT_OPT_OK")')
    add("}")
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = ap.parse_args()
    compiler = Path(args.compiler).resolve()
    if not compiler.exists():
        print(f"ERROR: compiler not found at {compiler}", file=sys.stderr)
        return 2
    src_text = build_program()
    with tempfile.TemporaryDirectory(prefix="sweat-bigint-opt-") as td:
        work = Path(td)
        src = work / "test_bigint_opt.swt"
        src.write_text(src_text)
        fu = ["--forbid-unsafe"]

        exe_dbg = work / "bigint_dbg"
        b = run([compiler, "build", src, "--check-leaks", "--no-cache", *fu, "-o", exe_dbg, "--human"])
        check(b.returncode == 0, "bigint-opt: debug build (--check-leaks --forbid-unsafe)", b.stderr + b.stdout)
        if b.returncode == 0:
            r = run([exe_dbg])
            check(r.returncode == 0 and "BIGINT_OPT_OK" in r.stdout, "bigint-opt: debug differential + 0 leaks", r.stdout + r.stderr)

        exe_rel = work / "bigint_rel"
        b = run([compiler, "build", src, "--release", "--verify-codegen", "--no-cache", *fu, "-o", exe_rel, "--human"])
        check(b.returncode == 0, "bigint-opt: release build (--verify-codegen)", b.stderr + b.stdout)
        if b.returncode == 0:
            r = run([exe_rel])
            check(r.returncode == 0 and "BIGINT_OPT_OK" in r.stdout, "bigint-opt: release differential", r.stdout + r.stderr)

        if QEMU_A64:
            exe_a64 = work / "bigint_a64"
            b = run([compiler, "build", src, "--target", "aarch64-linux", "--release", "--strip", "--no-cache", *fu, "-o", exe_a64, "--human"])
            check(b.returncode == 0, "bigint-opt: AArch64 release build", b.stderr + b.stdout)
            if b.returncode == 0:
                r = run([QEMU_A64, exe_a64], timeout=300)
                check(r.returncode == 0 and "BIGINT_OPT_OK" in r.stdout, "bigint-opt: AArch64 QEMU differential", r.stdout + r.stderr)
        else:
            print("  [SKIP] qemu-aarch64-static not found")

    print(f"\nBIGINT_OPT SUMMARY: {PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
