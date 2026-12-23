#!/usr/bin/env python3
"""GAP-21: std.math.fmt_f64(x: F64, precision: U32) -> String.

Differential test against Python's format(value, ".<p>f"), which is
correctly rounded (round-half-even) from the exact binary64 value.

Policy under test (documented on fmt_f64 in std.math):
  * Fixed-point notation, '.' separator, no grouping/exponent.
  * Nearest, ties to even, from the exact binary value.
  * Signed zero (and negatives rounding to zero) keep the sign.
  * Nonfinite: "NaN" (sign ignored), "inf", "-inf" at any precision
    (the String.from_f64 convention; Python spells NaN "nan").
  * Precision saturates at 1074 (FMT_F64_MAX_PRECISION), the most
    fraction digits in the exact expansion of any binary64.

The same generated harness is built for x86-64 (native, --release
and --no-opt), AArch64 (qemu-aarch64) and Wasm (Node WASI); every
target's stdout must match the Python oracle line-for-line.

Usage: python3 tests/test_fixed_decimal.py [--compiler ./build/sweat-stage2]
"""
import argparse
import math
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PASS = 0
FAIL = 0
MAX_PRECISION = 1074


def check(cond, name, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail}")


def frombits(b):
    return struct.unpack("<d", struct.pack("<Q", b & 0xFFFFFFFFFFFFFFFF))[0]


def bits(v):
    return struct.unpack("<Q", struct.pack("<d", v))[0]


def expected(value, precision):
    """Python oracle with the documented Sweat nonfinite/saturation policy."""
    if math.isnan(value):
        return "NaN"
    if math.isinf(value):
        return "-inf" if value < 0 else "inf"
    return format(value, f".{min(precision, MAX_PRECISION)}f")


def build_cases():
    """(bits, precision) pairs covering ties, subnormals, extremes,
    random bit patterns, saturation and nonfinite inputs."""
    cases = []

    def add(value, *precs):
        b = bits(value)
        for p in precs:
            cases.append((b, p))

    def add_bits(b, *precs):
        for p in precs:
            cases.append((b, p))

    # Signed zeros and exact ties (ties-to-even is where naive
    # scaled-float implementations fail).
    add(0.0, 0, 1, 2, 6, 20, 324)
    add(-0.0, 0, 1, 2, 6, 20, 324, 1074, 9999)
    for v in (0.5, 1.5, 2.5, 3.5, 4.5, 5.5, -0.5, -1.5, -2.5, -3.5):
        add(v, 0)
    for v in (0.125, 0.375, 0.625, 0.875, -0.125, -0.375,
              0.0625, 0.1875, 0.0078125, 2.675, 1.005, 0.285):
        add(v, 1, 2, 3, 6)
    # Large exact ties and carries across the decimal point.
    add(float(2**50) + 0.25, 0, 1, 2)
    add(float(2**50) + 0.75, 0, 1, 2)
    add(999999999.9999995, 2, 6)
    add(0.9999995, 6)
    add(9.999999999999999e22, 0, 2)

    # Ordinary values needing the exact binary expansion (the stored
    # value is slightly below/above the decimal literal).
    for v in (0.1, 0.2, 0.3, 1.1, 1.0 / 3.0, 2.0 / 3.0, math.pi, math.e,
              123456789.123456789, 1e22, 1e23, 1e-5, 123.456, -987.654):
        add(v, 0, 1, 2, 6, 17, 20)

    # Subnormal / smallest-normal neighbourhood, every flavour of sign.
    special = [1, 2, 3, 4, 5, 10, 0x8000000000000, (1 << 52) - 1, 1 << 52,
               (1 << 52) + 1, 0x000FFFFFFFFFFFFF, 0x0010000000000000,
               0x0010000000000001, 0x7FEFFFFFFFFFFFFF, 0x7FEFFFFFFFFFFFFE]
    for b in special:
        add_bits(b, 0, 2, 20)
        add_bits(b | (1 << 63), 0, 2, 20)
    for b in (1, 2, (1 << 52) - 1, 1 << 52):
        add_bits(b, 323, 324, 325, 400, 1074)
        add_bits(b | (1 << 63), 324, 1074)
    add_bits(3, 1075, 2000, 4294967295)          # saturation, tiny
    add_bits(0x3FF0000000000000, 1075, 2000, 4294967295)  # saturation, 1.0
    add_bits(0x7FEFFFFFFFFFFFFF, 0, 2, 6, 1074, 2000)     # saturation, max

    # Powers of two across the whole exponent range (every 37th), and
    # the values just below/above a few of them.
    for ebits in range(0, 2047, 37):
        b = ebits << 52
        add_bits(b, 0, 2, 17)
        add_bits(b | (1 << 63), 2)
        add_bits(b | 0x0008000000000000, 6)  # 1.5 * 2^k style neighbour

    # Nonfinite at several precisions and payloads.
    for b in (0x7FF0000000000000, 0xFFF0000000000000,
              0x7FF8000000000000, 0xFFF8000000000000,
              0x7FF0000000000001, 0x7FFFFFFFFFFFFFFF):
        add_bits(b, 0, 2, 1074, 9999)

    # Deterministic random finite bit patterns.
    rng = random.Random(0x5EED21)
    prec_cycle = [0, 1, 2, 6, 17, 34]
    n = 0
    while n < 400:
        b = rng.getrandbits(64)
        v = frombits(b)
        if math.isnan(v) or math.isinf(v):
            continue
        cases.append((b, prec_cycle[n % len(prec_cycle)]))
        n += 1
    # Random patterns biased to small exponents with deep precision,
    # plus large exponents at deep precision (bounded output size).
    n = 0
    while n < 90:
        sign = rng.getrandbits(1) << 63
        exp = rng.randrange(0, 700)
        b = sign | (exp << 52) | rng.getrandbits(52)
        cases.append((b, (324, 400, 1074)[n % 3]))
        n += 1
    n = 0
    while n < 40:
        sign = rng.getrandbits(1) << 63
        exp = rng.randrange(1500, 2047)
        b = sign | (exp << 52) | rng.getrandbits(52)
        cases.append((b, (17, 100, 324)[n % 3]))
        n += 1
    return cases


def make_source(cases):
    lines = [
        "module fixed_decimal_main",
        "use std.io (println)",
        "use std.math (fmt_f64)",
        "use std.rt (f64_from_bits, heap_live_count)",
        "fn main() io {",
    ]
    for b, p in cases:
        lines.append(
            f"  println(fmt_f64(f64_from_bits(0x{b:016x}u64), {p}u32))"
        )
    lines.append("  assert heap_live_count() == 0u64")
    lines.append("}")
    return "\n".join(lines) + "\n"


def run_cmd(args, timeout=180):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


def run_wasm(wasm_path):
    script = f"""
const fs = require('fs');
const {{ WASI }} = require('wasi');
const buf = fs.readFileSync({wasm_path!r});
if (!WebAssembly.validate(buf)) process.exit(2);
const wasi = new WASI({{ version: 'preview1' }});
const mod = new WebAssembly.Module(buf);
const inst = new WebAssembly.Instance(mod, wasi.getImportObject());
process.exit(wasi.start(inst));
"""
    return run_cmd(["node", "--no-warnings", "-e", script], timeout=120)


def validate(cases, stdout, label):
    exp = [expected(frombits(b), p) for b, p in cases]
    got = stdout.splitlines()
    problems = []
    if len(got) != len(exp):
        problems.append(f"line count {len(got)} != {len(exp)}")
    for i, (g, e) in enumerate(zip(got, exp)):
        if g != e:
            b, p = cases[i]
            problems.append(
                f"case {i} bits=0x{b:016x} prec={p}: got {g[:80]!r} "
                f"expected {e[:80]!r} (len {len(g)} vs {len(e)})"
            )
            if len(problems) >= 6:
                break
    check(not problems, f"{label}: {len(cases)} differential cases match "
                        f"Python format oracle",
          "; ".join(problems))
    # Coverage summary (measured, printed for the report).
    finite = [frombits(b) for b, _ in cases
              if math.isfinite(frombits(b))]
    precs = [p for _, p in cases]
    print(f"         {label}: cases={len(cases)} "
          f"max|v|={max(abs(v) for v in finite):.3e} "
          f"min_positive={min(v for v in finite if v > 0):.3e} "
          f"prec_range={min(precs)}..{max(precs)} "
          f"saturated={sum(1 for p in precs if p > MAX_PRECISION)}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="./build/sweat-stage2")
    args = ap.parse_args()
    compiler = os.path.abspath(args.compiler)
    if not os.path.exists(compiler):
        print(f"compiler not found: {compiler}")
        return 1

    cases = build_cases()
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    node = shutil.which("node")

    with tempfile.TemporaryDirectory(prefix="sweat_fixed_decimal_") as td:
        src = os.path.join(td, "fixed_decimal.swt")
        with open(src, "w") as f:
            f.write(make_source(cases))

        def build_and_run(name, target, runner, opt="--release"):
            out = os.path.join(td, name)
            cmd = [compiler, "build", src, "--no-cache", "-j", "8", opt,
                   "--forbid-unsafe", "--deny-unused-must-use",
                   "-o", out, "--human"]
            if target:
                cmd += ["--target", target]
            b = run_cmd(cmd)
            if b.returncode != 0:
                check(False, f"{name}: build", (b.stderr + b.stdout)[-1500:])
                return None
            r = runner(out) if runner else run_cmd([out])
            if r.returncode != 0:
                check(False, f"{name}: run", (r.stdout + r.stderr)[-1500:])
                return None
            return r.stdout

        native = build_and_run("fixed_x64", None, None)
        if native is None:
            print(f"\n{PASS} passed, {FAIL} failed")
            return 1
        validate(cases, native, "x86-64 native --release")

        native_opt = build_and_run("fixed_x64_noopt", None, None, "--no-opt")
        if native_opt is not None:
            validate(cases, native_opt, "x86-64 native --no-opt")
            check(native_opt == native,
                  "x86-64 --no-opt output identical to --release")

        if qemu:
            got = build_and_run("fixed_a64", "aarch64-linux",
                                lambda p: run_cmd([qemu, p]))
            if got is not None:
                validate(cases, got, "aarch64-linux (qemu)")
                check(got == native, "aarch64 output identical to x86-64")
        else:
            print("  [SKIP] aarch64-linux: qemu-aarch64 not found")

        if node:
            got = build_and_run("fixed_wasm", "wasm32", run_wasm)
            if got is not None:
                validate(cases, got, "wasm32 (node WASI)")
                check(got == native, "wasm32 output identical to x86-64")
        else:
            print("  [SKIP] wasm32: node not found")

    print(f"\n{PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
