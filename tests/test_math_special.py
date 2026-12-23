#!/usr/bin/env python3
"""Focused tests for GAP-10 std.math special functions:
lgamma, erf, erfc, ln1p, expm1, hypot (zero-libc F64).

The Sweat harness prints raw result bits for a compact, deterministic case
set: ordinary values checked against Python's math module (C libm, an
independent oracle) within per-function ulp budgets, bit-exact special
values (signed zeros, infinities, lgamma poles, branch-cut neighbours),
and NaN-producing inputs. The same binary source is built for x86-64
(native), AArch64 (QEMU) and Wasm (Node WASI) and the outputs must agree
bit-for-bit (NaN payloads normalised away). Kept small on purpose: the
exhaustive sweeps live in development validation, not in CI.

Usage: python3 tests/test_math_special.py [--compiler ./build/sweat-stage2]
"""
import argparse
import math
import os
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PASS = 0
FAIL = 0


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


def bits(v):
    return struct.unpack("<Q", struct.pack("<d", v))[0]


def frombits(b):
    return struct.unpack("<d", struct.pack("<Q", b & 0xFFFFFFFFFFFFFFFF))[0]


def ulp_key(v):
    b = struct.unpack("<q", struct.pack("<d", v))[0]
    return b if b >= 0 else -9223372036854775808 - b


def ulp_dist(got, expected):
    if got == expected:
        return 0
    return abs(ulp_key(got) - ulp_key(expected))


def run_cmd(args, timeout=120):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


def run_wasm(wasm_path):
    script = f"""
const fs = require('fs');
const {{ WASI }} = require('wasi');
const buf = fs.readFileSync({wasm_path!r});
if (!WebAssembly.validate(buf)) process.exit(2);
const wasi = new WASI({{ version: 'preview1' }});
const inst = new WebAssembly.Instance(new WebAssembly.Module(buf), wasi.getImportObject());
process.exit(wasi.start(inst));
"""
    return run_cmd(["node", "--no-warnings", "-e", script], timeout=60)


# --------------------------------------------------------------------------
# Case table.  kind: "bits" (exact expected bit pattern), "nan" (any NaN),
# "oracle" (Python math result, ulp budget applies).
# ULP_BUDGETS are comfortably above the measured maxima (erf 2, erfc 4,
# ln1p 3, expm1 2, hypot 1 ulp vs correctly rounded values) to absorb
# 1-ulp oracle differences, while still catching branch/cancellation bugs.
# lgamma near its zeros (x = 1, 2) is dominated by absolute error, so it
# uses a combined abs/rel tolerance instead of ulp.
# --------------------------------------------------------------------------
ULP_BUDGETS = {"erf": 8, "erfc": 8, "ln1p": 8, "expm1": 4, "hypot": 2}
ORACLE = {
    "lgamma": math.lgamma,
    "erf": math.erf,
    "erfc": math.erfc,
    "ln1p": math.log1p,
    "expm1": math.expm1,
    "hypot": math.hypot,
}
P0, N0 = 0x0000000000000000, 0x8000000000000000
ONE, NONE = 0x3FF0000000000000, 0xBFF0000000000000
TWO = 0x4000000000000000
INF, NINF = 0x7FF0000000000000, 0xFFF0000000000000
QNAN, SNAN = 0x7FF8000000000000, 0x7FF0000000005678
MIN_SUB = 0x0000000000000001
MAX_FIN = 0x7FEFFFFFFFFFFFFF


def build_cases():
    cases = []  # (fn, input_bits tuple, kind, expected)

    def add(fn, inbits, kind, expected=None):
        if isinstance(inbits, int):
            inbits = (inbits,)
        cases.append((fn, tuple(inbits), kind, expected))

    def oracle_vals(fn, values):
        for v in values:
            add(fn, bits(v), "oracle")

    def neighbours(fn, base, deltas=(-2, -1, 1, 2), oracle=True):
        for d in deltas:
            b = bits(base) + d
            if oracle:
                add(fn, b, "oracle")
            else:
                add(fn, b, "bits", INF)

    # --- lgamma: poles and exact zeros bit-exact; branch neighbours oracle
    for b in (P0, N0, NONE, 0xC000000000000000, INF, NINF):
        add("lgamma", b, "bits", INF)
    add("lgamma", ONE, "bits", 0)
    add("lgamma", TWO, "bits", 0)
    oracle_vals("lgamma", [
        5e-324, 1e-300, 1e-12, 0.001, 0.1, 0.25, 0.5, 0.75, 1.5, 2.5, 3.7,
        5.0, 10.0, 15.5, 16.0, 17.0, 100.0, 1e5,
        -1e-12, -0.1, -0.5, -0.9, -1.5, -2.5, -7.3, -20.25, -100.5,
        -1.0 + 1e-9, -1.0 - 1e-9, -2.0 + 1e-9, -5e-324,
    ])
    for base in (1.0, 2.0, 16.0):
        neighbours("lgamma", base)

    # --- erf / erfc
    for fn, zbits, infbits, ninfbits in (
        ("erf", None, ONE, NONE),
        ("erfc", ONE, P0, TWO),
    ):
        add(fn, INF, "bits", infbits)
        add(fn, NINF, "bits", ninfbits)
        if fn == "erf":
            add(fn, P0, "bits", P0)
            add(fn, N0, "bits", N0)
        else:
            add(fn, P0, "bits", ONE)
            add(fn, N0, "bits", ONE)
            add(fn, bits(30.0), "bits", P0)
        oracle_vals(fn, [
            5e-324, -5e-324, 1e-9, 0.1, 0.5, 0.75, 1.0, 1.5, 2.0, 2.5, 3.0,
            5.0, 8.0, 10.0, -0.25, -1.7, -3.5,
        ])
        for base in (0.75, 1.0, 2.0):
            neighbours(fn, base)
    oracle_vals("erfc", [20.0, 26.0])
    oracle_vals("erf", [20.0, 26.0])

    # --- ln1p: branch cut at -1
    add("ln1p", P0, "bits", P0)
    add("ln1p", N0, "bits", N0)
    add("ln1p", INF, "bits", INF)
    add("ln1p", NONE, "bits", NINF)
    add("ln1p", bits(-2.0), "bits", 0x7FF8000000000000)
    add("ln1p", NINF, "bits", 0x7FF8000000000000)
    oracle_vals("ln1p", [
        5e-324, -5e-324, 1e-12, -1e-12, 0.1, -0.1, 0.49, -0.49, 0.5, -0.5,
        0.75, -0.75, -0.999999, 1.0, 10.0, 1e16, 1e300,
    ])
    neighbours("ln1p", -0.5)
    neighbours("ln1p", 0.5)
    # Just below the branch point (bits+1 for a negative) is the canonical
    # NaN; just above (bits-1, bits-2) is ln(2^-53)-scale, oracle-checked.
    add("ln1p", bits(-1.0) + 1, "bits", 0x7FF8000000000000)
    add("ln1p", bits(-1.0) - 1, "oracle")
    add("ln1p", bits(-1.0) - 2, "oracle")

    # --- expm1: overflow/underflow thresholds
    add("expm1", P0, "bits", P0)
    add("expm1", N0, "bits", N0)
    add("expm1", INF, "bits", INF)
    add("expm1", NINF, "bits", NONE)
    oracle_vals("expm1", [
        5e-324, -5e-324, 1e-12, -1e-12, 0.001, -0.001, 0.5, -0.5, 1.0, -1.0,
        10.0, -10.0, -40.0, 100.0, 700.0, -700.0, -745.0, -746.0,
    ])
    thr = 0x40862E42FEFA39EF  # same overflow threshold exp() uses
    for d in (-2, -1, 0):
        add("expm1", thr + d, "oracle")
    for d in (1, 2):
        add("expm1", thr + d, "bits", INF)
    und = 0xC0874910D52D3052  # exp() underflow threshold bits, as float
    for d in (-1, 0, 1):
        add("expm1", und + d, "oracle")

    # --- hypot
    add("hypot", (INF, QNAN), "bits", INF)
    add("hypot", (QNAN, INF), "bits", INF)
    add("hypot", (P0, N0), "bits", P0)
    add("hypot", (MAX_FIN, MAX_FIN), "bits", INF)
    for x, y in [
        (3.0, 4.0), (-3.0, 4.0), (5.0, 12.0), (1e300, 1e300), (1e-300, 1e-300),
        (frombits(MIN_SUB), frombits(MIN_SUB)), (1.0, 1e-320), (0.0, -7.5),
        (1e308, 1e307), (2.5e-308, 2.5e-308),
    ]:
        add("hypot", (bits(x), bits(y)), "oracle")

    # --- NaN inputs: quiet NaN out (payload is target-defined, not asserted)
    for fn in ("lgamma", "erf", "erfc", "ln1p", "expm1"):
        add(fn, QNAN, "nan")
        add(fn, SNAN, "nan")
    add("hypot", (QNAN, bits(1.0)), "nan")
    add("hypot", (bits(1.0), SNAN), "nan")

    # Resolve oracle expectations (libm may raise on overflow: that is +inf).
    resolved = []
    for fn, inbits, kind, expected in cases:
        if kind == "oracle":
            xs = [frombits(b) for b in inbits]
            try:
                expected = ORACLE[fn](*xs) if fn == "hypot" else ORACLE[fn](xs[0])
            except OverflowError:
                expected = math.inf
            if isinstance(expected, float) and math.isinf(expected):
                kind, expected = "bits", bits(expected)
        resolved.append((fn, inbits, kind, expected))
    return resolved


def make_source(cases):
    lines = [
        "module math_special_main",
        "use std.math (lgamma, erf, erfc, ln1p, expm1, hypot)",
        "use std.io (println)",
        "use std.rt (f64_bits, f64_from_bits)",
        "fn main() io {",
    ]
    counters = {}
    for fn, inbits, _kind, _exp in cases:
        i = counters.get(fn, 0)
        counters[fn] = i + 1
        if fn == "hypot":
            expr = f"hypot(f64_from_bits(0x{inbits[0]:016x}u64), f64_from_bits(0x{inbits[1]:016x}u64))"
        else:
            expr = f"{fn}(f64_from_bits(0x{inbits[0]:016x}u64))"
        lines.append(
            f'  println("{fn}#{i}:" + String.from_u64(f64_bits({expr})))'
        )
    lines.append("}")
    return "\n".join(lines) + "\n"


def parse_output(text):
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        lab, val = line.split(":")
        fn, idx = lab.split("#")
        out[(fn, int(idx))] = int(val)
    return out


def validate(cases, got_by_fn_idx, label):
    counters = {}
    worst = {}
    problems = []

    def note(fn, score, detail):
        if score > worst.get(fn, (-1, ""))[0]:
            worst[fn] = (score, detail)

    for fn, inbits, kind, expected in cases:
        i = counters.get(fn, 0)
        counters[fn] = i + 1
        gb = got_by_fn_idx.get((fn, i))
        if gb is None:
            problems.append(f"{fn}#{i}: missing output")
            continue
        g = frombits(gb)
        xs = [frombits(b) for b in inbits]
        if kind == "nan":
            if not math.isnan(g):
                problems.append(f"{fn}#{i} in={xs!r}: expected NaN, got {g!r} (bits {gb:#018x})")
        elif kind == "bits":
            if gb != expected:
                problems.append(f"{fn}#{i} in={xs!r}: expected bits {expected:#018x}, got {gb:#018x} ({g!r})")
        elif fn == "lgamma":
            tol = 1e-12 * max(1.0, abs(expected))
            err = abs(g - expected)
            note(fn, err / tol, f"{fn}#{i} in={xs[0]!r} got={g!r} exp={expected!r} err={err:.3e}")
            if err > tol:
                problems.append(f"{fn}#{i} in={xs[0]!r}: got {g!r} expected {expected!r} (|err|={err:.3e} > {tol:.3e})")
        else:
            u = ulp_dist(g, expected)
            note(fn, u, f"{fn}#{i} in={xs!r} got={g!r} exp={expected!r}")
            if u > ULP_BUDGETS[fn]:
                problems.append(f"{fn}#{i} in={xs!r}: got {g!r} expected {expected!r} ({u} ulp > {ULP_BUDGETS[fn]})")
    check(not problems, f"{label}: {len(cases)} cases within tolerance ({label})",
          "; ".join(problems[:6]))
    for fn in sorted(worst):
        score, detail = worst[fn]
        unit = "err/tol" if fn == "lgamma" else "ulp"
        print(f"         worst {fn}: {score:.3g} {unit}  [{detail}]")


def outputs_agree(a, b):
    """Bit equality with NaN payloads normalised (target-defined)."""
    if set(a) != set(b):
        return False, "case label sets differ"
    for k in a:
        ga, gb = frombits(a[k]), frombits(b[k])
        if math.isnan(ga) and math.isnan(gb):
            continue
        if a[k] != b[k]:
            return False, f"{k}: {a[k]:#018x} vs {b[k]:#018x}"
    return True, ""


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

    with tempfile.TemporaryDirectory(prefix="sweat_math_special_") as td:
        src = os.path.join(td, "math_special.swt")
        with open(src, "w") as f:
            f.write(make_source(cases))

        def build_and_run(name, target, runner):
            out = os.path.join(td, name)
            cmd = [compiler, "build", src, "--no-cache", "--release", "-o", out, "--human"]
            if target:
                cmd += ["--target", target]
            b = run_cmd(cmd)
            if b.returncode != 0:
                check(False, f"{name}: build", (b.stderr + b.stdout)[-1500:])
                return None
            r = run_cmd(runner(out)) if runner else run_cmd([out])
            if r.returncode != 0:
                check(False, f"{name}: run", (r.stdout + r.stderr)[-1500:])
                return None
            return parse_output(r.stdout)

        native = build_and_run("math_special_x64", None, None)
        if native is None:
            print(f"\n{PASS} passed, {FAIL} failed")
            return 1
        validate(cases, native, "x86-64 native")

        for name, target, runner, tool, toolname in (
            ("math_special_a64", "aarch64-linux", lambda p: [qemu, p] if qemu else None, qemu, "qemu-aarch64"),
            ("math_special_wasm", "wasm32", lambda p: ["node", "--no-warnings", "-e", WASM_SCRIPT.replace("@PATH@", repr(p))] if node else None, node, "node"),
        ):
            if not tool:
                print(f"  [SKIP] {name}: {toolname} not found")
                continue
            got = build_and_run(name, target, runner)
            if got is None:
                continue
            ok, detail = outputs_agree(native, got)
            check(ok, f"{name}: output agrees with x86-64 native", detail)
            validate(cases, got, name)

    print(f"\n{PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


WASM_SCRIPT = """
const fs = require('fs');
const { WASI } = require('wasi');
const buf = fs.readFileSync(@PATH@);
if (!WebAssembly.validate(buf)) process.exit(2);
const wasi = new WASI({ version: 'preview1' });
const inst = new WebAssembly.Instance(new WebAssembly.Module(buf), wasi.getImportObject());
process.exit(wasi.start(inst));
"""


if __name__ == "__main__":
    sys.exit(main())
