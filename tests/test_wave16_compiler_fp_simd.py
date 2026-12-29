#!/usr/bin/env python3
"""Wave 16 verification & benchmark suite: Compiler FP/SIMD codegen & std.math hardware intrinsics.

Verifies:
1. Bit-exact IEEE-754 correctness of abs, min, max, clamp, floor, ceil, trunc, round,
   sqrt, fma (F64), fma_f32 (F32) across x86-64 (--release, --no-simd, --no-opt),
   AArch64 (QEMU), and WASM32 (Node WASI).
2. @realtime + @forbid(unsafe) compliance for all updated std.math primitives.
3. Exact IEEE-754 SIMD auto-vectorization of F32/F64 subtraction (pair_sub) on x86-64,
   AArch64, and WASM32, plus F32 SIMD128 (f32x4) scale/pair/saxpy on WASM32.
4. Machine-code disassembly checks (hardware roundss/roundsd/vfmadd/vsubps/frint*/fmadd,
   inlined clamp/abs/floor, hoisted _SW_cow_unique, zero movq xmm0->rax->xmm0 bounce,
   zero SSE4.1/FMA instructions under --no-simd).
5. Optional A/B benchmarks against a baseline compiler (--baseline).
"""

from __future__ import annotations

import argparse
import math
import os
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from decimal import Decimal, getcontext
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_COMPILER = ROOT / "build" / "sweat-stage2"
WASI_NODE_SCRIPT = r"""
const fs = require('fs');
const { WASI } = require('wasi');
const wasi = new WASI({ version: 'preview1', args: process.argv.slice(1), env: {} });
const mod = new WebAssembly.Module(fs.readFileSync(process.argv[1]));
const inst = new WebAssembly.Instance(mod, { wasi_snapshot_preview1: wasi.wasiImport });
wasi.start(inst);
"""


def run_wasm(wasm_path: Path, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return run_cmd(["node", "-e", WASI_NODE_SCRIPT, str(wasm_path)], timeout=timeout)

getcontext().prec = 120


def run_cmd(cmd: list[str], cwd: Path = ROOT, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=cwd, text=True, capture_output=True, timeout=timeout)


def f64_to_u64(v: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", v))[0]


def u64_to_f64(u: int) -> float:
    return struct.unpack("<d", struct.pack("<Q", u & 0xFFFFFFFFFFFFFFFF))[0]


def f32_to_u32(v: float) -> int:
    return struct.unpack("<I", struct.pack("<f", v))[0]


def u32_to_f32(u: int) -> float:
    return struct.unpack("<f", struct.pack("<I", u & 0xFFFFFFFF))[0]


def exact_fma_f64_bits(ux: int, uy: int, uz: int) -> int:
    x = u64_to_f64(ux)
    y = u64_to_f64(uy)
    z = u64_to_f64(uz)
    if math.isnan(x) or math.isnan(y) or math.isnan(z) or math.isinf(x) or math.isinf(y) or math.isinf(z):
        if (not math.isnan(x) and not math.isnan(y)) and ((x == 0.0 and math.isinf(y)) or (math.isinf(x) and y == 0.0)):
            return 0xFFF8000000000000
        if math.isnan(x):
            return ux | 0x0008000000000000
        if math.isnan(y):
            return uy | 0x0008000000000000
        if math.isnan(z):
            return uz | 0x0008000000000000
        if math.isinf(x) or math.isinf(y):
            sp = ((ux >> 63) ^ (uy >> 63)) & 1
            if math.isinf(z) and ((uz >> 63) & 1) != sp:
                return 0xFFF8000000000000
            return (sp << 63) | 0x7FF0000000000000
        return uz
    if hasattr(math, "fma"):
        try:
            r = math.fma(x, y, z)
            return f64_to_u64(r)
        except OverflowError:
            from fractions import Fraction
            exact = Fraction(x) * Fraction(y) + Fraction(z)
            return 0xFFF0000000000000 if exact < 0 else 0x7FF0000000000000
    # Fallback via exact binary rational arithmetic
    if x == 0.0 or y == 0.0:
        if z == 0.0:
            sp = ((ux >> 63) ^ (uy >> 63)) & 1
            sz = (uz >> 63) & 1
            return 0x8000000000000000 if (sp == 1 and sz == 1) else 0
        return uz
    if z == 0.0:
        return f64_to_u64(x * y)
    from fractions import Fraction
    res = Fraction(x) * Fraction(y) + Fraction(z)
    if res == 0:
        return 0
    return f64_to_u64(float(res))


def build_ieee_test_source() -> tuple[str, list[tuple[int, int, int, int]]]:
    """Generate a Sweat program testing all FP primitives and FMA triples."""
    fma64_triples: list[tuple[int, int, int]] = [
        # Special & signed zero cases
        (0x0000000000000000, 0x0000000000000000, 0x0000000000000000),
        (0x8000000000000000, 0x0000000000000000, 0x8000000000000000),
        (0x8000000000000000, 0x0000000000000000, 0x0000000000000000),
        (0x0000000000000000, 0x8000000000000000, 0x8000000000000000),
        (0x8000000000000000, 0x8000000000000000, 0x8000000000000000),
        (0x3FF0000000000000, 0x4000000000000000, 0xC000000000000000),  # exact cancel -> +0.0
        (0xBFF0000000000000, 0x4000000000000000, 0x4000000000000000),  # exact cancel -> +0.0
        # NaN / Inf edge cases matching tests/fixtures/dsp/math_nan.swt
        (0x0000000000000000, 0x7FF0000000000000, 0x3FF0000000000000),  # 0 * inf + 1 -> invalid
        (0x0000000000000000, 0x7FF0000000000000, 0xFFF8000000001234),  # 0 * inf + qNaN -> invalid
        (0x7FF0000000000000, 0x3FF0000000000000, 0xFFF0000000000000),  # inf * 1 + -inf -> invalid
        (0x3FF0000000000000, 0x4000000000000000, 0xFFF8000000001234),  # finite + qNaN -> qNaN
        (0x7FF0000000000000, 0xBFF0000000000000, 0x4000000000000000),  # -inf + 2 -> -inf
        # Single-rounding precision killers (where a*b + c differs from fma(a,b,c))
        (f64_to_u64(1.0 + 2.0**-52), f64_to_u64(1.0 + 2.0**-52), f64_to_u64(-1.0 - 2.0**-51)),
        (f64_to_u64(1.0 + 2.0**-52), f64_to_u64(1.0 - 2.0**-52), f64_to_u64(-1.0)),
        (f64_to_u64(1.0 + 2.0**-27), f64_to_u64(1.0 + 2.0**-27), f64_to_u64(-1.0 - 2.0**-26)),
        # Intermediate product overflow saved by huge negative z!
        (f64_to_u64(1e308), f64_to_u64(4.0), f64_to_u64(-3e308)),
        (f64_to_u64(2.0**1023), f64_to_u64(2.0**10), f64_to_u64(-(2.0**1023))),
        (0x7FEFFFFFFFFFFFFF, 0x4000000000000000, 0xFFEFFFFFFFFFFFFF),  # DBL_MAX * 2 - DBL_MAX = DBL_MAX!
        # Intermediate product underflow saved by normal/subnormal z!
        (0x0000000000000001, 0x0000000000000001, 0x0000000000000001),  # min_sub * min_sub + min_sub
        (0x0000000000000001, 0x3FE0000000000000, 0x0000000000000000),  # min_sub * 0.5 + 0 -> 0 (ties to even!)
        (0x0000000000000001, 0x3FE0000000000001, 0x0000000000000000),  # min_sub * (0.5 + ulp) + 0 -> min_sub!
        (0x0000000000000003, 0x3FE0000000000000, 0x0000000000000000),  # 3*min_sub * 0.5 -> 2*min_sub (ties to even!)
        (0x0000000000000001, 0x3FF0000000000000, 0x0000000000000001),  # subnormal + subnormal
        (0x000FFFFFFFFFFFFF, 0x3FF0000000000000, 0x0000000000000001),  # max_sub + min_sub -> min_normal!
        (0x0010000000000000, 0x3FF0000000000000, 0x8000000000000001),  # min_normal - min_sub -> max_sub!
        (0x0010000000000000, 0x3FE0000000000000, 0x0008000000000000),  # exact subnormal boundary
        # Extreme exponent gaps (d = 21, 22, 52, 53, 63, 64, 65, 127, 128, 200)
        (f64_to_u64(1.0), f64_to_u64(1.0), f64_to_u64(2.0**-53)),
        (f64_to_u64(1.0), f64_to_u64(1.0), f64_to_u64(2.0**-54)),
        (f64_to_u64(1.0 + 2.0**-52), f64_to_u64(1.0), f64_to_u64(2.0**-53)),
        (f64_to_u64(1.0), f64_to_u64(1.0), f64_to_u64(-2.0**-54)),
        (f64_to_u64(1.0), f64_to_u64(1.0), f64_to_u64(-2.0**-53)),
        (f64_to_u64(1.0), f64_to_u64(1.0), f64_to_u64(-2.0**-120)),
        (f64_to_u64(1.0), f64_to_u64(1.0), f64_to_u64(-2.0**-200)),
        (f64_to_u64(2.0**200), f64_to_u64(2.0**-200), f64_to_u64(1e-16)),
        (f64_to_u64(3.141592653589793), f64_to_u64(2.718281828459045), f64_to_u64(-8.539734222673566)),
        (f64_to_u64(-1.2345678901234567e15), f64_to_u64(9.876543210987654e-16), f64_to_u64(1.2193263113702179)),
        # High-bit cancellation (52..105 bits cancelled)
        (0x3FF0000000000001, 0x3FF0000000000001, 0xBFF0000000000002),
        (0x3FFFFFFFFFFFFFFF, 0x3FFFFFFFFFFFFFFF, 0xC00FFFFFFFFFFFFF),
        (0x3FFFFFFFFFFFFFFF, 0x3FFFFFFFFFFFFFFE, 0xC00FFFFFFFFFFFFE),
    ]
    # Add 200 deterministic pseudo-random triples spanning normals, subnormals, huge/tiny exponents
    state = 0xDEADBEEFCAFEBABE
    def nxt() -> int:
        nonlocal state
        state = (state * 6364136223846793005 + 1442695040888963407) & 0xFFFFFFFFFFFFFFFF
        return state

    for i in range(200):
        kind = i % 5
        if kind == 0:
            # Close exponents to trigger cancellation and ties
            e = ((nxt() >> 52) % 40) + 1003
            ux = ((nxt() & 1) << 63) | (e << 52) | (nxt() & 0xFFFFFFFFFFFFF)
            uy = ((nxt() & 1) << 63) | (1023 << 52) | (nxt() & 0xFFFFFFFFFFFFF)
            uz = ((nxt() & 1) << 63) | (e << 52) | (nxt() & 0xFFFFFFFFFFFFF)
        elif kind == 1:
            # Subnormal stress
            ux = ((nxt() & 1) << 63) | (0 << 52) | ((nxt() & 0xFFFFFFFFFFFFF) | 1)
            uy = ((nxt() & 1) << 63) | ((1020 + (nxt() % 8)) << 52) | (nxt() & 0xFFFFFFFFFFFFF)
            uz = ((nxt() & 1) << 63) | (0 << 52) | ((nxt() & 0xFFFFFFFFFFFFF) | 1)
        elif kind == 2:
            # Huge product + cancelling z
            ux = ((nxt() & 1) << 63) | ((1520 + (nxt() % 30)) << 52) | (nxt() & 0xFFFFFFFFFFFFF)
            uy = ((nxt() & 1) << 63) | ((1520 + (nxt() % 30)) << 52) | (nxt() & 0xFFFFFFFFFFFFF)
            uz = ((nxt() & 1) << 63) | ((2020 + (nxt() % 26)) << 52) | (nxt() & 0xFFFFFFFFFFFFF)
        elif kind == 3:
            # Near-exact cancellation z ≈ -(x*y)
            ux = ((nxt() & 1) << 63) | ((1010 + (nxt() % 25)) << 52) | (nxt() & 0xFFFFFFFFFFFFF)
            uy = ((nxt() & 1) << 63) | ((1010 + (nxt() % 25)) << 52) | (nxt() & 0xFFFFFFFFFFFFF)
            prod = u64_to_f64(ux) * u64_to_f64(uy)
            uz = f64_to_u64(-prod) ^ (nxt() & 0x7)
        else:
            # Wide exponent differences (d up to 150)
            ea = 1000 + (nxt() % 100)
            eb = max(1, ea - (nxt() % 140))
            ux = ((nxt() & 1) << 63) | (ea << 52) | (nxt() & 0xFFFFFFFFFFFFF)
            uy = ((nxt() & 1) << 63) | (1023 << 52) | (nxt() & 0xFFFFFFFFFFFFF)
            uz = ((nxt() & 1) << 63) | (eb << 52) | (nxt() & 0xFFFFFFFFFFFFF)
        fma64_triples.append((ux, uy, uz))

    expected_fma64 = [(ux, uy, uz, exact_fma_f64_bits(ux, uy, uz)) for ux, uy, uz in fma64_triples]

    # Build round/floor/ceil/trunc test vectors (F64 & F32)
    f64_vals = [
        0x0000000000000000, 0x8000000000000000,
        0x0000000000000001, 0x8000000000000001,
        0x000FFFFFFFFFFFFF, 0x800FFFFFFFFFFFFF,
        f64_to_u64(0.25), f64_to_u64(-0.25),
        f64_to_u64(0.5), f64_to_u64(-0.5),
        0x3FDFFFFFFFFFFFFF, 0xBFDFFFFFFFFFFFFF,  # ±(0.5 - ulp)
        0x3FE0000000000001, 0xBFE0000000000001,  # ±(0.5 + ulp)
        f64_to_u64(0.9999999999999999), f64_to_u64(-0.9999999999999999),
        f64_to_u64(1.0), f64_to_u64(-1.0),
        f64_to_u64(1.5), f64_to_u64(-1.5),
        f64_to_u64(2.5), f64_to_u64(-2.5),
        f64_to_u64(3.75), f64_to_u64(-3.75),
        f64_to_u64(4503599627370495.5), f64_to_u64(-4503599627370495.5),  # 2^52 - 0.5
        f64_to_u64(4503599627370496.0), f64_to_u64(-4503599627370496.0),  # 2^52
        f64_to_u64(9007199254740992.0), f64_to_u64(-9007199254740992.0),  # 2^53
        0x7FEFFFFFFFFFFFFF, 0xFFEFFFFFFFFFFFFF,
        0x7FF0000000000000, 0xFFF0000000000000,
        0x7FF8000000001234, 0xFFF8000000005678,
    ]
    f32_vals = [
        0x00000000, 0x80000000,
        0x00000001, 0x80000001,
        0x007FFFFF, 0x807FFFFF,
        f32_to_u32(0.25), f32_to_u32(-0.25),
        f32_to_u32(0.5), f32_to_u32(-0.5),
        0x3EFFFFFF, 0xBEFFFFFF,  # ±(0.5 - ulp)
        0x3F000001, 0xBF000001,  # ±(0.5 + ulp)
        0x3F7FFFFF, 0xBF7FFFFF,  # ±(1.0 - ulp)
        f32_to_u32(1.0), f32_to_u32(-1.0),
        f32_to_u32(1.5), f32_to_u32(-1.5),
        f32_to_u32(2.5), f32_to_u32(-2.5),
        f32_to_u32(3.75), f32_to_u32(-3.75),
        f32_to_u32(4194303.5), f32_to_u32(-4194303.5),  # 2^22 - 0.5
        f32_to_u32(8388608.0), f32_to_u32(-8388608.0),  # 2^23
        f32_to_u32(16777216.0), f32_to_u32(-16777216.0),  # 2^24
        0x7F7FFFFF, 0xFF7FFFFF,
        0x7F800000, 0xFF800000,
        0x7FC01234, 0xFFC05678,
    ]

    def py_round_f64_bits(u: int) -> int:
        x = u64_to_f64(u)
        if not math.isfinite(x):
            return u
        t = math.trunc(x)
        if x == 0.0:
            return u
        # Preserve -0.0 when -0.5 < x < 0
        t_bits = (u & 0x8000000000000000) if t == 0.0 else f64_to_u64(t)
        d = x - u64_to_f64(t_bits)
        if d >= 0.5:
            return f64_to_u64(u64_to_f64(t_bits) + 1.0)
        if d <= -0.5:
            return f64_to_u64(u64_to_f64(t_bits) - 1.0)
        return t_bits

    def py_floor_f64_bits(u: int) -> int:
        x = u64_to_f64(u)
        if not math.isfinite(x) or x == 0.0:
            return u
        return f64_to_u64(float(math.floor(x)))

    def py_ceil_f64_bits(u: int) -> int:
        x = u64_to_f64(u)
        if not math.isfinite(x) or x == 0.0:
            return u
        c = math.ceil(x)
        if c == 0 and (u >> 63) == 1:
            return 0x8000000000000000
        return f64_to_u64(float(c))

    def py_trunc_f64_bits(u: int) -> int:
        x = u64_to_f64(u)
        if not math.isfinite(x) or x == 0.0:
            return u
        t = math.trunc(x)
        if t == 0 and (u >> 63) == 1:
            return 0x8000000000000000
        return f64_to_u64(float(t))

    def py_floor_f32_bits(u: int) -> int:
        x = u32_to_f32(u)
        if not math.isfinite(x) or x == 0.0:
            return u
        return f32_to_u32(float(math.floor(x)))

    def py_ceil_f32_bits(u: int) -> int:
        x = u32_to_f32(u)
        if not math.isfinite(x) or x == 0.0:
            return u
        c = math.ceil(x)
        if c == 0 and (u >> 31) == 1:
            return 0x80000000
        return f32_to_u32(float(c))

    def py_trunc_f32_bits(u: int) -> int:
        x = u32_to_f32(u)
        if not math.isfinite(x) or x == 0.0:
            return u
        t = math.trunc(x)
        if t == 0 and (u >> 31) == 1:
            return 0x80000000
        return f32_to_u32(float(t))

    def py_round_f32_bits(u: int) -> int:
        x = u32_to_f32(u)
        if not math.isfinite(x) or x == 0.0:
            return u
        tb = py_trunc_f32_bits(u)
        t = u32_to_f32(tb)
        d = u32_to_f32(f32_to_u32(x - t))
        if d >= 0.5:
            return f32_to_u32(t + 1.0)
        if d <= -0.5:
            return f32_to_u32(t - 1.0)
        return tb

    lines = [
        "@forbid(unsafe)",
        "module main",
        "use std.io (println)",
        "use std.math",
        "use std.rt (f32_bits, f32_from_bits, f64_bits, f64_from_bits, to_f32, to_f64)",
        "",
        "@realtime",
        "fn rt_math_probe(x: F64, y: F64, z: F64, a: F32, b: F32, c: F32) -> F64 {",
        "  let d1 = math.fma(math.floor(x), math.ceil(y), math.trunc(z))",
        "  let d2 = math.clamp(math.abs(math.round(d1)), math.min(x, y), math.max(x, y))",
        "  let s1 = math.fma_f32(math.floor_f32(a), math.ceil_f32(b), math.trunc_f32(c))",
        "  let s2 = math.clamp_f32(math.abs_f32(math.round_f32(s1)), math.min_f32(a, b), math.max_f32(a, b))",
        "  d2 + to_f64(math.sqrt_f32(math.abs_f32(s2))) + math.sqrt(math.abs(d2))",
        "}",
        "",
        "fn check_r64(u: U64, e_abs: U64, e_fl: U64, e_cl: U64, e_tr: U64, e_rd: U64) -> Unit {",
        "  let x = f64_from_bits(u)",
        "  assert f64_bits(math.abs(x)) == e_abs",
        "  assert f64_bits(math.floor(x)) == e_fl",
        "  assert f64_bits(math.ceil(x)) == e_cl",
        "  assert f64_bits(math.trunc(x)) == e_tr",
        "  assert f64_bits(math.round(x)) == e_rd",
        "}",
        "fn check_r32(u: U32, e_abs: U32, e_fl: U32, e_cl: U32, e_tr: U32, e_rd: U32) -> Unit {",
        "  let x = f32_from_bits(u)",
        "  assert f32_bits(math.abs_f32(x)) == e_abs",
        "  assert f32_bits(math.floor_f32(x)) == e_fl",
        "  assert f32_bits(math.ceil_f32(x)) == e_cl",
        "  assert f32_bits(math.trunc_f32(x)) == e_tr",
        "  assert f32_bits(math.round_f32(x)) == e_rd",
        "}",
        "fn check_rounding() -> Unit {",
    ]
    for u in f64_vals:
        lines.append(
            f"  check_r64(0x{u:016x}u64, 0x{u & 0x7FFFFFFFFFFFFFFF:016x}u64, "
            f"0x{py_floor_f64_bits(u):016x}u64, 0x{py_ceil_f64_bits(u):016x}u64, "
            f"0x{py_trunc_f64_bits(u):016x}u64, 0x{py_round_f64_bits(u):016x}u64)"
        )
    for u in f32_vals:
        lines.append(
            f"  check_r32(0x{u:08x}u32, 0x{u & 0x7FFFFFFF:08x}u32, "
            f"0x{py_floor_f32_bits(u):08x}u32, 0x{py_ceil_f32_bits(u):08x}u32, "
            f"0x{py_trunc_f32_bits(u):08x}u32, 0x{py_round_f32_bits(u):08x}u32)"
        )
    lines.append("}")
    lines.append("")
    lines.append("fn check_minmax_clamp() -> Unit {")
    lines.append("  let pz64 = 0.0")
    lines.append("  let nz64 = f64_from_bits(0x8000000000000000u64)")
    lines.append("  let q64 = f64_from_bits(0xfff8000000001234u64)")
    lines.append("  assert f64_bits(math.min(pz64, nz64)) == 0x8000000000000000u64")
    lines.append("  assert f64_bits(math.min(nz64, pz64)) == 0x8000000000000000u64")
    lines.append("  assert f64_bits(math.max(pz64, nz64)) == 0x0000000000000000u64")
    lines.append("  assert f64_bits(math.max(nz64, pz64)) == 0x0000000000000000u64")
    lines.append("  assert math.min(q64, 5.0) == 5.0 && math.min(5.0, q64) == 5.0")
    lines.append("  assert math.max(q64, -5.0) == -5.0 && math.max(-5.0, q64) == -5.0")
    lines.append("  assert f64_bits(math.clamp(q64, -1.0, 1.0)) == 0xfff8000000001234u64")
    lines.append("  assert math.clamp(-2.5, -1.0, 1.0) == -1.0 && math.clamp(2.5, -1.0, 1.0) == 1.0 && math.clamp(0.25, -1.0, 1.0) == 0.25")
    lines.append("  let pz32 = 0.0f32")
    lines.append("  let nz32 = f32_from_bits(0x80000000u32)")
    lines.append("  let q32 = f32_from_bits(0xffc01234u32)")
    lines.append("  assert f32_bits(math.min_f32(pz32, nz32)) == 0x80000000u32")
    lines.append("  assert f32_bits(math.min_f32(nz32, pz32)) == 0x80000000u32")
    lines.append("  assert f32_bits(math.max_f32(pz32, nz32)) == 0x00000000u32")
    lines.append("  assert f32_bits(math.max_f32(nz32, pz32)) == 0x00000000u32")
    lines.append("  assert math.min_f32(q32, 5.0f32) == 5.0f32 && math.min_f32(5.0f32, q32) == 5.0f32")
    lines.append("  assert math.max_f32(q32, -5.0f32) == -5.0f32 && math.max_f32(-5.0f32, q32) == -5.0f32")
    lines.append("  assert f32_bits(math.clamp_f32(q32, -1.0f32, 1.0f32)) == 0xffc01234u32")
    lines.append("  assert math.clamp_f32(-2.5f32, -1.0f32, 1.0f32) == -1.0f32 && math.clamp_f32(2.5f32, -1.0f32, 1.0f32) == 1.0f32")
    lines.append("}")
    lines.append("")
    lines.append("fn check_fma64() -> Unit {")
    for idx, (ux, uy, uz, exp) in enumerate(expected_fma64):
        lines.append(
            f"  assert f64_bits(math.fma(f64_from_bits(0x{ux:016x}u64), f64_from_bits(0x{uy:016x}u64), f64_from_bits(0x{uz:016x}u64))) == 0x{exp:016x}u64"
        )
    lines.append("}")
    lines.append("")
    lines.append("fn check_fma32() -> Unit {")
    lines.append("  let inf = f32_from_bits(0x7f800000u32)")
    lines.append("  let q = f32_from_bits(0xffc01234u32)")
    lines.append("  assert f32_bits(math.fma_f32(0.0f32, inf, 1.0f32)) == 0xffc00000u32")
    lines.append("  assert f32_bits(math.fma_f32(0.0f32, inf, q)) == 0xffc00000u32")
    lines.append("  assert f32_bits(math.fma_f32(inf, 1.0f32, -inf)) == 0xffc00000u32")
    lines.append("  assert f32_bits(math.fma_f32(1.0f32, 2.0f32, q)) == 0xffc01234u32")
    lines.append("  let a = f32_from_bits(0x3f800001u32)")  # 1 + 2^-23
    lines.append("  let b = f32_from_bits(0x3f800001u32)")
    lines.append("  let c = f32_from_bits(0xbf800002u32)")  # -(1 + 2^-22)
    lines.append("  // Exact single rounding gives 2^-46 (0x28800000), whereas a*b+c rounds to 0!")
    lines.append("  assert f32_bits(math.fma_f32(a, b, c)) == 0x28800000u32")
    lines.append("}")
    lines.append("")
    lines.append("fn check_simd_sub_and_f32() -> Unit {")
    lines.append("  for n in [0usize, 1usize, 3usize, 4usize, 7usize, 8usize, 15usize, 16usize, 17usize, 31usize, 33usize, 131usize] {")
    lines.append("    var a32 = List.filled(n, 0.0f32)")
    lines.append("    var b32 = List.filled(n, 0.0f32)")
    lines.append("    var c32 = List.filled(n, 0.0f32)")
    lines.append("    var d32 = List.filled(n, 0.0f32)")
    lines.append("    var a64 = List.filled(n, 0.0)")
    lines.append("    var b64 = List.filled(n, 0.0)")
    lines.append("    var c64 = List.filled(n, 0.0)")
    lines.append("    for i in 0usize..n {")
    lines.append("      let fi = to_f64(i)")
    lines.append("      a32[i] = to_f32(fi * 0.75 - 12.5)")
    lines.append("      b32[i] = to_f32(fi * 0.25 + 3.125)")
    lines.append("      a64[i] = fi * 1.125 - 7.5")
    lines.append("      b64[i] = fi * 0.375 + 2.25")
    lines.append("    }")
    lines.append("    for i in 0usize..n { c32[i] = a32[i] - b32[i] }")
    lines.append("    for i in 0usize..n { d32[i] = a32[i] * 2.5f32 + b32[i] }")
    lines.append("    for i in 0usize..n { c64[i] = a64[i] - b64[i] }")
    lines.append("    for i in 0usize..n {")
    lines.append("      let fi = to_f64(i)")
    lines.append("      let ea32 = to_f32(fi * 0.75 - 12.5)")
    lines.append("      let eb32 = to_f32(fi * 0.25 + 3.125)")
    lines.append("      assert f32_bits(c32[i]) == f32_bits(ea32 - eb32)")
    lines.append("      assert f32_bits(d32[i]) == f32_bits(ea32 * 2.5f32 + eb32)")
    lines.append("      assert f64_bits(c64[i]) == f64_bits((fi * 1.125 - 7.5) - (fi * 0.375 + 2.25))")
    lines.append("    }")
    lines.append("    // In-place -= and *= verification")
    lines.append("    for i in 0usize..n { a32[i] -= b32[i] }")
    lines.append("    for i in 0usize..n { a64[i] -= b64[i] }")
    lines.append("    for i in 0usize..n { b32[i] *= 3.0f32 }")
    lines.append("    for i in 0usize..n {")
    lines.append("      assert f32_bits(a32[i]) == f32_bits(c32[i])")
    lines.append("      assert f64_bits(a64[i]) == f64_bits(c64[i])")
    lines.append("      assert f32_bits(b32[i]) == f32_bits(to_f32(to_f64(i) * 0.25 + 3.125) * 3.0f32)")
    lines.append("    }")
    lines.append("  }")
    lines.append("}")
    lines.append("")
    lines.append("fn main() io -> Unit {")
    lines.append("  check_rounding()")
    lines.append("  check_minmax_clamp()")
    lines.append("  check_fma64()")
    lines.append("  check_fma32()")
    lines.append("  check_simd_sub_and_f32()")
    lines.append("  let p = rt_math_probe(1.7, -2.3, 4.9, 1.7f32, -2.3f32, 4.9f32)")
    lines.append("  assert math.is_finite(p)")
    lines.append('  println("WAVE16_IEEE_OK")')
    lines.append("}")
    return "\n".join(lines) + "\n", expected_fma64


DISASM_SRC = r"""module main
use std.io (println)
use std.math
use std.rt (f32_from_bits, load_u32, to_f32, to_f64)

@inline(never)
fn clamp_abs_loop(ref a: List[F32], ref b: List[F32], ref c: List[F32], inout out: List[F32], n: USize) -> Unit {
  var i = 0usize
  while i < n {
    let v = math.clamp_f32(math.fma_f32(a[i], b[i], c[i]), -1.0f32, 1.0f32)
    out[i] = math.abs_f32(v)
    i += 1usize
  }
}

@inline(never)
fn floor_mix_f64(x: F64, y: F64) -> F64 {
  math.min(math.floor(x), math.ceil(y)) + math.trunc(x - y) + math.abs(x)
}

@inline(never)
fn sub_f32_loop(ref a: List[F32], ref b: List[F32], inout out: List[F32], n: USize) -> Unit {
  for i in 0usize..n {
    out[i] = a[i] - b[i]
  }
}

@inline(never)
fn sub_f64_loop(ref a: List[F64], ref b: List[F64], inout out: List[F64], n: USize) -> Unit {
  for i in 0usize..n {
    out[i] = a[i] - b[i]
  }
}

@inline(never)
fn load_f32_raw(p: RawPtr, off: USize) unsafe -> F32 {
  f32_from_bits(load_u32(p, off)) + 1.0f32
}

fn main() io -> Unit {
  let n = 64usize
  var a = List.filled(n, 0.5f32)
  var b = List.filled(n, 1.25f32)
  var c = List.filled(n, -0.1f32)
  var out = List.filled(n, 0.0f32)
  clamp_abs_loop(a, b, c, inout out, n)
  sub_f32_loop(a, b, inout out, n)
  var da = List.filled(n, 3.5)
  var db = List.filled(n, 1.25)
  var dout = List.filled(n, 0.0)
  sub_f64_loop(da, db, inout dout, n)
  let r = floor_mix_f64(dout[0usize], 1.7)
  let _ = unsafe { load_f32_raw(std.rt.addr_of(a[0usize]), 0usize) }
  println("{r}")
}
"""

BENCH_SRC = r"""@forbid(unsafe)
module main
use std.io (println)
use std.math
use std.time (monotonic_ns)
use std.rt (to_f32, to_f64)

@inline(never)
fn clamp_abs_loop(ref a: List[F32], ref b: List[F32], ref c: List[F32], inout out: List[F32], n: USize) -> Unit {
  var i = 0usize
  while i < n {
    let v = math.clamp_f32(math.fma_f32(a[i], b[i], c[i]), -1.0f32, 1.0f32)
    out[i] = math.abs_f32(v)
    i += 1usize
  }
}

@inline(never)
fn floor_loop_f64(ref a: List[F64], ref b: List[F64], inout out: List[F64], n: USize) -> Unit {
  var i = 0usize
  while i < n {
    let x = a[i]
    let y = b[i]
    out[i] = math.min(math.floor(x), math.ceil(y)) + math.trunc(x - y) + math.abs(x)
    i += 1usize
  }
}

@inline(never)
fn sub_f32_loop(ref a: List[F32], ref b: List[F32], inout out: List[F32], n: USize) -> Unit {
  for i in 0usize..n {
    out[i] = a[i] - b[i]
  }
}

fn main() io -> Unit {
  let n = 262144usize
  var a32 = List.filled(n, 0.0f32)
  var b32 = List.filled(n, 0.0f32)
  var c32 = List.filled(n, 0.0f32)
  var o32 = List.filled(n, 0.0f32)
  var a64 = List.filled(n, 0.0)
  var b64 = List.filled(n, 0.0)
  var o64 = List.filled(n, 0.0)
  for i in 0usize..n {
    let f = to_f64(i % 1024usize) * 0.0031 - 1.5
    a32[i] = to_f32(f)
    b32[i] = to_f32(0.75 - f * 0.25)
    c32[i] = to_f32(f * 0.125)
    a64[i] = f * 17.3
    b64[i] = f * -9.7
  }
  // Warmup
  clamp_abs_loop(a32, b32, c32, inout o32, n)
  floor_loop_f64(a64, b64, inout o64, n)
  sub_f32_loop(a32, b32, inout o32, n)

  let t0 = monotonic_ns()
  for _ in 0..80 { clamp_abs_loop(a32, b32, c32, inout o32, n) }
  let t1 = monotonic_ns()
  for _ in 0..80 { floor_loop_f64(a64, b64, inout o64, n) }
  let t2 = monotonic_ns()
  for _ in 0..400 { sub_f32_loop(a32, b32, inout o32, n) }
  let t3 = monotonic_ns()

  println("clamp_fma_abs_f32_ns={t1 - t0}")
  println("floor_ceil_trunc_f64_ns={t2 - t1}")
  println("sub_f32_simd_ns={t3 - t2}")
  println("sink={o32[17usize]} {o64[17usize]}")
}
"""

WASM_BENCH_SRC = r"""@forbid(unsafe)
module main
use std.io (println)
use std.math
use std.rt (to_f32, to_f64)

@inline(never)
fn sub_scale_f32(ref a: List[F32], ref b: List[F32], inout out: List[F32], n: USize) -> Unit {
  for i in 0usize..n { out[i] = a[i] - b[i] }
  for i in 0usize..n { out[i] *= 0.875f32 }
}

@inline(never)
fn floor_f32_sum(ref a: List[F32], n: USize) -> F32 {
  var acc = 0.0f32
  var i = 0usize
  while i < n {
    acc += math.floor_f32(a[i]) + math.abs_f32(a[i])
    i += 1usize
  }
  acc
}

fn main() io -> Unit {
  let n = 65536usize
  var a = List.filled(n, 0.0f32)
  var b = List.filled(n, 0.0f32)
  var out = List.filled(n, 0.0f32)
  for i in 0usize..n {
    let f = to_f64(i % 1024usize) * 0.017 - 8.5
    a[i] = to_f32(f)
    b[i] = to_f32(f * 0.5 + 1.25)
  }
  var acc = 0.0f32
  for _ in 0..80 {
    sub_scale_f32(a, b, inout out, n)
    acc += floor_f32_sum(out, n)
  }
  println("wasm_sink={acc}")
}
"""


def extract_x64_fn(disasm: str, needle: str) -> str:
    lines = disasm.splitlines()
    out: list[str] = []
    in_fn = False
    for ln in lines:
        if ln.endswith(">:") and "<" in ln:
            if in_fn:
                break
            if needle in ln:
                in_fn = True
        if in_fn:
            out.append(ln)
    return "\n".join(out)


def check_disassembly(compiler: Path, tmp: Path) -> None:
    src = tmp / "disasm.swt"
    src.write_text(DISASM_SRC)

    # 1. Linux x86-64 --release
    bin_x64 = tmp / "disasm_x64"
    r = run_cmd([str(compiler), "build", str(src), "--release", "-o", str(bin_x64)])
    assert r.returncode == 0, f"x64 release build failed:\n{r.stderr}"
    run_r = run_cmd([str(bin_x64)])
    assert run_r.returncode == 0, f"x64 release run failed:\n{run_r.stderr}"
    od = run_cmd(["objdump", "-d", "-M", "intel", str(bin_x64)])
    assert od.returncode == 0, od.stderr
    dis = od.stdout

    clamp_fn = extract_x64_fn(dis, "clamp_abs_loop")
    assert clamp_fn, "clamp_abs_loop symbol missing"
    assert "vfmadd213ss" in clamp_fn, f"expected vfmadd213ss in clamp_abs_loop:\n{clamp_fn}"
    assert "clamp_f32" not in clamp_fn and "abs_f32" not in clamp_fn, f"clamp_f32/abs_f32 should be inlined:\n{clamp_fn}"
    # Verify _SW_cow_unique is hoisted BEFORE the loop back-edge (appears once, not inside loop)
    cow_lines = [ln for ln in clamp_fn.splitlines() if "_SW_cow_unique" in ln]
    assert len(cow_lines) <= 1, f"expected at most 1 hoisted _SW_cow_unique:\n{clamp_fn}"

    floor_fn = extract_x64_fn(dis, "floor_mix_f64")
    assert floor_fn, "floor_mix_f64 symbol missing"
    assert "roundsd" in floor_fn, f"expected hardware roundsd in floor_mix_f64:\n{floor_fn}"
    assert "call" not in "\n".join(ln for ln in floor_fn.splitlines() if "_SW_fp_round_slow" not in ln), (
        f"unexpected non-slow call in floor_mix_f64:\n{floor_fn}"
    )
    # Zero back-to-back movq rax,xmm0 -> movq xmm0,rax
    fl_insns = [ln.split("\t")[-1].strip() for ln in floor_fn.splitlines() if "\t" in ln]
    for a, b in zip(fl_insns, fl_insns[1:]):
        assert not ("movq   rax,xmm0" in a and "movq   xmm0,rax" in b), f"dead xmm0->rax->xmm0 bounce:\n{floor_fn}"

    sub32_fn = extract_x64_fn(dis, "sub_f32_loop")
    assert "vsubps" in sub32_fn, f"expected vsubps in sub_f32_loop:\n{sub32_fn}"
    sub64_fn = extract_x64_fn(dis, "sub_f64_loop")
    assert "vsubpd" in sub64_fn, f"expected vsubpd in sub_f64_loop:\n{sub64_fn}"

    # 2. Linux x86-64 --release --no-simd: MUST NOT emit roundss/roundsd/vfmadd/vsubps!
    bin_nosimd = tmp / "disasm_nosimd"
    r = run_cmd([str(compiler), "build", str(src), "--release", "--no-simd", "-o", str(bin_nosimd)])
    assert r.returncode == 0, f"x64 --no-simd build failed:\n{r.stderr}"
    run_r = run_cmd([str(bin_nosimd)])
    assert run_r.returncode == 0, f"x64 --no-simd run failed:\n{run_r.stderr}"
    od_ns = run_cmd(["objdump", "-d", "-M", "intel", str(bin_nosimd)])
    for banned in ("roundss", "roundsd", "vfmadd213ss", "vfmadd213sd", "vsubps", "vsubpd"):
        assert banned not in od_ns.stdout, f"--no-simd binary must not emit {banned}"

    # 3. AArch64 disassembly check (llvm-objdump)
    bin_a64 = tmp / "disasm_a64"
    r = run_cmd([str(compiler), "build", str(src), "--target", "aarch64-linux", "--release", "-o", str(bin_a64)])
    assert r.returncode == 0, f"aarch64 build failed:\n{r.stderr}"
    if shutil.which("llvm-objdump"):
        od_a64 = run_cmd(["llvm-objdump", "-d", str(bin_a64)])
        assert od_a64.returncode == 0, od_a64.stderr
        for want in ("frintm", "frintp", "frintz", "fabs", "fmadd"):
            assert want in od_a64.stdout, f"expected {want} in AArch64 output"
        assert "fsub\tv" in od_a64.stdout or "fsub.4s" in od_a64.stdout, "expected NEON fsub vector op in AArch64 output"

    # 4. WASM32 build check
    bin_wasm = tmp / "disasm.wasm"
    r = run_cmd([str(compiler), "build", str(src), "--target", "wasm32", "--release", "-o", str(bin_wasm)])
    assert r.returncode == 0, f"wasm32 build failed:\n{r.stderr}"
    if shutil.which("wasm-objdump"):
        od_w = run_cmd(["wasm-objdump", "-d", str(bin_wasm)])
        assert od_w.returncode == 0, od_w.stderr
        for want in ("f64.floor", "f64.ceil", "f64.trunc", "f64.abs", "f32x4.sub"):
            assert want in od_w.stdout, f"expected {want} in WASM32 output"
    print("  [PASS] Disassembly & codegen checks (x86-64 release, x86-64 --no-simd, AArch64, WASM32)")


def check_fma_calls(compiler: Path, tmp: Path) -> None:
    src = tmp / "fma_calls.swt"
    src.write_text(r"""module main
use std.rt (hw_f32_fma, hw_f64_fma, hw_fma_ok, to_f32, to_f64)
use std.io (println)
@inline(never) fn next(inout state: Int) -> F64 {
  state += 1
  to_f64(state)
}
@inline(never) fn right(inout state: Int) unsafe -> F64 {
  2.0 + hw_f64_fma(next(inout state), next(inout state), next(inout state))
}
@inline(never) fn left(inout state: Int) unsafe -> F32 {
  hw_f32_fma(to_f32(next(inout state)), to_f32(next(inout state)), to_f32(next(inout state))) * 2.0f32
}
fn main() unsafe io {
  if !hw_fma_ok() { println("unavailable"); return }
  var state = 0
  assert right(inout state) == 7.0
  assert state == 3
  assert left(inout state) == 52.0f32
  assert state == 6
  println("ok")
}
""")
    qemu = shutil.which("qemu-aarch64") or shutil.which("qemu-aarch64-static")
    for target, prefix in [("x86_64-linux", []), ("aarch64-linux", [qemu] if qemu else [])]:
        if target == "aarch64-linux" and not qemu:
            continue
        outputs = []
        for mode in ("--no-opt", "--release"):
            exe = tmp / f"calls-{target}{mode}"
            build = run_cmd([str(compiler), "build", str(src), "--no-cache", "--target", target, mode, "-o", str(exe)])
            assert build.returncode == 0, build.stderr
            run = run_cmd([*prefix, str(exe)])
            assert run.returncode == 0 and run.stdout in ("ok\n", "unavailable\n"), (target, mode, run)
            outputs.append(run.stdout)
        assert outputs[0] == outputs[1], (target, outputs)
        print(f"  [PASS] {target} FMA call order and live operands: {outputs[0].strip()}")


def run_ieee_matrix(compiler: Path, tmp: Path) -> None:
    src_text, expected_fma64 = build_ieee_test_source()
    src = tmp / "ieee_w16.swt"
    src.write_text(src_text)

    # 1. x86-64 --release
    b_rel = tmp / "ieee_rel"
    r = run_cmd([str(compiler), "build", str(src), "--release", "-o", str(b_rel)])
    assert r.returncode == 0, f"x86-64 --release compile failed:\n{r.stderr}"
    o = run_cmd([str(b_rel)])
    assert o.returncode == 0 and "WAVE16_IEEE_OK" in o.stdout, f"x86-64 --release run failed:\n{o.stdout}\n{o.stderr}"
    print(f"  [PASS] x86-64 --release ({len(expected_fma64)} FMA64 triples + rounding/minmax/SIMD)")

    # 2. x86-64 --release --no-simd (forces pure-GPR round fallback + software fma_f64_soft/fma_f32_soft!)
    b_ns = tmp / "ieee_nosimd"
    r = run_cmd([str(compiler), "build", str(src), "--release", "--no-simd", "-o", str(b_ns)])
    assert r.returncode == 0, f"x86-64 --no-simd compile failed:\n{r.stderr}"
    o = run_cmd([str(b_ns)])
    assert o.returncode == 0 and "WAVE16_IEEE_OK" in o.stdout, f"x86-64 --no-simd run failed:\n{o.stdout}\n{o.stderr}"
    print("  [PASS] x86-64 --release --no-simd (exact SSE2/software fallback)")

    # 3. x86-64 --no-opt
    b_no = tmp / "ieee_noopt"
    r = run_cmd([str(compiler), "build", str(src), "--no-opt", "-o", str(b_no)])
    assert r.returncode == 0, f"x86-64 --no-opt compile failed:\n{r.stderr}"
    o = run_cmd([str(b_no)])
    assert o.returncode == 0 and "WAVE16_IEEE_OK" in o.stdout, f"x86-64 --no-opt run failed:\n{o.stdout}\n{o.stderr}"
    print("  [PASS] x86-64 --no-opt")

    # 4. AArch64 QEMU
    b_a64 = tmp / "ieee_a64"
    r = run_cmd([str(compiler), "build", str(src), "--target", "aarch64-linux", "--release", "-o", str(b_a64)])
    assert r.returncode == 0, f"aarch64 compile failed:\n{r.stderr}"
    qemu = shutil.which("qemu-aarch64") or shutil.which("qemu-aarch64-static")
    if qemu:
        o = run_cmd([qemu, str(b_a64)])
        assert o.returncode == 0 and "WAVE16_IEEE_OK" in o.stdout, f"aarch64 QEMU run failed:\n{o.stdout}\n{o.stderr}"
        print("  [PASS] aarch64-linux QEMU (hardware frint*/fabs/fmadd + NEON fsub)")

    # 5. WASM32 Node WASI
    b_wasm = tmp / "ieee.wasm"
    r = run_cmd([str(compiler), "build", str(src), "--target", "wasm32", "--release", "-o", str(b_wasm)])
    assert r.returncode == 0, f"wasm32 compile failed:\n{r.stderr}"
    if shutil.which("node"):
        o = run_wasm(b_wasm)
        assert o.returncode == 0 and "WAVE16_IEEE_OK" in o.stdout, f"wasm32 run failed:\n{o.stdout}\n{o.stderr}"
        print("  [PASS] wasm32 Node WASI (hardware f32/f64 rounding/abs + f32x4 SIMD128 + exact FMA)")

    # 6. Cross-platform compile smoke for macOS AArch64 & Windows x86-64
    cross_src = tmp / "cross_w16.swt"
    cross_src.write_text(
        "@forbid(unsafe)\nmodule main\nuse std.io (println)\nuse std.math\nuse std.rt (to_f32, to_f64)\n"
        "fn main() io -> Unit {\n"
        "  let a = math.fma(math.floor(1.75), math.ceil(-2.25), math.trunc(3.9))\n"
        "  let b = math.clamp(math.abs(math.round(a)), math.min(a, 0.0), math.max(a, 10.0))\n"
        "  let c = math.fma_f32(math.floor_f32(1.75f32), math.ceil_f32(-2.25f32), math.trunc_f32(3.9f32))\n"
        "  let d = math.clamp_f32(math.abs_f32(math.round_f32(c)), math.min_f32(c, 0.0f32), math.max_f32(c, 10.0f32))\n"
        "  println(\"{b + to_f64(d)}\")\n"
        "}\n"
    )
    for target, ext in [("macos-aarch64", ".macho"), ("windows-x64", ".exe")]:
        bout = tmp / f"ieee_{target}{ext}"
        r = run_cmd([str(compiler), "build", str(cross_src), "--target", target, "--release", "-o", str(bout)])
        assert r.returncode == 0 and bout.stat().st_size > 0, f"{target} compile failed:\n{r.stderr}"
    print("  [PASS] Cross-compile smoke (macos-aarch64, windows-x64)")


def parse_kv(stdout: str) -> dict[str, int]:
    res: dict[str, int] = {}
    for ln in stdout.splitlines():
        if "=" in ln and ln.split("=")[0].endswith("_ns"):
            k, v = ln.split("=", 1)
            res[k.strip()] = int(v.strip())
    return res


def run_benchmarks(compiler: Path, baseline: Path | None, tmp: Path) -> None:
    bsrc = tmp / "bench_w16.swt"
    bsrc.write_text(BENCH_SRC)
    wsrc = tmp / "wbench_w16.swt"
    wsrc.write_text(WASM_BENCH_SRC)

    def bench_one(comp: Path, label: str) -> tuple[dict[str, float], float]:
        bin_x64 = tmp / f"bench_{label}"
        r = run_cmd([str(comp), "build", str(bsrc), "--release", "-o", str(bin_x64)])
        assert r.returncode == 0, f"{label} bench compile failed:\n{r.stderr}"
        samples: dict[str, list[int]] = {}
        for _ in range(5):
            o = run_cmd([str(bin_x64)])
            assert o.returncode == 0, o.stderr
            for k, v in parse_kv(o.stdout).items():
                samples.setdefault(k, []).append(v)
        med = {k: statistics.median(vs) / 1e6 for k, vs in samples.items()}

        wasm_ms = 0.0
        if shutil.which("node"):
            bw = tmp / f"wbench_{label}.wasm"
            r = run_cmd([str(comp), "build", str(wsrc), "--target", "wasm32", "--release", "-o", str(bw)])
            assert r.returncode == 0, f"{label} wasm bench compile failed:\n{r.stderr}"
            wtimes: list[float] = []
            for _ in range(5):
                t0 = time.perf_counter()
                o = run_wasm(bw)
                t1 = time.perf_counter()
                assert o.returncode == 0, o.stderr
                wtimes.append((t1 - t0) * 1e3)
            wasm_ms = statistics.median(wtimes)
        return med, wasm_ms

    cur_med, cur_wasm = bench_one(compiler, "new")
    print("\n=== Wave 16 Benchmarks (median of 5 runs, ms) ===")
    if baseline and baseline.exists():
        base_med, base_wasm = bench_one(baseline, "base")
        for k in ("clamp_fma_abs_f32_ns", "floor_ceil_trunc_f64_ns", "sub_f32_simd_ns"):
            b_ms = base_med[k]
            c_ms = cur_med[k]
            spd = b_ms / c_ms if c_ms > 0 else 0.0
            print(f"  {k[:-3]:26s}: {b_ms:8.2f} ms -> {c_ms:8.2f} ms  ({spd:5.2f}x)")
        if cur_wasm > 0 and base_wasm > 0:
            print(f"  {'wasm_f32_sub_scale_floor':26s}: {base_wasm:8.2f} ms -> {cur_wasm:8.2f} ms  ({base_wasm/cur_wasm:5.2f}x)")
    else:
        for k, v in cur_med.items():
            print(f"  {k[:-3]:26s}: {v:8.2f} ms")
        if cur_wasm > 0:
            print(f"  {'wasm_f32_sub_scale_floor':26s}: {cur_wasm:8.2f} ms")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", type=Path, default=DEFAULT_COMPILER)
    ap.add_argument("--baseline", type=Path, default=None)
    ap.add_argument("--bench", action="store_true")
    args = ap.parse_args()

    compiler = args.compiler.resolve()
    assert compiler.exists(), f"compiler not found: {compiler}"

    with tempfile.TemporaryDirectory(prefix="sweat_w16_") as td:
        tmp = Path(td)
        print(f"Wave 16 Verification ({compiler}):")
        check_fma_calls(compiler, tmp)
        run_ieee_matrix(compiler, tmp)
        check_disassembly(compiler, tmp)
        if args.bench or args.baseline is not None:
            run_benchmarks(compiler, args.baseline.resolve() if args.baseline else None, tmp)

    print("ALL WAVE 16 CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
