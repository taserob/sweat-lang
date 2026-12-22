#!/usr/bin/env python3
"""Tests for Silk-inspired Sweat features:
1. Full-width std.rt.{saturating_*, checked_*} across all 10 int types (x86-64, AArch64, Wasm32) + comptime.
2. std.simd portable vector types and auto-vectorized bulk kernels (x86-64, AArch64, Wasm32).
3. Contextual typed where-validated `pub param`, sweat.json "params", and `--param NAME=VAL`.
4. Tier 3 per-function incremental codegen cache (hits/misses, inline callee invalidation, byte-identity).
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SWEAT = os.environ.get("SWEAT", str(ROOT / "build/sweat-stage2"))
QEMU_A64 = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
NODE = shutil.which("node")

WASI_RUNNER = r"""
const { WASI } = require('node:wasi');
const fs = require('node:fs');
const wasi = new WASI({ version: 'preview1', returnOnExit: true });
const mod = new WebAssembly.Module(fs.readFileSync(process.argv[2]));
const inst = new WebAssembly.Instance(mod, wasi.getImportObject());
process.exitCode = wasi.start(inst);
"""


def run(cmd, env=None, cwd=None, check=True):
    r = subprocess.run(cmd, env=env, cwd=cwd, text=True, capture_output=True, check=False, timeout=120)
    if check and r.returncode != 0:
        raise AssertionError(f"cmd failed ({r.returncode}): {cmd}\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
    return r


def compile_and_run_targets(tmp: Path, name: str, src: str, expected_stdout: str, extra_flags=()):
    swt = tmp / f"{name}.swt"
    swt.write_text(src)
    # 1. Native x86-64
    exe_x64 = tmp / f"{name}-x64"
    r = run([SWEAT, "build", str(swt), "--no-cache", "-o", str(exe_x64), *extra_flags, "--human"])
    out_x64 = run([str(exe_x64)])
    assert out_x64.stdout == expected_stdout, f"{name} x86-64 mismatch:\nGOT:\n{out_x64.stdout}\nEXP:\n{expected_stdout}"
    # 2. AArch64 (QEMU)
    if QEMU_A64:
        exe_a64 = tmp / f"{name}-a64"
        run([SWEAT, "build", str(swt), "--no-cache", "--target", "aarch64-linux", "-o", str(exe_a64), *extra_flags, "--human"])
        out_a64 = run([QEMU_A64, str(exe_a64)])
        assert out_a64.stdout == expected_stdout, f"{name} aarch64 mismatch:\nGOT:\n{out_a64.stdout}\nEXP:\n{expected_stdout}"
    # 3. Wasm32 (Node WASI)
    if NODE:
        wasm_out = tmp / f"{name}.wasm"
        run([SWEAT, "build", str(swt), "--no-cache", "--target", "wasm32-wasi", "-o", str(wasm_out), *extra_flags, "--human"])
        runner = tmp / "wasi_run.js"
        runner.write_text(WASI_RUNNER)
        out_w = run([NODE, str(runner), str(wasm_out)])
        assert out_w.stdout == expected_stdout, f"{name} wasm32 mismatch:\nGOT:\n{out_w.stdout}\nEXP:\n{expected_stdout}"
    return r


SAT_CHECKED_SRC = r"""
use std.io (println)
use std.rt (
  to_isize,
  saturating_add, saturating_sub, saturating_mul,
  checked_add, checked_sub, checked_mul
)

const CT_U8_ADD: U8 = comptime { saturating_add(250u8, 20u8) }
const CT_I8_SUB: I8 = comptime { saturating_sub(-120i8, 20i8) }
const CT_I64_MUL: Int = comptime { saturating_mul(-9223372036854775807 - 1, -1) }
const CT_U64_MUL: U64 = comptime { saturating_mul(0xffffffffffffffffu64, 2u64) }

fn opt_eq_u8(o: Option[U8], expect_some: Bool, val: U8) -> Bool {
  match o {
    .none { !expect_some }
    .some(v) { expect_some && v == val }
  }
}

fn opt_eq_i8(o: Option[I8], expect_some: Bool, val: I8) -> Bool {
  match o {
    .none { !expect_some }
    .some(v) { expect_some && v == val }
  }
}

fn opt_eq_u16(o: Option[U16], expect_some: Bool, val: U16) -> Bool {
  match o {
    .none { !expect_some }
    .some(v) { expect_some && v == val }
  }
}

fn opt_eq_i16(o: Option[I16], expect_some: Bool, val: I16) -> Bool {
  match o {
    .none { !expect_some }
    .some(v) { expect_some && v == val }
  }
}

fn opt_eq_u32(o: Option[U32], expect_some: Bool, val: U32) -> Bool {
  match o {
    .none { !expect_some }
    .some(v) { expect_some && v == val }
  }
}

fn opt_eq_i32(o: Option[I32], expect_some: Bool, val: I32) -> Bool {
  match o {
    .none { !expect_some }
    .some(v) { expect_some && v == val }
  }
}

fn opt_eq_u64(o: Option[U64], expect_some: Bool, val: U64) -> Bool {
  match o {
    .none { !expect_some }
    .some(v) { expect_some && v == val }
  }
}

fn opt_eq_i64(o: Option[Int], expect_some: Bool, val: Int) -> Bool {
  match o {
    .none { !expect_some }
    .some(v) { expect_some && v == val }
  }
}

fn opt_eq_usize(o: Option[USize], expect_some: Bool, val: USize) -> Bool {
  match o {
    .none { !expect_some }
    .some(v) { expect_some && v == val }
  }
}

fn opt_eq_isize(o: Option[ISize], expect_some: Bool, val: ISize) -> Bool {
  match o {
    .none { !expect_some }
    .some(v) { expect_some && v == val }
  }
}

fn main() io -> Unit {
  assert CT_U8_ADD == 255u8
  assert CT_I8_SUB == -128i8
  assert CT_I64_MUL == 9223372036854775807
  assert CT_U64_MUL == 0xffffffffffffffffu64

  // U8
  assert saturating_add(250u8, 20u8) == 255u8
  assert saturating_add(10u8, 20u8) == 30u8
  assert saturating_sub(5u8, 10u8) == 0u8
  assert saturating_sub(25u8, 10u8) == 15u8
  assert saturating_mul(20u8, 20u8) == 255u8
  assert saturating_mul(10u8, 20u8) == 200u8
  assert opt_eq_u8(checked_add(250u8, 20u8), false, 0u8)
  assert opt_eq_u8(checked_add(200u8, 55u8), true, 255u8)
  assert opt_eq_u8(checked_sub(5u8, 6u8), false, 0u8)
  assert opt_eq_u8(checked_sub(5u8, 5u8), true, 0u8)
  assert opt_eq_u8(checked_mul(16u8, 16u8), false, 0u8)
  assert opt_eq_u8(checked_mul(15u8, 17u8), true, 255u8)

  // I8
  assert saturating_add(120i8, 20i8) == 127i8
  assert saturating_add(-120i8, -20i8) == -128i8
  assert saturating_sub(-120i8, 20i8) == -128i8
  assert saturating_sub(120i8, -20i8) == 127i8
  assert saturating_mul(-128i8, -1i8) == 127i8
  assert saturating_mul(-128i8, 2i8) == -128i8
  assert opt_eq_i8(checked_add(127i8, 1i8), false, 0i8)
  assert opt_eq_i8(checked_add(-128i8, 127i8), true, -1i8)
  assert opt_eq_i8(checked_sub(-128i8, 1i8), false, 0i8)
  assert opt_eq_i8(checked_mul(-128i8, -1i8), false, 0i8)
  assert opt_eq_i8(checked_mul(-11i8, -11i8), true, 121i8)

  // U16 & I16
  assert saturating_add(65530u16, 100u16) == 65535u16
  assert saturating_sub(3u16, 100u16) == 0u16
  assert saturating_mul(300u16, 300u16) == 65535u16
  assert opt_eq_u16(checked_add(65535u16, 1u16), false, 0u16)
  assert opt_eq_u16(checked_sub(0u16, 1u16), false, 0u16)
  assert opt_eq_u16(checked_mul(256u16, 256u16), false, 0u16)
  assert opt_eq_u16(checked_mul(255u16, 257u16), true, 65535u16)

  assert saturating_add(32760i16, 20i16) == 32767i16
  assert saturating_sub(-32760i16, 20i16) == -32768i16
  assert saturating_mul(-32768i16, -1i16) == 32767i16
  assert opt_eq_i16(checked_add(32767i16, 1i16), false, 0i16)
  assert opt_eq_i16(checked_sub(-32768i16, 1i16), false, 0i16)
  assert opt_eq_i16(checked_mul(200i16, 200i16), false, 0i16)
  assert opt_eq_i16(checked_mul(-100i16, 100i16), true, -10000i16)

  // U32 & I32
  assert saturating_add(0xffffffffu32, 1u32) == 0xffffffffu32
  assert saturating_sub(0u32, 1u32) == 0u32
  assert saturating_mul(0x10000u32, 0x10000u32) == 0xffffffffu32
  assert opt_eq_u32(checked_add(0xffffffffu32, 1u32), false, 0u32)
  assert opt_eq_u32(checked_sub(10u32, 11u32), false, 0u32)
  assert opt_eq_u32(checked_mul(0x10000u32, 0x10000u32), false, 0u32)
  assert opt_eq_u32(checked_mul(65535u32, 65537u32), true, 0xffffffffu32)

  let i32_min: I32 = -2147483648i32
  let i32_max: I32 = 2147483647i32
  assert saturating_add(i32_max, 1i32) == i32_max
  assert saturating_add(i32_min, -1i32) == i32_min
  assert saturating_sub(i32_min, 1i32) == i32_min
  assert saturating_sub(i32_max, -1i32) == i32_max
  assert saturating_mul(i32_min, -1i32) == i32_max
  assert saturating_mul(i32_min, 2i32) == i32_min
  assert opt_eq_i32(checked_add(i32_max, 1i32), false, 0i32)
  assert opt_eq_i32(checked_sub(i32_min, 1i32), false, 0i32)
  assert opt_eq_i32(checked_mul(i32_min, -1i32), false, 0i32)
  assert opt_eq_i32(checked_mul(1000i32, -2000i32), true, -2000000i32)

  // U64 & USize
  let u64_max: U64 = 0xffffffffffffffffu64
  assert saturating_add(u64_max, 1u64) == u64_max
  assert saturating_add(10u64, 32u64) == 42u64
  assert saturating_sub(0u64, 1u64) == 0u64
  assert saturating_sub(50u64, 8u64) == 42u64
  assert saturating_mul(u64_max, 2u64) == u64_max
  assert saturating_mul(u64_max, 0u64) == 0u64
  assert saturating_mul(0x100000000u64, 0x100000000u64) == u64_max
  assert opt_eq_u64(checked_add(u64_max, 1u64), false, 0u64)
  assert opt_eq_u64(checked_add(u64_max - 1u64, 1u64), true, u64_max)
  assert opt_eq_u64(checked_sub(1u64, 2u64), false, 0u64)
  assert opt_eq_u64(checked_mul(u64_max, 0u64), true, 0u64)
  assert opt_eq_u64(checked_mul(u64_max, 2u64), false, 0u64)
  assert opt_eq_u64(checked_mul(6u64, 7u64), true, 42u64)

  let us_max: USize = 0xffffffffffffffffusize
  assert saturating_add(us_max, 1usize) == us_max
  assert saturating_sub(0usize, 1usize) == 0usize
  assert saturating_mul(us_max, 2usize) == us_max
  assert opt_eq_usize(checked_add(us_max, 1usize), false, 0usize)
  assert opt_eq_usize(checked_sub(5usize, 10usize), false, 0usize)
  assert opt_eq_usize(checked_mul(6usize, 7usize), true, 42usize)

  // Int (I64) & ISize
  let i64_min: Int = Int.min
  let i64_max: Int = Int.max
  assert saturating_add(i64_max, 1) == i64_max
  assert saturating_add(i64_min, -1) == i64_min
  assert saturating_sub(i64_min, 1) == i64_min
  assert saturating_sub(0, i64_min) == i64_max
  assert saturating_mul(i64_min, -1) == i64_max
  assert saturating_mul(i64_min, 2) == i64_min
  assert saturating_mul(i64_max, 2) == i64_max
  assert saturating_mul(i64_min, 0) == 0
  assert opt_eq_i64(checked_add(i64_max, 1), false, 0)
  assert opt_eq_i64(checked_add(i64_min, i64_max), true, -1)
  assert opt_eq_i64(checked_sub(i64_min, 1), false, 0)
  assert opt_eq_i64(checked_sub(0, i64_min), false, 0)
  assert opt_eq_i64(checked_mul(i64_min, -1), false, 0)
  assert opt_eq_i64(checked_mul(i64_min, 0), true, 0)
  assert opt_eq_i64(checked_mul(i64_max, 2), false, 0)
  assert opt_eq_i64(checked_mul(-6, -7), true, 42)

  let is_min: ISize = to_isize(i64_min)
  let is_max: ISize = to_isize(i64_max)
  assert saturating_add(is_max, 1isize) == is_max
  assert saturating_sub(is_min, 1isize) == is_min
  assert saturating_mul(is_min, -1isize) == is_max
  assert opt_eq_isize(checked_add(is_max, 1isize), false, 0isize)
  assert opt_eq_isize(checked_sub(is_min, 1isize), false, 0isize)
  assert opt_eq_isize(checked_mul(is_min, -1isize), false, 0isize)
  assert opt_eq_isize(checked_mul(6isize, 7isize), true, 42isize)

  println("SAT_CHECKED_OK")
}
"""

SIMD_SRC = r"""
use std.io (println)
use std.simd (
  F32x4, F64x2, I32x4, U8x16,
  f32_sum, f32_dot, f32_add, f32_mul, f32_scale, f32_saxpy, f32_mix, f64_dot,
  u8_sat_add, u8_sat_sub
)

fn main() io -> Unit {
  let a = F32x4.new(1.0f32, -2.0f32, 3.0f32, -4.0f32)
  let b = F32x4.splat(2.0f32)
  let c = a.abs().fma(b, F32x4.zero())
  assert c.hsum() == 20.0f32
  assert a.dot(b) == -4.0f32
  let sel = F32x4.blend(true, false, true, false, a, b)
  assert sel.x == 1.0f32 && sel.y == 2.0f32 && sel.z == 3.0f32 && sel.w == 2.0f32

  let d0 = F64x2.new(3.0, 4.0)
  let d1 = F64x2.new(5.0, 6.0)
  assert d0.dot(d1) == 39.0
  assert d0.add(d1).hsum() == 18.0

  let iv0 = I32x4.new(2147483640i32, -2147483640i32, 5i32, -5i32)
  let iv1 = I32x4.new(100i32, -100i32, 3i32, 2i32)
  let isat = iv0.saturating_add(iv1)
  assert isat.x == 2147483647i32 && isat.y == -2147483648i32 && isat.z == 8i32 && isat.w == -3i32

  let ub0 = U8x16.splat(250u8)
  let ub1 = U8x16.splat(20u8)
  let uadd = ub0.saturating_add(ub1)
  let usub = ub1.saturating_sub(ub0)
  assert uadd.hsum() == 255u32 * 16u32
  assert usub.hsum() == 0u32

  var fa = List.filled(64usize, 2.0f32)
  var fb = List.filled(64usize, 3.0f32)
  var fout = List.filled(64usize, 0.0f32)
  assert f32_sum(fa) == 128.0f32
  assert f32_dot(fa, fb) == 384.0f32
  f32_add(inout fout, fa, fb)
  assert fout[0usize] == 5.0f32 && fout[63usize] == 5.0f32
  f32_mul(inout fout, fa, fb)
  assert fout[0usize] == 6.0f32 && fout[63usize] == 6.0f32
  f32_scale(inout fout, fa, 4.0f32)
  assert fout[0usize] == 8.0f32 && fout[63usize] == 8.0f32
  f32_saxpy(inout fout, fa, 5.0f32, fb)
  assert fout[0usize] == 13.0f32 && fout[63usize] == 13.0f32
  f32_mix(inout fout, fa, 2.0f32, fb, 3.0f32)
  assert fout[0usize] == 13.0f32 && fout[63usize] == 13.0f32

  let da = List.filled(32usize, 1.5)
  let db = List.filled(32usize, 2.0)
  assert f64_dot(da, db) == 96.0

  let ua = List.filled(32usize, 250u8)
  let ub = List.filled(32usize, 15u8)
  var uout = List.filled(32usize, 0u8)
  u8_sat_add(inout uout, ua, ub)
  assert uout[0usize] == 255u8 && uout[31usize] == 255u8
  u8_sat_sub(inout uout, ub, ua)
  assert uout[0usize] == 0u8 && uout[31usize] == 0u8

  println("SIMD_OK")
}
"""


def test_sat_checked(tmp: Path):
    compile_and_run_targets(tmp, "sat_checked", SAT_CHECKED_SRC, "SAT_CHECKED_OK\n")


def test_simd(tmp: Path):
    r = compile_and_run_targets(tmp, "simd_mod", SIMD_SRC, "SIMD_OK\n", extra_flags=("--release", "--opt-notes"))
    combined = r.stdout + r.stderr
    assert "SIMD" in combined or "simd" in combined, f"expected SIMD opt notes, got:\n{combined}"


def test_pub_param(tmp: Path):
    pkg = tmp / "param_pkg"
    (pkg / "src").mkdir(parents=True)
    (pkg / "sweat.json").write_text(json.dumps({
        "name": "param_pkg",
        "params": {
            "BUF_LEN": 32,
            "TRACE": True,
            "TAG": "from-manifest",
            "BIAS": -7,
            "CH": "Z",
            "GAIN": 2.5
        }
    }))
    (pkg / "src/main.swt").write_text(r"""
use std.io (println)

pub param BUF_LEN: USize = 16usize where BUF_LEN >= 8usize && BUF_LEN <= 128usize
param TRACE: Bool = false
pub param TAG: String = "default"
pub param BIAS: Int = 0 where BIAS >= -10 && BIAS <= 10
pub param CH: Char = 'A'
pub param GAIN: F64 = 1.0
pub param CT_DEF: Int = comptime { 20 + 22 } where CT_DEF == 42

fn use_param_ident(param: Int) -> Int {
  param + 1
}

fn main() io -> Unit {
  let buf = [0u8; BUF_LEN]
  assert buf[BUF_LEN - 1usize] == 0u8
  println("{BUF_LEN}|{TRACE}|{TAG}|{BIAS}|{CH}|{GAIN}|{CT_DEF}|{use_param_ident(9)}")
}
""")
    exe1 = tmp / "param_exe1"
    run([SWEAT, "build", str(pkg), "--no-cache", "-o", str(exe1), "--human"])
    out1 = run([str(exe1)]).stdout
    assert out1 == "32|true|from-manifest|-7|Z|2.500000|42|10\n", f"manifest params mismatch: {out1!r}"

    # CLI --param overrides sweat.json
    exe2 = tmp / "param_exe2"
    run([
        SWEAT, "build", str(pkg), "--no-cache",
        "--param", "BUF_LEN=64",
        "--param=TRACE=false",
        "--param", "TAG=from-cli",
        "--param", "BIAS=5",
        "--param", "CH=Q",
        "--param", "GAIN=3.5",
        "-o", str(exe2), "--human"
    ])
    out2 = run([str(exe2)]).stdout
    assert out2 == "64|false|from-cli|5|Q|3.500000|42|10\n", f"cli params mismatch: {out2!r}"

    # Violated where constraint via CLI override -> E1302
    r_bad_where = run([SWEAT, "build", str(pkg), "--no-cache", "--param", "BUF_LEN=4", "-o", str(tmp / "p_bad1"), "--human"], check=False)
    assert r_bad_where.returncode != 0 and "E1302" in (r_bad_where.stdout + r_bad_where.stderr), r_bad_where.stderr

    # Invalid Bool override -> E1302
    r_bad_bool = run([SWEAT, "build", str(pkg), "--no-cache", "--param", "TRACE=maybe", "-o", str(tmp / "p_bad2"), "--human"], check=False)
    assert r_bad_bool.returncode != 0 and "E1302" in (r_bad_bool.stdout + r_bad_bool.stderr), r_bad_bool.stderr

    # Negative override for unsigned param -> E1302
    r_bad_neg = run([SWEAT, "build", str(pkg), "--no-cache", "--param", "BUF_LEN=-1", "-o", str(tmp / "p_bad3"), "--human"], check=False)
    assert r_bad_neg.returncode != 0 and "E1302" in (r_bad_neg.stdout + r_bad_neg.stderr), r_bad_neg.stderr

    # Violated default where constraint -> E1302
    bad_def = tmp / "bad_def.swt"
    bad_def.write_text("pub param X: Int = 5 where X > 10\nfn main() -> Unit {}\n")
    r_bad_def = run([SWEAT, "build", str(bad_def), "--no-cache", "-o", str(tmp / "p_bad4"), "--human"], check=False)
    assert r_bad_def.returncode != 0 and "E1302" in (r_bad_def.stdout + r_bad_def.stderr), r_bad_def.stderr


def test_tier3_fn_cache(tmp: Path):
    pkg = tmp / "fn_cache_pkg"
    (pkg / "src").mkdir(parents=True)
    cache_dir = tmp / "cas_cache"
    (pkg / "sweat.json").write_text(json.dumps({"name": "fn_cache_pkg"}))

    def write_src(b_val: int, helper_val: int, k_val: int):
        (pkg / "src/main.swt").write_text(f"""
use std.io (println)

pub param K: Int = {k_val}

@inline(never)
fn alpha(x: Int) -> Int {{
  var acc = x
  var i = 0
  while i < 10 {{
    acc = acc + i * 3 + 1
    i += 1
  }}
  acc
}}

@inline(never)
fn beta(x: Int) -> Int {{
  var acc = x + {b_val}
  var i = 0
  while i < 8 {{
    acc = acc + i * 2 + 1
    i += 1
  }}
  acc
}}

fn small_helper(x: Int) -> Int {{
  x + {helper_val}
}}

fn main() io -> Unit {{
  let r = alpha(K) + beta(K) + small_helper(K)
  println("{{r}}")
}}
""")

    env = dict(os.environ, SWEAT_CACHE_TRACE="1")
    def compare_builds(*flags: str, min_hits: int = 0):
        cached, fresh = tmp / "cached", tmp / "fresh"
        common = [SWEAT, "build", str(pkg), "--release", "--strip", "--human", *flags]
        result = run([*common, "--cache-dir", str(cache_dir), "-o", str(cached)], env=env)
        run([*common, "--no-cache", "-o", str(fresh)])
        stats = re.search(r"fn-cache: hits=(\d+) misses=(\d+)", result.stderr)
        assert stats and int(stats[1]) >= min_hits, result.stderr
        output = run([str(cached)]).stdout
        assert output == run([str(fresh)]).stdout
        assert cached.read_bytes() == fresh.read_bytes(), result.stderr
        return result, output

    write_src(10, 5, 3)
    compare_builds()
    # An edit to beta must preserve at least the independent alpha entry.
    write_src(25, 5, 3)
    r2, _ = compare_builds(min_hits=1)
    # Inlined callee edits and CLI parameter overrides must invalidate callers.
    write_src(25, 99, 3)
    compare_builds()
    compare_builds("--param", "K=10")

    # Reordering same-typed fields and variants leaves sizes and offsets
    # identical. A replayed accessor or pattern must use the new declaration.
    for fields, tags in [
        ("first: Int, second: Int", "one\n  two"),
        ("second: Int, first: Int", "one\n  two"),
        ("second: Int, first: Int", "two\n  one"),
    ]:
        (pkg / "src/main.swt").write_text(f"""
use std.io (println)
struct Pair {{ {fields} }}
enum Mark {{
  {tags}
  data({fields})
}}
@inline(never)
fn first(ref pair: Pair) -> Int {{ pair.first }}
@inline(never)
fn read(mark: Mark) -> Int {{
  match mark {{
    .one {{ 1 }}
    .two {{ 2 }}
    .data(first: x, second: _) {{ x }}
  }}
}}
fn main() io {{
  let p = Pair(first: 10, second: 20)
  let n = first(p) + read(Mark.one) + read(Mark.data(first: 100, second: 200))
  println("{{n}}")
}}
""")
        _, output = compare_builds()
        assert output.strip() == "111"

    # Type aliases can change element widths and bounds behind the same
    # parameter names. Compare machine code even if the printed value matches.
    for pair, length in [("(Int, U8)", 2), ("(U8, Int)", 2), ("(U8, Int)", 3)]:
        (pkg / "src/main.swt").write_text(f"""
use std.io (println)
use std.rt (to_int)
type Pair = {pair}
type Values = [Int; {length}]
@inline(never)
fn read(p: Pair, ref values: Values, i: Int) -> Int {{
  let (x, _) = p
  to_int(x) + values[i]
}}
fn main() io {{
  let values: Values = [10; {length}]
  println("{{read((5, 22), values, 1)}}")
}}
""")
        _, output = compare_builds()
        assert output.strip() == "15"

    # Exercise path metadata, loop dependencies and line records on replay.
    # The unrelated edit must keep the loop and its direct call reusable.
    for idx, (k, step, other) in enumerate([(3, 5, 10), (3, 5, 20), (3, 8, 20), (7, 8, 20)]):
        (pkg / "src/main.swt").write_text(f"""
use std.io (println)
pub param K: Int = {k}
@align(64)
const TABLE: [Int; 4] = [3, 7, 13, 29]
@inline(never)
fn read(i: Int) -> Int {{ TABLE[i] }}
@inline(never)
fn step(x: Int) -> Int {{ x + {step} }}
@inline(never)
fn work(x: Int) -> Int {{
  var acc = x
  for i in 0..10 {{
    acc += step(i) + K
  }}
  acc
}}
@inline(never)
fn other(x: Int) -> Int {{ x + {other} }}
fn main() io {{ println("{{work(1) + other(2) + read(1)}}") }}
""")
        _, output = compare_builds(min_hits=2 if idx == 1 else 0)
        assert output.strip() == str(1 + sum(range(10)) + 10 * (step + k) + 2 + other + 7)

    # A cached literal is also available to later emitters. Cover both
    # one literal and multiple literals in the first function's body.
    for first in ['"same"', 'if flag { "same" } else { "another" }']:
        for value in [1, 2]:
            (pkg / "src/main.swt").write_text(f"""
use std.io (println)
@inline(never)
fn first(flag: Bool) -> String {{ {first} }}
@inline(never)
fn second(flag: Bool) -> String {{ if flag {{ "same" }} else {{ "other{value}" }} }}
fn main() io {{
  println(first(true))
  println(second(true))
}}
""")
            _, output = compare_builds(min_hits=1 if value == 2 and first == '"same"' else 0)
            assert output.splitlines() == ["same", "same"]

    # Reorder only part of an out-of-line call chain. Cached calls must resolve
    # against the current name table, and keep their callees live after replay.
    chain = [f"@inline(never)\nfn k{i}(x: Int) -> Int {{ k{i-1}(x) + {i} }}\n" for i in range(1, 48)]
    for step in range(3):
        if step:
            chain[11:16] = chain[14:16] + chain[11:14]
        (pkg / "src/main.swt").write_text(
            "use std.io (println)\n"
            f"@inline(never)\nfn k0(x: Int) -> Int {{ x + {step} }}\n"
            + "".join(chain)
            + 'fn main() io { println("{k47(10)}") }\n'
        )
        _, output = compare_builds(min_hits=20 if step else 0)
        assert output.strip() == str(10 + step + sum(range(1, 48)))

    # Keep both the caller and reduction untouched. Editing an out-of-line
    # helper can change whether the reduction is safe to reuse.
    for update, expected in [("n += 1", "15 0"), ("calls += 1", "12 3"), ("n += 3", "21 0")]:
        (pkg / "src/main.swt").write_text(f"""use std.io (println)
var calls: Int = 0
@inline(never)
fn finish(value: Int) -> Int {{
  var n = value
  {update}
  n
}}
@inline(never)
fn total(ref xs: List[Int]) -> Int {{
  var n = 0
  for i in 0usize..xs.len() {{ n += xs[i] }}
  finish(n)
}}
@inline(never)
fn repeat(ref xs: List[Int]) -> Int {{
  var n = 0
  for _ in 0..3 {{ n += total(xs) }}
  n
}}
fn main() io {{
  let result = repeat(List.from([1, 3]))
  println("{{result}} {{calls}}")
}}
""")
        _, output = compare_builds()
        assert output.strip() == expected

    return r2.stderr.strip()


def main():
    targets = ["x86-64"]
    if QEMU_A64:
        targets.append("aarch64")
    if NODE:
        targets.append("wasm32")
    tested = ", ".join(targets)
    with tempfile.TemporaryDirectory(prefix="sweat_silk_") as td:
        tmp = Path(td)
        test_sat_checked(tmp)
        print(f"PASS sat_checked ({tested}, comptime)")
        test_simd(tmp)
        print(f"PASS std.simd ({tested}, opt-notes)")
        test_pub_param(tmp)
        print("PASS pub param (defaults, sweat.json, CLI, where, E1302)")
        trace = test_tier3_fn_cache(tmp)
        print(f"PASS tier3_fn_cache ({trace})")
    print("PASS test_silk_core: all checks green")


if __name__ == "__main__":
    sys.exit(main())
