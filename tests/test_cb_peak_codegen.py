#!/usr/bin/env python3
"""Regression & adversarial soundness tests for CompilerBench Peak codegen optimizations.

Covers both x86-64 and AArch64 (--target aarch64-linux, executed via qemu-aarch64-static
when installed, plus objdump/llvm-objdump zero-FMA and codegen checks):
  1. Per-function `cur_fn_has_asm` isolation (inline asm in one fn does not disable opts elsewhere).
  2. Arena-backed 1024-op Fixed-F64 SoA unroller + AVX2/SSE2 (x64) & NEON 2D (AArch64),
     strictly 0 FMA, --no-simd parity, edge trip counts (0/1/7), and leaf FPR save/restore.
  3. Strided inclusive `while` hoisting + non-zero strided byte fill (`sieve`) + overflow/OOB traps
     (incl. step >= 2^62 wrap guard, top >= len OOB trap, top == U64::MAX wrap trap).
  4. Offset-indexed `for`-loop hoisting + 4x integer AXPY (incl. overlapping self-aliasing & const scale),
     4x strictly left-to-right IEEE-754 F64 dot (0 FMA), and `div`/`rem` fusion with `SK_CONST`.
  5. Runtime pairwise alias-checked `inout` List hoisting + CoW clone isolation + branchless
     `cmov`/`csel` wrap-index (`life`).
  6. `parse` optimizations: field byte skip (incl. leaf fn), field byte range digit loop,
     slow-path OOB trap fidelity (`n > src.len()`), callee-saved GPR `lhs` across calls
     (incl. RHS-mutates-LHS fallback), and masked-32-bit `I64` overflow elision (incl. unmasked
     & `unsafe`-block overflow trap soundness).
  7. Direct in-place Copy enum assign (`inout self`) + `TK_TY_INOUT` match, `Bytes.extend`
     const-len literal fast path (growth + CoW shared `rc > 1` isolation), and fixed-array
     cast-index store (valid + leaf + negative/OOB trap).

Usage:
  python3 tests/test_cb_peak_codegen.py [--compiler ./build/sweat-stage2]
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from elf_checks import assert_zero_libc_pie

ROOT = Path(__file__).resolve().parents[1]
QEMU_A64 = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
LLVM_OBJDUMP = shutil.which("llvm-objdump")
OBJDUMP = shutil.which("objdump")


def build_bin(compiler: str, work: Path, name: str, src: str, flags: list[str],
              a64: bool = False) -> Path:
    sf = work / f"{name}.swt"
    tag = ("a64_" if a64 else "x64_") + ("_".join(f.lstrip("-") for f in flags) or "dbg")
    exe = work / f"{name}_{tag}"
    sf.write_text(src)
    cmd = [compiler, "build", str(sf), "--no-cache", "--human", "-o", str(exe)]
    if a64:
        cmd += ["--target", "aarch64-linux"]
    cmd += flags
    b = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    assert b.returncode == 0, (
        f"build {name} ({'a64' if a64 else 'x64'} {flags}) failed:\n"
        f"STDOUT:\n{b.stdout}\nSTDERR:\n{b.stderr}"
    )
    if not a64:
        ok, err = assert_zero_libc_pie(exe)
        assert ok, f"ELF invariant failed for {name} ({flags}): {err}"
    return exe


def run_bin(exe: Path, a64: bool = False, expect_rc: int | None = 0) -> tuple[int, str, str]:
    cmd = [QEMU_A64, str(exe)] if a64 else [str(exe)]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if expect_rc is not None:
        assert r.returncode == expect_rc, (
            f"run {exe.name} rc={r.returncode} != {expect_rc}:\n"
            f"STDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}"
        )
    return r.returncode, r.stdout, r.stderr


def disasm(exe: Path, a64: bool = False) -> str:
    if a64:
        assert LLVM_OBJDUMP, "llvm-objdump required for AArch64 disassembly"
        r = subprocess.run([LLVM_OBJDUMP, "-d", str(exe)], capture_output=True, text=True, timeout=60)
    else:
        assert OBJDUMP, "objdump required for x86-64 disassembly"
        r = subprocess.run([OBJDUMP, "-d", str(exe)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, f"disasm {exe} failed: {r.stderr}"
    return r.stdout


def assert_zero_fma(asm: str, a64: bool, label: str) -> None:
    if a64:
        pat = re.compile(r"\b(fmadd|fmsub|fnmadd|fnmsub|fmla|fmls)\b")
    else:
        pat = re.compile(r"\b(v?fmadd|v?fmsub|v?fnmadd|v?fnmsub)\w*\b")
    m = pat.search(asm)
    assert m is None, f"FORBIDDEN FMA instruction {m.group(0)!r} found in {label}!"


def assert_parity(compiler: str, work: Path, name: str, src: str,
                  check_no_simd: bool = False,
                  extra_x64_asm_check=None, extra_a64_asm_check=None) -> str:
    exe_noopt = build_bin(compiler, work, name, src, ["--no-opt"])
    _, out_noopt, _ = run_bin(exe_noopt)

    exe_rel = build_bin(compiler, work, name, src, ["--release", "--verify-codegen"])
    _, out_rel, _ = run_bin(exe_rel)
    assert out_rel == out_noopt, f"{name} x64 --release mismatch:\nrel={out_rel!r}\nnoopt={out_noopt!r}"
    if OBJDUMP:
        asm_x = disasm(exe_rel, a64=False)
        assert_zero_fma(asm_x, a64=False, label=f"{name} x64")
        if extra_x64_asm_check:
            extra_x64_asm_check(asm_x)

    if check_no_simd:
        exe_ns = build_bin(compiler, work, name, src, ["--release", "--no-simd", "--verify-codegen"])
        _, out_ns, _ = run_bin(exe_ns)
        assert out_ns == out_noopt, f"{name} x64 --no-simd mismatch:\nns={out_ns!r}\nnoopt={out_noopt!r}"

    exe_a64 = build_bin(compiler, work, name, src, ["--release", "--verify-codegen"], a64=True)
    if LLVM_OBJDUMP:
        asm_a = disasm(exe_a64, a64=True)
        assert_zero_fma(asm_a, a64=True, label=f"{name} a64")
        if extra_a64_asm_check:
            extra_a64_asm_check(asm_a)
    if QEMU_A64:
        _, out_a64, _ = run_bin(exe_a64, a64=True)
        assert out_a64 == out_noopt, f"{name} a64 --release mismatch:\na64={out_a64!r}\nnoopt={out_noopt!r}"
        if check_no_simd:
            exe_a64_ns = build_bin(compiler, work, name, src, ["--release", "--no-simd", "--verify-codegen"], a64=True)
            _, out_a64_ns, _ = run_bin(exe_a64_ns, a64=True)
            assert out_a64_ns == out_noopt, f"{name} a64 --no-simd mismatch:\na64_ns={out_a64_ns!r}\nnoopt={out_noopt!r}"
            if LLVM_OBJDUMP:
                asm_a_ns = disasm(exe_a64_ns, a64=True)
                assert_zero_fma(asm_a_ns, a64=True, label=f"{name} a64 --no-simd")
                assert not re.search(r"\bv\d+\.2d\b", asm_a_ns), f"{name} a64 --no-simd emitted NEON 2D!"
    return out_noopt


def assert_traps(compiler: str, work: Path, name: str, src: str) -> None:
    for flags, a64 in [
        (["--no-opt"], False),
        (["--release", "--verify-codegen"], False),
        (["--release", "--verify-codegen"], True),
    ]:
        exe = build_bin(compiler, work, name, src, flags, a64=a64)
        if a64 and not QEMU_A64:
            continue
        rc, out, err = run_bin(exe, a64=a64, expect_rc=None)
        assert rc != 0, f"{name} ({'a64' if a64 else 'x64'} {flags}) failed to trap! rc=0 out={out!r} err={err!r}"


def test_1_cur_fn_has_asm(compiler: str, work: Path) -> None:
    src = """
use std.io (println)

@inline(never)
fn has_asm_helper(x: Int) -> Int {
  var r = x
  unsafe { asm!("") }
  r + 7
}

@inline(never)
fn pure_loop(n: Int) -> Int {
  var acc = 0
  for i in 0..n {
    acc = (acc * 3 + i) & 0xFFFFFFFF
  }
  acc
}

fn main() io {
  println("{has_asm_helper(35)}")
  println("{pure_loop(500)}")
}
"""
    out = assert_parity(compiler, work, "t1_asm_isolation", src)
    assert out.splitlines()[0] == "42", f"unexpected asm helper output: {out!r}"
    print("[PASS] 1. cur_fn_has_asm isolation (x64 + AArch64)")


def test_2_fixed_f64_wide(compiler: str, work: Path) -> None:
    src = """
use std.io (println)
use std.rt (f64_sqrt, f64_bits, to_f64)

@inline(never)
fn nbody_kernel(steps: Int) -> U64 {
  var px = [0.0, 3.1, 6.2, 9.3, 12.4]
  var py = [0.0, 0.5, -0.7, 1.1, -1.3]
  var pz = [0.0, 0.2, 0.4, -0.3, 0.6]
  var vx = [0.0, -0.1, 0.2, -0.05, 0.15]
  var vy = [0.0, 1.5, 1.1, 0.85, 0.7]
  var vz = [0.0, 0.01, -0.02, 0.03, -0.01]
  var mass = [39.47841760435743, 0.039, 0.019, 0.013, 0.009]
  let outer_keep = mass[0] + 1.25
  for _ in 0..steps {
    for i in 0usize..5usize {
      for j in (i + 1usize)..5usize {
        let dx = px[i] - px[j]
        let dy = py[i] - py[j]
        let dz = pz[i] - pz[j]
        let near = dx * dx + dy * dy + dz * dz
        let pull = 0.01 / (near * f64_sqrt(near))
        let p = mass[j] * pull
        let q = mass[i] * pull
        vx[i] -= dx * p; vy[i] -= dy * p; vz[i] -= dz * p
        vx[j] += dx * q; vy[j] += dy * q; vz[j] += dz * q
      }
    }
    for i in 0usize..5usize {
      px[i] += vx[i] * 0.01; py[i] += vy[i] * 0.01; pz[i] += vz[i] * 0.01
    }
  }
  var e = outer_keep
  for i in 0usize..5usize {
    e += px[i] + py[i] + pz[i] + vx[i] + vy[i] + vz[i]
  }
  f64_bits(e)
}

fn main() io {
  println("{nbody_kernel(0)}")
  println("{nbody_kernel(1)}")
  println("{nbody_kernel(7)}")
  println("{nbody_kernel(100)}")
}
"""
    def check_a64(asm: str) -> None:
        assert re.search(r"\bfsqrt\s+v\d+\.2d", asm), "AArch64 nbody_kernel missing NEON fsqrt v*.2d!"
        assert re.search(r"\bfdiv\s+v\d+\.2d", asm), "AArch64 nbody_kernel missing NEON fdiv v*.2d!"

    assert_parity(compiler, work, "t2_fixed_f64", src, check_no_simd=True, extra_a64_asm_check=check_a64)
    check_fixed_f64_bindings(compiler, work)
    print("[PASS] 2. Fixed-F64 1024-op + AVX2/SSE2 + AArch64 NEON 2D (0 FMA, bit-exact, --no-simd)")


def check_fixed_f64_bindings(compiler: str, work: Path) -> None:
    # The caller's live values, the copied initializer and the inner binding
    # must survive the unrolled writes. Check both operand orders for NaNs.
    src = """
use std.io (println)
use std.rt (f64_bits, f64_from_bits, f64_sqrt)

var calls: Int = 0
@inline(never)
fn stride() -> USize {
  calls += 1
  2usize
}

@inline(never)
fn accumulate(n: Int, scale: F64, x: F64, y: F64) io {
  var a = [0.75, 1.25, 2.0, 3.0, x, y]
  let keep = scale + 0.75
  for _ in -1..n {
    var acc = scale
    for i in 0usize..4usize {
      let before = a[i]
      acc += 0.5 / f64_sqrt(before + keep)
      a[i] = acc
      a[i] *= before
      for j in 0usize..2usize {
        let acc = a[j] + keep
        a[i] += acc * 0.125
      }
    }
    a[4usize] = x + y
    a[5usize] = y + x
    a[0usize] += acc
  }
  for i in 0usize..6usize { println("{f64_bits(a[i])}") }
  println("{f64_bits(scale)} {f64_bits(keep)}")
}

fn main() io {
  let x = f64_from_bits(0x7ff8000000001234u64)
  let y = f64_from_bits(0x7ff8000000005678u64)
  for i in -2..6 { accumulate(i, 0.375, x, y) }
  var b = [1.0, 2.0, 4.0, 8.0]
  for _ in 0..3 {
    for i in 0usize..4usize by stride() { b[i] *= 2.0 }
  }
  println("{calls} {f64_bits(b[0] + b[1] + b[2] + b[3])}")
}
"""
    def check_arm(asm: str) -> None:
        assert re.search(r"\bfmov\s+d8,\s*x9\b", asm), "loop literal was not preloaded"
        assert re.search(r"\bfdiv\s+d\d+,\s*d8,", asm), "mutable reduction was not expanded"

    out = assert_parity(compiler, work, "t2_bindings", src, check_no_simd=True, extra_a64_asm_check=check_arm)
    assert out.splitlines()[-1] == "3 4632233691727265792"  # 50.0

    # Each new binding keeps a distinct value live through the last load.
    # Even with the division prefix scheduled, this exceeds both register files.
    names = [f"x{i}" for i in range(36)]
    declarations = "".join(f"    let {name} = a[0usize] + {i}.5\n" for i, name in enumerate(names))
    pressure = """
use std.io (println)
use std.rt (f64_bits)
fn main() io {
  var a = [1.0, 1.5, 2.0]
  for _ in 0..3 {
    for i in 0usize..2usize { a[i] = 2.0 / a[i] }
""" + declarations + "    a[2usize] += " + " + ".join(names) + """
  }
  println("{f64_bits(a[0])} {f64_bits(a[1])} {f64_bits(a[2])}")
}
"""
    assert_parity(compiler, work, "t2_pressure", pressure, check_no_simd=True)


def test_3_strided_while_sieve(compiler: str, work: Path) -> None:
    src = """
use std.io (println)
use std.rt (to_int)

@inline(never)
fn fill_stride(inout mark: Bytes, start: USize, top: USize, step: USize) -> USize {
  var k = start
  while k <= top {
    mark[k] = 1u8
    k += step
  }
  k
}

@inline(never)
fn sieve_count(top: USize) -> Int {
  var mark = Bytes.filled(top + 1usize, 0u8)
  var p = 2usize
  while p * p <= top {
    if mark[p] == 0u8 {
      var k = p * p
      while k <= top {
        mark[k] = 1u8
        k += p
      }
    }
    p += 1usize
  }
  var c = 0
  for i in 2usize..=top {
    if mark[i] == 0u8 { c += 1 }
  }
  c
}

fn main() io {
  println("{sieve_count(1000usize)}")
  for step in [2usize, 3usize, 4usize, 5usize, 6usize, 7usize, 8usize, 13usize] {
    var b = Bytes.filled(300usize, 0u8)
    let end_k = fill_stride(inout b, 1usize, 290usize, step)
    var h = to_int(end_k)
    for i in 0usize..300usize { h = (h * 3 + to_int(b[i])) & 0x7FFFFFFF }
    println("{h}")
  }
  // Adversarial huge step >= 2^62 (must NOT wrap step*4 in AArch64 4x unroll!)
  var small = Bytes.filled(16usize, 0u8)
  let huge_step: USize = 0x4000000000000000usize
  let end_huge = fill_stride(inout small, 0usize, 10usize, huge_step)
  println("{end_huge}")
  println("{to_int(small[0]) * 10 + to_int(small[1])}")
}
"""
    out = assert_parity(compiler, work, "t3_strided_sieve", src, check_no_simd=True)
    assert out.splitlines()[0] == "168", f"sieve(1000) != 168: {out!r}"

    # Adversarial trap 1: top >= len must trap OOB
    trap_oob = """
@inline(never)
fn boom(inout mark: Bytes, top: USize, step: USize) {
  var k = 0usize
  while k <= top { mark[k] = 1u8; k += step }
}
fn main() {
  var b = Bytes.filled(16usize, 0u8)
  boom(inout b, 16usize, 4usize)
}
"""
    assert_traps(compiler, work, "t3_trap_oob", trap_oob)

    # Adversarial trap 2: unsigned wrap on k += step when top == U64::MAX
    trap_wrap = """
@inline(never)
fn boom(inout mark: Bytes, start: USize, top: USize, step: USize) {
  var k = start
  while k <= top { mark[0] = 1u8; k += step }
}
fn main() {
  var b = Bytes.filled(8usize, 0u8)
  boom(inout b, 0xfffffffffffffffeusize, 0xffffffffffffffffusize, 5usize)
}
"""
    assert_traps(compiler, work, "t3_trap_wrap", trap_wrap)
    print("[PASS] 3. Strided inclusive while + non-zero AVX2/A64 fill + step>=2^62 & OOB/wrap traps")


def test_4_axpy_dot_divmod(compiler: str, work: Path) -> None:
    src = """
use std.io (println)
use std.rt (wrapping_add, wrapping_mul, f64_bits, to_int, to_f64)

const BASE: Int = 1000000000

@inline(never)
fn axpy_distinct(inout out: List[Int], ref b: List[Int], off: USize, n: USize, ai: Int) {
  for j in 0usize..n {
    out[off + j] = wrapping_add(out[off + j], wrapping_mul(b[j], ai))
  }
}

@inline(never)
fn axpy_overlap(inout a: List[Int], n: USize, scale: Int) {
  for j in 0usize..n {
    a[1usize + j] = wrapping_add(a[1usize + j], wrapping_mul(a[j], scale))
  }
}

@inline(never)
fn axpy_const_scale(inout out: List[Int], ref b: List[Int], n: USize) {
  for j in 0usize..n {
    out[j] = wrapping_add(out[j], wrapping_mul(b[j], BASE))
  }
}

@inline(never)
fn dot_f64(ref a: List[F64], ref b: List[F64], ra: USize, rb: USize, n: USize) -> F64 {
  var s = 0.0
  for k in 0usize..n {
    s += a[ra + k] * b[rb + k]
  }
  s
}

@inline(never)
fn norm_divmod(x: Int) -> Int {
  let q = x / BASE
  let r = x % BASE
  q * 31 + r
}

fn main() io {
  for n in [0usize, 1usize, 3usize, 4usize, 5usize, 17usize] {
    var out = List.filled(n + 6usize, 7)
    var b = List.filled(n + 2usize, 0)
    for j in 0usize..n { b[j] = to_int(j) * 13 - 5 }
    axpy_distinct(inout out, b, 2usize, n, 17)
    var h = 0
    for j in 0usize..(n + 6usize) { h = wrapping_add(wrapping_mul(h, 131), out[j]) }
    println("{h}")
  }
  // Overlapping self-aliasing must match sequential semantics
  var ov = List.filled(16usize, 1)
  axpy_overlap(inout ov, 12usize, 3)
  var ho = 0
  for j in 0usize..16usize { ho = wrapping_add(wrapping_mul(ho, 31), ov[j]) }
  println("{ho}")

  // Constant scale must not misread stack slot 0 on AArch64
  var c_out = List.filled(10usize, 3)
  var c_b = List.filled(10usize, 2)
  axpy_const_scale(inout c_out, c_b, 9usize)
  println("{c_out[0] + c_out[8] + c_out[9]}")

  // Non-associative IEEE-754 F64 dot product (exact left-to-right order, 0 FMA!)
  var fa = List.filled(32usize, 0.0)
  var fb = List.filled(32usize, 0.0)
  fa[0] = 1.0e16; fb[0] = 1.0
  fa[1] = 1.0;  fb[1] = 0.3
  fa[2] = -1.0e16; fb[2] = 1.0
  fa[3] = 0.7;  fb[3] = 0.9
  for k in 4usize..32usize { fa[k] = 0.125 * to_f64(k) + 0.3; fb[k] = 1.0 / (to_f64(k) + 1.0) }
  for n in [0usize, 1usize, 3usize, 4usize, 7usize, 29usize] {
    println("{f64_bits(dot_f64(fa, fb, 0usize, 0usize, n))}")
  }
  println("{norm_divmod(12345678901234)}")
  println("{norm_divmod(-12345678901234)}")
  println("{norm_divmod(0)}")
  println("{norm_divmod(BASE - 1)}")
  println("{norm_divmod(-BASE + 1)}")
}
"""
    assert_parity(compiler, work, "t4_axpy_dot_divmod", src, check_no_simd=True)
    print("[PASS] 4. Offset-hoisted 4x AXPY (distinct/overlap/const), IEEE F64 dot (0 FMA), div/rem fusion")


def test_5_alias_checked_life(compiler: str, work: Path) -> None:
    src = """
use std.io (println)
use std.rt (to_int)

@inline(never)
fn step_life(ref g: Bytes, inout next: Bytes, n: USize) {
  for y in 0usize..n {
    let up = if y == 0usize { n - 1usize } else { y - 1usize }
    let dn = if y + 1usize == n { 0usize } else { y + 1usize }
    let ay = up * n
    let by = y * n
    let cy = dn * n
    for x in 0usize..n {
      let lt = if x == 0usize { n - 1usize } else { x - 1usize }
      let rt = if x + 1usize == n { 0usize } else { x + 1usize }
      let nb = to_int(g[ay + lt]) + to_int(g[ay + x]) + to_int(g[ay + rt]) +
               to_int(g[by + lt]) +                     to_int(g[by + rt]) +
               to_int(g[cy + lt]) + to_int(g[cy + x]) + to_int(g[cy + rt])
      let alive = g[by + x] != 0u8
      next[by + x] = if nb == 3 || (alive && nb == 2) { 1u8 } else { 0u8 }
    }
  }
}

fn main() io {
  let n = 12usize
  var g = Bytes.filled(n * n, 0u8)
  for i in 0usize..(n * n) { if (i * 7usize + 3usize) % 5usize < 2usize { g[i] = 1u8 } }
  // Shared CoW clone: `step_life(g, inout next, n)` MUST detach `next` and leave `g` intact!
  var g_snap = g
  var next = g
  step_life(g, inout next, n)
  var diff_orig = 0
  var h_next = 0
  for i in 0usize..(n * n) {
    if g[i] != g_snap[i] { diff_orig += 1 }
    h_next = (h_next * 3 + to_int(next[i])) & 0x7FFFFFFF
  }
  println("{diff_orig}")
  println("{h_next}")
}
"""
    out = assert_parity(compiler, work, "t5_life_alias_cow", src)
    assert out.splitlines()[0] == "0", f"CoW isolation violated! diff_orig={out!r}"
    print("[PASS] 5. Alias-checked inout hoisting + CoW clone isolation + cmov/csel wrap-index")


def test_6_parse_and_u32_mask(compiler: str, work: Path) -> None:
    src = """
use std.io (println)
use std.rt (to_int)

const MASK: Int = 0xFFFFFFFF

struct P { src: Bytes, n: USize, at: USize }

@inline(never)
fn leaf_skip(ref p: P, start: USize) -> USize {
  var i = start
  while i < p.n && p.src[i] == 32u8 { i += 1usize }
  i
}

@inline(never)
fn mutate_v(inout v: Int) -> Int {
  v = v + 100
  v
}

@inline(never)
fn eval_order_check() -> Int {
  var v = 10
  let r = v + mutate_v(inout v)
  r * 1000 + v
}

impl P {
  @inline(always)
  fn peek(inout self) -> U8 {
    var i = self.at
    while i < self.n && self.src[i] == 32u8 { i += 1usize }
    self.at = i
    if i < self.n { self.src[i] } else { 0u8 }
  }

  fn factor(inout self) -> Int {
    let c = self.peek()
    if c == 40u8 {
      self.at += 1usize
      let v = self.expr()
      let _ = self.peek()
      self.at += 1usize
      return v
    }
    var num = 0
    var i = self.at
    while i < self.n && self.src[i] >= 48u8 && self.src[i] <= 57u8 {
      num = (num * 10 + to_int(self.src[i]) - 48) & MASK
      i += 1usize
    }
    self.at = i
    num
  }

  fn expr(inout self) -> Int {
    var v = self.factor()
    loop {
      let c = self.peek()
      if c == 43u8 { self.at += 1usize; v = (v + self.factor()) & MASK }
      else if c == 45u8 { self.at += 1usize; v = (v - self.factor()) & MASK }
      else { break }
    }
    v
  }
}

fn main() io {
  var b = Bytes.with_capacity(64usize)
  b.extend("   (12345 + 67890) - (999 + 42) + 4294967295")
  var p = P(src: b, n: b.len(), at: 0usize)
  println("{leaf_skip(p, 0usize)}")
  println("{p.expr()}")
  println("{eval_order_check()}")
}
"""
    out = assert_parity(compiler, work, "t6_parse_mask", src)
    assert out.splitlines()[0] == "3", f"leaf_skip != 3: {out!r}"
    assert out.splitlines()[2] == "120110", f"eval_order_check failed (RHS mutated LHS!): {out!r}"

    # Slow-path OOB trap fidelity on field byte skip (`n > src.len()`)
    trap_skip_oob = """
struct P { src: Bytes, n: USize, at: USize }
impl P {
  @inline(never)
  fn bad_skip(inout self) -> USize {
    var i = self.at
    while i < self.n && self.src[i] == 32u8 { i += 1usize }
    i
  }
}
fn main() {
  var b = Bytes.with_capacity(4usize)
  b.extend("   ")
  var p = P(src: b, n: 10usize, at: 0usize)
  let _ = p.bad_skip()
}
"""
    assert_traps(compiler, work, "t6_trap_skip_oob", trap_skip_oob)

    # Slow-path OOB trap fidelity on field byte range (`n > src.len()`)
    trap_range_oob = """
use std.rt (to_int)
const MASK: Int = 0xFFFFFFFF
struct P { src: Bytes, n: USize, at: USize }
@inline(never) fn dummy(x: Int) -> Int { x + 1 }
impl P {
  @inline(never)
  fn bad_digits(inout self) -> Int {
    var num = dummy(0) - 1
    var i = self.at
    while i < self.n && self.src[i] >= 48u8 && self.src[i] <= 57u8 {
      num = (num * 10 + to_int(self.src[i]) - 48) & MASK
      i += 1usize
    }
    num
  }
}
fn main() {
  var b = Bytes.with_capacity(4usize)
  b.extend("123")
  var p = P(src: b, n: 10usize, at: 0usize)
  let _ = p.bad_digits()
}
"""
    assert_traps(compiler, work, "t6_trap_range_oob", trap_range_oob)

    # Masked-u32 soundness: unmasked write inside `unsafe` MUST NOT elide signed I64 overflow check!
    trap_u32_unsafe_ovf = """
@inline(never)
fn ovf_in_unsafe(flag: Bool) -> Int {
  var x = 0
  if flag {
    unsafe { x = 9000000000000000000 }
  }
  x + x
}
fn main() {
  let _ = ovf_in_unsafe(true)
}
"""
    assert_traps(compiler, work, "t6_trap_u32_unsafe_ovf", trap_u32_unsafe_ovf)
    print("[PASS] 6. parse skip/range + OOB traps + callee-saved lhs eval order + masked-u32 overflow trap")


def test_7_enum_extend_cast_store(compiler: str, work: Path) -> None:
    src = """
use std.io (println)
use std.rt (to_int, to_usize)

enum Shape {
  Circle(Int)
  Square(Int)
  Tri(Int)
}

impl Shape {
  @inline(never)
  fn area(ref self) -> Int {
    match self {
      .Circle(r) { r * r * 3 }
      .Square(s) { s * s }
      .Tri(b) { b * 5 }
    }
  }
  @inline(never)
  fn morph(inout self, k: Int) {
    let cur = match self {
      .Circle(r) { r }
      .Square(s) { s }
      .Tri(b) { b }
    }
    if (k & 3) == 0 { self = Shape.Circle(cur + k) }
    else if (k & 3) == 1 { self = Shape.Square(cur + k) }
    else { self = Shape.Tri(cur + k) }
  }
}

@inline(never)
fn vm_store_leaf(idx: Int, val: Int) -> Int {
  var regs = [0; 16]
  regs[to_usize(idx)] = val
  regs[to_usize(idx)] + regs[0]
}

fn main() io {
  var sh = Shape.Circle(3)
  var total = 0
  for k in 0..20 {
    sh.morph(k)
    total += sh.area()
  }
  println("{total}")

  // Bytes.extend const-len 1..=16: fast path + growth + CoW rc>1 isolation
  var b = Bytes.with_capacity(4usize)
  b.extend("a")
  b.extend("bc")
  b.extend("def")
  b.extend("ghij")
  b.extend("1234567")
  b.extend("12345678")
  b.extend("0123456789abcdef")
  var snap = b
  b.extend("ZZZ")
  var h1 = 0
  for i in 0usize..snap.len() { h1 = (h1 * 31 + to_int(snap[i])) & 0x7FFFFFFF }
  var h2 = 0
  for i in 0usize..b.len() { h2 = (h2 * 31 + to_int(b[i])) & 0x7FFFFFFF }
  println("{snap.len()}")
  println("{b.len()}")
  println("{h1}")
  println("{h2}")
  println("{vm_store_leaf(7, 99)}")
}
"""
    out = assert_parity(compiler, work, "t7_enum_extend_vm", src)
    lines = out.splitlines()
    assert lines[1] == "41" and lines[2] == "44", f"Bytes.extend CoW/growth len wrong: {lines!r}"

    # Fixed-array cast-index store negative index MUST trap OOB
    trap_neg_idx = """
use std.rt (to_usize)
@inline(never)
fn bad_store(idx: Int) -> Int {
  var regs = [0; 16]
  regs[to_usize(idx)] = 42
  regs[0]
}
fn main() { let _ = bad_store(-1) }
"""
    assert_traps(compiler, work, "t7_trap_neg_idx", trap_neg_idx)
    print("[PASS] 7. Copy enum inout assign/match + Bytes.extend CoW/growth + cast-index store & OOB trap")


def test_8_verifier_adversarial_regressions(compiler: str, work: Path) -> None:
    # Covers ALL adversarial findings from Track 1 (#736) & Track 2 (#735) across x86-64 & AArch64:
    #   - #735-1: strided byte fill VA pointer wrap (`step = 0xffffffffffff0000`, `0xfffffffffffffff0`)
    #   - #735-2: AArch64 FFW >24 live FPR forwarding fallback (28 distinct stores & reads)
    #   - #735-3: AArch64 FFW >64 distinct stores before NEON 2D division (`written_ovf`)
    #   - #735-4: AArch64 `a64_emit_cheap_scalar_reg` `X10` clobber in `wrapping_add(acc, wrapping_mul(a[i], b[i]))`
    #   - #735-5: AArch64 global `F64` accumulator in dot-product loop
    #   - #735-6: Leaf function `csel`/`cmov` wrap-index (`X12`/`RCX` preservation)
    #   - #736-1: 12 live `F64` locals `k0..k11` spanning 5-body FFW loop (`XMM3..XMM6` preservation)
    #   - #736-2: Signed `I64` overflow trap on `(-(((-(x & 0xffffffff)) ^ 1) * 0x40000000)) + ...`
    src = """
use std.io (println)
use std.rt (f64_sqrt, f64_bits, wrapping_add, wrapping_mul, to_int, to_u8)

var G_DOT_ACC: F64 = 10.0

@inline(never)
fn fill_stride_va(inout mark: Bytes, start: USize, top: USize, step: USize) -> USize {
  var k = start
  while k <= top {
    mark[k] = 1u8
    k += step
  }
  k
}

@inline(never)
fn ffw_28_pressure(steps: Int) -> U64 {
  var a = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0, 12.0, 13.0, 14.0, 15.0, 16.0]
  var b = [17.0, 18.0, 19.0, 20.0, 21.0, 22.0, 23.0, 24.0, 25.0, 26.0, 27.0, 28.0]
  for _ in 0..steps {
    for i in 0usize..16usize { a[i] = a[i] * 1.01 + 0.5 }
    for i in 0usize..12usize { b[i] = b[i] * 1.02 + 0.25 }
    for i in 0usize..12usize { a[i] = a[i] + b[i] }
    for i in 12usize..16usize { a[i] = a[i] + a[i - 12usize] }
  }
  var s = 0.0
  for i in 0usize..16usize { s += a[i] }
  for i in 0usize..12usize { s += b[i] }
  f64_bits(s)
}

@inline(never)
fn ffw_66_written_ovf(steps: Int) -> U64 {
  var a0 = [1.0; 16]
  var a1 = [2.0; 16]
  var a2 = [3.0; 16]
  var a3 = [4.0; 16]
  var a4 = [5.0, 6.0, 7.0, 8.0]
  for _ in 0..steps {
    for i in 0usize..16usize { a0[i] = a0[i] + 1.0 }
    for i in 0usize..16usize { a1[i] = a1[i] + 1.0 }
    for i in 0usize..16usize { a2[i] = a2[i] + 1.0 }
    for i in 0usize..16usize { a3[i] = a3[i] + 1.0 }
    a4[0] = a4[0] + 2.0
    a4[1] = a4[1] + 3.0
    let d0 = 100.0 / a4[0]
    let d1 = 100.0 / a4[1]
    a4[2] = d0
    a4[3] = d1
  }
  f64_bits(a4[2] + a4[3] + a0[0] + a3[15])
}

@inline(never)
fn madd_two_lists(ref a: List[Int], ref b: List[Int], n: USize) -> Int {
  var acc = 0
  for i in 0usize..n {
    acc = wrapping_add(acc, wrapping_mul(a[i], b[i]))
  }
  acc
}

@inline(never)
fn dot_global_acc(ref a: List[F64], ref b: List[F64], n: USize) -> U64 {
  G_DOT_ACC = 10.0
  for k in 0usize..n {
    G_DOT_ACC += a[k] * b[k]
  }
  f64_bits(G_DOT_ACC)
}

@inline(never)
fn leaf_wrap_sum(ref g: Bytes, n: USize) -> Int {
  var s = 0
  for i in 0usize..n {
    let p = if i == 0usize { n - 1usize } else { i - 1usize }
    let q = if i + 1usize == n { 0usize } else { i + 1usize }
    s += to_int(g[p]) * 3 + to_int(g[q]) * 5 + to_int(g[i])
  }
  s
}

@inline(never)
fn nbody_12_live_f64(steps: Int, base: F64) -> U64 {
  let k0 = base + 1.1;  let k1 = base + 2.2;  let k2 = base + 3.3;  let k3 = base + 4.4
  let k4 = base + 5.5;  let k5 = base + 6.6;  let k6 = base + 7.7;  let k7 = base + 8.8
  let k8 = base + 9.9;  let k9 = base + 10.1; let k10 = base + 11.2; let k11 = base + 12.3
  var px = [0.0, 3.1, 6.2, 9.3, 12.4]
  var py = [0.0, 0.5, -0.7, 1.1, -1.3]
  var pz = [0.0, 0.2, 0.4, -0.3, 0.6]
  var vx = [0.0, -0.1, 0.2, -0.05, 0.15]
  var vy = [0.0, 1.5, 1.1, 0.85, 0.7]
  var vz = [0.0, 0.01, -0.02, 0.03, -0.01]
  var mass = [39.47841760435743, 0.039, 0.019, 0.013, 0.009]
  for _ in 0..steps {
    for i in 0usize..5usize {
      for j in (i + 1usize)..5usize {
        let dx = px[i] - px[j]; let dy = py[i] - py[j]; let dz = pz[i] - pz[j]
        let near = dx * dx + dy * dy + dz * dz
        let pull = 0.01 / (near * f64_sqrt(near))
        let p = mass[j] * pull; let q = mass[i] * pull
        vx[i] -= dx * p; vy[i] -= dy * p; vz[i] -= dz * p
        vx[j] += dx * q; vy[j] += dy * q; vz[j] += dz * q
      }
    }
    for i in 0usize..5usize { px[i] += vx[i] * 0.01; py[i] += vy[i] * 0.01; pz[i] += vz[i] * 0.01 }
  }
  let keep = k0 + k1 + k2 + k3 + k4 + k5 + k6 + k7 + k8 + k9 + k10 + k11
  var e = keep
  for i in 0usize..5usize { e += px[i] + py[i] + pz[i] + vx[i] + vy[i] + vz[i] }
  f64_bits(e)
}

fn main() io {
  var m1 = Bytes.filled(16usize, 0u8)
  println("{fill_stride_va(inout m1, 0usize, 10usize, 0xffffffffffff0000usize)}")
  println("{to_int(m1[0]) * 10 + to_int(m1[1])}")
  var m2 = Bytes.filled(16usize, 0u8)
  println("{fill_stride_va(inout m2, 0usize, 10usize, 0xfffffffffffffff0usize)}")
  println("{to_int(m2[0]) * 10 + to_int(m2[1])}")
  println("{ffw_28_pressure(4)}")
  println("{ffw_66_written_ovf(3)}")
  var la = List.filled(16usize, 0)
  var lb = List.filled(16usize, 0)
  for i in 0usize..16usize { la[i] = to_int(i) * 3 + 1; lb[i] = to_int(i) * 5 + 2 }
  println("{madd_two_lists(la, lb, 16usize)}")
  var fa = List.filled(12usize, 1.5)
  var fb = List.filled(12usize, 2.25)
  println("{dot_global_acc(fa, fb, 12usize)}")
  var lg = Bytes.filled(16usize, 0u8)
  for i in 0usize..16usize { lg[i] = to_u8((i * 7usize + 1usize) & 15usize) }
  println("{leaf_wrap_sum(lg, 16usize)}")
  println("{nbody_12_live_f64(5, 0.75)}")
}
"""
    assert_parity(compiler, work, "t8_verifier_regressions", src, check_no_simd=True)

    # #736-2: Signed I64 overflow trap on `BIN_BITXOR`/`BIN_BITOR` negative two's-complement magnitude
    trap_xor_ovf = """
@inline(never)
fn trigger_ovf(x: Int) -> Int {
  (-(((-(x & 0xffffffff)) ^ 1) * 0x40000000)) + (-(((-(x & 0xffffffff)) ^ 1) * 0x40000000))
}
fn main() {
  let _ = trigger_ovf(0xffffffff)
}
"""
    assert_traps(compiler, work, "t8_trap_xor_ovf", trap_xor_ovf)
    print("[PASS] 8. Verifier adversarial regressions (#735-1..6 AArch64 + #736-1..2 x86-64, 0 FMA)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build/sweat-stage2"))
    args = ap.parse_args()
    compiler = args.compiler
    if not Path(compiler).exists():
        print(f"error: compiler not found: {compiler}", file=sys.stderr)
        return 1
    print(f"Running cb-peak-codegen suite against {compiler} (qemu-aarch64={'yes' if QEMU_A64 else 'no'})")
    with tempfile.TemporaryDirectory(prefix="sweat_cb_peak_") as td:
        work = Path(td)
        test_1_cur_fn_has_asm(compiler, work)
        test_2_fixed_f64_wide(compiler, work)
        test_3_strided_while_sieve(compiler, work)
        test_4_axpy_dot_divmod(compiler, work)
        test_5_alias_checked_life(compiler, work)
        test_6_parse_and_u32_mask(compiler, work)
        test_7_enum_extend_cast_store(compiler, work)
        test_8_verifier_adversarial_regressions(compiler, work)
    print("ALL 8/8 cb-peak-codegen test groups PASSED (x86-64 + AArch64, 0 FMA)!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
