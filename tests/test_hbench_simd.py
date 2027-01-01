#!/usr/bin/env python3
"""Comprehensive soundness, parity, and codegen tests for Phase 2 general SIMD/SLP passes.

Tests all 6 optimizations under BOTH `--release` (AVX-512/AVX2/VEX-128) AND
`--release --no-simd` + `--no-opt` (scalar/SSE2 fallback), asserting bit-exact parity
(including IEEE-754 `f64_bits` with ZERO FMA contraction) and adversarial edge cases:
  1. #8 Nested-SAXPY j-strip-mine register blocking (`for` & `while`, tails, stride, aliasing, CoW, NaN/Inf, OOB, zero-FMA)
  2. #9 General F64 bounded-escape `for`/`while` SIMD (widths, max_iter=0/1/256, total_iters, FNV rh, NaN/Inf, CoW, OOB, U64 overflow, zero-FMA)
  3. #10 Safe-Bytes bitset mark & 64-bit word count/XOR + general `cmovcc` if-conversion (tails, CoW, OOB, overflow traps)
  4. #11 General 4-lane U32 ARX SLP (VEX-128 7-round permuted, AVX-512F 14-round permuted, ChaCha20 unpermuted + rotl, non-byte rotates, partial start fallback, reg preservation)
  5. #12A Nested-struct F64 N-body flattening + #12B Contiguous radix-2 FFT butterfly AVX-512/AVX2 (N=2..1024, tails, CoW, NaN/Inf, OOB, zero-FMA)
  6. #439 #6 Slice-copy fusion (1/2/4/8 B PODs, struct fields, self-overlap forward/backward fallback, CoW, OOB)

Usage:
  python3 tests/test_hbench_simd.py [--compiler ./build/sweat-stage2]
"""
import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from elf_checks import assert_zero_libc_pie

ROOT = Path(__file__).resolve().parents[1]


def _find_sym_file_offset(exe: Path, sym_name: str) -> int | None:
    nm = subprocess.run(["nm", str(exe)], capture_output=True, text=True)
    if nm.returncode != 0:
        return None
    vaddr = None
    for line in nm.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[2] == sym_name:
            vaddr = int(parts[0], 16)
            break
    if vaddr is None:
        return None
    ph = subprocess.check_output(["readelf", "-lW", str(exe)], text=True)
    for line in ph.splitlines():
        if line.strip().startswith("LOAD"):
            cols = line.split()
            off = int(cols[1], 16)
            va = int(cols[2], 16)
            fsz = int(cols[4], 16)
            if va <= vaddr < va + fsz:
                return off + (vaddr - va)
    return None


def _run_patched_cpu(exe: Path, work: Path, name: str, label: str, patch: bytes, expect_rc: int = 0) -> str | None:
    foff = _find_sym_file_offset(exe, "_SW_has_avx2")
    if foff is None:
        return None
    dst = work / f"{name}_{label}"
    shutil.copy2(exe, dst)
    data = bytearray(dst.read_bytes())
    data[foff : foff + len(patch)] = patch
    dst.write_bytes(data)
    r = subprocess.run([str(dst)], capture_output=True, text=True, timeout=60)
    assert r.returncode == expect_rc, (
        f"run {name} ({label}) rc={r.returncode} != {expect_rc}:\n"
        f"STDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}"
    )
    return r.stdout


def build_and_run(
    compiler: str,
    work: Path,
    name: str,
    src: str,
    flags: list[str],
    expect_rc: int = 0,
) -> tuple[str, str, Path]:
    sf = work / f"{name}.swt"
    tag = "_".join(f.lstrip("-") for f in flags) or "dbg"
    exe = work / f"{name}_{tag}"
    sf.write_text(src)
    b = subprocess.run(
        [compiler, "build", str(sf), "--no-cache", "--human", "-o", str(exe), *flags],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert b.returncode == 0, f"build {name} ({flags}) failed:\nSTDOUT:\n{b.stdout}\nSTDERR:\n{b.stderr}"
    ok, err = assert_zero_libc_pie(exe)
    assert ok, f"ELF invariant failed for {name} ({flags}): {err}"
    r = subprocess.run([str(exe)], capture_output=True, text=True, timeout=60)
    assert r.returncode == expect_rc, (
        f"run {name} ({flags}) rc={r.returncode} != {expect_rc}:\n"
        f"STDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}"
    )
    return r.stdout, r.stderr, exe


def check_simd_parity(
    compiler: str,
    work: Path,
    name: str,
    src: str,
    expected: str | None = None,
) -> Path:
    out_noopt, _, _ = build_and_run(compiler, work, name, src, ["--no-opt"])
    out_nosimd, _, _ = build_and_run(compiler, work, name, src, ["--release", "--no-simd"])
    out_simd, _, exe_simd = build_and_run(compiler, work, name, src, ["--release"])
    assert out_nosimd == out_noopt, (
        f"{name} --no-simd vs --no-opt mismatch:\nno-opt:\n{out_noopt}\nno-simd:\n{out_nosimd}"
    )
    assert out_simd == out_noopt, (
        f"{name} --release (SIMD) vs --no-opt mismatch:\nno-opt:\n{out_noopt}\nsimd:\n{out_simd}"
    )
    # Also verify AVX2-only (_SW_has_avx2 -> 1) and pure SSE2 (_SW_has_avx2 -> 0) bit-exact parity!
    out_avx2 = _run_patched_cpu(exe_simd, work, name, "avx2_only", b"\xb8\x01\x00\x00\x00\xc3")
    if out_avx2 is not None:
        assert out_avx2 == out_noopt, (
            f"{name} AVX2-only vs --no-opt mismatch:\nno-opt:\n{out_noopt}\navx2:\n{out_avx2}"
        )
    out_sse2 = _run_patched_cpu(exe_simd, work, name, "sse2_only", b"\x31\xc0\xc3")
    if out_sse2 is not None:
        assert out_sse2 == out_noopt, (
            f"{name} SSE2-only vs --no-opt mismatch:\nno-opt:\n{out_noopt}\nsse2:\n{out_sse2}"
        )
    if expected is not None:
        assert out_simd.strip() == expected.strip(), (
            f"{name} output mismatch:\ngot:\n{out_simd.strip()}\nexpected:\n{expected.strip()}"
        )
    return exe_simd


def check_trap_both(compiler: str, work: Path, name: str, src: str, expect_rc: int = 101) -> None:
    build_and_run(compiler, work, name, src, ["--release", "--no-simd"], expect_rc=expect_rc)
    build_and_run(compiler, work, name, src, ["--release"], expect_rc=expect_rc)


def objdump_fn(exe: Path, needle: str) -> str:
    out = subprocess.check_output(["objdump", "-d", str(exe)], text=True)
    lines = []
    cap = False
    for line in out.splitlines():
        if line.endswith(">:") and needle in line:
            cap = True
            lines.append(line)
        elif cap:
            if not line.strip():
                break
            lines.append(line)
    return "\n".join(lines)


# =============================================================================
# 1. #8 Nested-SAXPY j-strip-mine register blocking
# =============================================================================
def test_01_nested_saxpy_f64(compiler: str, work: Path) -> None:
    src = r'''module t_saxpy
use std.io (println)
use std.rt (f64_bits, f64_from_bits, to_f64, to_usize, wrapping_mul)

fn matmul_for(inout c: List[F64], ref a: List[F64], ref b: List[F64], m: USize, k_dim: USize, n: USize) {
  for i in 0usize..m {
    let ai = i * k_dim
    let ci = i * n
    for k in 0usize..k_dim {
      let aik = a[ai + k]
      let bk = k * n
      for j in 0usize..n {
        c[ci + j] = c[ci + j] + aik * b[bk + j]
      }
    }
  }
}

fn matmul_while_stride(
  inout c: List[F64], ref a: List[F64], ref b: List[F64],
  r0: USize, r1: USize, k_dim: USize, n: USize, c_stride: USize
) {
  var i = r0
  while i < r1 {
    let ai = i * k_dim
    let ci = (i - r0) * c_stride
    var k = 0usize
    while k < k_dim {
      let aik = a[ai + k]
      let bk = k * n
      var j = 0usize
      while j < n {
        c[ci + j] = c[ci + j] + aik * b[bk + j]
        j += 1usize
      }
      k += 1usize
    }
    i += 1usize
  }
}

fn matmul_self_a(inout c: List[F64], ref b: List[F64], n: USize) {
  for i in 0usize..n {
    let ai = i * n
    let ci = i * n
    for k in 0usize..n {
      let aik = c[ai + k]
      let bk = k * n
      for j in 0usize..n {
        c[ci + j] = c[ci + j] + aik * b[bk + j]
      }
    }
  }
}

fn matmul_self_b(inout c: List[F64], ref a: List[F64], n: USize) {
  for i in 0usize..n {
    let ai = i * n
    let ci = i * n
    for k in 0usize..n {
      let aik = a[ai + k]
      let bk = k * n
      for j in 0usize..n {
        c[ci + j] = c[ci + j] + aik * c[bk + j]
      }
    }
  }
}

fn hash_f64_list(ref xs: List[F64]) -> U64 {
  var h: U64 = 14695981039346656037u64
  var i = 0usize
  while i < #xs {
    h = wrapping_mul(h ^ f64_bits(xs[i]), 1099511628211u64)
    i += 1usize
  }
  h
}

fn make_mat(rows: USize, cols: USize, seed: Int) -> List[F64] {
  var out = List.filled(rows * cols, 0.0)
  var i = 0usize
  while i < rows * cols {
    let v = to_f64(((to_usize(seed) + i * 17usize) % 97usize)) * 0.125 - 5.5
    out[i] = v
    i += 1usize
  }
  out
}

fn main() io {
  // 1. All tile/tail boundary combinations (for & while)
  let dims: [USize; 10] = [1usize, 3usize, 4usize, 7usize, 8usize, 9usize, 15usize, 16usize, 31usize, 37usize]
  var di = 0usize
  while di < 10usize {
    let n = dims[di]
    let m = if di % 2usize == 0usize { n } else { 5usize }
    let k = if di % 3usize == 0usize { 1usize } else { 7usize }
    let a = make_mat(m, k, 11)
    let b = make_mat(k, n, 29)
    var c1 = List.filled(m * n, 0.25)
    matmul_for(inout c1, a, b, m, k, n)
    var c2 = List.filled(m * n, 0.25)
    matmul_while_stride(inout c2, a, b, 0usize, m, k, n, n)
    println("dim {m}x{k}x{n}: {hash_f64_list(c1)} {hash_f64_list(c2)}")
    di += 1usize
  }

  // 2. Non-zero r0 + padded c_stride > n (padding sentinels must remain untouched!)
  let a2 = make_mat(10usize, 6usize, 3)
  let b2 = make_mat(6usize, 35usize, 7)
  var c_pad = List.filled(6usize * 40usize, 999.5)
  matmul_while_stride(inout c_pad, a2, b2, 2usize, 8usize, 6usize, 35usize, 40usize)
  println("pad: {hash_f64_list(c_pad)}")

  // 3. Overlapping rows (c_stride < n) must safely fall back to exact scalar order!
  var c_ov = List.filled(6usize * 12usize + 40usize, 1.0)
  matmul_while_stride(inout c_ov, a2, b2, 0usize, 6usize, 6usize, 19usize, 11usize)
  println("ov: {hash_f64_list(c_ov)}")

  // 4. Aliasing: A == B (allowed on SIMD!) vs C == A and C == B (must fall back!)
  let sq = make_mat(17usize, 17usize, 5)
  var c_ab = List.filled(17usize * 17usize, 0.0)
  matmul_for(inout c_ab, sq, sq, 17usize, 17usize, 17usize)
  var c_alias_a = make_mat(17usize, 17usize, 5)
  let b_sq = make_mat(17usize, 17usize, 19)
  matmul_self_a(inout c_alias_a, b_sq, 17usize)
  var c_alias_b = make_mat(17usize, 17usize, 19)
  matmul_self_b(inout c_alias_b, sq, 17usize)
  println("alias: {hash_f64_list(c_ab)} {hash_f64_list(c_alias_a)} {hash_f64_list(c_alias_b)}")

  // 5. Shared CoW List[F64] (rc > 1) must NOT mutate snapshot!
  var c_cow = List.filled(16usize * 16usize, 3.0)
  let snap = c_cow
  matmul_for(inout c_cow, make_mat(16usize, 4usize, 1), make_mat(4usize, 16usize, 2), 16usize, 4usize, 16usize)
  println("cow: {hash_f64_list(c_cow)} {hash_f64_list(snap)}")

  // 6. Strict IEEE-754 non-FMA exactness + NaN / Inf / -0.0!
  // a = 1 + 2^-27, b = 1 - 2^-27 -> exact product is 1 - 2^-54; rounded F64 is 1.0.
  // Adding c = -1.0 yields exact 0.0 without FMA, whereas FMA yields -2^-54!
  let one_p = 1.0 + f64_from_bits(0x3e40000000000000u64)
  let one_m = 1.0 - f64_from_bits(0x3e40000000000000u64)
  let nan_v = f64_from_bits(0x7ff8000000000001u64)
  let inf_v = f64_from_bits(0x7ff0000000000000u64)
  let neg0 = f64_from_bits(0x8000000000000000u64)
  var fa = List.filled(8usize * 2usize, one_p)
  var fb = List.filled(2usize * 33usize, one_m)
  var fc = List.filled(8usize * 33usize, -1.0)
  fa[1] = 0.0; fa[3] = nan_v; fa[5] = inf_v; fa[7] = neg0
  fb[0] = one_m; fb[33] = 0.0; fb[34] = neg0; fb[35] = 1.0
  matmul_for(inout fc, fa, fb, 8usize, 2usize, 33usize)
  println("ieee: {f64_bits(fc[0])} {f64_bits(fc[32])} {hash_f64_list(fc)}")

  // 7. Empty loops (m=0, k=0, n=0, r0 >= r1)
  var c_emp = List.filled(16usize, 7.0)
  matmul_for(inout c_emp, fa, fb, 0usize, 2usize, 4usize)
  matmul_for(inout c_emp, fa, fb, 4usize, 0usize, 4usize)
  matmul_for(inout c_emp, fa, fb, 4usize, 2usize, 0usize)
  matmul_while_stride(inout c_emp, fa, fb, 5usize, 3usize, 2usize, 4usize, 4usize)
  println("empty: {hash_f64_list(c_emp)}")
}
'''
    exe = check_simd_parity(compiler, work, "t_saxpy", src)
    dis = objdump_fn(exe, "matmul_for")
    assert "vmulpd" in dis and "vaddpd" in dis, f"Expected AVX vmulpd/vaddpd in matmul_for:\n{dis[:1200]}"
    assert "vfmadd" not in dis, f"FORBIDDEN FMA contraction in matmul_for:\n{dis[:1200]}"

    oob_src = r'''module t_saxpy_oob
fn main() {
  var c = List.filled(10usize, 0.0)
  let a = List.filled(16usize, 1.0)
  let b = List.filled(16usize, 1.0)
  for i in 0usize..4usize {
    let ai = i * 4usize
    let ci = i * 4usize
    for k in 0usize..4usize {
      let aik = a[ai + k]
      let bk = k * 4usize
      for j in 0usize..4usize {
        c[ci + j] = c[ci + j] + aik * b[bk + j]
      }
    }
  }
}
'''
    check_trap_both(compiler, work, "t_saxpy_oob", oob_src, expect_rc=101)

    # Regression #1a: unused leading row binding with underflow must still trap!
    dead_r0_src = r'''module t_saxpy_dead_r0
fn main() {
  var c = List.filled(64usize, 0.0)
  let a = List.filled(64usize, 1.0)
  let b = List.filled(64usize, 1.0)
  for i in 0usize..4usize {
    let _dead = (i - 10usize) * 4usize
    let row = i * 4usize
    for k in 0usize..4usize {
      let aik = a[row + k]
      let bk = k * 4usize
      for j in 0usize..4usize {
        c[row + j] = c[row + j] + aik * b[bk + j]
      }
    }
  }
}
'''
    check_trap_both(compiler, work, "t_saxpy_dead_r0", dead_r0_src, expect_rc=101)

    # Regression #1b: unused leading b_row binding with overflow must still trap!
    dead_br_src = r'''module t_saxpy_dead_br
fn main() {
  var c = List.filled(64usize, 0.0)
  let a = List.filled(64usize, 1.0)
  let b = List.filled(64usize, 1.0)
  for i in 0usize..4usize {
    let row = i * 4usize
    for k in 0usize..4usize {
      let aik = a[row + k]
      let _dead_b = k * 0x8000000000000000usize
      for j in 0usize..4usize {
        c[row + j] += aik * b[k * 4usize + j]
      }
    }
  }
}
'''
    check_trap_both(compiler, work, "t_saxpy_dead_br", dead_br_src, expect_rc=101)

    # Regression #2: loop-variant stride referencing inner let binding (crow -> brow/arow) must NOT hoist!
    var_stride_src = r'''module t_saxpy_var_stride
use std.io (println)
use std.rt (f64_bits, to_f64, wrapping_mul)

fn hash_f64(ref xs: List[F64]) -> U64 {
  var h: U64 = 14695981039346656037u64
  var i = 0usize
  while i < #xs { h = wrapping_mul(h ^ f64_bits(xs[i]), 1099511628211u64); i += 1usize }
  h
}

fn main() io {
  var a = List.filled(256usize, 0.0)
  var b = List.filled(256usize, 0.0)
  var i = 0usize
  while i < 256usize { a[i] = to_f64(i % 13usize) * 0.25; b[i] = to_f64((i * 5usize) % 11usize) * 0.5; i += 1usize }
  var c1 = List.filled(64usize, 1.0)
  for r in 0usize..4usize {
    let crow = r * 4usize
    for k in 0usize..4usize {
      let aik = a[crow + k]
      let brow = k * crow
      for j in 0usize..4usize {
        c1[crow + j] = c1[crow + j] + aik * b[brow + j]
      }
    }
  }
  var c2 = List.filled(64usize, 1.0)
  for r in 0usize..4usize {
    let crow = r * 4usize
    let arow = r * crow
    for k in 0usize..4usize {
      let aik = a[arow + k]
      let brow = k * 4usize
      for j in 0usize..4usize {
        c2[crow + j] = c2[crow + j] + aik * b[brow + j]
      }
    }
  }
  println("{hash_f64(c1)} {hash_f64(c2)}")
}
'''
    check_simd_parity(compiler, work, "t_saxpy_var_stride", var_stride_src)
    print("  [PASS] 01 nested SAXPY F64 (for/while, tails, stride, alias, CoW, NaN/Inf, zero-FMA, OOB, dead-let/variant-stride)")


# =============================================================================
# 2. #9 General F64 bounded-escape `for` / `while` SIMD
# =============================================================================
def test_02_escape_f64_loop(compiler: str, work: Path) -> None:
    src = r'''module t_escape
use std.io (println)
use std.rt (f64_from_bits, to_f64, to_u8, to_u64, wrapping_add, wrapping_mul)

fn mandel_for(w: USize, max_iter: Int, ci: F64, step: F64, bias: F64) -> (U64, U64) {
  let row_bytes = (w + 7usize) >> 3usize
  let row_off = 3usize
  var img = Bytes.filled(row_off + row_bytes, 0x5au8)
  var inside: U64 = 0u64
  var bit_acc: U8 = 0u8
  for x in 0usize..w {
    let cr = to_f64(x) * step - bias
    var zr = 0.0
    var zi = 0.0
    var iter = 0
    while iter < max_iter {
      let zr2 = zr * zr
      let zi2 = zi * zi
      if zr2 + zi2 > 4.0 { break }
      zi = 2.0 * zr * zi + ci
      zr = zr2 - zi2 + cr
      iter += 1
    }
    bit_acc = bit_acc << 1u8
    if iter == max_iter {
      bit_acc = bit_acc | 1u8
      inside += 1u64
    }
    if (x & 7usize) == 7usize {
      img[row_off + (x >> 3usize)] = bit_acc
      bit_acc = 0u8
    }
  }
  if (w & 7usize) != 0usize {
    img[row_off + (w >> 3usize)] = bit_acc << to_u8(8usize - (w & 7usize))
  }
  var h: U64 = 14695981039346656037u64
  var i = 0usize
  while i < row_off + row_bytes {
    h = wrapping_mul(h ^ to_u64(img[i]), 1099511628211u64)
    i += 1usize
  }
  (inside, h)
}

fn mandel_while_fnv(w: USize, max_iter: Int, ci: F64, step: F64, bias: F64, bound: F64) -> (U64, U64, U64) {
  let row_bytes = (w + 7usize) >> 3usize
  let row_off = 2usize
  var img = Bytes.filled(row_off + row_bytes, 0u8)
  var inside: U64 = 0u64
  var total_iters: U64 = 0u64
  var rh: U64 = 14695981039346656037u64
  var bit_acc: U8 = 0u8
  var x = 0usize
  while x < w {
    let cr = to_f64(x) * step + bias
    var zr = 0.0
    var zi = 0.0
    var iter = 0
    while iter < max_iter {
      let zr2 = zr * zr
      let zi2 = zi * zi
      if zr2 + zi2 > bound { break }
      zi = 2.0 * zr * zi + ci
      zr = zr2 - zi2 + cr
      iter += 1
    }
    total_iters += to_u64(iter)
    bit_acc = bit_acc << 1u8
    if iter == max_iter {
      bit_acc = bit_acc | 1u8
      inside += 1u64
    }
    if (x & 7usize) == 7usize {
      img[row_off + (x >> 3usize)] = bit_acc
      rh = wrapping_mul(rh ^ to_u64(bit_acc), 1099511628211u64)
      bit_acc = 0u8
    }
    x += 1usize
  }
  if (w & 7usize) != 0usize {
    let tail = bit_acc << to_u8(8usize - (w & 7usize))
    img[row_off + (w >> 3usize)] = tail
    rh = wrapping_mul(rh ^ to_u64(tail), 1099511628211u64)
  }
  (inside, total_iters, rh)
}

fn mandel_cow(w: USize) -> (U64, U64) {
  let rb = (w + 7usize) >> 3usize
  let row_off = 0usize
  var img = Bytes.filled(rb, 0x5au8)
  let snap = img
  var inside: U64 = 0u64
  var bit_acc: U8 = 0u8
  for x in 0usize..w {
    let cr = to_f64(x) * (2.0 / to_f64(w)) - 1.5
    var zr = 0.0
    var zi = 0.0
    var iter = 0
    while iter < 40 {
      let zr2 = zr * zr
      let zi2 = zi * zi
      if zr2 + zi2 > 4.0 { break }
      zi = 2.0 * zr * zi + 0.1
      zr = zr2 - zi2 + cr
      iter += 1
    }
    bit_acc = bit_acc << 1u8
    if iter == 40 { bit_acc = bit_acc | 1u8; inside += 1u64 }
    if (x & 7usize) == 7usize { img[row_off + (x >> 3usize)] = bit_acc; bit_acc = 0u8 }
  }
  var hs: U64 = 0u64
  var i = 0usize
  while i < rb { hs = wrapping_add(wrapping_mul(hs, 131u64), to_u64(snap[i])); i += 1usize }
  (inside, hs)
}

fn main() io {
  let ws: [USize; 11] = [1usize, 7usize, 8usize, 9usize, 15usize, 16usize, 17usize, 24usize, 31usize, 33usize, 64usize]
  var wi = 0usize
  while wi < 11usize {
    let w = ws[wi]
    let step = 2.0 / to_f64(w)
    let (a, h) = mandel_for(w, 50, -0.35, step, 1.5)
    let (b, ti, rh) = mandel_while_fnv(w, 50, 0.25, step, -1.5, 4.0)
    println("w={w}: {a} {h} | {b} {ti} {rh}")
    wi += 1usize
  }
  // Edge max_iter: 0, 1, 2, 256
  let (i0, t0, r0) = mandel_while_fnv(32usize, 0, 0.0, 0.1, -1.5, 4.0)
  let (i1, t1, r1) = mandel_while_fnv(32usize, 1, 0.0, 0.1, -1.5, 4.0)
  let (i2, t2, r2) = mandel_while_fnv(32usize, 2, 0.0, 0.1, -1.5, 4.0)
  let (i3, t3, r3) = mandel_while_fnv(32usize, 256, 0.0, 0.08, -1.5, 4.0)
  println("iters: {i0} {t0} {r0} | {i1} {t1} {r1} | {i2} {t2} {r2} | {i3} {t3} {r3}")
  // NaN / Inf in ci and bound
  let nan_v = f64_from_bits(0x7ff8000000000001u64)
  let inf_v = f64_from_bits(0x7ff0000000000000u64)
  let (na, nt, nr) = mandel_while_fnv(24usize, 12, nan_v, 0.1, -1.0, 4.0)
  let (ia, it, ir) = mandel_while_fnv(24usize, 12, inf_v, 0.1, -1.0, 4.0)
  let (ba, bt, br) = mandel_while_fnv(24usize, 12, 0.1, 0.1, -1.0, nan_v)
  println("naninf: {na} {nt} {nr} | {ia} {it} {ir} | {ba} {bt} {br}")
  // CoW
  let (ci_c, cs) = mandel_cow(32usize)
  println("cow: {ci_c} {cs}")
}
'''
    exe = check_simd_parity(compiler, work, "t_escape", src)
    dis = objdump_fn(exe, "mandel_while_fnv")
    assert "vmulpd" in dis and "vaddpd" in dis, f"Expected AVX vmulpd/vaddpd in mandel_while_fnv:\n{dis[:1200]}"
    assert "vfmadd" not in dis, f"FORBIDDEN FMA contraction in mandel_while_fnv:\n{dis[:1200]}"

    oob_src = r'''module t_escape_oob
use std.rt (to_f64)
fn main() {
  var img = Bytes.filled(2usize, 0u8)
  var inside: U64 = 0u64
  var bit_acc: U8 = 0u8
  let row_off = 0usize
  for x in 0usize..32usize {
    let cr = to_f64(x) * 0.1 - 1.5
    var zr = 0.0; var zi = 0.0; var iter = 0
    while iter < 20 {
      let zr2 = zr * zr; let zi2 = zi * zi
      if zr2 + zi2 > 4.0 { break }
      zi = 2.0 * zr * zi + 0.0; zr = zr2 - zi2 + cr; iter += 1
    }
    bit_acc = bit_acc << 1u8
    if iter == 20 { bit_acc = bit_acc | 1u8; inside += 1u64 }
    if (x & 7usize) == 7usize { img[row_off + (x >> 3usize)] = bit_acc; bit_acc = 0u8 }
  }
}
'''
    check_trap_both(compiler, work, "t_escape_oob", oob_src, expect_rc=101)

    ovf_src = r'''module t_escape_ovf
use std.rt (to_f64)
fn main() {
  var img = Bytes.filled(4usize, 0u8)
  var inside: U64 = 18446744073709551610u64
  var bit_acc: U8 = 0u8
  let row_off = 0usize
  for x in 0usize..32usize {
    let cr = to_f64(x) * 0.01 - 0.1
    var zr = 0.0; var zi = 0.0; var iter = 0
    while iter < 10 {
      let zr2 = zr * zr; let zi2 = zi * zi
      if zr2 + zi2 > 4.0 { break }
      zi = 2.0 * zr * zi + 0.0; zr = zr2 - zi2 + cr; iter += 1
    }
    bit_acc = bit_acc << 1u8
    if iter == 10 { bit_acc = bit_acc | 1u8; inside += 1u64 }
    if (x & 7usize) == 7usize { img[row_off + (x >> 3usize)] = bit_acc; bit_acc = 0u8 }
  }
}
'''
    check_trap_both(compiler, work, "t_escape_ovf", ovf_src, expect_rc=101)

    # Regression #3: loop-variant escape bound referencing inner cr/zr/zi/zr2/zi2 must NOT hoist!
    var_bound_src = r'''module t_escape_var_bound
use std.io (println)
use std.rt (to_f64, to_u64)

fn main() io {
  let w = 32usize
  let row_off = 0usize
  var img = Bytes.filled(4usize, 0u8)
  var inside: U64 = 0u64
  var bit_acc: U8 = 0u8
  for x in 0usize..w {
    let cr = to_f64(x) * 0.25 + 0.5
    var zr = 0.0
    var zi = 0.0
    var iter = 0
    while iter < 12 {
      let zr2 = zr * zr
      let zi2 = zi * zi
      if zr2 + zi2 > cr { break }
      zi = 2.0 * zr * zi + 0.1
      zr = zr2 - zi2 + cr
      iter += 1
    }
    bit_acc = bit_acc << 1u8
    if iter == 12 { bit_acc = bit_acc | 1u8; inside += 1u64 }
    if (x & 7usize) == 7usize { img[row_off + (x >> 3usize)] = bit_acc; bit_acc = 0u8 }
  }
  println("{inside} {to_u64(img[0])} {to_u64(img[1])} {to_u64(img[2])} {to_u64(img[3])}")
}
'''
    check_simd_parity(compiler, work, "t_escape_var_bound", var_bound_src)
    print("  [PASS] 02 bounded-escape F64 SIMD (for/while, widths, iters, NaN/Inf, CoW, zero-FMA, OOB, overflow, variant-bound)")


# =============================================================================
# 3. #10 Safe-Bytes bitset mark & 64-bit word count/XOR + general cmovcc
# =============================================================================
def test_03_bitset_and_cmovcc(compiler: str, work: Path) -> None:
    src = r'''module t_bitset_cmov
use std.io (println)
use std.rt (to_u8, to_u64, zeroed_bytes, wrapping_add, wrapping_mul)

fn run_sieve(limit: USize) -> (U64, U64) {
  let max_k = (limit - 1usize) >> 1usize
  let nbytes = (max_k >> 3usize) + 1usize
  var bits = zeroed_bytes(nbytes)
  var k = 1usize
  while ((k << 1usize) + 1usize) * ((k << 1usize) + 1usize) <= limit {
    let p = (k << 1usize) + 1usize
    let b = bits[k >> 3usize]
    if ((b >> to_u8(k & 7usize)) & 1u8) == 0u8 {
      var j = (p * p - 1usize) >> 1usize
      while j <= max_k {
        let idx = j >> 3usize
        let mask = to_u8(1usize << (j & 7usize))
        bits[idx] = bits[idx] | mask
        j += p
      }
    }
    k += 1usize
  }
  var count = 1u64
  var xsum = 2u64
  var i = 1usize
  while i <= max_k {
    let b = bits[i >> 3usize]
    if ((b >> to_u8(i & 7usize)) & 1u8) == 0u8 {
      count += 1u64
      xsum = xsum ^ to_u64((i << 1usize) + 1usize)
    }
    i += 1usize
  }
  (count, xsum)
}

@inline(never)
fn test_cmov_ops(n: U64) -> (U64, U64, U64, U64) {
  var a: U64 = 0u64
  var b: U64 = 0x5555555555555555u64
  var c: U64 = 0xffffffffffffffffu64
  var cnt: U64 = 0u64
  var i: U64 = 0u64
  while i < n {
    let m = (i * 2654435761u64) >> 17u64
    if (m & 1u64) == 0u64 {
      a = a | (1u64 << (i & 63u64))
    }
    if (m & 3u64) != 0u64 {
      b = b ^ (i * 13u64 + 7u64)
    }
    if i > 10u64 && (m & 7u64) == 3u64 {
      let mask = 0xffffffffffffffffu64 ^ (1u64 << (i & 63u64))
      c = c & mask
    }
    if (m & 1u64) == 1u64 {
      cnt += 1u64
      b = b ^ ((i << 1u64) + 1u64)
    }
    i += 1u64
  }
  (a, b, c, cnt)
}

fn test_cow_mark(max_k: USize, step: USize) -> (U64, U64) {
  let nbytes = (max_k >> 3usize) + 1usize
  var bs = zeroed_bytes(nbytes)
  let snap = bs
  var j = 3usize
  while j <= max_k {
    let idx = j >> 3usize
    let mask = to_u8(1usize << (j & 7usize))
    bs[idx] = bs[idx] | mask
    j += step
  }
  var h1: U64 = 0u64
  var h2: U64 = 0u64
  var i = 0usize
  while i < nbytes {
    h1 = wrapping_add(wrapping_mul(h1, 131u64), to_u64(bs[i]))
    h2 = wrapping_add(wrapping_mul(h2, 131u64), to_u64(snap[i]))
    i += 1usize
  }
  (h1, h2)
}

fn main() io {
  let limits: [USize; 10] = [3usize, 15usize, 17usize, 127usize, 129usize, 131usize, 257usize, 1025usize, 4099usize, 10000usize]
  var li = 0usize
  while li < 10usize {
    let (cnt, xs) = run_sieve(limits[li])
    println("sieve {limits[li]}: {cnt} {xs}")
    li += 1usize
  }
  let (a, b, c, cnt) = test_cmov_ops(200u64)
  println("cmov: {a} {b} {c} {cnt}")
  let (h1, h2) = test_cow_mark(513usize, 7usize)
  println("cow: {h1} {h2}")
}
'''
    exe = check_simd_parity(compiler, work, "t_bitset_cmov", src)
    dis_cmov = objdump_fn(exe, "test_cmov_ops")
    assert "cmov" in dis_cmov, f"Expected cmovcc in test_cmov_ops:\n{dis_cmov[:1200]}"
    dis_sieve = objdump_fn(exe, "run_sieve")
    assert "popcnt" in dis_sieve and "rol" in dis_sieve, f"Expected popcnt AND rol bitset loops in run_sieve:\n{dis_sieve[:1500]}"

    oob_mark = r'''module t_bs_oob
use std.rt (to_u8, zeroed_bytes)
fn main() {
  var bs = zeroed_bytes(4usize)
  var j = 1usize
  while j <= 40usize {
    let idx = j >> 3usize
    let mask = to_u8(1usize << (j & 7usize))
    bs[idx] = bs[idx] | mask
    j += 3usize
  }
}
'''
    check_trap_both(compiler, work, "t_bs_oob", oob_mark, expect_rc=101)

    ovf_cnt = r'''module t_cmov_ovf
fn main() {
  var cnt: U64 = 18446744073709551614u64
  var dst: U64 = 0u64
  var i: U64 = 0u64
  while i < 10u64 {
    if (i & 1u64) == 0u64 {
      cnt += 1u64
      dst = dst ^ ((i << 1u64) + 1u64)
    }
    i += 1u64
  }
}
'''
    check_trap_both(compiler, work, "t_cmov_ovf", ovf_cnt, expect_rc=101)
    print("  [PASS] 03 safe-Bytes bitset mark/count+XOR & general cmovcc (tails, CoW, OOB, overflow)")


# =============================================================================
# 4. #11 General 4-lane U32 ARX SLP (VEX-128, AVX-512F >12r, unpermuted, rotl)
# =============================================================================
def test_04_arx4_u32_slp(compiler: str, work: Path) -> None:
    src = r'''module t_arx4
use std.io (println)
use std.rt (wrapping_add, wrapping_mul, rotr, rotl, f64_bits, to_u32, to_u64)

fn blake3_7r(seed: U32, r_start: Int) -> (U64, U64) {
  var s0 = 0x6A09E667u32 ^ seed
  var s1 = 0xBB67AE85u32
  var s2 = 0x3C6EF372u32
  var s3 = 0xA54FF53Au32
  var s4 = 0x510E527Fu32
  var s5 = 0x9B05688Cu32
  var s6 = 0x1F83D9ABu32
  var s7 = 0x5BE0CD19u32
  var s8 = 0x00000000u32
  var s9 = 0xffffffffu32
  var s10 = 0x80000000u32
  var s11 = 0x7fffffffu32
  var s12 = 1u32
  var s13 = 2u32
  var s14 = 64u32
  var s15 = 11u32
  var m0 = wrapping_add(seed, 1u32); var m1 = wrapping_add(seed, 2u32); var m2 = wrapping_add(seed, 3u32); var m3 = wrapping_add(seed, 4u32)
  var m4 = wrapping_add(seed, 5u32); var m5 = wrapping_add(seed, 6u32); var m6 = wrapping_add(seed, 7u32); var m7 = wrapping_add(seed, 8u32)
  var m8 = wrapping_add(seed, 9u32); var m9 = wrapping_add(seed, 10u32); var m10 = wrapping_add(seed, 11u32); var m11 = wrapping_add(seed, 12u32)
  var m12 = wrapping_add(seed, 13u32); var m13 = wrapping_add(seed, 14u32); var m14 = wrapping_add(seed, 15u32); var m15 = wrapping_add(seed, 16u32)
  let guard_f = 3.141592653589793
  var r = r_start
  while r < 7 {
    s0 = wrapping_add(wrapping_add(s0, s4), m0); s12 = rotr(s12 ^ s0, 16u32); s8 = wrapping_add(s8, s12); s4 = rotr(s4 ^ s8, 12u32)
    s0 = wrapping_add(wrapping_add(s0, s4), m1); s12 = rotr(s12 ^ s0, 8u32); s8 = wrapping_add(s8, s12); s4 = rotr(s4 ^ s8, 7u32)
    s1 = wrapping_add(wrapping_add(s1, s5), m2); s13 = rotr(s13 ^ s1, 16u32); s9 = wrapping_add(s9, s13); s5 = rotr(s5 ^ s9, 12u32)
    s1 = wrapping_add(wrapping_add(s1, s5), m3); s13 = rotr(s13 ^ s1, 8u32); s9 = wrapping_add(s9, s13); s5 = rotr(s5 ^ s9, 7u32)
    s2 = wrapping_add(wrapping_add(s2, s6), m4); s14 = rotr(s14 ^ s2, 16u32); s10 = wrapping_add(s10, s14); s6 = rotr(s6 ^ s10, 12u32)
    s2 = wrapping_add(wrapping_add(s2, s6), m5); s14 = rotr(s14 ^ s2, 8u32); s10 = wrapping_add(s10, s14); s6 = rotr(s6 ^ s10, 7u32)
    s3 = wrapping_add(wrapping_add(s3, s7), m6); s15 = rotr(s15 ^ s3, 16u32); s11 = wrapping_add(s11, s15); s7 = rotr(s7 ^ s11, 12u32)
    s3 = wrapping_add(wrapping_add(s3, s7), m7); s15 = rotr(s15 ^ s3, 8u32); s11 = wrapping_add(s11, s15); s7 = rotr(s7 ^ s11, 7u32)

    s0 = wrapping_add(wrapping_add(s0, s5), m8); s15 = rotr(s15 ^ s0, 16u32); s10 = wrapping_add(s10, s15); s5 = rotr(s5 ^ s10, 12u32)
    s0 = wrapping_add(wrapping_add(s0, s5), m9); s15 = rotr(s15 ^ s0, 8u32); s10 = wrapping_add(s10, s15); s5 = rotr(s5 ^ s10, 7u32)
    s1 = wrapping_add(wrapping_add(s1, s6), m10); s12 = rotr(s12 ^ s1, 16u32); s11 = wrapping_add(s11, s12); s6 = rotr(s6 ^ s11, 12u32)
    s1 = wrapping_add(wrapping_add(s1, s6), m11); s12 = rotr(s12 ^ s1, 8u32); s11 = wrapping_add(s11, s12); s6 = rotr(s6 ^ s11, 7u32)
    s2 = wrapping_add(wrapping_add(s2, s7), m12); s13 = rotr(s13 ^ s2, 16u32); s8 = wrapping_add(s8, s13); s7 = rotr(s7 ^ s8, 12u32)
    s2 = wrapping_add(wrapping_add(s2, s7), m13); s13 = rotr(s13 ^ s2, 8u32); s8 = wrapping_add(s8, s13); s7 = rotr(s7 ^ s8, 7u32)
    s3 = wrapping_add(wrapping_add(s3, s4), m14); s14 = rotr(s14 ^ s3, 16u32); s9 = wrapping_add(s9, s14); s4 = rotr(s4 ^ s9, 12u32)
    s3 = wrapping_add(wrapping_add(s3, s4), m15); s14 = rotr(s14 ^ s3, 8u32); s9 = wrapping_add(s9, s14); s4 = rotr(s4 ^ s9, 7u32)

    if r < 6 {
      let t0 = m2; let t1 = m6; let t2 = m3; let t3 = m10
      let t4 = m7; let t5 = m0; let t6 = m4; let t7 = m13
      let t8 = m1; let t9 = m11; let t10 = m12; let t11 = m5
      let t12 = m9; let t13 = m14; let t14 = m15; let t15 = m8
      m0 = t0; m1 = t1; m2 = t2; m3 = t3
      m4 = t4; m5 = t5; m6 = t6; m7 = t7
      m8 = t8; m9 = t9; m10 = t10; m11 = t11
      m12 = t12; m13 = t13; m14 = t14; m15 = t15
    }
    r += 1
  }
  // Check BOTH all 16 state words AND all 16 permuted message words + live F64!
  let hs = wrapping_add(
    wrapping_add(
      wrapping_mul(to_u64(s0 ^ s1 ^ s2 ^ s3), 131u64),
      wrapping_mul(to_u64(s4 ^ s5 ^ s6 ^ s7), 257u64)
    ),
    wrapping_add(
      wrapping_mul(to_u64(s8 ^ s9 ^ s10 ^ s11), 65537u64),
      to_u64(s12 ^ s13 ^ s14 ^ s15)
    )
  ) ^ f64_bits(guard_f)
  let hm = wrapping_add(
    wrapping_add(wrapping_mul(to_u64(m0), 3u64), wrapping_mul(to_u64(m1), 5u64)),
    wrapping_add(wrapping_mul(to_u64(m2), 7u64), wrapping_mul(to_u64(m3), 11u64))
  ) ^ wrapping_add(
    wrapping_add(wrapping_mul(to_u64(m4), 13u64), wrapping_mul(to_u64(m5), 17u64)),
    wrapping_add(wrapping_mul(to_u64(m6), 19u64), wrapping_mul(to_u64(m7), 23u64))
  ) ^ wrapping_add(
    wrapping_add(wrapping_mul(to_u64(m8), 29u64), wrapping_mul(to_u64(m9), 31u64)),
    wrapping_add(wrapping_mul(to_u64(m10), 37u64), wrapping_mul(to_u64(m11), 41u64))
  ) ^ wrapping_add(
    wrapping_add(wrapping_mul(to_u64(m12), 43u64), wrapping_mul(to_u64(m13), 47u64)),
    wrapping_add(wrapping_mul(to_u64(m14), 53u64), wrapping_mul(to_u64(m15), 59u64))
  )
  (hs, hm)
}

fn permuted_14r_avx512(seed: U32) -> (U64, U64) {
  var s0 = 1u32 ^ seed; var s1 = 2u32; var s2 = 3u32; var s3 = 4u32
  var s4 = 5u32; var s5 = 6u32; var s6 = 7u32; var s7 = 8u32
  var s8 = 9u32; var s9 = 10u32; var s10 = 11u32; var s11 = 12u32
  var s12 = 13u32; var s13 = 14u32; var s14 = 15u32; var s15 = 16u32
  var m0 = wrapping_add(0x11111111u32, seed); var m1 = 0x22222222u32; var m2 = 0x33333333u32; var m3 = 0x44444444u32
  var m4 = 0x55555555u32; var m5 = 0x66666666u32; var m6 = 0x77777777u32; var m7 = 0x88888888u32
  var r = 0
  while r < 14 {
    s0 = wrapping_add(wrapping_add(s0, s4), m0); s12 = rotr(s12 ^ s0, 16u32); s8 = wrapping_add(s8, s12); s4 = rotr(s4 ^ s8, 13u32)
    s1 = wrapping_add(wrapping_add(s1, s5), m1); s13 = rotr(s13 ^ s1, 16u32); s9 = wrapping_add(s9, s13); s5 = rotr(s5 ^ s9, 13u32)
    s2 = wrapping_add(wrapping_add(s2, s6), m2); s14 = rotr(s14 ^ s2, 16u32); s10 = wrapping_add(s10, s14); s6 = rotr(s6 ^ s10, 13u32)
    s3 = wrapping_add(wrapping_add(s3, s7), m3); s15 = rotr(s15 ^ s3, 16u32); s11 = wrapping_add(s11, s15); s7 = rotr(s7 ^ s11, 13u32)

    s0 = wrapping_add(wrapping_add(s0, s5), m4); s15 = rotr(s15 ^ s0, 8u32); s10 = wrapping_add(s10, s15); s5 = rotr(s5 ^ s10, 5u32)
    s1 = wrapping_add(wrapping_add(s1, s6), m5); s12 = rotr(s12 ^ s1, 8u32); s11 = wrapping_add(s11, s12); s6 = rotr(s6 ^ s11, 5u32)
    s2 = wrapping_add(wrapping_add(s2, s7), m6); s13 = rotr(s13 ^ s2, 8u32); s8 = wrapping_add(s8, s13); s7 = rotr(s7 ^ s8, 5u32)
    s3 = wrapping_add(wrapping_add(s3, s4), m7); s14 = rotr(s14 ^ s3, 8u32); s9 = wrapping_add(s9, s14); s4 = rotr(s4 ^ s9, 5u32)

    if r < 13 {
      let t0 = m1; let t1 = m2; let t2 = m3; let t3 = m4
      let t4 = m5; let t5 = m6; let t6 = m7; let t7 = m0
      m0 = t0; m1 = t1; m2 = t2; m3 = t3
      m4 = t4; m5 = t5; m6 = t6; m7 = t7
    }
    r += 1
  }
  let hs = wrapping_add(
    wrapping_add(to_u64(s0), wrapping_mul(to_u64(s5), 7u64)),
    wrapping_add(wrapping_mul(to_u64(s10), 19u64), wrapping_mul(to_u64(s15), 37u64))
  )
  let hm = wrapping_add(
    wrapping_add(to_u64(m0), wrapping_mul(to_u64(m3), 11u64)),
    wrapping_mul(to_u64(m7), 29u64)
  )
  (hs, hm)
}

fn chacha20_unpermuted(seed: U32) -> U64 {
  var s0 = 0x61707865u32; var s1 = 0x3320646eu32; var s2 = 0x79622d32u32; var s3 = 0x6b206574u32
  var s4 = seed; var s5 = wrapping_add(seed, 1u32); var s6 = wrapping_add(seed, 2u32); var s7 = wrapping_add(seed, 3u32)
  var s8 = seed ^ 0xffffffffu32; var s9 = 0x80000000u32; var s10 = 0x7fffffffu32; var s11 = 0u32
  var s12 = 1u32; var s13 = 2u32; var s14 = 3u32; var s15 = 4u32
  var r = 0
  while r < 10 {
    s0 = wrapping_add(s0, s4); s12 = rotl(s12 ^ s0, 16u32); s8 = wrapping_add(s8, s12); s4 = rotl(s4 ^ s8, 12u32)
    s0 = wrapping_add(s0, s4); s12 = rotl(s12 ^ s0, 8u32);  s8 = wrapping_add(s8, s12); s4 = rotl(s4 ^ s8, 7u32)
    s1 = wrapping_add(s1, s5); s13 = rotl(s13 ^ s1, 16u32); s9 = wrapping_add(s9, s13); s5 = rotl(s5 ^ s9, 12u32)
    s1 = wrapping_add(s1, s5); s13 = rotl(s13 ^ s1, 8u32);  s9 = wrapping_add(s9, s13); s5 = rotl(s5 ^ s9, 7u32)
    s2 = wrapping_add(s2, s6); s14 = rotl(s14 ^ s2, 16u32); s10 = wrapping_add(s10, s14); s6 = rotl(s6 ^ s10, 12u32)
    s2 = wrapping_add(s2, s6); s14 = rotl(s14 ^ s2, 8u32);  s10 = wrapping_add(s10, s14); s6 = rotl(s6 ^ s10, 7u32)
    s3 = wrapping_add(s3, s7); s15 = rotl(s15 ^ s3, 16u32); s11 = wrapping_add(s11, s15); s7 = rotl(s7 ^ s11, 12u32)
    s3 = wrapping_add(s3, s7); s15 = rotl(s15 ^ s3, 8u32);  s11 = wrapping_add(s11, s15); s7 = rotl(s7 ^ s11, 7u32)

    s0 = wrapping_add(s0, s5); s15 = rotl(s15 ^ s0, 16u32); s10 = wrapping_add(s10, s15); s5 = rotl(s5 ^ s10, 12u32)
    s0 = wrapping_add(s0, s5); s15 = rotl(s15 ^ s0, 8u32);  s10 = wrapping_add(s10, s15); s5 = rotl(s5 ^ s10, 7u32)
    s1 = wrapping_add(s1, s6); s12 = rotl(s12 ^ s1, 16u32); s11 = wrapping_add(s11, s12); s6 = rotl(s6 ^ s11, 12u32)
    s1 = wrapping_add(s1, s6); s12 = rotl(s12 ^ s1, 8u32);  s11 = wrapping_add(s11, s12); s6 = rotl(s6 ^ s11, 7u32)
    s2 = wrapping_add(s2, s7); s13 = rotl(s13 ^ s2, 16u32); s8 = wrapping_add(s8, s13); s7 = rotl(s7 ^ s8, 12u32)
    s2 = wrapping_add(s2, s7); s13 = rotl(s13 ^ s2, 8u32);  s8 = wrapping_add(s8, s13); s7 = rotl(s7 ^ s8, 7u32)
    s3 = wrapping_add(s3, s4); s14 = rotl(s14 ^ s3, 16u32); s9 = wrapping_add(s9, s14); s4 = rotl(s4 ^ s9, 12u32)
    s3 = wrapping_add(s3, s4); s14 = rotl(s14 ^ s3, 8u32);  s9 = wrapping_add(s9, s14); s4 = rotl(s4 ^ s9, 7u32)
    r += 1
  }
  to_u64(s0 ^ s4 ^ s8 ^ s12) | (to_u64(s3 ^ s7 ^ s11 ^ s15) << 32u64)
}

fn arx_7r_post_clos(seed: U32) -> U32 {
  var s0 = 1u32 ^ seed; var s1 = 2u32; var s2 = 3u32; var s3 = 4u32
  var s4 = 5u32; var s5 = 6u32; var s6 = 7u32; var s7 = 8u32
  var s8 = 9u32; var s9 = 10u32; var s10 = 11u32; var s11 = 12u32
  var s12 = 13u32; var s13 = 14u32; var s14 = 15u32; var s15 = 16u32
  var m0 = 10u32; var m1 = 20u32; var m2 = 30u32; var m3 = 40u32
  var m4 = 50u32; var m5 = 60u32; var m6 = 70u32; var m7 = 80u32
  var r = 0
  while r < 7 {
    s0 = wrapping_add(wrapping_add(s0, s4), m0); s12 = rotr(s12 ^ s0, 16u32); s8 = wrapping_add(s8, s12); s4 = rotr(s4 ^ s8, 12u32)
    s1 = wrapping_add(wrapping_add(s1, s5), m1); s13 = rotr(s13 ^ s1, 16u32); s9 = wrapping_add(s9, s13); s5 = rotr(s5 ^ s9, 12u32)
    s2 = wrapping_add(wrapping_add(s2, s6), m2); s14 = rotr(s14 ^ s2, 16u32); s10 = wrapping_add(s10, s14); s6 = rotr(s6 ^ s10, 12u32)
    s3 = wrapping_add(wrapping_add(s3, s7), m3); s15 = rotr(s15 ^ s3, 16u32); s11 = wrapping_add(s11, s15); s7 = rotr(s7 ^ s11, 12u32)

    s0 = wrapping_add(wrapping_add(s0, s5), m4); s15 = rotr(s15 ^ s0, 8u32); s10 = wrapping_add(s10, s15); s5 = rotr(s5 ^ s10, 7u32)
    s1 = wrapping_add(wrapping_add(s1, s6), m5); s12 = rotr(s12 ^ s1, 8u32); s11 = wrapping_add(s11, s12); s6 = rotr(s6 ^ s11, 7u32)
    s2 = wrapping_add(wrapping_add(s2, s7), m6); s13 = rotr(s13 ^ s2, 8u32); s8 = wrapping_add(s8, s13); s7 = rotr(s7 ^ s8, 7u32)
    s3 = wrapping_add(wrapping_add(s3, s4), m7); s14 = rotr(s14 ^ s3, 8u32); s9 = wrapping_add(s9, s14); s4 = rotr(s4 ^ s9, 7u32)

    if r < 6 {
      let t0 = m1; let t1 = m2; let t2 = m3; let t3 = m4
      let t4 = m5; let t5 = m6; let t6 = m7; let t7 = m0
      m0 = t0; m1 = t1; m2 = t2; m3 = t3
      m4 = t4; m5 = t5; m6 = t6; m7 = t7
    }
    r += 1
  }
  // Post-loop by-value closure capture: must NOT treat permuted m0/m1 as dead!
  let cl = fn() -> U32 { wrapping_add(m0, m1) }
  s0 ^ cl()
}

fn arx_14r_post_clos(seed: U32) -> U32 {
  var s0 = 1u32 ^ seed; var s1 = 2u32; var s2 = 3u32; var s3 = 4u32
  var s4 = 5u32; var s5 = 6u32; var s6 = 7u32; var s7 = 8u32
  var s8 = 9u32; var s9 = 10u32; var s10 = 11u32; var s11 = 12u32
  var s12 = 13u32; var s13 = 14u32; var s14 = 15u32; var s15 = 16u32
  var m0 = 10u32; var m1 = 20u32; var m2 = 30u32; var m3 = 40u32
  var m4 = 50u32; var m5 = 60u32; var m6 = 70u32; var m7 = 80u32
  var r = 0
  while r < 14 {
    s0 = wrapping_add(wrapping_add(s0, s4), m0); s12 = rotr(s12 ^ s0, 16u32); s8 = wrapping_add(s8, s12); s4 = rotr(s4 ^ s8, 12u32)
    s1 = wrapping_add(wrapping_add(s1, s5), m1); s13 = rotr(s13 ^ s1, 16u32); s9 = wrapping_add(s9, s13); s5 = rotr(s5 ^ s9, 12u32)
    s2 = wrapping_add(wrapping_add(s2, s6), m2); s14 = rotr(s14 ^ s2, 16u32); s10 = wrapping_add(s10, s14); s6 = rotr(s6 ^ s10, 12u32)
    s3 = wrapping_add(wrapping_add(s3, s7), m3); s15 = rotr(s15 ^ s3, 16u32); s11 = wrapping_add(s11, s15); s7 = rotr(s7 ^ s11, 12u32)

    s0 = wrapping_add(wrapping_add(s0, s5), m4); s15 = rotr(s15 ^ s0, 8u32); s10 = wrapping_add(s10, s15); s5 = rotr(s5 ^ s10, 7u32)
    s1 = wrapping_add(wrapping_add(s1, s6), m5); s12 = rotr(s12 ^ s1, 8u32); s11 = wrapping_add(s11, s12); s6 = rotr(s6 ^ s11, 7u32)
    s2 = wrapping_add(wrapping_add(s2, s7), m6); s13 = rotr(s13 ^ s2, 8u32); s8 = wrapping_add(s8, s13); s7 = rotr(s7 ^ s8, 7u32)
    s3 = wrapping_add(wrapping_add(s3, s4), m7); s14 = rotr(s14 ^ s3, 8u32); s9 = wrapping_add(s9, s14); s4 = rotr(s4 ^ s9, 7u32)

    if r < 13 {
      let t0 = m1; let t1 = m2; let t2 = m3; let t3 = m4
      let t4 = m5; let t5 = m6; let t6 = m7; let t7 = m0
      m0 = t0; m1 = t1; m2 = t2; m3 = t3
      m4 = t4; m5 = t5; m6 = t6; m7 = t7
    }
    r += 1
  }
  // Post-loop by-value closure capture on AVX-512F ZMM (>12r) path too!
  let cl = fn() -> U32 { wrapping_add(m0, m1) }
  s0 ^ cl()
}

fn main() io {
  let (h1, m1) = blake3_7r(0xdeadbeefu32, 0)
  let (h2, m2) = blake3_7r(0x00000000u32, 0)
  let (h3, m3) = blake3_7r(0xffffffffu32, 3)
  let (p1, pm1) = permuted_14r_avx512(0x12345678u32)
  let cc = chacha20_unpermuted(0x9e3779b9u32)
  let c7 = arx_7r_post_clos(7u32)
  let c14 = arx_14r_post_clos(7u32)
  println("b3: {h1} {m1} | {h2} {m2} | partial={h3} {m3}")
  println("p14: {p1} {pm1}")
  println("chacha: {cc}")
  println("post_clos: {c7} {c14}")
}
'''
    exe = check_simd_parity(compiler, work, "t_arx4", src)
    dis = objdump_fn(exe, "blake3_7r")
    assert "vpinsrd" in dis and "vpextrd" in dis and "vpshufb" in dis, (
        f"Expected VEX-128 vpinsrd/vpextrd/vpshufb in blake3_7r:\n{dis[:1500]}"
    )
    print("  [PASS] 04 4-lane U32 ARX SLP (VEX-128 7r, AVX-512F 14r, ChaCha20 rotl, post-loop closures, partial fallback)")


# =============================================================================
# 5. #12A Nested-struct F64 N-body + #12B Contiguous radix-2 FFT butterfly
# =============================================================================
def test_05_nbody_and_fft(compiler: str, work: Path) -> None:
    src = r'''module t_nbody_fft
use std.io (println)
use std.rt (f64_bits, f64_from_bits, f64_sqrt, to_f64, wrapping_mul)

struct Vec3 { x: F64, y: F64, z: F64 }
struct Body { pos: Vec3, vel: Vec3, mass: F64 }

fn advance_nbody(inout bodies: [Body; 5], dt: F64) {
  var i = 0usize
  while i < 5usize {
    let pix = bodies[i].pos.x
    let piy = bodies[i].pos.y
    let piz = bodies[i].pos.z
    var vix = bodies[i].vel.x
    var viy = bodies[i].vel.y
    var viz = bodies[i].vel.z
    let mi0 = bodies[i].mass
    var j = i + 1usize
    while j < 5usize {
      let dx = pix - bodies[j].pos.x
      let dy = piy - bodies[j].pos.y
      let dz = piz - bodies[j].pos.z
      let dist2 = dx * dx + dy * dy + dz * dz
      let dist = f64_sqrt(dist2)
      let mag = dt / (dist2 * dist)
      let mj = bodies[j].mass * mag
      let mi = mi0 * mag
      vix -= dx * mj
      viy -= dy * mj
      viz -= dz * mj
      bodies[j].vel.x += dx * mi
      bodies[j].vel.y += dy * mi
      bodies[j].vel.z += dz * mi
      j += 1usize
    }
    bodies[i].vel.x = vix
    bodies[i].vel.y = viy
    bodies[i].vel.z = viz
    i += 1usize
  }
  var k = 0usize
  while k < 5usize {
    bodies[k].pos.x += bodies[k].vel.x * dt
    bodies[k].pos.y += bodies[k].vel.y * dt
    bodies[k].pos.z += bodies[k].vel.z * dt
    k += 1usize
  }
}

fn run_fft_butterflies(inout re: List[F64], inout im: List[F64], n: USize) {
  var len = 2usize
  while len <= n {
    let half = len >> 1usize
    let ang = -6.283185307179586 / to_f64(len)
    // Simple deterministic unit-ish step (exact sin/cos not needed to test butterfly parity!)
    let wr_step = 1.0 - 0.5 * ang * ang
    let wi_step = ang
    var i = 0usize
    while i < n {
      var wr = 1.0
      var wi = 0.0
      var k = 0usize
      while k < half {
        let u = i + k
        let v = u + half
        let rv = re[v]
        let iv = im[v]
        let vr = rv * wr - iv * wi
        let vi = rv * wi + iv * wr
        let ur = re[u]
        let ui = im[u]
        re[u] = ur + vr
        im[u] = ui + vi
        re[v] = ur - vr
        im[v] = ui - vi
        let nwr = wr * wr_step - wi * wi_step
        let nwi = wr * wi_step + wi * wr_step
        wr = nwr
        wi = nwi
        k += 1usize
      }
      i += len
    }
    len = len << 1usize
  }
}

fn hash_f64_list(ref xs: List[F64]) -> U64 {
  var h: U64 = 14695981039346656037u64
  var i = 0usize
  while i < #xs {
    h = wrapping_mul(h ^ f64_bits(xs[i]), 1099511628211u64)
    i += 1usize
  }
  h
}

fn main() io {
  // 1. Nested-struct N-body (5-body fixed array -> exercises AVX-512/AVX2 pairwise kernel!)
  var bodies: [Body; 5] = [
    Body(pos: Vec3(x: 0.0, y: 0.0, z: 0.0), vel: Vec3(x: 0.0, y: 0.0, z: 0.0), mass: 39.47841760435743),
    Body(pos: Vec3(x: 4.84, y: -1.16, z: -0.10), vel: Vec3(x: 0.60, y: 2.81, z: -0.025), mass: 0.0377),
    Body(pos: Vec3(x: 8.34, y: 4.12, z: -0.40), vel: Vec3(x: -1.01, y: 1.82, z: 0.008), mass: 0.0112),
    Body(pos: Vec3(x: 12.89, y: -15.11, z: -0.22), vel: Vec3(x: 1.08, y: 0.86, z: -0.010), mass: 0.00172),
    Body(pos: Vec3(x: 15.38, y: -25.92, z: 0.18), vel: Vec3(x: 0.97, y: 0.59, z: -0.035), mass: 0.00203)
  ]
  var step = 0
  while step < 50 {
    advance_nbody(inout bodies, 0.01)
    step += 1
  }
  var nh: U64 = 14695981039346656037u64
  var bi = 0usize
  while bi < 5usize {
    nh = wrapping_mul(nh ^ f64_bits(bodies[bi].pos.x), 1099511628211u64)
    nh = wrapping_mul(nh ^ f64_bits(bodies[bi].vel.z), 1099511628211u64)
    bi += 1usize
  }
  println("nbody: {nh}")

  // 2. FFT butterflies across all sizes N = 2..512 (covers half=1, 2, 4, 8, 16, 128, 256!)
  let live_f = 2.718281828459045
  let ns: [USize; 9] = [2usize, 4usize, 8usize, 16usize, 32usize, 64usize, 128usize, 256usize, 512usize]
  var ni = 0usize
  while ni < 9usize {
    let n = ns[ni]
    var re = List.filled(n, 0.0)
    var im = List.filled(n, 0.0)
    var j = 0usize
    while j < n {
      re[j] = to_f64((j * 7usize + 3usize) % 19usize) * 0.0625 - 0.5
      im[j] = to_f64((j * 11usize + 5usize) % 17usize) * 0.0625 - 0.5
      j += 1usize
    }
    run_fft_butterflies(inout re, inout im, n)
    println("fft {n}: {hash_f64_list(re)} {hash_f64_list(im)}")
    ni += 1usize
  }

  // 3. Partial n < len (tail untouched) + CoW snapshot + NaN/Inf/-0.0
  var re3 = List.filled(300usize, 1.25)
  var im3 = List.filled(300usize, -0.75)
  re3[5] = f64_from_bits(0x7ff8000000000001u64)
  im3[17] = f64_from_bits(0x7ff0000000000000u64)
  re3[129] = f64_from_bits(0x8000000000000000u64)
  let re_snap = re3
  run_fft_butterflies(inout re3, inout im3, 256usize)
  println("fft_edge: {hash_f64_list(re3)} {hash_f64_list(im3)} {hash_f64_list(re_snap)} {f64_bits(live_f)}")
}
'''
    exe = check_simd_parity(compiler, work, "t_nbody_fft", src)
    dis_nb = objdump_fn(exe, "main")
    assert "vsqrtpd" in dis_nb, f"Expected AVX-512/AVX2 vsqrtpd N-body loop in main:\n{dis_nb[:1200]}"
    assert "vfmadd" not in dis_nb, f"FORBIDDEN FMA in N-body loop:\n{dis_nb[:1200]}"
    dis_fft = objdump_fn(exe, "run_fft_butterflies")
    assert "vmulpd" in dis_fft and "vsubpd" in dis_fft, f"Expected AVX butterfly in run_fft_butterflies:\n{dis_fft[:1200]}"
    assert "vfmadd" not in dis_fft, f"FORBIDDEN FMA in run_fft_butterflies:\n{dis_fft[:1200]}"

    fft_oob = r'''module t_fft_oob
use std.rt (to_f64)
fn main() {
  var re = List.filled(32usize, 1.0)
  var im = List.filled(16usize, 0.0)
  let n = 32usize
  var len = 2usize
  while len <= n {
    let half = len >> 1usize
    var i = 0usize
    while i < n {
      var wr = 1.0; var wi = 0.0; var k = 0usize
      while k < half {
        let u = i + k; let v = u + half
        let rv = re[v]; let iv = im[v]
        let vr = rv * wr - iv * wi; let vi = rv * wi + iv * wr
        let ur = re[u]; let ui = im[u]
        re[u] = ur + vr; im[u] = ui + vi
        re[v] = ur - vr; im[v] = ui - vi
        let nwr = wr * 0.9 - wi * 0.1; let nwi = wr * 0.1 + wi * 0.9
        wr = nwr; wi = nwi; k += 1usize
      }
      i += len
    }
    len = len << 1usize
  }
}
'''
    check_trap_both(compiler, work, "t_fft_oob", fft_oob, expect_rc=101)

    # Regression #4: loop-variant twiddle step referencing inner ur/ui must NOT hoist!
    var_twid_src = r'''module t_fft_var_twid
use std.io (println)
use std.rt (f64_bits, to_f64, wrapping_mul)

fn hash_f64(ref xs: List[F64]) -> U64 {
  var h: U64 = 14695981039346656037u64
  var i = 0usize
  while i < #xs { h = wrapping_mul(h ^ f64_bits(xs[i]), 1099511628211u64); i += 1usize }
  h
}

fn main() io {
  let n = 32usize
  var re = List.filled(n, 0.0)
  var im = List.filled(n, 0.0)
  var j = 0usize
  while j < n { re[j] = to_f64(j + 1usize) * 0.03; im[j] = to_f64(j) * 0.02; j += 1usize }
  let len = 8usize
  let half = 4usize
  var i = 0usize
  while i < n {
    var wr = 1.0
    var wi = 0.0
    var k = 0usize
    while k < half {
      let u = i + k
      let v = u + half
      let rv = re[v]
      let iv = im[v]
      let vr = rv * wr - iv * wi
      let vi = rv * wi + iv * wr
      let ur = re[u]
      let ui = im[u]
      re[u] = ur + vr
      im[u] = ui + vi
      re[v] = ur - vr
      im[v] = ui - vi
      let nwr = wr * ur - wi * ui
      let nwi = wr * ui + wi * ur
      wr = nwr
      wi = nwi
      k += 1usize
    }
    i += len
  }
  println("{hash_f64(re)} {hash_f64(im)}")
}
'''
    check_simd_parity(compiler, work, "t_fft_var_twid", var_twid_src)
    print("  [PASS] 05 nested-struct N-body & radix-2 FFT butterfly (N=2..512, CoW, NaN/Inf, zero-FMA, OOB, variant-twiddle)")


# =============================================================================
# 6. #439 #6 Slice-copy fusion
# =============================================================================
def test_06_slice_copy_fusion(compiler: str, work: Path) -> None:
    src = r'''module t_slice_copy
use std.io (println)
use std.rt (f64_bits, to_u8, to_u16, to_u32, to_u64, to_f64, wrapping_add, wrapping_mul)

struct Chunk {
  rows: List[F64]
  bytes: Bytes
}

@inline(never)
fn copy_f64(inout dst: List[F64], base: USize, ref src: List[F64], n: USize) {
  var i = 0usize
  while i < n {
    dst[base + i] = src[i]
    i += 1usize
  }
}

fn copy_u32_off(inout dst: List[U32], dbase: USize, ref src: List[U32], sbase: USize, n: USize) {
  var i = 0usize
  while i < n {
    dst[dbase + i] = src[sbase + i]
    i += 1usize
  }
}

fn copy_u16(inout dst: List[U16], base: USize, ref src: List[U16], n: USize) {
  var i = 0usize
  while i < n {
    dst[base + i] = src[i]
    i += 1usize
  }
}

fn copy_chunk_fields(inout dst_f: List[F64], inout dst_b: Bytes, ref ch: Chunk, base_f: USize, base_b: USize) {
  var i = 0usize
  while i < #ch.rows {
    dst_f[base_f + i] = ch.rows[i]
    i += 1usize
  }
  var j = 0usize
  while j < #ch.bytes {
    dst_b[base_b + j] = ch.bytes[j]
    j += 1usize
  }
}

fn copy_self_overlap(inout buf: List[U32], dbase: USize, sbase: USize, n: USize) {
  var i = 0usize
  while i < n {
    buf[dbase + i] = buf[sbase + i]
    i += 1usize
  }
}

fn main() io {
  // 1. POD sizes 8B (F64), 4B (U32), 2B (U16), 1B (Bytes) + struct fields + CoW
  let ns: [USize; 6] = [0usize, 1usize, 7usize, 16usize, 63usize, 129usize]
  var ni = 0usize
  while ni < 6usize {
    let n = ns[ni]
    var df = List.filled(n + 10usize, -1.0)
    var sf = List.filled(n, 0.0)
    var k = 0usize
    while k < n { sf[k] = to_f64(k) * 0.5 + 1.25; k += 1usize }
    let df_snap = df
    copy_f64(inout df, 4usize, sf, n)
    var hf: U64 = 0u64
    var hs: U64 = 0u64
    k = 0usize
    while k < #df {
      hf = wrapping_add(wrapping_mul(hf, 131u64), f64_bits(df[k]))
      hs = wrapping_add(wrapping_mul(hs, 131u64), f64_bits(df_snap[k]))
      k += 1usize
    }
    println("f64 {n}: {hf} {hs}")
    ni += 1usize
  }

  var du32 = List.filled(80usize, 9u32)
  var su32 = List.filled(80usize, 0u32)
  var du16 = List.filled(80usize, 7u16)
  var su16 = List.filled(80usize, 0u16)
  var i = 0usize
  while i < 80usize {
    su32[i] = to_u32(i * 17usize + 3usize)
    su16[i] = to_u16(i * 13usize + 5usize)
    i += 1usize
  }
  copy_u32_off(inout du32, 11usize, su32, 5usize, 53usize)
  copy_u16(inout du16, 7usize, su16, 61usize)
  var h32: U64 = 0u64; var h16: U64 = 0u64
  i = 0usize
  while i < 80usize {
    h32 = wrapping_add(wrapping_mul(h32, 131u64), to_u64(du32[i]))
    h16 = wrapping_add(wrapping_mul(h16, 131u64), to_u64(du16[i]))
    i += 1usize
  }
  println("u32_u16: {h32} {h16}")

  // Struct field containers (chunk.rows, chunk.bytes)
  var ch_rows = List.filled(45usize, 0.0)
  var ch_bytes = Bytes.filled(45usize, 0u8)
  i = 0usize
  while i < 45usize {
    ch_rows[i] = to_f64(i) * 0.25
    ch_bytes[i] = to_u8((i * 29usize + 1usize) & 255usize)
    i += 1usize
  }
  let ch = Chunk(rows: ch_rows, bytes: ch_bytes)
  var out_f = List.filled(60usize, 0.0)
  var out_b = Bytes.filled(60usize, 0u8)
  copy_chunk_fields(inout out_f, inout out_b, ch, 5usize, 7usize)
  var hcf: U64 = 0u64; var hcb: U64 = 0u64
  i = 0usize
  while i < 60usize {
    hcf = wrapping_add(wrapping_mul(hcf, 131u64), f64_bits(out_f[i]))
    hcb = wrapping_add(wrapping_mul(hcb, 131u64), to_u64(out_b[i]))
    i += 1usize
  }
  println("chunk: {hcf} {hcb}")

  // Self-overlap: forward overlap (recurrence!), backward overlap, identical offset
  var ov_fwd = List.filled(40usize, 0u32)
  var ov_bwd = List.filled(40usize, 0u32)
  var ov_eq = List.filled(40usize, 0u32)
  i = 0usize
  while i < 40usize {
    ov_fwd[i] = to_u32(i + 1usize)
    ov_bwd[i] = to_u32(i + 1usize)
    ov_eq[i] = to_u32(i + 1usize)
    i += 1usize
  }
  copy_self_overlap(inout ov_fwd, 3usize, 1usize, 20usize)
  copy_self_overlap(inout ov_bwd, 1usize, 3usize, 20usize)
  copy_self_overlap(inout ov_eq, 5usize, 5usize, 20usize)
  var hf1: U64 = 0u64; var hb1: U64 = 0u64; var he1: U64 = 0u64
  i = 0usize
  while i < 40usize {
    hf1 = wrapping_add(wrapping_mul(hf1, 131u64), to_u64(ov_fwd[i]))
    hb1 = wrapping_add(wrapping_mul(hb1, 131u64), to_u64(ov_bwd[i]))
    he1 = wrapping_add(wrapping_mul(he1, 131u64), to_u64(ov_eq[i]))
    i += 1usize
  }
  println("overlap: {hf1} {hb1} {he1}")
}
'''
    exe = check_simd_parity(compiler, work, "t_slice_copy", src)
    dis_sc = objdump_fn(exe, "copy_f64")
    assert "\tcall " in dis_sc and "shl    $0x3" in dis_sc, (
        f"Expected fused copy_bytes call + 8B shift in copy_f64:\n{dis_sc[:1200]}"
    )

    oob_dst = r'''module t_sc_oob_dst
fn main() {
  var dst = List.filled(10usize, 0.0)
  let src = List.filled(10usize, 1.0)
  var i = 0usize
  while i < 8usize {
    dst[5usize + i] = src[i]
    i += 1usize
  }
}
'''
    check_trap_both(compiler, work, "t_sc_oob_dst", oob_dst, expect_rc=101)

    oob_src = r'''module t_sc_oob_src
fn main() {
  var dst = List.filled(20usize, 0.0)
  let src = List.filled(5usize, 1.0)
  var i = 0usize
  while i < 8usize {
    dst[2usize + i] = src[i]
    i += 1usize
  }
}
'''
    check_trap_both(compiler, work, "t_sc_oob_src", oob_src, expect_rc=101)
    print("  [PASS] 06 slice-copy fusion (1/2/4/8B PODs, struct fields, CoW, self-overlap, OOB)")


# =============================================================================
# 7. Safe List[U64] / [U64; N] BlockQuicksort + Insertion Sort + Small Array Copy Guard
# =============================================================================
def test_07_safe_quicksort_and_small_copy(compiler: str, work: Path) -> None:
    src = r'''module t_safe_qsort
use std.io (println)
use std.rt (to_u64, to_usize, wrapping_add, wrapping_mul)

fn hash_u64(ref a: List[U64]) -> U64 {
  var h: U64 = 14695981039346656037u64
  var i = 0usize
  while i < #a {
    h = wrapping_mul(h ^ a[i], 1099511628211u64)
    i += 1usize
  }
  h
}

@inline(never)
fn hoare_part_8stmt(inout a: List[U64], lo: USize, hi: USize, pivot: U64) -> (USize, USize) {
  var i = lo
  var j = hi
  loop {
    while a[i] < pivot { i += 1usize }
    while a[j] > pivot { j -= 1usize }
    if i >= j { break }
    let t = a[i]
    a[i] = a[j]
    a[j] = t
    i += 1usize
    j -= 1usize
  }
  (i, j)
}

fn hoare_part_9stmt(inout a: List[U64], lo: USize, hi: USize, pivot: U64) -> (USize, USize) {
  var i = lo
  var j = hi
  loop {
    while a[i] < pivot { i += 1usize }
    while a[j] > pivot { j -= 1usize }
    if i >= j { break }
    let ti = a[i]
    let tj = a[j]
    a[i] = tj
    a[j] = ti
    i += 1usize
    j -= 1usize
  }
  (i, j)
}

fn insertion_sort_safe(inout a: List[U64], lo: USize, hi: USize) {
  var i = lo + 1usize
  while i <= hi {
    let key = a[i]
    var j = i
    while j > lo && a[j - 1usize] > key {
      a[j] = a[j - 1usize]
      j -= 1usize
    }
    a[j] = key
    i += 1usize
  }
}

@inline(never)
fn copy_small_fixed(inout dst: [USize; 29], ref src: [USize; 29], n: USize) {
  var i = 0usize
  while i < n {
    dst[i] = src[i]
    i += 1usize
  }
}

fn main() io {
  // 1. Random 300-elem with median-of-three sentinel (8-stmt & 9-stmt)
  var a1 = List.filled(300usize, 0u64)
  var s: U64 = 0x123456789abcdef0u64
  var k = 0usize
  while k < 300usize {
    s = wrapping_add(wrapping_mul(s, 6364136223846793005u64), 1442695040888963407u64)
    a1[k] = s
    k += 1usize
  }
  a1[0] = 10u64
  a1[299] = 0xfffffffffffffffe u64
  let piv1 = a1[150]
  var a2 = a1
  let snap = a1
  let (i1, j1) = hoare_part_8stmt(inout a1, 0usize, 299usize, piv1)
  let (i2, j2) = hoare_part_9stmt(inout a2, 0usize, 299usize, piv1)
  println("rand: {i1} {j1} {hash_u64(a1)} | {i2} {j2} {hash_u64(a2)} | snap={hash_u64(snap)}")

  // 2. All-equal 200 elements (triggers repeated full-block swaps + tail)
  var eq = List.filled(200usize, 777u64)
  let (ie, je) = hoare_part_8stmt(inout eq, 0usize, 199usize, 777u64)
  println("eq: {ie} {je} {hash_u64(eq)}")

  // 3. Adversarial partial-block edge cases: [0, 200..200], [100, 0..0, 100], [25, 100..100, 25]
  var e1 = List.filled(201usize, 200u64); e1[0] = 0u64
  let (ei1, ej1) = hoare_part_8stmt(inout e1, 0usize, 200usize, 100u64)
  var e2 = List.filled(201usize, 0u64); e2[0] = 100u64; e2[200] = 100u64
  let (ei2, ej2) = hoare_part_8stmt(inout e2, 0usize, 200usize, 100u64)
  var e3 = List.filled(200usize, 100u64); e3[0] = 25u64; e3[199] = 25u64
  let (ei3, ej3) = hoare_part_8stmt(inout e3, 0usize, 199usize, 25u64)
  println("edge: {ei1},{ej1},{hash_u64(e1)} | {ei2},{ej2},{hash_u64(e2)} | {ei3},{ej3},{hash_u64(e3)}")

  // 4. Non-sentinel fallback (a[0] > pivot, must match scalar cleanly!)
  var ns = List.filled(200usize, 50u64)
  ns[0] = 999u64
  ns[199] = 1u64
  let (ni, nj) = hoare_part_8stmt(inout ns, 0usize, 199usize, 50u64)
  println("nosent: {ni} {nj} {hash_u64(ns)}")

  // 5. Safe insertion sort (reverse + duplicates + CoW)
  var ins = List.filled(40usize, 0u64)
  k = 0usize
  while k < 40usize { ins[k] = to_u64((40usize - k) % 13usize); k += 1usize }
  let ins_snap = ins
  insertion_sort_safe(inout ins, 2usize, 37usize)
  println("ins: {hash_u64(ins)} snap={hash_u64(ins_snap)}")

  // 6. Small fixed array [USize; 29] copy (must stay inline, no _SW_copy_bytes!)
  var dst29: [USize; 29] = [0usize; 29]
  var src29: [USize; 29] = [0usize; 29]
  k = 0usize
  while k < 29usize { src29[k] = k * 3usize + 1usize; k += 1usize }
  copy_small_fixed(inout dst29, src29, 29usize)
  var h29: U64 = 0u64
  k = 0usize
  while k < 29usize { h29 = wrapping_add(wrapping_mul(h29, 131u64), to_u64(dst29[k])); k += 1usize }
  println("small29: {h29}")
}
'''
    src = src.replace("0xfffffffffffffffe u64", "0xfffffffffffffffeu64")
    exe = check_simd_parity(compiler, work, "t_safe_qsort", src)
    dis_h8 = objdump_fn(exe, "hoare_part_8stmt")
    assert "cmovb" in dis_h8 or "setae" in dis_h8, (
        f"Expected branchless BlockQuicksort in hoare_part_8stmt:\n{dis_h8[:1500]}"
    )
    dis_sm = objdump_fn(exe, "copy_small_fixed")
    assert "_SW_copy_bytes" not in dis_sm, (
        f"Small fixed array [USize; 29] must NOT call _SW_copy_bytes:\n{dis_sm}"
    )

    hoare_oob = r'''module t_hoare_oob
fn main() {
  var a = List.filled(16usize, 5u64)
  var i = 0usize
  var j = 20usize
  let pivot = 5u64
  loop {
    while a[i] < pivot { i += 1usize }
    while a[j] > pivot { j -= 1usize }
    if i >= j { break }
    let t = a[i]; a[i] = a[j]; a[j] = t
    i += 1usize; j -= 1usize
  }
}
'''
    check_trap_both(compiler, work, "t_hoare_oob", hoare_oob, expect_rc=101)

    ins_oob = r'''module t_ins_oob
fn main() {
  var a = List.filled(8usize, 5u64)
  let lo = 0usize
  let hi = 12usize
  var i = 1usize
  while i <= hi {
    let key = a[i]
    var j = i
    while j > lo && a[j - 1usize] > key {
      a[j] = a[j - 1usize]
      j -= 1usize
    }
    a[j] = key
    i += 1usize
  }
}
'''
    check_trap_both(compiler, work, "t_ins_oob", ins_oob, expect_rc=101)
    print("  [PASS] 07 safe List[U64] BlockQuicksort (8/9-stmt, edge/CoW/OOB) + insertion sort + small fixed-array copy guard")


def test_08_12xmm_simd_seam(compiler: str, work: Path) -> None:
    """Combined 12-XMM (XMM3..6) + SIMD loop seam: slice_copy (_SW_copy_bytes) + nested SAXPY."""
    src = r'''module t_12xmm_simd
use std.io (println)
use std.rt (f64_bits, to_f64, to_u64)

@inline(never)
fn slice_copy_12xmm(
  inout dst: List[U64], ref src: List[U64], n: USize,
  a0: F64, a1: F64, a2: F64, a3: F64,
  a4: F64, a5: F64, a6: F64, a7: F64,
  a8: F64, a9: F64, a10: F64, a11: F64
) -> F64 {
  var x0 = a0 * 1.125 + a1
  var x1 = a1 * 1.25 + a2
  var x2 = a2 * 1.375 + a3
  var x3 = a3 * 1.5 + a4
  var x4 = a4 * 1.625 + a5
  var x5 = a5 * 1.75 + a6
  var x6 = a6 * 1.875 + a7
  var x7 = a7 * 2.125 + a8
  var x8 = a8 * 2.25 + a9
  var x9 = a9 * 2.375 + a10
  var x10 = a10 * 2.5 + a11
  var x11 = a11 * 2.625 + a0
  x0 = x0 + 0.5; x1 = x1 + 0.5; x2 = x2 + 0.5; x3 = x3 + 0.5
  x4 = x4 + 0.5; x5 = x5 + 0.5; x6 = x6 + 0.5; x7 = x7 + 0.5
  x8 = x8 + 0.5; x9 = x9 + 0.5; x10 = x10 + 0.5; x11 = x11 + 0.5
  var i: USize = 0usize
  while i < n {
    dst[i] = src[i]
    i += 1usize
  }
  x0 + x1 * 2.0 + x2 * 3.0 + x3 * 4.0 + x4 * 5.0 + x5 * 6.0 + x6 * 7.0 + x7 * 8.0 + x8 * 9.0 + x9 * 10.0 + x10 * 11.0 + x11 * 12.0 +
    x0 * 0.25 + x1 * 0.25 + x2 * 0.25 + x3 * 0.25 + x4 * 0.25 + x5 * 0.25 + x6 * 0.25 + x7 * 0.25 + x8 * 0.25 + x9 * 0.25 + x10 * 0.25 + x11 * 0.25 +
    to_f64(dst[0usize] + dst[n - 1usize])
}

@inline(never)
fn saxpy_12xmm(
  inout c: List[F64], ref a: List[F64], ref b: List[F64], n: USize,
  a0: F64, a1: F64, a2: F64, a3: F64,
  a4: F64, a5: F64, a6: F64, a7: F64,
  a8: F64, a9: F64, a10: F64, a11: F64
) -> F64 {
  var x0 = a0 + 0.125
  var x1 = a1 + 0.25
  var x2 = a2 + 0.375
  var x3 = a3 + 0.5
  var x4 = a4 + 0.625
  var x5 = a5 + 0.75
  var x6 = a6 + 0.875
  var x7 = a7 + 1.125
  var x8 = a8 + 1.25
  var x9 = a9 + 1.375
  var x10 = a10 + 1.5
  var x11 = a11 + 1.625
  x0 = x0 * 1.5; x1 = x1 * 1.5; x2 = x2 * 1.5; x3 = x3 * 1.5
  x4 = x4 * 1.5; x5 = x5 * 1.5; x6 = x6 * 1.5; x7 = x7 * 1.5
  x8 = x8 * 1.5; x9 = x9 * 1.5; x10 = x10 * 1.5; x11 = x11 * 1.5
  for i in 0usize..n {
    let crow = i * n
    for k in 0usize..n {
      let aik = a[crow + k]
      let brow = k * n
      for j in 0usize..n {
        c[crow + j] = c[crow + j] + aik * b[brow + j]
      }
    }
  }
  x0 + x1 * 2.0 + x2 * 3.0 + x3 * 4.0 + x4 * 5.0 + x5 * 6.0 + x6 * 7.0 + x7 * 8.0 + x8 * 9.0 + x9 * 10.0 + x10 * 11.0 + x11 * 12.0 +
    x0 * 0.25 + x1 * 0.25 + x2 * 0.25 + x3 * 0.25 + x4 * 0.25 + x5 * 0.25 + x6 * 0.25 + x7 * 0.25 + x8 * 0.25 + x9 * 0.25 + x10 * 0.25 + x11 * 0.25 +
    c[0usize] + c[n * n - 1usize]
}

fn main() io {
  var dst: List[U64] = List.with_capacity(64usize)
  var src: List[U64] = List.with_capacity(64usize)
  var i: USize = 0usize
  while i < 64usize {
    dst.push(0u64)
    src.push(to_u64(i * 17usize + 3usize))
    i += 1usize
  }
  let r1 = slice_copy_12xmm(inout dst, src, 64usize, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0, 12.0)
  let n: USize = 16usize
  var c: List[F64] = List.with_capacity(n * n)
  var a: List[F64] = List.with_capacity(n * n)
  var b: List[F64] = List.with_capacity(n * n)
  i = 0usize
  while i < n * n {
    c.push(0.0)
    a.push(to_f64(i % 13usize) * 0.25 + 1.0)
    b.push(to_f64(i % 11usize) * 0.5 - 1.0)
    i += 1usize
  }
  let r2 = saxpy_12xmm(inout c, a, b, n, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0, 12.0)
  println("{f64_bits(r1)} {f64_bits(r2)}")
}
'''
    exe = check_simd_parity(compiler, work, "t_12xmm_simd", src)
    for fn_name in ("slice_copy_12xmm", "saxpy_12xmm"):
        dis = objdump_fn(exe, fn_name)
        assert any(r in dis for r in ("%xmm3", "%xmm4", "%xmm5", "%xmm6")), f"{fn_name} missing XMM3..6:\n{dis[:1200]}"
        assert "movsd  %xmm3," in dis and ",%xmm3" in dis, f"{fn_name} missing XMM3..6 save/restore:\n{dis[:1200]}"
    print("  [PASS] 08 combined 12-XMM (XMM3..6) + SIMD (slice_copy _SW_copy_bytes + nested SAXPY) bit-exact across ISAs")


# =============================================================================
# 9. Round-4 Speed T1: KC=64 L1-packed SAXPY, Contiguous ARX4 (xmm8..11 +
#    EVEX.128 vprord + vpshufb + inlined), and General Affine Byte-Fill SIMD
# =============================================================================
def test_09_r4_t1_matmul_pack_blake3_affine_fill(compiler: str, work: Path) -> None:
    # --- 9a: KC=64 L1-packed F64 nested SAXPY (nk > 256 & nk > 512, non-multiple tails, 0 FMA) ---
    src_mm = r'''module t_r4_mm_pack
use std.io (println)
use std.rt (f64_bits, to_f64, wrapping_mul)

@inline(never)
fn mm_pack_while(
  inout c: List[F64], ref a: List[F64], ref b: List[F64],
  r0: USize, r1: USize, nk: USize, nj: USize
) {
  var i = r0
  while i < r1 {
    let ai = i * nk
    let ci = i * nj
    var k = 0usize
    while k < nk {
      let aik = a[ai + k]
      let bk = k * nj
      var j = 0usize
      while j < nj {
        c[ci + j] = c[ci + j] + aik * b[bk + j]
        j += 1usize
      }
      k += 1usize
    }
    i += 1usize
  }
}

@inline(never)
fn mm_pack_for(inout c: List[F64], ref a: List[F64], ref b: List[F64], rows: USize, nk: USize, nj: USize) {
  for i in 0usize..rows {
    let ai = i * nk
    let ci = i * nj
    for k in 0usize..nk {
      let aik = a[ai + k]
      let bk = k * nj
      for j in 0usize..nj {
        c[ci + j] = c[ci + j] + aik * b[bk + j]
      }
    }
  }
}

fn hash_f64(ref xs: List[F64]) -> U64 {
  var h: U64 = 14695981039346656037u64
  var i = 0usize
  while i < #xs {
    h = wrapping_mul(h ^ f64_bits(xs[i]), 1099511628211u64)
    i += 1usize
  }
  h
}

fn run_case(rows: USize, nk: USize, nj: USize, use_for: Bool) -> U64 {
  var a = List.filled(rows * nk, 0.0)
  var b = List.filled(nk * nj, 0.0)
  var c = List.filled(rows * nj, 0.0)
  var idx = 0usize
  while idx < rows * nk {
    a[idx] = to_f64((idx * 17usize + 5usize) % 29usize) * 0.0625 - 0.875
    idx += 1usize
  }
  idx = 0usize
  while idx < nk * nj {
    b[idx] = to_f64((idx * 13usize + 3usize) % 23usize) * 0.0625 - 0.6875
    idx += 1usize
  }
  if use_for {
    mm_pack_for(inout c, a, b, rows, nk, nj)
  } else {
    mm_pack_while(inout c, a, b, 0usize, rows, nk, nj)
  }
  hash_f64(c)
}

fn main() io {
  // 1) nk=300 (>256, non-mult-64), rows=16 (<=256), nj=68 (2x32 + 4 tail)
  let h1 = run_case(16usize, 300usize, 68usize, false)
  // 2) nk=520 (>512), rows=4, nj=37 (1x32 + 5 tail; AVX2 2x16 + 5 tail)
  let h2 = run_case(4usize, 520usize, 37usize, true)
  // 3) nk=270 (>256), rows=260 (>256 -> unpacked cache-fit gate), nj=16
  let h3 = run_case(260usize, 270usize, 16usize, false)
  // 4) nk=300, rows=2, nj=19 (AVX2 packed >=16, AVX-512 <32 unpacked)
  let h4 = run_case(2usize, 300usize, 19usize, false)
  println("mm_pack: {h1} {h2} {h3} {h4}")
}
'''
    exe_mm = check_simd_parity(compiler, work, "t_r4_mm_pack", src_mm)
    dis_mm = objdump_fn(exe_mm, "mm_pack_while")
    assert "vfmadd" not in dis_mm and "vfmsub" not in dis_mm, f"Forbidden FMA in mm_pack_while:\n{dis_mm[:1500]}"
    assert "$0x1000" in dis_mm and "vmulpd" in dis_mm and "vaddpd" in dis_mm, (
        f"Expected KC=64 guard-page stack probe ($0x1000) + vmulpd/vaddpd in mm_pack_while:\n{dis_mm[:1800]}"
    )

    # --- 9b: General Affine Byte-Fill SIMD (Bytes/List[U8]/[U8;N], USize/I64, K=1..4/7/13, no-XOR, CoW, XMM, traps) ---
    src_af = r'''module t_r4_affine_fill
use std.io (println)
use std.rt (f64_bits, to_u8, to_u64, wrapping_add, wrapping_mul)

@inline(never)
fn fill_xor_k7(inout buf: Bytes, n: USize) {
  var i = 0usize
  while i < n {
    buf[i] = to_u8(((i * 31usize + 17usize) ^ (i >> 7usize)) & 255usize)
    i += 1usize
  }
}

@inline(never)
fn fill_xor_k1(inout buf: Bytes, n: USize) {
  var i = 0usize
  while i < n {
    buf[i] = to_u8(((i * 19usize + 3usize) ^ (i >> 1usize)) & 255usize)
    i += 1usize
  }
}

@inline(never)
fn fill_xor_k4_list(inout buf: List[U8], n: USize) {
  var i = 0usize
  while i < n {
    buf[i] = to_u8((i >> 4usize) ^ (i * 7usize + 250usize))
    i += 1usize
  }
}

@inline(never)
fn fill_no_xor_unaligned(inout buf: Bytes, start: USize, n: USize, f0: F64, f1: F64, f2: F64, f3: F64) -> F64 {
  let g0 = f0 * 1.25 + f1
  let g1 = f2 * 1.5 + f3
  var i = start
  while i < n {
    buf[i] = to_u8(i * 13usize + 5usize)
    i += 1usize
  }
  g0 * 3.0 + g1 * 5.0
}

@inline(never)
fn fill_i64_k13(inout buf: Bytes, n: Int) {
  var i = 0
  while i < n {
    buf[i] = to_u8(((i * 29 + 11) ^ (i >> 13)) & 255)
    i += 1
  }
}

@inline(never)
fn fill_fixed99(inout arr: [U8; 99]) {
  var i = 0usize
  while i < 99usize {
    arr[i] = to_u8(((i * 37usize + 9usize) ^ (i >> 3usize)) & 255usize)
    i += 1usize
  }
}

fn hash_bytes(ref b: Bytes) -> U64 {
  var h: U64 = 14695981039346656037u64
  var i = 0usize
  while i < b.len() {
    h = wrapping_mul(h ^ to_u64(b[i]), 1099511628211u64)
    i += 1usize
  }
  h
}

fn main() io {
  let sizes: [USize; 8] = [0usize, 1usize, 31usize, 32usize, 33usize, 64usize, 97usize, 1024usize]
  var si = 0usize
  while si < 8usize {
    let n = sizes[si]
    var b7 = Bytes.filled(n, 0u8)
    fill_xor_k7(inout b7, n)
    var b1 = Bytes.filled(n, 0u8)
    fill_xor_k1(inout b1, n)
    println("sz {n}: {hash_bytes(b7)} {hash_bytes(b1)}")
    si += 1usize
  }
  var lst = List.filled(131usize, 0u8)
  fill_xor_k4_list(inout lst, 131usize)
  var hl: U64 = 0u64
  var k = 0usize
  while k < 131usize {
    hl = wrapping_add(wrapping_mul(hl, 131u64), to_u64(lst[k]))
    k += 1usize
  }

  // CoW shared Bytes + unaligned start + live XMM floats
  var cow_b = Bytes.filled(105usize, 0x5au8)
  let snap = cow_b
  let fg = fill_no_xor_unaligned(inout cow_b, 7usize, 103usize, 1.5, 2.25, -3.5, 4.75)

  // I64 index + K=13
  var b13 = Bytes.filled(10000usize, 0u8)
  fill_i64_k13(inout b13, 10000)

  // Fixed [U8; 99] + K=3 shift-ramp
  var a99: [U8; 99] = [0u8; 99]
  fill_fixed99(inout a99)
  var h99: U64 = 0u64
  k = 0usize
  while k < 99usize {
    h99 = wrapping_add(wrapping_mul(h99, 131u64), to_u64(a99[k]))
    k += 1usize
  }
  println("extra: {hl} {hash_bytes(cow_b)} snap={hash_bytes(snap)} fg={f64_bits(fg)} b13={hash_bytes(b13)} a99={h99}")
}
'''
    exe_af = check_simd_parity(compiler, work, "t_r4_affine_fill", src_af)
    dis_af = objdump_fn(exe_af, "fill_xor_k7")
    assert "vpbroadcastb" in dis_af and "vpaddb" in dis_af and "vpxor" in dis_af, (
        f"Expected AVX2 affine byte-fill (vpbroadcastb/vpaddb/vpxor) in fill_xor_k7:\n{dis_af[:1500]}"
    )

    # OOB trap test for affine byte-fill
    af_oob = r'''module t_r4_af_oob
use std.rt (to_u8)
fn main() {
  var b = Bytes.filled(40usize, 0u8)
  var i = 0usize
  while i < 64usize {
    b[i] = to_u8(((i * 31usize + 17usize) ^ (i >> 7usize)) & 255usize)
    i += 1usize
  }
}
'''
    check_trap_both(compiler, work, "t_r4_af_oob", af_oob, expect_rc=101)

    # --- 9c: BLAKE3 ARX4 contiguous [U32;16] -> xmm8..11 + vpshufb/vprord + inlined helper + live perm ---
    src_b3 = r'''module t_r4_arx4_contig
use std.io (println)
use std.rt (rotr, to_u32, to_u64, wrapping_add, wrapping_mul)

fn arx_contig_body(ref w: [U32; 16], seed: U32, live_m: Bool) -> (U64, U64) {
  var s0 = 0x6A09E667u32 ^ seed; var s1 = 0xBB67AE85u32; var s2 = 0x3C6EF372u32; var s3 = 0xA54FF53Au32
  var s4 = 0x510E527Fu32; var s5 = 0x9B05688Cu32; var s6 = 0x1F83D9ABu32; var s7 = 0x5BE0CD19u32
  var s8 = 0x6A09E667u32; var s9 = 0xBB67AE85u32; var s10 = 0x3C6EF372u32; var s11 = 0xA54FF53Au32
  var s12 = 1u32; var s13 = 0u32; var s14 = 64u32; var s15 = 11u32
  var m0 = w[0]; var m1 = w[1]; var m2 = w[2]; var m3 = w[3]
  var m4 = w[4]; var m5 = w[5]; var m6 = w[6]; var m7 = w[7]
  var m8 = w[8]; var m9 = w[9]; var m10 = w[10]; var m11 = w[11]
  var m12 = w[12]; var m13 = w[13]; var m14 = w[14]; var m15 = w[15]
  var r = 0
  while r < 7 {
    s0 = wrapping_add(wrapping_add(s0, s4), m0); s12 = rotr(s12 ^ s0, 16u32); s8 = wrapping_add(s8, s12); s4 = rotr(s4 ^ s8, 12u32)
    s0 = wrapping_add(wrapping_add(s0, s4), m1); s12 = rotr(s12 ^ s0, 8u32);  s8 = wrapping_add(s8, s12); s4 = rotr(s4 ^ s8, 7u32)
    s1 = wrapping_add(wrapping_add(s1, s5), m2); s13 = rotr(s13 ^ s1, 16u32); s9 = wrapping_add(s9, s13); s5 = rotr(s5 ^ s9, 12u32)
    s1 = wrapping_add(wrapping_add(s1, s5), m3); s13 = rotr(s13 ^ s1, 8u32);  s9 = wrapping_add(s9, s13); s5 = rotr(s5 ^ s9, 7u32)
    s2 = wrapping_add(wrapping_add(s2, s6), m4); s14 = rotr(s14 ^ s2, 16u32); s10 = wrapping_add(s10, s14); s6 = rotr(s6 ^ s10, 12u32)
    s2 = wrapping_add(wrapping_add(s2, s6), m5); s14 = rotr(s14 ^ s2, 8u32);  s10 = wrapping_add(s10, s14); s6 = rotr(s6 ^ s10, 7u32)
    s3 = wrapping_add(wrapping_add(s3, s7), m6); s15 = rotr(s15 ^ s3, 16u32); s11 = wrapping_add(s11, s15); s7 = rotr(s7 ^ s11, 12u32)
    s3 = wrapping_add(wrapping_add(s3, s7), m7); s15 = rotr(s15 ^ s3, 8u32);  s11 = wrapping_add(s11, s15); s7 = rotr(s7 ^ s11, 7u32)

    s0 = wrapping_add(wrapping_add(s0, s5), m8);  s15 = rotr(s15 ^ s0, 16u32); s10 = wrapping_add(s10, s15); s5 = rotr(s5 ^ s10, 12u32)
    s0 = wrapping_add(wrapping_add(s0, s5), m9);  s15 = rotr(s15 ^ s0, 8u32);  s10 = wrapping_add(s10, s15); s5 = rotr(s5 ^ s10, 7u32)
    s1 = wrapping_add(wrapping_add(s1, s6), m10); s12 = rotr(s12 ^ s1, 16u32); s11 = wrapping_add(s11, s12); s6 = rotr(s6 ^ s11, 12u32)
    s1 = wrapping_add(wrapping_add(s1, s6), m11); s12 = rotr(s12 ^ s1, 8u32);  s11 = wrapping_add(s11, s12); s6 = rotr(s6 ^ s11, 7u32)
    s2 = wrapping_add(wrapping_add(s2, s7), m12); s13 = rotr(s13 ^ s2, 16u32); s8 = wrapping_add(s8, s13);  s7 = rotr(s7 ^ s8, 12u32)
    s2 = wrapping_add(wrapping_add(s2, s7), m13); s13 = rotr(s13 ^ s2, 8u32);  s8 = wrapping_add(s8, s13);  s7 = rotr(s7 ^ s8, 7u32)
    s3 = wrapping_add(wrapping_add(s3, s4), m14); s14 = rotr(s14 ^ s3, 16u32); s9 = wrapping_add(s9, s14);  s4 = rotr(s4 ^ s9, 12u32)
    s3 = wrapping_add(wrapping_add(s3, s4), m15); s14 = rotr(s14 ^ s3, 8u32);  s9 = wrapping_add(s9, s14);  s4 = rotr(s4 ^ s9, 7u32)

    if r < 6 {
      let t0 = m2; let t1 = m6; let t2 = m3; let t3 = m10
      let t4 = m7; let t5 = m0; let t6 = m4; let t7 = m13
      let t8 = m1; let t9 = m11; let t10 = m12; let t11 = m5
      let t12 = m9; let t13 = m14; let t14 = m15; let t15 = m8
      m0 = t0; m1 = t1; m2 = t2; m3 = t3
      m4 = t4; m5 = t5; m6 = t6; m7 = t7
      m8 = t8; m9 = t9; m10 = t10; m11 = t11
      m12 = t12; m13 = t13; m14 = t14; m15 = t15
    }
    r += 1
  }
  let hs = to_u64(s0 ^ s8) | (to_u64(s7 ^ s15) << 32u64)
  let hm = if live_m { to_u64(m0 ^ m5 ^ m10 ^ m15) } else { 0u64 }
  (hs, hm)
}

@inline(never)
fn arx_contig_dead_perm(ref w: [U32; 16], seed: U32) -> U64 {
  var s0 = 0x6A09E667u32 ^ seed; var s1 = 0xBB67AE85u32; var s2 = 0x3C6EF372u32; var s3 = 0xA54FF53Au32
  var s4 = 0x510E527Fu32; var s5 = 0x9B05688Cu32; var s6 = 0x1F83D9ABu32; var s7 = 0x5BE0CD19u32
  var s8 = 0x6A09E667u32; var s9 = 0xBB67AE85u32; var s10 = 0x3C6EF372u32; var s11 = 0xA54FF53Au32
  var s12 = 1u32; var s13 = 0u32; var s14 = 64u32; var s15 = 11u32
  var m0 = w[0]; var m1 = w[1]; var m2 = w[2]; var m3 = w[3]
  var m4 = w[4]; var m5 = w[5]; var m6 = w[6]; var m7 = w[7]
  var m8 = w[8]; var m9 = w[9]; var m10 = w[10]; var m11 = w[11]
  var m12 = w[12]; var m13 = w[13]; var m14 = w[14]; var m15 = w[15]
  var r = 0
  while r < 7 {
    s0 = wrapping_add(wrapping_add(s0, s4), m0); s12 = rotr(s12 ^ s0, 16u32); s8 = wrapping_add(s8, s12); s4 = rotr(s4 ^ s8, 12u32)
    s0 = wrapping_add(wrapping_add(s0, s4), m1); s12 = rotr(s12 ^ s0, 8u32);  s8 = wrapping_add(s8, s12); s4 = rotr(s4 ^ s8, 7u32)
    s1 = wrapping_add(wrapping_add(s1, s5), m2); s13 = rotr(s13 ^ s1, 16u32); s9 = wrapping_add(s9, s13); s5 = rotr(s5 ^ s9, 12u32)
    s1 = wrapping_add(wrapping_add(s1, s5), m3); s13 = rotr(s13 ^ s1, 8u32);  s9 = wrapping_add(s9, s13); s5 = rotr(s5 ^ s9, 7u32)
    s2 = wrapping_add(wrapping_add(s2, s6), m4); s14 = rotr(s14 ^ s2, 16u32); s10 = wrapping_add(s10, s14); s6 = rotr(s6 ^ s10, 12u32)
    s2 = wrapping_add(wrapping_add(s2, s6), m5); s14 = rotr(s14 ^ s2, 8u32);  s10 = wrapping_add(s10, s14); s6 = rotr(s6 ^ s10, 7u32)
    s3 = wrapping_add(wrapping_add(s3, s7), m6); s15 = rotr(s15 ^ s3, 16u32); s11 = wrapping_add(s11, s15); s7 = rotr(s7 ^ s11, 12u32)
    s3 = wrapping_add(wrapping_add(s3, s7), m7); s15 = rotr(s15 ^ s3, 8u32);  s11 = wrapping_add(s11, s15); s7 = rotr(s7 ^ s11, 7u32)

    s0 = wrapping_add(wrapping_add(s0, s5), m8);  s15 = rotr(s15 ^ s0, 16u32); s10 = wrapping_add(s10, s15); s5 = rotr(s5 ^ s10, 12u32)
    s0 = wrapping_add(wrapping_add(s0, s5), m9);  s15 = rotr(s15 ^ s0, 8u32);  s10 = wrapping_add(s10, s15); s5 = rotr(s5 ^ s10, 7u32)
    s1 = wrapping_add(wrapping_add(s1, s6), m10); s12 = rotr(s12 ^ s1, 16u32); s11 = wrapping_add(s11, s12); s6 = rotr(s6 ^ s11, 12u32)
    s1 = wrapping_add(wrapping_add(s1, s6), m11); s12 = rotr(s12 ^ s1, 8u32);  s11 = wrapping_add(s11, s12); s6 = rotr(s6 ^ s11, 7u32)
    s2 = wrapping_add(wrapping_add(s2, s7), m12); s13 = rotr(s13 ^ s2, 16u32); s8 = wrapping_add(s8, s13);  s7 = rotr(s7 ^ s8, 12u32)
    s2 = wrapping_add(wrapping_add(s2, s7), m13); s13 = rotr(s13 ^ s2, 8u32);  s8 = wrapping_add(s8, s13);  s7 = rotr(s7 ^ s8, 7u32)
    s3 = wrapping_add(wrapping_add(s3, s4), m14); s14 = rotr(s14 ^ s3, 16u32); s9 = wrapping_add(s9, s14);  s4 = rotr(s4 ^ s9, 12u32)
    s3 = wrapping_add(wrapping_add(s3, s4), m15); s14 = rotr(s14 ^ s3, 8u32);  s9 = wrapping_add(s9, s14);  s4 = rotr(s4 ^ s9, 7u32)

    if r < 6 {
      let t0 = m2; let t1 = m6; let t2 = m3; let t3 = m10
      let t4 = m7; let t5 = m0; let t6 = m4; let t7 = m13
      let t8 = m1; let t9 = m11; let t10 = m12; let t11 = m5
      let t12 = m9; let t13 = m14; let t14 = m15; let t15 = m8
      m0 = t0; m1 = t1; m2 = t2; m3 = t3
      m4 = t4; m5 = t5; m6 = t6; m7 = t7
      m8 = t8; m9 = t9; m10 = t10; m11 = t11
      m12 = t12; m13 = t13; m14 = t14; m15 = t15
    }
    r += 1
  }
  to_u64(s0 ^ s8) | (to_u64(s3 ^ s11) << 32u64)
}

fn main() io {
  var w: [U32; 16] = [0u32; 16]
  var i = 0usize
  while i < 16usize {
    w[i] = wrapping_add(wrapping_mul(to_u32(i), 0x9e3779b9u32), 0x12345678u32)
    i += 1usize
  }
  let d1 = arx_contig_dead_perm(w, 0xdeadbeefu32)
  let (l1, lm1) = arx_contig_body(w, 0xdeadbeefu32, true)
  let (l2, lm2) = arx_contig_body(w, 0x00000001u32, false)
  println("b3_contig: {d1} | {l1} {lm1} | {l2} {lm2}")
}
'''
    exe_b3 = check_simd_parity(compiler, work, "t_r4_arx4_contig", src_b3)
    dis_b3 = objdump_fn(exe_b3, "arx_contig_dead_perm")
    assert "%xmm8" in dis_b3 and "vshufps" in dis_b3 and "vpshufb" in dis_b3 and "vprord" in dis_b3, (
        f"Expected xmm8..11 contiguous in-reg perm + vshufps + vpshufb + EVEX.128 vprord in arx_contig_dead_perm:\n{dis_b3[:2000]}"
    )
    print("  [PASS] 09 Round-4 T1 (KC=64 L1-packed SAXPY, affine byte-fill SIMD, contiguous ARX4 xmm8..11 + vprord/vpshufb)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = ap.parse_args()
    compiler = args.compiler
    with tempfile.TemporaryDirectory(prefix="sweat_hbench_simd_") as td:
        work = Path(td)
        test_01_nested_saxpy_f64(compiler, work)
        test_02_escape_f64_loop(compiler, work)
        test_03_bitset_and_cmovcc(compiler, work)
        test_04_arx4_u32_slp(compiler, work)
        test_05_nbody_and_fft(compiler, work)
        test_06_slice_copy_fusion(compiler, work)
        test_07_safe_quicksort_and_small_copy(compiler, work)
        test_08_12xmm_simd_seam(compiler, work)
        test_09_r4_t1_matmul_pack_blake3_affine_fill(compiler, work)
    print("ALL 9 Phase-2 + Round-4 SIMD/SLP soundness & multi-ISA (AVX-512VL/AVX2/SSE2) codegen test suites PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
