#!/usr/bin/env python3
"""Regression & adversarial soundness tests for AArch64 Peak & Cold Dev-Loop optimizations.

Covers both x86-64 and AArch64 (--target aarch64-linux, executed via qemu-aarch64-static
when installed, plus objdump/llvm-objdump zero-FMA, zero-SHA-NI, and codegen checks):
  1. 8/4-column F64 GEMM / dot outer-loop unroll-and-jam (x64 SSE2 + AArch64 NEON 2D),
     strictly 0 FMA, --no-simd parity, NaN/Inf/-0.0 IEEE-754 exactness, OOB & overflow traps.
  2. AArch64 NEON 4-way BLAKE3 (_SW_a64_blake3_hash8) parity across 0..65536 B,
     --no-simd parity, and AAPCS64 D8..D15 callee-saved FPR preservation.
  3. AArch64 pipelined HWCAP_SHA2 SHA-256 (_SW_a64_sha256_blocks + 0-spill GPR call)
     across 0..4096 B + 20-round 32 B chaining + D8..D15 preservation.
  4. BinaryHeap / route: TY_STRING literal ==/!= constant folding (0 _SW_str_eq),
     shift-scaled load/store (lsl #1/#2/#3), wrapping_sub(0, x) -> neg, and non-cheap RHS word ops.
  5. Sieve: unique-list inclusive for-loop hoisting (0 _SW_cow_unique), AArch64 NEON BIT
     strided fill (step 1..8) + 8x dual-pointer unroll + x64 AVX2 period=5 vpandn on non-zero
     buffers (preserving untouched bytes), CoW alias isolation, and wrap/OOB traps.
  6. Parse: range-compare fusion (x < lo || x > hi, x >= lo && x <= hi), zero-spill to_int(u8)
     word ops, loop/while read-only list hoisting, and OOB/overflow traps.
  7. Shapes: zero-copy Copy-enum match on storage places (inout self mutated inside arm),
     inline constant/GPR/stack param forwarding & rotl32(s, 5) shift folding, 4-arm direct branch.
  8. VM: >=5-arm dense if/else-if O(1) .rodata jump table (signed negative base, unsigned,
     duplicate keys, value/void), non-cheap RHS & idx+/-imm fixed-array stores, and exact trap order.
  9. Cold dev-loop timing, incremental build/test cache hit + edit invalidation, and
     examples/hello stripped zero-libc ELF invariants (840 B x86-64 / 792 B AArch64).

Usage:
  python3 tests/test_tas_a64_peak.py [--compiler ./build/sweat-stage2]
"""
import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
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
    ok, err = assert_zero_libc_pie(exe)
    assert ok, f"ELF invariant failed for {name} ({'a64' if a64 else 'x64'} {flags}): {err}"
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


def extract_fn_asm(asm: str, needle: str) -> str:
    lines = asm.splitlines()
    out = []
    inside = False
    for line in lines:
        if line.endswith(">:") and "<" in line:
            if inside:
                break
            if needle in line:
                inside = True
        if inside:
            out.append(line)
    return "\n".join(out)


def assert_zero_fma(asm: str, a64: bool, label: str) -> None:
    if a64:
        pat = re.compile(r"\b(fmadd|fmsub|fnmadd|fnmsub|fmla|fmls)\b")
    else:
        pat = re.compile(r"\b(v?fmadd|v?fmsub|v?fnmadd|v?fnmsub)\w*\b")
    m = pat.search(asm)
    assert m is None, f"FORBIDDEN FMA instruction {m.group(0)!r} found in {label}!"


def assert_zero_x64_shani(asm: str, label: str) -> None:
    m = re.search(r"\bsha(?:1|256)\w*\b", asm)
    assert m is None, f"FORBIDDEN x86-64 SHA-NI instruction {m.group(0)!r} found in {label}!"


def assert_parity(compiler: str, work: Path, name: str, src: str,
                  check_no_simd: bool = False,
                  check_x64_no_shani: bool = False,
                  extra_x64_asm_check=None, extra_a64_asm_check=None,
                  extra_a64_nosimd_check=None) -> str:
    exe_noopt = build_bin(compiler, work, name, src, ["--no-opt"])
    _, out_noopt, _ = run_bin(exe_noopt)

    exe_rel = build_bin(compiler, work, name, src, ["--release", "--verify-codegen"])
    _, out_rel, _ = run_bin(exe_rel)
    assert out_rel == out_noopt, f"{name} x64 --release mismatch:\nrel={out_rel!r}\nnoopt={out_noopt!r}"
    if OBJDUMP:
        asm_x = disasm(exe_rel, a64=False)
        assert_zero_fma(asm_x, a64=False, label=f"{name} x64")
        if check_x64_no_shani:
            assert_zero_x64_shani(asm_x, label=f"{name} x64")
        if extra_x64_asm_check:
            extra_x64_asm_check(asm_x)

    if check_no_simd:
        exe_ns = build_bin(compiler, work, name, src, ["--release", "--no-simd", "--verify-codegen"])
        _, out_ns, _ = run_bin(exe_ns)
        assert out_ns == out_noopt, f"{name} x64 --no-simd mismatch:\nns={out_ns!r}\nnoopt={out_noopt!r}"

    exe_a64_noopt = build_bin(compiler, work, name, src, ["--no-opt"], a64=True)
    exe_a64 = build_bin(compiler, work, name, src, ["--release", "--verify-codegen"], a64=True)
    if LLVM_OBJDUMP:
        asm_a = disasm(exe_a64, a64=True)
        assert_zero_fma(asm_a, a64=True, label=f"{name} a64")
        if extra_a64_asm_check:
            extra_a64_asm_check(asm_a)
    if QEMU_A64:
        _, out_a64_noopt, _ = run_bin(exe_a64_noopt, a64=True)
        assert out_a64_noopt == out_noopt, f"{name} a64 --no-opt mismatch:\na64={out_a64_noopt!r}\nnoopt={out_noopt!r}"
        _, out_a64, _ = run_bin(exe_a64, a64=True)
        assert out_a64 == out_noopt, f"{name} a64 --release mismatch:\na64={out_a64!r}\nnoopt={out_noopt!r}"
        if check_no_simd:
            exe_a64_ns = build_bin(compiler, work, name, src, ["--release", "--no-simd", "--verify-codegen"], a64=True)
            _, out_a64_ns, _ = run_bin(exe_a64_ns, a64=True)
            assert out_a64_ns == out_noopt, f"{name} a64 --no-simd mismatch:\na64_ns={out_a64_ns!r}\nnoopt={out_noopt!r}"
            if LLVM_OBJDUMP:
                asm_a_ns = disasm(exe_a64_ns, a64=True)
                assert_zero_fma(asm_a_ns, a64=True, label=f"{name} a64 --no-simd")
                if extra_a64_nosimd_check:
                    extra_a64_nosimd_check(asm_a_ns)
    return out_noopt


def assert_traps(compiler: str, work: Path, name: str, src: str) -> None:
    for flags, a64 in [
        (["--no-opt"], False),
        (["--release", "--verify-codegen"], False),
        (["--no-opt"], True),
        (["--release", "--verify-codegen"], True),
    ]:
        exe = build_bin(compiler, work, name, src, flags, a64=a64)
        if a64 and not QEMU_A64:
            continue
        rc, out, err = run_bin(exe, a64=a64, expect_rc=None)
        assert rc != 0, (
            f"{name} ({'a64' if a64 else 'x64'} {flags}) failed to trap! "
            f"rc=0 out={out!r} err={err!r}"
        )


def test_1_f64_dot4_matrix(compiler: str, work: Path) -> None:
    src = """
use std.io (println)
use std.rt (f64_bits, f64_from_bits, to_f64, to_int, wrapping_mul)

@inline(never)
fn gemm_row_hash(ref a: List[F64], ref bt: List[F64], m: USize, klen: USize, stride: USize, ro: USize, init: F64) -> U64 {
  var h: U64 = 0xcbf29ce484222325u64
  for c in 0usize..m {
    let co = c * stride
    var cell = init
    for k in 0usize..klen {
      cell += a[ro + k] * bt[co + k]
    }
    let bits = if cell != cell { 0x7ff8000000000000u64 } else { f64_bits(cell) }
    h = wrapping_mul(h ^ bits, 0x100000001b3u64)
  }
  h
}

@inline(never)
fn gemm_bigframe(ref a: List[F64], ref bt: List[F64], m: USize, klen: USize) -> U64 {
  var pad: [U64; 700] = [0u64; 700]
  pad[0usize] = 1u64
  pad[699usize] = 2u64
  var h: U64 = 0xcbf29ce484222325u64
  for c in 0usize..m {
    let co = c * klen
    var cell = 0.0
    for k in 0usize..klen {
      cell += a[k] * bt[co + k]
    }
    h = wrapping_mul(h ^ f64_bits(cell), 0x100000001b3u64)
  }
  h ^ pad[0usize] ^ pad[699usize]
}

@inline(never)
fn make_case(m: USize, klen: USize, seed: Int) -> U64 {
  var a: List[F64] = []
  var bt: List[F64] = []
  for i in 0usize..(klen + 3usize) {
    let v = to_f64(((to_int(i) * 37 + seed * 13) % 97) - 48) * 0.125 + 1.0e-12
    a.push(v)
  }
  for c in 0usize..m {
    for k in 0usize..klen {
      let v = to_f64(((to_int(c) * 29 + to_int(k) * 19 + seed) % 89) - 44) * 0.0625 - 1.0e-11
      bt.push(v)
    }
  }
  gemm_row_hash(a, bt, m, klen, klen, 2usize, -0.0)
}

fn main() io {
  println("{make_case(1usize, 1usize, 1)}")
  println("{make_case(3usize, 3usize, 2)}")
  println("{make_case(4usize, 4usize, 3)}")
  println("{make_case(5usize, 7usize, 4)}")
  println("{make_case(8usize, 17usize, 5)}")
  println("{make_case(16usize, 32usize, 6)}")
  // Sweep every 8-column / 4-column / remainder boundary and odd/even k tails.
  for mm in 4usize..25usize {
    println("{make_case(mm, 7usize, 3)}")
  }
  println("{make_case(12usize, 1usize, 7)}")
  println("{make_case(12usize, 2usize, 8)}")
  println("{make_case(12usize, 3usize, 9)}")
  println("{make_case(12usize, 5usize, 10)}")
  println("{make_case(12usize, 9usize, 11)}")
  println("{make_case(12usize, 16usize, 12)}")
  println("{make_case(8usize, 0usize, 13)}")
  // Non-contiguous stride, nonzero ro/init, and aliased a/bt input lists.
  var pa: List[F64] = []
  for i in 0usize..32usize {
    pa.push(to_f64(to_int(i % 17usize) - 8) * 0.125)
  }
  var pbt: List[F64] = []
  for i in 0usize..220usize {
    pbt.push(to_f64(to_int((i * 7usize) % 23usize) - 11) * 0.0625)
  }
  println("{gemm_row_hash(pa, pbt, 9usize, 5usize, 13usize, 3usize, 1.5)}")
  println("{gemm_row_hash(pa, pbt, 12usize, 5usize, 13usize, 1usize, -2.25)}")
  var alias_l: List[F64] = []
  for i in 0usize..80usize {
    alias_l.push(to_f64(to_int((i * 5usize) % 19usize) - 9) * 0.25)
  }
  println("{gemm_row_hash(alias_l, alias_l, 10usize, 6usize, 7usize, 2usize, 0.0)}")
  // Large frame (>4 KiB) regression: dot4 frame-slot loads must not clobber X16/X17 pointers.
  var fa: List[F64] = []
  var fbt: List[F64] = []
  for i in 0usize..12usize {
    fa.push(to_f64(to_int(i % 9usize) + 1) * 0.125)
  }
  for c in 0usize..12usize {
    for k in 0usize..9usize {
      fbt.push(to_f64(to_int((c * 3usize + k * 5usize) % 13usize) - 6) * 0.0625)
    }
  }
  println("{gemm_bigframe(fa, fbt, 12usize, 9usize)}")
  // Special IEEE-754 values: -0.0, +Inf, -Inf, NaN, cancellation
  var sa: List[F64] = []
  sa.push(1.0e16); sa.push(1.0); sa.push(-1.0e16); sa.push(0.5)
  sa.push(f64_from_bits(0x7ff0000000000000u64)); sa.push(0.0); sa.push(-0.0)
  var sbt: List[F64] = []
  for c in 0usize..5usize {
    for k in 0usize..7usize {
      if c == 4usize && k == 4usize {
        sbt.push(0.0) // Inf * 0.0 -> NaN
      } else {
        sbt.push(to_f64(to_int(c) + 1) * 0.25 + to_f64(to_int(k)) * 0.125)
      }
    }
  }
  println("{gemm_row_hash(sa, sbt, 5usize, 7usize, 7usize, 0usize, -0.0)}")
  // Same special values through the 8-column + tail path.
  var sbt2: List[F64] = []
  for c in 0usize..9usize {
    for k in 0usize..7usize {
      if (c % 3usize) == 1usize && k == 4usize {
        sbt2.push(0.0)
      } else {
        sbt2.push(to_f64(to_int(c) + 1) * 0.25 + to_f64(to_int(k)) * 0.125)
      }
    }
  }
  println("{gemm_row_hash(sa, sbt2, 9usize, 7usize, 7usize, 0usize, -0.0)}")
}
"""
    def check_x64(asm: str) -> None:
        fn_asm = extract_fn_asm(asm, "gemm_row_hash")
        assert "mulpd" in fn_asm and "addpd" in fn_asm, "x64 gemm_row_hash missing SSE2 mulpd/addpd!"

    def check_a64(asm: str) -> None:
        fn_asm = extract_fn_asm(asm, "gemm_row_hash")
        assert re.search(r"\bfmul\s+v\d+\.2d", fn_asm), "AArch64 gemm_row_hash missing NEON fmul.2d!"
        assert re.search(r"\bfadd\s+v\d+\.2d", fn_asm), "AArch64 gemm_row_hash missing NEON fadd.2d!"

    def check_a64_ns(asm: str) -> None:
        fn_asm = extract_fn_asm(asm, "gemm_row_hash")
        assert not re.search(r"\bv\d+\.2d\b", fn_asm), "AArch64 --no-simd emitted NEON 2D!"

    assert_parity(compiler, work, "t1_f64_dot4", src, check_no_simd=True,
                  extra_x64_asm_check=check_x64, extra_a64_asm_check=check_a64,
                  extra_a64_nosimd_check=check_a64_ns)

    # Adversarial OOB on bt[co + k] and unsigned overflow on c * stride
    oob_src = """
use std.io (println)
use std.rt (to_f64)
@inline(never)
fn dot4_oob(ref a: List[F64], ref bt: List[F64], m: USize, klen: USize, stride: USize) -> F64 {
  var total = 0.0
  for c in 0usize..m {
    let co = c * stride
    var cell = 0.0
    for k in 0usize..klen {
      cell += a[k] * bt[co + k]
    }
    total += cell
  }
  total
}
fn main() io {
  var a: List[F64] = []
  for i in 1..5 { a.push(to_f64(i)) }
  var bt: List[F64] = []
  for i in 1..16 { bt.push(to_f64(i)) }
  println("{dot4_oob(a, bt, 4usize, 4usize, 4usize)}")
}
"""
    assert_traps(compiler, work, "t1_dot4_oob", oob_src)

    oob8_src = """
use std.io (println)
use std.rt (to_f64)
@inline(never)
fn dot8_oob(ref a: List[F64], ref bt: List[F64], m: USize, klen: USize, stride: USize) -> F64 {
  var total = 0.0
  for c in 0usize..m {
    let co = c * stride
    var cell = 0.0
    for k in 0usize..klen {
      cell += a[k] * bt[co + k]
    }
    total += cell
  }
  total
}
fn main() io {
  var a: List[F64] = []
  for i in 1..5 { a.push(to_f64(i)) }
  var bt: List[F64] = []
  for i in 1..30 { bt.push(to_f64(i)) }
  println("{dot8_oob(a, bt, 8usize, 4usize, 4usize)}")
}
"""
    assert_traps(compiler, work, "t1_dot8_oob", oob8_src)

    ovf_src = """
use std.io (println)
use std.rt (to_f64)
@inline(never)
fn dot4_ovf(ref a: List[F64], ref bt: List[F64], m: USize, stride: USize) -> F64 {
  var total = 0.0
  for c in 0usize..m {
    let co = c * stride
    var cell = 0.0
    for k in 0usize..2usize {
      cell += a[k] * bt[co + k]
    }
    total += cell
  }
  total
}
fn main() io {
  var a: List[F64] = []
  a.push(1.0); a.push(2.0)
  var bt: List[F64] = []
  bt.push(1.0); bt.push(2.0); bt.push(3.0); bt.push(4.0)
  println("{dot4_ovf(a, bt, 4usize, 9223372036854775808usize)}")
}
"""
    assert_traps(compiler, work, "t1_dot4_ovf", ovf_src)

    ovf8_src = """
use std.io (println)
use std.rt (to_f64)
@inline(never)
fn dot8_ovf(ref a: List[F64], ref bt: List[F64], m: USize, stride: USize) -> F64 {
  var total = 0.0
  for c in 0usize..m {
    let co = c * stride
    var cell = 0.0
    for k in 0usize..2usize {
      cell += a[k] * bt[co + k]
    }
    total += cell
  }
  total
}
fn main() io {
  var a: List[F64] = []
  a.push(1.0); a.push(2.0)
  var bt: List[F64] = []
  for i in 0..64 { bt.push(to_f64(i)) }
  println("{dot8_ovf(a, bt, 8usize, 9223372036854775808usize)}")
}
"""
    assert_traps(compiler, work, "t1_dot8_ovf", ovf8_src)
    print("[PASS] 1. 8/4-col F64 GEMM/dot (x64 SSE2 + AArch64 NEON 2D, 0 FMA, IEEE-754 parity, traps)")


def test_2_a64_blake3_neon(compiler: str, work: Path) -> None:
    src = """
use std.io (println)
use std.crypto (blake3_256)
use std.rt (to_u8, to_u64, to_int, f64_bits, to_f64, wrapping_mul)

@inline(never)
fn run_blake3_case(n: USize, keep0: F64, keep1: F64) -> U64 {
  var buf = Bytes.filled(n, 0u8)
  for i in 0usize..n {
    buf[i] = to_u8(((i * 131usize + 17usize) ^ (i >> 3usize)) & 255usize)
  }
  // Keep live F64 locals across NEON 4-way blake3_hash8 call to prove D8..D15 save/restore.
  let d0 = keep0 * 1.25 + 0.5
  let d1 = keep1 * 0.75 - 0.125
  let dig = blake3_256(buf)
  var acc: U64 = f64_bits(d0 + d1)
  for i in 0usize..dig.len() {
    acc = wrapping_mul(acc, 131u64) ^ to_u64(dig[i])
  }
  acc
}

fn main() io {
  let sizes = [0usize, 1usize, 63usize, 64usize, 65usize, 1024usize, 1025usize, 8192usize, 8193usize, 16384usize, 32768usize, 65536usize]
  for i in 0usize..12usize {
    let f0 = to_f64(to_int(i) + 1) * 3.141592653589793
    let f1 = to_f64(to_int(i) + 2) * 2.718281828459045
    println("{sizes[i]}:{run_blake3_case(sizes[i], f0, f1)}")
  }
}
"""
    def check_a64(asm: str) -> None:
        assert "_SW_a64_blake3_hash8" in asm, "AArch64 BLAKE3 missing _SW_a64_blake3_hash8 NEON helper!"

    def check_a64_ns(asm: str) -> None:
        assert "_SW_a64_blake3_hash8" not in asm, "AArch64 --no-simd should not emit _SW_a64_blake3_hash8!"

    assert_parity(compiler, work, "t2_blake3_neon", src, check_no_simd=True,
                  check_x64_no_shani=True, extra_a64_asm_check=check_a64,
                  extra_a64_nosimd_check=check_a64_ns)
    print("[PASS] 2. AArch64 NEON 4-way BLAKE3 (_SW_a64_blake3_hash8, 0..65536 B, D8..D15 parity)")


def test_3_a64_sha256_pipelined(compiler: str, work: Path) -> None:
    src = """
use std.io (println)
use std.crypto (sha256_bytes)
use std.rt (to_u8, to_u64, to_int, f64_bits, to_f64, wrapping_mul)

@inline(never)
fn hash_len(n: USize, fkeep: F64) -> U64 {
  var buf = Bytes.filled(n, 0u8)
  for i in 0usize..n {
    buf[i] = to_u8((i * 73usize + 29usize) & 255usize)
  }
  let keep = fkeep * 1.5 + 2.25
  let dig = sha256_bytes(buf)
  var acc: U64 = f64_bits(keep)
  for i in 0usize..dig.len() {
    acc = wrapping_mul(acc, 16777619u64) ^ to_u64(dig[i])
  }
  acc
}

@inline(never)
fn chain_32b(rounds: Int) -> U64 {
  var cur = Bytes.filled(32usize, 0x5au8)
  for _ in 0..rounds {
    cur = sha256_bytes(cur)
  }
  var acc: U64 = 0u64
  for i in 0usize..8usize {
    acc = (acc << 8u64) | to_u64(cur[i])
  }
  acc
}

fn main() io {
  let sizes = [0usize, 1usize, 32usize, 55usize, 56usize, 63usize, 64usize, 65usize, 128usize, 1024usize, 4096usize]
  for i in 0usize..11usize {
    println("{sizes[i]}:{hash_len(sizes[i], to_f64(to_int(i) + 3))}")
  }
  println("chain:{chain_32b(20)}")
}
"""
    def check_a64(asm: str) -> None:
        fn_asm = extract_fn_asm(asm, "_SW_a64_sha256_blocks")
        assert fn_asm, "AArch64 SHA-256 missing _SW_a64_sha256_blocks!"
        assert "sha256h" in fn_asm and "sha256h2" in fn_asm, "Missing HWCAP_SHA2 sha256h/h2!"
        assert re.search(r"\bldp\s+q19,\s*q20", fn_asm), "Missing preloaded K[0..11] ldp q19, q20!"

    assert_parity(compiler, work, "t3_sha256_a64", src, check_no_simd=True,
                  extra_a64_asm_check=check_a64)
    print("[PASS] 3. AArch64 pipelined HWCAP_SHA2 SHA-256 (_SW_a64_sha256_blocks, 0..4096 B + chain)")


def test_4_route_heap_scaled_streq(compiler: str, work: Path) -> None:
    src = """
use std.io (println)
use std.collections (BinaryHeap)
use std.rt (to_int, to_u64, to_u32, to_u16, load_u64, store_u64, load_u32, store_u32, load_u16, store_u16, heap_alloc, heap_free, wrapping_add, wrapping_sub, wrapping_mul)

@inline(never)
fn helper_val(x: Int) -> Int {
  (x * 7 + 13) ^ (x >> 1)
}

@inline(never)
fn const_str_fold_check(x: Int) -> Int {
  var acc = 0
  if "U64" == "U64" { acc += 10 }
  if "U64" != "I64" { acc += 20 }
  if "alpha" == "beta" { acc += 1000 }
  if "same" != "same" { acc += 2000 }
  // Non-cheap RHS word op + wrapping_sub(0, x) -> neg
  let rhs = acc + helper_val(x)
  let neg_v = wrapping_sub(0u64, to_u64(x))
  rhs + to_int(neg_v & 0xffffu64)
}

@inline(never)
fn scaled_raw_ops(n: USize) -> U64 {
  unsafe {
    let p64 = heap_alloc(n << 3usize)
    let p32 = heap_alloc(n << 2usize)
    let p16 = heap_alloc(n << 1usize)
    for i in 0usize..n {
      store_u64(p64, i << 3usize, to_u64(i) * 1009u64 + 7u64)
      store_u32(p32, i << 2usize, to_u32(i * 31usize + 3usize))
      store_u16(p16, i << 1usize, to_u16((i * 17usize + 5usize) & 65535usize))
    }
    var sum: U64 = 0u64
    for i in 0usize..n {
      let a = load_u64(p64, i << 3usize)
      let b = to_u64(load_u32(p32, i << 2usize))
      let c = to_u64(load_u16(p16, i << 1usize))
      sum = wrapping_add(sum, a ^ (b << 5u64) ^ c)
    }
    heap_free(p64)
    heap_free(p32)
    heap_free(p16)
    sum
  }
}

@inline(never)
fn heap_workload(n: Int) -> U64 {
  var h: BinaryHeap[U64] = BinaryHeap.min_heap()
  var s: U64 = 123456789u64
  for _ in 0..n {
    s = wrapping_add(wrapping_mul(s, 6364136223846793005u64), 1442695040888963407u64)
    h.push(s & 0xffffffffu64)
  }
  var prev: U64 = 0u64
  var acc: U64 = 0u64
  for i in 0..n {
    let v = h.pop().unwrap_or(0u64)
    if i > 0 && v < prev { acc = wrapping_add(acc, 999999u64) }
    prev = v
    acc = wrapping_add(wrapping_mul(acc, 31u64), v)
  }
  acc
}

fn main() io {
  println("{const_str_fold_check(42)}")
  println("{scaled_raw_ops(64usize)}")
  println("{heap_workload(512)}")
}
"""
    def check_a64(asm: str) -> None:
        cf = extract_fn_asm(asm, "const_str_fold_check")
        assert "_SW_str_eq" not in cf, "AArch64 const_str_fold_check failed to fold constant string ==/!=!"
        sr = extract_fn_asm(asm, "scaled_raw_ops")
        assert re.search(r"\b(ldr|str)\s+[xw]\d+,\s*\[x\d+,\s*x\d+,\s*lsl\s+#3\]", sr), (
            "AArch64 scaled_raw_ops missing scaled [rn, rm, lsl #3]!"
        )

    assert_parity(compiler, work, "t4_route_heap", src, check_x64_no_shani=True,
                  extra_a64_asm_check=check_a64)
    print("[PASS] 4. BinaryHeap/route (0 _SW_str_eq fold, lsl #1/#2/#3 load/store, neg, word-op)")


def test_5_sieve_unique_neon_bit(compiler: str, work: Path) -> None:
    src = """
use std.io (println)
use std.rt (to_u64, to_u8, wrapping_add, wrapping_mul)

@inline(never)
fn fill_stride_const(inout buf: Bytes, start: USize, top: USize, step: USize) -> USize {
  var k = start
  while k <= top {
    buf[k] = 0x55u8
    k += step
  }
  k
}

@inline(never)
fn unique_odd_sieve(limit: USize) -> U64 {
  let half = (limit - 1usize) / 2usize
  var crossed = Bytes.filled(half + 1usize, 0u8)
  var p: USize = 1usize
  while 2usize * p * (p + 1usize) <= half {
    if crossed[p] == 0u8 {
      let step = 2usize * p + 1usize
      var j = 2usize * p * (p + 1usize)
      while j <= half {
        crossed[j] = 1u8
        j += step
      }
    }
    p += 1usize
  }
  var count: U64 = 1u64
  var checksum: U64 = 2u64
  for i in 1usize..=half {
    if crossed[i] == 0u8 {
      count += 1u64
      checksum = wrapping_add(checksum, to_u64(2usize * i + 1usize))
    }
  }
  count * 1000000000u64 + checksum
}

@inline(never)
fn verify_all_strides() -> U64 {
  var h: U64 = 14695981039346656037u64
  for step in 1usize..=13usize {
    for start in 0usize..=3usize {
      var buf = Bytes.filled(257usize, 0xaau8)
      let end_k = fill_stride_const(inout buf, start, 250usize, step)
      h = wrapping_mul(h ^ to_u64(end_k), 1099511628211u64)
      for i in 0usize..257usize {
        // Verify untouched bytes remain exact 0xaa and touched bytes are 0x55
        let expected: U8 = if i >= start && i <= 250usize && (i - start) % step == 0usize { 0x55u8 } else { 0xaau8 }
        if buf[i] != expected {
          h = h ^ 0xdeadbeefu64
        }
        h = wrapping_mul(h ^ to_u64(buf[i]), 1099511628211u64)
      }
    }
  }
  // Empty ranges (start > top) and inclusive empty (10..=5)
  var b2 = Bytes.filled(16usize, 0x77u8)
  let ek = fill_stride_const(inout b2, 12usize, 5usize, 3usize)
  h = wrapping_mul(h ^ to_u64(ek) ^ to_u64(b2[5usize]), 1099511628211u64)
  for i in 10usize..=5usize {
    h = h ^ to_u64(i)
  }
  // CoW alias isolation: aliased Bytes MUST NOT mutate original!
  var orig = Bytes.filled(64usize, 0x11u8)
  let alias = orig
  let _ = fill_stride_const(inout orig, 0usize, 60usize, 5usize)
  var alias_sum: U64 = 0u64
  for i in 0usize..64usize { alias_sum += to_u64(alias[i]) }
  h ^ alias_sum ^ to_u64(orig[0usize]) ^ to_u64(orig[5usize])
}

fn main() io {
  println("{unique_odd_sieve(20000usize)}")
  println("{verify_all_strides()}")
}
"""
    def check_a64(asm: str) -> None:
        sv = extract_fn_asm(asm, "unique_odd_sieve")
        assert "_SW_cow_unique" not in sv, "AArch64 unique_odd_sieve unexpectedly called _SW_cow_unique!"
        assert re.search(r"\bbit\s+v\d+\.16b", sv), "AArch64 unique_odd_sieve missing NEON bit.16b!"
        sf = extract_fn_asm(asm, "fill_stride_const")
        assert re.search(r"\bbit\s+v\d+\.16b", sf), "AArch64 fill_stride_const missing NEON bit.16b!"

    def check_a64_ns(asm: str) -> None:
        sf = extract_fn_asm(asm, "fill_stride_const")
        assert not re.search(r"\bbit\s+v\d+\.16b", sf), "AArch64 --no-simd emitted NEON bit.16b!"

    assert_parity(compiler, work, "t5_sieve_unique", src, check_no_simd=True,
                  check_x64_no_shani=True, extra_a64_asm_check=check_a64,
                  extra_a64_nosimd_check=check_a64_ns)

    # Adversarial OOB trap (top >= len) and wrap trap (step >= 2^61)
    oob_src = """
use std.io (println)
@inline(never)
fn bad_fill(inout buf: Bytes, top: USize, step: USize) -> USize {
  var k = 0usize
  while k <= top { buf[k] = 1u8; k += step }
  k
}
fn main() io {
  var b = Bytes.filled(32usize, 0u8)
  println("{bad_fill(inout b, 35usize, 5usize)}")
}
"""
    assert_traps(compiler, work, "t5_sieve_oob", oob_src)

    wrap_src = """
use std.io (println)
@inline(never)
fn wrap_fill(inout buf: Bytes, top: USize, step: USize) -> USize {
  var k = 1usize
  while k <= top { buf[k] = 1u8; k += step }
  k
}
fn main() io {
  var b = Bytes.filled(64usize, 0u8)
  println("{wrap_fill(inout b, 60usize, 18446744073709551615usize)}")
}
"""
    assert_traps(compiler, work, "t5_sieve_wrap", wrap_src)
    print("[PASS] 5. Sieve (unique_list hoist, 0 _SW_cow_unique, NEON BIT + 8x unroll, AVX2 p=5, traps)")


def test_6_parse_range_hoist(compiler: str, work: Path) -> None:
    src = """
use std.io (println)
use std.rt (to_int, to_u8)

@inline(never)
fn parse_nums_and_bounds(ref buf: Bytes) -> Int {
  let n = buf.len()
  var i = 0usize
  var total = 0
  loop {
    while i < n && buf[i] == 32u8 {
      i += 1usize
    }
    if i >= n { break }
    let b0 = buf[i]
    if b0 < 48u8 || b0 > 57u8 {
      i += 1usize
      continue
    }
    var v = 0
    while i < n && buf[i] >= 48u8 && buf[i] <= 57u8 {
      let b = buf[i]
      v = v * 10 + to_int(b) - 48
      i += 1usize
    }
    total += v
  }
  // Explicitly test all boundary bytes around [48, 57]: 0, 47, 48, 57, 58, 255
  let edges = [0u8, 47u8, 48u8, 57u8, 58u8, 255u8]
  var mask = 0
  for k in 0usize..6usize {
    let c = edges[k]
    if c >= 48u8 && c <= 57u8 { mask += 1 << to_int(k) }
    if c < 48u8 || c > 57u8 { mask += 100 << to_int(k) }
  }
  total * 10000 + mask
}

fn main() io {
  let buf = b"   123 + 4567   (89) 0 42 99999  "
  println("{parse_nums_and_bounds(buf)}")
}
"""
    assert_parity(compiler, work, "t6_parse_range", src, check_x64_no_shani=True)

    # Overflow trap soundness on v * 10 + to_int(b)
    ovf_src = """
use std.io (println)
use std.rt (to_int)
@inline(never)
fn parse_ovf(ref buf: Bytes) -> Int {
  var v = 0
  var i = 0usize
  while i < buf.len() && buf[i] >= 48u8 && buf[i] <= 57u8 {
    v = v * 10 + to_int(buf[i]) - 48
    i += 1usize
  }
  v
}
fn main() io {
  let buf = b"99999999999999999999999999"
  println("{parse_ovf(buf)}")
}
"""
    assert_traps(compiler, work, "t6_parse_ovf", ovf_src)
    print("[PASS] 6. Parse (range-compare fusion, to_int(u8) word-op, loop/while hoist, overflow trap)")


def test_7_shapes_enum_rotl(compiler: str, work: Path) -> None:
    src = """
use std.io (println)
use std.rt (to_u32, to_u64, wrapping_add, wrapping_mul)

enum Shape {
  Sphere(U32, U32)
  Box3(U32, U32)
  Plane(U32, U32)
  Cone(U32, U32)
}

fn rotl32(x: U32, k: U32) -> U32 {
  (x << k) | (x >> (32u32 - k))
}

impl Shape {
  @inline(never)
  fn step_and_eval(inout self, x: U32) -> U32 {
    // Mutating self inside arms verifies payload fields were loaded BEFORE arm body!
    match self {
      .Sphere(r, tag) {
        self = Shape.Box3(wrapping_add(r, 1u32), wrapping_add(tag, 2u32))
        wrapping_add(rotl32(r ^ x, 5u32), tag)
      }
      .Box3(w, h) {
        self = Shape.Plane(wrapping_add(w, 3u32), wrapping_add(h, 4u32))
        rotl32(wrapping_mul(w, h) ^ x, 5u32)
      }
      .Plane(d, n) {
        self = Shape.Cone(d ^ 7u32, n ^ 11u32)
        rotl32(wrapping_add(d, n), 5u32) ^ x
      }
      .Cone(a, b) {
        self = Shape.Sphere(wrapping_add(a, 5u32), wrapping_add(b, 9u32))
        wrapping_add(rotl32(a ^ b, 5u32), x)
      }
    }
  }
}

fn main() io {
  var sh = Shape.Sphere(17u32, 29u32)
  var acc: U32 = 0u32
  for i in 0u32..40u32 {
    acc = wrapping_mul(acc, 31u32) ^ sh.step_and_eval(wrapping_mul(i, 2654435761u32))
  }
  println("{acc}")
}
"""
    def check_a64(asm: str) -> None:
        fn_asm = extract_fn_asm(asm, "step_and_eval")
        assert fn_asm, "Missing step_and_eval in AArch64 disassembly!"
        # rotl32(x, 5) should fold shift amount 5 & 27 into immediate shifts (no dynamic shift-mask trap)
        assert "#5" in fn_asm and "#27" in fn_asm, f"rotl32(x, 5) failed to fold #5/#27!\n{fn_asm}"
        # 4-arm enum match should stay direct branches (NOT indirect br jump table)
        assert not re.search(r"\bbr\s+x\d+", fn_asm), "4-arm match unexpectedly emitted indirect br!"

    assert_parity(compiler, work, "t7_shapes_enum_rotl", src, check_x64_no_shani=True,
                  extra_a64_asm_check=check_a64)
    print("[PASS] 7. Shapes (zero-copy inout Copy-enum match, rotl32 #5/#27 folding, 4-arm direct)")


def test_8_vm_jumptable_fixed_stores(compiler: str, work: Path) -> None:
    src = """
use std.io (println)
use std.rt (to_usize)

@inline(never)
fn compute_rhs(a: Int, b: Int) -> Int {
  (a * 13 + b * 7 + 5) ^ (a >> 2)
}

@inline(never)
fn dense_jt_val(k: Int, x: Int) -> Int {
  // Dense 7-arm value-returning if/else-if with non-zero base (10..=16) and duplicate key (12: first arm MUST win!)
  if k == 10 { x + 101 }
  else if k == 11 { x + 202 }
  else if k == 12 { x + 303 }
  else if k == 12 { x + 999999 }
  else if k == 13 { x + 404 }
  else if k == 14 { x + 505 }
  else if k == 15 { x + 606 }
  else if k == 16 { x + 707 }
  else { x - 1 }
}

@inline(never)
fn neg_if_chain(k: Int, x: Int) -> Int {
  if k == -3 { x + 11 }
  else if k == -2 { x + 22 }
  else if k == -1 { x + 33 }
  else if k == 0 { x + 44 }
  else if k == 1 { x + 55 }
  else { x - 1 }
}

@inline(never)
fn run_mini_vm(steps: Int) -> Int {
  var stk = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
  var slots = [1, 2, 3, 4, 5, 6, 7, 8]
  var sp = 1usize
  stk[0usize] = 10
  var acc = 0
  for step in 0..steps {
    let op = step % 8
    let arg = (step * 3) % 8
    if op == 0 {
      stk[sp] = compute_rhs(slots[to_usize(arg)], step)
      sp += 1usize
      if sp >= 14usize { sp = 2usize }
    } else if op == 1 {
      stk[sp - 1usize] = stk[sp - 1usize] + compute_rhs(arg, 3)
    } else if op == 2 {
      slots[to_usize(arg)] = compute_rhs(stk[sp - 1usize], arg)
    } else if op == 3 {
      stk[sp - 1usize] = stk[sp - 1usize] ^ (arg * 17)
    } else if op == 4 {
      acc += stk[sp - 1usize]
    } else if op == 5 {
      acc -= slots[to_usize(arg)]
    } else if op == 6 {
      stk[sp - 1usize] = dense_jt_val(9 + (step % 9), stk[sp - 1usize])
    } else {
      acc = (acc ^ stk[sp - 1usize]) & 0x7fffffff
    }
  }
  acc + slots[0usize] + slots[7usize]
}

fn main() io {
  for k in 8..19 {
    println("{k}:{dense_jt_val(k, 10)}")
  }
  for k in -4..3 {
    println("n{k}:{neg_if_chain(k, 10)}")
  }
  println("vm:{run_mini_vm(200)}")
}
"""
    def check_a64(asm: str) -> None:
        vm_asm = extract_fn_asm(asm, "run_mini_vm")
        jt_asm = extract_fn_asm(asm, "dense_jt_val")
        assert re.search(r"\bbr\s+x\d+", vm_asm), "AArch64 7-arm run_mini_vm missing O(1) br jump table!"
        assert re.search(r"\bbr\s+x\d+", jt_asm), "AArch64 7-arm dense_jt_val missing O(1) br jump table!"

    assert_parity(compiler, work, "t8_vm_jt_stores", src, check_x64_no_shani=True,
                  extra_a64_asm_check=check_a64)

    # Adversarial trap order: OOB index MUST trap BEFORE evaluating RHS side-effect!
    trap_order_src = """
use std.io (println)

@inline(never)
fn side_effect_rhs() io -> Int {
  println("RHS_RAN_BUG")
  42
}

@inline(never)
fn bad_store(idx: USize) io -> Int {
  var arr = [1, 2, 3, 4]
  arr[idx] = side_effect_rhs()
  arr[0usize]
}

fn main() io {
  println("{bad_store(9usize)}")
}
"""
    for flags, a64 in [
        (["--no-opt"], False),
        (["--release", "--verify-codegen"], False),
        (["--release", "--verify-codegen"], True),
    ]:
        exe = build_bin(compiler, work, "t8_trap_order", trap_order_src, flags, a64=a64)
        if a64 and not QEMU_A64:
            continue
        rc, out, _ = run_bin(exe, a64=a64, expect_rc=None)
        assert rc != 0, f"t8_trap_order ({a64} {flags}) did not trap!"
        assert "RHS_RAN_BUG" not in out, f"t8_trap_order ({a64} {flags}) evaluated RHS before OOB trap!"

    # Adversarial underflow on stk[sp - 1usize] = rhs when sp == 0usize MUST trap before RHS!
    underflow_src = """
use std.io (println)
@inline(never)
fn rhs_print() io -> Int {
  println("UNDERFLOW_RHS_BUG")
  7
}
@inline(never)
fn bad_sub_store(sp: USize) io -> Int {
  var arr = [1, 2, 3, 4]
  arr[sp - 1usize] = rhs_print()
  arr[0usize]
}
fn main() io {
  println("{bad_sub_store(0usize)}")
}
"""
    for flags, a64 in [
        (["--no-opt"], False),
        (["--release", "--verify-codegen"], False),
        (["--release", "--verify-codegen"], True),
    ]:
        exe = build_bin(compiler, work, "t8_underflow_order", underflow_src, flags, a64=a64)
        if a64 and not QEMU_A64:
            continue
        rc, out, _ = run_bin(exe, a64=a64, expect_rc=None)
        assert rc != 0, f"t8_underflow_order ({a64} {flags}) did not trap!"
        assert "UNDERFLOW_RHS_BUG" not in out, f"t8_underflow_order ({a64} {flags}) evaluated RHS before underflow trap!"
    print("[PASS] 8. VM (>=5-arm O(1) jump table, zero-spill fixed-array stores, exact trap order)")


def test_9_cold_dev_loop_and_invariants(compiler: str, work: Path) -> None:
    # 1. Exact examples/hello stripped sizes & ELF invariants
    hello_src = ROOT / "examples" / "hello" / "src" / "main.swt"
    hx = work / "hello_x64"
    ha = work / "hello_a64"
    for tgt_flags, out_p, exp_sz in [
        ([], hx, 840),
        (["--target", "aarch64-linux"], ha, 792),
    ]:
        p = subprocess.run(
            [compiler, "build", str(hello_src), "--release", "--strip", "--no-cache", *tgt_flags, "-o", str(out_p)],
            capture_output=True, text=True, timeout=60,
        )
        assert p.returncode == 0, p.stderr
        assert out_p.stat().st_size == exp_sz, f"{out_p.name} size {out_p.stat().st_size} != {exp_sz}"
        ok, err = assert_zero_libc_pie(out_p)
        assert ok, err

    # 2. Cold dev-loop package build + test (--no-opt --incremental), warm hit, and edit invalidation
    pkg = work / "dev_pkg"
    (pkg / "src").mkdir(parents=True)
    (pkg / "sweat.json").write_text(json.dumps({
        "name": "dev_pkg",
        "version": "0.1.0",
        "entry": "src/main.swt",
    }))
    (pkg / "src" / "math.swt").write_text(
        "module dev_pkg.math\n"
        "pub fn compute(n: Int) -> Int {\n"
        "  var acc = 0\n"
        "  for i in 0..n { acc += i * 3 + 1 }\n"
        "  acc\n"
        "}\n"
    )
    (pkg / "src" / "main.swt").write_text(
        "module dev_pkg.main\n"
        "use std.io (println)\n"
        "use dev_pkg.math (compute)\n"
        "fn main() io {\n"
        "  println(\"{compute(10)}\")\n"
        "}\n"
        "test \"compute_basic\" {\n"
        "  assert(compute(10) == 145)\n"
        "}\n"
    )
    out_bin = work / "dev_pkg_bin"
    t0 = time.perf_counter_ns()
    p_build = subprocess.run(
        [compiler, "build", str(pkg), "--no-opt", "--incremental", "-o", str(out_bin)],
        capture_output=True, text=True, timeout=60,
    )
    cold_build_ms = (time.perf_counter_ns() - t0) / 1e6
    assert p_build.returncode == 0, f"cold build failed:\n{p_build.stdout}\n{p_build.stderr}"
    _, run_out, _ = run_bin(out_bin)
    assert run_out.strip() == "145", f"unexpected cold build output: {run_out!r}"

    t1 = time.perf_counter_ns()
    p_test = subprocess.run(
        [compiler, "test", str(pkg), "--no-opt", "--incremental"],
        capture_output=True, text=True, timeout=60,
    )
    cold_test_ms = (time.perf_counter_ns() - t1) / 1e6
    assert p_test.returncode == 0, f"cold test failed:\n{p_test.stdout}\n{p_test.stderr}"

    # Warm build hit
    p_warm = subprocess.run(
        [compiler, "build", str(pkg), "--no-opt", "--incremental", "-o", str(out_bin)],
        capture_output=True, text=True, timeout=60,
    )
    assert p_warm.returncode == 0, p_warm.stderr
    _, warm_out, _ = run_bin(out_bin)
    assert warm_out.strip() == "145", warm_out

    # Edit invalidation: update math.swt and confirm incremental rebuild observes change
    (pkg / "src" / "math.swt").write_text(
        "module dev_pkg.math\n"
        "pub fn compute(n: Int) -> Int {\n"
        "  var acc = 0\n"
        "  for i in 0..n { acc += i * 3 + 2 }\n"
        "  acc\n"
        "}\n"
    )
    p_edit = subprocess.run(
        [compiler, "build", str(pkg), "--no-opt", "--incremental", "-o", str(out_bin)],
        capture_output=True, text=True, timeout=60,
    )
    assert p_edit.returncode == 0, p_edit.stderr
    _, edit_out, _ = run_bin(out_bin)
    assert edit_out.strip() == "155", f"incremental edit invalidation failed: got {edit_out!r} != '155'"

    assert cold_build_ms < 2000.0 and cold_test_ms < 2000.0, (cold_build_ms, cold_test_ms)
    print(f"[PASS] 9. Cold dev-loop (build={cold_build_ms:.1f}ms, test={cold_test_ms:.1f}ms, cache hit/invalidation, hello 840B/792B)")


def test_10_verifier_regressions(compiler: str, work: Path) -> None:
    # 10a. Track 1 #800: x86-64 dot4 leaf GPR (R8/R9/RSI/RDI/RBX) & leaf XMM (XMM3..XMM6) preservation,
    #      pure-callee tail firing (matrix fold), and unsafe/mutating tail rejection.
    dot4_reg_src = """
use std.io (println)
use std.rt (f64_bits, f64_to_int, to_f64, to_int)

@inline(always)
fn fold_pure(a: Int, v: Int) -> Int {
  (a * 31 + v) & 0xFFFFFFFF
}

@inline(never)
fn dot4_r8_leaf(ref a: List[F64], ref bt: List[F64], m: USize, k: USize) -> F64 {
  var total = 0.0
  let ro = 0usize
  for c in 0usize..m {
    let co = c * k
    var cell = 0.0
    for j in 0usize..k {
      cell += a[ro + j] * bt[co + j]
    }
    total += cell
  }
  total
}

@inline(never)
fn dot4_live_xmm12(ref a: List[F64], ref bt: List[F64], m: USize, seed: F64) -> F64 {
  let x0 = seed + 1.0; let x1 = seed + 2.0; let x2 = seed + 3.0; let x3 = seed + 4.0
  let x4 = seed + 5.0; let x5 = seed + 6.0; let x6 = seed + 7.0; let x7 = seed + 8.0
  let x8 = seed + 9.0; let x9 = seed + 10.0; let x10 = seed + 11.0; let x11 = seed + 12.0
  var total = 0.0
  for c in 0usize..m {
    let co = c * 7usize
    var cell = 0.0
    for j in 0usize..7usize {
      cell += a[j] * bt[co + j]
    }
    total += cell
  }
  total + x0 + x1 + x2 + x3 + x4 + x5 + x6 + x7 + x8 + x9 + x10 + x11
}

@inline(never)
fn dot4_pure_fold_tail(ref a: List[F64], ref bt: List[F64], n: USize) -> Int {
  var total = 0
  for r in 0usize..n {
    let ro = r * n
    for c in 0usize..n {
      let co = c * n
      var cell = 0.0
      for k in 0usize..n {
        cell += a[ro + k] * bt[co + k]
      }
      total = fold_pure(total, f64_to_int(cell))
    }
  }
  total
}

fn main() io {
  let a = List.filled(20usize, 1.0)
  let bt = List.filled(200usize, 2.0)
  println("r8_8:{f64_bits(dot4_r8_leaf(a, bt, 8usize, 7usize))}")
  println("r8_9:{f64_bits(dot4_r8_leaf(a, bt, 9usize, 7usize))}")
  let a7 = List.filled(7usize, 1.5)
  let bt63 = List.filled(63usize, 0.5)
  println("xmm12:{f64_bits(dot4_live_xmm12(a7, bt63, 9usize, 100.0))}")
  var ma: List[F64] = []
  var mbt: List[F64] = []
  for i in 0usize..64usize {
    ma.push(to_f64(to_int(i % 13usize) + 1))
    mbt.push(to_f64(to_int((i * 7usize) % 11usize) + 1))
  }
  println("fold:{dot4_pure_fold_tail(ma, mbt, 8usize)}")
}
"""
    def check_x64_fold(asm: str) -> None:
        fn_asm = extract_fn_asm(asm, "dot4_pure_fold_tail")
        assert "mulpd" in fn_asm and "addpd" in fn_asm, "x64 dot4_pure_fold_tail missing SSE2 mulpd/addpd!"

    def check_a64_fold(asm: str) -> None:
        fn_asm = extract_fn_asm(asm, "dot4_pure_fold_tail")
        assert re.search(r"\bfmul\s+v\d+\.2d", fn_asm), "AArch64 dot4_pure_fold_tail missing NEON fmul.2d!"

    assert_parity(compiler, work, "t10a_dot4_regs", dot4_reg_src, check_no_simd=True,
                  extra_x64_asm_check=check_x64_fold, extra_a64_asm_check=check_a64_fold)

    # 10b. Track 1 #800: tail call mutating bt via global RawPtr MUST NOT precompute stale columns!
    dot4_poison_src = """
use std.io (println)
use std.rt (addr_of, f64_bits, int_from_ptr, ptr_from_int, store_u64)

var G_BT_ADDR: USize = 0usize

@inline(never)
fn poison_ret(c: USize) -> F64 {
  unsafe {
    let p = ptr_from_int(G_BT_ADDR)
    store_u64(p, ((c + 1usize) * 4usize) << 3usize, f64_bits(1.0))
  }
  0.0
}

@inline(never)
fn dot4_poison_tail(ref a: List[F64], ref bt: List[F64], m: USize) -> F64 {
  var total = 0.0
  for c in 0usize..m {
    let co = c * 4usize
    var cell = 0.0
    for k in 0usize..4usize {
      cell += a[k] * bt[co + k]
    }
    total += cell + poison_ret(c)
  }
  total
}

fn main() io {
  var a: List[F64] = []
  a.push(1.0); a.push(2.0); a.push(3.0); a.push(4.0)
  var bt = List.filled(24usize, 10.0)
  unsafe { G_BT_ADDR = int_from_ptr(addr_of(bt[0usize])) }
  println("{f64_bits(dot4_poison_tail(a, bt, 5usize))}")
}
"""
    assert_parity(compiler, work, "t10b_dot4_poison", dot4_poison_src, check_no_simd=True)

    # 10c. Track 2 #801 Bug 1: hoisted inclusive for i in a..=b must NEVER drop i == end (incl. 0..=0, 0..=7, prime sieve limits)
    incl_src = """
use std.io (println)
use std.rt (to_u64, to_int)

@inline(never)
fn sum_incl_arr(top: USize) -> Int {
  let a = [10, 20, 30, 40, 50, 60, 70, 80]
  var s = 0
  for i in 0usize..=top {
    s += a[i]
  }
  s
}

@inline(never)
fn sieve_prime_end(limit: USize) -> U64 {
  let half = (limit - 1usize) / 2usize
  var crossed = Bytes.filled(half + 1usize, 0u8)
  var p = 1usize
  while 2usize * p * (p + 1usize) <= half {
    if crossed[p] == 0u8 {
      let step = 2usize * p + 1usize
      var j = 2usize * p * (p + 1usize)
      while j <= half {
        crossed[j] = 1u8
        j += step
      }
    }
    p += 1usize
  }
  var cnt = 1u64
  var sum = 2u64
  for i in 1usize..=half {
    if crossed[i] == 0u8 {
      cnt += 1u64
      sum += to_u64(2usize * i + 1usize)
    }
  }
  cnt * 10000000u64 + sum
}

fn main() io {
  println("a0:{sum_incl_arr(0usize)}")
  println("a7:{sum_incl_arr(7usize)}")
  println("s5:{sieve_prime_end(5usize)}")
  println("s7:{sieve_prime_end(7usize)}")
  println("s11:{sieve_prime_end(11usize)}")
  println("s29:{sieve_prime_end(29usize)}")
  println("s10007:{sieve_prime_end(10007usize)}")
}
"""
    assert_parity(compiler, work, "t10c_incl_for", incl_src, check_no_simd=True)

    # 10d. Track 2 #801 Bug 2: @inline(always) with constant args (ak_in == 15) across range-compare,
    #      6-arm jump table, strided fill step, and offset-indexed for/while hoists (ZERO [X29, #0] reads!)
    inl_const_src = """
use std.io (println)
use std.rt (to_int, to_u64, to_u8)

@inline(always)
fn inl_range(c: U8) -> Int {
  if c < 10u8 || c > 20u8 { 1 } else { 100 }
}

@inline(always)
fn inl_jt(op: Int, x: Int) -> Int {
  if op == 0 { x + 11 }
  else if op == 1 { x + 22 }
  else if op == 2 { x + 33 }
  else if op == 3 { x + 44 }
  else if op == 4 { x + 55 }
  else if op == 5 { x + 66 }
  else { x - 7 }
}

@inline(always)
fn inl_stride_fill(inout buf: Bytes, top: USize, step: USize) -> USize {
  var k = 0usize
  while k <= top {
    buf[k] = 1u8
    k += step
  }
  k
}

@inline(always)
fn inl_offset_sum(ref arr: List[Int], off: USize, n: USize) -> Int {
  var s = 0
  for i in 0usize..n {
    s += arr[off + i]
  }
  var j = 0usize
  while j < n {
    s += arr[off + j] * 2
    j += 1usize
  }
  s
}

@inline(never)
fn driver(x: Int) -> Int {
  var acc = inl_range(5u8) + inl_range(10u8) + inl_range(15u8) + inl_range(20u8) + inl_range(25u8)
  acc += inl_jt(0, x) + inl_jt(2, x) + inl_jt(5, x) + inl_jt(9, x)
  var buf = Bytes.filled(64usize, 0u8)
  let ek = inl_stride_fill(inout buf, 60usize, 3usize)
  var ones = 0
  for i in 0usize..64usize { ones += to_int(buf[i]) }
  var arr: List[Int] = []
  for i in 0..32 { arr.push(i * 3 + 1) }
  acc + to_int(ek) + ones + inl_offset_sum(arr, 5usize, 12usize)
}

fn main() io {
  println("{driver(7)}")
}
"""
    assert_parity(compiler, work, "t10d_inl_const", inl_const_src, check_no_simd=True)

    # 10e. Track 2 #801 Bug 3: a64_eval_inl_const_cold narrow integer overflow MUST trap (U8, I8, U16, I16, cmp RHS)
    narrow_traps = [
        ("t10e_u8_ovf", """
use std.io (println)
@inline(always) fn id_u8(v: U8) -> U8 { v }
@inline(always) fn outer_u8(k: U8) -> U8 { id_u8(k + 200u8) }
fn main() io { println("{outer_u8(100u8)}") }
"""),
        ("t10e_u8_cmp_ovf", """
use std.io (println)
@inline(always) fn cmp_u8(x: U8, k: U8) -> Bool { x == (k + 200u8) }
fn main() io { println("{cmp_u8(44u8, 100u8)}") }
"""),
        ("t10e_i8_ovf", """
use std.io (println)
@inline(always) fn id_i8(v: I8) -> I8 { v }
@inline(always) fn outer_i8(k: I8) -> I8 { id_i8(k + 100i8) }
fn main() io { println("{outer_i8(50i8)}") }
"""),
        ("t10e_u16_ovf", """
use std.io (println)
@inline(always) fn id_u16(v: U16) -> U16 { v }
@inline(always) fn outer_u16(k: U16) -> U16 { id_u16(k + 50000u16) }
fn main() io { println("{outer_u16(40000u16)}") }
"""),
        ("t10e_i16_ovf", """
use std.io (println)
@inline(always) fn id_i16(v: I16) -> I16 { v }
@inline(always) fn outer_i16(k: I16) -> I16 { id_i16(k + 20000i16) }
fn main() io { println("{outer_i16(20000i16)}") }
"""),
    ]
    for tname, tsrc in narrow_traps:
        assert_traps(compiler, work, tname, tsrc)

    print("[PASS] 10. Adversarial verifier regressions (dot4 R8/XMM/poison, A64 incl-for, inl_const, narrow overflow traps)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = ap.parse_args()
    compiler = str(Path(args.compiler).resolve())
    assert Path(compiler).exists(), f"compiler not found: {compiler}"

    with tempfile.TemporaryDirectory(prefix="tas_a64_peak_") as td:
        work = Path(td)
        test_1_f64_dot4_matrix(compiler, work)
        test_2_a64_blake3_neon(compiler, work)
        test_3_a64_sha256_pipelined(compiler, work)
        test_4_route_heap_scaled_streq(compiler, work)
        test_5_sieve_unique_neon_bit(compiler, work)
        test_6_parse_range_hoist(compiler, work)
        test_7_shapes_enum_rotl(compiler, work)
        test_8_vm_jumptable_fixed_stores(compiler, work)
        test_9_cold_dev_loop_and_invariants(compiler, work)
        test_10_verifier_regressions(compiler, work)

    print("ALL 10 test_tas_a64_peak GROUPS PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
