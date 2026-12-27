#!/usr/bin/env python3
"""Cross-target parity regression for `par for` / `simd for` scalar fallbacks.

Sweat 1.1.7 lowers proved `simd for` loops to packed SSE2/AVX2 masked
kernels and `par for` / `par simd for` loops to multicore dispatch on
x86-64 Linux only (compiler/src/masked_simd.swt, compiler/src/par_loop.swt).
AArch64, wasm32 and --no-opt use the scalar loop. --no-simd permits
scalar workers. Small ranges and single-CPU hosts can still use SIMD.
Variable upper bounds beyond an array length must decline the packed /
parallel path at runtime and then trap in the scalar loop
(`index out of bounds` panic on native/AArch64, `unreachable` trap on
wasm32); they must never be silently clamped or executed out of bounds.

This regression builds one self-checking parity program and one program
per overbound shape, then runs them:

  * native x86-64   --release, --no-opt, --no-simd --release
  * AArch64 Linux   --release, --no-opt        (qemu-aarch64-static)
  * wasm32 (WASI)   --release, --no-opt        (node, preview1 WASI)

The parity program recomputes every annotated result with a plain
scalar `for` in the same binary and prints per-kernel `bad=` counts
plus a NaN-canonicalised bit hash.  Stdout must be byte-identical
across every target/mode (the raw-bits `head=` line is normalised in
Python: NaN lanes must be NaN on every target, payloads may differ).
Kernels cover divergent per-lane `while` iteration counts (contractive
and additive), a decreasing while, branch selects, if-statement
stores, masked (single-branch) stores, compound updates + negation,
NaN/Inf/-0/subnormal lanes in a select kernel, a two-input kernel and
an integer wrapping kernel (both declined to scalar even on x86-64),
`ref`-parameter inputs, and sizes straddling the vector width and the
packed worker threshold. Injected launch failures live in test_par_for.py.

Divergent-while bodies are chosen to progress for every finite lane
(scalar semantics diverge too for e.g. `-Inf` under `x < lim { x =
x * 1.25 }`, or negative lanes under `x = x * 1.25 + 2x`); extreme
non-finite lanes are exercised in the select / decreasing kernels
where they terminate immediately.

Usage:
    python3 test_par_simd_cross.py [--compiler PATH] [--workdir DIR]
                                   [--strict] [--keep]

--compiler defaults to build/sweat-stage2. Missing qemu/node skip
their sections unless --strict.
Exit status is non-zero iff any check fails.
"""
import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path

# --------------------------------------------------------------------------
# Sweat parity program (single source; built for every target/mode)
# --------------------------------------------------------------------------

PARITY_SRC = """module parcross
use std.io (println)
use std.rt (f32_bits, f32_from_bits, wrapping_add, to_u64)

fn is_nan_b(b: U32) -> Bool { (b & 0x7f800000u32) == 0x7f800000u32 && (b & 0x007fffffu32) != 0u32 }
fn same_f32(a: F32, b: F32) -> Bool {
  let ab = f32_bits(a)
  let bb = f32_bits(b)
  if is_nan_b(bb) { return is_nan_b(ab) }
  ab == bb
}
fn canon_b(b: U32) -> U32 { if is_nan_b(b) { 0x7fc00000u32 } else { b } }
fn hash_can(ref a: [F32; 9001], n: USize) -> U32 {
  var h = 0u32
  for i in 0usize..n { h = ((h << 1u32) | (h >> 31u32)) ^ canon_b(f32_bits(a[i])) }
  h
}
fn seed(i: USize) -> F32 {
  var v = 1.0f32
  var j = 0usize
  while j < i % 89usize { v = v + 1.5f32; j = j + 1usize }
  v
}
fn kern_simd_ref(ref inp: [F32; 64]) -> U32 {
  var out: [F32; 64] = [0.0f32; 64]
  simd for i in 0usize..64usize {
    var x = inp[i]
    while x < 10.0f32 { x += 1.0f32 }
    out[i] = x
  }
  var h = 0u32
  for i in 0usize..64usize { h = ((h << 1u32) | (h >> 31u32)) ^ canon_b(f32_bits(out[i])) }
  h
}
fn kern_parsimd_ref(ref inp: [F32; 64]) io -> U32 {
  var out: [F32; 64] = [0.0f32; 64]
  par simd for i in 0usize..64usize {
    var x = inp[i]
    while x < 10.0f32 { x = x * 0.75f32 + 3.0f32 }
    out[i] = x
  }
  var h = 0u32
  for i in 0usize..64usize { h = ((h << 1u32) | (h >> 31u32)) ^ canon_b(f32_bits(out[i])) }
  h
}
@inline(never)
fn large(n: USize) io {
  var src = [0.5f32; 65539]
  var dst = [0.0f32; 65539]
  for i in 0usize..n { if i % 5usize == 0usize { src[i] = 4.0f32 } }
  par simd for i in 0usize..n {
    var x = src[i]
    while x < 32.0f32 { x = x * 1.5f32 + 1.0f32 }
    dst[i] = x
  }
  par for i in 0usize..n {
    var x = dst[i]
    while x > 2.0f32 { x = x * 0.5f32 }
    src[i] = x
  }
  var bad = 0
  for i in 0usize..n {
    var x = if i % 5usize == 0usize { 4.0f32 } else { 0.5f32 }
    while x < 32.0f32 { x = x * 1.5f32 + 1.0f32 }
    if f32_bits(x) != f32_bits(dst[i]) { bad += 1 }
    while x > 2.0f32 { x = x * 0.5f32 }
    if f32_bits(x) != f32_bits(src[i]) { bad += 1 }
  }
  for i in n..65539usize { assert src[i] == 0.5f32 && dst[i] == 0.0f32 }
  println("large n={n} bad={bad}")
}
fn main() io {
  for n in [16383usize, 16384usize, 65535usize, 65536usize, 65537usize] { large(n) }
  var src: [F32; 9001] = [0.0f32; 9001]
  var src2: [F32; 9001] = [0.0f32; 9001]
  var dst: [F32; 9001] = [0.0f32; 9001]
  let lim = 77.0f32
  // K1: divergent contractive while (per-lane iteration counts differ;
  // progresses for every finite lane, incl. negatives).
  for i in 0usize..9001 { src[i] = seed(i) - 20.0f32 }
  for n in [0usize, 1usize, 3usize, 4usize, 5usize, 7usize, 8usize, 9usize, 13usize, 16usize, 17usize, 37usize, 64usize, 65usize, 8191usize, 8192usize, 8193usize, 9000usize, 9001usize] {
    for i in 0usize..9001 { dst[i] = 0.0f32 }
    simd for i in 0usize..n {
      var x = src[i]
      while x < lim { x = x * 0.75f32 + 25.0f32 }
      dst[i] = x
    }
    var bad = 0
    for i in 0usize..n {
      var x = src[i]
      while x < lim { x = x * 0.75f32 + 25.0f32 }
      if !same_f32(dst[i], x) { bad = bad + 1 }
    }
    println("k1while n={n} bad={bad} h={hash_can(ref dst, n)}")
  }
  // K2: divergent additive while with compound updates.
  for i in 0usize..9001 { src[i] = seed(i) * 0.125f32 - 0.5f32 }
  for n in [0usize, 1usize, 3usize, 4usize, 5usize, 7usize, 8usize, 9usize, 13usize, 16usize, 17usize, 37usize, 64usize, 65usize, 8191usize, 8192usize, 8193usize, 9000usize, 9001usize] {
    simd for i in 0usize..n {
      var x = src[i]
      while x < 10.0f32 { x += 0.375f32 }
      dst[i] = x
    }
    var bad = 0
    for i in 0usize..n {
      var x = src[i]
      while x < 10.0f32 { x += 0.375f32 }
      if !same_f32(dst[i], x) { bad = bad + 1 }
    }
    println("k2addwhile n={n} bad={bad} h={hash_can(ref dst, n)}")
  }
  // K3: divergent decreasing while; NaN/-Inf/-0/subnormal lanes exit at once.
  for i in 0usize..9001 { src[i] = seed(i) }
  src[0usize] = f32_from_bits(0x7fc00001u32)
  src[1usize] = f32_from_bits(0xff800000u32)
  src[2usize] = f32_from_bits(0x80000000u32)
  src[3usize] = f32_from_bits(0x00000001u32)
  src[4usize] = f32_from_bits(0xbdc00000u32)
  for n in [0usize, 1usize, 3usize, 4usize, 5usize, 7usize, 8usize, 9usize, 13usize, 16usize, 17usize, 37usize, 64usize, 65usize, 8191usize, 8192usize, 8193usize, 9000usize, 9001usize] {
    par simd for i in 0usize..n {
      var x = src[i]
      while x > 0.4f32 { x = x * 0.5f32 }
      dst[i] = x
    }
    var bad = 0
    for i in 0usize..n {
      var x = src[i]
      while x > 0.4f32 { x = x * 0.5f32 }
      if !same_f32(dst[i], x) { bad = bad + 1 }
    }
    println("k3decwhile n={n} bad={bad} h={hash_can(ref dst, n)}")
  }
  // K4: extreme lanes through a select (all lanes store).
  src[0usize] = f32_from_bits(0x7fc00001u32)
  src[1usize] = f32_from_bits(0x7f800000u32)
  src[2usize] = f32_from_bits(0xff800000u32)
  src[3usize] = f32_from_bits(0x80000000u32)
  src[4usize] = f32_from_bits(0x00000001u32)
  src[5usize] = f32_from_bits(0x7f7fffffu32)
  src[6usize] = f32_from_bits(0xff7fffffu32)
  src[7usize] = f32_from_bits(0x00000000u32)
  for n in [0usize, 1usize, 3usize, 4usize, 5usize, 7usize, 8usize, 9usize, 13usize, 16usize, 17usize, 37usize, 64usize, 65usize, 8191usize, 8192usize, 8193usize, 9000usize, 9001usize] {
    simd for i in 0usize..n {
      let x = src[i]
      dst[i] = if x < 40.0f32 { x * 0.5f32 } else { x - 1.0f32 }
    }
    var bad = 0
    for i in 0usize..n {
      let x = src[i]
      let want = if x < 40.0f32 { x * 0.5f32 } else { x - 1.0f32 }
      if !same_f32(dst[i], want) { bad = bad + 1 }
    }
    println("k4select n={n} bad={bad} h={hash_can(ref dst, n)}")
  }
  println("head b0={f32_bits(dst[0usize])} b1={f32_bits(dst[1usize])} b2={f32_bits(dst[2usize])} b3={f32_bits(dst[3usize])} b4={f32_bits(dst[4usize])} b5={f32_bits(dst[5usize])} b6={f32_bits(dst[6usize])} b7={f32_bits(dst[7usize])}")
  // K5: if-statement stores under par simd (packed select-store >= 8192 on x86-64).
  for i in 0usize..9001 { src[i] = seed(i) }
  for n in [0usize, 1usize, 3usize, 4usize, 5usize, 7usize, 8usize, 9usize, 13usize, 16usize, 17usize, 37usize, 64usize, 65usize, 8191usize, 8192usize, 8193usize, 9000usize, 9001usize] {
    par simd for i in 0usize..n {
      let x = src[i]
      if x >= lim { dst[i] = x * 2.0f32 } else { dst[i] = x + 10.0f32 }
    }
    var bad = 0
    for i in 0usize..n {
      let x = src[i]
      let want = if x >= lim { x * 2.0f32 } else { x + 10.0f32 }
      if !same_f32(dst[i], want) { bad = bad + 1 }
    }
    println("k5ifstmt n={n} bad={bad} h={hash_can(ref dst, n)}")
  }
  // K6: masked single-branch store under par for; sentinel must survive.
  for n in [0usize, 1usize, 3usize, 4usize, 5usize, 7usize, 8usize, 9usize, 13usize, 16usize, 17usize, 37usize, 64usize, 65usize, 8191usize, 8192usize, 8193usize, 9000usize, 9001usize] {
    for i in 0usize..9001 { dst[i] = 9.0f32 }
    par for i in 0usize..n {
      let x = src[i]
      if x < lim { dst[i] = x * 3.0f32 + 1.0f32 }
    }
    var bad = 0
    for i in 0usize..n {
      let x = src[i]
      let want = if x < lim { x * 3.0f32 + 1.0f32 } else { 9.0f32 }
      if !same_f32(dst[i], want) { bad = bad + 1 }
    }
    println("k6masked n={n} bad={bad} h={hash_can(ref dst, n)}")
  }
  // K7: compound updates + negation + select.
  for n in [0usize, 1usize, 3usize, 4usize, 5usize, 7usize, 8usize, 9usize, 13usize, 16usize, 17usize, 37usize, 64usize, 65usize, 8191usize, 8192usize, 8193usize, 9000usize, 9001usize] {
    simd for i in 0usize..n {
      var x = src[i]
      x += 1.0f32
      x -= 0.5f32
      x *= 2.0f32
      let y = -x
      dst[i] = if y < 0.0f32 { y } else { x }
    }
    var bad = 0
    for i in 0usize..n {
      var x = src[i]
      x += 1.0f32
      x -= 0.5f32
      x *= 2.0f32
      let y = -x
      let want = if y < 0.0f32 { y } else { x }
      if !same_f32(dst[i], want) { bad = bad + 1 }
    }
    println("k7compound n={n} bad={bad} h={hash_can(ref dst, n)}")
  }
  // K8: two-input kernel (declined to scalar even on x86-64: src_shape).
  for i in 0usize..9001 { src2[i] = seed(i + 7usize) * 0.25f32 }
  for n in [0usize, 1usize, 3usize, 4usize, 5usize, 7usize, 8usize, 9usize, 13usize, 16usize, 17usize, 37usize, 64usize, 65usize, 8191usize, 8192usize, 8193usize, 9000usize, 9001usize] {
    par simd for i in 0usize..n {
      dst[i] = src[i] * src2[i] + src[i] - src2[i] * 0.5f32
    }
    var bad = 0
    for i in 0usize..n {
      let want = src[i] * src2[i] + src[i] - src2[i] * 0.5f32
      if !same_f32(dst[i], want) { bad = bad + 1 }
    }
    println("k8twoinp n={n} bad={bad} h={hash_can(ref dst, n)}")
  }
  // K9: ref-parameter inputs (par dispatch declines borrowed arrays).
  var inp64: [F32; 64] = [0.0f32; 64]
  for i in 0usize..64usize { inp64[i] = seed(i) * 0.125f32 - 1.0f32 }
  println("k9ref simd={kern_simd_ref(ref inp64)} parsimd={kern_parsimd_ref(ref inp64)}")
  // K10: integer wrapping kernel with inner while + if-stmt (scalar fallback).
  var inp: [I64; 64] = [0i64; 64]
  var inp2: [I64; 64] = [0i64; 64]
  var out: [I64; 64] = [0i64; 64]
  var next = 1i64
  for i in 0usize..64usize {
    inp[i] = next
    inp2[i] = wrapping_add(next, 9i64)
    next = wrapping_add(next, 1i64)
  }
  for n in [0usize, 1usize, 3usize, 4usize, 5usize, 8usize, 17usize, 64usize] {
    par simd for i in 0usize..n {
      var acc = inp[i]
      var k = 0usize
      while k < 3usize {
        acc = wrapping_add(acc, inp2[i])
        k = wrapping_add(k, 1usize)
      }
      if acc > 100i64 { out[i] = acc } else { out[i] = wrapping_add(acc, 2i64) }
    }
    var bad = 0
    var ih = 0u64
    for i in 0usize..n {
      var acc = inp[i]
      var k = 0usize
      while k < 3usize {
        acc = wrapping_add(acc, inp2[i])
        k = wrapping_add(k, 1usize)
      }
      let want = if acc > 100i64 { acc } else { wrapping_add(acc, 2i64) }
      if out[i] != want { bad = bad + 1 }
      ih = wrapping_add(ih, to_u64(out[i]))
    }
    println("k10int n={n} bad={bad} h={ih}")
    if n == 4usize { println("intknown={out[0]} {out[1]} {out[2]} {out[3]}") }
  }
}
"""

# NOTE: K10 fill above avoids a cast that may not exist on every target;
# it is replaced below before writing (kept simple + portable there).

# --------------------------------------------------------------------------
# Overbound trap cases: (name, source).  Each prints before-out, loops with
# a *variable* bound past an array length, and must trap (never finish).
# --------------------------------------------------------------------------

def over_src(modname, decls, loop):
    extra_import = "use std.rt (wrapping_add)\n" if modname == "case_int_over" else ""
    return (
        f"module {modname}\n"
        "use std.io (println, eprintln)\n"
        f"{extra_import}"
        "fn run(n: USize) io -> Unit {\n"
        f"{decls}{loop}\n"
        '  println("done")\n}\n'
        "fn main() io {\n"
        '  eprintln("before")\n'
        '  println("before-out")\n'
        f"  run({OVER_N[modname]}usize)\n"
        '  println("after")\n}\n'
    )


OVER_N = {
    "case_simd_small": "17",
    "case_simd_tiny": "3",
    "case_simd_srclen": "17",
    "case_simd_dstlen": "17",
    "case_simd_huge": "1000000",
    "case_parsimd_large": "65537",
    "case_parsimd_two_inputs": "9001",
    "case_simd_masked_store": "32",
    "case_par_large": "131073",
    "case_parsimd_small": "100",
    "case_int_over": "5",
    "case_plain_control": "17",
}

D_DECL = "  var src: [F32; 16] = [0.5f32; 16]\n  var dst: [F32; 16] = [0.0f32; 16]\n"
OVER_CASES = {
    "case_simd_small": (D_DECL, """  simd for i in 0usize..n {
    var x = src[i]
    while x < 10.0f32 { x = x * 1.5f32 + 0.25f32 }
    dst[i] = x
  }"""),
    "case_simd_tiny": (
        "  var src: [F32; 2] = [0.5f32; 2]\n  var dst: [F32; 2] = [0.0f32; 2]\n",
        """  simd for i in 0usize..n {
    dst[i] = src[i] * 2.0f32
  }"""),
    "case_simd_srclen": (
        "  var src: [F32; 16] = [0.5f32; 16]\n  var dst: [F32; 64] = [0.0f32; 64]\n",
        """  simd for i in 0usize..n {
    dst[i] = src[i] * 2.0f32 + 1.0f32
  }"""),
    "case_simd_dstlen": (
        "  var src: [F32; 64] = [0.5f32; 64]\n  var dst: [F32; 16] = [0.0f32; 16]\n",
        """  simd for i in 0usize..n {
    let x = src[i]
    dst[i] = x * 2.0f32 + 1.0f32
  }"""),
    "case_simd_huge": (
        "  var src: [F32; 64] = [0.5f32; 64]\n  var dst: [F32; 64] = [0.0f32; 64]\n",
        """  simd for i in 0usize..n {
    var x = src[i]
    while x < 77.0f32 { x = x * 0.75f32 + 25.0f32 }
    dst[i] = x
  }"""),
    "case_parsimd_large": (
        "  var src: [F32; 65536] = [0.5f32; 65536]\n  var dst: [F32; 65536] = [0.0f32; 65536]\n",
        """  par simd for i in 0usize..n {
    var x = src[i]
    while x < 77.0f32 { x = x * 0.75f32 + 25.0f32 }
    dst[i] = x
  }"""),
    # The second read fails one iteration before the first read and store.
    "case_parsimd_two_inputs": (
        "  var src: [F32; 9000] = [0.5f32; 9000]\n"
        "  var other: [F32; 8999] = [1.5f32; 8999]\n"
        "  var dst: [F32; 9000] = [0.0f32; 9000]\n",
        """  par simd for i in 0usize..n {
    let a = src[i]
    let b = other[i]
    dst[i] = a + b
  }"""),
    # The first out-of-range lane skips the store. The next one takes it.
    "case_simd_masked_store": (
        "  var src: [F32; 64] = [9.0f32; 64]\n"
        "  var dst: [F32; 16] = [0.0f32; 16]\n"
        "  src[17usize] = 0.5f32\n",
        """  simd for i in 0usize..n {
    let x = src[i]
    if x < 3.0f32 { dst[i] = x * 2.0f32 }
  }"""),
    "case_par_large": (
        "  var src: [F32; 131072] = [0.5f32; 131072]\n  var dst: [F32; 131072] = [0.0f32; 131072]\n",
        """  par for i in 0usize..n {
    dst[i] = if src[i] < 40.0f32 { src[i] * 0.5f32 } else { src[i] + 9.0f32 }
  }"""),
    "case_parsimd_small": (D_DECL, """  par simd for i in 0usize..n {
    dst[i] = src[i] * 2.0f32
  }"""),
    "case_int_over": (
        "  var inp: [I64; 4] = [1i64, 2i64, 3i64, 4i64]\n"
        "  var out: [I64; 4] = [0i64; 4]\n",
        """  simd for i in 0usize..n {
    out[i] = wrapping_add(inp[i], 1i64)
  }"""),
    "case_plain_control": (D_DECL, """  for i in 0usize..n {
    dst[i] = src[i] * 2.0f32
  }"""),
}

LITERAL_OVER = {
    "lit_simd": """module lit_simd
use std.io (println)
fn main() io {
  var src: [F32; 16] = [0.5f32; 16]
  var dst: [F32; 16] = [0.0f32; 16]
  simd for i in 0usize..17usize {
    dst[i] = src[i] * 2.0f32
  }
  println("{dst[0usize]}")
}
""",
    "lit_parsimd": """module lit_parsimd
use std.io (println)
fn main() io {
  var src: [F32; 9000] = [0.5f32; 9000]
  var dst: [F32; 9000] = [0.0f32; 9000]
  par simd for i in 0usize..9001usize {
    dst[i] = src[i] * 2.0f32
  }
  println("{dst[0usize]}")
}
""",
}

RUN_OK_JS = """
const fs = require('fs');
const { WASI } = require('wasi');
const buf = fs.readFileSync(process.argv[2]);
if (!WebAssembly.validate(buf)) { console.error('WebAssembly.validate failed'); process.exit(2); }
const wasi = new WASI({ version: 'preview1' });
const inst = new WebAssembly.Instance(new WebAssembly.Module(buf), wasi.getImportObject());
const rc = wasi.start(inst);
if (rc) process.exit(rc);
"""

RUN_TRAP_JS = """
const fs = require('fs');
const { WASI } = require('wasi');
const buf = fs.readFileSync(process.argv[2]);
if (!WebAssembly.validate(buf)) { console.error('WebAssembly.validate failed'); process.exit(2); }
const wasi = new WASI({ version: 'preview1' });
const inst = new WebAssembly.Instance(new WebAssembly.Module(buf), wasi.getImportObject());
try {
  const rc = wasi.start(inst);
  console.error('ERROR: expected trap, exited rc=' + rc);
  process.exit(3);
} catch (e) {
  const msg = String((e && e.message) || e);
  if (e instanceof WebAssembly.RuntimeError && msg.includes('unreachable')) {
    console.log('TRAPPED_UNREACHABLE');
    process.exit(0);
  }
  console.error('ERROR: unexpected exception: ' + e);
  process.exit(4);
}
"""

passed = 0
failed = 0
skipped = 0


def check(cond, name, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}")
        if detail:
            print("         " + detail.replace("\n", "\n         ")[:2000])


def skip(name, why):
    global skipped
    skipped += 1
    print(f"  [SKIP] {name} ({why})")


def run(cmd, timeout=180):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def is_nan_bits(b):
    return (b & 0x7F800000) == 0x7F800000 and (b & 0x007FFFFF) != 0


def normalize_stdout(text):
    """Replace raw NaN bit patterns in the head line with a token.

    NaN payload propagation is implementation-defined across ISAs, so only
    NaN-ness (not the exact payload bits) must agree cross-target.
    """
    out = []
    for line in text.splitlines():
        if line.startswith("head "):
            def repl(m):
                v = int(m.group(0))
                return "NaN" if is_nan_bits(v) else m.group(0)
            line = re.sub(r"\d{6,}", repl, line)
        out.append(line)
    return "\n".join(out) + ("\n" if out else "")


def first_diff(a, b):
    la, lb = a.splitlines(), b.splitlines()
    for i, (x, y) in enumerate(zip(la, lb)):
        if x != y:
            return f"line {i}: {x!r} != {y!r}"
    if len(la) != len(lb):
        return f"line counts {len(la)} != {len(lb)}; tail={la[-2:]!r} vs {lb[-2:]!r}"
    return "identical"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", type=Path, default=Path(__file__).resolve().parents[1] / "build/sweat-stage2")
    ap.add_argument("--workdir", default=None, help="scratch dir (default: temp dir)")
    ap.add_argument("--strict", action="store_true",
                    help="fail instead of skipping when qemu/node is missing")
    ap.add_argument("--keep", action="store_true", help="keep the scratch dir")
    args = ap.parse_args()

    compiler = args.compiler.resolve()
    if not compiler.is_file():
        print(f"FAIL: compiler not found: {compiler}")
        return 1
    print(f"compiler: {compiler}")
    ver = run([str(compiler), "--version"], timeout=60)
    check(ver.returncode == 0, "compiler --version", ver.stderr[-500:])

    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64") \
        or ("/usr/bin/qemu-aarch64-static" if Path("/usr/bin/qemu-aarch64-static").exists() else None)
    node = shutil.which("node")
    print(f"qemu-aarch64: {qemu or 'MISSING'}")
    print(f"node: {node or 'MISSING'}")

    if args.workdir:
        work = Path(args.workdir).resolve()
        work.mkdir(parents=True, exist_ok=True)
    else:
        import tempfile
        work = Path(tempfile.mkdtemp(prefix="par_simd_cross_"))
    print(f"workdir: {work}")
    try:
        return run_regression(compiler, work, qemu, node, args.strict)
    finally:
        if not args.keep and not args.workdir:
            shutil.rmtree(work, ignore_errors=True)


def build(compiler, src, out, flags, timeout=240):
    cmd = [str(compiler), "build", str(src), "--no-cache", *flags, "-o", str(out)]
    return run(cmd, timeout=timeout)


def run_regression(compiler, work, qemu, node, strict):
    run_ok_js = work / "run_ok.js"
    run_ok_js.write_text(RUN_OK_JS)
    run_trap_js = work / "run_trap.js"
    run_trap_js.write_text(RUN_TRAP_JS)

    src = work / "parcross.swt"
    src.write_text(PARITY_SRC)

    # ---- parity builds -------------------------------------------------
    # (label, target flags, runner kind)
    configs = [
        ("x64-rel", ["--release", "--strip"], "native"),
        ("x64-noopt", ["--no-opt"], "native"),
        ("x64-nosimd", ["--release", "--strip", "--no-simd"], "native"),
        ("a64-rel", ["--target", "aarch64-linux", "--release", "--strip"], "qemu"),
        ("a64-noopt", ["--target", "aarch64-linux", "--no-opt"], "qemu"),
        ("wasm-rel", ["--target", "wasm32", "--release", "--strip"], "wasm"),
        ("wasm-noopt", ["--target", "wasm32", "--no-opt"], "wasm"),
    ]
    outputs = {}
    notes = {}
    for label, flags, runner_kind in configs:
        if runner_kind == "qemu" and not qemu:
            check(False, f"{label}: qemu available", "qemu-aarch64 missing") if strict \
                else skip(f"{label} parity build+run", "no qemu-aarch64")
            continue
        if runner_kind == "wasm" and not node:
            check(False, f"{label}: node available", "node missing") if strict \
                else skip(f"{label} parity build+run", "no node")
            continue
        ext = ".wasm" if runner_kind == "wasm" else ""
        exe = work / f"par_{label}{ext}"
        b = build(compiler, src, exe, [*flags, "--opt-notes"])
        notes[label] = b.stdout + b.stderr
        if b.returncode != 0 or not exe.exists():
            check(False, f"{label}: parity build", notes[label][-2000:])
            continue
        check(True, f"{label}: parity build")
        if runner_kind == "native":
            r = run([str(exe)], timeout=60)
        elif runner_kind == "qemu":
            r = run([qemu, str(exe)], timeout=300)
        else:
            r = run([node, str(run_ok_js), str(exe)], timeout=300)
        if r.returncode != 0:
            check(False, f"{label}: parity run rc=0",
                  f"rc={r.returncode} stderr={r.stderr[-1000:]!r} stdout_tail={r.stdout[-500:]!r}")
            continue
        check(True, f"{label}: parity run rc=0")
        outputs[label] = r.stdout

    # ---- opt-notes: dispatch only on x86-64 release --------------------
    if "x64-rel" in notes:
        check("parallel_simd_for" in notes["x64-rel"],
              "x64-rel opt-notes report applied parallel_simd_for")
        check("parallel_for" in notes["x64-rel"],
              "x64-rel opt-notes report applied parallel_for")
    if "x64-nosimd" in notes:
        check("parallel_simd_for" not in notes["x64-nosimd"],
              "x64-nosimd opt-notes: no parallel_simd_for (scalar workers)")
    for label in ("a64-rel", "a64-noopt", "wasm-rel", "wasm-noopt"):
        if label in notes:
            check("parallel_simd_for" not in notes[label] and "parallel_for" not in notes[label],
                  f"{label} opt-notes: no parallel dispatch (scalar fallback)")

    # Packed SIMD must actually be present in the x86-64 release binary,
    # otherwise the parity comparison against fallbacks proves nothing.
    objdump = shutil.which("objdump")
    x64rel = work / "par_x64-rel"
    if objdump and x64rel.exists():
        dis = run([objdump, "-d", str(x64rel)], timeout=120).stdout
        check(re.search(r"(?<![a-z])cmp\w*ps\b", dis) is not None
              and "movmskps" in dis,
              "x64-rel binary contains packed compare + movmskps")
    elif not objdump:
        skip("x64-rel packed instruction check", "no objdump")

    # ---- cross-target stdout parity ------------------------------------
    if "x64-rel" in outputs:
        bad_lines = [ln for ln in outputs["x64-rel"].splitlines() if "bad=" in ln]
        nonzero = [ln for ln in bad_lines if not re.search(r"bad=0(\s|$)", ln)]
        check(not nonzero, "x64-rel in-program scalar reference: all bad=0",
              "; ".join(nonzero[:5]))
        check(len(bad_lines) >= 100, f"x64-rel parity line count ({len(bad_lines)} bad lines)")
        # inp[i]=i+1, inp2[i]=inp[i]+9, acc=inp+3*inp2=4*inp+27 (<=100 -> +2):
        # i=0..3 -> 33 37 41 45.
        check("intknown=33 37 41 45" in outputs["x64-rel"],
              "x64-rel integer known-values line (33 37 41 45)",
              [ln for ln in outputs["x64-rel"].splitlines() if ln.startswith("intknown=")]
              and outputs["x64-rel"][-400:])
        base = normalize_stdout(outputs["x64-rel"])
        for label, out in outputs.items():
            if label == "x64-rel":
                continue
            got = normalize_stdout(out)
            check(got == base, f"{label} stdout == x64-rel stdout (NaN-normalised)",
                  first_diff(base, got))
    else:
        check(False, "x64-rel parity output available for comparison")

    # ---- literal overbound: compile-time E0661 on every target ---------
    for name, text in LITERAL_OVER.items():
        p = work / f"{name}.swt"
        p.write_text(text)
        for tlabel, tflags in (("native", []), ("aarch64", ["--target", "aarch64-linux"]),
                               ("wasm32", ["--target", "wasm32"])):
            r = build(compiler, p, work / f"{name}_{tlabel}", [*tflags, "--release"])
            check(r.returncode != 0 and "E0661" in (r.stdout + r.stderr),
                  f"literal overbound {name} rejected E0661 [{tlabel}]",
                  f"rc={r.returncode} {(r.stdout + r.stderr)[-800:]!r}")

    # ---- variable overbound: runtime trap on every target --------------
    for name, (decls, loop) in OVER_CASES.items():
        text = over_src(name, decls, loop)
        p = work / f"{name}.swt"
        p.write_text(text)
        # Most cases trap at the first indexed expression. These three
        # have a successful read on a separate line before the failing one.
        site = {"case_simd_dstlen": "dst[i]", "case_simd_masked_store": "dst[i]",
                "case_parsimd_two_inputs": "other[i]"}.get(name, "[i]")
        line = next(i for i, s in enumerate(text.splitlines(), 1) if site in s)
        jobs = [("x64-rel", ["--release", "--strip"], "native"),
                ("x64-noopt", ["--no-opt"], "native"),
                ("a64-rel", ["--target", "aarch64-linux", "--release", "--strip"], "qemu"),
                ("wasm-rel", ["--target", "wasm32", "--release", "--strip"], "wasm")]
        for label, flags, runner_kind in jobs:
            tag = f"{name}[{label}]"
            if runner_kind == "qemu" and not qemu:
                skip(f"{tag} traps", "no qemu-aarch64") if not strict else \
                    check(False, f"{tag} traps", "no qemu-aarch64")
                continue
            if runner_kind == "wasm" and not node:
                skip(f"{tag} traps", "no node") if not strict else \
                    check(False, f"{tag} traps", "no node")
                continue
            ext = ".wasm" if runner_kind == "wasm" else ""
            exe = work / f"{name}_{label}{ext}"
            b = build(compiler, p, exe, flags)
            if b.returncode != 0 or not exe.exists():
                check(False, f"{tag} build", (b.stdout + b.stderr)[-1500:])
                continue
            if runner_kind != "wasm":
                prefix = [qemu] if runner_kind == "qemu" else []
                r = run([*prefix, str(exe)], timeout=120)
                panic = next((s for s in r.stderr.splitlines() if s.startswith("panic:")), "")
                ok = (r.returncode == 101 and r.stdout == "before-out\n"
                      and panic.startswith("panic: index out of bounds at ")
                      and panic.endswith(f"{p.name}:{line} in run"))
                check(ok, f"{tag} first trap at {p.name}:{line} in run, rc=101, no completion",
                      f"rc={r.returncode} stdout={r.stdout!r} stderr={r.stderr[-600:]!r}")
            else:
                r = run([node, str(run_trap_js), str(exe)], timeout=120)
                ok = (r.returncode == 0 and "TRAPPED_UNREACHABLE" in r.stdout
                      and "before-out" in r.stdout and "after" not in r.stdout
                      and "done" not in r.stdout)
                check(ok, f"{tag} traps: wasm unreachable, no completion",
                      f"rc={r.returncode} stdout={r.stdout!r} stderr={r.stderr[-600:]!r}")

    print(f"\npar/simd cross-target: {passed} passed, {failed} failed, {skipped} skipped")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
