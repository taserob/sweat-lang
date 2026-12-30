#!/usr/bin/env python3
"""Comprehensive adversarial soundness & codegen regression suite for scalar
codegen, regalloc, inlining, SROA, CoW hoisting, unrolling, block BCE,
Bytes.extend fast-path, and _SW_mem_first_diff fusion (#437 Phase 1).

Tests exact parity across `--no-opt`, `--release`, and `--release --strip`,
plus OOB/overflow trap fidelity (rc=101) and key assembly checks.

Usage:
  python3 tests/test_hbench_scalar.py [--compiler ./build/sweat-stage2]
"""
import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from elf_checks import assert_zero_libc_pie

ROOT = Path(__file__).resolve().parents[1]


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
    assert b.returncode == 0, (
        f"build {name} ({flags}) failed:\nSTDOUT:\n{b.stdout}\nSTDERR:\n{b.stderr}"
    )
    ok, err = assert_zero_libc_pie(exe)
    assert ok, f"ELF invariant failed for {name} ({flags}): {err}"
    r = subprocess.run([str(exe)], capture_output=True, text=True, timeout=60)
    assert r.returncode == expect_rc, (
        f"run {name} ({flags}) rc={r.returncode} != {expect_rc}:\n"
        f"STDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}"
    )
    return r.stdout, r.stderr, exe


def check_parity_all(
    compiler: str,
    work: Path,
    name: str,
    src: str,
    expected: str | None = None,
    verify_codegen: bool = True,
) -> tuple[Path, Path]:
    out_noopt, _, _ = build_and_run(compiler, work, name, src, ["--no-opt"])
    rel_flags = ["--release"] + (["--verify-codegen"] if verify_codegen else [])
    out_rel, _, exe_rel = build_and_run(compiler, work, name, src, rel_flags)
    strip_flags = ["--release", "--strip"] + (["--verify-codegen"] if verify_codegen else [])
    out_strip, _, exe_strip = build_and_run(compiler, work, name, src, strip_flags)
    assert out_rel == out_noopt, (
        f"{name} --release mismatch:\nno-opt:  {out_noopt!r}\nrelease: {out_rel!r}"
    )
    assert out_strip == out_noopt, (
        f"{name} --release --strip mismatch:\nno-opt: {out_noopt!r}\nstrip:  {out_strip!r}"
    )
    if expected is not None:
        assert out_strip.strip() == expected, (
            f"{name} got {out_strip.strip()!r}, expected {expected!r}"
        )
    return exe_rel, exe_strip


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


def test_inline_f64_sroa_and_single_caller(compiler: str, work: Path) -> None:
    """#1 & #2: Inlined F64/var regalloc, nested-struct SROA across multiple
    inline sites, and single-caller loop-bearing helper with floor/ceil/trunc/f64_to_int."""
    src = r'''module t_inline_sroa
use std.io (println)
use std.math (floor, ceil, trunc, sqrt)
use std.rt (to_f64, f64_to_int)

struct Vec3 { x: F64, y: F64, z: F64 }
struct RayHit { pos: Vec3, norm: Vec3, dist: F64 }

@inline(always)
fn vadd(a: Vec3, b: Vec3) -> Vec3 {
  var rx = a.x + b.x
  var ry = a.y + b.y
  var rz = a.z + b.z
  Vec3(x: rx, y: ry, z: rz)
}

@inline(always)
fn vscale(a: Vec3, s: F64) -> Vec3 {
  var t = s * 1.0
  Vec3(x: a.x * t, y: a.y * t, z: a.z * t)
}

@inline(always)
fn make_hit(o: Vec3, d: Vec3, t: F64) -> RayHit {
  let p = vadd(o, vscale(d, t))
  let inv = 1.0 / sqrt(p.x * p.x + p.y * p.y + p.z * p.z + 1.0)
  let n = vscale(p, inv)
  RayHit(pos: p, norm: n, dist: t)
}

// Single-caller loop-bearing helper using inline SSE floor/ceil/trunc/f64_to_int.
fn single_caller_grid(n: Int) -> Int {
  var acc: Int = 0
  var i: Int = 0
  while i < n {
    let f = to_f64(i) * 0.37 - 4.25
    let fl = f64_to_int(floor(f))
    let ce = f64_to_int(ceil(f))
    let tr = f64_to_int(trunc(f))
    acc += fl * 3 + ce * 5 + tr * 7
    i += 1
  }
  acc
}

fn main() io -> Unit {
  // Multiple inline sites in one function must not collide on SROA / inline var slots.
  let h1 = make_hit(Vec3(x: 1.5, y: -2.25, z: 3.0), Vec3(x: 0.5, y: 1.0, z: -0.25), 2.0)
  let h2 = make_hit(Vec3(x: -0.5, y: 4.0, z: 1.25), Vec3(x: 1.0, y: -0.5, z: 0.75), 3.0)
  let sum = (h1.pos.x + h1.pos.y + h1.pos.z + h1.norm.x + h1.dist) +
            (h2.pos.x + h2.pos.y + h2.pos.z + h2.norm.y + h2.dist)
  let q = f64_to_int(floor(sum * 1000.0))
  let g = single_caller_grid(25)
  println("{q}:{g}")
}
'''
    check_parity_all(compiler, work, "inline_f64_sroa", src)
    print("  [PASS] test_inline_f64_sroa_and_single_caller")


def test_leaf_11gpr_scratch_licm_and_fmt(compiler: str, work: Path) -> None:
    """#3: Leaf 11-GPR pool (R11/R10), R11 2nd scratch GPR for nested expr trees,
    LICM 64-bit movabs immediates, and NK_EX_FMT scalar live-range preservation."""
    src = r'''module t_leaf_gpr
use std.io (println)
use std.rt (wrapping_add, wrapping_mul, rotr)

@inline(never)
fn leaf_11vars(seed: U64, iters: USize) -> U64 {
  var v0 = seed ^ 0x9e3779b97f4a7c15u64
  var v1 = wrapping_add(seed, 0xbf58476d1ce4e5b9u64)
  var v2 = wrapping_mul(seed | 1u64, 0x94d049bb133111ebu64)
  var v3 = v0 ^ v1
  var v4 = v1 ^ v2
  var v5 = v2 ^ v0
  var v6 = wrapping_add(v3, v4)
  var v7 = wrapping_add(v4, v5)
  var v8 = wrapping_add(v5, v6)
  var v9 = wrapping_add(v6, v7)
  var i: USize = 0usize
  while i < iters {
    // Nested expression tree exercising 2nd scratch GPR + loop-invariant movabs.
    let mix = ((v0 ^ 0x9e3779b97f4a7c15u64) + (v1 & 0xffffu64)) ^
              ((v2 >> 3u64) + (v3 & 0xfffu64))
    let t = wrapping_mul(v9 ^ mix, 0xbf58476d1ce4e5b9u64)
    v9 = v8
    v8 = v7
    v7 = v6
    v6 = v5
    v5 = v4
    v4 = v3
    v3 = v2
    v2 = v1
    v1 = v0
    v0 = wrapping_add(t, 0x94d049bb133111ebu64)
    i += 1usize
  }
  v0 ^ v1 ^ v2 ^ v3 ^ v4 ^ v5 ^ v6 ^ v7 ^ v8 ^ v9
}

@inline(never)
fn fmt_keeps_live_scalar(n: U64) -> U64 {
  var h = n * 17u64 + 3u64
  var i: U64 = 0u64
  while i < 4u64 {
    h = wrapping_mul(h ^ 0x9e3779b97f4a7c15u64, 0xbf58476d1ce4e5b9u64)
    i += 1u64
  }
  // Formatting h must not prevent regalloc or corrupt h used afterwards.
  let s = "{h}"
  let bonus = if s.len() > 5usize { 12345u64 } else { 7u64 }
  wrapping_add(h, bonus)
}

fn main() io -> Unit {
  let a = leaf_11vars(42u64, 64usize)
  let b = fmt_keeps_live_scalar(99u64)
  println("{a}:{b}")
}
'''
    check_parity_all(compiler, work, "leaf_11gpr_licm", src)
    print("  [PASS] test_leaf_11gpr_scratch_licm_and_fmt")


def test_fp_struct_abi_xmm_mask_and_option(compiler: str, work: Path) -> None:
    """#4: <=24B pure-F64 struct register ABI (internal Sweat vs export_c vs fn-ptr vs dyn),
    per-callsite live XMM8..15 save mask, and scalar Option[T] direct in RAX:RDX."""
    src = r'''module t_fp_abi
use std.io (println)
use std.rt (f64_to_int, wrapping_add)

struct Vec2 { x: F64, y: F64 }
struct Vec3 { x: F64, y: F64, z: F64 }

// Internal Sweat ABI: Vec2 (16B) & Vec3 (24B) passed & returned in XMM0..2 (no sret).
@inline(never)
fn sweat_v2_op(a: Vec2, b: Vec2) -> Vec2 {
  Vec2(x: a.x * 2.0 + b.x, y: a.y * 3.0 - b.y)
}

@inline(never)
fn sweat_v3_op(a: Vec3, b: Vec3, c: Vec3, s: F64) -> Vec3 {
  // 3 Vec3s = 9 F64s -> c spills to stack, a & b in XMM0..5, s in XMM6.
  Vec3(
    x: (a.x + b.x * 2.0 - c.x) * s,
    y: (a.y + b.y * 2.0 - c.y) * s,
    z: (a.z + b.z * 2.0 - c.z) * s
  )
}

// Address-taken fn must stay ABI-compatible with indirect calls (exercises sret tail-forward!).
@inline(never)
fn indirect_v3(a: Vec3, b: Vec3) -> Vec3 {
  Vec3(x: a.x * b.x + 1.0, y: a.y * b.y + 2.0, z: a.z * b.z + 3.0)
}

@inline(never)
fn indirect_v2(a: Vec2, b: Vec2) -> Vec2 {
  sweat_v2_op(a, b)
}

// export must preserve SysV C ABI (24B Vec3 returned via sret, NOT XMM0..2) AND safely tail-return internal sweat_fp callees.
@inline(never)
export "c_exported_v3" fn c_exported_v3(a: Vec3, b: Vec3) -> Vec3 {
  indirect_v3(Vec3(x: a.x - b.x, y: a.y - b.y, z: a.z - b.z), Vec3(x: 1.0, y: 1.0, z: 1.0))
}

// Trait + dyn dispatch with <=24B FP struct args/returns.
trait Mapper {
  fn map_v3(ref self, v: Vec3) -> Vec3
}
struct Scales { k: F64 }
impl Mapper for Scales {
  @inline(never)
  fn map_v3(ref self, v: Vec3) -> Vec3 {
    Vec3(x: v.x * self.k, y: v.y * self.k, z: v.z * self.k)
  }
}

@inline(never)
fn run_dyn(m: dyn Mapper, v: Vec3) -> Vec3 {
  m.map_v3(v)
}

// Clobbers all XMM registers in callee to stress per-callsite XMM8..15 save mask.
@inline(never)
fn clobber_xmms(a: F64, b: F64) -> F64 {
  var x0 = a + 1.0
  var x1 = b + 2.0
  var x2 = x0 * 1.5
  var x3 = x1 * 1.5
  var x4 = x2 + x3
  var x5 = x2 - x3
  var x6 = x4 * 0.5
  var x7 = x5 * 0.5
  var x8 = x6 + x0
  var x9 = x7 + x1
  var x10 = x8 * 0.25 + x9
  var x11 = x10 - x4 + x5
  x0 + x1 + x2 + x3 + x4 + x5 + x6 + x7 + x8 + x9 + x10 + x11
}

@inline(never)
fn test_xmm_liveness(seed: F64) -> F64 {
  // 8 live FP locals across multiple callsites with staggered lifetimes.
  let a = seed + 1.1
  let b = seed + 2.2
  let c = seed + 3.3
  let d = seed + 4.4
  let e = seed + 5.5
  let f = seed + 6.6
  let g = seed + 7.7
  let h = seed + 8.8
  let r1 = clobber_xmms(a, b)
  let s1 = a + b + c + d + r1
  let r2 = clobber_xmms(e, f)
  let s2 = e + f + g + h + r2
  let r3 = clobber_xmms(s1, s2)
  s1 + s2 + g * 2.0 + h * 3.0 + r3
}

// Scalar Option[T] direct in RAX:RDX (16B U64, 8B U32, niche Bool & Char).
@inline(never)
fn opt_u64(x: U64) -> Option[U64] {
  if (x & 1u64) == 0u64 { Option.some(x * 13u64 + 7u64) } else { Option.none }
}

@inline(never)
fn opt_u32(x: U32) -> Option[U32] {
  if x > 10u32 { Option.some(x * 3u32) } else { Option.none }
}

@inline(never)
fn opt_bool(x: Int) -> Option[Bool] {
  if x == 0 { Option.none } else { Option.some(x > 0) }
}

@inline(never)
fn opt_char(x: Int) -> Option[Char] {
  if x == 0 { Option.none } else { Option.some('Z') }
}

fn side_bump(inout ctr: U64, k: U64) -> U64 {
  ctr += 1u64
  k
}

fn main() io -> Unit {
  let a = Vec3(x: 1.5, y: 2.5, z: 3.5)
  let b = Vec3(x: 0.5, y: -1.0, z: 2.0)
  let c = Vec3(x: 4.0, y: 1.0, z: -0.5)
  let r1 = sweat_v3_op(a, b, c, 2.0)
  let fp: fn(Vec3, Vec3) -> Vec3 = indirect_v3
  let r2 = fp(r1, b)
  let fp2: fn(Vec2, Vec2) -> Vec2 = indirect_v2
  let rv2 = fp2(Vec2(x: 2.5, y: 3.5), Vec2(x: 1.25, y: 0.75))
  let r3 = c_exported_v3(r2, a)
  let sc = Scales(k: 3.0)
  let r4 = run_dyn(sc, r3)
  let xl = test_xmm_liveness(1.25)

  var ctr: U64 = 0u64
  var acc: U64 = 0u64
  var i: U64 = 0u64
  while i < 20u64 {
    let g64 = opt_u64(side_bump(inout ctr, i))
    match g64 {
      .some(v) { acc = wrapping_add(acc, v) }
      .none { acc = wrapping_add(acc, 1u64) }
    }
    i += 1u64
  }
  let g32 = opt_u32(15u32)
  let v32 = match g32 { .some(v) { v } .none { 0u32 } }
  let gb1 = opt_bool(5)
  let gb2 = opt_bool(0)
  let vb = (match gb1 { .some(b) { if b { 10 } else { 2 } } .none { 0 } }) +
           (match gb2 { .some(b) { if b { 100 } else { 20 } } .none { 1 } })
  let gc = opt_char(1)
  let vc = match gc { .some(ch) { if ch == 'Z' { 77 } else { 1 } } .none { 0 } }

  let tot = f64_to_int((r4.x + r4.y + r4.z + rv2.x + rv2.y + xl) * 100.0)
  println("{tot}:{ctr}:{acc}:{v32}:{vb}:{vc}")
}
'''
    exe_rel, _ = check_parity_all(compiler, work, "fp_struct_abi", src)
    # Verify export_c preserved SysV ABI (hidden sret pointer in %rdi stored on entry, not XMM0..2 return).
    asm_exp = objdump_fn(exe_rel, "c_exported_v3")
    assert "c_exported_v3" in asm_exp, "c_exported_v3 symbol missing"
    assert re.search(r"mov\s+%rdi,", asm_exp), f"c_exported_v3 missing sret %rdi save:\n{asm_exp}"
    print("  [PASS] test_fp_struct_abi_xmm_mask_and_option")


def test_cow_cond_hoist_aliasing_and_struct_lists(compiler: str, work: Path) -> None:
    """#5: Conditional-write (is_mut==2) CoW preheader fast-path, dual-inout aliasing
    guard (p1 != p2), struct-member list CoW hoisting with cloned struct, and
    non-escaping local list hoisting across unrelated calls."""
    src = r'''module t_cow_hoist
use std.io (println)
use std.rt (to_int, to_u64)

@inline(never)
fn cond_write_single(inout xs: List[Int], thresh: Int) -> Unit {
  var i: USize = 0usize
  while i < xs.len() {
    if xs[i] > thresh {
      xs[i] = xs[i] * 2 + 1
    }
    i += 1usize
  }
}

@inline(never)
fn cond_dual_inout(inout a: List[Int], inout b: List[Int], n: USize) -> Unit {
  var i: USize = 0usize
  while i < n {
    if (i & 1usize) == 0usize {
      let t = a[i]
      a[i] = b[n - 1usize - i] + 10
      b[n - 1usize - i] = t + 3
    }
    i += 1usize
  }
}

@inline(never)
fn cond_ref_inout_alias(ref src: List[Int], inout dst: List[Int], n: USize) -> Unit {
  var i: USize = 0usize
  while i < n {
    if src[i] > 2 {
      dst[i] = src[i] + 100
    }
    i += 1usize
  }
}

struct Table {
  keys: List[U64]
  vals: List[U64]
  states: Bytes
  cap: USize
}

@inline(never)
fn tbl_put_cond(inout t: Table, k: U64, v: U64) -> Unit {
  var i: USize = 0usize
  while i < t.cap {
    let st = t.states[i]
    if st == 0u8 || (st == 1u8 && t.keys[i] == k) {
      t.keys[i] = k
      t.vals[i] = v
      t.states[i] = 1u8
      return
    }
    i += 1usize
  }
}

@inline(never)
fn unrelated_helper(x: Int) -> Int {
  x * 3 + 7
}

@inline(never)
fn escaping_mutator(inout xs: List[Int], idx: USize) -> Unit {
  xs.push(999)
  xs[idx] = xs[idx] + 50
}

@inline(never)
fn local_list_across_calls() -> Int {
  // Non-escaping local list read/written across unrelated call.
  var a: List[Int] = [1, 2, 3, 4, 5, 6, 7, 8]
  var sum: Int = 0
  var i: USize = 0usize
  while i < 8usize {
    let u = unrelated_helper(a[i])
    a[i] = u
    sum += a[i]
    i += 1usize
  }
  // Escaping local list mutated (and grown/reallocated!) by callee inside loop.
  var b: List[Int] = [10, 20, 30, 40]
  var j: USize = 0usize
  while j < 4usize {
    escaping_mutator(inout b, j)
    sum += b[j]
    j += 1usize
  }
  sum + b[4usize] + b[7usize]
}

struct UndoEntry {
  tag: U32
  data: List[U8]
}

// Loop-local struct whose list field is indexed inside the loop must NEVER be hoisted before the loop!
@inline(never)
fn loop_local_struct_field_list(ref entries: List[UndoEntry], want_tag: U32) -> U64 {
  var u = entries.len()
  var acc: U64 = 0u64
  while u > 0usize {
    u -= 1usize
    let item = entries[u]
    if item.tag == want_tag && item.data.len() > 0usize {
      acc += to_u64(item.data[0usize]) * 100u64 + to_u64(item.data[item.data.len() - 1usize])
    }
  }
  acc
}

fn main() io -> Unit {
  // 1. Shared CoW clone must stay untouched under conditional write loop.
  var xs: List[Int] = [1, 5, 2, 8, 3, 9, 4, 10]
  let ys = xs
  cond_write_single(inout xs, 4)
  var sx: Int = 0
  var sy: Int = 0
  for i in 0usize..xs.len() {
    sx += xs[i] * (to_int(i) + 1)
    sy += ys[i] * (to_int(i) + 1)
  }

  // 2. Shared CoW backing buffer passed to BOTH inout params + distinct lists.
  var sh1: List[Int] = [1, 2, 3, 4, 5, 6]
  var sh2 = sh1
  let same_snap = sh1
  cond_dual_inout(inout sh1, inout sh2, 6usize)
  var d1: List[Int] = [1, 2, 3, 4, 5, 6]
  var d2: List[Int] = [10, 20, 30, 40, 50, 60]
  cond_dual_inout(inout d1, inout d2, 6usize)

  // 3. Shared CoW backing buffer passed as ref + inout!
  var ali: List[Int] = [1, 5, 2, 7, 3, 9]
  let ali_snap = ali
  cond_ref_inout_alias(ali_snap, inout ali, 6usize)

  // 4. Struct-member list CoW with cloned struct!
  var t1 = Table(
    keys: [0u64, 0u64, 0u64, 0u64],
    vals: [0u64, 0u64, 0u64, 0u64],
    states: [0u8, 0u8, 0u8, 0u8],
    cap: 4usize
  )
  tbl_put_cond(inout t1, 10u64, 111u64)
  let t2 = t1
  tbl_put_cond(inout t1, 10u64, 222u64)
  tbl_put_cond(inout t1, 20u64, 333u64)

  let loc = local_list_across_calls()
  let undo_entries: List[UndoEntry] = [
    UndoEntry(tag: 1u32, data: [7u8, 8u8, 9u8]),
    UndoEntry(tag: 2u32, data: [11u8, 22u8]),
    UndoEntry(tag: 1u32, data: [33u8, 44u8, 55u8])
  ]
  let uacc = loop_local_struct_field_list(undo_entries, 1u32)
  println("{sx}:{sy}:{sh1[0usize]}:{sh2[5usize]}:{same_snap[0usize]}:{d1[0usize]}:{d2[5usize]}:{ali[1usize]}:{ali_snap[1usize]}:{t1.vals[0usize]}:{t1.vals[1usize]}:{t2.vals[0usize]}:{t2.states[1usize]}:{loc}:{uacc}")
}
'''
    check_parity_all(compiler, work, "cow_hoist_alias", src)
    print("  [PASS] test_cow_cond_hoist_aliasing_and_struct_lists")


def test_inout_field_ref_cse_and_dead_zero(compiler: str, work: Path) -> None:
    """#6: inout struct scalar field hoisting (incl. early return/break & aliasing),
    read-only ref field if/else if CSE (const tags + literals), and dead fixed-array
    zero-init elision (positive 0-rep-stos check + negative adversarial must-zero test)."""
    src = r'''module t_field_cse_zero
use std.io (println)

struct Cursor {
  pos: USize
  acc: U64
}

@inline(never)
fn scan_until_early(inout c: Cursor, ref buf: Bytes, stop: U8) -> U64 {
  let n = buf.len()
  while c.pos < n {
    let b = buf[c.pos]
    if b == stop {
      c.pos += 1usize
      return c.acc + 1000u64
    }
    if b == 44u8 {
      c.pos += 1usize
      break
    }
    c.acc += b as U64
    c.pos += 1usize
  }
  c.acc
}

@inline(never)
fn alias_cursors(inout a: Cursor, inout b: Cursor, n: USize) -> Unit {
  var i: USize = 0usize
  while i < n {
    a.pos += 1usize
    b.pos += 2usize
    a.acc += b.pos as U64
    i += 1usize
  }
}

const OP_A: U8 = 0u8
const OP_B: U8 = 1u8
const OP_C: U8 = 2u8
const OP_D: U8 = 3u8

struct Inst {
  op: U8
  c1: U8
  val: U64
  extra: U64
}

@inline(never)
fn eval_chain(ref inst: Inst) -> U64 {
  var out: U64 = 0u64
  if inst.op == OP_A {
    return inst.val + 10u64
  } else if inst.op == OP_B {
    out = inst.val * 2u64
  } else if inst.op == OP_C {
    out = inst.val * 3u64 + 1u64
  } else if inst.op == OP_D {
    out = inst.val + 99u64
  } else {
    out = 777u64
  }
  out
}

// Positive dead-zero elision: cur written via inout append helper strictly at len, read < len.
@inline(never)
fn push_item(inout arr: [USize; 32], inout len: USize, v: USize) -> Unit {
  arr[len] = v
  len += 1usize
}

@inline(never)
fn dead_zero_positive(seed: USize) -> USize {
  var cur: [USize; 32] = [0usize; 32]
  var cur_len: USize = 0usize
  var i: USize = 0usize
  while i < 8usize {
    push_item(inout cur, inout cur_len, seed + i * 3usize)
    i += 1usize
  }
  var sum: USize = 0usize
  var k: USize = 0usize
  while k < cur_len {
    sum += cur[k]
    k += 1usize
  }
  sum
}

// Helper to dirty the stack frame with non-zero bytes before calling dead_zero_negative.
@inline(never)
fn dirty_stack() -> U64 {
  var junk: [U64; 64] = [0xdeadbeefcafebabeu64; 64]
  var s: U64 = 0u64
  for i in 0usize..64usize {
    junk[i] = 0x55aa55aa55aa55aau64 ^ (i as U64)
    s ^= junk[i]
  }
  s
}

// Negative adversarial test: increments len WITHOUT writing arr[len], then reads arr[k].
// MUST NOT elide zero-init — must read 0, never stack garbage!
@inline(never)
fn dead_zero_negative(n: USize) -> U64 {
  var arr: [U64; 32] = [0u64; 32]
  var len: USize = 0usize
  var i: USize = 0usize
  while i < n {
    if (i & 1usize) == 0usize {
      arr[len] = (i as U64) + 10u64
    }
    // Odd indices intentionally skip writing arr[len], relying on [0u64; 32]!
    len += 1usize
    i += 1usize
  }
  var sum: U64 = 0u64
  var k: USize = 0usize
  while k < len {
    sum += arr[k]
    k += 1usize
  }
  sum
}

fn main() io -> Unit {
  let buf: Bytes = [65u8, 66u8, 44u8, 67u8, 33u8, 68u8]
  var c = Cursor(pos: 0usize, acc: 0u64)
  let r1 = scan_until_early(inout c, buf, 33u8)
  let p1 = c.pos
  let r2 = scan_until_early(inout c, buf, 33u8)
  let p2 = c.pos
  let r3 = scan_until_early(inout c, buf, 33u8)
  let p3 = c.pos

  var ca = Cursor(pos: 1usize, acc: 0u64)
  var cb = Cursor(pos: 3usize, acc: 5u64)
  alias_cursors(inout ca, inout cb, 5usize)

  let prog: [Inst; 6] = [
    Inst(op: OP_A, c1: 0u8, val: 5u64, extra: 1u64),
    Inst(op: OP_B, c1: 0u8, val: 6u64, extra: 2u64),
    Inst(op: OP_C, c1: 0u8, val: 7u64, extra: 3u64),
    Inst(op: OP_D, c1: 0u8, val: 8u64, extra: 4u64),
    Inst(op: 9u8, c1: 0u8, val: 9u64, extra: 5u64),
    Inst(op: OP_B, c1: 0u8, val: 11u64, extra: 6u64)
  ]
  var ev: U64 = 0u64
  for i in 0usize..6usize {
    ev += eval_chain(prog[i])
  }

  let dzp = dead_zero_positive(7usize)
  let _dirt = dirty_stack()
  let dzn = dead_zero_negative(10usize)
  println("{r1}:{p1}:{r2}:{p2}:{r3}:{p3}:{ca.pos}:{ca.acc}:{ev}:{dzp}:{dzn}")
}
'''
    exe_rel, _ = check_parity_all(compiler, work, "field_cse_zero", src)
    # Positive dead-zero elision: dead_zero_positive must emit ZERO rep stos.
    asm_dzp = objdump_fn(exe_rel, "dead_zero_positive")
    assert "stos" not in asm_dzp, f"dead_zero_positive still has rep stos:\n{asm_dzp}"
    # Single-load ref field CSE: eval_chain should load inst.op (movzbl (%r..), %eax) only once!
    asm_ev = objdump_fn(exe_rel, "eval_chain")
    op_loads = re.findall(r"movzbl\s+\(%[a-z0-9]+\)", asm_ev)
    assert len(op_loads) == 1, f"eval_chain loaded inst.op {len(op_loads)} times (expected 1):\n{asm_ev}"
    print("  [PASS] test_inout_field_ref_cse_and_dead_zero")


def test_const_unroll_perm_and_const_index(compiler: str, work: Path) -> None:
    """#7a & #7b: Small constant-trip loop unrolling (N=2..8), compile-time
    permutation renaming (closed + live-after-loop fallback), early return/break/continue,
    materialized iv (in arithmetic & spilled to stack), and constant-index folding."""
    src = r'''module t_unroll
use std.io (println)
use std.rt (wrapping_add, rotr)

// Multi-round closed permutation (BLAKE3-style) — permuted locals dead after loop.
@inline(never)
fn perm_unroll_7(ref inp: [U32; 4]) -> U32 {
  var m0 = inp[0usize]
  var m1 = inp[1usize]
  var m2 = inp[2usize]
  var m3 = inp[3usize]
  var acc: U32 = 0x12345678u32
  var r: USize = 0usize
  while r < 7usize {
    acc = wrapping_add(rotr(acc ^ m0, 7u32), wrapping_add(m1, m2 ^ m3))
    if r < 6usize {
      let t0 = m2
      let t1 = m0
      let t2 = m3
      let t3 = m1
      m0 = t0
      m1 = t1
      m2 = t2
      m3 = t3
    }
    r += 1usize
  }
  acc
}

// Same permutation loop, EXCEPT m0 is LIVE after the loop! Must stay exact.
@inline(never)
fn perm_live_after(ref inp: [U32; 4]) -> U32 {
  var m0 = inp[0usize]
  var m1 = inp[1usize]
  var m2 = inp[2usize]
  var m3 = inp[3usize]
  var acc: U32 = 0x12345678u32
  var r: USize = 0usize
  while r < 7usize {
    acc = wrapping_add(rotr(acc ^ m0, 7u32), wrapping_add(m1, m2 ^ m3))
    if r < 6usize {
      let t0 = m2
      let t1 = m0
      let t2 = m3
      let t3 = m1
      m0 = t0
      m1 = t1
      m2 = t2
      m3 = t3
    }
    r += 1usize
  }
  wrapping_add(acc, m0 ^ (m2 << 1u32))
}

// Early return, break, and continue inside unrolled loop + const-index array folding.
@inline(never)
fn unroll_early_ctrl(ref arr: [U64; 6], mode: Int) -> U64 {
  var sum: U64 = 0u64
  var i: USize = 0usize
  while i < 6usize {
    let v = arr[i]
    if mode == 1 && v == 30u64 {
      return sum + 9000u64
    }
    if mode == 2 && v == 40u64 {
      break
    }
    if mode == 3 && (v & 16u64) != 0u64 {
      i += 1usize
      continue
    }
    sum += v
    i += 1usize
  }
  sum
}

// Unrolled loop where iv is materialized in arithmetic AND forced to stack via register pressure!
@inline(never)
fn unroll_spilled_iv(ref arr: [U64; 4], seed: U64) -> U64 {
  var a0 = seed + 1u64
  var a1 = seed + 2u64
  var a2 = seed + 3u64
  var a3 = seed + 4u64
  var a4 = seed + 5u64
  var a5 = seed + 6u64
  var a6 = seed + 7u64
  var a7 = seed + 8u64
  var a8 = seed + 9u64
  var a9 = seed + 10u64
  var a10 = seed + 11u64
  var a11 = seed + 12u64
  var a12 = seed + 13u64
  var k: USize = 0usize
  while k < 4usize {
    let shift = (k as U64) * 32u64
    a0 += arr[k] + shift
    a1 += a0 ^ shift
    a2 += a1 + (k as U64)
    a3 += a2 ^ a4
    a4 += a3 + a5
    a5 += a4 ^ a6
    a6 += a5 + a7
    a7 += a6 ^ a8
    a8 += a7 + a9
    a9 += a8 ^ a10
    a10 += a9 + a11
    a11 += a10 ^ a12
    a12 += a11 + (k as U64)
    k += 1usize
  }
  a0 ^ a1 ^ a2 ^ a3 ^ a4 ^ a5 ^ a6 ^ a7 ^ a8 ^ a9 ^ a10 ^ a11 ^ a12
}

// Clobber caller-saved GPRs (incl. R8) before calling an unrolled loop whose iv
// is tested inside an expression-position `if iv == 0 ... else if iv == 1 ...`
// and indexes an [F64; 3] array (regression for ray_aabb).
@inline(never)
fn clobber_gprs(x: Int) -> Int {
  let a = x + 11
  let b = a * 3
  let c = b ^ 0x55aa
  let d = c + a + b
  let e = d * 7 + c
  e ^ d ^ b
}

@inline(never)
fn unroll_expr_if_and_f64_arr(ref xs: [F64; 3], ref ys: [F64; 3]) -> Int {
  var acc: F64 = 0.0
  var axis = 0
  while axis < 3 {
    let pick = if axis == 0 { xs[0usize] } else if axis == 1 { xs[1usize] } else { xs[2usize] }
    if pick < 0.0 {
      return -100 - axis
    }
    acc += pick * ys[axis]
    axis += 1
  }
  if acc > 50.0 { 1 } else { 0 }
}

fn main() io -> Unit {
  let inp: [U32; 4] = [0x11223344u32, 0x55667788u32, 0x99aabbccu32, 0xddeeff00u32]
  let p1 = perm_unroll_7(inp)
  let p2 = perm_live_after(inp)
  let arr: [U64; 6] = [10u64, 20u64, 30u64, 40u64, 50u64, 60u64]
  let c0 = unroll_early_ctrl(arr, 0)
  let c1 = unroll_early_ctrl(arr, 1)
  let c2 = unroll_early_ctrl(arr, 2)
  let c3 = unroll_early_ctrl(arr, 3)
  let a4: [U64; 4] = [7u64, 13u64, 29u64, 53u64]
  let sp = unroll_spilled_iv(a4, 100u64)
  let cl = clobber_gprs(42)
  let f1: [F64; 3] = [-1.0, 2.0, 3.0]
  let f2: [F64; 3] = [10.0, 20.0, 30.0]
  let f3: [F64; 3] = [1.0, -2.0, 3.0]
  let f4: [F64; 3] = [1.0, 2.0, 3.0]
  let r0 = unroll_expr_if_and_f64_arr(f1, f2)
  let r1 = unroll_expr_if_and_f64_arr(f3, f2)
  let r2 = unroll_expr_if_and_f64_arr(f4, f2)
  println("{p1}:{p2}:{c0}:{c1}:{c2}:{c3}:{sp}:{cl}:{r0}:{r1}:{r2}")
}
'''
    check_parity_all(compiler, work, "const_unroll", src)
    print("  [PASS] test_const_unroll_perm_and_const_index")


def test_block_bce_bytes_extend_and_first_diff(compiler: str, work: Path) -> None:
    """#7c, #7d, #7e: Block BCE load_u32_le (valid + OOB off-by-1 + USize wraparound trap),
    inline fast-path Bytes.extend (self-extend, shared CoW clone, empty, all copy sizes, growth),
    and _SW_mem_first_diff byte-mismatch fusion (equal, mismatch positions, resume, OOB trap)."""
    src = r'''module t_block_extend_diff
use std.io (println)
use std.rt (to_u8, to_u32, wrapping_add, wrapping_mul)

fn load_u32_le(ref b: Bytes, off: USize) -> U32 {
  to_u32(b[off]) | (to_u32(b[off + 1usize]) << 8u32) |
  (to_u32(b[off + 2usize]) << 16u32) | (to_u32(b[off + 3usize]) << 24u32)
}

@inline(never)
fn block_load_16(ref buf: Bytes, bp: USize) -> U32 {
  let m0 = load_u32_le(buf, bp)
  let m1 = load_u32_le(buf, bp + 4usize)
  let m2 = load_u32_le(buf, bp + 8usize)
  let m3 = load_u32_le(buf, bp + 12usize)
  let m4 = load_u32_le(buf, bp + 16usize)
  let m5 = load_u32_le(buf, bp + 20usize)
  let m6 = load_u32_le(buf, bp + 24usize)
  let m7 = load_u32_le(buf, bp + 28usize)
  let m8 = load_u32_le(buf, bp + 32usize)
  let m9 = load_u32_le(buf, bp + 36usize)
  let m10 = load_u32_le(buf, bp + 40usize)
  let m11 = load_u32_le(buf, bp + 44usize)
  let m12 = load_u32_le(buf, bp + 48usize)
  let m13 = load_u32_le(buf, bp + 52usize)
  let m14 = load_u32_le(buf, bp + 56usize)
  let m15 = load_u32_le(buf, bp + 60usize)
  wrapping_add(m0 ^ m1 ^ m2 ^ m3, wrapping_add(m4 ^ m5 ^ m6 ^ m7, wrapping_add(m8 ^ m9 ^ m10 ^ m11, m12 ^ m13 ^ m14 ^ m15)))
}

@inline(never)
fn count_mismatches(ref a: Bytes, ref b: Bytes, lim: USize) -> U64 {
  var cnt: U64 = 0u64
  var i: USize = 0usize
  while i < lim {
    if a[i] != b[i] {
      cnt += (i as U64) + 1u64
    }
    i += 1usize
  }
  cnt
}

@inline(never)
fn first_diff_pos(ref a: Bytes, ref b: Bytes, lim: USize) -> USize {
  var i: USize = 0usize
  while i < lim {
    if a[i] != b[i] {
      return i
    }
    i += 1usize
  }
  lim
}

@inline(never)
fn test_bytes_extend_all() -> U64 {
  var acc: U64 = 0u64
  // Test sizes 0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 33, 64 with pre-reserved cap + growth.
  let sizes: [USize; 14] = [0usize, 1usize, 2usize, 3usize, 4usize, 5usize, 7usize, 8usize, 9usize, 15usize, 16usize, 17usize, 33usize, 64usize]
  var dst: Bytes = []
  var si: USize = 0usize
  while si < 14usize {
    let sz = sizes[si]
    var src: Bytes = []
    for k in 0usize..sz {
      src.push(to_u8((si * 17usize + k * 7usize + 3usize) & 255usize))
    }
    dst.extend(src)
    si += 1usize
  }
  for k in 0usize..dst.len() {
    acc = wrapping_add(wrapping_mul(acc, 31u64), dst[k] as U64)
  }

  // Self-extend: b.extend(b) repeatedly (must double cleanly without reading overwritten tail!).
  var selfb: Bytes = [1u8, 2u8, 3u8]
  selfb.extend(selfb) // 6
  selfb.extend(selfb) // 12
  selfb.extend(selfb) // 24
  selfb.extend(selfb) // 48
  var s_acc: U64 = 0u64
  for k in 0usize..selfb.len() {
    s_acc = wrapping_add(wrapping_mul(s_acc, 13u64), selfb[k] as U64)
  }

  // Shared CoW clone: extending b MUST NOT mutate clone c!
  var orig: Bytes = [10u8, 20u8, 30u8, 40u8]
  let clone = orig
  let tail: Bytes = [50u8, 60u8, 70u8]
  orig.extend(tail)
  let cow_ok = if clone.len() == 4usize && clone[3usize] == 40u8 && orig.len() == 7usize && orig[6usize] == 70u8 { 1u64 } else { 0u64 }

  // Empty src & empty dst.
  var empty: Bytes = []
  let empty2: Bytes = []
  empty.extend(empty2)
  orig.extend(empty2)
  empty.extend(tail)

  acc ^ s_acc ^ (cow_ok * 1000000u64) ^ (empty.len() as U64) ^ ((orig.len() as U64) << 8u64)
}

fn main() io -> Unit {
  var buf: Bytes = []
  for i in 0usize..128usize {
    buf.push(to_u8((i * 37usize + 11usize) & 255usize))
  }
  let bl0 = block_load_16(buf, 0usize)
  let bl1 = block_load_16(buf, 64usize)
  let ext = test_bytes_extend_all()

  var a: Bytes = []
  var b: Bytes = []
  for i in 0usize..100usize {
    let v = to_u8((i * 19usize + 5usize) & 255usize)
    a.push(v)
    b.push(v)
  }
  let eq0 = first_diff_pos(a, b, 0usize)
  let eq1 = first_diff_pos(a, b, 100usize)
  b[99usize] = b[99usize] ^ 1u8
  let d_last = first_diff_pos(a, b, 100usize)
  b[32usize] = b[32usize] ^ 1u8
  let d_32 = first_diff_pos(a, b, 100usize)
  b[15usize] = b[15usize] ^ 1u8
  let d_15 = first_diff_pos(a, b, 100usize)
  b[0usize] = b[0usize] ^ 1u8
  let d_0 = first_diff_pos(a, b, 100usize)
  let multi = count_mismatches(a, b, 100usize)

  println("{bl0}:{bl1}:{ext}:{eq0}:{eq1}:{d_last}:{d_32}:{d_15}:{d_0}:{multi}")
}
'''
    check_parity_all(compiler, work, "block_extend_diff", src)

    # Adversarial OOB / overflow trap fidelity (rc=101) for block BCE & _SW_mem_first_diff!
    oob_block_off1 = r'''module t_oob_block1
use std.rt (to_u8, to_u32)
fn load_u32_le(ref b: Bytes, off: USize) -> U32 {
  to_u32(b[off]) | (to_u32(b[off + 1usize]) << 8u32) |
  (to_u32(b[off + 2usize]) << 16u32) | (to_u32(b[off + 3usize]) << 24u32)
}
@inline(never)
fn load16(ref buf: Bytes, bp: USize) -> U32 {
  let m0 = load_u32_le(buf, bp)
  let m1 = load_u32_le(buf, bp + 4usize)
  let m2 = load_u32_le(buf, bp + 8usize)
  let m3 = load_u32_le(buf, bp + 12usize)
  let m4 = load_u32_le(buf, bp + 16usize)
  let m5 = load_u32_le(buf, bp + 20usize)
  let m6 = load_u32_le(buf, bp + 24usize)
  let m7 = load_u32_le(buf, bp + 28usize)
  let m8 = load_u32_le(buf, bp + 32usize)
  let m9 = load_u32_le(buf, bp + 36usize)
  let m10 = load_u32_le(buf, bp + 40usize)
  let m11 = load_u32_le(buf, bp + 44usize)
  let m12 = load_u32_le(buf, bp + 48usize)
  let m13 = load_u32_le(buf, bp + 52usize)
  let m14 = load_u32_le(buf, bp + 56usize)
  let m15 = load_u32_le(buf, bp + 60usize)
  m0 ^ m1 ^ m2 ^ m3 ^ m4 ^ m5 ^ m6 ^ m7 ^ m8 ^ m9 ^ m10 ^ m11 ^ m12 ^ m13 ^ m14 ^ m15
}
fn main() -> Unit {
  var buf: Bytes = []
  for i in 0usize..63usize { buf.push(to_u8(i)) }
  let _ = load16(buf, 0usize)
}
'''
    for flags in (["--no-opt"], ["--release"], ["--release", "--strip"]):
        build_and_run(compiler, work, "oob_block_off1", oob_block_off1, flags, expect_rc=101)

    oob_block_wrap = oob_block_off1.replace("for i in 0usize..63usize", "for i in 0usize..128usize").replace(
        "load16(buf, 0usize)", "load16(buf, 0xffffffffffffffe0usize)"
    )
    for flags in (["--no-opt"], ["--release"], ["--release", "--strip"]):
        build_and_run(compiler, work, "oob_block_wrap", oob_block_wrap, flags, expect_rc=101)

    oob_diff = r'''module t_oob_diff
@inline(never)
fn scan(ref a: Bytes, ref b: Bytes, lim: USize) -> USize {
  var i: USize = 0usize
  while i < lim {
    if a[i] != b[i] { return i }
    i += 1usize
  }
  lim
}
fn main() -> Unit {
  let a: Bytes = [1u8, 2u8, 3u8, 4u8]
  let b: Bytes = [1u8, 2u8, 3u8]
  let _ = scan(a, b, 4usize)
}
'''
    for flags in (["--no-opt"], ["--release"], ["--release", "--strip"]):
        build_and_run(compiler, work, "oob_diff", oob_diff, flags, expect_rc=101)

    print("  [PASS] test_block_bce_bytes_extend_and_first_diff")


def test_verifier_b_adversarial_regressions(compiler: str, work: Path) -> None:
    """Regressions for all 8 adversarial soundness bugs found in #474."""
    src = r'''module t_reg474
use std.io (println)
use std.rt (to_u8, to_u32, to_u64, to_usize, to_int, to_f64, wrapping_add, wrapping_mul, f64_to_int)

// #1: cg_cow_pin_gprs_cold -> slow_lbl stack & callee-saved GPR preservation
fn load_u32_le_r(ref b: Bytes, off: USize) -> U32 {
  to_u32(b[off]) | (to_u32(b[off + 1usize]) << 8u32) |
  (to_u32(b[off + 2usize]) << 16u32) | (to_u32(b[off + 3usize]) << 24u32)
}

@inline(never)
fn probe_cow_slow(ref buf: Bytes, inout out: List[U32], n: USize) -> U64 {
  var i: USize = 0usize
  var acc: U64 = 0u64
  while i < 4usize && i + 4usize <= n {
    let w = load_u32_le_r(buf, i)
    if i < 4usize {
      out[i] = w
    }
    acc = wrapping_add(acc, to_u64(w))
    i += 1usize
  }
  acc
}

@inline(never)
fn test_bug1() -> U64 {
  var buf: Bytes = []
  for i in 0usize..16usize { buf.push(to_u8(i * 7usize + 3usize)) }
  var out: List[U32] = [0u32, 0u32, 0u32, 0u32]
  // Hold 5 live callee-saved vars across calls to probe_cow_slow where n > buf.len().
  var k0: U64 = 11u64
  var k1: U64 = 22u64
  var k2: U64 = 33u64
  var k3: U64 = 44u64
  var k4: U64 = 55u64
  var r: USize = 0usize
  while r < 4usize {
    let v = probe_cow_slow(buf, inout out, 100usize)
    k0 = wrapping_add(k0, v ^ k1)
    k1 = wrapping_add(k1, k2 + 1u64)
    k2 = wrapping_add(k2, k3 + 2u64)
    k3 = wrapping_add(k3, k4 + 3u64)
    k4 = wrapping_add(k4, to_u64(out[r]))
    r += 1usize
  }
  k0 ^ k1 ^ k2 ^ k3 ^ k4
}

// #2: sweat_fp callee receiving non-FP SROA structs (Pair32, Mixed, Triple32, Single64)
struct Vec3 { x: F64, y: F64, z: F64 }
struct Pair32 { a: I32, b: I32 }
struct Mixed { f: F64, i: Int }
struct Triple32 { a: I32, b: I32, c: I32 }
struct Single64 { x: U64 }

@inline(never)
fn fp_with_mixed_sroa(v: Vec3, p: Pair32, m: Mixed, t: Triple32, s: Single64, extra: Int) -> Vec3 {
  let d = (p.a as Int) * 3 + (p.b as Int) * 5 + m.i * 7 + (t.a as Int) * 11 + (t.b as Int) * 13 + (t.c as Int) * 17 + extra
  Vec3(
    x: v.x + m.f + to_f64(d),
    y: v.y + to_f64(s.x),
    z: v.z + (t.c as F64) - (p.b as F64)
  )
}

@inline(never)
fn test_bug2(seed: I32) -> Int {
  let v = Vec3(x: 1.5, y: 2.5, z: 3.5)
  let p = Pair32(a: seed + 1i32, b: seed + 2i32)
  let m = Mixed(f: 4.25, i: (seed as Int) + 10)
  let t = Triple32(a: seed + 3i32, b: seed + 4i32, c: seed + 5i32)
  let s = Single64(x: to_u64(seed + 20i32))
  let r = fp_with_mixed_sroa(v, p, m, t, s, 99)
  f64_to_int((r.x + r.y + r.z) * 100.0)
}

// #3: Leaf 11-GPR R10/R11 safety with 16 mutated U32 vars + 4-byte OR loads
@inline(never)
fn test_bug3_leaf_r10(ref blk: [U8; 64]) -> U32 {
  var v0: U32 = 1u32
  var v1: U32 = 2u32
  var v2: U32 = 3u32
  var v3: U32 = 4u32
  var v4: U32 = 5u32
  var v5: U32 = 6u32
  var v6: U32 = 7u32
  var v7: U32 = 8u32
  var v8: U32 = 9u32
  var v9: U32 = 10u32
  var v10: U32 = 11u32
  var v11: U32 = 12u32
  var v12: U32 = 13u32
  var v13: U32 = 14u32
  var v14: U32 = 15u32
  var v15: U32 = 16u32
  var i: USize = 0usize
  while i < 16usize {
    let off = i * 4usize
    let w = to_u32(blk[off]) | (to_u32(blk[off + 1usize]) << 8u32) |
            (to_u32(blk[off + 2usize]) << 16u32) | (to_u32(blk[off + 3usize]) << 24u32)
    v0 = wrapping_add(v0, w ^ v15)
    v1 = wrapping_add(v1, v0 ^ 0x1111u32)
    v2 = wrapping_add(v2, v1 ^ 0x2222u32)
    v3 = wrapping_add(v3, v2 ^ 0x3333u32)
    v4 = wrapping_add(v4, v3 ^ 0x4444u32)
    v5 = wrapping_add(v5, v4 ^ 0x5555u32)
    v6 = wrapping_add(v6, v5 ^ 0x6666u32)
    v7 = wrapping_add(v7, v6 ^ 0x7777u32)
    v8 = wrapping_add(v8, v7 ^ 0x8888u32)
    v9 = wrapping_add(v9, v8 ^ 0x9999u32)
    v10 = wrapping_add(v10, v9 ^ 0xaaaau32)
    v11 = wrapping_add(v11, v10 ^ 0xbbbbu32)
    v12 = wrapping_add(v12, v11 ^ 0xccccu32)
    v13 = wrapping_add(v13, v12 ^ 0xddddu32)
    v14 = wrapping_add(v14, v13 ^ 0xeeeeu32)
    v15 = wrapping_add(v15, v14 ^ w)
    i += 1usize
  }
  v0 ^ v1 ^ v2 ^ v3 ^ v4 ^ v5 ^ v6 ^ v7 ^ v8 ^ v9 ^ v10 ^ v11 ^ v12 ^ v13 ^ v14 ^ v15
}

// #4: Struct-member list CoW on nested field write (h.pts[i].x = ...) and nested method write (h.rows[i].push(...))
struct Pt { x: Int, y: Int }
struct HolderPt { pts: List[Pt] }
struct HolderRows { rows: List[List[Int]] }

@inline(never)
fn mut_holder_pt(inout h: HolderPt) -> Int {
  var sum: Int = 0
  var i: USize = 0usize
  while i < h.pts.len() {
    let before = h.pts[i].x
    h.pts[i].x = before + 100
    sum += h.pts[i].x
    i += 1usize
  }
  sum
}

@inline(never)
fn mut_holder_rows(inout h: HolderRows) -> Int {
  var sum: Int = 0
  var i: USize = 0usize
  while i < h.rows.len() {
    h.rows[i].push(99)
    sum += h.rows[i][1usize]
    i += 1usize
  }
  sum
}

@inline(never)
fn test_bug4() -> Int {
  var hp = HolderPt(pts: [Pt(x: 1, y: 2), Pt(x: 3, y: 4), Pt(x: 5, y: 6), Pt(x: 7, y: 8)])
  let hp_snap = hp
  let s1 = mut_holder_pt(inout hp)

  var hr = HolderRows(rows: [[10], [20], [30], [40]])
  let hr_snap = hr
  let s2 = mut_holder_rows(inout hr)
  s1 * 1000 + hp.pts[2usize].x * 10 + hp_snap.pts[2usize].x + s2 + to_int(hr.rows[0usize].len()) + to_int(hr_snap.rows[0usize].len())
}

// #5: Dead zero-init cur_alias invalidation across if and while
@inline(never)
fn dirty_stack_5() -> U64 {
  var junk: [U64; 96] = [0xdeadbeefcafebabeu64; 96]
  var s: U64 = 0u64
  for i in 0usize..96usize {
    junk[i] = 0x5a5a5a5a5a5a5a5au64 ^ to_u64(i)
    s ^= junk[i]
  }
  s
}

@inline(never)
fn append_one_5(inout arr: [U64; 64], inout len: USize, v: U64) -> Unit {
  arr[len] = v
  len += 1usize
}

@inline(never)
fn dead_zero_alias_if(flag: Bool) -> U64 {
  var arr: [U64; 64] = [0u64; 64]
  var len: USize = 0usize
  var sum: U64 = 0u64
  var other: USize = 0usize
  append_one_5(inout arr, inout len, 10u64)
  other = len
  if flag { other = 16usize }
  var k: USize = 0usize
  while k < other {
    sum = wrapping_add(sum, arr[k])
    k += 1usize
  }
  sum
}

@inline(never)
fn dead_zero_alias_while(limit: USize) -> U64 {
  var arr: [U64; 64] = [0u64; 64]
  var len: USize = 0usize
  var sum: U64 = 0u64
  var other: USize = 0usize
  append_one_5(inout arr, inout len, 20u64)
  other = len
  while other < limit { other += 1usize }
  var k: USize = 0usize
  while k < other {
    sum = wrapping_add(sum, arr[k])
    k += 1usize
  }
  sum
}

// #6: Outer-scope perm_dsts in const-unrolled loop
@inline(never)
fn perm_outer_if(flag: Bool) -> U32 {
  var m0: U32 = 10u32
  var m1: U32 = 20u32
  var m2: U32 = 30u32
  var acc: U32 = 0u32
  if flag {
    var r: USize = 0usize
    while r < 3usize {
      acc = wrapping_add(acc, m0)
      if r < 2usize {
        let t0 = m1
        let t1 = m2
        let t2 = m0
        m0 = t0
        m1 = t1
        m2 = t2
      }
      r += 1usize
    }
  }
  acc * 1000000u32 + m0 * 10000u32 + m1 * 100u32 + m2
}

@inline(never)
fn perm_outer_while() -> U32 {
  var m0: U32 = 1u32
  var m1: U32 = 2u32
  var m2: U32 = 3u32
  var acc: U32 = 0u32
  var outer: USize = 0usize
  while outer < 2usize {
    var r: USize = 0usize
    while r < 3usize {
      acc = wrapping_add(acc * 10u32, m0)
      if r < 2usize {
        let t0 = m1
        let t1 = m2
        let t2 = m0
        m0 = t0
        m1 = t1
        m2 = t2
      }
      r += 1usize
    }
    outer += 1usize
  }
  wrapping_add(acc * 10u32, m0)
}

// #7: continue in small const-trip while loop must NOT advance iv
@inline(never)
fn unroll_continue_no_inc() -> Int {
  var hits: Int = 0
  var retry: Bool = true
  var i: USize = 0usize
  while i < 2usize {
    hits += 1
    if retry {
      retry = false
      continue
    }
    i += 1usize
  }
  hits
}

// #8: continue in byte-mismatch while loop (non-leaf) must NOT advance vi
@inline(never)
fn noop_side(x: Int) -> Int { x }

@inline(never)
fn mismatch_continue_no_inc(ref a: Bytes, ref b: Bytes, lim: USize) -> Int {
  var hits: Int = noop_side(0)
  var retry: Bool = true
  var i: USize = 0usize
  while i < lim {
    if a[i] != b[i] {
      hits += 1
      if retry {
        retry = false
        continue
      }
    }
    i += 1usize
  }
  hits
}

fn main() io -> Unit {
  let b1 = test_bug1()
  let b2 = test_bug2(7i32)
  var blk: [U8; 64] = [0u8; 64]
  for i in 0usize..64usize { blk[i] = to_u8((i * 29usize + 13usize) & 255usize) }
  let b3 = test_bug3_leaf_r10(blk)
  let b4 = test_bug4()
  let _d = dirty_stack_5()
  let b5a = dead_zero_alias_if(true)
  let _d2 = dirty_stack_5()
  let b5b = dead_zero_alias_while(16usize)
  let b6a = perm_outer_if(true)
  let b6b = perm_outer_while()
  let b7 = unroll_continue_no_inc()
  let ba: Bytes = [1u8, 2u8, 3u8, 4u8, 5u8, 6u8]
  let bb: Bytes = [1u8, 9u8, 3u8, 8u8, 5u8, 6u8]
  let b8 = mismatch_continue_no_inc(ba, bb, 6usize)
  println("{b1}:{b2}:{b3}:{b4}:{b5a}:{b5b}:{b6a}:{b6b}:{b7}:{b8}")
}
'''
    check_parity_all(compiler, work, "reg474", src)
    # Regression #9: Deferred register operands (LHS of binary op & earlier call args,
    # including SROA structs and self-aliasing `v * ln(v)`) must remain live across calls
    # in RHS / later call arguments (std.math.pow `exp(y * ln(x))` / PQ EOTF / Vec2 call).
    src9 = r'''module t_deferred_call_liveness
use std.io (println)
use std.math (ln, pow, abs, max)

struct Vec2 { x: F64, y: F64 }

@inline(never)
fn mul_ln(x: F64, y: F64) -> F64 {
  y * ln(x)
}

@inline(never)
fn self_mul_ln(v: F64) -> F64 {
  v * ln(v)
}

@inline(never)
fn consume_v2(v: Vec2, w: F64) -> F64 {
  v.x * 100.0 + v.y * 10.0 + w
}

@inline(never)
fn call_sroa_then_ln(a: F64, b: F64, c: F64) -> F64 {
  let v = Vec2(x: a, y: b)
  consume_v2(v, ln(c))
}

@inline(never)
fn call_sroa_self_ln(a: F64, b: F64) -> F64 {
  let v = Vec2(x: a, y: b)
  consume_v2(v, ln(v.x))
}

@inline(never)
fn pq_eotf(v: F64) -> F64 {
  let p = pow(v, 32.0 / 2523.0)
  let y = max(p - 3424.0 / 4096.0, 0.0) / (2413.0 / 128.0 - 2392.0 / 128.0 * p)
  pow(y, 16384.0 / 2610.0) * (10000.0 / 203.0)
}

fn main() io -> Unit {
  let r1 = mul_ln(0.580689, 2.5)
  let r2 = self_mul_ln(0.580689)
  let r3 = call_sroa_then_ln(2.0, 3.0, 0.580689)
  let r4 = call_sroa_self_ln(0.580689, 3.0)
  let r5 = pq_eotf(0.580689)
  assert abs(r5 - 1.0) < 0.001
  println("{r1}:{r2}:{r3}:{r4}:{r5}")
}
'''
    check_parity_all(compiler, work, "reg_deferred_xmm", src9)
    print("  [PASS] test_verifier_b_adversarial_regressions")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build/sweat-stage2"))
    args = ap.parse_args()
    compiler = str(Path(args.compiler).resolve())
    assert os.path.exists(compiler), f"compiler not found: {compiler}"
    print(f"Running scalar optimization soundness suite with {compiler}...")
    with tempfile.TemporaryDirectory(prefix="sweat_hbench_scalar_") as td:
        work = Path(td)
        test_inline_f64_sroa_and_single_caller(compiler, work)
        test_leaf_11gpr_scratch_licm_and_fmt(compiler, work)
        test_fp_struct_abi_xmm_mask_and_option(compiler, work)
        test_cow_cond_hoist_aliasing_and_struct_lists(compiler, work)
        test_inout_field_ref_cse_and_dead_zero(compiler, work)
        test_const_unroll_perm_and_const_index(compiler, work)
        test_block_bce_bytes_extend_and_first_diff(compiler, work)
        test_verifier_b_adversarial_regressions(compiler, work)
    print("ALL 8 hbench scalar soundness test groups PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
