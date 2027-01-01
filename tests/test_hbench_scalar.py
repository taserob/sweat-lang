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


def test_r2_scalar_verifier_regressions(compiler: str, work: Path) -> None:
    # 1a. Cyclic unroller must NOT drop an unused trapping leading `let` (OOB).
    src_cyc_oob = r'''
use std.io (println)
use std.rt (wrapping_add)
@inline(never)
fn run_oob(n: USize, ref dummy: [U32; 4]) -> U32 {
  var w: [U32; 16] = [1u32; 16]
  var a = 1u32; var b = 2u32; var c = 3u32; var d = 4u32
  var i: USize = 0usize
  while i < n {
    let _boom = dummy[999usize]
    let t1 = wrapping_add(d, w[i])
    let t2 = a ^ b
    d = c; c = b; b = a; a = wrapping_add(t1, t2)
    i += 1usize
  }
  wrapping_add(a, wrapping_add(b, wrapping_add(c, d)))
}
fn main() io {
  let d = [1u32, 2u32, 3u32, 4u32]
  println("{run_oob(16usize, d)}")
}
'''
    for fl in (["--no-opt"], ["--release"], ["--release", "--strip"]):
        build_and_run(compiler, work, "r2_cyc_oob", src_cyc_oob, fl, expect_rc=101)

    # 1b. Cyclic unroller must NOT drop an unused trapping leading `let` (div0).
    src_cyc_div0 = r'''
use std.io (println)
use std.rt (wrapping_add)
@inline(never)
fn run_div0(n: USize, z: U32) -> U32 {
  var w: [U32; 16] = [1u32; 16]
  var a = 1u32; var b = 2u32; var c = 3u32; var d = 4u32
  var i: USize = 0usize
  while i < n {
    let _boom = 100u32 / z
    let t1 = wrapping_add(d, w[i])
    let t2 = a ^ b
    d = c; c = b; b = a; a = wrapping_add(t1, t2)
    i += 1usize
  }
  wrapping_add(a, wrapping_add(b, wrapping_add(c, d)))
}
fn main() io {
  println("{run_div0(16usize, 0u32)}")
}
'''
    for fl in (["--no-opt"], ["--release"], ["--release", "--strip"]):
        build_and_run(compiler, work, "r2_cyc_div0", src_cyc_div0, fl, expect_rc=101)

    # 2. SROA GPR-passed Copy float struct with spilled fields must NOT clobber incoming XMM0..XMM7.
    src_sroa_xmm0 = r'''
use std.io (println)
use std.rt (f64_bits, to_f64)
struct V4f { a: F32, b: F32, c: F32, d: F32 }
@inline(never)
fn three_v4f_plus_f0(u: V4f, v: V4f, w: V4f, f0: F64) -> F64 {
  var acc = 0.0
  var i = 0
  while i < 10 {
    acc = acc + to_f64(u.a + u.b + u.c + u.d + v.a + v.b + v.c + v.d + w.a + w.b + w.c + w.d)
    i += 1
  }
  acc + f0
}
@inline(never)
fn three_v4f_plus_five_xmms(u: V4f, v: V4f, w: V4f, f0: F64, f1: F64, f2: F64, f3: F64, f4: F64) -> F64 {
  var acc = 0.0
  var i = 0
  while i < 8 {
    acc = acc + to_f64(u.a + u.b + u.c + u.d + v.a + v.b + v.c + v.d + w.a + w.b + w.c + w.d)
    i += 1
  }
  acc + f0 + f1 * 2.0 + f2 * 3.0 + f3 * 4.0 + f4 * 5.0
}
fn main() io {
  let u = V4f(a: 1.0f32, b: 2.0f32, c: 3.0f32, d: 4.0f32)
  let v = V4f(a: 10.0f32, b: 20.0f32, c: 30.0f32, d: 40.0f32)
  let w = V4f(a: 50.0f32, b: 60.0f32, c: 70.0f32, d: 105.0f32)
  let r1 = three_v4f_plus_f0(u, v, w, 987654.25)
  let r2 = three_v4f_plus_five_xmms(u, v, w, 100.25, 200.5, 300.75, 400.125, 500.0625)
  println("{f64_bits(r1)}:{f64_bits(r2)}")
}
'''
    check_parity_all(compiler, work, "r2_sroa_v4f_xmm0", src_sroa_xmm0)

    # 3. loop_body_r89_safe_cold must reject String binary ops (_SW_str_eq/_SW_str_cmp/_SW_str_concat)
    #    and non-hoisted list writes so R8/R9 CoW-pinned data pointers are never clobbered.
    src_r89_str = r'''
use std.io (println)
use std.rt (to_int, to_u8, to_u64)
@inline(never)
fn make_list(n: USize) -> List[Int] {
  var xs: List[Int] = []
  var i: USize = 0usize
  while i < n {
    xs.push(to_int(i * 3usize + 1usize))
    i += 1usize
  }
  xs
}
@inline(never)
fn scan_with_strings(s1: String, s2: String, n: USize, target: Int) -> Int {
  let a = make_list(n)
  var i: USize = 0usize
  var acc = 0
  loop {
    if i >= n { break }
    if s1 == s2 { acc += 1 }
    if s1 < s2 { acc += 2 }
    let v = a[i]
    acc += v
    if v == target { return acc }
    i += 1usize
  }
  acc
}
@inline(never)
fn test_cow_pin_strided_fill(n: USize, step: USize) -> U64 {
  var buf = Bytes.filled(n, 0u8)
  var round: USize = 0usize
  var acc: U64 = 0u64
  while round < 3usize {
    var j: USize = round
    while j < n {
      buf[j] = to_u8((round + 1usize) & 255usize)
      j += step
    }
    var k: USize = 0usize
    while k < n {
      acc += to_u64(buf[k])
      k += 1usize
    }
    round += 1usize
  }
  acc
}
@inline(never)
fn test_12xmm_safe_with_simd_loop(seed: F64, iters: Int, ref arr: [F64; 64], ref b: [F64; 64], ref bs: [U8; 64]) -> F64 {
  var a0 = seed + 0.125; var a1 = seed + 0.25; var a2 = seed + 0.5; var a3 = seed + 0.75
  var a4 = seed + 1.0; var a5 = seed + 1.25; var a6 = seed + 1.5; var a7 = seed + 1.75
  var a8 = seed + 2.0; var a9 = seed + 2.25; var a10 = seed + 2.5
  var k = 0
  while k < iters {
    a0 += 0.125; a1 += 0.25; a2 += 0.5; a3 += 0.75
    a4 += 1.0; a5 += 1.25; a6 += 1.5; a7 += 1.75
    a8 += 2.0; a9 += 2.25; a10 += 2.5
    k += 1
  }
  var sum = 0.0
  for i in 0usize..64usize { sum += arr[i] * b[i] }
  var hits: USize = 0usize
  for i in 0usize..64usize { if bs[i] == 65u8 { hits += 1usize } }
  assert hits == 63usize
  a0 + a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8 + a9 + a10 + sum
}
fn main() io {
  let r1 = scan_with_strings("alpha_str", "beta_str", 32usize, 82)
  let r2 = scan_with_strings("same_str", "same_str", 32usize, 999999)
  let r3 = test_cow_pin_strided_fill(64usize, 4usize)
  let af = [1.5; 64]
  let bf = [2.0; 64]
  var bu = [65u8; 64]
  bu[63usize] = 66u8
  let r4 = test_12xmm_safe_with_simd_loop(1.0, 3, af, bf, bu)
  println("{r1}:{r2}:{r3}:{r4}")
}
'''
    check_parity_all(compiler, work, "r2_r89_str_and_simd_guards", src_r89_str)
    print("  [PASS] test_r2_scalar_verifier_regressions")


def test_r3_speed_polish_regressions(compiler: str, work: Path) -> None:
    # Group A: FP-struct return forward-sub, const ref [T; N] field propagation
    # (including multi-callsite soundness!), cold-if unroll outlining, branchless clamp.
    src_a = r'''
use std.io (println)
use std.math (sqrt)
use std.rt (f64_bits, to_f64)

struct Vec3 { x: F64, y: F64, z: F64 }
struct Sphere { cx: F64, cy: F64, cz: F64, radius: F64, r: F64, g: F64, b: F64 }

@inline(always)
fn vadd(a: Vec3, b: Vec3) -> Vec3 { Vec3(x: a.x + b.x, y: a.y + b.y, z: a.z + b.z) }
@inline(always)
fn vsub(a: Vec3, b: Vec3) -> Vec3 { Vec3(x: a.x - b.x, y: a.y - b.y, z: a.z - b.z) }
@inline(always)
fn vmul(a: Vec3, s: F64) -> Vec3 { Vec3(x: a.x * s, y: a.y * s, z: a.z * s) }
@inline(always)
fn vdot(a: Vec3, b: Vec3) -> F64 { a.x * b.x + a.y * b.y + a.z * b.z }
@inline(always)
fn vnorm(a: Vec3) -> Vec3 {
  let inv = 1.0 / sqrt(vdot(a, a))
  vmul(a, inv)
}

@inline(always)
fn clamp01(x: F64) -> F64 {
  if x < 0.0 { 0.0 } else if x > 1.0 { 1.0 } else { x }
}

@inline(always)
fn intersect_scene(ref spheres: [Sphere; 4], orig: Vec3, dir: Vec3, inout out_n: Vec3, inout out_col: Vec3) -> F64 {
  var best_t = 1.0e20
  for i in 0usize..4usize {
    let sp = spheres[i]
    let oc = vsub(orig, Vec3(x: sp.cx, y: sp.cy, z: sp.cz))
    let b = vdot(oc, dir)
    let c = vdot(oc, oc) - sp.radius * sp.radius
    let disc = b * b - c
    if disc > 0.0 {
      let t = -b - sqrt(disc)
      if t > 0.001 && t < best_t {
        best_t = t
        let hit = vadd(orig, vmul(dir, t))
        out_n = vmul(vsub(hit, Vec3(x: sp.cx, y: sp.cy, z: sp.cz)), 1.0 / sp.radius)
        out_col = Vec3(x: sp.r, y: sp.g, z: sp.b)
      }
    }
  }
  best_t
}

@inline(never)
fn trace_single_scene(ref spheres: [Sphere; 4], n_rays: Int) -> U64 {
  var acc: U64 = 0u64
  for k in 0..n_rays {
    let fx = (to_f64(k) - 7.5) * 0.18
    let dir = vnorm(Vec3(x: fx, y: (to_f64(k % 5) - 2.0) * 0.15, z: -1.0))
    var nrm = Vec3(x: 0.0, y: 0.0, z: 0.0)
    var col = Vec3(x: 0.0, y: 0.0, z: 0.0)
    let t = intersect_scene(spheres, Vec3(x: 0.0, y: 0.0, z: 0.0), dir, inout nrm, inout col)
    let shade = clamp01(vdot(nrm, vnorm(Vec3(x: 0.5, y: 0.8, z: 0.3))))
    acc = acc ^ f64_bits(t + shade * (col.x + col.y * 2.0 + col.z * 3.0))
  }
  acc
}

// Multi-callsite soundness: two distinct arrays passed to the same helper must NOT cross-fold!
@inline(never)
fn sum_radii_inv(ref spheres: [Sphere; 4]) -> F64 {
  var s = 0.0
  for i in 0usize..4usize {
    let sp = spheres[i]
    s = s + sp.radius * sp.radius + 1.0 / sp.radius
  }
  s
}

fn main() io {
  let s1: [Sphere; 4] = [
    Sphere(cx: -1.2, cy: 0.0, cz: -4.0, radius: 0.8, r: 0.9, g: 0.2, b: 0.1),
    Sphere(cx: 0.0, cy: 0.1, cz: -3.2, radius: 0.6, r: 0.2, g: 0.8, b: 0.3),
    Sphere(cx: 1.1, cy: -0.1, cz: -4.5, radius: 0.9, r: 0.1, g: 0.4, b: 0.9),
    Sphere(cx: 0.0, cy: -101.0, cz: -4.0, radius: 100.0, r: 0.5, g: 0.5, b: 0.5)
  ]
  let s2: [Sphere; 4] = [
    Sphere(cx: 0.0, cy: 0.0, cz: -5.0, radius: 2.0, r: 0.3, g: 0.3, b: 0.3),
    Sphere(cx: 1.0, cy: 0.0, cz: -5.0, radius: 4.0, r: 0.4, g: 0.4, b: 0.4),
    Sphere(cx: 2.0, cy: 0.0, cz: -5.0, radius: 0.5, r: 0.5, g: 0.5, b: 0.5),
    Sphere(cx: 3.0, cy: 0.0, cz: -5.0, radius: 8.0, r: 0.6, g: 0.6, b: 0.6)
  ]
  let h1 = trace_single_scene(s1, 16)
  let r1 = f64_bits(sum_radii_inv(s1))
  let r2 = f64_bits(sum_radii_inv(s2))
  let c0 = f64_bits(clamp01(-0.25))
  let c1 = f64_bits(clamp01(0.42))
  let c2 = f64_bits(clamp01(1.75))
  println("{h1}:{r1}:{r2}:{c0}:{c1}:{c2}")
}
'''
    check_parity_all(compiler, work, "r3_group_a_fp_sroa_const_arr", src_a)

    # Group B: Direct inout alias, unique List CoW elision AND aliased CoW soundness,
    # for-loop with inner while (heap_push/heap_pop), inductive BCE.
    src_b = r'''
use std.io (println)
use std.rt (to_u64, to_usize, wrapping_add, wrapping_mul)

@inline(always)
fn heap_push(inout h: List[U64], inout hlen: USize, v: U64) -> Unit {
  var i = hlen
  hlen += 1usize
  h[i] = v
  while i > 0usize {
    let p = (i - 1usize) >> 1usize
    if h[p] <= h[i] { break }
    let tmp = h[p]
    h[p] = h[i]
    h[i] = tmp
    i = p
  }
}

@inline(always)
fn heap_pop(inout h: List[U64], inout hlen: USize) -> U64 {
  let top = h[0usize]
  hlen -= 1usize
  h[0usize] = h[hlen]
  var i: USize = 0usize
  let n = hlen
  loop {
    let l = (i << 1usize) + 1usize
    if l >= n { break }
    var best = l
    let r = l + 1usize
    if r < n && h[r] < h[l] { best = r }
    if h[i] <= h[best] { break }
    let tmp = h[i]
    h[i] = h[best]
    h[best] = tmp
    i = best
  }
  top
}

@inline(never)
fn run_unique_heap() -> U64 {
  var h: List[U64] = List.filled(64usize, 0u64)
  var hlen: USize = 0usize
  var acc: U64 = 0u64
  for round in 0usize..8usize {
    for k in 0usize..6usize {
      let key = to_u64(((round * 17usize + k * 29usize + 7usize) & 63usize))
      heap_push(inout h, inout hlen, key)
    }
    let m1 = heap_pop(inout h, inout hlen)
    let m2 = heap_pop(inout h, inout hlen)
    acc = wrapping_add(wrapping_mul(acc, 31u64), wrapping_add(wrapping_mul(m1, 7u64), m2))
  }
  while hlen > 0usize {
    acc = wrapping_add(wrapping_mul(acc, 131u64), heap_pop(inout h, inout hlen))
  }
  acc
}

// CRITICAL soundness: aliased List must NOT elide CoW!
@inline(never)
fn run_aliased_cow_soundness() -> U64 {
  var xs: List[U64] = List.filled(16usize, 10u64)
  let snap = xs
  var i: USize = 0usize
  while i < 16usize {
    if (i & 1usize) == 0usize {
      xs[i] = to_u64(i * 100usize + 5usize)
    }
    i += 1usize
  }
  var s_xs: U64 = 0u64
  var s_sn: U64 = 0u64
  for j in 0usize..16usize {
    s_xs += xs[j]
    s_sn += snap[j]
  }
  assert s_sn == 160u64
  s_xs * 1000u64 + s_sn
}

fn main() io {
  println("{run_unique_heap()}:{run_aliased_cow_soundness()}")
}
'''
    check_parity_all(compiler, work, "r3_group_b_heap_unique_cow", src_b)

    # Group B OOB check: inductive heap BCE must still trap on out-of-bounds access.
    src_b_oob = r'''
use std.io (println)
@inline(never)
fn bad_heap_read() -> U64 {
  var h: List[U64] = List.filled(8usize, 42u64)
  var n: USize = 8usize
  var i: USize = 0usize
  var acc: U64 = 0u64
  while i <= n {
    acc += h[i]
    i += 1usize
  }
  acc
}
fn main() io { println("{bad_heap_read()}") }
'''
    for fl in (["--no-opt"], ["--release"], ["--release", "--strip"]):
        build_and_run(compiler, work, "r3_group_b_oob", src_b_oob, fl, expect_rc=101)

    # Group C: pf_live_pos, pf_find_len_gpr_cold, hybrid 8B/16B SIMD string scan (0..48B, escapes, EOF),
    # R11 c pinning, dst = dst * K + rhs, unsigned range fold, const_blen extend, reverse bulk-push,
    # if-chain switch jump table, divmod R10 capture.
    src_c = r'''
use std.io (println)
use std.rt (to_u8, to_u64, to_int, wrapping_add, wrapping_mul)

struct Parser { buf: Bytes, pos: USize }

@inline(always)
fn skip_ws(inout p: Parser) -> Unit {
  let n = p.buf.len()
  while p.pos < n {
    let c = p.buf[p.pos]
    if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 {
      p.pos += 1usize
    } else {
      break
    }
  }
}

@inline(never)
fn parse_str_len(inout p: Parser) -> USize {
  let n = p.buf.len()
  if p.pos >= n || p.buf[p.pos] != 34u8 { return 0usize }
  p.pos += 1usize
  var cnt: USize = 0usize
  while p.pos < n {
    let c = p.buf[p.pos]
    if c == 34u8 {
      p.pos += 1usize
      return cnt
    }
    if c == 92u8 {
      p.pos += 2usize
      cnt += 1usize
    } else {
      p.pos += 1usize
      cnt += 1usize
    }
  }
  cnt + 10000usize
}

@inline(never)
fn parse_num_pair(inout p: Parser) -> Int {
  let n = p.buf.len()
  var sign = 1
  if p.pos < n && p.buf[p.pos] == 45u8 {
    sign = -1
    p.pos += 1usize
  }
  var val = 0
  while p.pos < n {
    let c = p.buf[p.pos]
    if c >= 48u8 && c <= 57u8 {
      val = val * 10 + to_int(c - 48u8)
      p.pos += 1usize
    } else {
      break
    }
  }
  if p.pos < n && p.buf[p.pos] == 46u8 {
    p.pos += 1usize
    while p.pos < n {
      let c = p.buf[p.pos]
      if c >= 48u8 && c <= 57u8 {
        val = val * 10 + to_int(c - 48u8)
        p.pos += 1usize
      } else {
        break
      }
    }
  }
  val * sign
}

@inline(never)
fn parse_record_stream(ref data: Bytes) -> U64 {
  var p = Parser(buf: data, pos: 0usize)
  let n = p.buf.len()
  var acc: U64 = 0u64
  while p.pos < n {
    skip_ws(inout p)
    if p.pos >= n { break }
    let c = p.buf[p.pos]
    if c == 34u8 {
      let sl = parse_str_len(inout p)
      acc = wrapping_add(wrapping_mul(acc, 131u64), to_u64(sl))
      skip_ws(inout p)
      if p.pos < n && p.buf[p.pos] == 58u8 {
        p.pos += 1usize
        skip_ws(inout p)
        let nv = parse_num_pair(inout p)
        acc = wrapping_add(wrapping_mul(acc, 131u64), to_u64(nv + 100000))
      }
    } else if c == 44u8 {
      p.pos += 1usize
    } else if c == 123u8 {
      p.pos += 1usize
      acc += 1u64
    } else if c == 125u8 {
      p.pos += 1usize
      acc += 2u64
    } else if c == 91u8 {
      p.pos += 1usize
      acc += 3u64
    } else if c == 93u8 {
      p.pos += 1usize
      acc += 4u64
    } else {
      p.pos += 1usize
      acc += 99u64
    }
  }
  acc
}

@inline(never)
fn push_u64_rev(inout dst: Bytes, v0: U64) -> Unit {
  if v0 == 0u64 { dst.push(48u8); return }
  var tmp: [U8; 24] = [0u8; 24]
  var v = v0
  var n: USize = 0usize
  while v > 0u64 {
    let q = v / 10u64
    let r = v % 10u64
    tmp[n] = to_u8(48u64 + r)
    n += 1usize
    v = q
  }
  while n > 0usize {
    n -= 1usize
    dst.push(tmp[n])
  }
}

fn main() io {
  var buf: Bytes = Bytes.with_capacity(512usize)
  buf.extend("{\"\":0, \"a\":-12.34, \"ab\":56, \"abcd\":789, \"abcdefg\":1, \"abcdefgh\":2, \"abcdefghi\":3, ")
  buf.extend("\"123456789012345\":15, \"1234567890123456\":16, \"12345678901234567\":17, ")
  buf.extend("\"0123456789abcdef0123456789abcdef_long_string_tail\":48, ")
  buf.extend("\"\\\"esc0\":1, \"a\\\"esc1\":2, \"1234567\\\"esc7\":7, \"12345678\\\"esc8\":8, \"1234567890123456\\\"esc16\":16, ")
  buf.extend("\"a\\\\b\\\\c\":9, [\"unterminated_25_bytes_eof")
  let r1 = parse_record_stream(buf)
  var db: Bytes = Bytes.with_capacity(64usize)
  push_u64_rev(inout db, 0u64)
  db.push(58u8)
  push_u64_rev(inout db, 123456789012345u64)
  var dsum: U64 = 0u64
  for i in 0usize..db.len() { dsum = wrapping_add(wrapping_mul(dsum, 31u64), to_u64(db[i])) }
  println("{r1}:{db.len()}:{dsum}")
}
'''
    check_parity_all(compiler, work, "r3_group_c_parser_hybrid_str_divmod", src_c)

    # Group D: HashMap with mix64 (3 magic consts -> loop-local/R11/RDX hoist),
    # hm_put (tail_pin_r11/rsi, target BCE, shared-CoW slow-path!), inlined hm_get Option fusion +
    # try_gen_let_two_eq_if_cold, inlined hm_del, hm_rehash for-loop outer mask/list pin.
    src_d = r'''
use std.io (println)
use std.rt (to_u64, to_usize, wrapping_add, wrapping_mul)

@inline(always)
fn mix64(x: U64) -> U64 {
  var z = wrapping_add(x, 0x9e3779b97f4a7c15u64)
  z = wrapping_mul(z ^ (z >> 30u64), 0xbf58476d1ce4e5b9u64)
  z = wrapping_mul(z ^ (z >> 27u64), 0x94d049bb133111ebu64)
  z ^ (z >> 31u64)
}

struct HashMap {
  states: List[U8]
  keys: List[U64]
  vals: List[U64]
  cap: USize
  len: USize
  tomb: USize
}

fn hm_new(cap: USize) -> HashMap {
  HashMap(states: List.filled(cap, 0u8), keys: List.filled(cap, 0u64), vals: List.filled(cap, 0u64), cap: cap, len: 0usize, tomb: 0usize)
}

@inline(always)
fn hm_insert_no_grow(inout m: HashMap, key: U64, val: U64) -> Unit {
  let mask = to_u64(m.cap - 1usize)
  var idx = to_usize(mix64(key) & mask)
  loop {
    if m.states[idx] == 0u8 {
      m.states[idx] = 1u8
      m.keys[idx] = key
      m.vals[idx] = val
      m.len += 1usize
      return
    }
    idx = to_usize(wrapping_add(to_u64(idx), 1u64) & mask)
  }
}

@inline(never)
fn hm_rehash(inout m: HashMap, new_cap: USize) -> Unit {
  let old_cap = m.cap
  let old_states = m.states
  let old_keys = m.keys
  let old_vals = m.vals
  m.states = List.filled(new_cap, 0u8)
  m.keys = List.filled(new_cap, 0u64)
  m.vals = List.filled(new_cap, 0u64)
  m.cap = new_cap
  m.len = 0usize
  m.tomb = 0usize
  for i in 0usize..old_cap {
    if old_states[i] == 1u8 {
      hm_insert_no_grow(inout m, old_keys[i], old_vals[i])
    }
  }
}

@inline(never)
fn hm_put(inout m: HashMap, key: U64, val: U64) -> Unit {
  if (m.len + m.tomb + 1usize) * 10usize >= m.cap * 7usize {
    let next_cap = if m.len * 2usize < m.cap { m.cap } else { m.cap * 2usize }
    hm_rehash(inout m, next_cap)
  }
  let cap = m.cap
  let mask = to_u64(cap - 1usize)
  var idx = to_usize(mix64(key) & mask)
  var first_tomb = cap
  loop {
    let st = m.states[idx]
    if st == 0u8 {
      let target = if first_tomb != cap { first_tomb } else { idx }
      if first_tomb != cap { m.tomb -= 1usize }
      m.states[target] = 1u8
      m.keys[target] = key
      m.vals[target] = val
      m.len += 1usize
      return
    }
    if st == 1u8 && m.keys[idx] == key {
      m.vals[idx] = val
      return
    }
    if st == 2u8 && first_tomb == cap { first_tomb = idx }
    idx = to_usize(wrapping_add(to_u64(idx), 1u64) & mask)
  }
}

@inline(always)
fn hm_get(ref m: HashMap, key: U64) -> Option[U64] {
  let mask = to_u64(m.cap - 1usize)
  var idx = to_usize(mix64(key) & mask)
  loop {
    let st = m.states[idx]
    if st == 0u8 { return Option.none }
    if st == 1u8 && m.keys[idx] == key { return Option.some(m.vals[idx]) }
    idx = to_usize(wrapping_add(to_u64(idx), 1u64) & mask)
  }
}

@inline(always)
fn hm_del(inout m: HashMap, key: U64) -> Bool {
  let mask = to_u64(m.cap - 1usize)
  var idx = to_usize(mix64(key) & mask)
  loop {
    let st = m.states[idx]
    if st == 0u8 { return false }
    if st == 1u8 && m.keys[idx] == key {
      m.states[idx] = 2u8
      m.len -= 1usize
      m.tomb += 1usize
      return true
    }
    idx = to_usize(wrapping_add(to_u64(idx), 1u64) & mask)
  }
}

fn main() io {
  var m = hm_new(16usize)
  var i: U64 = 0u64
  while i < 200u64 {
    hm_put(inout m, mix64(i + 1u64), i * 3u64 + 7u64)
    i += 1u64
  }
  // CRITICAL: clone m to force shared CoW slow-path in hm_put AND outer-while hm_del!
  let snap = m
  var del_cnt: U64 = 0u64
  var d: U64 = 0u64
  while d < 100u64 {
    if hm_del(inout m, mix64(d * 2u64 + 1u64)) { del_cnt += 1u64 }
    d += 1u64
  }
  var p: U64 = 0u64
  while p < 120u64 {
    hm_put(inout m, mix64(p + 150u64), p * 11u64 + 1u64)
    p += 1u64
  }
  var found: U64 = 0u64
  var sum: U64 = 0u64
  var q: U64 = 0u64
  while q < 300u64 {
    let res = hm_get(m, mix64(q + 1u64))
    match res {
      .some(v) { found += 1u64; sum = wrapping_add(sum, v) }
      .none {}
    }
    q += 1u64
  }
  // Verify snap was untouched by CoW mutations on m!
  var sfound: U64 = 0u64
  var ssum: U64 = 0u64
  var sq: U64 = 0u64
  while sq < 200u64 {
    let sr = hm_get(snap, mix64(sq + 1u64))
    match sr {
      .some(v) { sfound += 1u64; ssum = wrapping_add(ssum, v) }
      .none {}
    }
    sq += 1u64
  }
  assert sfound == 200u64
  println("{del_cnt}:{found}:{sum}:{sfound}:{ssum}:{m.len}:{m.cap}")
}
'''
    check_parity_all(compiler, work, "r3_group_d_hashmap_cow_opt_magic", src_d)

    # Group E: 3-variable boolean ch/maj simplification + cyclic wrapping_add + fixed-array GPR pinning.
    src_e = r'''
use std.io (println)
use std.rt (rotr, to_u32, wrapping_add)

@inline(never)
fn compress_like(ref blk: [U32; 16], init_a: U32) -> U32 {
  var w: [U32; 64] = [0u32; 64]
  for i in 0usize..16usize { w[i] = blk[i] }
  for i in 16usize..64usize {
    let s0 = rotr(w[i - 15usize], 7u32) ^ rotr(w[i - 15usize], 18u32) ^ (w[i - 15usize] >> 3u32)
    let s1 = rotr(w[i - 2usize], 17u32) ^ rotr(w[i - 2usize], 19u32) ^ (w[i - 2usize] >> 10u32)
    w[i] = wrapping_add(wrapping_add(w[i - 16usize], s0), wrapping_add(w[i - 7usize], s1))
  }
  var a = init_a
  var b = 0xbb67ae85u32
  var c = 0x3c6ef372u32
  var d = 0xa54ff53au32
  var e = 0x510e527fu32
  var f = 0x9b05688cu32
  var g = 0x1f83d9abu32
  var h = 0x5be0cd19u32
  for i in 0usize..64usize {
    let s1 = rotr(e, 6u32) ^ rotr(e, 11u32) ^ rotr(e, 25u32)
    let ch = (e & f) ^ ((e ^ 0xffffffffu32) & g)
    let t1 = wrapping_add(wrapping_add(h, s1), wrapping_add(ch, w[i]))
    let s0 = rotr(a, 2u32) ^ rotr(a, 13u32) ^ rotr(a, 22u32)
    let maj = (a & b) ^ (a & c) ^ (b & c)
    let t2 = wrapping_add(s0, maj)
    h = g; g = f; f = e; e = wrapping_add(d, t1)
    d = c; c = b; b = a; a = wrapping_add(t1, t2)
  }
  a ^ b ^ c ^ d ^ e ^ f ^ g ^ h
}

fn main() io {
  var b1: [U32; 16] = [0u32; 16]
  var b2: [U32; 16] = [0xffffffffu32; 16]
  var b3: [U32; 16] = [0u32; 16]
  for i in 0usize..16usize {
    b1[i] = to_u32(i * 0x11111111usize)
    b3[i] = if (i & 1usize) == 0usize { 0x55555555u32 } else { 0xaaaaaaaau32 }
  }
  println("{compress_like(b1, 0x6a09e667u32)}:{compress_like(b2, 0u32)}:{compress_like(b3, 0xffffffffu32)}")
}
'''
    check_parity_all(compiler, work, "r3_group_e_sha_bool_cyclic", src_e)
    print("  [PASS] test_r3_speed_polish_regressions")


def test_r3_verifier_adversarial_regressions(compiler: str, work: Path) -> None:
    """Adversarial regressions for all 10 Round-3 verifier soundness findings (#593):
    #1 NK_EX_RANGE const-array scan; #2 signed I64 >> k & inout limit invalidation;
    #3 if-chain switch ref/inout param; #4 if-chain switch live R10/R11;
    #5 heap sift-up/down live XMM15; #6 sift-down loop-variant & ref/inout threshold;
    #7 let_two_eq_if temp drop preserving RAX; #8 pf_live_reg early-return & merge;
    #9 cg_if_then_pf_no_ovf RHS mutation overflow trap; #10 fp_vec_bind_scalar_param XMM0/1."""

    # #1: opt_scan_const_arr_calls_cold must walk NK_EX_RANGE (lo/hi/step) and not cross-fold.
    src_1 = r'''
use std.io (println)
use std.rt (f64_to_int)

struct Sphere { r: F64 }

@inline(always)
fn sum_radii(ref ss: [Sphere; 2]) -> F64 {
  ss[0usize].r + ss[1usize].r
}

fn main() io {
  let s1: [Sphere; 2] = [Sphere(r: 2.0), Sphere(r: 3.0)]
  let s2: [Sphere; 2] = [Sphere(r: 4.0), Sphere(r: 6.0)]
  let a = f64_to_int(sum_radii(s1))
  var cnt = 0
  for _ in 0..f64_to_int(sum_radii(s2)) {
    cnt += 1
  }
  println("{a}:{cnt}")
}
'''
    check_parity_all(compiler, work, "r3_v1_range_const_arr", src_1, expected="5:10")

    # #2a: emit_rax_chain_expr_cold signed I64 arithmetic shift right (SAR, not SHR).
    src_2a = r'''
use std.io (println)
use std.rt (wrapping_add, wrapping_mul)

@inline(always)
fn mix_i64(x: Int) -> Int {
  var z = wrapping_add(x, 1)
  z = z ^ (z >> 30)
  z = wrapping_mul(z, 3)
  z ^ (z >> 31)
}

@inline(always)
fn mix_i64_inout(inout x: Int) -> Int {
  x = wrapping_add(x, -100)
  var z = x
  z = z ^ (z >> 5)
  z
}

fn main() io {
  let a = mix_i64(-100)
  let b = mix_i64(0)
  let c = mix_i64(100)
  var v = -50
  let d = mix_i64_inout(inout v)
  println("{a}:{b}:{c}:{v}:{d}")
}
'''
    check_parity_all(compiler, work, "r3_v2a_rax_chain_sar", src_2a)

    # #2b: try_gen_inl_rax_chain_cold PMODE_INOUT must invalidate cg.limits so OOB still traps!
    src_2b = r'''
use std.io (println)
use std.rt (wrapping_add)

@inline(always)
fn jump_idx(inout idx: USize) -> USize {
  idx = wrapping_add(idx, 100usize)
  var z = idx
  z = z ^ (z >> 1usize)
  z
}

@inline(never)
fn probe(ref arr: List[U64], start: USize) -> U64 {
  var idx = start
  if idx < 4usize {
    let _ = jump_idx(inout idx)
    return arr[idx]
  }
  0u64
}

fn main() io {
  let arr = List.filled(8usize, 42u64)
  println("{probe(arr, 1usize)}")
}
'''
    for fl in (["--no-opt"], ["--release"], ["--release", "--strip"]):
        build_and_run(compiler, work, "r3_v2b_rax_inout_oob", src_2b, fl, expect_rc=101)

    # #3: try_gen_if_chain_switch_cold must reject/deref ref/inout params.
    src_3 = r'''
use std.io (println)

@inline(never)
fn dispatch_ref(ref x: Int) -> Int {
  var out = -1
  if x == 10 { out = 100 }
  else if x == 20 { out = 200 }
  else if x == 30 { out = 300 }
  else if x == 40 { out = 400 }
  else if x == 50 { out = 500 }
  out
}

@inline(never)
fn dispatch_inout(inout x: U8) -> Int {
  var out = -1
  if x == 1u8 { out = 11 }
  else if x == 2u8 { out = 22 }
  else if x == 3u8 { out = 33 }
  else if x == 4u8 { out = 44 }
  else if x == 5u8 { out = 55 }
  x += 1u8
  out
}

fn main() io {
  let a = 30
  var b: U8 = 3u8
  let r1 = dispatch_ref(a)
  let r2 = dispatch_inout(inout b)
  println("{r1}:{r2}:{b}")
}
'''
    check_parity_all(compiler, work, "r3_v3_switch_ref_inout", src_3, expected="300:33:4")

    # #4: try_gen_if_chain_switch_cold must not clobber live R10/R11 (leaf 11-GPR + Option match R11).
    src_4 = r'''
use std.io (println)

@inline(never)
fn leaf_live_r10_r11(tag: Int, base: U64) -> U64 {
  var v0 = base + 1u64
  var v1 = base + 2u64
  var v2 = base + 3u64
  var v3 = base + 4u64
  var v4 = base + 5u64
  var v5 = base + 6u64
  var v6 = base + 7u64
  var v7 = base + 8u64
  var v8 = base + 9u64
  var v9 = base + 10u64
  var add: U64 = 0u64
  if tag == 1 { add = 101u64 }
  else if tag == 2 { add = 202u64 }
  else if tag == 3 { add = 303u64 }
  else if tag == 4 { add = 404u64 }
  else if tag == 5 { add = 505u64 }
  v0 + v1 + v2 + v3 + v4 + v5 + v6 + v7 + v8 + v9 + add
}

@inline(always)
fn get_opt(k: U64) -> Option[U64] {
  if k > 0u64 { Option.some(k * 1000u64 + 7u64) } else { Option.none }
}

@inline(never)
fn opt_r11_switch(k: U64, tag: Int) -> U64 {
  let got = get_opt(k)
  var res: U64 = 0u64
  match got {
    .some(v) {
      var bonus: U64 = 0u64
      if tag == 0 { bonus = 10u64 }
      else if tag == 1 { bonus = 20u64 }
      else if tag == 2 { bonus = 30u64 }
      else if tag == 3 { bonus = 40u64 }
      else if tag == 4 { bonus = 50u64 }
      res = v + bonus
    }
    .none { res = 999u64 }
  }
  res
}

fn main() io {
  var s1: U64 = 0u64
  var s2: U64 = 0u64
  for t in 0..7 {
    s1 += leaf_live_r10_r11(t, 100u64)
    s2 += opt_r11_switch(3u64, t)
  }
  println("{s1}:{s2}")
}
'''
    check_parity_all(compiler, work, "r3_v4_switch_live_r10_r11", src_4)

    # #5: heap sift-up & sift-down must not clobber live XMM15.
    src_5 = r'''
use std.io (println)
use std.rt (f64_bits, to_f64)

struct Item { key: U64, val: U64 }

@inline(never)
fn sift_with_8_live_f64(seed: F64) -> U64 {
  let f0 = seed + 1.25
  let f1 = seed + 2.5
  let f2 = seed + 3.75
  let f3 = seed + 5.0
  let f4 = seed + 6.25
  let f5 = seed + 7.5
  let f6 = seed + 8.75
  let f7 = seed + 10.0
  var h: List[Item] = []
  var k: U64 = 20u64
  while k > 0u64 {
    let it = Item(key: k * 7u64, val: k)
    var i = h.len()
    h.push(it)
    while i > 0usize {
      let p = (i - 1usize) >> 1usize
      if h[p].key <= it.key { break }
      h[i] = h[p]
      i = p
    }
    h[i] = it
    k -= 1u64
  }
  var pop_sum: U64 = 0u64
  while h.len() > 0usize {
    pop_sum += h[0usize].key
    let n = h.len() - 1usize
    let last = h[n]
    let _ = h.pop()
    if n > 0usize {
      var i: USize = 0usize
      loop {
        let l = (i << 1usize) + 1usize
        if l >= n { break }
        let r = l + 1usize
        let c = if r < n && h[r].key < h[l].key { r } else { l }
        if last.key <= h[c].key { break }
        h[i] = h[c]
        i = c
      }
      h[i] = last
    }
  }
  let fsum = f0 + f1 * 2.0 + f2 * 3.0 + f3 * 4.0 + f4 * 5.0 + f5 * 6.0 + f6 * 7.0 + f7 * 8.0 + to_f64(pop_sum)
  f64_bits(fsum)
}

fn main() io {
  println("{sift_with_8_live_f64(0.5)}")
}
'''
    check_parity_all(compiler, work, "r3_v5_heap_live_xmm15", src_5)

    # #6: heap sift-down loop-variant comparison (`c`) & ref/inout scalar threshold.
    src_6 = r'''
use std.io (println)

struct Item { key: U64, val: U64 }
struct ItemSz { key: USize, val: USize }

@inline(never)
fn sift_down_variant_c() -> USize {
  var h: List[ItemSz] = [
    ItemSz(key: 99usize, val: 0usize),
    ItemSz(key: 2usize, val: 1usize),
    ItemSz(key: 5usize, val: 2usize),
    ItemSz(key: 1usize, val: 3usize),
    ItemSz(key: 4usize, val: 4usize),
    ItemSz(key: 10usize, val: 5usize)
  ]
  let n = h.len()
  var i: USize = 0usize
  loop {
    let l = (i << 1usize) + 1usize
    if l >= n { break }
    let r = l + 1usize
    let c = if r < n && h[r].key < h[l].key { r } else { l }
    if c >= h[c].key { break }
    h[i] = h[c]
    i = c
  }
  h[i] = ItemSz(key: 77usize, val: 9usize)
  h[0usize].key + h[1usize].key * 10usize + h[3usize].key * 100usize
}

@inline(never)
fn sift_up_ref(ref threshold: U64) -> U64 {
  var h: List[Item] = [
    Item(key: 10u64, val: 1u64),
    Item(key: 30u64, val: 2u64),
    Item(key: 40u64, val: 3u64),
    Item(key: 50u64, val: 4u64)
  ]
  var i: USize = 3usize
  while i > 0usize {
    let p = (i - 1usize) >> 1usize
    if h[p].key <= threshold { break }
    h[i] = h[p]
    i = p
  }
  h[i] = Item(key: threshold, val: 9u64)
  h[0usize].key + h[1usize].key * 10u64 + h[3usize].key * 100u64
}

@inline(never)
fn sift_down_ref(ref last_k: U64) -> U64 {
  var h: List[Item] = [
    Item(key: 99u64, val: 1u64),
    Item(key: 10u64, val: 2u64),
    Item(key: 20u64, val: 3u64),
    Item(key: 30u64, val: 4u64)
  ]
  let n = h.len()
  var i: USize = 0usize
  loop {
    let l = (i << 1usize) + 1usize
    if l >= n { break }
    let r = l + 1usize
    let c = if r < n && h[r].key < h[l].key { r } else { l }
    if last_k <= h[c].key { break }
    h[i] = h[c]
    i = c
  }
  h[i] = Item(key: last_k, val: 8u64)
  h[0usize].key + h[1usize].key * 10u64 + h[3usize].key * 100u64
}

fn main() io {
  let t1: U64 = 15u64
  let t2: U64 = 25u64
  println("{sift_down_variant_c()}:{sift_up_ref(t1)}:{sift_down_ref(t2)}")
}
'''
    check_parity_all(compiler, work, "r3_v6_heap_variant_ref", src_6)

    # #7: try_gen_let_two_eq_if_cold must preserve RAX across temp drops.
    src_7 = r'''
use std.io (println)

@inline(never)
fn peek_code(ref xs: List[U64], code: U64) -> U64 {
  if xs.len() == 0usize { return 99u64 }
  code
}

@inline(never)
fn dispatch_drop(code: U64, flag: Bool) -> U64 {
  let st = peek_code(List.filled(4usize, 7u64), code)
  if st == 0u64 { return 100u64 }
  if st == 1u64 && flag { return 200u64 }
  300u64
}

fn main() io {
  let a = dispatch_drop(0u64, true)
  let b = dispatch_drop(1u64, true)
  let c = dispatch_drop(1u64, false)
  let d = dispatch_drop(2u64, true)
  println("{a}:{b}:{c}:{d}")
}
'''
    check_parity_all(compiler, work, "r3_v7_let_two_eq_drop_rax", src_7, expected="100:200:300:300")
    build_and_run(compiler, work, "r3_v7_leaks", src_7, ["--release", "--check-leaks"])

    # #8: pf_live_reg must not leak across early-return ret_lbl OR conditional if-merge.
    src_8 = r'''
use std.io (println)

struct Parser { pos: USize }

@inline(always)
fn skip_ws(inout p: Parser, ref buf: Bytes) -> Unit {
  let n = buf.len()
  while p.pos < n {
    let b = buf[p.pos]
    if b == 32u8 || b == 9u8 || b == 10u8 || b == 13u8 {
      p.pos += 1usize
    } else {
      break
    }
  }
}

@inline(always)
fn maybe_scan(inout p: Parser, ref buf: Bytes, do_it: Bool) -> Unit {
  if !do_it { return }
  let n = buf.len()
  while p.pos < n && buf[p.pos] == 32u8 {
    p.pos += 1usize
  }
}

@inline(never)
fn run_early(ref buf: Bytes, do_it: Bool) -> USize {
  var p = Parser(pos: 1usize)
  maybe_scan(inout p, buf, do_it)
  skip_ws(inout p, buf)
  p.pos
}

@inline(never)
fn run_merge(ref buf: Bytes, bump: Bool) -> USize {
  var p = Parser(pos: 0usize)
  if bump {
    p.pos += 1usize
  }
  skip_ws(inout p, buf)
  p.pos
}

fn main() io {
  let buf: Bytes = [32u8, 32u8, 32u8, 32u8, 32u8, 120u8]
  let a = run_early(buf, false)
  let b = run_early(buf, true)
  let c = run_merge(buf, false)
  let d = run_merge(buf, true)
  println("{a}:{b}:{c}:{d}")
}
'''
    check_parity_all(compiler, work, "r3_v8_pf_live_early_ret", src_8, expected="5:5:5:5")

    # #9: cg_if_then_pf_no_ovf_cold must not elide overflow trap when RHS of && mutates base!
    src_9 = r'''
use std.io (println)

struct Parser { pos: USize }

@inline(never)
fn set_max(inout p: Parser) -> Bool {
  p.pos = 18446744073709551615usize
  true
}

@inline(never)
fn check_ovf(inout p: Parser) -> Unit {
  if p.pos < 10usize && set_max(inout p) {
    p.pos += 1usize
  }
}

fn main() io {
  var p = Parser(pos: 0usize)
  check_ovf(inout p)
  println("{p.pos}")
}
'''
    for fl in (["--no-opt"], ["--release"], ["--release", "--strip"]):
        build_and_run(compiler, work, "r3_v9_pf_no_ovf_rhs_mut", src_9, fl, expect_rc=101)

    # #10: fp_vec_bind_scalar_param_cold must not clobber live XMM0/XMM1 in nested binary ops.
    src_10 = r'''
use std.io (println)
use std.rt (f64_bits)

struct Vec3 { x: F64, y: F64, z: F64 }

@inline(always)
fn scaled_dot(a: Vec3, b: Vec3, s: F64) -> F64 {
  (a.x * b.x + a.y * b.y + a.z * b.z) * s
}

@inline(always)
fn make_v(a: Vec3, b: Vec3) -> Vec3 {
  Vec3(
    x: (a.x + b.x) + scaled_dot(a, b, a.y + b.y),
    y: (a.y * 2.0) + ((a.z + b.z) + scaled_dot(b, a, a.x - b.x)),
    z: (a.z - b.z) * scaled_dot(a, b, a.z + b.z)
  )
}

@inline(never)
fn eval_v(a: Vec3, b: Vec3) -> Vec3 {
  let r = make_v(a, b)
  r
}

fn main() io {
  let r = eval_v(Vec3(x: 1.5, y: 2.25, z: -3.5), Vec3(x: 0.75, y: -1.5, z: 2.0))
  println("{f64_bits(r.x)}:{f64_bits(r.y)}:{f64_bits(r.z)}")
}
'''
    check_parity_all(compiler, work, "r3_v10_fp_vec_live_xmm01", src_10)
    print("  [PASS] test_r3_verifier_adversarial_regressions")


def check_parity_cold_if(
    compiler: str,
    work: Path,
    name: str,
    src: str,
    expected: str | None = None,
    check_leaks: bool = False,
    check_win64: bool = False,
) -> None:
    """Verify exact parity across --no-opt, --release, --release --no-simd,
    --release --strip (all with --verify-codegen), optional --check-leaks,
    and optional --target windows-x64 build."""
    out_noopt, _, _ = build_and_run(compiler, work, name, src, ["--no-opt"])
    variants = [
        ["--release", "--verify-codegen"],
        ["--release", "--no-simd", "--verify-codegen"],
        ["--release", "--strip", "--verify-codegen"],
    ]
    if check_leaks:
        variants.append(["--release", "--check-leaks"])
        variants.append(["--release", "--no-simd", "--check-leaks"])
    for fl in variants:
        out, _, _ = build_and_run(compiler, work, name, src, fl)
        assert out == out_noopt, (
            f"{name} {fl} mismatch:\nno-opt: {out_noopt!r}\ngot:    {out!r}"
        )
    if expected is not None:
        assert out_noopt.strip() == expected, (
            f"{name} got {out_noopt.strip()!r}, expected {expected!r}"
        )
    if check_win64:
        sf = work / f"{name}.swt"
        exe_w = work / f"{name}_win64.exe"
        b = subprocess.run(
            [compiler, "build", str(sf), "--no-cache", "--human",
             "--release", "--target", "windows-x64", "-o", str(exe_w)],
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert b.returncode == 0, (
            f"build {name} (windows-x64) failed:\nSTDOUT:\n{b.stdout}\nSTDERR:\n{b.stderr}"
        )


def test_r3_cold_if_unroll_regressions(compiler: str, work: Path) -> None:
    """P0 hotfix regressions for try_gen_while_const_unroll_cold:
    - Deferred cold_if_body[ci] must read its own iteration's pinned stack slots
      (let, var, alias_ref, else-binding) under --release, --release --no-simd,
      and --target windows-x64 at both inline_depth == 0 and inline_depth == 1.
    - unrolled_sym depth tracking must match cg.unroll_depth (including local
      fixed arrays inside inlined functions).
    - cg_block_try_reclaim_pins must not reclaim slots live across unrolled
      cold_if bodies.
    - Drop temporaries/locals, break/return, nested if, multi-local/multi-cold-if,
      const_arr/const_elem/const_struct, and checked_index invalidation across
      cold_if must all remain 100% sound.
    """
    # 1. Exact P0 repro (/tmp/r3-prof/repro_cold_if_bug5.swt): inlined while with
    #    stack struct `let p = Big(...)` read inside deferred `if x > 0.0`.
    src_repro5 = r'''
use std.io (println)

struct Item { x: F64, y: F64 }
struct Big { a: F64, b: F64, c: F64, d: F64, e: F64 }

fn work(ref arr: [Item; 4]) -> F64 {
  var total: F64 = 0.0
  var i: USize = 0usize
  while i < 4usize {
    let x = arr[i].x
    let p = Big(a: x + 1.0, b: x + 2.0, c: x + 3.0, d: x + 4.0, e: x + 5.0)
    if x > 0.0 {
      let s0 = p.a + p.b
      let s1 = p.c + p.d
      total += s0 + s1 + p.e
    }
    i += 1usize
  }
  total
}

@inline(never)
fn outer(ref arr: [Item; 4]) -> F64 {
  var acc: F64 = 0.0
  var b: Int = 0
  while b < 2 {
    acc += work(arr)
    b += 1
  }
  acc
}

fn main() io {
  let a: [Item; 4] = [
    Item(x: 10.0, y: 1.0),
    Item(x: -1.0, y: 2.0),
    Item(x: -2.0, y: 3.0),
    Item(x: -3.0, y: 4.0)
  ]
  println("total={outer(a)}")
}
'''
    check_parity_cold_if(
        compiler, work, "r3_cold_if_repro5", src_repro5,
        expected="total=130.000000", check_leaks=True, check_win64=True,
    )

    # 2. Multi-iteration stack-struct (let + var + alias_ref) + spilled scalars +
    #    two cold_ifs (non-tail + tail) + nested if + inner stack struct inside
    #    cold_if + break/return, tested at BOTH inline_depth == 0 AND inline_depth == 1
    #    (plus multiple inline call sites and standalone call!).
    src_multi = r'''
use std.io (println)
use std.math (sqrt)
use std.rt (f64_bits, to_f64)

struct Entry { a: F64, b: F64, c: F64, d: F64 }
struct Big5 { f0: F64, f1: F64, f2: F64, f3: F64, f4: F64 }

@inline(always)
fn make_big(e: Entry, k: F64) -> Big5 {
  Big5(f0: e.a + k, f1: e.b * 2.0, f2: e.c - k, f3: e.d + e.a, f4: e.b + e.c)
}

fn scan_inlined(ref xs: [Entry; 6], mode: Int) -> F64 {
  var acc: F64 = 0.0
  var best: F64 = 1.0e9
  var i: USize = 0usize
  while i < 6usize {
    let sp = xs[i]
    let p = make_big(sp, to_f64(i) + 1.0)
    var q = Big5(f0: sp.d, f1: sp.c, f2: sp.b, f3: sp.a, f4: sp.a + sp.d)
    let disc = p.f0 * p.f0 - sp.b
    if disc > 0.0 {
      let s = sqrt(disc)
      var t = p.f1 + s
      let inner = Big5(f0: t, f1: q.f0 + p.f2, f2: q.f1 + p.f3, f3: q.f2 + p.f4, f4: sp.c * 3.0)
      if mode == 1 && inner.f0 > 5.0 {
        return acc + inner.f1 + inner.f2 + inner.f3 + inner.f4
      }
      if inner.f0 < best {
        best = inner.f0
        q.f0 = inner.f1 + inner.f2
        acc += q.f0 + inner.f3 + inner.f4
      }
    }
    if sp.c > 0.0 {
      let u0 = p.f3 + q.f3
      let u1 = p.f4 + q.f4
      acc += u0 + u1 + sp.d
      if mode == 2 && i == 2usize {
        break
      }
    }
    i += 1usize
  }
  acc + best
}

@inline(never)
fn scan_standalone(ref xs: [Entry; 6], mode: Int) -> F64 {
  var acc: F64 = 0.0
  var best: F64 = 1.0e9
  var i: USize = 0usize
  while i < 6usize {
    let sp = xs[i]
    let p = make_big(sp, to_f64(i) + 1.0)
    var q = Big5(f0: sp.d, f1: sp.c, f2: sp.b, f3: sp.a, f4: sp.a + sp.d)
    let disc = p.f0 * p.f0 - sp.b
    if disc > 0.0 {
      let s = sqrt(disc)
      var t = p.f1 + s
      let inner = Big5(f0: t, f1: q.f0 + p.f2, f2: q.f1 + p.f3, f3: q.f2 + p.f4, f4: sp.c * 3.0)
      if mode == 1 && inner.f0 > 5.0 {
        return acc + inner.f1 + inner.f2 + inner.f3 + inner.f4
      }
      if inner.f0 < best {
        best = inner.f0
        q.f0 = inner.f1 + inner.f2
        acc += q.f0 + inner.f3 + inner.f4
      }
    }
    if sp.c > 0.0 {
      let u0 = p.f3 + q.f3
      let u1 = p.f4 + q.f4
      acc += u0 + u1 + sp.d
      if mode == 2 && i == 2usize {
        break
      }
    }
    i += 1usize
  }
  acc + best
}

@inline(never)
fn call_both_sites(ref xs: [Entry; 6]) -> F64 {
  let r0 = scan_inlined(xs, 0)
  let r1 = scan_inlined(xs, 1)
  let r2 = scan_inlined(xs, 2)
  let r3 = scan_standalone(xs, 0)
  let r4 = scan_standalone(xs, 1)
  let r5 = scan_standalone(xs, 2)
  r0 + r1 + r2 + r3 + r4 + r5
}

fn main() io {
  let xs: [Entry; 6] = [
    Entry(a: 3.0, b: 1.5, c: 2.0, d: 0.5),
    Entry(a: -0.2, b: 9.0, c: -1.0, d: 1.25),
    Entry(a: 2.5, b: 0.25, c: 4.0, d: -2.0),
    Entry(a: 0.1, b: 50.0, c: 0.5, d: 3.0),
    Entry(a: 4.0, b: 2.0, c: -3.0, d: 1.5),
    Entry(a: -1.0, b: 100.0, c: -5.0, d: 0.75)
  ]
  let direct = scan_inlined(xs, 0)
  let comb = call_both_sites(xs)
  println("{f64_bits(direct)}:{f64_bits(comb)}")
}
'''
    check_parity_cold_if(
        compiler, work, "r3_cold_if_multi_struct_break_ret", src_multi,
        check_leaks=True, check_win64=True,
    )

    # 3. Local fixed array inside an inlined function (`cg.inline_depth == 1`
    #    with unrolled_sym, both with and without cold_if, and with `let x = opt else`).
    src_local_arr = r'''
use std.io (println)
use std.rt (f64_bits)

struct Pair { x: F64, y: F64 }
struct Big4 { a: F64, b: F64, c: F64, d: F64 }

@inline(always)
fn maybe_pair(v: F64) -> Option[Pair] {
  if v > -100.0 { Option.some(Pair(x: v, y: v * 0.5)) } else { Option.none }
}

fn local_work(base: F64) -> F64 {
  let arr: [Pair; 4] = [
    Pair(x: base + 1.0, y: 1.0),
    Pair(x: -2.0, y: 2.0),
    Pair(x: base + 3.0, y: 3.0),
    Pair(x: -4.0, y: 4.0)
  ]
  var total: F64 = 0.0
  var i: USize = 0usize
  while i < 4usize {
    let x = arr[i].x
    let y = arr[i].y
    let opt_p = maybe_pair(x) else { break }
    let b = Big4(a: opt_p.x + y, b: opt_p.y + 1.0, c: x * 2.0, d: y * 3.0)
    if x > 0.0 {
      let s0 = b.a + b.b
      let s1 = b.c + b.d
      total += s0 + s1 + arr[i].y
    }
    i += 1usize
  }
  total
}

@inline(never)
fn outer_local(base: F64) -> F64 {
  var s: F64 = 0.0
  var k: Int = 0
  while k < 3 {
    s += local_work(base + 1.0)
    k += 1
  }
  s
}

fn main() io {
  println("{f64_bits(outer_local(10.0))}")
}
'''
    check_parity_cold_if(
        compiler, work, "r3_cold_if_inline_local_arr_else", src_local_arr,
        check_leaks=True, check_win64=True,
    )

    # 4. Drop temporaries and Drop locals with cold_if (verifies zero leaks under
    #    --check-leaks and exact drop count & order across normal/break/return).
    src_drop = r'''
use std.io (println)

struct Item { x: F64, w: Int }
struct Big { a: F64, b: F64, c: F64, d: F64, e: F64 }

struct Token {
  id: Int
  box_v: Box[Int]
}

var G_DROPS: Int = 0

impl Drop for Token {
  fn drop(inout self) {
    G_DROPS += self.id
  }
}

@inline(never)
fn make_tok(id: Int) -> Token {
  Token(id: id, box_v: Box.new(id * 10))
}

@inline(never)
fn consume_tok(t: Token) -> Int {
  t.id + t.box_v.get()
}

fn run_with_drop_locals(ref arr: [Item; 4], stop_at: Int) -> Int {
  var sum: Int = 0
  var i: USize = 0usize
  while i < 4usize {
    let x = arr[i].x
    let p = Big(a: x + 1.0, b: x + 2.0, c: x + 3.0, d: x + 4.0, e: x + 5.0)
    let outer_tok = make_tok(arr[i].w)
    if x > 0.0 {
      let inner_tok = make_tok(arr[i].w + 1)
      let bonus = if p.a + p.b + p.c + p.d + p.e > 0.0 { 7 } else { 0 }
      sum += inner_tok.box_v.get() + outer_tok.box_v.get() + bonus
      if arr[i].w == stop_at {
        return sum
      }
    }
    sum += outer_tok.id
    i += 1usize
  }
  sum
}

fn run_with_drop_temps(ref arr: [Item; 4]) -> Int {
  var sum: Int = 0
  var i: USize = 0usize
  while i < 4usize {
    let x = arr[i].x
    let p = Big(a: x + 1.0, b: x + 2.0, c: x + 3.0, d: x + 4.0, e: x + 5.0)
    if x > 0.0 {
      let s0 = p.a + p.b
      let s1 = p.c + p.d + p.e
      let k = if s0 + s1 > 10.0 { consume_tok(make_tok(arr[i].w)) } else { 1 }
      sum += k
    }
    i += 1usize
  }
  sum
}

@inline(never)
fn driver(ref arr: [Item; 4]) -> Int {
  let a = run_with_drop_locals(arr, -1)
  let b = run_with_drop_locals(arr, 3)
  let c = run_with_drop_temps(arr)
  a + b + c
}

fn main() io {
  let arr: [Item; 4] = [
    Item(x: 5.0, w: 1),
    Item(x: -1.0, w: 2),
    Item(x: 8.0, w: 3),
    Item(x: -2.0, w: 4)
  ]
  println("{driver(arr)}:{G_DROPS}")
}
'''
    check_parity_cold_if(
        compiler, work, "r3_cold_if_drop_and_leaks", src_drop,
        check_leaks=True,
    )

    # 5. Const-array (`const_arr` + `const_elem` + `const_struct`) inside unrolled
    #    cold_if: every iteration 0..5 must observe its own element's constant fields
    #    (not iter 5's fields), including nested struct constructors inside cold_if.
    src_const_arr = r'''
use std.io (println)
use std.rt (f64_bits)

struct Vec2 { x: F64, y: F64 }
struct Sphere2 { c: Vec2, r: F64, w: F64 }

@inline(never)
fn eval_const_spheres(ref ss: [Sphere2; 6], bias: F64) -> F64 {
  var acc: F64 = 0.0
  var i: USize = 0usize
  while i < 6usize {
    let sp = ss[i]
    let v = Vec2(x: sp.c.x + bias, y: sp.c.y - bias)
    let disc = v.x * v.x + sp.r - 1.0
    if disc > 0.0 {
      let inv_r = 1.0 / sp.r
      let tmp = Vec2(x: sp.c.x * inv_r, y: sp.c.y * inv_r)
      acc += (tmp.x + tmp.y + v.x + v.y) * sp.w
    }
    i += 1usize
  }
  acc
}

fn main() io {
  let ss: [Sphere2; 6] = [
    Sphere2(c: Vec2(x: 1.5, y: 0.5), r: 2.0, w: 1.0),
    Sphere2(c: Vec2(x: -2.0, y: 1.0), r: 0.5, w: 2.0),
    Sphere2(c: Vec2(x: 0.25, y: -1.5), r: 0.25, w: 3.0),
    Sphere2(c: Vec2(x: 3.0, y: 2.0), r: 4.0, w: 4.0),
    Sphere2(c: Vec2(x: -0.5, y: -0.5), r: 0.5, w: 5.0),
    Sphere2(c: Vec2(x: 2.5, y: -3.0), r: 1.25, w: 6.0)
  ]
  let a = eval_const_spheres(ss, 0.25)
  let b = eval_const_spheres(ss, -0.75)
  println("{f64_bits(a)}:{f64_bits(b)}")
}
'''
    check_parity_cold_if(
        compiler, work, "r3_cold_if_const_arr_elem_struct", src_const_arr,
        check_leaks=True, check_win64=True,
    )

    # 6. Checked-index invalidation across deferred cold_if: mutating `idx` OOB
    #    inside cold_if MUST still trap (rc=101) on subsequent `vals[idx]` access!
    src_oob = r'''
use std.io (println)

struct Gate { x: F64, pad: F64 }

@inline(never)
fn test_oob(ref gates: [Gate; 4], ref vals: List[Int]) -> Int {
  var idx: USize = 0usize
  var acc: Int = vals[idx]
  var i: USize = 0usize
  while i < 4usize {
    let x = gates[i].x
    acc += vals[idx]
    if x > 0.0 {
      let a = x + 1.0
      let b = a + 2.0
      let c = b + 3.0
      if c > 0.0 {
        idx = 99usize
      }
    }
    i += 1usize
  }
  acc
}

fn main() io {
  let gates: [Gate; 4] = [
    Gate(x: 1.0, pad: 0.0),
    Gate(x: -1.0, pad: 0.0),
    Gate(x: -1.0, pad: 0.0),
    Gate(x: -1.0, pad: 0.0)
  ]
  let vals: List[Int] = [10, 20, 30, 40]
  println("{test_oob(gates, vals)}")
}
'''
    for fl in (["--no-opt"], ["--release"], ["--release", "--no-simd"], ["--release", "--strip"]):
        build_and_run(compiler, work, "r3_cold_if_oob_invalidation", src_oob, fl, expect_rc=101)

    print("  [PASS] test_r3_cold_if_unroll_regressions")


def test_r4_codegen_scalar_and_compact_regressions(compiler: str, work: Path) -> None:
    """Round-4 Track T4 scalar codegen, binary size (#3/#4), and XMM7-safety regressions:
      1. (4a/4b) Branchless cmov + prefetcht0 heap sift-down & 16B RBP scalar struct copy.
      2. (4c) Dead-SROA in-place self-square vdot(oc,oc) (dead + live-after negative), 0 FMA.
      3. (4d) Pure-scalar SHA-256 primitives: 4x bswap (BE/LE + OOB/ovf traps), struct fixed-arr
         const-idx load + in-place wrapping_add RMW, 2x u32 recurrence with lag-2 carry + odd/lag-1
         fallbacks, BMI2 rorx vs --no-simd parity, 0 SHA-NI.
      4. (4e) Digit-sub CSE (positive + negated underflow trap!), compound-bound hash-store loop
         (positive + CoW alias + OOB/overflow traps!), overlapping short-copy, (idx+1)&mask,
         dead inst.op store elision.
      5. (#608 #3/#4 + XMM7) Immortal .rodata b"..." CoW clone on mutation & drop (--check-leaks),
         compact fmt_decimal_wide (I64.MIN..U64.MAX), and XMM7-safe neg/abs with 14 live F64s."""

    # 1. (4a/4b) Branchless cmov + prefetcht0 heap sift-down & 16B RBP scalar copy
    src_heap = r'''module t_r4_heap
use std.io (println)
use std.rt (wrapping_add, wrapping_mul, to_u32)

struct HeapEntry {
  dist: U64
  node: U32
}

@inline(never)
fn store_entry_scalar(inout h: List[HeapEntry], idx: USize, d: U64, u: U32) -> Unit {
  let e = HeapEntry(dist: d, node: u)
  h[idx] = e
}

@inline(never)
fn run_heap_sift(count: U32) -> U64 {
  var h: List[HeapEntry] = List.filled(256usize, HeapEntry(dist: 0u64, node: 0u32))
  var hlen: USize = 0usize
  var k: U32 = 0u32
  while k < count {
    let d = ((k * 37u32 + 13u32) & 31u32) as U64
    let item = HeapEntry(dist: d, node: k)
    var i = hlen
    hlen += 1usize
    while i > 0usize {
      let p = (i - 1usize) >> 1usize
      if h[p].dist <= item.dist { break }
      h[i] = h[p]
      i = p
    }
    h[i] = item
    k += 1u32
  }
  var prev: U64 = 0u64
  var acc: U64 = 0u64
  while hlen > 0usize {
    let top = h[0usize]
    hlen -= 1usize
    let n = hlen
    if n > 0usize {
      let last = h[n]
      var i: USize = 0usize
      loop {
        let l = (i << 1usize) + 1usize
        if l >= n { break }
        let r = l + 1usize
        let c = if r < n && h[r].dist < h[l].dist { r } else { l }
        if last.dist <= h[c].dist { break }
        h[i] = h[c]
        i = c
      }
      h[i] = last
    }
    assert top.dist >= prev
    prev = top.dist
    acc = wrapping_add(wrapping_mul(acc, 131u64), top.dist ^ (top.node as U64))
  }
  acc
}

fn main() io -> Unit {
  let a1 = run_heap_sift(127u32)
  let a2 = run_heap_sift(1u32)
  let a3 = run_heap_sift(2u32)
  var hs: List[HeapEntry] = List.filled(4usize, HeapEntry(dist: 0u64, node: 0u32))
  store_entry_scalar(inout hs, 0usize, 42u64, 1u32)
  store_entry_scalar(inout hs, 1usize, 9u64, 2u32)
  println("{a1}:{a2}:{a3}:{hs[0usize].dist}:{hs[1usize].dist}")
}
'''
    exe_heap, _ = check_parity_all(compiler, work, "r4_heap_cmov", src_heap)
    asm_pop = objdump_fn(exe_heap, "run_heap_sift")
    assert "cmov" in asm_pop, f"run_heap_sift missing branchless cmov:\n{asm_pop}"
    assert "prefetcht0" in asm_pop, f"run_heap_sift missing prefetcht0:\n{asm_pop}"
    asm_store = objdump_fn(exe_heap, "store_entry_scalar")
    assert "movdqu" not in asm_store, f"store_entry_scalar still has movdqu STLF copy:\n{asm_store}"

    # 2. (4c) Dead-SROA in-place self-square (positive + live-after negative) & 0 FMA
    src_fp = r'''module t_r4_fp
use std.io (println)
use std.rt (f64_bits)

struct Vec3 { x: F64, y: F64, z: F64 }

@inline(always)
fn vsub(a: Vec3, b: Vec3) -> Vec3 { Vec3(x: a.x - b.x, y: a.y - b.y, z: a.z - b.z) }
@inline(always)
fn vdot(a: Vec3, b: Vec3) -> F64 { a.x * b.x + a.y * b.y + a.z * b.z }

@inline(never)
fn dead_self_dot(a: Vec3, b: Vec3, c: Vec3, r2: F64) -> F64 {
  var acc = 0.0
  for i in 0usize..4usize {
    let oc = vsub(a, b)
    let d = vdot(oc, c)
    let dd = vdot(oc, oc) - r2
    acc = acc + d * d - dd
  }
  acc
}

// Negative: oc IS read AFTER vdot(oc, oc), so in-place self-square MUST NOT clobber oc!
@inline(never)
fn live_self_dot(a: Vec3, b: Vec3, r2: F64) -> F64 {
  var acc = 0.0
  for i in 0usize..4usize {
    let oc = vsub(a, b)
    let dd = vdot(oc, oc) - r2
    acc = acc + dd + oc.x * 3.0 + oc.y * 5.0 + oc.z * 7.0
  }
  acc
}

fn main() io -> Unit {
  let a = Vec3(x: 1.5, y: -2.25, z: 3.75)
  let b = Vec3(x: -0.5, y: 1.25, z: 0.75)
  let c = Vec3(x: 0.25, y: 0.5, z: -0.75)
  let r1 = dead_self_dot(a, b, c, 2.5)
  let r2 = live_self_dot(a, b, 2.5)
  println("{f64_bits(r1)}:{f64_bits(r2)}")
}
'''
    exe_fp, _ = check_parity_all(compiler, work, "r4_fp_self_dot", src_fp)
    asm_dead = objdump_fn(exe_fp, "dead_self_dot")
    assert not re.search(r"\bv?fm(add|sub|nadd|nsub)", asm_dead), f"FMA emitted:\n{asm_dead}"
    assert re.search(r"mulsd\s+(%xmm\d+),\1\b", asm_dead), f"dead_self_dot missing in-place self-square:\n{asm_dead}"

    # 3. (4d) Pure-scalar SHA-256 primitives (0 SHA-NI!) + OOB/overflow traps
    src_sha = r'''module t_r4_sha
use std.io (println)
use std.rt (wrapping_add, rotr, rotl, to_u32, to_u8)

struct HashState {
  h: [U32; 8]
}

@inline(never)
fn sha_kernel(inout st: HashState, ref blk: Bytes, off: USize) -> U32 {
  var w: [U32; 64] = [0u32; 64]
  var i: USize = 0usize
  while i < 16usize {
    let j = off + i * 4usize
    w[i] = (to_u32(blk[j]) << 24u32) | (to_u32(blk[j + 1usize]) << 16u32) | (to_u32(blk[j + 2usize]) << 8u32) | to_u32(blk[j + 3usize])
    i += 1usize
  }
  var k: USize = 16usize
  while k < 64usize {
    let v15 = w[k - 15usize]
    let s0 = rotr(v15, 7u32) ^ rotr(v15, 18u32) ^ (v15 >> 3u32)
    let v2 = w[k - 2usize]
    let s1 = rotr(v2, 17u32) ^ rotr(v2, 19u32) ^ (v2 >> 10u32)
    w[k] = wrapping_add(wrapping_add(w[k - 16usize], s0), wrapping_add(w[k - 7usize], s1))
    k += 1usize
  }
  var a = st.h[0usize]; var b = st.h[1usize]; var c = st.h[2usize]; var d = st.h[3usize]
  var e = st.h[4usize]; var f = st.h[5usize]; var g = st.h[6usize]; var hh = st.h[7usize]
  var r: USize = 0usize
  while r < 64usize {
    let S1 = rotr(e, 6u32) ^ rotr(e, 11u32) ^ rotr(e, 25u32)
    let ch = (e & f) ^ ((e ^ 0xffffffffu32) & g)
    let t1 = wrapping_add(wrapping_add(hh, S1), wrapping_add(ch, w[r]))
    let S0 = rotr(a, 2u32) ^ rotr(a, 13u32) ^ rotr(a, 22u32)
    let maj = (a & b) ^ (a & c) ^ (b & c)
    let t2 = wrapping_add(S0, maj)
    hh = g; g = f; f = e; e = wrapping_add(d, t1)
    d = c; c = b; b = a; a = wrapping_add(t1, t2)
    r += 1usize
  }
  st.h[0usize] = wrapping_add(st.h[0usize], a)
  st.h[1usize] = wrapping_add(st.h[1usize], b)
  st.h[2usize] = wrapping_add(st.h[2usize], c)
  st.h[3usize] = wrapping_add(st.h[3usize], d)
  st.h[4usize] = wrapping_add(st.h[4usize], e)
  st.h[5usize] = wrapping_add(st.h[5usize], f)
  st.h[6usize] = wrapping_add(st.h[6usize], g)
  st.h[7usize] = wrapping_add(st.h[7usize], hh)
  st.h[0usize] ^ st.h[3usize] ^ st.h[7usize]
}

// Odd trip count + lag-1 recurrence + LE load + lag2 used twice (must NOT mis-unroll!).
@inline(never)
fn rec_edge_cases(ref src: Bytes) -> U32 {
  var w: [U32; 19] = [0u32; 19]
  var i: USize = 0usize
  while i < 5usize {
    let j = i * 4usize
    w[i] = to_u32(src[j]) | (to_u32(src[j + 1usize]) << 8u32) | (to_u32(src[j + 2usize]) << 16u32) | (to_u32(src[j + 3usize]) << 24u32)
    i += 1usize
  }
  // Odd trip (19 - 5 = 14 even, try 18 - 5 = 13 odd) + lag-1 dependency:
  var k: USize = 5usize
  while k < 18usize {
    let v1 = w[k - 1usize]
    let s1 = rotl(v1, 5u32) ^ rotr(v1, 9u32) ^ (v1 >> 4u32)
    w[k] = wrapping_add(w[k - 5usize], s1)
    k += 1usize
  }
  // Even trip with lag2 used in BOTH direct add AND 3-rot-xor!
  var u: [U32; 20] = [1u32, 2u32, 3u32, 4u32, 5u32, 6u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32]
  var m: USize = 6usize
  while m < 20usize {
    let v2 = u[m - 2usize]
    let s2 = rotr(v2, 7u32) ^ rotr(v2, 13u32) ^ (v2 >> 3u32)
    u[m] = wrapping_add(wrapping_add(u[m - 6usize], u[m - 2usize]), s2)
    m += 1usize
  }
  w[17usize] ^ u[19usize]
}

fn main() io -> Unit {
  var blk = Bytes.filled(128usize, 0u8)
  for bi in 0usize..128usize { blk[bi] = to_u8((bi * 37usize + 13usize) & 255usize) }
  var st = HashState(h: [0x6a09e667u32, 0xbb67ae85u32, 0x3c6ef372u32, 0xa54ff53au32, 0x510e527fu32, 0x9b05688cu32, 0x1f83d9abu32, 0x5be0cd19u32])
  let r1 = sha_kernel(inout st, blk, 0usize)
  let r2 = sha_kernel(inout st, blk, 64usize)
  let r3 = rec_edge_cases(blk)
  println("{r1}:{r2}:{r3}")
}
'''
    exe_sha, _ = check_parity_all(compiler, work, "r4_sha_scalar", src_sha)
    asm_sha = objdump_fn(exe_sha, "sha_kernel")
    assert not re.search(r"\bsha256(rnds2|msg1|msg2)\b", asm_sha), f"SHA-NI forbidden:\n{asm_sha}"
    assert "rorx" in asm_sha, f"sha_kernel missing BMI2 rorx fast path:\n{asm_sha}"
    # Verify --no-simd emits zero rorx
    _, _, exe_sha_ns = build_and_run(compiler, work, "r4_sha_nosimd", src_sha, ["--release", "--no-simd"])
    assert "rorx" not in objdump_fn(exe_sha_ns, "sha_kernel"), "--no-simd emitted rorx!"

    # 4. (4e) Compound-bound hash-store loop + CoW alias + traps + digit-sub CSE + short-copy overlap
    src_lz_json = r'''module t_r4_lz_json
use std.io (println)
use std.rt (wrapping_add, wrapping_mul, to_u8, to_u32, to_int, to_usize)

@inline(always)
fn load_u32_le(ref src: Bytes, off: USize) -> U32 {
  let b0 = to_u32(src[off])
  let b1 = to_u32(src[off + 1usize]) << 8u32
  let b2 = to_u32(src[off + 2usize]) << 16u32
  let b3 = to_u32(src[off + 3usize]) << 24u32
  b0 | b1 | b2 | b3
}

@inline(always)
fn hash4(v: U32) -> USize {
  to_usize(wrapping_mul(v, 2654435761u32) >> 16u32)
}

@inline(never)
fn update_ht(ref src: Bytes, inout ht: List[U32], start: USize, next_ip: USize, n: USize) -> USize {
  var cur = start
  while cur < next_ip && cur + 4usize <= n {
    ht[hash4(load_u32_le(src, cur))] = to_u32(cur)
    cur += 1usize
  }
  cur
}

@inline(never)
fn parse_digits(ref buf: Bytes) -> Int {
  var pos: USize = 0usize
  let n = buf.len()
  var acc: Int = 0
  while pos < n {
    let c = buf[pos]
    if c >= 48u8 && c <= 57u8 {
      acc = acc * 10 + to_int(c - 48u8)
      pos += 1usize
    } else {
      break
    }
  }
  acc
}

@inline(never)
fn rle_copy(inout dst: Bytes, op: USize, dist: USize, len: USize) -> Unit {
  let match_pos = op - dist
  var k: USize = 0usize
  while k < len {
    dst[op + k] = dst[match_pos + k]
    k += 1usize
  }
}

fn main() io -> Unit {
  var src = Bytes.filled(64usize, 0u8)
  for i in 0usize..64usize { src[i] = to_u8((i * 29usize + 7usize) & 255usize) }
  var ht: List[U32] = List.filled(65536usize, 0xffffffffu32)
  // Edge cases: n < 4, cur >= next_ip, next_ip > n - 3, normal range, and shared CoW alias!
  let c0 = update_ht(src, inout ht, 0usize, 10usize, 3usize)
  let c1 = update_ht(src, inout ht, 10usize, 5usize, 64usize)
  let c2 = update_ht(src, inout ht, 1usize, 50usize, 64usize)
  let ht_snap = ht
  let c3 = update_ht(src, inout ht, 50usize, 99usize, 64usize)
  var s_ht: U64 = 0u64
  var s_sn: U64 = 0u64
  for i in 0usize..65536usize {
    if ht[i] != 0xffffffffu32 { s_ht = wrapping_add(s_ht, (i as U64) ^ (ht[i] as U64)) }
    if ht_snap[i] != 0xffffffffu32 { s_sn = wrapping_add(s_sn, (i as U64) ^ (ht_snap[i] as U64)) }
  }
  let d1 = parse_digits(b"123456789xyz")
  let d2 = parse_digits(b"0042")
  var rle = Bytes.filled(64usize, 0u8)
  rle[0usize] = 65u8; rle[1usize] = 66u8; rle[2usize] = 67u8
  rle_copy(inout rle, 3usize, 1usize, 17usize)
  rle_copy(inout rle, 20usize, 3usize, 19usize)
  rle_copy(inout rle, 39usize, 8usize, 20usize)
  var rsum: U64 = 0u64
  for i in 0usize..59usize { rsum = wrapping_add(wrapping_mul(rsum, 31u64), rle[i] as U64) }
  println("{c0}:{c1}:{c2}:{c3}:{s_ht}:{s_sn}:{d1}:{d2}:{rsum}")
}
'''
    exe_lz, _ = check_parity_all(compiler, work, "r4_lz_json", src_lz_json)
    asm_ht = objdump_fn(exe_lz, "update_ht")
    assert "imul" in asm_ht and "shr" in asm_ht, f"update_ht missing hash loop:\n{asm_ht}"

    # Negative trap tests for compound-bound hash-store (OOB src, OOB ht, +4 overflow) and negated digit-sub underflow!
    for tname, tsrc in [
        ("r4_ht_oob_src", r'''use std.rt (wrapping_mul, to_u32, to_usize)
@inline(always) fn l4(ref s: Bytes, o: USize) -> U32 { to_u32(s[o]) | (to_u32(s[o+1usize])<<8u32) | (to_u32(s[o+2usize])<<16u32) | (to_u32(s[o+3usize])<<24u32) }
@inline(always) fn h4(v: U32) -> USize { to_usize(wrapping_mul(v, 2654435761u32) >> 16u32) }
@inline(never) fn go(ref s: Bytes, inout ht: List[U32], a: USize, b: USize) -> USize {
  var c: USize = 0usize
  while c < a && c + 4usize <= b { ht[h4(l4(s, c))] = to_u32(c); c += 1usize }
  c
}
fn main() -> Unit { let s = Bytes.filled(8usize, 1u8); var ht: List[U32] = List.filled(65536usize, 0u32); let _ = go(s, inout ht, 10usize, 12usize) }
'''),
        ("r4_ht_oob_ht", r'''use std.rt (wrapping_mul, to_u32, to_usize)
@inline(always) fn l4(ref s: Bytes, o: USize) -> U32 { to_u32(s[o]) | (to_u32(s[o+1usize])<<8u32) | (to_u32(s[o+2usize])<<16u32) | (to_u32(s[o+3usize])<<24u32) }
@inline(always) fn h4(v: U32) -> USize { to_usize(wrapping_mul(v, 2654435761u32) >> 16u32) }
@inline(never) fn go(ref s: Bytes, inout ht: List[U32], a: USize, b: USize) -> USize {
  var c: USize = 0usize
  while c < a && c + 4usize <= b { ht[h4(l4(s, c))] = to_u32(c); c += 1usize }
  c
}
fn main() -> Unit { let s = Bytes.filled(16usize, 77u8); var ht: List[U32] = List.filled(4usize, 0u32); let _ = go(s, inout ht, 10usize, 16usize) }
'''),
        ("r4_ht_ovf_cur", r'''use std.rt (wrapping_mul, to_u32, to_usize)
@inline(always) fn l4(ref s: Bytes, o: USize) -> U32 { to_u32(s[o]) | (to_u32(s[o+1usize])<<8u32) | (to_u32(s[o+2usize])<<16u32) | (to_u32(s[o+3usize])<<24u32) }
@inline(always) fn h4(v: U32) -> USize { to_usize(wrapping_mul(v, 2654435761u32) >> 16u32) }
@inline(never) fn go(ref s: Bytes, inout ht: List[U32], start: USize, a: USize, b: USize) -> USize {
  var c = start
  while c < a && c + 4usize <= b { ht[h4(l4(s, c))] = to_u32(c); c += 1usize }
  c
}
fn main() -> Unit { let s = Bytes.filled(16usize, 1u8); var ht: List[U32] = List.filled(65536usize, 0u32); let _ = go(s, inout ht, 0xfffffffffffffffdusize, 0xffffffffffffffffusize, 16usize) }
'''),
        ("r4_neg_rsub_underflow", r'''use std.rt (to_int)
@inline(never) fn f(c: U8, acc0: Int) -> Int {
  var acc = acc0
  if !(c >= 48u8 && c <= 57u8) {
    acc = acc * 10 + to_int(c - 48u8)
  }
  acc
}
fn main() -> Unit { let _ = f(40u8, 1) }
'''),
    ]:
        for fl in (["--no-opt"], ["--release"], ["--release", "--no-simd"]):
            build_and_run(compiler, work, tname, tsrc, fl, expect_rc=101)

    # 5. (#608 #3/#4 + XMM7) Immortal .rodata b"..." CoW & drop, compact fmt_decimal_wide, XMM7 neg/abs
    src_imm = r'''module t_r4_imm_fmt_xmm7
use std.io (println)
use std.rt (f64_bits, f64_abs, f32_abs, f32_bits)

@inline(never)
fn make_immortal() -> Bytes {
  let b = b"immortal_payload_0123456789"
  b
}

@inline(never)
fn xmm7_pressure(a: F64, b: F64, c: F64, d: F64) -> F64 {
  let v0 = a + 1.1; let v1 = b + 2.2; let v2 = c + 3.3; let v3 = d + 4.4
  let v4 = v0 * 1.5; let v5 = v1 * 1.6; let v6 = v2 * 1.7; let v7 = v3 * 1.8
  let v8 = -v4 + f64_abs(-v5); let v9 = -v6 + f64_abs(-v7)
  let v10 = v0 - v8; let v11 = v1 - v9; let v12 = -v10 + v2; let v13 = -v11 + v3
  v0 + v1 + v2 + v3 + v4 + v5 + v6 + v7 + v8 + v9 + v10 + v11 + v12 + v13
}

fn main() io -> Unit {
  // Immortal b"..." empty + non-empty + CoW clone on every mutation op!
  let e = b""
  assert e.len() == 0usize
  let ro = b"hello"
  var m = b"hello"
  let snap = m
  m[0usize] = 72u8
  m.push(33u8)
  m.extend(b"!!")
  let popped = m.pop() else { 0u8 }
  let cal = make_immortal()
  assert ro[0usize] == 104u8 && snap[0usize] == 104u8 && m[0usize] == 72u8
  var h_m: U64 = 0u64
  for i in 0usize..m.len() { h_m = h_m * 131u64 + (m[i] as U64) }
  // Compact fmt_decimal_wide boundary values (I64.MIN, 0, <10^8, >=10^8, I64.MAX, U64.MAX)
  let imin: Int = -9223372036854775807 - 1
  let imax: Int = 9223372036854775807
  let umax: U64 = 18446744073709551615u64
  let z: Int = 0
  let s1: Int = 99999999
  let s2: Int = 100000000
  let xm = xmm7_pressure(1.25, -2.5, 3.75, -4.125)
  let fa = f32_abs(-3.5f32)
  println("{ro.len()}:{snap.len()}:{m.len()}:{h_m}:{popped}:{cal.len()}:{imin}:{imax}:{umax}:{z}:{s1}:{s2}:{f64_bits(xm)}:{f32_bits(fa)}")
}
'''
    check_parity_all(compiler, work, "r4_imm_fmt_xmm7", src_imm)
    # Also verify 0 leaks under --check-leaks for immortal b"..." CoW & drop!
    build_and_run(compiler, work, "r4_imm_leaks", src_imm, ["--release", "--check-leaks"])

    # 6. (#631 verifier adversarial regressions: P0-1 stale last_init_sym across if/else & match & call,
    #    P0-2 unused trapping/side-effecting let in u32_recurrence, P0-3 unused trapping lets in load4)
    for tname, tsrc in [
        ("r4_p01_rec_else_trap", r'''use std.rt (wrapping_add, rotr)
@inline(never) fn go(flag: Bool) -> U32 {
  var w: [U32; 64] = [7u32; 64]
  var i = 0usize
  if flag { i = 16usize } else {
    while i < 64usize {
      let v15 = w[i - 15usize]
      let s0 = rotr(v15, 7u32) ^ rotr(v15, 18u32) ^ (v15 >> 3u32)
      let v2 = w[i - 2usize]
      let s1 = rotr(v2, 17u32) ^ rotr(v2, 19u32) ^ (v2 >> 10u32)
      w[i] = wrapping_add(wrapping_add(w[i - 16usize], s0), wrapping_add(w[i - 7usize], s1))
      i += 1usize
    }
  }
  w[63usize]
}
fn main() -> Unit { let _ = go(false) }
'''),
        ("r4_p01_rec_match_trap", r'''use std.rt (wrapping_add, rotr)
@inline(never) fn go(tag: Int) -> U32 {
  var w: [U32; 64] = [7u32; 64]
  var i = 0usize
  match tag {
    0 { i = 16usize }
    _ {
      while i < 64usize {
        let v15 = w[i - 15usize]
        let s0 = rotr(v15, 7u32) ^ rotr(v15, 18u32) ^ (v15 >> 3u32)
        let v2 = w[i - 2usize]
        let s1 = rotr(v2, 17u32) ^ rotr(v2, 19u32) ^ (v2 >> 10u32)
        w[i] = wrapping_add(wrapping_add(w[i - 16usize], s0), wrapping_add(w[i - 7usize], s1))
        i += 1usize
      }
    }
  }
  w[63usize]
}
fn main() -> Unit { let _ = go(1) }
'''),
        ("r4_p01_floor_else_trap", r'''use std.rt (wrapping_add)
@inline(never) fn go(flag: Bool) -> U64 {
  var arr: [U64; 64] = [3u64; 64]
  var i = 0usize
  if flag { i = 16usize } else {
    while i < 64usize {
      arr[i] = wrapping_add(arr[i], arr[i - 16usize])
      i += 1usize
    }
  }
  arr[63usize]
}
fn main() -> Unit { let _ = go(false) }
'''),
        ("r4_p01_mut_cond_trap", r'''use std.rt (wrapping_add)
@inline(never) fn reset_i(inout i: USize) -> Bool { i = 0usize; true }
@inline(never) fn go() -> U64 {
  var arr: [U64; 64] = [3u64; 64]
  var i = 16usize
  if reset_i(inout i) {
    while i < 64usize {
      arr[i] = wrapping_add(arr[i], arr[i - 16usize])
      i += 1usize
    }
  }
  arr[63usize]
}
fn main() -> Unit { let _ = go() }
'''),
        ("r4_p02_unused_trap_let", r'''use std.rt (wrapping_add, rotr)
@inline(never) fn div_trap(a: U32, b: U32) -> U32 { a / b }
@inline(never) fn go() -> U32 {
  var w: [U32; 64] = [5u32; 64]
  var i = 16usize
  while i < 64usize {
    let _boom: U32 = div_trap(10u32, 0u32)
    let v15 = w[i - 15usize]
    let s0 = rotr(v15, 7u32) ^ rotr(v15, 18u32) ^ (v15 >> 3u32)
    let v2 = w[i - 2usize]
    let s1 = rotr(v2, 17u32) ^ rotr(v2, 19u32) ^ (v2 >> 10u32)
    w[i] = wrapping_add(wrapping_add(w[i - 16usize], s0), wrapping_add(w[i - 7usize], s1))
    i += 1usize
  }
  w[63usize]
}
fn main() -> Unit { let _ = go() }
'''),
        ("r4_p03_load4_unused_lets", r'''use std.rt (wrapping_mul, to_u32, to_usize)
@inline(never) fn boom(x: U32) -> U32 { 10u32 / x }
@inline(always) fn load4_tricky(ref src: Bytes, pos: USize) -> U32 {
  let _a = boom(0u32)
  let _b = boom(0u32)
  let _c = boom(0u32)
  let _d = boom(0u32)
  to_u32(src[pos]) | (to_u32(src[pos + 1usize]) << 8u32) | (to_u32(src[pos + 2usize]) << 16u32) | (to_u32(src[pos + 3usize]) << 24u32)
}
@inline(always) fn h4(v: U32) -> USize { to_usize(wrapping_mul(v, 2654435761u32) >> 16u32) }
@inline(never) fn go(ref s: Bytes, inout ht: List[U32], a: USize, b: USize) -> USize {
  var c: USize = 0usize
  while c < a && c + 4usize <= b { ht[h4(load4_tricky(s, c))] = to_u32(c); c += 1usize }
  c
}
fn main() -> Unit { let s = Bytes.filled(16usize, 1u8); var ht: List[U32] = List.filled(65536usize, 0u32); let _ = go(s, inout ht, 8usize, 16usize) }
'''),
    ]:
        for fl in (["--no-opt"], ["--release"], ["--release", "--no-simd"]):
            build_and_run(compiler, work, tname, tsrc, fl, expect_rc=101)

    src_p01_p02_val = r'''module t_r4_p01_p02_val
use std.io (println)
use std.rt (wrapping_add, rotr, to_u32, to_u8)

@inline(never)
fn be_load_stale(ref blk: Bytes, flag: Bool, init_i: USize) -> U32 {
  var w: [U32; 16] = [0x22222222u32; 16]
  var i = init_i
  if flag { i = 0usize } else {
    while i < 16usize {
      let j = i * 4usize
      w[i] = (to_u32(blk[j]) << 24u32) | (to_u32(blk[j + 1usize]) << 16u32) | (to_u32(blk[j + 2usize]) << 8u32) | to_u32(blk[j + 3usize])
      i += 1usize
    }
  }
  w[0usize] ^ w[15usize]
}

@inline(never)
fn cyclic_stale(flag: Bool) -> U32 {
  var w: [U32; 64] = [0x11111111u32; 64]
  var a = 1u32; var b = 2u32; var c = 3u32; var d = 4u32
  var e = 5u32; var f = 6u32; var g = 7u32; var hh = 8u32
  var i = 1usize
  if flag { i = 0usize } else {
    while i < 64usize {
      let S1 = rotr(e, 6u32) ^ rotr(e, 11u32) ^ rotr(e, 25u32)
      let ch = (e & f) ^ ((e ^ 0xffffffffu32) & g)
      let t1 = wrapping_add(wrapping_add(hh, S1), wrapping_add(ch, w[i]))
      let S0 = rotr(a, 2u32) ^ rotr(a, 13u32) ^ rotr(a, 22u32)
      let maj = (a & b) ^ (a & c) ^ (b & c)
      let t2 = wrapping_add(S0, maj)
      hh = g; g = f; f = e; e = wrapping_add(d, t1)
      d = c; c = b; b = a; a = wrapping_add(t1, t2)
      i += 1usize
    }
  }
  a ^ e ^ hh
}

@inline(never)
fn bump(inout cnt: U32) -> U32 { cnt = wrapping_add(cnt, 1u32); cnt }

@inline(never)
fn rec_side_effect_let() -> U32 {
  var w: [U32; 64] = [9u32; 64]
  var cnt: U32 = 0u32
  var i = 16usize
  while i < 64usize {
    let _u = bump(inout cnt)
    let v15 = w[i - 15usize]
    let s0 = rotr(v15, 7u32) ^ rotr(v15, 18u32) ^ (v15 >> 3u32)
    let v2 = w[i - 2usize]
    let s1 = rotr(v2, 17u32) ^ rotr(v2, 19u32) ^ (v2 >> 10u32)
    w[i] = wrapping_add(wrapping_add(w[i - 16usize], s0), wrapping_add(w[i - 7usize], s1))
    i += 1usize
  }
  wrapping_add(w[63usize], cnt)
}

fn main() io -> Unit {
  var blk = Bytes.filled(64usize, 0u8)
  for i in 0usize..64usize { blk[i] = to_u8(i * 3usize + 1usize) }
  let r1 = be_load_stale(blk, false, 16usize)
  let r2 = be_load_stale(blk, false, 1usize)
  let r3 = cyclic_stale(false)
  let r4 = rec_side_effect_let()
  println("{r1}:{r2}:{r3}:{r4}")
}
'''
    check_parity_all(compiler, work, "r4_p01_p02_val", src_p01_p02_val)

    # #643/#650 regression: magic-division `local_borrow` must respect private
    # `ra_loop_slot` registers (for-loop `ra_end`, guarded base `held`, wildcard
    # counter), outer held `cg.bounds`/`cg.lists`, `NK_EX_SELF`, inline SROA
    # fields, and destructuring / `if let` bindings.
    src_magic_ra_end = r'''module t_r4_magic_local_borrow
use std.io (println)
use std.rt (f32_bits, to_f32, to_int, to_u64, wrapping_add, wrapping_mul)

struct Pair { a: U64, b: U64 }

@inline(always)
fn step_pair(x: U64, y: U64) -> Pair {
  var p = Pair(a: wrapping_add(x, y), b: x ^ y)
  p.a = wrapping_mul(p.a, 3u64)
  p.b = wrapping_add(p.b, p.a >> 1u64)
  p
}

struct Accum {
  bias: U64,
  scale: U64,
  total: U64,
}

impl Accum {
  @inline(never)
  fn run_self_divmod(inout self, n: USize, k1: U64, k2: U64, k3: U64, k4: U64) -> U64 {
    var s0 = k1
    var s1 = k2
    var s2 = k3
    var s3 = k4
    for i in 0usize..(n * 2usize) {
      let q1 = (i * 17usize + 3usize) % 29usize
      let q2 = (i * 13usize + 7usize) % 23usize
      self.total = wrapping_add(self.total, wrapping_mul(to_u64(q1) + self.bias, self.scale) ^ to_u64(q2))
    }
    var post = s0 + s1 + s2 + s3
    for j in 0usize..n {
      post = wrapping_add(post, (to_u64(j) * 11u64 + 5u64) % 19u64)
    }
    wrapping_add(self.total, post)
  }
}

@inline(never)
fn fill_two_lists_divmod(n: USize) -> U64 {
  var av: List[F32] = List.with_capacity(n * n)
  var bv: List[F32] = List.with_capacity(n * n)
  for i in 0usize..(n * n) {
    av.push(to_f32(to_int((i * 17usize + 3usize) % 29usize) - 14) * 0.05f32)
    bv.push(to_f32(to_int((i * 13usize + 7usize) % 23usize) - 11) * 0.05f32)
  }
  var h: U64 = 0u64
  var bad = 0usize
  for i in 0usize..(n * n) {
    let ea = to_f32(to_int((i * 17usize + 3usize) % 29usize) - 14) * 0.05f32
    let eb = to_f32(to_int((i * 13usize + 7usize) % 23usize) - 11) * 0.05f32
    if av[i] != ea || bv[i] != eb { bad += 1usize }
    h = wrapping_add(wrapping_mul(h, 131u64), to_u64(f32_bits(av[i])) ^ (to_u64(f32_bits(bv[i])) << 1u64))
  }
  assert bad == 0usize
  h
}

@inline(never)
fn nested_held_base_and_sroa(ref xs: List[U64], m: USize, k1: U64, k2: U64, k3: U64, k4: U64) -> U64 {
  var acc: U64 = 0u64
  var t0 = k1; var t1 = k2; var t2 = k3; var t3 = k4
  for i in 0usize..xs.len() {
    let base_v = xs[i]
    for j in 0usize..(m + 3usize) {
      let r1 = (j * 17usize + 3usize) % 29usize
      let r2 = (j * 13usize + 7usize) % 23usize
      let sp = step_pair(base_v + to_u64(r1), xs[i] + to_u64(r2))
      acc = wrapping_add(acc, sp.a ^ sp.b)
    }
  }
  // Exercise destructuring let & if-let inside magic-divmod loop under GPR pressure
  var dsum: U64 = 0u64
  for i in 0usize..(m * 2usize) {
    let (a, b) = ((i * 17usize + 3usize) % 29usize, (i * 13usize + 7usize) % 23usize)
    let opt: Option[U64] = if (a & 1usize) == 0usize { Option.some(to_u64(a + b)) } else { Option.none }
    if let v = opt {
      dsum = wrapping_add(dsum, v + t0)
    } else {
      dsum = wrapping_add(dsum, to_u64(b) + t1)
    }
  }
  wrapping_add(acc, wrapping_add(dsum, t0 + t1 + t2 + t3))
}

fn main() io -> Unit {
  let h1 = fill_two_lists_divmod(32usize)
  var acc = Accum(bias: 7u64, scale: 13u64, total: 1u64)
  let h2 = acc.run_self_divmod(40usize, 11u64, 22u64, 33u64, 44u64)
  var xs: List[U64] = List.with_capacity(24usize)
  for i in 0usize..24usize { xs.push(to_u64(i * 5usize + 1usize)) }
  let h3 = nested_held_base_and_sroa(xs, 12usize, 3u64, 5u64, 7u64, 9u64)
  println("{h1}:{h2}:{h3}")
}
'''
    check_parity_all(compiler, work, "r4_magic_local_borrow", src_magic_ra_end)

    # #685 regression: `is_inl_rax_chain_site_cold` must NOT skip `RA_IVF_INLINE`
    # scanning when `try_gen_inl_rax_chain_cold` rejects and falls back to full
    # inlining (e.g. `inout` struct field `rng.state`, `inout` param `seed`,
    # method call `rng.next_m()`, or tuple/struct slot `dest_off != 0`).
    src_rax_chain_fallback = r'''module t_r4_rax_chain_fallback
use std.io (println)
use std.rt (to_u64, wrapping_add)

struct Rng { state: U64 }

impl Rng {
  @inline(always)
  fn next_m(inout self) -> U64 {
    self.state = wrapping_add(self.state, 0x12345u64)
    var z = self.state
    z ^ (z >> 16u64)
  }
}

@inline(never)
fn ext_sink(a: U64, b: U64, c: U64, d: U64, e: U64) -> U64 {
  wrapping_add(a ^ b, wrapping_add(c ^ d, e))
}

@inline(always)
fn next_u64(inout s: U64) -> U64 {
  s = wrapping_add(s, 0x12345u64)
  var z = s
  z ^ (z >> 16u64)
}

@inline(never)
fn run_field(k0: U64, k1: U64, k2: U64, k3: U64, k4: U64) -> U64 {
  var p0 = k0 + 1u64; var p1 = k1 + 2u64; var p2 = k2 + 3u64; var p3 = k3 + 4u64; var p4 = k4 + 5u64
  for t in 0usize..4usize {
    let v = ext_sink(p0, p1, p2, p3, p4)
    p0 = wrapping_add(p0, v ^ to_u64(t)); p1 = wrapping_add(p1, p0 >> 1u64)
    p2 = wrapping_add(p2, p1 >> 1u64); p3 = wrapping_add(p3, p2 >> 1u64); p4 = wrapping_add(p4, p3 >> 1u64)
  }
  let base = wrapping_add(p0 ^ p1, wrapping_add(p2 ^ p3, p4))
  var rng = Rng(state: base)
  var i: USize = 0usize
  var acc: U64 = 1u64; var u0: U64 = 2u64; var u1: U64 = 3u64
  while i < 100usize {
    var a0 = wrapping_add(u0, to_u64(i)); var a1 = wrapping_add(u1, to_u64(i))
    a0 = wrapping_add(a0, a0 >> 1u64); a0 = wrapping_add(a0, a0 >> 2u64)
    a1 = wrapping_add(a1, a1 >> 1u64); a1 = wrapping_add(a1, a1 >> 2u64)
    let x = wrapping_add(next_u64(inout rng.state) ^ a0 ^ a1, wrapping_add(a0, a1))
    let q = x % 29u64
    let s = ext_sink(acc, u0, u1, q, to_u64(i))
    acc = wrapping_add(acc, s); u0 = wrapping_add(u0, s >> 1u64); u1 = wrapping_add(u1, s >> 2u64)
    i += 1usize
  }
  wrapping_add(acc ^ u0 ^ u1, rng.state)
}

@inline(never)
fn run_param(inout seed: U64, k0: U64, k1: U64, k2: U64, k3: U64, k4: U64) -> U64 {
  var p0 = k0 + 1u64; var p1 = k1 + 2u64; var p2 = k2 + 3u64; var p3 = k3 + 4u64; var p4 = k4 + 5u64
  for t in 0usize..4usize {
    let v = ext_sink(p0, p1, p2, p3, p4)
    p0 = wrapping_add(p0, v ^ to_u64(t)); p1 = wrapping_add(p1, p0 >> 1u64)
    p2 = wrapping_add(p2, p1 >> 1u64); p3 = wrapping_add(p3, p2 >> 1u64); p4 = wrapping_add(p4, p3 >> 1u64)
  }
  seed = wrapping_add(seed, wrapping_add(p0 ^ p1, wrapping_add(p2 ^ p3, p4)))
  var i: USize = 0usize
  var acc: U64 = 1u64; var u0: U64 = 2u64; var u1: U64 = 3u64
  while i < 100usize {
    var a0 = wrapping_add(u0, to_u64(i)); var a1 = wrapping_add(u1, to_u64(i))
    a0 = wrapping_add(a0, a0 >> 1u64); a0 = wrapping_add(a0, a0 >> 2u64)
    a1 = wrapping_add(a1, a1 >> 1u64); a1 = wrapping_add(a1, a1 >> 2u64)
    let x = wrapping_add(next_u64(inout seed) ^ a0 ^ a1, wrapping_add(a0, a1))
    let q = x % 29u64
    let s = ext_sink(acc, u0, u1, q, to_u64(i))
    acc = wrapping_add(acc, s); u0 = wrapping_add(u0, s >> 1u64); u1 = wrapping_add(u1, s >> 2u64)
    i += 1usize
  }
  wrapping_add(acc ^ u0 ^ u1, seed)
}

@inline(never)
fn run_method_and_slot(k0: U64, k1: U64, k2: U64, k3: U64, k4: U64) -> U64 {
  var p0 = k0 + 1u64; var p1 = k1 + 2u64; var p2 = k2 + 3u64; var p3 = k3 + 4u64; var p4 = k4 + 5u64
  for t in 0usize..4usize {
    let v = ext_sink(p0, p1, p2, p3, p4)
    p0 = wrapping_add(p0, v ^ to_u64(t)); p1 = wrapping_add(p1, p0 >> 1u64)
    p2 = wrapping_add(p2, p1 >> 1u64); p3 = wrapping_add(p3, p2 >> 1u64); p4 = wrapping_add(p4, p3 >> 1u64)
  }
  var rng = Rng(state: wrapping_add(p0 ^ p1, wrapping_add(p2 ^ p3, p4)))
  var loc_seed: U64 = rng.state ^ 77u64
  var i: USize = 0usize
  var acc: U64 = 1u64; var u0: U64 = 2u64; var u1: U64 = 3u64
  while i < 100usize {
    var a0 = wrapping_add(u0, to_u64(i)); var a1 = wrapping_add(u1, to_u64(i))
    a0 = wrapping_add(a0, a0 >> 1u64); a0 = wrapping_add(a0, a0 >> 2u64)
    a1 = wrapping_add(a1, a1 >> 1u64); a1 = wrapping_add(a1, a1 >> 2u64)
    let tup = (rng.next_m(), next_u64(inout loc_seed))
    let q = (wrapping_add(tup.0 ^ tup.1, a0 ^ a1)) % 29u64
    let s = ext_sink(acc, u0, u1, q, to_u64(i))
    acc = wrapping_add(acc, s); u0 = wrapping_add(u0, s >> 1u64); u1 = wrapping_add(u1, s >> 2u64)
    i += 1usize
  }
  wrapping_add(acc ^ u0 ^ u1, rng.state ^ loc_seed)
}

fn main() io -> Unit {
  let r1 = run_field(11u64, 22u64, 33u64, 44u64, 55u64)
  var sd: U64 = 999u64
  let r2 = run_param(inout sd, 11u64, 22u64, 33u64, 44u64, 55u64)
  let r3 = run_method_and_slot(11u64, 22u64, 33u64, 44u64, 55u64)
  println("{r1}:{r2}:{sd}:{r3}")
}
'''
    check_parity_all(compiler, work, "r4_rax_chain_fallback", src_rax_chain_fallback)

    print("  [PASS] test_r4_codegen_scalar_and_compact_regressions")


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
        test_r2_scalar_verifier_regressions(compiler, work)
        test_r3_speed_polish_regressions(compiler, work)
        test_r3_verifier_adversarial_regressions(compiler, work)
        test_r3_cold_if_unroll_regressions(compiler, work)
        test_r4_codegen_scalar_and_compact_regressions(compiler, work)
    print("ALL 13 hbench scalar soundness test groups PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
