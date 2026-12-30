#!/usr/bin/env python3
"""Comprehensive regression & codegen tests for general compute/memory optimizations.

Covers:
  1. Non-async closure XMM8..15 & R8/R9 register allocation unlock (incl. drop & async soundness).
  2. Borrow-in-place `match` on `ref` + `Box.get()`, lean `Box` (unused `Weak` elision,
     `_SW_alloc_raw`, niche-packed `Box` enum), active `Weak[T]` fallback, and `--check-leaks`.
  3. Multithreaded `Box` allocation/free stress (TLS slab cache) with `--check-leaks`.
  4. Offset-indexed loop BCE, AVX2/SSE2 AXPY + aliasing safety, CoW uniqueness & loop hoisting,
     shift-indexed (`j >> 3`) BCE + `j += step` carry-check & overflow trap.
  5. XMM peepholes (`movapd`, `2.0 * x -> addsd`, `.rodata` folding, direct `sqrt`/`abs`) + IEEE-754 parity.
  6. Int/byte RMW fusion, 4-byte LE/BE load fusion (`movl`/`bswap`), OOB trap, and `cur + 4 <= len` BCE.
  7. Cross-inline aggregate SROA (`>16B` args), `alias_ref` GPR promotion, and `-g` DWARF parity.
  8. `order_assign` indexed Copy-struct and scalar list store fusion + OOB trap preservation.
  9. `while p.pos < len` struct-field register promotion, word-at-a-time byte-match scan + OOB trap,
     and byte-copy (`rep movsb` distinct + overlapping RLE self-copy `dist=1..13`).
 10. ARX `rotr(v ^ x, K)`, `xorshift`, `inout [U32; N]` regalloc, dead stack-array zero-init elision,
     and `Option[T]` 64-bit tag store.

Usage:
  python3 tests/test_hbench_codegen.py [--compiler ./build/sweat-stage2]
"""
import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from elf_checks import assert_zero_libc_pie

ROOT = Path(__file__).resolve().parents[1]


def build_and_run(compiler: str, work: Path, name: str, src: str, flags: list[str],
                  expect_rc: int = 0, env_extra: dict | None = None) -> tuple[str, str, Path]:
    sf = work / f"{name}.swt"
    exe = work / f"{name}_{'_'.join(f.lstrip('-') for f in flags) or 'dbg'}"
    sf.write_text(src)
    b = subprocess.run(
        [compiler, "build", str(sf), "--no-cache", "--human", "-o", str(exe), *flags],
        capture_output=True, text=True, timeout=120,
    )
    assert b.returncode == 0, f"build {name} ({flags}) failed:\nSTDOUT:\n{b.stdout}\nSTDERR:\n{b.stderr}"
    ok, err = assert_zero_libc_pie(exe)
    assert ok, f"ELF invariant failed for {name} ({flags}): {err}"
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    r = subprocess.run([str(exe)], capture_output=True, text=True, timeout=60, env=env)
    assert r.returncode == expect_rc, (
        f"run {name} ({flags}) rc={r.returncode} != {expect_rc}:\n"
        f"STDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}"
    )
    return r.stdout, r.stderr, exe


def check_parity(compiler: str, work: Path, name: str, src: str, expected: str | None = None,
                 also_dwarf: bool = False, check_leaks: bool = False) -> Path:
    out_noopt, _, _ = build_and_run(compiler, work, name, src, ["--no-opt"])
    out_rel, _, exe_rel = build_and_run(compiler, work, name, src, ["--release", "--strip"])
    assert out_rel == out_noopt, f"{name} parity mismatch:\nno-opt: {out_noopt!r}\nrelease: {out_rel!r}"
    if expected is not None:
        assert out_rel.strip() == expected, f"{name} got {out_rel.strip()!r}, expected {expected!r}"
    if also_dwarf:
        out_dbg, _, _ = build_and_run(compiler, work, name, src, ["-g"])
        assert out_dbg == out_noopt, f"{name} -g mismatch:\nno-opt: {out_noopt!r}\n-g: {out_dbg!r}"
    if check_leaks:
        out_lk, _, _ = build_and_run(compiler, work, name, src, ["--release", "--check-leaks"])
        assert out_lk == out_noopt, f"{name} --check-leaks mismatch:\nno-opt: {out_noopt!r}\nleaks: {out_lk!r}"
    return exe_rel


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


def test_closure_regalloc_unlock(compiler: str, work: Path) -> None:
    src = r'''module t_clos
use std.io (println)
use std.rt (f64_to_int, to_f64, to_int)

fn apply_f64(n: Int, f: fn(F64, F64) -> F64) -> F64 {
  var acc = 0.0
  var i = 0
  while i < n {
    acc += f(to_f64(i) * 0.25, to_f64(i + 1) * 0.5)
    i += 1
  }
  acc
}

fn run_drop_closure(seed: Int) -> Int {
  var xs: List[Int] = [seed, seed + 1, seed + 2]
  let f = fn(k: Int) -> Int {
    var s = 0
    var i = 0usize
    while i < #xs {
      s += xs[i] * k
      i += 1usize
    }
    s
  }
  let a = f(2)
  let b = f(3)
  (inout xs).push(10)
  a + b + to_int(#xs)
}

fn main() io {
  let k1 = 1.25
  let k2 = 2.5
  let k3 = 0.75
  let k4 = 3.125
  let f = fn(a: F64, b: F64) -> F64 {
    var x = a * k1 + b * k2
    var y = b * k3 - a * k4
    var z = x * 0.5 + y * 0.25
    var w = x - y + z
    var i = 0
    while i < 8 {
      x = x * 0.5 + k1
      y = y * 0.5 + k2
      z = z * 0.5 + k3
      w = w * 0.5 + k4
      i += 1
    }
    x + y + z + w
  }
  let r1 = f64_to_int(apply_f64(40, f) * 1000.0)
  let r2 = run_drop_closure(7)
  println("{r1}:{r2}")
}
'''
    check_parity(compiler, work, "closure_regalloc", src, also_dwarf=True)


def test_ref_match_borrow_and_lean_box(compiler: str, work: Path) -> None:
    src_lean = r'''module t_lean_box
use std.io (println)

struct Node {
  left: Tree
  right: Tree
}

enum Tree {
  leaf
  branch(Box[Node])
}

fn make_tree(d: Int) -> Tree {
  if d <= 0 { return Tree.leaf }
  Tree.branch(Box.new(Node(left: make_tree(d - 1), right: make_tree(d - 1))))
}

@inline(never)
fn check_tree(ref t: Tree) -> Int {
  match t {
    .leaf { 1 }
    .branch(b) {
      let n = b.get()
      1 + check_tree(ref n.left) + check_tree(ref n.right)
    }
  }
}

fn main() io {
  let t = make_tree(10)
  let c = check_tree(ref t)
  let sz = @size_of(Tree)
  println("{c}:{sz}")
}
'''
    exe_rel = check_parity(compiler, work, "lean_box", src_lean, expected="2047:16", also_dwarf=True)
    # Borrow-in-place match on ref must NOT call _SW_box_inc or _SW_box_dec_keep inside check_tree!
    asm = objdump_fn(exe_rel, "10check_tree_")
    assert asm, "check_tree symbol missing"
    assert "_SW_box_inc" not in asm and "_SW_box_dec" not in asm, (
        f"unexpected box RC traffic in check_tree:\n{asm}"
    )
    # Verify --check-leaks reports 0 leaks
    out_lk, err_lk, _ = build_and_run(compiler, work, "lean_box_lk", src_lean, ["--release", "--check-leaks"])
    assert out_lk.strip() == "2047:16" and "leak" not in err_lk.lower(), (out_lk, err_lk)

    # Also verify active Weak[T] fallback stays 100% sound
    src_weak = r'''module t_weak_box
use std.io (println)

fn make_expired_weak(inout alive: Int) -> Weak[Int] {
  let b = Box.new(42)
  let w0 = b.downgrade()
  match w0.upgrade() {
    .some(b2) { alive = b2.get() }
    .none { alive = -1 }
  }
  w0
}

fn main() io {
  var alive = 0
  var dead = 0
  let w = make_expired_weak(inout alive)
  match w.upgrade() {
    .some(_) { dead = -1 }
    .none { dead = 1 }
  }
  println("{alive}:{dead}")
}
'''
    check_parity(compiler, work, "weak_box", src_weak, expected="42:1")
    out_wlk, err_wlk, _ = build_and_run(compiler, work, "weak_box_lk", src_weak, ["--release", "--check-leaks"])
    assert out_wlk.strip() == "42:1" and "leak" not in err_wlk.lower(), (out_wlk, err_wlk)


def test_mt_box_tls_slab(compiler: str, work: Path) -> None:
    src = r'''module t_mt_box
use std.io (println)
use std.thread (Thread)

struct Node {
  left: Tree
  right: Tree
}

enum Tree {
  leaf
  branch(Box[Node])
}

fn make_tree(d: Int) -> Tree {
  if d <= 0 { return Tree.leaf }
  Tree.branch(Box.new(Node(left: make_tree(d - 1), right: make_tree(d - 1))))
}

fn check_tree(ref t: Tree) -> Int {
  match t {
    .leaf { 1 }
    .branch(b) {
      let n = b.get()
      1 + check_tree(ref n.left) + check_tree(ref n.right)
    }
  }
}

fn worker(depth: Int) -> Int {
  var sum = 0
  var i = 0
  while i < 8 {
    let t = make_tree(depth)
    sum += check_tree(ref t)
    i += 1
  }
  sum
}

fn main() io {
  let t1 = Thread.start(fn() -> Int { worker(9) })
  let t2 = Thread.start(fn() -> Int { worker(9) })
  let t3 = Thread.start(fn() -> Int { worker(9) })
  let t4 = Thread.start(fn() -> Int { worker(9) })
  let total = t1.join() + t2.join() + t3.join() + t4.join()
  println("{total}")
}
'''
    # 4 threads * 8 trees * (2^10 - 1 = 1023) = 32736
    check_parity(compiler, work, "mt_box", src, expected="32736")
    out_lk, err_lk, _ = build_and_run(compiler, work, "mt_box_lk", src, ["--release", "--check-leaks"])
    assert out_lk.strip() == "32736" and "leak" not in err_lk.lower(), (out_lk, err_lk)


def test_offset_bce_axpy_cow_and_shift_trap(compiler: str, work: Path) -> None:
    src = r'''module t_axpy_sieve
use std.io (println)
use std.rt (f64_to_int, to_f64, to_u8, to_int, to_u32)

@inline(never)
fn axpy_rows(inout c: List[F64], ref b: List[F64], n: USize, row_c: USize, row_b: USize, s: F64) {
  let base_c = row_c * n
  let base_b = row_b * n
  var j = 0usize
  while j < n {
    c[base_c + j] = c[base_c + j] + s * b[base_b + j]
    j += 1usize
  }
}

@inline(never)
fn sieve_count(limit: USize) -> Int {
  let nbytes = (limit >> 3usize) + 1usize
  var bits: Bytes = b""
  var k = 0usize
  while k < nbytes {
    (inout bits).push(0u8)
    k += 1usize
  }
  var p = 2usize
  while p * p <= limit {
    if (bits[p >> 3usize] & to_u8(1u32 << to_u32(p & 7usize))) == 0u8 {
      var m = p * p
      while m <= limit {
        bits[m >> 3usize] = bits[m >> 3usize] | to_u8(1u32 << to_u32(m & 7usize))
        m += p
      }
    }
    p += 1usize
  }
  var cnt = 0
  var i = 2usize
  while i <= limit {
    if (bits[i >> 3usize] & to_u8(1u32 << to_u32(i & 7usize))) == 0u8 { cnt += 1 }
    i += 1usize
  }
  cnt
}

fn main() io {
  let n = 35usize
  var c: List[F64] = []
  var b: List[F64] = []
  var i = 0usize
  while i < n * 2usize {
    (inout c).push(to_f64(to_int(i)) * 0.5)
    (inout b).push(to_f64(to_int(i) + 1) * 0.25)
    i += 1usize
  }
  axpy_rows(inout c, ref b, n, 1usize, 0usize, 2.5)
  // Also test CoW preservation when aliased copy exists!
  let c_snap = c
  axpy_rows(inout c, ref b, n, 1usize, 1usize, -1.0)
  var s1 = 0.0
  var s2 = 0.0
  i = 0usize
  while i < n * 2usize {
    s1 += c[i]
    s2 += c_snap[i]
    i += 1usize
  }
  let primes = sieve_count(1000usize)
  println("{f64_to_int(s1 * 100.0)}:{f64_to_int(s2 * 100.0)}:{primes}")
}
'''
    # primes <= 1000 is 168
    exe_rel = check_parity(compiler, work, "axpy_sieve", src)
    assert build_and_run(compiler, work, "axpy_sieve_chk", src, ["--release", "--strip"])[0].strip().endswith(":168")

    # Verify shift-loop `j += step` overflow trap still triggers when bnd + step overflows USize!
    src_ovf = r'''module t_shift_ovf
use std.io (println)

fn main() io {
  var bits: Bytes = b""
  var k = 0usize
  while k < 16usize { (inout bits).push(0u8); k += 1usize }
  let step: USize = 0xfffffffffffffff0usize
  let lim: USize = 100usize
  var m: USize = 16usize
  while m <= lim {
    bits[m >> 3usize] = bits[m >> 3usize] | 1u8
    m += step
  }
  println("{bits[0usize]}")
}
'''
    _, err_ovf, _ = build_and_run(compiler, work, "shift_ovf", src_ovf, ["--release", "--strip"], expect_rc=101)
    assert "overflow" in err_ovf.lower(), err_ovf


def test_xmm_peepholes_and_math(compiler: str, work: Path) -> None:
    src = r'''module t_xmm
use std.io (println)
use std.math (sqrt, abs)
use std.rt (f64_bits)

@inline(never)
fn calc(x: F64, y: F64) -> F64 {
  let a = 2.0 * x
  let b = y * 2.0
  let r = sqrt(a * a + b * b)
  abs(r - 3.5) + abs(-x)
}

fn main() io {
  let b1 = f64_bits(calc(3.0, 4.0))
  let b2 = f64_bits(calc(-0.0, 0.0))
  let b3 = f64_bits(calc(-1.5, 2.25))
  println("{b1}:{b2}:{b3}")
}
'''
    exe_rel = check_parity(compiler, work, "xmm_math", src)
    asm = objdump_fn(exe_rel, "4calc_")
    assert "sqrtsd" in asm, f"expected direct sqrtsd in calc:\n{asm}"


def test_rmw_4byte_load_and_u32_bce(compiler: str, work: Path) -> None:
    src = r'''module t_load32
use std.io (println)
use std.rt (to_u32, to_u8, wrapping_add)

@inline(never)
fn load_le32(ref b: Bytes, i: USize) -> U32 {
  to_u32(b[i]) | (to_u32(b[i + 1usize]) << 8u32) | (to_u32(b[i + 2usize]) << 16u32) | (to_u32(b[i + 3usize]) << 24u32)
}

@inline(never)
fn load_be32(ref b: Bytes, i: USize) -> U32 {
  (to_u32(b[i]) << 24u32) | (to_u32(b[i + 1usize]) << 16u32) | (to_u32(b[i + 2usize]) << 8u32) | to_u32(b[i + 3usize])
}

fn main() io {
  var b: Bytes = b""
  var k = 0usize
  while k < 32usize {
    (inout b).push(to_u8((k * 17usize + 5usize) & 255usize))
    k += 1usize
  }
  var acc_le = 0u32
  var acc_be = 0u32
  var pos = 0usize
  while pos + 4usize <= #b {
    acc_le = wrapping_add(acc_le, load_le32(ref b, pos))
    acc_be = wrapping_add(acc_be, load_be32(ref b, pos))
    pos += 1usize
  }
  println("{acc_le}:{acc_be}")
}
'''
    exe_rel = check_parity(compiler, work, "load32", src)
    asm_be = objdump_fn(exe_rel, "9load_be32_")
    assert "bswap" in asm_be, f"expected bswap in load_be32:\n{asm_be}"

    # Verify OOB trap when i + 4 > len (i = len - 3)
    src_oob = r'''module t_load32_oob
use std.io (println)
use std.rt (to_u32, to_usize)

fn load_le32(ref b: Bytes, i: USize) -> U32 {
  to_u32(b[i]) | (to_u32(b[i + 1usize]) << 8u32) | (to_u32(b[i + 2usize]) << 16u32) | (to_u32(b[i + 3usize]) << 24u32)
}

fn main() io {
  var b: Bytes = b""
  (inout b).push(1u8); (inout b).push(2u8); (inout b).push(3u8); (inout b).push(4u8)
  println("{load_le32(ref b, 1usize)}")
}
'''
    _, err_oob, _ = build_and_run(compiler, work, "load32_oob", src_oob, ["--release", "--strip"], expect_rc=101)
    assert "out of bounds" in err_oob.lower(), err_oob


def test_sroa_alias_ref_and_agg_args(compiler: str, work: Path) -> None:
    src = r'''module t_sroa_alias
use std.io (println)
use std.rt (f64_to_int, to_f64, to_int, to_u32, to_u64)

struct Vec3 { x: F64, y: F64, z: F64 }
struct Sphere { center: Vec3, radius: F64 }

fn vadd(a: Vec3, b: Vec3) -> Vec3 { Vec3(x: a.x + b.x, y: a.y + b.y, z: a.z + b.z) }
fn vsub(a: Vec3, b: Vec3) -> Vec3 { Vec3(x: a.x - b.x, y: a.y - b.y, z: a.z - b.z) }
fn vdot(a: Vec3, b: Vec3) -> F64 { a.x * b.x + a.y * b.y + a.z * b.z }

@inline(never)
fn probe(ref spheres: List[Sphere], ro: Vec3, rd: Vec3) -> F64 {
  var acc = 0.0
  var i = 0usize
  while i < #spheres {
    let sp = spheres[i]
    let oc = vsub(ro, sp.center)
    let b = vdot(oc, rd)
    let c = vdot(oc, oc) - sp.radius * sp.radius
    acc += b * 0.25 + c * 0.125
    i += 1usize
  }
  acc
}

@inline(never)
fn ext_len_clobber(x: Int) -> Int {
  var a = x * 7 + 3
  var b = x * 13 + 11
  var c = (a ^ b) + (a >> 2)
  c + x
}

struct InlinePair { a: Int, b: Int }

impl InlinePair {
  fn mix(self) -> Int { (self.a ^ (self.b * 3)) + self.a }
  fn same(self, other: InlinePair) -> Bool { self.a == other.a && self.b == other.b }
}

fn mk_inline_pair(x: Int) -> InlinePair {
  InlinePair(a: x, b: ext_len_clobber(x))
}

@inline(never)
fn check_inline_sroa_call(x: Int) -> Int {
  let p = mk_inline_pair(x)
  let q = InlinePair(a: x, b: p.b)
  let r = InlinePair(a: x + 1, b: p.b)
  assert p.same(q)
  assert !p.same(r)
  p.a * 1000 + p.b + p.mix()
}

@inline(never)
fn check_dom_checked_cast_store(n: USize) -> U64 {
  var wts: [U64; 64] = [0u64; 64]
  var parent: [U32; 64] = [0u32; 64]
  var w: USize = 10usize
  var i: USize = 0usize
  while i < n {
    let c1 = i
    let c2 = i + 1usize
    wts[w] = wts[c1] + wts[c2] + 1u64
    parent[c1] = to_u32(w)
    parent[c2] = to_u32(w)
    w += 1usize
    i += 2usize
  }
  var acc: U64 = 0u64
  var k: USize = 0usize
  while k < n {
    acc += to_u64(parent[k]) * 17u64 + wts[k]
    k += 1usize
  }
  acc
}

fn main() io {
  var spheres: List[Sphere] = []
  var i = 0
  while i < 12 {
    let f = to_f64(i)
    (inout spheres).push(Sphere(center: Vec3(x: f, y: f * 0.5, z: -f), radius: 1.0 + f * 0.1))
    i += 1
  }
  var ro = Vec3(x: 0.5, y: 1.0, z: 2.0)
  var rd = Vec3(x: 0.0, y: 0.0, z: -1.0)
  var total = 0.0
  i = 0
  while i < 5 {
    ro = vadd(ro, Vec3(x: 0.1, y: 0.2, z: 0.0))
    total += probe(ref spheres, ro, rd)
    i += 1
  }
  let ip = check_inline_sroa_call(42)
  let dc = check_dom_checked_cast_store(10usize)
  println("{f64_to_int(total * 1000.0)}:{ip}:{dc}")
}
'''
    check_parity(compiler, work, "sroa_alias", src, also_dwarf=True)


def test_order_assign_fusion_and_traps(compiler: str, work: Path) -> None:
    src = r'''module t_order_asn
use std.io (println)
use std.rt (to_u32, to_usize)

struct HeapItem { dist: U32, node: U32, extra: U32 }

fn heap_push(inout h: List[HeapItem], inout hlen: USize, item: HeapItem) {
  var i = hlen
  hlen += 1usize
  if i >= #h {
    (inout h).push(item)
  } else {
    h[i] = item
  }
  while i > 0usize {
    let p = (i - 1usize) >> 1usize
    if h[p].dist <= item.dist { break }
    h[i] = h[p]
    i = p
  }
  h[i] = item
}

fn main() io {
  var h: List[HeapItem] = []
  var hlen = 0usize
  var ht: List[U32] = []
  var k = 0usize
  while k < 16usize { (inout ht).push(0u32); k += 1usize }
  var i = 10u32
  while i > 0u32 {
    heap_push(inout h, inout hlen, HeapItem(dist: i * 3u32, node: i, extra: i + 1u32))
    ht[to_usize((i * 7u32) & 15u32)] = i
    i -= 1u32
  }
  var sum = 0u32
  for x in ht { sum += x }
  println("{h[0usize].dist}:{h[0usize].node}:{hlen}:{sum}")
}
'''
    check_parity(compiler, work, "order_asn", src, expected="3:1:10:55")

    # Verify OOB trap preserved on fused aggregate store
    src_oob = r'''module t_order_asn_oob
use std.io (println)
struct Pair { a: U32, b: U32, c: U32 }
fn main() io {
  var xs: List[Pair] = [Pair(a: 1u32, b: 2u32, c: 3u32)]
  var idx = 5usize
  xs[idx] = xs[0usize]
  println("{xs[0usize].a}")
}
'''
    _, err_oob, _ = build_and_run(compiler, work, "order_asn_oob", src_oob, ["--release", "--strip"], expect_rc=101)
    assert "out of bounds" in err_oob.lower(), err_oob


def test_while_pf_reg_and_byte_copy_match(compiler: str, work: Path) -> None:
    src = r'''module t_pf_copy_match
use std.io (println)
use std.rt (to_u8, to_int)

struct Parser {
  buf: Bytes
  pos: USize
}

fn skip_ws_and_count(inout p: Parser) -> Int {
  var cnt = 0
  while p.pos < #p.buf {
    let ch = p.buf[p.pos]
    if ch == 32u8 || ch == 9u8 {
      p.pos += 1usize
    } else if ch == 33u8 {
      return cnt + 100
    } else {
      cnt += to_int(ch)
      p.pos += 1usize
    }
  }
  cnt
}

@inline(never)
fn match_len(ref a: Bytes, p1: USize, ref b: Bytes, p2: USize, lim: USize) -> USize {
  var k = 0usize
  while k < lim && a[p1 + k] == b[p2 + k] {
    k += 1usize
  }
  k
}

@inline(never)
fn copy_distinct(inout dst: Bytes, dp: USize, ref src: Bytes, sp: USize, len: USize) {
  var k = 0usize
  while k < len {
    dst[dp + k] = src[sp + k]
    k += 1usize
  }
}

@inline(never)
fn copy_rle_self(inout dst: Bytes, op: USize, mp: USize, len: USize) {
  var k = 0usize
  while k < len {
    dst[op + k] = dst[mp + k]
    k += 1usize
  }
}

fn main() io {
  var p = Parser(buf: b"  abc\t!xyz", pos: 0usize)
  let c1 = skip_ws_and_count(inout p)
  let pos1 = p.pos
  p.pos += 1usize
  let c2 = skip_ws_and_count(inout p)

  // Byte match scan across 0..25 bytes (tests 8B XOR + bsf64 + tail)
  let s1 = b"0123456789abcdefXYZ123456"
  let s2 = b"0123456789abcdefX_Z123456"
  let m1 = match_len(ref s1, 0usize, ref s2, 0usize, 25usize)
  let m2 = match_len(ref s1, 0usize, ref s2, 0usize, 10usize)
  let m3 = match_len(ref s1, 17usize, ref s2, 17usize, 5usize)

  // Distinct copy + overlapping self-copy for dist = 1..13
  var buf: Bytes = b""
  var i = 0usize
  while i < 200usize { (inout buf).push(0u8); i += 1usize }
  let seed = b"ABCDEFGHIJKLM"
  copy_distinct(inout buf, 0usize, ref seed, 0usize, 13usize)
  var hash = 0
  var dist = 1usize
  while dist <= 13usize {
    copy_distinct(inout buf, 0usize, ref seed, 0usize, 13usize)
    copy_rle_self(inout buf, 13usize, 13usize - dist, 37usize)
    var j = 0usize
    while j < 50usize {
      hash = (hash * 31 + to_int(buf[j])) % 1000000007
      j += 1usize
    }
    dist += 1usize
  }
  println("{c1}:{pos1}:{c2}:{m1}:{m2}:{m3}:{hash}")
}
'''
    check_parity(compiler, work, "pf_copy_match", src)


def test_arx_xorshift_dead_zero_and_option(compiler: str, work: Path) -> None:
    src = r'''module t_arx_dz
use std.io (println)
use std.rt (to_u32, to_u64, wrapping_add)

fn rotr32(x: U32, n: U32) -> U32 { (x >> n) | (x << (32u32 - n)) }

@inline(never)
fn mix_block(inout cv: [U32; 8], ref m: [U32; 16]) {
  var s0 = cv[0usize]
  var s1 = cv[1usize]
  var s2 = cv[2usize]
  var s3 = cv[3usize]
  var s4 = cv[4usize]
  var s5 = cv[5usize]
  var s6 = cv[6usize]
  var s7 = cv[7usize]
  var r = 0usize
  while r < 4usize {
    s0 = wrapping_add(wrapping_add(s0, s4), m[r * 2usize])
    s7 = rotr32(s7 ^ s0, 16u32)
    s4 = wrapping_add(s4, s7)
    s1 = rotr32(s1 ^ s4, 12u32)
    s2 = wrapping_add(wrapping_add(s2, s6), m[r * 2usize + 1usize])
    s5 = rotr32(s5 ^ s2, 8u32)
    s6 = wrapping_add(s6, s5)
    s3 = rotr32(s3 ^ s6, 7u32)
    r += 1usize
  }
  cv[0usize] = s0; cv[1usize] = s1; cv[2usize] = s2; cv[3usize] = s3
  cv[4usize] = s4; cv[5usize] = s5; cv[6usize] = s6; cv[7usize] = s7
}

fn fill_schedule(inout w: [U32; 64]) {
  var i = 16usize
  while i < 64usize {
    w[i] = wrapping_add(wrapping_add(rotr32(w[i - 2usize], 17u32), w[i - 7usize]), wrapping_add(rotr32(w[i - 15usize], 7u32), w[i - 16usize]))
    i += 1usize
  }
}

@inline(never)
fn run_dead_zero_patterns(seed: U32) -> U32 {
  // Pattern 2: fill [0..16] + trailing call filling [16..64]
  var w: [U32; 64] = [0u32; 64]
  var i = 0usize
  while i < 16usize {
    w[i] = wrapping_add(seed, to_u32(i * 13usize))
    i += 1usize
  }
  fill_schedule(inout w)

  // Pattern 1: stack push/pop paired with var sp = 0
  var st: [U32; 64] = [0u32; 64]
  var sp = 0usize
  st[sp] = w[63usize]
  sp += 1usize
  var acc = 0u32
  while sp > 0usize {
    sp -= 1usize
    let v = st[sp]
    acc = wrapping_add(acc, v)
    if v > 1000u32 && sp < 60usize {
      st[sp] = v >> 2u32
      sp += 1usize
    }
  }
  acc
}

fn maybe_val(k: Int) -> Option[Int] {
  if (k & 1) == 0 { Option.some(k * 11) } else { Option.none }
}

fn main() io {
  var x = 0x123456789abcdef0u64
  var i = 0
  while i < 20 {
    x = x ^ (x << 13u64)
    x = x ^ (x >> 7u64)
    x = x ^ (x << 17u64)
    i += 1
  }
  var cv: [U32; 8] = [1u32, 2u32, 3u32, 4u32, 5u32, 6u32, 7u32, 8u32]
  var m: [U32; 16] = [0u32; 16]
  var j = 0usize
  while j < 16usize { m[j] = to_u32(j * 97usize + 3usize); j += 1usize }
  mix_block(inout cv, ref m)
  let dz = run_dead_zero_patterns(cv[0usize])
  var opt_sum = 0
  i = 0
  while i < 10 {
    match maybe_val(i) {
      .some(v) { opt_sum += v }
      .none { opt_sum += 1 }
    }
    i += 1
  }
  println("{x}:{cv[0usize]}:{cv[7usize]}:{dz}:{opt_sum}")
}
'''
    check_parity(compiler, work, "arx_dz", src, also_dwarf=True)


def test_adversarial_soundness_regressions(compiler: str, work: Path) -> None:
    # Covers all 8 adversarial findings from Wave-8B audit (#382):
    # 1. Box.get() UAF on reassigned var Box
    # 2. Cross-inline zero-copy forwarding aliasing inout param (whole struct + nested field)
    # 3. Cross-inline caller-saved XMM/SROA/alias_ref clobber across calls & later args
    # 4. while p.pos < n: ASN_EQ binary RHS, inline_depth > 0, and non-hoisted List write
    # 5. elem_cse conditional guard in loop body (no speculative OOB panic)
    # 6. u32_bce_arr stmt 0 mutating cur before 4-byte load (must trap OOB)
    # 7. find_while_shift_guard compound final stmt mutating j + non-hoisted List write (must trap OOB / preserve RSI)
    # 8. Dead-zero-init elision Pattern 2 with early break (no uninitialized stack garbage)
    src = r'''module t_adv_sound
use std.io (println)
use std.rt (f64_to_int, to_f64, to_int, to_u32, to_u64, to_u8, to_usize)

struct Payload { a: Int, b: Int, c: Int }
struct Vec3 { x: F64, y: F64, z: F64 }
struct Outer { tag: Int, inner: Vec3 }
struct PairF { a: F64, b: F64 }
struct Vec4 { a: U64, b: U64, c: U64, d: U64 }
struct Parser { pos: USize, acc: U64 }
struct Sink { out: List[U8] }

@inline(never)
fn drop_and_read(ref p: Payload, inout bx: Box[Payload]) -> Int {
  bx = Box.new(Payload(a: 666690, b: 1, c: 2))
  let tmp = Box.new(Payload(a: 555580, b: 3, c: 4))
  let _ = tmp
  p.a + bx.get().a
}

@inline(never)
fn replace_bx(inout bx: Box[Payload]) -> Int {
  bx = Box.new(Payload(a: 777, b: 8, c: 9))
  let tmp = Box.new(Payload(a: 555580, b: 10, c: 11))
  let _ = tmp
  bx.get().a
}

@inline(never)
fn read_p(ref p: Payload, other: Int) -> Int { p.a + other }

@inline(never)
fn check_box_get_uaf() -> Int {
  var bx = Box.new(Payload(a: 65, b: 2, c: 3))
  let r1 = drop_and_read(ref bx.get(), inout bx)
  var bx2 = Box.new(Payload(a: 66, b: 4, c: 5))
  let r2 = read_p(ref bx2.get(), replace_bx(inout bx2))
  r1 + r2
}

@inline(always)
fn step_vec(inout dst: Vec3, src: Vec3) {
  dst.x = 0.0
  dst.y = src.x + 1.0
  dst.z = src.y + src.z
}

@inline(always)
fn step_outer(inout o: Outer, src: Vec3) {
  o.inner.x = 0.0
  o.inner.y = src.x + 2.0
  o.inner.z = src.y + src.z
}

@inline(never)
fn check_inline_inout_alias() -> Int {
  var v = Vec3(x: 10.0, y: 20.0, z: 30.0)
  step_vec(inout v, v)
  var o = Outer(tag: 1, inner: Vec3(x: 10.0, y: 20.0, z: 30.0))
  step_outer(inout o, o.inner)
  f64_to_int(v.x * 1000.0 + v.y * 100.0 + v.z + o.inner.y * 10.0 + o.inner.z)
}

@inline(never)
fn clobber_all_xmm(y: F64) -> F64 {
  var a0 = y + 1.0; var a1 = y + 2.0; var a2 = y + 3.0; var a3 = y + 4.0
  var a4 = y + 5.0; var a5 = y + 6.0; var a6 = y + 7.0; var a7 = y + 8.0
  var a8 = y + 9.0; var a9 = y + 10.0; var a10 = y + 11.0; var a11 = y + 12.0
  a0 * 0.5 + a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8 + a9 + a10 + a11
}

@inline(never)
fn clobber_gprs(k: U64) -> U64 {
  var r0 = k * 3u64 + 1u64
  var r1 = k * 5u64 + 2u64
  var r2 = k * 7u64 + 3u64
  var r3 = k * 11u64 + 4u64
  var r4 = k * 13u64 + 5u64
  var r5 = k * 17u64 + 6u64
  var r6 = k * 19u64 + 7u64
  (r0 ^ r1) + (r2 ^ r3) + (r4 ^ r5) + r6
}

@inline(always)
fn use_x_after_call(x: F64, y: F64) -> F64 {
  let c = clobber_all_xmm(y)
  x + c
}

@inline(always)
fn use_pair_after_call(pf: PairF, y: F64) -> F64 {
  let c = clobber_all_xmm(y)
  pf.a + pf.b + c
}

@inline(always)
fn use_vec4_after_call(v: Vec4, k: U64) -> U64 {
  let c = clobber_gprs(k)
  v.a + v.b + v.c + v.d + c
}

@inline(always)
fn pair_dot(a: PairF, b: PairF) -> F64 { a.a * b.a + a.b * b.b }

@inline(never)
fn make_pair_clobber(y: F64) -> PairF {
  let c = clobber_all_xmm(y)
  PairF(a: c * 0.25, b: y + 1.0)
}

@inline(never)
fn check_inline_caller_saved(ref vs: List[Vec4]) -> Int {
  var acc_f = 0.0
  var acc_u = 0u64
  var i = 0usize
  while i < #vs {
    let x = to_f64(i) + 1.5
    acc_f += use_x_after_call(x, 2.0)
    let pf = PairF(a: x, b: x * 2.0)
    acc_f += use_pair_after_call(pf, 3.0)
    acc_f += pair_dot(pf, make_pair_clobber(4.0))
    let v = vs[i]
    acc_u += use_vec4_after_call(v, to_u64(i + 1usize))
    i += 1usize
  }
  f64_to_int(acc_f) + to_int(acc_u & 0xffffu64)
}

@inline(always)
fn pf_inline_step(inout p: Parser, ref data: Bytes) -> U64 {
  let n = #data
  var sum = 0u64
  while p.pos < n {
    let b = data[p.pos]
    sum += to_u64(b)
    let nxt = p.pos + 2usize
    p.pos = nxt
  }
  sum
}

@inline(never)
fn check_pf_reg_cases(ref data: Bytes) -> U64 {
  let n = #data
  // (a) ASN_EQ with binary RHS
  var p1 = Parser(pos: 0usize, acc: 0u64)
  while p1.pos < n {
    let b = data[p1.pos]
    p1.acc += to_u64(b)
    p1.pos = p1.pos + 2usize
  }
  // (b) inlined loop updating p.pos via ASN_EQ
  var p2 = Parser(pos: 0usize, acc: 0u64)
  let s2 = pf_inline_step(inout p2, ref data)
  // (c) non-hoisted List write inside loop (CoW must not clobber RDI/RSI)
  var sink = Sink(out: [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8])
  let shared = sink.out
  var p3 = Parser(pos: 0usize, acc: 0u64)
  while p3.pos < n {
    let b = data[p3.pos]
    sink.out[p3.pos & 7usize] = b
    p3.acc += to_u64(b)
    p3.pos += 1usize
  }
  let _ = shared
  p1.acc + s2 + p3.acc + to_u64(sink.out[3usize])
}

@inline(never)
fn maybe_f(i: USize) -> Option[F64] {
  if i < 4usize { Option.some(0.0) } else { Option.none }
}

@inline(never)
fn check_elem_cse_cond() -> Int {
  var arr: [Vec3; 4] = [
    Vec3(x: 1.0, y: 2.0, z: 3.0),
    Vec3(x: 4.0, y: 5.0, z: 6.0),
    Vec3(x: 7.0, y: 8.0, z: 9.0),
    Vec3(x: 10.0, y: 11.0, z: 12.0),
  ]
  var sum = 0.0
  var i = 0usize
  while i < 8usize {
    arr[0usize].z += 1.0
    if i < 4usize {
      sum += arr[i].x + arr[i].y + arr[i].z
    }
    i += 1usize
  }
  i = 0usize
  while i < 8usize {
    let v = (if i >= 4usize { break } else { 0.0 }) + arr[i].x + arr[i].y
    arr[0usize].z += 1.0
    sum += v
    i += 1usize
  }
  i = 0usize
  while i < 8usize {
    let v = (maybe_f(i) else { break }) + arr[i].x + arr[i].y
    arr[0usize].z += 1.0
    sum += v
    i += 1usize
  }
  f64_to_int(sum)
}

@inline(never)
fn check_shift_cow_rsi() -> U64 {
  var sieve: List[U8] = [0u8, 0u8, 0u8, 0u8]
  var other: List[U8] = [1u8, 2u8, 3u8, 4u8]
  let aliased = other
  let lim = 24usize
  var j = 0usize
  while j < lim {
    let b = sieve[j >> 3usize]
    other[j & 3usize] = b | 1u8
    sieve[j >> 3usize] = b | 2u8
    j += 8usize
  }
  let _ = aliased
  to_u64(sieve[0usize]) + to_u64(sieve[1usize]) + to_u64(other[0usize])
}

@inline(never)
fn dirty_stack() -> U64 {
  var junk: [U64; 64] = [0x123456789abcdef0u64; 64]
  junk[0usize] ^ junk[63usize]
}

@inline(never)
fn check_dead_zero_early_break() -> U64 {
  var arr: [U64; 32] = [0u64; 32]
  var i = 0usize
  while i < 32usize {
    break
    arr[i] = 1u64
    i += 1usize
  }
  var sum = 0u64
  var k = 0usize
  while k < 32usize {
    sum += arr[k]
    k += 1usize
  }
  sum
}

fn main() io {
  let _ = dirty_stack()
  let r1 = check_box_get_uaf()
  let r2 = check_inline_inout_alias()
  var vs: List[Vec4] = [
    Vec4(a: 10u64, b: 20u64, c: 30u64, d: 40u64),
    Vec4(a: 100u64, b: 200u64, c: 300u64, d: 400u64),
  ]
  let r3 = check_inline_caller_saved(ref vs)
  var data: Bytes = b"abcdefgh"
  let r4 = check_pf_reg_cases(ref data)
  let r5 = check_elem_cse_cond()
  let r6 = check_shift_cow_rsi()
  let r7 = check_dead_zero_early_break()
  println("{r1}:{r2}:{r3}:{r4}:{r5}:{r6}:{r7}")
}
'''
    check_parity(compiler, work, "adv_sound", src, check_leaks=True)

    # Finding #6 negative trap: u32_bce_arr stmt 0 mutates cur before 4-byte load -> MUST trap OOB!
    src_u32_oob = r'''module t_adv_u32_oob
use std.io (println)
use std.rt (to_u32)

@inline(never)
fn bad_u32(ref buf: Bytes) -> U32 {
  let n = #buf
  var cur = 0usize
  var acc = 0u32
  while cur + 4usize <= n {
    if cur < n {
      cur += 100usize
      let w = to_u32(buf[cur]) | (to_u32(buf[cur + 1usize]) << 8u32) | (to_u32(buf[cur + 2usize]) << 16u32) | (to_u32(buf[cur + 3usize]) << 24u32)
      acc = acc ^ w
    }
    cur += 4usize
  }
  acc
}

fn main() io {
  var buf: Bytes = b"01234567"
  println("{bad_u32(ref buf)}")
}
'''
    _, err_u32, _ = build_and_run(compiler, work, "adv_u32_oob", src_u32_oob, ["--release", "--strip"], expect_rc=101)
    assert "out of bounds" in err_u32.lower(), err_u32

    # Finding #7 negative trap: shift guard compound final stmt mutates j before indexing -> MUST trap OOB!
    src_sh_oob = r'''module t_adv_sh_oob
use std.io (println)
use std.rt (to_u64)

@inline(never)
fn bad_shift(ref arr: List[U8]) -> U64 {
  let lim = 16usize
  var j = 0usize
  var acc = 0u64
  while j < lim {
    let b = arr[j >> 3usize]
    acc += to_u64(b)
    if j == 0usize {
      j += 10000usize
      let bad = arr[j >> 3usize]
      acc += to_u64(bad)
    } else {
      j += 8usize
    }
  }
  acc
}

fn main() io {
  let arr: List[U8] = [1u8, 2u8, 3u8, 4u8]
  println("{bad_shift(ref arr)}")
}
'''
    _, err_sh, _ = build_and_run(compiler, work, "adv_sh_oob", src_sh_oob, ["--release", "--strip"], expect_rc=101)
    assert "out of bounds" in err_sh.lower(), err_sh


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=os.environ.get("SWEAT_COMPILER", str(ROOT / "build" / "sweat-stage2")))
    args = ap.parse_args()
    compiler = str(Path(args.compiler).resolve())
    assert Path(compiler).is_file(), f"compiler not found: {compiler}"

    tests = [
        ("closure_regalloc_unlock", test_closure_regalloc_unlock),
        ("ref_match_borrow_and_lean_box", test_ref_match_borrow_and_lean_box),
        ("mt_box_tls_slab", test_mt_box_tls_slab),
        ("offset_bce_axpy_cow_and_shift_trap", test_offset_bce_axpy_cow_and_shift_trap),
        ("xmm_peepholes_and_math", test_xmm_peepholes_and_math),
        ("rmw_4byte_load_and_u32_bce", test_rmw_4byte_load_and_u32_bce),
        ("sroa_alias_ref_and_agg_args", test_sroa_alias_ref_and_agg_args),
        ("order_assign_fusion_and_traps", test_order_assign_fusion_and_traps),
        ("while_pf_reg_and_byte_copy_match", test_while_pf_reg_and_byte_copy_match),
        ("arx_xorshift_dead_zero_and_option", test_arx_xorshift_dead_zero_and_option),
        ("adversarial_soundness_regressions", test_adversarial_soundness_regressions),
    ]
    with tempfile.TemporaryDirectory(prefix="sweat_hbench_cg_") as td:
        work = Path(td)
        for name, fn in tests:
            fn(compiler, work)
            print(f"PASS {name}")
    print(f"test_hbench_codegen: {len(tests)}/{len(tests)} passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
