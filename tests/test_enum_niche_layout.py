#!/usr/bin/env python3
"""Tests for compact 1-byte enum discriminants and Option niche packing
across x86-64, AArch64 (QEMU), and Wasm32 (Node), including --check-leaks
and --verify-codegen."""

import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMPILER = os.path.join(ROOT, "build", "sweat-stage2")
if not os.path.exists(COMPILER):
    COMPILER = os.path.join(ROOT, "sweat")

QEMU_A64 = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
NODE = shutil.which("node")


def gen_e256_and_e257():
    v256 = "\n  ".join(f"V{i}" for i in range(256))
    v257 = "\n  ".join(f"W{i}" for i in range(257))
    return f"enum E256 {{\n  {v256}\n}}\nenum E257 {{\n  {v257}\n}}\n"


PORTABLE_SRC = r"""module niche_portable
use std.io (println)
use std.rt (hash_val, to_int, to_u8, checked_add)

""" + gen_e256_and_e257() + r"""
enum Ordering {
  less
  equal
  greater
}

enum Color {
  Red
  Green
  Blue
}

@repr(C)
enum CColor {
  CRed
  CGreen
  CBlue
}

enum SmallPayload {
  A(U8)
  B
}
enum MedPayload {
  A(U16)
  B(U8)
}
enum BigPayload {
  A(Int)
  B
}

@repr(C)
enum CSmall {
  CA(U8)
  CB
}

struct PackedMix {
  a: Color
  b: Option[Bool]
  c: U8
  d: Option[U8]
}

struct OptExtent[T] {
  buf: [U8; @size_of(Option[T])]
}

struct OrdVal {
  x: Int
}
impl OrdVal {
  fn cmp(ref self, ref other: OrdVal) -> Ordering {
    if self.x < other.x { Ordering.less }
    else if self.x > other.x { Ordering.greater }
    else { Ordering.equal }
  }
}

struct BoolIter {
  idx: Int
}
impl BoolIter {
  fn next(inout self) -> Option[Bool] {
    if self.idx == 0 { self.idx += 1; Option.some(false) }
    else if self.idx == 1 { self.idx += 1; Option.some(true) }
    else if self.idx == 2 { self.idx += 1; Option.some(false) }
    else { Option.none }
  }
}

struct CharIter {
  idx: Int
}
impl CharIter {
  fn next(inout self) -> Option[Char] {
    if self.idx == 0 { self.idx += 1; Option.some('\0') }
    else if self.idx == 1 { self.idx += 1; Option.some('Z') }
    else { Option.none }
  }
}

struct BoxIter {
  idx: Int
}
impl BoxIter {
  fn next(inout self) -> Option[Box[String]] {
    if self.idx == 0 { self.idx += 1; Option.some(Box.new("alpha" + "1")) }
    else if self.idx == 1 { self.idx += 1; Option.some(Box.new("beta" + "2")) }
    else { Option.none }
  }
}

type IntFn = fn(Int) -> Int

struct ErrA { code: U8 }
struct ErrB { code: U16 }

struct NoEq {
  v: Int
  w: U8
}

@inline(never)
fn dirty_stack_noise(seed: U8) -> U8 {
  var buf: [U8; 256] = [seed; 256]
  var acc: U8 = 0u8
  for i in 0usize..256usize {
    buf[i] = seed ^ to_u8(i & 255usize)
    acc = acc ^ buf[i]
  }
  acc
}

@inline(never)
fn check_none_eq_inner(
  b_none: Option[Bool], b_false: Option[Bool], b_true: Option[Bool],
  c_none: Option[Char], c_nul: Option[Char],
  u_none: Option[U8], u_zero: Option[U8], u_hi: Option[U8],
  nb_none: Option[Option[Bool]], nb_some_none: Option[Option[Bool]], nb_some_false: Option[Option[Bool]],
  bx_none: Option[Box[Int]], bx_some: Option[Box[Int]],
  fn_none: Option[fn(Int) -> Int], fn_some: Option[fn(Int) -> Int],
  ne_none: Option[NoEq], ne_some: Option[NoEq]
) -> Int {
  var hits = 0
  // Option[Bool] (1B NICHE_BOOL = 2u8)
  assert b_none == Option.none
  assert !(b_none != Option.none)
  assert b_false != Option.none
  assert !(b_false == Option.none)
  assert b_true != Option.none
  assert !(b_true == Option.none)
  if b_none == Option.none { hits += 1 }
  if b_false != Option.none { hits += 1 }
  if b_true == Option.none { hits += 100 }

  // Option[Char] (4B NICHE_CHAR = 0x110000u32)
  assert c_none == Option.none
  assert !(c_none != Option.none)
  assert c_nul != Option.none
  assert !(c_nul == Option.none)
  if c_none == Option.none { hits += 1 }
  if c_nul != Option.none { hits += 1 }

  // Option[U8] (2B 1B-tag; dirty adjacent stack bytes must not poison == Option.none!)
  assert u_none == Option.none
  assert !(u_none != Option.none)
  assert u_zero != Option.none
  assert !(u_zero == Option.none)
  assert u_hi != Option.none
  assert !(u_hi == Option.none)
  if u_none == Option.none { hits += 1 }
  if u_zero != Option.none { hits += 1 }

  // Option[Option[Bool]] (2B 1B-tag around NICHE_BOOL)
  assert nb_none == Option.none
  assert !(nb_none != Option.none)
  assert nb_some_none != Option.none
  assert !(nb_some_none == Option.none)
  assert nb_some_false != Option.none
  assert !(nb_some_false == Option.none)
  if nb_none == Option.none { hits += 1 }
  if nb_some_none != Option.none { hits += 1 }

  // Option[Box[Int]] (8B NICHE_PTR = 0u64)
  assert bx_none == Option.none
  assert !(bx_none != Option.none)
  assert bx_some != Option.none
  assert !(bx_some == Option.none)
  if bx_none == Option.none { hits += 1 }
  if bx_some != Option.none { hits += 1 }

  // Option[fn(Int) -> Int] (16B NICHE_PTR = null fn_ptr)
  assert fn_none == Option.none
  assert !(fn_none != Option.none)
  assert fn_some != Option.none
  assert !(fn_some == Option.none)
  if fn_none == Option.none { hits += 1 }
  if fn_some != Option.none { hits += 1 }

  // Option[NoEq] (non-Eq struct payload; tag-only == Option.none must work)
  assert ne_none == Option.none
  assert !(ne_none != Option.none)
  assert ne_some != Option.none
  assert !(ne_some == Option.none)
  if ne_none == Option.none { hits += 1 }
  if ne_some != Option.none { hits += 1 }

  hits
}

fn check_option_none_eq_dirty_stack() {
  let noise = dirty_stack_noise(0xaau8)
  assert noise == noise
  // Local stack slots placed right after dirty_stack_noise so uninitialized
  // adjacent bytes contain non-zero garbage.
  let b0: Option[Bool] = Option.none
  let b1: Option[Bool] = Option.some(false)
  let b2: Option[Bool] = Option.some(true)
  let c0: Option[Char] = Option.none
  let c1: Option[Char] = Option.some('\0')
  let u0: Option[U8] = Option.none
  let u1: Option[U8] = Option.some(0u8)
  let u2: Option[U8] = Option.some(255u8)
  let nb0: Option[Option[Bool]] = Option.none
  let nb1: Option[Option[Bool]] = Option.some(Option.none)
  let nb2: Option[Option[Bool]] = Option.some(Option.some(false))
  let bx0: Option[Box[Int]] = Option.none
  let bx1: Option[Box[Int]] = Option.some(Box.new(77))
  let f0: Option[fn(Int) -> Int] = Option.none
  let f1: Option[fn(Int) -> Int] = Option.some(fn(x: Int) -> Int { x + 1 })
  let ne0: Option[NoEq] = Option.none
  let ne1: Option[NoEq] = Option.some(NoEq(v: 9, w: 3u8))

  // Also test directly on local stack slots (not only via params)
  assert b0 == Option.none && b1 != Option.none && b2 != Option.none
  assert c0 == Option.none && c1 != Option.none
  assert u0 == Option.none && u1 != Option.none && u2 != Option.none
  assert nb0 == Option.none && nb1 != Option.none && nb2 != Option.none
  assert bx0 == Option.none && bx1 != Option.none
  assert f0 == Option.none && f1 != Option.none
  assert ne0 == Option.none && ne1 != Option.none
  assert Option[U8].none == u0 && Option[U8].none != u1
  assert Option[Bool].none == b0 && Option[Bool].none != b1
  assert Option[NoEq].none == ne0 && Option[NoEq].none != ne1

  let hits = check_none_eq_inner(
    b0, b1, b2, c0, c1, u0, u1, u2, nb0, nb1, nb2, bx0, bx1, f0, f1, ne0, ne1
  )
  assert hits == 14
}

@inline(never)
fn ret_opt_bool(mode: Int) -> Option[Bool] {
  if mode == 0 { Option.none }
  else if mode == 1 { Option.some(false) }
  else { Option.some(true) }
}

@inline(never)
fn ret_opt_char(mode: Int) -> Option[Char] {
  if mode == 0 { Option.none }
  else if mode == 1 { Option.some('\0') }
  else { Option.some('Q') }
}

@inline(never)
fn ret_opt_i8(mode: Int) -> Option[I8] {
  if mode == 0 { Option.none }
  else { Option.some(-5i8) }
}

@inline(never)
fn ret_opt_i16(mode: Int) -> Option[I16] {
  if mode == 0 { Option.none }
  else { Option.some(-1234i16) }
}

@inline(never)
fn ret_opt_i32(mode: Int) -> Option[I32] {
  if mode == 0 { Option.none }
  else { Option.some(-99999i32) }
}

@inline(never)
fn ret_opt_box(mode: Int) -> Option[Box[String]] {
  if mode == 0 { Option.none }
  else { Option.some(Box.new("owned_" + "heap")) }
}

@inline(never)
fn ret_opt_fn(mode: Int, tag: String) -> Option[fn(Int) -> Int] {
  if mode == 0 { Option.none }
  else {
    let n = to_int(#tag)
    Option.some(fn(x: Int) -> Int { x + n })
  }
}

@inline(never)
fn try_opt_bool(mode: Int) -> Option[Bool] {
  let b = ret_opt_bool(mode)?
  Option.some(!b)
}

@inline(never)
fn try_opt_char(mode: Int) -> Option[Char] {
  let c = ret_opt_char(mode)?
  Option.some(c)
}

@inline(never)
fn try_opt_box(mode: Int) -> Option[Int] {
  let bx = ret_opt_box(mode)?
  Option.some(to_int(#bx.get()))
}

@inline(never)
fn fails_opt_bool(mode: Int) fails String -> Option[Bool] {
  if mode == 9 { fail "boom" }
  ret_opt_bool(mode)
}

@inline(never)
fn fails_errset(mode: Int) fails { ErrA, ErrB } -> U8 {
  if mode == 1 { fail ErrA(code: 7u8) }
  if mode == 2 { fail ErrB(code: 900u16) }
  42u8
}

@inline(never)
fn color_code(c: Color) -> Int {
  match c {
    .Red { 10 }
    .Green { 20 }
    .Blue { 30 }
  }
}

@inline(never)
fn e256_code(v: E256) -> Int {
  match v {
    .V0 { 0 }
    .V1 { 1 }
    .V2 { 2 }
    .V3 { 3 }
    .V4 { 4 }
    .V5 { 5 }
    .V255 { 255 }
    _ { -1 }
  }
}

@inline(never)
fn e257_code(v: E257) -> Int {
  match v {
    .W0 { 0 }
    .W255 { 255 }
    .W256 { 256 }
    _ { -1 }
  }
}

@inline(never)
fn take_two_colors(a: Color, b: Color, c: Option[Bool], d: Option[U8]) -> Int {
  let s1 = color_code(a) + color_code(b) * 10
  let s2 = if c.unwrap_or(false) { 1000 } else { 0 }
  let s3 = to_int(d.unwrap_or(0u8))
  s1 + s2 + s3
}

fn check_layout() {
  assert @size_of(Color) == 1
  assert @align_of(Color) == 1
  assert @size_of(E256) == 1
  assert @align_of(E256) == 1
  assert @size_of(E257) == 4
  assert @align_of(E257) == 4
  assert @size_of(CColor) == 4
  assert @align_of(CColor) == 4
  assert @size_of(SmallPayload) == 2
  assert @align_of(SmallPayload) == 1
  assert @size_of(MedPayload) == 4
  assert @align_of(MedPayload) == 2
  assert @size_of(BigPayload) == 16
  assert @align_of(BigPayload) == 8
  assert @size_of(CSmall) == 8
  assert @align_of(CSmall) == 4
  assert @size_of(Ordering) == 1
  assert @align_of(Ordering) == 1

  assert @size_of(Option[Bool]) == 1
  assert @align_of(Option[Bool]) == 1
  assert @size_of(Option[Char]) == 4
  assert @align_of(Option[Char]) == 4
  assert @size_of(Option[U8]) == 2
  assert @align_of(Option[U8]) == 1
  assert @size_of(Option[U16]) == 4
  assert @align_of(Option[U16]) == 2
  assert @size_of(Option[I32]) == 8
  assert @align_of(Option[I32]) == 4
  assert @size_of(Option[Int]) == 16
  assert @align_of(Option[Int]) == 8
  assert @size_of(Option[Unit]) == 1
  assert @align_of(Option[Unit]) == 1
  assert @size_of(Option[Box[Int]]) == 8
  assert @align_of(Option[Box[Int]]) == 8
  assert @size_of(Option[fn(Int) -> Int]) == 16
  assert @align_of(Option[fn(Int) -> Int]) == 8
  assert @size_of(Option[List[Int]]) == 32
  assert @align_of(Option[List[Int]]) == 8
  assert @size_of(Option[Bytes]) == 32
  assert @align_of(Option[Bytes]) == 8
  assert @size_of(Option[String]) == 24
  assert @align_of(Option[String]) == 8
  assert @size_of(Option[Option[Bool]]) == 2
  assert @align_of(Option[Option[Bool]]) == 1
  assert @size_of(Result[U8, U8]) == 2
  assert @align_of(Result[U8, U8]) == 1
  assert @size_of(Result[Unit, Unit]) == 1
  assert @align_of(Result[Unit, Unit]) == 1
  assert @size_of(PackedMix) == 5
  assert @align_of(PackedMix) == 1

  // Comptime reflection consistency in array extents
  let a1: [U8; @size_of(Option[Bool])] = [1u8]
  let a2: [U8; @size_of(Option[Char])] = [1u8, 2u8, 3u8, 4u8]
  let a3: [U8; @size_of(Option[Box[Int]])] = [0u8; 8]
  let a4: [U8; @size_of(Color)] = [9u8]
  assert #a1 == 1usize
  assert #a2 == 4usize
  assert #a3 == 8usize
  assert #a4 == 1usize
  assert @size_of(OptExtent[Bool]) == 1
  assert @size_of(OptExtent[Char]) == 4
  assert @size_of(OptExtent[Box[Int]]) == 8
  assert @size_of(OptExtent[U8]) == 2
}

fn check_option_bool() {
  let o0 = ret_opt_bool(0)
  let o1 = ret_opt_bool(1)
  let o2 = ret_opt_bool(2)
  assert o0.is_none()
  assert !o0.is_some()
  assert o1.is_some()
  assert !o1.is_none()
  assert o2.is_some()
  assert o0.unwrap_or(true) == true
  assert o1.unwrap_or(true) == false
  assert o2.unwrap_or(false) == true
  assert ret_opt_bool(0).unwrap_or(true) == true
  assert ret_opt_bool(1).unwrap_or(true) == false
  assert ret_opt_bool(2).unwrap_or(false) == true

  let e0 = ret_opt_bool(0) else { true }
  let e1 = ret_opt_bool(1) else { true }
  let e2 = ret_opt_bool(2) else { false }
  assert e0 == true && e1 == false && e2 == true

  assert o0 == Option.none
  assert o0 != o1
  assert o1 != o2
  assert o1 == Option.some(false)
  assert o2 == Option.some(true)
  assert hash_val(o0) != hash_val(o1)

  // ARRAY_REP_NONE MUST NOT zero-fill Option[Bool] (0 == some(false)!)
  var arr: [Option[Bool]; 16] = [Option.none; 16]
  for i in 0usize..16usize {
    assert arr[i].is_none()
    assert !arr[i].is_some()
  }
  arr[3] = Option.some(false)
  arr[7] = Option.some(true)
  assert arr[2].is_none()
  assert arr[3] == Option.some(false)
  assert arr[7] == Option.some(true)
  assert arr[8].is_none()

  // Try operator on Option[Bool] and fails -> Option[Bool]
  assert try_opt_bool(0).is_none()
  assert try_opt_bool(1) == Option.some(true)
  assert try_opt_bool(2) == Option.some(false)
  let fb0 = fails_opt_bool(0) else { Option.some(true) }
  let fb1 = fails_opt_bool(1) else { Option.some(true) }
  let fb9 = fails_opt_bool(9) else { Option.some(true) }
  assert fb0.is_none()
  assert fb1 == Option.some(false)
  assert fb9 == Option.some(true)

  // Nested Option[Option[Bool]]
  let n0: Option[Option[Bool]] = Option.none
  let n1: Option[Option[Bool]] = Option.some(Option.none)
  let n2: Option[Option[Bool]] = Option.some(Option.some(false))
  let n3: Option[Option[Bool]] = Option.some(Option.some(true))
  assert n0 != n1 && n1 != n2 && n2 != n3
  assert n1.is_some()
  match n1 {
    .some(inner) { assert inner.is_none() }
    .none { assert false }
  }
  match n2 {
    .some(inner) {
      match inner {
        .some(v) { assert v == false }
        .none { assert false }
      }
    }
    .none { assert false }
  }
  match n3 {
    .some(inner) {
      match inner {
        .some(v) { assert v == true }
        .none { assert false }
      }
    }
    .none { assert false }
  }

  // List[Bool] get / pop / find -> Option[Bool]
  var lb: List[Bool] = [false, true, false]
  assert lb.get(0usize) == Option.some(false)
  assert lb.get(1usize) == Option.some(true)
  assert lb.get(9usize).is_none()
  assert lb.find(fn(x: Bool) -> Bool { x == true }) == Option.some(true)
  assert lb.find(fn(x: Bool) -> Bool { x && !x }).is_none()
  assert lb.pop() == Option.some(false)
  assert lb.pop() == Option.some(true)
  assert lb.pop() == Option.some(false)
  assert lb.pop().is_none()

  // Iterator yielding Option[Bool]
  var it = BoolIter(idx: 0)
  var cnt = 0
  var trues = 0
  for b in it {
    cnt += 1
    if b { trues += 1 }
  }
  assert cnt == 3 && trues == 1
}

fn check_option_char() {
  let c0 = ret_opt_char(0)
  let c1 = ret_opt_char(1)
  let c2 = ret_opt_char(2)
  assert c0.is_none()
  assert c1.is_some() && c1.unwrap_or('X') == '\0'
  assert c2.is_some() && c2.unwrap_or('X') == 'Q'
  assert ret_opt_char(0).unwrap_or('X') == 'X'
  assert ret_opt_char(1).unwrap_or('X') == '\0'
  assert ret_opt_char(2).unwrap_or('X') == 'Q'
  assert c0 == Option.none && c0 != c1 && c1 != c2
  assert try_opt_char(0).is_none()
  assert try_opt_char(1) == Option.some('\0')
  assert try_opt_char(2) == Option.some('Q')

  // ARRAY_REP_NONE MUST NOT zero-fill Option[Char] (0 == some('\0')!)
  var arr: [Option[Char]; 8] = [Option.none; 8]
  for i in 0usize..8usize {
    assert arr[i].is_none()
  }
  arr[0] = Option.some('\0')
  arr[5] = Option.some('A')
  assert arr[0] == Option.some('\0')
  assert arr[1].is_none()
  assert arr[5] == Option.some('A')

  var lc: List[Char] = ['\0', 'k']
  assert lc.get(0usize) == Option.some('\0')
  assert lc.get(5usize).is_none()
  assert lc.pop() == Option.some('k')
  assert lc.pop() == Option.some('\0')
  assert lc.pop().is_none()

  var cit = CharIter(idx: 0)
  var saw = 0
  for ch in cit {
    if saw == 0 { assert ch == '\0' }
    if saw == 1 { assert ch == 'Z' }
    saw += 1
  }
  assert saw == 2
}

fn check_option_handles() {
  // Option[Box[String]] (null-ptr niche, 8B) + Weak.upgrade() + --check-leaks
  let b0 = ret_opt_box(0)
  let b1 = ret_opt_box(1)
  assert b0.is_none()
  assert b1.is_some()
  assert b0 != b1
  assert b1 == Option.some(Box.new("owned_heap"))
  assert hash_val(b0) != hash_val(b1)
  assert try_opt_box(0).is_none()
  assert try_opt_box(1) == Option.some(10)

  var barr: [Option[Box[String]]; 4] = [Option.none; 4]
  for i in 0usize..4usize { assert barr[i].is_none() }
  barr[1] = Option.some(Box.new("slot" + "1"))
  match barr[1] {
    .some(bx) { assert bx.get() == "slot1" }
    .none { assert false }
  }

  // Weak.upgrade() -> Option[Box[String]]
  var wk: Weak[String] = Weak.empty()
  if true {
    let live = Box.new("alive" + "_box")
    wk = live.downgrade()
    let up1 = wk.upgrade()
    assert up1.is_some()
    match up1 {
      .some(u) { assert u.get() == "alive_box" }
      .none { assert false }
    }
  }
  let up2 = wk.upgrade()
  assert up2.is_none()

  // Option[Option[Box[String]]]
  let nb0: Option[Option[Box[String]]] = Option.none
  let nb1: Option[Option[Box[String]]] = Option.some(Option.none)
  let nb2: Option[Option[Box[String]]] = Option.some(Option.some(Box.new("deep" + "!")))
  assert nb0.is_none() && nb1.is_some() && nb2.is_some()
  match nb2 {
    .some(inner) {
      match inner {
        .some(bx) { assert bx.get() == "deep!" }
        .none { assert false }
      }
    }
    .none { assert false }
  }

  // BoxIter
  var bit = BoxIter(idx: 0)
  var total_len = 0usize
  for bx in bit {
    total_len += #bx.get()
  }
  assert total_len == 11usize

  // Option[fn] (null fn_ptr niche, 16B) with heap-captured String
  let f0 = ret_opt_fn(0, "abc" + "def")
  let f1 = ret_opt_fn(1, "abc" + "def")
  assert f0.is_none()
  assert f1.is_some()
  match f1 {
    .some(f) { assert f(10) == 16 }
    .none { assert false }
  }
  var farr: [Option[IntFn]; 3] = [Option.none; 3]
  for i in 0usize..3usize { assert farr[i].is_none() }
  farr[1] = ret_opt_fn(1, "xy" + "z")
  match farr[1] {
    .some(g) { assert g(4) == 7 }
    .none { assert false }
  }

  // Non-niche List / Bytes / String: empty container MUST be is_some()!
  let empty_list: List[Int] = []
  let ol: Option[List[Int]] = Option.some(empty_list)
  assert ol.is_some()
  assert !ol.is_none()
  let ol_none: Option[List[Int]] = Option.none
  assert ol_none.is_none()
  match ol {
    .some(v) { assert #v == 0usize }
    .none { assert false }
  }

  let empty_bytes: Bytes = []
  let ob: Option[Bytes] = Option.some(empty_bytes)
  assert ob.is_some()

  let empty_str: String = ""
  let os: Option[String] = Option.some(empty_str)
  assert os.is_some()
  assert os != Option.none
}

fn check_small_enums_and_ints() {
  // Negative narrow signed Options through register return
  assert ret_opt_i8(0).is_none()
  assert ret_opt_i8(1).unwrap_or(0i8) == -5i8
  assert ret_opt_i16(0).is_none()
  assert ret_opt_i16(1).unwrap_or(0i16) == -1234i16
  assert ret_opt_i32(0).is_none()
  assert ret_opt_i32(1).unwrap_or(0i32) == -99999i32

  // Checked math on narrow/wide integers (1-byte Option tag)
  let c_u8_ok = checked_add(200u8, 50u8)
  let c_u8_ov = checked_add(200u8, 100u8)
  assert c_u8_ok == Option.some(250u8)
  assert c_u8_ov.is_none()
  let c_i8_ok = checked_add(100i8, 20i8)
  let c_i8_ov = checked_add(100i8, 50i8)
  assert c_i8_ok == Option.some(120i8)
  assert c_i8_ov.is_none()
  let c_u16_ok = checked_add(60000u16, 5000u16)
  let c_u16_ov = checked_add(60000u16, 6000u16)
  assert c_u16_ok == Option.some(65000u16)
  assert c_u16_ov.is_none()
  assert checked_add(100, 23) == Option.some(123)

  // Adjacent 1-byte enums in arrays and structs
  let carr: [Color; 5] = [Color.Red, Color.Green, Color.Blue, Color.Green, Color.Red]
  assert color_code(carr[0]) == 10
  assert color_code(carr[1]) == 20
  assert color_code(carr[2]) == 30
  assert color_code(carr[3]) == 20
  assert color_code(carr[4]) == 10
  assert take_two_colors(Color.Blue, Color.Green, Option.some(true), Option.some(7u8)) == 1237

  let pm = PackedMix(a: Color.Blue, b: Option.some(false), c: 99u8, d: Option.some(12u8))
  assert color_code(pm.a) == 30
  assert pm.b == Option.some(false)
  assert pm.c == 99u8
  assert pm.d == Option.some(12u8)

  // E256 (1B) and E257 (4B) and CColor (4B)
  assert e256_code(E256.V0) == 0
  assert e256_code(E256.V255) == 255
  assert e256_code(E256.V100) == -1
  assert e257_code(E257.W0) == 0
  assert e257_code(E257.W255) == 255
  assert e257_code(E257.W256) == 256
  let cc = CColor.CBlue
  match cc {
    .CBlue {}
    _ { assert false }
  }

  // Ordering (1B enum) comparisons
  let v1 = OrdVal(x: 3)
  let v2 = OrdVal(x: 9)
  assert v1 < v2 && v1 <= v2 && !(v1 > v2) && !(v1 >= v2)
  assert v2 > v1 && v2 >= v1 && !(v2 < v1)

  // Result[U8, U8] & error-set lifting
  let r_ok: Result[U8, U8] = Result.ok(11u8)
  let r_err: Result[U8, U8] = Result.err(22u8)
  assert r_ok.is_ok() && !r_ok.is_err()
  assert r_err.is_err() && !r_err.is_ok()
  assert r_ok != r_err
  let ok_v = r_ok else { 0u8 }
  let er_v = r_err else { 99u8 }
  assert ok_v == 11u8 && er_v == 99u8

  let e_ok = fails_errset(0) else { 0u8 }
  assert e_ok == 42u8
  let e_catch = try { fails_errset(1)? } catch {
    .ErrA(ea) { ea.code }
    .ErrB(_) { 0u8 }
  }
  assert e_catch == 7u8
  let e_catch2 = try { fails_errset(2)? } catch {
    .ErrA(_) { 0u8 }
    .ErrB(eb) { to_u8(eb.code - 800u16) }
  }
  assert e_catch2 == 100u8

  // Non-4-byte-divisible [Option[U8]; 3] (6B) ARRAY_REP_NONE
  var o3: [Option[U8]; 3] = [Option.none; 3]
  assert o3[0].is_none() && o3[1].is_none() && o3[2].is_none()
  o3[1] = Option.some(77u8)
  assert o3[0].is_none() && o3[1] == Option.some(77u8) && o3[2].is_none()
}

fn main() io {
  check_layout()
  check_option_bool()
  check_option_char()
  check_option_handles()
  check_small_enums_and_ints()
  check_option_none_eq_dirty_stack()
  println("PORTABLE_OK")
}
"""

NATIVE_CONC_SRC = r"""
module niche_native_conc
use std.io (println)
use std.thread (SyncChannel, SyncMutex)

fn work77() async -> Int { 77 }

fn main() async io {
  assert @size_of(Option[Channel[Int]]) == 8
  assert @align_of(Option[Channel[Int]]) == 8
  assert @size_of(Option[Mutex[Int]]) == 8
  assert @align_of(Option[Mutex[Int]]) == 8
  assert @size_of(Option[SyncChannel[Int]]) == 8
  assert @align_of(Option[SyncChannel[Int]]) == 8
  assert @size_of(Option[SyncMutex[Int]]) == 8
  assert @align_of(Option[SyncMutex[Int]]) == 8
  assert @size_of(Option[Task[Int]]) == 8
  assert @align_of(Option[Task[Int]]) == 8

  // Channel try_recv returning niche-packed Option[Bool], Option[Char], Option[Box[String]]
  let cb: Channel[Bool] = Channel.new(4usize)
  assert cb.try_recv().is_none()
  assert cb.send(false)
  assert cb.send(true)
  assert cb.try_recv() == Option.some(false)
  assert cb.try_recv() == Option.some(true)
  assert cb.try_recv().is_none()

  let cc: Channel[Char] = Channel.new(4usize)
  assert cc.try_recv().is_none()
  assert cc.send('\0')
  assert cc.send('X')
  assert cc.try_recv() == Option.some('\0')
  assert cc.try_recv() == Option.some('X')
  assert cc.try_recv().is_none()

  let cbx: Channel[Box[String]] = Channel.new(4usize)
  assert cbx.try_recv().is_none()
  assert cbx.send(Box.new("chan_" + "box"))
  match cbx.try_recv() {
    .some(v) { assert v.get() == "chan_box" }
    .none { assert false }
  }
  assert cbx.try_recv().is_none()

  // SyncChannel recoverable try_send_or_return / try_recv with niche Option[Bool]
  let sb: SyncChannel[Bool] = SyncChannel.new(1usize)
  assert sb.try_recv().is_none()
  assert sb.try_send_or_return(false).is_none()
  let full = sb.try_send_or_return(true)
  assert full == Option.some(true)
  assert sb.try_recv() == Option.some(false)
  assert sb.try_recv().is_none()

  // Option[Channel], Option[Mutex], Option[SyncMutex], Option[Task]
  let och: Option[Channel[Int]] = Option.some(Channel.new(2usize))
  let och_n: Option[Channel[Int]] = Option.none
  assert och.is_some() && och_n.is_none()

  let omx: Option[Mutex[Int]] = Option.some(Mutex.new(123))
  assert omx.is_some()
  match omx {
    .some(m) { assert m.get() == 123 }
    .none { assert false }
  }

  let osmx: Option[SyncMutex[Int]] = Option.some(SyncMutex.new(456))
  assert osmx.is_some()
  match osmx {
    .some(sm) { assert sm.get() == 456 }
    .none { assert false }
  }

  scope {
    let t: Task[Int] = spawn work77()
    let ot: Option[Task[Int]] = Option.some(t)
    let ot_n: Option[Task[Int]] = Option.none
    assert ot.is_some() && ot_n.is_none()
    match ot {
      .some(tk) { assert tk.join() == 77 }
      .none { assert false }
    }
  }

  println("NATIVE_CONC_OK")
}
"""

FAILING_MAIN_SRC = r"""
module niche_fail_ok
use std.io (println)

fn main() io fails String {
  println("FAILING_MAIN_OK")
}
"""

FAILING_MAIN_ERR_SRC = r"""
module niche_fail_err

fn main() io fails String {
  fail "expected_boom"
}
"""

MACHO_PE_SMOKE_SRC = r"""
module macho_pe_niche_smoke
use std.io (println)

enum Color {
  Red
  Green
  Blue
}

@inline(never)
fn probe_color(c: Color) -> Int {
  match c {
    .Red { 1 }
    .Green { 2 }
    .Blue { 3 }
  }
}

@inline(never)
fn probe_opt_bool(x: Option[Bool]) -> Int {
  if x == Option.none { return 0 }
  if x.is_some() {
    if x.unwrap_or(false) { 2 } else { 1 }
  } else { 0 }
}

@inline(never)
fn probe_opt_char(x: Option[Char]) -> Int {
  if x == Option.none { return 0 }
  let ch = x else { 'X' }
  if ch == '\0' { 1 } else { 2 }
}

@inline(never)
fn probe_opt_box(x: Option[Box[Int]]) -> Int {
  if x == Option.none { return 0 }
  match x {
    .some(b) { b.get() }
    .none { -1 }
  }
}

@inline(never)
fn probe_try_opt(x: Option[Bool]) -> Option[Bool] {
  let v = x?
  Option.some(!v)
}

@inline(never)
fn probe_res_u8(flag: Bool) fails U8 -> U8 {
  if flag { fail 9u8 }
  42u8
}

fn main() io {
  assert @size_of(Color) == 1
  assert @size_of(Option[Bool]) == 1
  assert @size_of(Option[Char]) == 4
  assert @size_of(Option[Box[Int]]) == 8
  assert @size_of(Result[U8, U8]) == 2
  var ba: [Option[Bool]; 5] = [Option.none; 5]
  var ca: [Option[Char]; 3] = [Option.none; 3]
  var ua: [Option[U8]; 3] = [Option.none; 3]
  ba[0] = Option.some(false)
  ca[0] = Option.some('\0')
  ua[0] = Option.some(7u8)
  let bx = Box.new(10)
  let wk = bx.downgrade()
  let up = wk.upgrade()
  let r = probe_res_u8(false) else { 0u8 }
  let t = probe_try_opt(ba[0])
  let s = probe_color(Color.Green) + probe_opt_bool(t) + probe_opt_char(ca[0]) + probe_opt_box(up)
  if s > 0 && r == 42u8 && ua[0] != Option.none {
    println("MACHO_PE_OK")
  }
}
"""

DWARF_PROBE_SRC = r"""
module dwarf_niche_probe

enum TinyColor {
  Red
  Green
  Blue
}

fn main() {
  let c: TinyColor = TinyColor.Green
  let ob: Option[Bool] = Option.some(false)
  let oc: Option[Char] = Option.some('A')
  let ox: Option[Box[Int]] = Option.some(Box.new(5))
  let ou: Option[U8] = Option.some(9u8)
  let ru: Result[U8, U8] = Result.ok(3u8)
  match c { .Green {} _ { assert false } }
  assert ob.is_some() && oc.is_some() && ox.is_some() && ou.is_some() && ru.is_ok()
}
"""


def run_cmd(cmd, expect_rc=0):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != expect_rc:
        raise AssertionError(
            f"cmd={cmd} rc={r.returncode} (expected {expect_rc})\n"
            f"stdout:\n{r.stdout}\nstderr:\n{r.stderr}"
        )
    return r


def test_all():
    with tempfile.TemporaryDirectory(prefix="sweat_niche_") as td:
        p_src = os.path.join(td, "portable.swt")
        n_src = os.path.join(td, "native_conc.swt")
        fm_src = os.path.join(td, "fail_ok.swt")
        fe_src = os.path.join(td, "fail_err.swt")
        with open(p_src, "w") as f:
            f.write(PORTABLE_SRC)
        with open(n_src, "w") as f:
            f.write(NATIVE_CONC_SRC)
        with open(fm_src, "w") as f:
            f.write(FAILING_MAIN_SRC)
        with open(fe_src, "w") as f:
            f.write(FAILING_MAIN_ERR_SRC)

        # 1. x86-64 debug + release with --check-leaks and --verify-codegen
        for tag, extra in [
            ("x64-dbg", ["--check-leaks", "--verify-codegen"]),
            ("x64-rel", ["--release", "--check-leaks", "--verify-codegen"]),
        ]:
            out_p = os.path.join(td, f"p_{tag}")
            run_cmd([COMPILER, "build", p_src, "-o", out_p, "--no-cache"] + extra)
            r = run_cmd([out_p])
            assert "PORTABLE_OK" in r.stdout, r.stdout

            out_n = os.path.join(td, f"n_{tag}")
            run_cmd([COMPILER, "build", n_src, "-o", out_n, "--no-cache"] + extra)
            r = run_cmd([out_n])
            assert "NATIVE_CONC_OK" in r.stdout, r.stdout

            out_fm = os.path.join(td, f"fm_{tag}")
            run_cmd([COMPILER, "build", fm_src, "-o", out_fm, "--no-cache"] + extra)
            r = run_cmd([out_fm])
            assert "FAILING_MAIN_OK" in r.stdout, r.stdout

            out_fe = os.path.join(td, f"fe_{tag}")
            run_cmd([COMPILER, "build", fe_src, "-o", out_fe, "--no-cache"] + extra)
            r = run_cmd([out_fe], expect_rc=1)
            assert "expected_boom" in r.stderr, r.stderr
            print(f"  PASS {tag} (portable + native_conc + failing_main + --check-leaks + --verify-codegen)")

        # 2. AArch64 (QEMU) debug + release
        if QEMU_A64:
            for tag, extra in [("a64-dbg", []), ("a64-rel", ["--release"])]:
                out_p = os.path.join(td, f"p_{tag}")
                run_cmd([COMPILER, "build", p_src, "--target", "aarch64-linux", "-o", out_p, "--no-cache"] + extra)
                r = run_cmd([QEMU_A64, out_p])
                assert "PORTABLE_OK" in r.stdout, r.stdout

                out_n = os.path.join(td, f"n_{tag}")
                run_cmd([COMPILER, "build", n_src, "--target", "aarch64-linux", "-o", out_n, "--no-cache"] + extra)
                r = run_cmd([QEMU_A64, out_n])
                assert "NATIVE_CONC_OK" in r.stdout, r.stdout

                out_fm = os.path.join(td, f"fm_{tag}")
                run_cmd([COMPILER, "build", fm_src, "--target", "aarch64-linux", "-o", out_fm, "--no-cache"] + extra)
                r = run_cmd([QEMU_A64, out_fm])
                assert "FAILING_MAIN_OK" in r.stdout, r.stdout

                out_fe = os.path.join(td, f"fe_{tag}")
                run_cmd([COMPILER, "build", fe_src, "--target", "aarch64-linux", "-o", out_fe, "--no-cache"] + extra)
                r = run_cmd([QEMU_A64, out_fe], expect_rc=1)
                assert "expected_boom" in r.stderr, r.stderr
                print(f"  PASS {tag} (qemu-aarch64)")
        else:
            print("  SKIP aarch64 (no qemu-aarch64)")

        # 3. Wasm32 (Node) debug + release
        if NODE:
            wasi_runner = os.path.join(td, "run_wasi.mjs")
            with open(wasi_runner, "w") as f:
                f.write(
                    "import fs from 'node:fs';\n"
                    "import { WASI } from 'node:wasi';\n"
                    "const wasi = new WASI({ version: 'preview1', args: process.argv.slice(2), env: {} });\n"
                    "const bytes = fs.readFileSync(process.argv[2]);\n"
                    "const { instance } = await WebAssembly.instantiate(bytes, { wasi_snapshot_preview1: wasi.wasiImport });\n"
                    "const code = wasi.start(instance);\n"
                    "if (typeof code === 'number' && code !== 0) process.exit(code);\n"
                )
            for tag, extra in [("wasm-dbg", []), ("wasm-rel", ["--release"])]:
                out_p = os.path.join(td, f"p_{tag}.wasm")
                run_cmd([COMPILER, "build", p_src, "--target", "wasm32-wasi", "-o", out_p, "--no-cache"] + extra)
                r = run_cmd([NODE, wasi_runner, out_p])
                assert "PORTABLE_OK" in r.stdout, r.stdout

                out_fm = os.path.join(td, f"fm_{tag}.wasm")
                run_cmd([COMPILER, "build", fm_src, "--target", "wasm32-wasi", "-o", out_fm, "--no-cache"] + extra)
                r = run_cmd([NODE, wasi_runner, out_fm])
                assert "FAILING_MAIN_OK" in r.stdout, r.stdout

                out_fe = os.path.join(td, f"fe_{tag}.wasm")
                run_cmd([COMPILER, "build", fe_src, "--target", "wasm32-wasi", "-o", out_fe, "--no-cache"] + extra)
                r = run_cmd([NODE, wasi_runner, out_fe], expect_rc=1)
                assert "expected_boom" in r.stderr, r.stderr
                print(f"  PASS {tag} (node wasi)")
        else:
            print("  SKIP wasm32 (no node)")

        # 4. Cross-target Mach-O ARM64 + PE Windows x64 codegen & disassembly audit
        mp_src = os.path.join(td, "macho_pe_smoke.swt")
        with open(mp_src, "w") as f:
            f.write(MACHO_PE_SMOKE_SRC)
        llvm_objdump = shutil.which("llvm-objdump")

        win_out = os.path.join(td, "smoke_win64.exe")
        run_cmd([COMPILER, "build", mp_src, "--target", "windows-x64", "-o", win_out, "--no-cache", "--release"])
        with open(win_out, "rb") as f:
            win_hdr = f.read(2)
        assert win_hdr == b"MZ", f"expected PE MZ header, got {win_hdr!r}"
        if llvm_objdump:
            d_win = run_cmd([llvm_objdump, "-d", win_out]).stdout
            # NICHE_BOOL sentinel 0x2, NICHE_CHAR sentinel 0x110000, 1B enum tag movzbl/movb
            assert "$0x2" in d_win or "$2" in d_win, "windows-x64 missing NICHE_BOOL sentinel 2"
            assert "0x110000" in d_win or "1114112" in d_win, "windows-x64 missing NICHE_CHAR sentinel 0x110000"
            assert "movzbl" in d_win, "windows-x64 missing 1B enum tag load (movzbl)"
            assert "cmpq" in d_win and "$0x0" in d_win, "windows-x64 missing 64-bit NICHE_PTR null compare"
        print("  PASS windows-x64 cross-build + disassembly audit")

        mac_out = os.path.join(td, "smoke_macos_a64")
        run_cmd([COMPILER, "build", mp_src, "--target", "macos-aarch64", "-o", mac_out, "--no-cache", "--release"])
        with open(mac_out, "rb") as f:
            mac_hdr = f.read(4)
        assert mac_hdr == b"\xcf\xfa\xed\xfe", f"expected Mach-O 64 magic, got {mac_hdr!r}"
        if llvm_objdump:
            d_mac = run_cmd([llvm_objdump, "-d", mac_out]).stdout
            assert ("ldrb" in d_mac or "ldurb" in d_mac) and ("strb" in d_mac or "sturb" in d_mac), (
                "macos-aarch64 missing 1B enum tag ldrb/ldurb/strb/sturb"
            )
            assert "#0x2" in d_mac or "#2" in d_mac, "macos-aarch64 missing NICHE_BOOL sentinel 2"
            assert "0x110000" in d_mac or ("lsl #16" in d_mac and ("#0x11" in d_mac or "#17" in d_mac)), (
                "macos-aarch64 missing NICHE_CHAR sentinel 0x110000"
            )
        print("  PASS macos-aarch64 cross-build + disassembly audit")

        # 5. DWARF debug-info layout audit (-g)
        readelf = shutil.which("readelf")
        if readelf:
            dw_src = os.path.join(td, "dwarf_probe.swt")
            dw_bin = os.path.join(td, "dwarf_probe")
            with open(dw_src, "w") as f:
                f.write(DWARF_PROBE_SRC)
            run_cmd([COMPILER, "build", dw_src, "-g", "-o", dw_bin, "--no-cache"])
            run_cmd([dw_bin])
            info = run_cmd([readelf, "--debug-dump=info", dw_bin]).stdout
            # Parse level-1 DIEs (including their level-2 children) and validate
            # exact DWARF byte sizes and member layouts for 1B enums & niche Options.
            import re
            lvl1 = re.split(r"\n\s*<1><[0-9a-f]+>: Abbrev Number:", info)[1:]
            by_name = {}
            for blk in lvl1:
                head = blk.split("\n <2><")[0]
                nm = re.search(r"DW_AT_name\s*:\s*(?:\([^)]+\):\s*)?(.+?)\s*$", head, re.M)
                sz = re.search(r"DW_AT_byte_size\s*:\s*(0x[0-9a-f]+|\d+)\b", head)
                if nm and sz:
                    by_name[nm.group(1).strip()] = (int(sz.group(1), 0), blk)
            # Find U8 base type DIE offset so we can confirm 1B tag members use U8
            u8_m = re.search(
                r"<1><([0-9a-f]+)>: Abbrev Number:[^\n]*DW_TAG_base_type\)\n[^\n]*DW_AT_name\s*:[^\n]*\bU8\b",
                info,
            )
            assert u8_m, "missing U8 DW_TAG_base_type in DWARF info"
            u8_ref = f"<0x{u8_m.group(1)}>"
            assert by_name.get("TinyColor__Tag", (0, ""))[0] == 1, f"TinyColor__Tag bad size: {by_name.get('TinyColor__Tag')}"
            assert by_name.get("TinyColor", (0, ""))[0] == 1, f"TinyColor bad size: {by_name.get('TinyColor')}"
            for niche_name, want_sz in [("Option<Bool>", 1), ("Option<Char>", 4), ("Option<Box<Int>>", 8)]:
                assert niche_name in by_name, f"missing DWARF DIE for {niche_name}: {list(by_name.keys())}"
                sz, blk = by_name[niche_name]
                assert sz == want_sz, f"DWARF {niche_name} byte_size={sz} != {want_sz}"
                assert not re.search(r"DW_AT_name\s*:[^\n]*:\s*tag\s*$", blk, re.M), (
                    f"niche {niche_name} must not emit 'tag' member:\n{blk}"
                )
            for tagged_name, want_sz in [("Option<U8>", 2), ("Result<U8, U8>", 2)]:
                assert tagged_name in by_name, f"missing DWARF DIE for {tagged_name}: {list(by_name.keys())}"
                sz, blk = by_name[tagged_name]
                assert sz == want_sz, f"DWARF {tagged_name} byte_size={sz} != {want_sz}"
                tag_m = re.search(r"DW_AT_name\s*:[^\n]*:\s*tag\s*\n[^\n]*DW_AT_type\s*:\s*(<0x[0-9a-f]+>)", blk)
                assert tag_m and tag_m.group(1) == u8_ref, (
                    f"tagged {tagged_name} 'tag' member should reference U8 ({u8_ref}):\n{blk}"
                )
            print("  PASS DWARF -g debug-info layout audit")

    print("ALL test_enum_niche_layout CHECKS PASSED")


if __name__ == "__main__":
    test_all()
