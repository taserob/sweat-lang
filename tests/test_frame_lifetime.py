"""Frame reuse, fixed-array guards and Option/Result payload lifetimes."""

import argparse
import json
import platform
import re
import shutil
import subprocess
import tempfile
from pathlib import Path


FRAME_PAYLOADS_SRC = """module frame_lifetime
use std.io (println)
use std.rt (heap_live_count)

struct Pair {
  a: Int
  b: Int
}

enum Kind {
  Zero
  One(Int)
  Two(Int, Int)
}

struct Guard {
  id: Int
}

var drops: Int = 0
impl Drop for Guard {
  fn drop(inout self) { drops = drops * 100 + self.id }
}

fn churn(n: Int) -> Int {
  var a = n + 1
  var b = n + 2
  var c = n + 3
  a + b + c
}

fn pair_opt(flag: Bool, v: Int) -> Option[Pair] {
  if flag { Option.some(Pair(a: v, b: v + 1)) } else { Option.none }
}

fn res_pair_heap_err(flag: Bool, v: Int) -> Result[Pair, String] {
  if flag { Result.ok(Pair(a: v, b: v + 1)) } else { Result.err(String.from_int(v)) }
}

@inline(never)
fn maybe(n: Int) -> Option[Int] {
  if n < 0 { Option.none } else { Option.some(n) }
}

@inline(never)
fn positive(n: Int) fails String -> Int {
  if n < 0 { fail String.from_int(n) }
  n
}

fn scalar_payloads(n: Int) {
  let live = heap_live_count()
  let a = maybe(n) else -1
  let b = positive(n) else 17
  let c = maybe(-n) else 23
  let d = positive(-n) else -19
  let e = positive(n) else { -5 }
  let f = maybe(n) else { 31 }
  let g = positive(n) else churn(n)
  let h = maybe(-n) else a + b
  let _ = churn(8)
  if n < 0 {
    assert a == -1 && b == 17 && c == -n && d == -n
    assert e == -5 && f == 31 && g == churn(n) && h == -n
  } else {
    assert a == n && b == n && c == 23 && d == -19
    assert e == n && f == n && g == n && h == n + n
  }
  assert heap_live_count() == live
}

fn tup_opt(flag: Bool, v: Int) -> Option[(Int, Int)] {
  if flag { Option.some((v, v + 1)) } else { Option.none }
}

fn kind_opt(flag: Bool, v: Int) -> Option[Kind] {
  if flag { Option.some(Kind.Two(v, v + 1)) } else { Option.none }
}

@inline(always)
fn inl_pair(flag: Bool, v: Int) -> Pair {
  let p = pair_opt(flag, v) else { Pair(a: 1, b: 2) }
  p
}

fn stack_box_var() -> Int {
  var b = Box.new(777)
  let x1 = 111
  let x2 = 222
  let x3 = 333
  let junk = churn(5)
  assert b.strong_count() == 1u64
  assert b.get() == 777
  b.set(778)
  let after = 444
  assert b.get() == 778
  x1 + x2 + x3 + junk + after + b.get()
}

fn pinned_else_payloads() -> Int {
  let p = pair_opt(true, 10) else { Pair(a: 1, b: 2) }
  let junk = churn(7)
  let q = pair_opt(true, 20) else { Pair(a: 3, b: 4) }
  let r = pair_opt(false, 5) else { p }
  let s = res_pair_heap_err(true, 30) else { Pair(a: 0, b: 0) }
  let t = res_pair_heap_err(false, 30) else { q }
  let u = inl_pair(true, 40)
  let v = inl_pair(false, 40)
  assert p.a == 10 && p.b == 11 && q.a == 20 && q.b == 21
  assert r.a == 10 && r.b == 11 && s.a == 30 && s.b == 31 && t.a == 20 && t.b == 21
  assert u.a == 40 && u.b == 41 && v.a == 1 && v.b == 2
  let _ = pair_opt(true, 1) else { Pair(a: 0, b: 0) }
  p.a + p.b + q.a + q.b + r.a + r.b + s.a + s.b + t.a + t.b + u.a + u.b + v.a + v.b + junk
}

fn destructure_and_drops() -> Int {
  let live = heap_live_count()
  let (x, y) = tup_opt(true, 8) else { (0, 0) }
  let (a, b) = tup_opt(false, 8) else { (3, 4) }
  let k = kind_opt(true, 6) else { Kind.Zero }
  let kw = match k {
    .Zero { assert false; 0 }
    .One(v) { v }
    .Two(v, w) { v + w }
  }
  let k2 = kind_opt(false, 6) else { Kind.One(55) }
  let ko = match k2 {
    .Zero { assert false; -1 }
    .One(v) { v }
    .Two(_v, _w) { -1 }
  }
  assert x == 8 && y == 9 && a == 3 && b == 4 && kw == 13 && ko == 55
  drops = 0
  var acc = 0
  for i in 0..3 {
    let (g1, g2) = (Guard(id: i * 2 + 1), Guard(id: i * 2 + 2))
    let junk = churn(i)
    acc += g1.id + g2.id + junk
  }
  assert acc == 48 && drops == 20104030605
  let t = res_pair_heap_err(false, 30) else { Pair(a: 7, b: 8) }
  assert t.a == 7 && t.b == 8 && heap_live_count() == live
  let _ = res_pair_heap_err(false, 9) else { Pair(a: 0, b: 0) }
  assert heap_live_count() == live
  var total = 0
  var i = 0
  while i < 5 {
    let p = res_pair_heap_err((i % 2) == 0, i) else { break }
    total += p.a + p.b
    i += 1
  }
  assert i == 1 && total == 1 && heap_live_count() == live
  x + y + a + b + kw + ko + acc + t.a + total
}

fn early_err() -> Int {
  let p = res_pair_heap_err(false, 5) else { return 42 }
  p.a
}

fn main() io -> Unit {
  let live = heap_live_count()
  scalar_payloads(7)
  scalar_payloads(-7)
  assert stack_box_var() == 1909
  assert pinned_else_payloads() == 296
  assert destructure_and_drops() == 148
  assert early_err() == 42
  assert heap_live_count() == live
  println("frame_lifetime ok")
}
"""


COPY_SRC = """module frame_copy
use std.io (StackBufWriter)
use std.rt (heap_live_count)

@inline(never)
fn copy_local(inout dst: [Int; 256], n: Int) {
  var src = [0; 256]
  src[0] = n
  src[255] = n + 1
  dst = src
  src[255] = 0
  assert dst[255] == n + 1
}

@inline(never)
fn copy_borrowed(inout dst: [Int; 256], ref src: [Int; 256]) { dst = src }

@inline(never)
fn copy_value(inout dst: [Int; 256], src: [Int; 256]) { dst = src }

fn copy_strings(a: Int, b: Int) {
  let src = [String.from_int(a), String.from_int(b)]
  var dst = [String.from_int(2), String.from_int(3)]
  dst = src
  dst[0] = "x"
  assert src[0] == "17" && dst[1] == "18"
}

fn main() io fails IoError {
  var a = [0; 256]
  var b = [1; 256]
  copy_local(inout a, 17)
  a = a
  copy_borrowed(inout b, ref a)
  a[0] = -1
  assert b[0] == 17 && b[1] == 0 && b[255] == 18
  copy_value(inout a, b)
  assert a[0] == 17 && a[255] == 18

  let live = heap_live_count()
  copy_strings(a[0], a[255])
  assert live == heap_live_count()
  var first = StackBufWriter.new(1)
  var second = StackBufWriter.new(1)
  first.write_int_line(a[0])?
  second.write_int_line(-1)?
  second = first
  first.write_int_line(a[255])?
  second.flush()?
  first.flush()?
}
"""


LIVE_REFS_SRC = """module frame_refs
use std.io (println)
use std.rt (load_u64, ptr_from_int, to_int)

struct Inner {
  a: Int
  b: Int
}

struct Outer {
  inner: Inner
  c: Int
}

trait Sum {
  fn sum(ref self) -> Int
}

fn make_outer(n: Int) -> Outer {
  Outer(inner: Inner(a: n, b: n + 1), c: n + 2)
}

impl Inner {
  fn read(ref self) -> Int { self.a + self.b }
  fn bump(inout self, d: Int) -> Int {
    self.a += d
    self.b += d
    self.a + self.b
  }
}

impl Outer {
  fn leak(ref self) -> RawPtr { unsafe { addr_of(self.inner.a) } }
  fn sum(ref self) -> Int { self.inner.a + self.inner.b + self.c }
  fn read(ref self) -> Int { self.inner.read() }
}

impl Sum for Outer {
  fn sum(ref self) -> Int { self.inner.a + self.inner.b + self.c }
}

fn bump_field(inout x: Int, d: Int) -> Int {
  x += d
  x
}

fn take_ref(ref x: Int, y: Int) -> Int { x + y }

fn churn(n: Int) -> Int {
  let o1 = make_outer(n)
  let o2 = make_outer(n + 10)
  let o3 = make_outer(n + 20)
  o1.sum() + o2.sum() + o3.sum()
}

fn local_escape(flag: Bool) unsafe -> Int {
  var p: RawPtr = ptr_from_int(0usize)
  if flag {
    var x = 41
    let q = unsafe { addr_of(x) }
    p = q
  } else {
    var y = 99
    let q = unsafe { addr_of(y) }
    p = q
  }
  var z = 12345
  let junk = churn(1000)
  assert junk == 9099 && z == 12345
  to_int(load_u64(p, 0usize))
}

fn temp_escape() unsafe -> Int {
  let p = unsafe { addr_of(make_outer(9).inner.a) }
  let junk = churn(100)
  assert junk == 999
  to_int(load_u64(p, 0usize))
}

fn ref_escape() unsafe -> Int {
  let p = make_outer(7).leak()
  let junk = churn(200)
  assert junk == 1899
  to_int(load_u64(p, 0usize))
}

fn array_escape() unsafe -> Int {
  var arr = [5, 6, 7, 8]
  var p: RawPtr = ptr_from_int(0usize)
  for i in 0..4 {
    if i == 2 {
      let q = unsafe { addr_of(arr[i]) }
      p = q
    }
  }
  let junk = churn(3000)
  assert junk == 27099
  to_int(load_u64(p, 0usize))
}

fn main() unsafe io -> Unit {
  let r1 = make_outer(5).read()
  let o7 = make_outer(7)
  let r2 = o7.inner.read()
  let p = make_outer(9).leak()
  let junk = churn(100)
  let v = to_int(load_u64(p, 0usize))
  var o = make_outer(20)
  let r3 = o.inner.bump(3)
  let r4 = bump_field(inout o.inner.a, 4)
  let r5 = take_ref(o.inner.b, 1)
  let r6 = make_outer(30).sum()
  let d: dyn Sum = ref make_outer(40)
  let r7 = d.sum()
  let o50 = make_outer(50)
  let r8 = o50.sum()
  var arr = [make_outer(1), make_outer(2), make_outer(3)]
  let r9 = arr[1].inner.read()
  arr[2].inner.a = 77
  let r10 = arr[2].inner.a + arr[0].c
  let a = local_escape(true)
  let b = local_escape(false)
  let c = temp_escape()
  let e = ref_escape()
  let f = array_escape()
  assert r1 == 11 && r2 == 15 && v == 9 && junk == 999
  assert r3 == 47 && r4 == 27 && r5 == 25 && r6 == 93
  assert r7 == 123 && r8 == 153 && r9 == 5 && r10 == 80
  assert a == 41 && b == 99 && c == 9 && e == 7 && f == 7
  println("frame_refs ok")
}
"""


# A cleanup's last operand must survive the rest of the function even
# when the cleanup has more statements than the old 256-entry worklist.
DEFER_WIDE_SRC = """module defer_wide
use std.io (println)

@inline(never) fn record(inout out: Int, x: Int) { out = x }
@inline(never) fn save(inout out: Int, x: Int, y: Int) -> Int {
  let wanted = x + 3
  defer {
""" + "    let _ = 0\n" * 256 + """    record(inout out, wanted)
  }
  let t = y + 73
  let q = t * t
  let z = q + y
  z + x
}
fn main() io {
  var v
  let answer = save(inout v, 39, 2)
  println("{answer} {v}")
}
"""

# Bracket offsets can exceed the node count. They are source locations,
# even when the deferred expression is an indexed read or write.
DEFER_INDEX_SRC = """module defer_index
use std.io (println)
""" + "//" + "x" * 8192 + """
struct Pair { first: Int, last: Int }
@inline(never) fn save(inout out: Int, x: Int) {
  var values = [x, 2, 3]
  var pair = Pair(first: 0, last: 2)
  defer { out = values[pair.first] }
  defer { values[pair.first] += pair.last }
  pair.first = 1
  pair.last = x
}
fn main() io {
  var v
  save(inout v, 40)
  println("{v}")
}
"""


# A cleanup may call another function after the last ordinary statement
# in a block. Keep both the receiver and the values live across the call.
# The distinct operands (8, 7) make argument order observable.
DEFER_CALL_SRC = """module defer_call
use std.io (println)
struct Pair { a: Int, b: Int }
@inline(never) fn combine(left: Int, right: Int) -> Int { left * 10 + right }
@inline(never) fn scale(x: F64, y: F64) -> F64 { x * 2.0 + y }
impl Pair {
  @inline(never) fn update(inout self, x: Int, y: F64) -> Int {
    var n = 0
    var f = 0.0
    var seen = 0.0
    if x > 0 {
      var pair = Pair(a: x, b: 2)
      defer { self.a = combine(left: self.b, right: pair.b) }
      defer { seen = scale(y, 1.5) }
      pair.b = x + 1
      self.b += 2
      n = x + 12
      f = y + 2.5
    }
    assert f == 6.0 && seen == 8.5
    n + self.a
  }
}
fn main() io {
  var p = Pair(a: 0, b: 6)
  let answer = p.update(6, 3.5)
  println("{answer} {p.a} {p.b}")
}
"""

DEFER_CASES = (
    ("defer_wide", DEFER_WIDE_SRC, "5666 42\n"),
    ("defer_index", DEFER_INDEX_SRC, "42\n"),
    ("defer_call", DEFER_CALL_SRC, "105 87 8\n"),
)


ARRAY_OPS_SRC = """module array_ops
use std.io (println)
use std.rt (heap_live_count, to_int, f64_to_int)

fn sum_le(bound: Int) -> Int {
  var a = [0; 16]
  var i = 0
  var s = 0
  while i <= bound {
    a[i] = i * 3
    s += a[i]
    i += 1
  }
  s * 100 + i + a[0] + a[8]
}

fn mut_bound(bound: Int) -> Int {
  var a = [0; 16]
  var b = bound
  var i = 0
  var c = 0
  while i <= b {
    a[i] = i
    if i == 0 { b = 5 }
    c += 1
    i += 1
  }
  assert c == 6 && a[5] == 5
  c * 10 + a[5]
}

fn narrow_loops() -> Int {
  var ua = [0u8; 300]
  var ui = 250u8
  var uc = 0
  while ui <= 254u8 {
    ua[ui] = ui
    uc += 1
    ui += 1u8
  }
  assert uc == 5 && ui == 255u8 && to_int(ua[254]) == 254
  var ia = [0i8; 200]
  var ii = 3i8
  var ic = 0
  while ii <= 10i8 {
    if ii >= 0i8 { ia[ii] = ii }
    ic += 1
    ii += 1i8
  }
  assert ic == 8 && ii == 11i8 && to_int(ia[10]) == 10
  var sa = [0i16; 40000]
  var si = 120i16
  var sc = 0
  while si <= 126i16 {
    if si >= 0i16 && si < 200i16 { sa[to_int(si)] = si }
    sc += 1
    si += 1i16
  }
  assert sc == 7 && si == 127i16 && to_int(sa[126]) == 126
  uc + ic + sc
}

fn bump_val(inout c: Int) -> Int {
  c += 1
  c + 10
}

fn bump_idx(inout c: Int) -> Int {
  c += 1
  c - 1
}

fn direct_stores() -> Int {
  var a8 = [0u8; 8]
  var b8 = [0i8; 8]
  var a16 = [0u16; 8]
  var b16 = [0i16; 8]
  var a32 = [0u32; 8]
  var b32 = [0i32; 8]
  var i = 2
  a8[i] = 200u8 + 30u8
  var xi = -100i8
  var yi = -20i8
  b8[i] = xi + yi
  var xu = 60000u16
  var yu = 500u16
  a16[i] = xu + yu
  var xj = -30000i16
  var yj = -2000i16
  b16[i] = xj + yj
  var x32 = 4000000000u32
  var y32 = 200000000u32
  a32[i] = x32 + y32
  var xk = -2000000000i32
  var yk = -100000000i32
  b32[i] = xk + yk
  assert to_int(a8[i]) == 230 && to_int(b8[i]) == -120
  assert to_int(a16[i]) == 60500 && to_int(b16[i]) == -32000
  assert to_int(a32[i]) == 4200000000 && to_int(b32[i]) == -2100000000
  a8[i] = a8[i] + 5u8
  assert to_int(a8[i]) == 235
  var c = 2
  var t = [0; 8]
  t[c] = bump_val(inout c)
  assert c == 3 && t[2] == 13 && t[3] == 0
  var d = 0
  t[bump_idx(inout d)] = 7
  assert d == 1 && t[0] == 7
  var e = 1
  t[e] = t[e] + bump_val(inout e)
  assert e == 2 && t[1] == 12
  var k = 0
  while k < 8 {
    t[k] = k * 2
    k += 1
  }
  var s = 0
  for j in 0..8 { s += t[j] }
  assert s == 56
  s
}

fn aligned_store() -> Int {
  @align(64)
  var a = [0; 8]
  var x = 3
  var y = 4
  var i = 2
  a[i] = x + y
  a[i + 1] = a[i] * 2
  assert a[2] == 7 && a[3] == 14
  a[2] + a[3]
}

fn string_array(bound: Int) -> Int {
  var a: [String; 4] = ["x", "x", "x", "x"]
  var i = 0
  while i <= bound {
    a[i] = "v" + String.from_int(i)
    i += 1
  }
  to_int(a[0].len() + a[bound].len())
}

fn check_strings() -> Int {
  let live = heap_live_count()
  let a = string_array(3)
  assert heap_live_count() == live
  let b = string_array(0)
  assert heap_live_count() == live
  a + b
}

fn box_eq_store(n: Int, b1: Box[String], b2: Box[String]) -> Int {
  var arr = [0; 16]
  var p = 1
  var q = 2
  var r = 3
  var s = 4
  var t = 5
  var i = 0
  var acc = 0
  while i < n {
    arr[i] = to_int(b1 == b2) + p + q + r + s + t
    acc += p + q + r + s + t
    p += 1
    q += 1
    r += 1
    s += 1
    t += 1
    i += 1
  }
  acc + arr[0] + arr[n - 1]
}

fn slow_idx(n: Int, f: F64) -> Int {
  var arr = [0; 32]
  var p = 1
  var q = 2
  var r = 3
  var s = 4
  var t = 5
  var i = 0
  var acc = 0
  while i < n {
    arr[i] = f64_to_int(f) + p + q + r + s + t
    acc += p * 2 + q * 3 + r * 5 + s * 7 + t * 11
    p += 1
    q += 1
    r += 1
    s += 1
    t += 1
    i += 1
  }
  acc + arr[0] + arr[n - 1]
}

fn main() io -> Unit {
  assert sum_le(7) == 8408
  assert sum_le(15) == 36040
  assert sum_le(-1) == 0
  assert mut_bound(3) == 65
  assert narrow_loops() == 20
  assert direct_stores() == 56
  assert aligned_store() == 21
  assert check_strings() == 8
  let a = Box.new("hello")
  let b = Box.new("hello")
  let c = Box.new("world")
  assert box_eq_store(4, a, b) == 137
  assert box_eq_store(4, a, c) == 135
  var z: F64 = 0.0
  var nan: F64 = z / z
  assert slow_idx(8, 123.9) == 1943
  assert slow_idx(8, nan) == 1697
  println("array_ops ok")
}
"""


TRAP_SRC = """module trap_order
use std.env (args)
use std.io (println)

@inline(never)
fn rhs_div(z: Int) -> Int { 10 / z }

@inline(never)
fn rhs_read(j: Int) -> Int {
  var b = [1, 2, 3, 4]
  b[j] + 1
}

@inline(never)
fn dest_oob_rhs_div(i: Int, z: Int) -> Int {
  var a = [0; 4]
  a[i] = rhs_div(z) // DEST_DIV
  a[0]
}

@inline(never)
fn both_oob(i: Int, j: Int) -> Int {
  var a = [0; 4]
  a[i] = rhs_read(j) // DEST_BOTH
  a[0]
}

@inline(never)
fn ok_store_div(i: Int, z: Int) -> Int {
  var a = [0; 4]
  a[i] = rhs_div(z) // OK_DIV
  a[0]
}

@inline(never)
fn neg_store(i: Int) -> Int {
  var a = [0; 4]
  var x = 3
  var y = 4
  a[i] = x + y // NEG_STORE
  a[0]
}

@inline(never)
fn neg_loop_store(i: Int) -> Int {
  var a = [0; 4]
  var x = 3
  var y = 4
  while i <= 1 {
    a[i] = x + y // NEG_LOOP
    i += 1
  }
  a[0]
}

@inline(never)
fn neg_read(i: Int) -> Int {
  var a = [10, 20, 30, 40]
  a[i] // NEG_READ
}

fn main() io -> Unit {
  let a = args()
  let k = a[1].parse_int().unwrap_or(0)
  let r = match k {
    0 { dest_oob_rhs_div(9, 0) }
    1 { both_oob(9, 9) }
    2 { both_oob(2, 9) }
    3 { both_oob(9, 2) }
    4 { ok_store_div(2, 0) }
    5 { neg_store(-1) }
    6 { neg_loop_store(-2) }
    _ { neg_read(-1) }
  }
  println("{r}")
}
"""


NARROW_TRAP_SRC = """module narrow_traps
use std.env (args)
use std.io (println)
use std.rt (to_int)

@inline(never)
fn u8_max() -> Int {
  var a = [0u8; 300]
  var i = 0u8
  while i <= 255u8 {
    a[i] = i
    i += 1u8 // U8_MAX
  }
  1
}

@inline(never)
fn i8_max() -> Int {
  var a = [0i8; 200]
  var i = 0i8
  while i <= 127i8 {
    a[i] = i
    i = i + 1i8 // I8_MAX
  }
  1
}

@inline(never)
fn i16_max() -> Int {
  var a = [0i16; 40000]
  var i = 0i16
  while i <= 32767i16 {
    if i >= 0i16 && i < 200i16 { a[to_int(i)] = i }
    i += 1i16 // I16_MAX
  }
  1
}

fn main() io -> Unit {
  let a = args()
  let k = a[1].parse_int().unwrap_or(0)
  let r = match k {
    0 { u8_max() }
    1 { i8_max() }
    _ { i16_max() }
  }
  println("{r}")
}
"""


OVERFLOW_NAMED_SRC = """module overflow_named
fn main() -> Unit {
  let a = [[0u8; 1024]; 1100000]
  let b = [[0u8; 1024]; 1100000]
  assert a[0][0] == 0u8 && b[0][0] == 0u8
}
"""


OVERFLOW_TRANSIENT_SRC = """module overflow_transient
fn main() -> Unit {
  let a = [[0u8; 1024]; 1100000]
  let _ = [[0u8; 1024]; 1100000]
  assert a[0][0] == 0u8
}
"""


def run(cmd, timeout=60):
    return subprocess.run([str(c) for c in cmd], capture_output=True, text=True, timeout=timeout)


def build(compiler, src, out, flags):
    cmd = [compiler, "build", src, "--no-cache", *flags, "-o", out]
    p = run(cmd, timeout=60)
    assert p.returncode == 0, (
        f"build failed ({p.returncode}): {' '.join(str(c) for c in cmd)}\n"
        f"stdout:\n{p.stdout}\nstderr:\n{p.stderr}"
    )
    return p


def marker_line(src, marker):
    hits = [i + 1 for i, line in enumerate(src.splitlines()) if marker in line]
    assert len(hits) == 1, (marker, hits)
    return hits[0]


def panic_info(stderr):
    m = re.search(r"panic: ([^\n]+?) at .*:(\d+) in (\w+)", stderr)
    assert m is not None, f"missing panic diagnostic:\n{stderr}"
    return m.group(1), int(m.group(2)), m.group(3)


def check_functional(compiler, tmp, qemu):
    sources = [
        ("frame_payloads", FRAME_PAYLOADS_SRC, "frame_lifetime ok\n"),
        ("frame_copy", COPY_SRC, "17\n17\n18\n"),
        ("live_refs", LIVE_REFS_SRC, "frame_refs ok\n"),
        *DEFER_CASES,
        ("array_ops", ARRAY_OPS_SRC, "array_ops ok\n"),
    ]
    modes = [
        ("release", ["--release", "--strip", "--verify-codegen"], []),
        ("no-opt", ["--no-opt", "--verify-codegen"], []),
        ("debug", ["--release", "-g"], []),
    ]
    if qemu:
        modes.append(("aarch64", ["--target", "aarch64-linux", "--release", "--verify-codegen"], [qemu]))
    for name, text, want in sources:
        src = tmp / f"{name}.swt"
        src.write_text(text)
        if name == "frame_copy":
            # A single [Int; 256] fits comfortably; a second full-sized
            # temporary would take these frames above one page.
            for target in ("x86_64", "aarch64"):
                p = run([compiler, "stack-depth", src, "--target", target,
                         "--release", "--top=100", "--json"])
                assert p.returncode == 0, p
                frames = {f["short_name"]: f["frame_bytes"] for f in json.loads(p.stdout)["top_frames"]}
                for fn in ("copy_local", "copy_value"):
                    assert frames[fn] < 4096, (target, fn, frames)
        for mode, flags, runner in modes:
            out = tmp / f"{name}-{mode}"
            build(compiler, src, out, flags)
            p = run([*runner, out])
            assert p.returncode == 0, (name, mode, p.returncode, p.stdout, p.stderr)
            assert p.stderr == "", (name, mode, p.stderr)
            assert p.stdout == want, (name, mode, p.stdout, want)
    print("Functional frame/payload/array checks passed")


def check_traps(compiler, tmp):
    trap_cases = [
        (0, "index out of bounds", "DEST_DIV", "dest_oob_rhs_div"),
        (1, "index out of bounds", "DEST_BOTH", "both_oob"),
        (2, "index out of bounds", "b[j] + 1", "rhs_read"),
        (3, "index out of bounds", "DEST_BOTH", "both_oob"),
        (4, "division by zero", "10 / z", "rhs_div"),
        (5, "index out of bounds", "NEG_STORE", "neg_store"),
        (6, "index out of bounds", "NEG_LOOP", "neg_loop_store"),
        (7, "index out of bounds", "NEG_READ", "neg_read"),
    ]
    narrow_cases = [
        (0, "integer overflow", "U8_MAX", "u8_max"),
        (1, "integer overflow", "I8_MAX", "i8_max"),
        (2, "integer overflow", "I16_MAX", "i16_max"),
    ]
    suites = [
        ("trap_order", TRAP_SRC, trap_cases),
        ("narrow_traps", NARROW_TRAP_SRC, narrow_cases),
    ]
    for name, text, cases in suites:
        src = tmp / f"{name}.swt"
        src.write_text(text)
        expected = {
            arg: (msg, marker_line(text, marker), fn)
            for arg, msg, marker, fn in cases
        }
        for mode, flags in (
            ("release-verify", ["--release", "--strip", "--verify-codegen"]),
            ("no-opt-verify", ["--no-opt", "--verify-codegen"]),
        ):
            out = tmp / f"{name}-{mode}"
            build(compiler, src, out, flags)
            for arg, want in expected.items():
                p = run([out, str(arg)], timeout=30)
                assert p.returncode == 101, (name, mode, arg, p.returncode, p.stdout, p.stderr)
                assert p.stdout == "", (name, mode, arg, p.stdout)
                assert panic_info(p.stderr) == want, (
                    name, mode, arg, panic_info(p.stderr), want, p.stderr
                )
    print("Trap ordering and narrow-counter checks passed")


def check_overflow(compiler, tmp):
    for name, text in (
        ("overflow_named", OVERFLOW_NAMED_SRC),
        ("overflow_transient", OVERFLOW_TRANSIENT_SRC),
    ):
        src = tmp / f"{name}.swt"
        src.write_text(text)
        for mode, flags in (
            ("release", ["--release"]),
            ("no-opt", ["--no-opt"]),
        ):
            out = tmp / f"{name}-{mode}"
            p = run([compiler, "build", src, "--no-cache", *flags, "-o", out], timeout=15)
            combined = p.stdout + p.stderr
            assert p.returncode != 0, (name, mode, p.returncode, combined)
            assert "E1401" in combined and "stack frame" in combined, (name, mode, combined)
            assert len(combined) < 4096, (name, mode, len(combined))
            assert not out.exists(), (name, mode, "unexpected output binary")
    print("Overflow diagnostic checks passed")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="build/sweat-stage2")
    compiler = Path(ap.parse_args().compiler).resolve()
    assert compiler.is_file(), compiler
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    if platform.machine() != "x86_64":
        qemu = None
    with tempfile.TemporaryDirectory() as temp:
        tmp = Path(temp)
        check_functional(compiler, tmp, qemu)
        check_traps(compiler, tmp)
        check_overflow(compiler, tmp)
    print("Frame lifetime checks passed")


if __name__ == "__main__":
    main()
