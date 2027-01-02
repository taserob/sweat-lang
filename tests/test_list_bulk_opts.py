#!/usr/bin/env python3
"""Tests for collection bulk/capacity primitives, loop CoW hoisting,
bounds-check deduplication, direct XMM float lowering, and const folding."""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile

NODE = shutil.which("node")
QEMU = shutil.which("qemu-aarch64") or shutil.which("qemu-aarch64-static")
WASI = r'''
const {WASI} = require("node:wasi");
const wasi = new WASI({version:"preview1"});
const mod = new WebAssembly.Module(require("node:fs").readFileSync(process.argv[1]));
wasi.start(new WebAssembly.Instance(mod, wasi.getImportObject()));
'''

PROGRAM = r'''
@forbid(unsafe)
module main

use std.io (print)
use std.rt (to_f32, to_f64, to_u8, to_u16, to_usize, f64_to_int, heap_alloc_count)

const W: USize = 8usize
const H: USize = 6usize
const LAST_X: USize = W - 1usize
const MASK_BITS: USize = 1usize << 6usize
const SCALE_F: F64 = (10.0 + 2.0) * 0.25

struct Pair {
  a: I32
  b: String
}

fn make_temp_list() -> List[String] {
  var out: List[String] = List.with_capacity(2usize)
  out.push("tmp1")
  out.push("tmp2")
  out
}

fn make_temp_bytes() -> Bytes {
  var b = Bytes.with_capacity(4usize)
  b.push(65u8)
  b.push(66u8)
  b
}

struct Branch {
  id: Int
  children: List[Branch]
}

fn metric_sum(ref values: List[Int], ref spare: Bytes, n: USize) -> USize {
  var total = 0usize
  for i in 0usize..n {
    total += values.capacity - values.len()
    total += spare.capacity() - spare.len
    if spare.is_empty && values[i] > 0 { total += 1usize }
  }
  total
}

fn indexed_total(ref xs: List[Int]) -> sum: Int = 0 {
  for value in xs { sum += value }
}

fn test_indexed_borrows() {
  var xs: List[Int] = List.with_capacity(8usize)
  xs.push(3)
  xs.push(4)
  let sum = indexed_total(xs)
  xs.push(sum)
  assert indexed_total(xs) == 14

  // An indexed loop borrows its input, but the body can still retain a copy.
  var saved: List[Int] = List.empty()
  for value in xs {
    if value == 4 { saved = xs }
  }
  xs[0usize] = 5
  xs.push(12)
  assert indexed_total(saved) == 14 && indexed_total(xs) == 28
}

fn test_capacity_and_aliases() {
  var xs: List[Int] = List.with_capacity(19usize)
  for _ in 0..11 { xs.push(2) }
  let spare = Bytes.with_capacity(5usize)
  assert metric_sum(xs, spare, xs.len()) == (xs.capacity() - xs.len() + spare.capacity + 1usize) * xs.len()
  let none: List[Int] = List.empty()
  assert none.is_empty && none.capacity == 0usize && none.capacity() == 0usize
  var names: List[String] = List.with_capacity(4usize)
  assert names.len == 0usize && names.capacity() >= 4usize
  names.push("abc" + "de")
  let space = names.capacity
  let copy = names
  let start = heap_alloc_count()
  assert !names.is_empty() && names.capacity() == space && copy.len() == 1usize
  assert heap_alloc_count() == start
  names.reserve(space)
  assert names.capacity >= space + 1usize
  assert copy.capacity() == space && copy[0usize] == "abcde"
  let boxed = Box.new(names)
  assert boxed.capacity() == names.capacity() && boxed.capacity == names.capacity
  var bytes = Bytes.with_capacity(10usize)
  bytes.extend("abcde")
  let prefix = bytes
  bytes.truncate(2usize)
  assert bytes.capacity == prefix.capacity() && prefix.len() == 5usize
  bytes.extend(prefix)
  assert bytes.as_string() == "ababcde" && prefix.as_string() == "abcde"
  bytes.extend(bytes)
  assert bytes.as_string() == "ababcdeababcde" && bytes.capacity() >= bytes.len()
  // Growing the outer list can relocate the header of the source list.
  var nodes: List[Branch] = List.with_capacity(1usize)
  nodes.push(Branch(id: 1, children: List.from([Branch(id: 2, children: List.empty())])))
  nodes.extend(nodes[0usize].children)
  assert nodes.len() == 2usize && nodes[1usize].id == 2
  assert nodes[0usize].children[0usize].id == 2
}

fn test_with_capacity() -> Int {
  var xs: List[Int] = List.with_capacity(0usize)
  if xs.len() != 0usize { return 1 }
  xs.push(10)
  xs.push(20)
  if xs.len() != 2usize || xs[0usize] != 10 || xs[1usize] != 20 { return 2 }

  var ys = List.with_capacity.[F32](16usize)
  if ys.len() != 0usize { return 3 }
  for i in 0usize..16usize {
    ys.push(to_f32(i) * 1.5f32)
  }
  if ys.len() != 16usize || ys[4usize] != 6.0f32 { return 4 }

  var bs = Bytes.with_capacity(32usize)
  if bs.len() != 0usize { return 5 }
  bs.push(0x47u8)
  bs.push(0x49u8)
  bs.push(0x46u8)
  if bs.len() != 3usize || bs[0usize] != 0x47u8 || bs[2usize] != 0x46u8 { return 6 }
  0
}

fn test_filled() -> Int {
  let z0: List[Int] = List.filled(0usize, 99)
  if z0.len() != 0usize { return 10 }

  let b1: List[U8] = List.filled(13usize, 0x5au8)
  if b1.len() != 13usize || b1[0usize] != 0x5au8 || b1[12usize] != 0x5au8 { return 11 }

  let bf = Bytes.filled(9usize, 0xa5u8)
  if bf.len() != 9usize || bf[0usize] != 0xa5u8 || bf[8usize] != 0xa5u8 { return 12 }

  let f4 = List.filled(100usize, 3.25f32)
  if f4.len() != 100usize || f4[0usize] != 3.25f32 || f4[99usize] != 3.25f32 { return 13 }

  let i8 = List.filled.[Int](7usize, -42)
  if i8.len() != 7usize || i8[0usize] != -42 || i8[6usize] != -42 { return 14 }

  let u2: List[U16] = List.filled(5usize, 1234u16)
  if u2.len() != 5usize || u2[0usize] != 1234u16 || u2[4usize] != 1234u16 { return 15 }

  /* Droppable elements: count=0 and count=5 must both have zero leaks */
  let s0: List[String] = List.filled(0usize, "drop-me-" + "zero")
  if s0.len() != 0usize { return 16 }
  let ss: List[String] = List.filled(5usize, "hello-" + "sweat")
  if ss.len() != 5usize || ss[0usize] != "hello-sweat" || ss[4usize] != "hello-sweat" { return 17 }

  /* Droppable struct elements */
  let ps = List.filled(3usize, Pair(a: 7i32, b: "pair-" + "ok"))
  if ps.len() != 3usize || ps[2usize].a != 7i32 || ps[2usize].b != "pair-ok" { return 18 }
  0
}

fn test_from() -> Int {
  let a = List.from([10, 20, 30, 40])
  if a.len() != 4usize || a[0usize] != 10 || a[3usize] != 40 { return 20 }

  let b: List[U8] = List.from([1, 2, 3])
  if b.len() != 3usize || b[0usize] != 1u8 || b[2usize] != 3u8 { return 21 }

  let c = List.from.[F32]([0.5f32, 1.5f32, 2.5f32])
  if c.len() != 3usize || c[1usize] != 1.5f32 { return 22 }

  let hdr = Bytes.from([0x47, 0x49, 0x46, 0x38, 0x39, 0x61])
  if hdr.len() != 6usize || hdr[0usize] != 0x47u8 || hdr[5usize] != 0x61u8 { return 23 }

  let arr: [Int; 3] = [7, 8, 9]
  let from_var = List.from(arr)
  if from_var.len() != 3usize || from_var[1usize] != 8 || arr[1usize] != 8 { return 24 }

  let s_arr = ["one-" + "1", "two-" + "2"]
  let from_s = List.from(s_arr)
  if from_s.len() != 2usize || from_s[0usize] != "one-1" || from_s[1usize] != "two-2" { return 25 }

  let from_lit_s = List.from(["alpha-" + "a", "beta-" + "b"])
  if from_lit_s.len() != 2usize || from_lit_s[1usize] != "beta-b" { return 26 }
  0
}

fn append_text(inout out: Bytes, ref s: String) {
  (inout out).extend(s)
}

fn test_reserve_and_extend_cow() -> Int {
  /* Basic reserve + CoW isolation */
  var a = List.from([1, 2, 3])
  let b = a
  a.reserve(0usize)
  a.reserve(50usize)
  a.push(4)
  if a.len() != 4usize || a[3usize] != 4 || b.len() != 3usize || b[2usize] != 3 { return 30 }

  /* Self-extend (aliasing dst == src) */
  a.extend(a)
  if a.len() != 8usize || a[0usize] != 1 || a[4usize] != 1 || a[7usize] != 4 { return 31 }

  /* CoW-shared extend (`c` shares `d`'s backing buffer) */
  var c = List.from(["x-" + "0", "y-" + "1"])
  let d = c
  c.extend(d)
  if c.len() != 4usize || d.len() != 2usize || c[2usize] != "x-0" || c[3usize] != "y-1" { return 32 }

  /* Self-extend with droppable Strings */
  c.extend(c)
  if c.len() != 8usize || c[4usize] != "x-0" || c[7usize] != "y-1" { return 33 }

  /* Extend from temporary expression (auto-dropped, 0 leaks) */
  c.extend(make_temp_list())
  if c.len() != 10usize || c[8usize] != "tmp1" || c[9usize] != "tmp2" { return 34 }

  /* Bytes reserve + extend + self-extend + temp */
  var buf = Bytes.from([0x47, 0x49, 0x46])
  let snap = buf
  buf.reserve(64usize)
  buf.extend(Bytes.from([0x38, 0x39, 0x61]))
  buf.extend(make_temp_bytes())
  buf.extend(buf)
  if snap.len() != 3usize || buf.len() != 16usize || buf[0usize] != 0x47u8 || buf[7usize] != 66u8 || buf[8usize] != 0x47u8 || buf[15usize] != 66u8 { return 35 }

  // Extending from a String copies the exact bytes without an intermediate list.
  var text = Bytes.with_capacity(32usize)
  let source = "é\0λ"
  let before = heap_alloc_count()
  text.extend("a")
  append_text(inout text, source)
  let saved = text
  text.extend("")
  if heap_alloc_count() != before { return 36 }
  text.extend("t" + String.from_int(7))
  if saved.as_string() != "aé\0λ" || text.as_string() != "aé\0λt7" { return 37 }
  var bytes: List[U8] = List.empty()
  bytes.extend(String.from_byte(255u8))
  if bytes.len() != 1usize || bytes[0usize] != 255u8 { return 38 }

  var digits = Bytes.with_capacity(64usize)
  let start = heap_alloc_count()
  digits.push_int(Int.min)
  digits.push(44u8)
  digits.push_u64(U64.max)
  if !digits.try_push_int(-7, 43usize) { return 39 }
  let snapshot = digits
  if digits.try_push_int(10, 44usize) || digits.try_push_int(0, 0usize) { return 40 }
  if heap_alloc_count() != start { return 41 }
  digits.push_int(0)
  if snapshot.as_string() != "-9223372036854775808,18446744073709551615-7" { return 42 }
  if digits.as_string() != snapshot.as_string() + "0" { return 43 }
  0
}

fn push_then_return(inout xs: List[U16], value: U16) -> U16 {
  xs.push(value)
  value + 1
}

fn test_scalar_push() {
  // Evaluate an argument that grows the receiver before reading its header.
  var xs: List[U16] = List.empty()
  xs.push(push_then_return(inout xs, 511u16))
  assert #xs == 2 && xs[0] == 511 && xs[1] == 512
  xs.reserve(600)
  let old = xs
  for i in 300 { xs.push(to_u16(i + 1024)) }
  assert #old == 2 && old[0] == 511 && old[1] == 512
  assert #xs == 302 && xs[2] == 1024 && xs[301] == 1323
  xs.extend(xs)
  assert #xs == 604 && xs[302] == 511 && xs[603] == 1323
  var small: List[F32] = List.with_capacity(3)
  var large: List[F64] = List.with_capacity(3)
  for i in 5 {
    small.push(to_f32(i + 1) * -1.5)
    large.push(to_f64(i + 1) * 1.25)
  }
  assert small[1] == -3.0 && small[4] == -7.5
  assert large[1] == 2.5 && large[4] == 6.25
}

struct SliceState { values: List[Int], labels: List[String] }
struct Item { value: Int, log: Box[Int] }
impl Drop for Item {
  fn drop(inout self) { self.log.set(self.log.get() * 10 + self.value) }
}

fn once(counter: Box[Int], value: USize) -> USize {
  counter.set(counter.get() + 1)
  value
}

fn shorten[T](inout xs: List[T], n: USize) { xs.truncate(n) }

// This tuple and its Box types are first instantiated inside the body.
// Destruction flags for new types are resolved after checking the body.
fn truncate_shared(log: Box[Int]) {
  var xs: List[(Int, Box[Item])] = List.empty()
  for i in 1..4 { xs.push((i, Box.new(Item(value: 1, log: log)))) }
  let alias = xs
  xs.truncate(0usize)
  assert xs.is_empty() && alias.len() == 3usize && log.get() == 0
}

fn copied_ranges(ref token: Box[Int]) {
  let rows = List.filled(4usize, token)
  assert token.strong_count() == 5u64
  let span = rows[1usize..3usize]
  assert token.strong_count() == 7u64
  let sorted = span.sort_by(fn(a: Box[Int], b: Box[Int]) -> Int { a.get() - b.get() })
  assert token.strong_count() == 9u64
  var snapshot = rows
  snapshot.extend(sorted)
  assert token.strong_count() == 15u64
  assert snapshot.len() == 6usize && rows.len() == 4usize
}

fn test_truncate() {
  let drops = Box.new(0)
  truncate_shared(drops)
  assert drops.get() == 111
  var items = List.from([1, 2, 3])
  var old = items
  let count = Box.new(0)
  let before = heap_alloc_count()
  items.truncate(3usize)
  items.truncate(18446744073709551615usize)
  assert items.len() == 3usize
  items.truncate(once(count, 1usize))
  assert count.get() == 1
  assert heap_alloc_count() == before
  assert items.len() == 1usize && items[0usize] == 1
  old[0usize] = 7
  items.push(9)
  assert old[0usize] == 7 && old[1usize] == 2 && old[2usize] == 3
  assert items[0usize] == 1 && items[1usize] == 9
  items.truncate(0usize)
  items.truncate(0usize)
  assert items.is_empty()
  var bytes = Bytes.empty()
  bytes.extend("abcd")
  let full = bytes
  bytes.truncate(2usize)
  bytes.push(33u8)
  assert bytes.len() == 3usize && bytes[2usize] == 33u8
  assert full.len() == 4usize && full[2usize] == 99u8

  var group = List.from([SliceState(values: old, labels: List.from(["a" + "1", "b" + "2"]))])
  let prior = group
  group[once(count, 0usize)].values.truncate(once(count, 2usize))
  assert count.get() == 3
  assert group[0usize].values.len() == 2usize && prior[0usize].values.len() == 3usize
  (inout group[0usize].labels).truncate(1usize)
  group[0usize].labels.push("cc")
  assert group[0usize].labels[1usize] == "cc" && prior[0usize].labels[1usize] == "b2"

  var boxed = Box.new(List.from([22, 33, 44]))
  boxed.truncate(1usize)
  assert boxed.get().len() == 1usize
  var names = Box.new(List.from(["a" + "1", "b" + "2"]))
  names.truncate(1)
  assert names.get().len() == 1usize && names.get()[0usize] == "a1"
  let keep = Box.new(22)
  copied_ranges(keep)
  assert keep.strong_count() == 1u64
  var owners = List.from([keep, keep, keep])
  assert keep.strong_count() == 4u64
  owners.truncate(6usize)
  assert keep.strong_count() == 4u64
  shorten(inout owners, 1usize)
  assert keep.strong_count() == 2u64
  owners.truncate(0usize)
  assert keep.strong_count() == 1u64

  let log = Box.new(0)
  var guards: List[Item] = List.empty()
  for i in 1..4 { guards.push(Item(value: i, log: log)) }
  guards.truncate(1usize)
  assert log.get() == 32 && guards[0usize].value == 1
  guards.truncate(0usize)
  assert log.get() == 321
}

fn test_2d_loops_and_xmm() -> Int {
  var grid = List.filled(W * H, 0.0f32)
  let snap = grid
  /* Nested while loop with CoW hoisting + bounds-check dedup + direct XMM lowering */
  var y: USize = 0usize
  while y < H {
    let row = y * W
    var x: USize = 0usize
    while x < W {
      let idx = row + x
      grid[idx] = grid[idx] + to_f32(y) * 10.0f32 + to_f32(x)
      grid[idx] = -(-grid[idx])
      grid[idx] = 1.0f32 + grid[idx]
      x += 1usize
    }
    y += 1usize
  }
  /* Nested for loop with CoW hoisting */
  for fy in 0usize..H {
    for fx in 0usize..W {
      let p = fy * W + fx
      grid[p] += 0.5f32
    }
  }
  /* Verify snap was isolated by CoW and grid has exact expected values */
  if snap[0usize] != 0.0f32 || snap[W * H - 1usize] != 0.0f32 { return 40 }
  if grid[0usize] != 1.5f32 { return 41 }
  /* (5, 7) -> 50 + 7 + 1 + 0.5 = 58.5 */
  if grid[(H - 1usize) * W + LAST_X] != 58.5f32 { return 42 }
  if LAST_X != 7usize || MASK_BITS != 64usize || f64_to_int(SCALE_F) != 3 { return 43 }
  0
}

struct ReserveZero {}
resource struct ReserveTicket {
  n: Int
  log: Box[Int]
}
impl Drop for ReserveTicket {
  fn drop(inout self) { self.log.set(self.log.get() + 1) }
}
fn reserve_bump(inout rows: List[List[Int]]) -> USize {
  var i = 0
  while i < 20 {
    rows.push(List.from([9, 9, 9]))
    i += 1
  }
  5usize
}
fn reserve_generic[T](inout xs: List[T], extra: USize) { xs.reserve(extra) }

fn test_reserve_additional() -> Int {
  var xs = List.from([1, 2, 3])
  xs.reserve(2usize)
  if xs.capacity() < 5usize || xs.len() != 3usize { return 60 }
  var zs: List[ReserveZero] = List.empty()
  zs.reserve(4usize)
  zs.push(ReserveZero())
  if zs.len() != 1usize { return 61 }
  let drops = Box.new(0)
  var tickets: List[ReserveTicket] = List.empty()
  tickets.push(ReserveTicket(n: 1, log: drops))
  tickets.push(ReserveTicket(n: 2, log: drops))
  tickets.reserve(10usize)
  tickets.push(ReserveTicket(n: 3, log: drops))
  if tickets.len() != 3usize || tickets[2usize].n != 3 { return 62 }
  if drops.get() != 0 { return 66 }
  tickets.truncate(0usize)
  if drops.get() != 3 { return 67 }
  var generic = List.from([1])
  reserve_generic(inout generic, 10usize)
  if generic.capacity() < 11usize { return 63 }
  var rows = List.from([List.from([1])])
  rows[0usize].reserve(reserve_bump(inout rows))
  if rows.len() != 21usize || rows[0usize].len() != 1usize || rows[0usize].capacity() < 6usize { return 64 }
  var literal = b"abc"
  literal.reserve(10usize)
  literal.push(100u8)
  if literal.len() != 4usize || literal[3usize] != 100u8 { return 65 }
  0
}

fn main() io -> Unit {
  let r1 = test_with_capacity()
  let r2 = test_filled()
  let r3 = test_from()
  let r4 = test_reserve_and_extend_cow()
  let r6 = test_reserve_additional()
  test_scalar_push()
  test_truncate()
  test_capacity_and_aliases()
  test_indexed_borrows()
  let r5 = test_2d_loops_and_xmm()
  if r1 != 0 || r2 != 0 || r3 != 0 || r4 != 0 || r5 != 0 || r6 != 0 {
    print("FAIL r1={r1} r2={r2} r3={r3} r4={r4} r5={r5} r6={r6}")
    return
  }
  print("OK")
}
'''

# Compare allocation identity as well as values. A needless detach preserves
# the contents, so checking only element values cannot catch this regression.
LAZY_COW_PROGRAM = r'''
module main
use std.rt (addr_of)

fn shares_storage(ref xs: List[Int], ref ys: List[Int]) -> Bool {
  unsafe { addr_of(xs[0usize]) == addr_of(ys[0usize]) }
}

fn fill(inout xs: List[Int], start: USize, end: USize) {
  for i in start..end { xs[i] = 4 }
  var i = start
  while i < end {
    xs[i] = 5
    i += 1usize
  }
  for _ in start..end { xs[0usize] = 6 }
}

fn update(inout xs: List[Int], enabled: Bool) -> Int {
  var total = 0
  for i in 0usize..xs.len() {
    if enabled { xs[i] += 1 }
    total += xs[i]
  }
  var i = 0usize
  while i < xs.len() {
    if enabled { xs[i] += 2 }
    total += xs[i]
    i = i + 1usize
  }
  total
}

fn skip(inout xs: List[Int], n: USize) {
  for i in 0usize..xs.len() {
    for _ in 0usize..n { xs[i] = 7 }
  }
  for i in 0usize..xs.len() {
    if i >= n { break }
    xs[i] = 8
  }
  for _ in 1usize..=n { xs[0usize] = 9 }
}

/* In stripped x86-64 builds a fixed-array first parameter enables the
   small-loop path. The loop's cached list pointer must expire on exit. */
@inline(never)
fn read_after(ref weights: [Int; 2], inout xs: List[Int]) -> Int {
  var total = 0
  for i in 0usize..2usize {
    total += xs[i + 1usize]
  }
  xs[1usize] = weights[0usize]
  total + xs[1usize]
}

fn main() {
  let saved = List.from([0, 2, 3])
  var values = saved
  let weights = [8, 9]
  assert read_after(weights, inout values) == 13
  assert values[1usize] == 8 && saved[1usize] == 2

  let original = List.filled(4usize, 1)
  var xs = original
  fill(inout xs, 2usize, 2usize)
  fill(inout xs, 3usize, 1usize)
  assert shares_storage(xs, original)
  assert update(inout xs, false) == 8
  assert shares_storage(xs, original)
  skip(inout xs, 0usize)
  assert shares_storage(xs, original)
  assert update(inout xs, true) == 24
  assert !shares_storage(xs, original)
  assert xs[3usize] == 4 && original[3usize] == 1
  xs = original
  fill(inout xs, 1usize, 3usize)
  assert xs[0usize] == 6 && xs[1usize] == 5 && original[1usize] == 1
  xs = original
  skip(inout xs, 1usize)
  assert xs[0usize] == 9 && xs[1usize] == 7 && original[0usize] == 1
}
'''

FILTER_COUNT_PROGRAM = r'''
module main
use std.rt (heap_alloc_count, heap_live_count)

fn checks() {
  let xs = List.filled(4096usize, 7)
  let empty: List[Int] = List.empty()
  let before = heap_alloc_count()
  assert xs.filter(fn(x) { x == 7 }).len() == xs.len()
  assert xs.filter(fn(x) { x != 7 }).len == 0usize
  assert xs.filter(fn(x) { x < 0 }).is_empty()
  assert !xs.filter(fn(x) { x > 0 }).is_empty()
  assert empty.filter(fn(x) { x > 0 }).is_empty()
  assert heap_alloc_count() == before

  let min = 2
  let ys = List.from([1, 2, 3, 4])
  assert ys.filter(fn(x) { x > min }).len() == 2usize
  // A stored result still needs its own backing list.
  var selected = ys.filter(fn(x) { x > min })
  selected[0usize] = 99
  assert selected.len() == 2usize && selected[0usize] == 99 && ys[2usize] == 3
  let words = List.from(["one", "two", "three"])
  assert words.filter(fn(s) { s.len() > 3usize }).len() == 1usize
}

fn main() {
  checks()
  assert heap_live_count() == 0
}
'''

AFFINE_SWEEPS = r'''
module main
use std.rt (heap_alloc_count)
fn passes(value: Int, n: USize) {
  var xs = List.from([value, -17, 2, 45])
  let snap = xs
  let before = heap_alloc_count()
  for k in 2..7 {
    for i in 0usize..n { xs[i] = xs[i] * 2 - k }
  }
  let copies = if n == 0usize { 0u64 } else { 1u64 }
  assert heap_alloc_count() == before + copies
  for i in 0usize..xs.len() {
    var expected = snap[i]
    if i < n {
      for k in 2..7 { expected = expected * 2 - k }
    }
    assert xs[i] == expected
  }
  assert snap[0usize] == value && snap[1usize] == -17
}
fn wildcard() {
  var xs = List.from([-3, 0, 1])
  for _ in 0..5 {
    for i in 0usize..xs.len() { xs[i] *= 3 }
  }
  assert xs[0usize] == -729 && xs[1usize] == 0 && xs[2usize] == 243
}
fn compound() {
  // The upper bound for repeated subtraction can include Int.max.
  var xs = List.from([Int.max - 19, 0, 1])
  for k in 1..8 {
    for i in 0usize..xs.len() { xs[i] -= k }
  }
  assert xs[0usize] == Int.max - 47 && xs[1usize] == -28 && xs[2usize] == -27
}
fn commuted() {
  var xs = List.from([-3, 0, 1])
  for _k in 3..8 {
    for i in 0usize..xs.len() { xs[i] = 5 + 2 * xs[i] }
  }
  assert xs[0usize] == 59 && xs[1usize] == 155 && xs[2usize] == 187
}
fn calls(inout count: Int) -> USize {
  count += 1
  1usize
}
fn decline() {
  var xs = List.from([1, 1, 1])
  var count = 0
  for k in 0..4 {
    for i in 0usize..calls(inout count) { xs[i] += k }
  }
  assert count == 4 && xs[0usize] == 7
  for k in 1..5 {
    for i in 1usize..xs.len() { xs[i] = xs[i] + k }
  }
  assert xs[0usize] == 7 && xs[1usize] == 11
  for _ in 0..4 {
    for i in 0usize..xs.len() { xs[i] = xs[i] + xs[0usize] }
  }
  assert xs[0usize] == 112 && xs[1usize] == 221
  // The composed coefficient is too large for a signed immediate.
  for _ in 0..32 {
    for i in 0usize..xs.len() { xs[i] *= 2 }
  }
  assert xs[0usize] == 112 * 4294967296
}
fn main() {
  passes(2147483647, 0usize)
  passes(2147483647, 4usize)
  passes(-2147483648, 1usize)
  passes(2, 3usize)
  passes(2147483648, 4usize)
  wildcard()
  compound()
  commuted()
  decline()
}
'''

AFFINE_ERRORS = r'''fn fill(n: USize) {
  var xs = List.from([1152921504606846980])
  for _ in 0..3 {
    for i in 0usize..n {
      xs[i] = xs[i] * 2 - 5
    }
  }
}
fn main() { fill(LIMITusize) }
'''

OVERFLOW_PROGRAM = r'''
@forbid(unsafe)
module main

use std.io (print)

const BIG: Int = 9223372036854775807

fn main() io -> Unit {
  /* Must NOT silently wrap in const folding: must trap at runtime! */
  let x = BIG + 1
  print("{x}")
}
'''

SIMD_F32_PROGRAM = r'''
@forbid(unsafe)
module main

use std.io (print)
use std.rt (to_f32, to_f64, f32_bits, f64_to_int)

fn f32_sum_for(ref a: List[F32]) -> F32 {
  var acc = 0.0f32
  for i in 0usize..a.len() {
    acc += a[i]
  }
  acc
}

fn f32_dot_for(ref a: List[F32], ref b: List[F32]) -> F32 {
  var acc = 0.0f32
  for i in 0usize..a.len() {
    acc += a[i] * b[i]
  }
  acc
}

fn f32_add_for(ref a: List[F32], ref b: List[F32], inout c: List[F32]) -> Unit {
  for i in 0usize..a.len() {
    c[i] = a[i] + b[i]
  }
}

fn f32_scale_for(ref a: List[F32], k: F32, inout c: List[F32]) -> Unit {
  for i in 0usize..a.len() {
    c[i] = a[i] * k
  }
}

fn f32_saxpy_for(ref a: List[F32], ref b: List[F32], k: F32, inout c: List[F32]) -> Unit {
  for i in 0usize..a.len() {
    c[i] = a[i] * k + b[i]
  }
}

fn f32_mix_for(ref a: List[F32], ref b: List[F32], k: F32, m: F32, inout c: List[F32]) -> Unit {
  for i in 0usize..a.len() {
    c[i] = a[i] * k + b[i] * m
  }
}

fn f32_compound_while(ref a: List[F32], k: F32, inout c: List[F32]) -> Unit {
  var i: USize = 0usize
  let n = a.len()
  while i < n {
    c[i] += a[i] * k
    i += 1usize
  }
}

fn f32_inplace_scale(k: F32, inout c: List[F32]) -> Unit {
  for i in 0usize..c.len() {
    c[i] *= k
  }
}

fn check_len(n: USize) -> Int {
  var a = List.with_capacity.[F32](n)
  var b = List.with_capacity.[F32](n)
  for i in 0usize..n {
    /* Exact dyadic values so strict and fast-math results are exact! */
    let ia = to_f32((i % 16usize) + 1usize) * 0.25f32
    let ib = to_f32((i % 8usize) + 1usize) * 0.5f32
    a.push(ia)
    b.push(ib)
  }
  var c = List.filled(n, 0.0f32)
  var exp_sum = 0.0f32
  var exp_dot = 0.0f32
  for i in 0usize..n {
    let ia = to_f32((i % 16usize) + 1usize) * 0.25f32
    let ib = to_f32((i % 8usize) + 1usize) * 0.5f32
    exp_sum += ia
    exp_dot += ia * ib
  }

  let got_sum = f32_sum_for(a)
  let got_dot = f32_dot_for(a, b)
  if got_sum != exp_sum { return 1 }
  if got_dot != exp_dot { return 2 }

  f32_add_for(a, b, inout c)
  for i in 0usize..n {
    if c[i] != a[i] + b[i] { return 3 }
  }

  f32_scale_for(a, 2.5f32, inout c)
  for i in 0usize..n {
    if c[i] != a[i] * 2.5f32 { return 4 }
  }

  f32_saxpy_for(a, b, 1.5f32, inout c)
  for i in 0usize..n {
    if c[i] != a[i] * 1.5f32 + b[i] { return 5 }
  }

  f32_mix_for(a, b, 0.75f32, 0.25f32, inout c)
  for i in 0usize..n {
    if c[i] != a[i] * 0.75f32 + b[i] * 0.25f32 { return 6 }
  }

  f32_compound_while(a, 0.5f32, inout c)
  for i in 0usize..n {
    let expected = (a[i] * 0.75f32 + b[i] * 0.25f32) + a[i] * 0.5f32
    if c[i] != expected { return 7 }
  }

  f32_inplace_scale(2.0f32, inout c)
  for i in 0usize..n {
    let expected = ((a[i] * 0.75f32 + b[i] * 0.25f32) + a[i] * 0.5f32) * 2.0f32
    if c[i] != expected { return 8 }
  }
  0
}

fn main() io -> Unit {
  let lens = [0usize, 1usize, 3usize, 4usize, 7usize, 8usize, 15usize, 16usize, 17usize, 63usize, 64usize, 257usize]
  for k in 0usize..12usize {
    let r = check_len(lens[k])
    if r != 0 {
      print("FAIL len={lens[k]} code={r}")
      return
    }
  }
  print("SIMD_F32_OK")
}
'''


def run(cmd, timeout=60):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="./build/sweat-stage2")
    args = ap.parse_args()
    comp = os.path.abspath(args.compiler)
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    passed = 0
    failed = 0

    def check(name, cond, detail=""):
        nonlocal passed, failed
        if cond:
            print(f"  PASS  {name}")
            passed += 1
        else:
            print(f"  FAIL  {name}: {detail}")
            failed += 1

    with tempfile.TemporaryDirectory(prefix="sweat-list-bulk-") as tmp:
        src = os.path.join(tmp, "main.swt")
        with open(src, "w") as f:
            f.write(PROGRAM)

        # 1. Native x86-64 debug + release + verify-codegen + check-leaks
        modes = [
            ("x86_64 debug", [], []),
            ("x86_64 release+verify", ["--release", "--verify-codegen"], []),
            ("x86_64 check-leaks", ["--release", "--check-leaks"], []),
        ]
        if QEMU:
            modes.append(("aarch64 release", ["--target", "aarch64-linux", "--release"], [QEMU]))
        if NODE:
            modes.append(("wasm32 release", ["--target", "wasm32", "--release"], [NODE, "--no-warnings", "-e", WASI]))

        for label, flags, runner in modes:
            ext = ".wasm" if "wasm32" in label else ""
            out_bin = os.path.join(tmp, label.replace(" ", "_").replace("+", "_") + ext)
            b = run([comp, "build", src, "-o", out_bin] + flags)
            if b.returncode != 0:
                check(f"{label} build", False, b.stderr.strip())
                continue
            r = run(runner + [out_bin])
            ok = r.returncode == 0 and r.stdout.strip() == "OK"
            if "check-leaks" in label:
                ok = ok and ("leak" not in r.stderr.lower())
            check(f"{label} run", ok, f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")

        invalid_src = os.path.join(tmp, "wrong_element.swt")
        with open(invalid_src, "w") as f:
            f.write('module main\nfn main() { var xs = List.from([0, 1]); xs.extend("bad") }\n')
        result = run([comp, "check", invalid_src, "--human"])
        check("extend rejects String for non-byte lists",
              result.returncode != 0 and "`extend` argument type mismatch" in result.stderr, result.stderr)

        with open(invalid_src, "w") as f:
            f.write('module main\nfn main() { let xs = Bytes.empty(); let _ = xs.capacity(1usize) }\n')
        result = run([comp, "check", invalid_src, "--human"])
        check("capacity takes no arguments", result.returncode != 0
              and "E0601" in result.stderr and "capacity" in result.stderr, result.stderr)

        # The optimizer may hoist capacity but it cannot use it as an index bound.
        for case, program in [
            ("spare slots", """
  var buf = Bytes.with_capacity(16usize)
  buf.push(0u8)
  var total = 0u8
  for i in 0usize..buf.capacity() { total += buf[i] }
  assert total == 0u8"""),
            ("reserve overflow", """
  var xs = List.from([42])
  xs.reserve(18446744073709551615usize)"""),
        ]:
            with open(invalid_src, "w") as f:
                f.write("module main\nfn main() {" + program + "\n}\n")
            for label, flags, runner in modes:
                if "check-leaks" in label:
                    continue
                artifact = os.path.join(tmp, "must-trap")
                build = run([comp, "build", invalid_src, "-o", artifact, "--no-cache"] + flags)
                if build.returncode != 0:
                    check(f"{label} {case} build", False, build.stderr)
                    continue
                result = run(runner + [artifact])
                trap = ("unreachable" in result.stderr if "wasm32" in label else
                        result.returncode == 101 and "panic:" in result.stderr)
                check(f"{label} {case} traps", result.returncode != 0 and trap, result.stderr)

        native_modes = [("x86_64", [], []), ("x86_64_stripped", ["--strip"], [])]
        if QEMU:
            native_modes.append(("aarch64", ["--target", "aarch64-linux"], [QEMU]))
        for case, program in [("lazy_cow", LAZY_COW_PROGRAM), ("filter_count", FILTER_COUNT_PROGRAM)]:
            native_src = os.path.join(tmp, case + ".swt")
            with open(native_src, "w") as f:
                f.write(program)
            for label, flags, runner in native_modes:
                binary = os.path.join(tmp, f"{case}_{label}")
                b = run([comp, "build", native_src, "--release", "--verify-codegen",
                         "--check-leaks", "--no-cache", "-o", binary] + flags)
                if b.returncode:
                    check(f"{label} {case} build", False, b.stderr.strip())
                    continue
                r = run(runner + [binary])
                check(f"{label} {case}", r.returncode == 0 and "leak" not in r.stderr.lower(), r.stderr.strip())

        # reserve must compile for Mach-O/PE targets. Empty-based programs
        # only: List.from/with_capacity are unsupported there, reserve is not.
        # Desktop binaries cannot run here, so this is compile-only evidence
        # under --verify-codegen for both the normal and checked-overflow paths.
        for case, body in [
            ("reserve", "var xs: List[Int] = List.empty(); xs.reserve(4usize); xs.reserve(0usize); xs.push(1); var b: Bytes = Bytes.empty(); b.reserve(8usize); b.push(65u8)"),
            ("reserve overflow", "var xs: List[Int] = List.empty(); xs.push(42); xs.reserve(18446744073709551615usize)"),
        ]:
            cross_src = os.path.join(tmp, "reserve_cross.swt")
            with open(cross_src, "w") as f:
                f.write("module main\nfn main() { " + body + " }\n")
            for tgt in ("windows-x64", "macos-aarch64", "uefi-x64"):
                cb = run([comp, "build", cross_src, "--no-cache", "--verify-codegen", "--target", tgt, "-o", os.path.join(tmp, "reserve_" + tgt)])
                check(f"{case} cross-compiles {tgt}", cb.returncode == 0, cb.stderr.strip())
            cb = run([comp, "build", cross_src, "--no-cache", "--verify-codegen", "--target", "ios-arm64", "--emit-obj", "-o", os.path.join(tmp, "reserve-ios.o")])
            check(f"{case} cross-compiles ios-arm64", cb.returncode == 0, cb.stderr.strip())

        # A stripped x86-64 build can fuse a checked affine sweep after
        # proving every prefix safe. Other builds still run the same source.
        sweep_src = os.path.join(tmp, "sweeps.swt")
        sweep_bin = os.path.join(tmp, "sweeps")
        with open(sweep_src, "w") as f:
            f.write(AFFINE_SWEEPS)
        for mode in ("--release", "--no-opt"):
            b = run([comp, "build", sweep_src, mode, "--strip", "--verify-codegen",
                     "--no-cache", "--opt-notes", "-o", sweep_bin])
            if b.returncode:
                check(f"affine sweeps {mode} build", False, b.stderr.strip())
                continue
            notes = [line for line in (b.stdout + b.stderr).splitlines() if "[affine-sweep]" in line]
            expected = ["passes", "wildcard", "compound", "commuted"] if mode == "--release" else []
            check(f"affine sweeps {mode} selection", len(notes) == len(expected) and
                  all(any(f"] {name}:" in note for note in notes) for name in expected), repr(notes))
            r = run([sweep_bin])
            check(f"affine sweeps {mode} results and CoW", r.returncode == 0, r.stderr.strip())

        # Pass three multiplies to 2**63 + 2 before subtracting five. The
        # final result alone fits. A second element fails bounds on pass one.
        for n, reason in [(1, "integer overflow"), (2, "index out of bounds")]:
            with open(sweep_src, "w") as f:
                f.write(AFFINE_ERRORS.replace("LIMIT", str(n)))
            b = run([comp, "build", sweep_src, "--release", "--strip", "--verify-codegen",
                     "--no-cache", "--opt-notes", "-o", sweep_bin])
            if b.returncode:
                check(f"affine sweeps {reason} build", False, b.stderr.strip())
                continue
            r = run([sweep_bin])
            check(f"affine sweeps {reason}", "[affine-sweep] fill:" in b.stdout + b.stderr and
                  r.returncode == 101 and reason in r.stderr and "sweeps.swt:5 in fill" in r.stderr,
                  r.stderr.strip())

        # 2. Verify const folding preserves signed overflow traps
        ov_src = os.path.join(tmp, "overflow.swt")
        ov_bin = os.path.join(tmp, "overflow")
        with open(ov_src, "w") as f:
            f.write(OVERFLOW_PROGRAM)
        b = run([comp, "build", ov_src, "-o", ov_bin, "--release"])
        if b.returncode == 0:
            r = run([ov_bin])
            check("const-fold preserves overflow trap", r.returncode != 0, f"rc={r.returncode} out={r.stdout!r}")
        else:
            # Compile-time rejection of overflow is also acceptable
            check("const-fold preserves overflow trap", True)

        # 3. Verify 2D CoW hoisting eliminated _SW_cow_unique from inner loop of test_2d_loops_and_xmm
        rel_bin = os.path.join(tmp, "x86_64_release_verify")
        asm = run([comp, "asm", src, "--release", "--fn", "test_2d_loops_and_xmm"])
        if asm.returncode == 0:
            cow_calls = asm.stdout.count("_SW_cow_unique")
            # At most 2 hoisted calls (one before outer while, one before outer for) - NOT inside inner loops
            check("2D loop CoW hoisting (<=2 _SW_cow_unique calls)", cow_calls <= 2, f"found {cow_calls}")
        else:
            check("sweat asm inspection", False, asm.stderr.strip())

        # 4. F32 SIMD loop vectorization tests (x86-64 strict, fast-math, no-simd, opt-notes, AArch64 NEON)
        simd_src = os.path.join(tmp, "simd_f32.swt")
        with open(simd_src, "w") as f:
            f.write(SIMD_F32_PROGRAM)

        simd_modes = [
            ("f32 simd x86_64 release+verify", ["--release", "--verify-codegen", "--opt-notes"], []),
            ("f32 simd x86_64 fast-math", ["--release", "--fast-math", "--verify-codegen", "--opt-notes"], []),
            ("f32 simd x86_64 no-simd", ["--release", "--no-simd"], []),
        ]
        if QEMU:
            simd_modes.append(("f32 simd aarch64 neon", ["--target", "aarch64-linux", "--release"], [QEMU]))
            simd_modes.append(("f32 simd aarch64 neon fast-math", ["--target", "aarch64-linux", "--release", "--fast-math"], [QEMU]))

        for label, flags, runner in simd_modes:
            out_bin = os.path.join(tmp, label.replace(" ", "_").replace("+", "_"))
            b = run([comp, "build", simd_src, "-o", out_bin] + flags)
            if b.returncode != 0:
                check(f"{label} build", False, b.stderr.strip())
                continue
            r = run(runner + [out_bin])
            check(f"{label} run", r.returncode == 0 and r.stdout.strip() == "SIMD_F32_OK", f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
            if "--opt-notes" in flags:
                notes = b.stdout + b.stderr
                has_for = "avx2 f32 for loop" in notes
                has_while = "avx2 f32 while loop" in notes
                check(f"{label} opt-notes", has_for and has_while, f"notes={notes!r}")

        # 5. Verify examples/hello binary sizes stay exact (840 B x86-64, 792 B AArch64)
        hello_dir = os.path.join(repo, "examples", "hello")
        h_x64 = os.path.join(tmp, "hello_x64")
        b = run([comp, "build", hello_dir, "-o", h_x64, "--release", "--strip"])
        sz_x64 = os.path.getsize(h_x64) if b.returncode == 0 else -1
        check("examples/hello x86-64 == 840 B", sz_x64 == 840, f"got {sz_x64} B ({b.stderr.strip()})")

        h_a64 = os.path.join(tmp, "hello_a64")
        b = run([comp, "build", hello_dir, "-o", h_a64, "--target", "aarch64-linux", "--release", "--strip"])
        sz_a64 = os.path.getsize(h_a64) if b.returncode == 0 else -1
        check("examples/hello aarch64 == 792 B", sz_a64 == 792, f"got {sz_a64} B ({b.stderr.strip()})")

    print(f"\n{passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
