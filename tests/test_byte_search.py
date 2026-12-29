#!/usr/bin/env python3
"""Check vector byte searches and counts, scalar tails and original traps."""
import argparse
import platform
import random
import re
import subprocess
import tempfile
from pathlib import Path

from test_native_layout import OBJDUMP, ROOT, build, line_of, run, write_source

SOURCE = """module byte_search
use std.core (StringView)
use std.env (ArgView, arg_view)
use std.io (println)
use std.rt (addr_of, ptr_from_int, store_u8, store_u64, syscall, to_u64, to_usize)

@inline(never)
fn locate(s: ArgView, start: Int, delimiter: Int) -> Int {
  var i = start
  while (i < s.size &&
      s[i] != delimiter) { i++ }
  i
}
@inline(never)
fn skip(s: ArgView, start: Int, delimiter: Int) -> Int {
  var i = start
  while i < s.size && delimiter == s[i] { i = i + 1 }
  i
}
@inline(never)
fn literal(s: String, start: USize) -> USize {
  var i = start
  while i < s.len() && s.byte_at(i) != 58u8 { i += 1usize }
  i
}
@inline(never)
fn unsigned_skip(s: ArgView, start: USize) -> USize {
  var i = start
  while i < s.len() && s.byte_at(i) == 255u8 { i += 1usize }
  i
}
@inline(never)
fn typed(s: ArgView, start: USize, needle: U8) -> USize {
  var i = start
  while i < s.len() && needle != s.byte_at(i) { i++ }
  i
}
@inline(never)
fn pivot_first(s: ArgView, start: Int) -> Int {
  var i = start
  while i < s.size && 58 != s[i] { i++ }
  i
}
@inline(never)
fn fields(s: ArgView) -> Int {
  var i; var total
  while i < s.size {
    while i < s.size && s[i] == 58 { i++ }
    let start = i
    while i < s.size && s[i] != 58 { i++ }
    if i > start { total += start + 1 }
  }
  total
}
@inline(never)
fn shortened(s: StringView) -> Int {
  var i
  while i < s.size && s[i] != 58 { i++ }
  i
}
@inline(never)
fn foreign(s: String, short: String) -> USize {
  var i = 0usize
  while i < s.len() && short.byte_at(i) != 58u8 { i++ }
  i
}
@inline(never)
fn changing(s: ArgView) -> Int {
  var i
  while i < s.size && s[i] != i { i++ }
  i
}
@inline(never)
fn stride(s: ArgView) -> Int {
  var i
  while i < s.size && s[i] != 58 { i += 2 }
  i
}
@inline(never)
fn count_tests(s: ArgView) -> Int {
  var i; var total
  while i < s.size && s[i] != 58 { total += i; i++ }
  total
}
@inline(never)
fn other(s: ArgView, short: ArgView) -> Int {
  var j
  while j < s.size && short[j] != 58 { j++ }
  j
}
@inline(never)
fn first(s: ArgView, lo: Int, hi: Int, needle: Int) -> Int {
  for i in lo..hi { if needle == s[i] { return i } }
  -1
}
@inline(never)
fn different(s: ArgView, needle: Int) -> Int {
  for i in s.size { if s[i] != needle { return i } }
  -1
}
@inline(never)
fn pair(s: ArgView, lo: Int, a: Int, b: Int) -> Int {
  for i in lo..s.size {
    if a == s[i - 1] && s[i] == b { return i - 1 }
  }
  -1
}
@inline(never)
fn forward_find(s: ArgView) -> Int {
  find i=#s-1: s[i] == 0 && s[i+1] == 0
}
@inline(never)
fn byte_words(s: ArgView) -> Int {
  var hits
  for i in 1..s.size {
    for j in 1..i {
      if s[i] != s[j] || s[i-1] != s[j-1] { hits++ }
    }
  }
  hits
}
@inline(never)
fn high_pair(s: ArgView) -> Int {
  for i in 1..s.size {
    if 128 == s[i] && s[i-1] == 255 { return i }
  }
  -1
}
@inline(never)
fn guarded_pair(s: ArgView) -> Int {
  for i in s.size {
    if s[i] == 58 && s[i+1] == 97 { return i }
  }
  -1
}
@inline(never)
fn near_pair(s: ArgView) -> Int {
  var total
  for i in 2..s.size {
    if s[i] == 255 && s[i-2] == 128 { total++ }
    if s[i] == 511 && s[i-1] == 128 { total++ }
    if s[i] == 255 || s[i-1] == 128 { total++ }
    if s[i] != 255 && s[i-1] != 128 { total++ }
  }
  total
}
@inline(never)
fn forward_pair(s: ArgView, lo: Int, hi: Int) -> Int {
  for i in lo..hi {
    if 97 == s[i+1] && 58 == s[i] { return i }
  }
  -1
}
@inline(never)
fn forward_guard(s: ArgView, hi: Int) -> Bool {
  any i=hi: s[i] == 255 || s[i+1] == 0
}
@inline(never)
fn forward_string(s: String, hi: USize) -> USize {
  find(USize.max) i=hi: s.byte_at(i) == 58u8 && s.byte_at(i+1usize) == 97u8
}
@inline(never)
fn saved_needle(s: ArgView) -> Int {
  find i=#s {
    let at = i
    s[i] == at
  }
}
@inline(never)
fn forward_split(s: ArgView, short: ArgView) -> Int {
  find i=#s-1: s[i] == 58 && short[i+1] == 97
}
@inline(never)
fn string_pair(s: String) -> USize {
  for i in 1usize..s.len() {
    if s.byte_at(i - 1usize) == 58u8 && 97u8 == s.byte_at(i) { return i }
  }
  USize.max
}
@inline(never)
fn note(inout visits: Int, pos: Int) -> Int { visits++; pos + 1 }
@inline(never)
fn action(s: ArgView, inout visits: Int) -> Int {
  let owned = s.to_string()
  for i in s.size { if s[i] == 58 { return note(inout visits, i) } }
  assert owned.len() == s.len()
  0
}
@inline(never)
fn split_pair(s: ArgView, other: ArgView) -> Int {
  for i in 1..s.size { if s[i - 1] == 58 && other[i] == 97 { return i } }
  -1
}
@inline(never)
fn inclusive(s: ArgView) -> Int {
  for i in 0..=s.size { if s[i] == 58 { return i } }
  -1
}
@inline(never)
fn evolving(s: ArgView) -> Int {
  for i in s.size { if s[i] == i { return i } }
  -1
}
@inline(never)
fn checked_hit(s: ArgView, x: Int) -> Int {
  for i in s.size { if s[i] == 58 { return i + x } }
  -1
}
@inline(never)
fn high_span(s: ArgView, start: Int) -> Int {
  var i = start
  while i < s.size && s[i] >= 128 && s[i] != 200 { i++ }
  i
}
@inline(never)
fn control_pos(s: ArgView, n: Int, bias: Int) -> Int {
  for i in n {
    let c = s[i]
    if c <= 31 || c == 127 { return bias + i }
  }
  -1
}
@inline(never)
fn high_count(s: ArgView, initial: Int) -> Int {
  var total = initial
  for i in s.size {
    let c = s[i]
    if !(c < 128 || c == 200) { total += 3 }
  }
  total
}
@inline(never)
fn has_control(s: ArgView) -> Bool {
  any i = s.size: s[i] < 32 || s[i] == 127
}
@inline(never)
fn all_high(s: ArgView) -> Bool {
  all i = s.size: s[i] >= 128 && s[i] != 200
}
@inline(never)
fn other_binding(s: ArgView, short: ArgView) -> Int {
  for i in s.size {
    let ignored = short[i]
    if s[i] == 58 { return i + ignored }
  }
  -1
}
@inline(never)
fn all_first(s: ArgView, lo: Int, hi: Int, needle: Int) -> Bool {
  all i = lo..hi: s[i] == needle
}
@inline(never)
fn any_first(s: ArgView, lo: Int, hi: Int, needle: Int) -> Bool {
  any i = lo..hi: s[i] == needle
}
@inline(never)
fn all_diff(s: ArgView, needle: Int) -> Bool {
  all i = 0..s.size: s[i] != needle
}
@inline(never)
fn any_diff(s: ArgView, needle: Int) -> Bool {
  any i = 0..s.size: s[i] != needle
}
@inline(never)
fn all_lit(s: String) -> Bool {
  all i = 0usize..s.len(): s.byte_at(i) == 58u8
}
@inline(never)
fn any_u8(s: ArgView, needle: U8) -> Bool {
  any i = 0usize..s.len(): needle != s.byte_at(i)
}
@inline(never)
fn quant_pair(s: ArgView, lo: Int) -> Bool {
  any i = lo..s.size: s[i - 1] == 58 && s[i] == 97
}
@inline(never)
fn quant_pair_all(s: ArgView) -> Bool {
  all i = 1..s.size: s[i - 1] != 58 || s[i] != 97
}
@inline(never)
fn quant_pair_ne(s: ArgView) -> Bool {
  any i = 1..s.size: s[i - 1] != 58 && s[i] != 97
}
@inline(never)
fn quant_pair_mixed(s: ArgView) -> Bool {
  any i = 1..s.size: s[i - 1] == 58 && s[i] != 97
}
@inline(never)
fn idx_all(s: ArgView, lo: Int, hi: Int) -> Bool {
  all i = lo..hi: s[i] != s[hi]
}
@inline(never)
fn idx_any_prev(s: ArgView, lo: Int, hi: Int) -> Bool {
  any i = lo..hi: s[i] == s[hi - 1]
}
@inline(never)
fn idx_pair(s: ArgView, lo: Int, hi: Int) -> Bool {
  all i = lo..hi: s[i] != s[hi] || s[i - 1] != s[hi - 1]
}
@inline(never)
fn sc_or(s: ArgView, hi: Int) -> Bool {
  all i = 1..hi: s[i - 1] == s[hi - 1] || s[i] == s[hi]
}
@inline(never)
fn prefix(s: ArgView, lo: Int, hi: Int) -> Int {
  var i = lo
  while i < hi && s[i] != s[hi] { i++ }
  i
}
@inline(never)
fn suffix(s: ArgView, lo: USize, hi: USize) -> USize {
  var i = lo
  while hi > i && s.byte_at(hi - 1usize) == s.byte_at(i) { i++ }
  i
}
@inline(never)
fn find_pair(s: ArgView, lo: Int, hi: Int) -> Int {
  var i = lo
  while i < hi && (s[i] != s[hi] || s[hi - 1] != s[i - 1]) { i++ }
  i
}
@inline(never)
fn skip_pair(s: ArgView, lo: Int, hi: Int) -> Int {
  var i = lo
  while hi > i && (s[i - 1] == s[hi - 1] || s[hi] == s[i]) { i++ }
  i
}
@inline(never)
fn mixed_pair(s: ArgView, lo: Int, hi: Int) -> Int {
  var i = lo
  while i < hi && (s[i] == s[hi] || s[hi - 1] != s[i - 1]) { i++ }
  i
}
@inline(never)
fn separate(s: ArgView, short: ArgView, hi: Int) -> Int {
  var i
  while i < hi && s[i] != short[hi] { i++ }
  i
}
@inline(never)
fn runs(s: ArgView, lo: Int, hi: Int, initial: Int) -> Int {
  var hits = initial
  for i in lo..hi {
    if i == 0 || s[i] != s[i - 1] { hits += 2 }
  }
  hits
}
@inline(never)
fn same(s: ArgView, lo: USize, hi: USize, initial: USize) -> USize {
  var hits = initial
  for i in lo..hi {
    if s.byte_at(i - 1usize) == s.byte_at(i) { hits += 1usize }
  }
  hits
}
@inline(never)
fn rises(s: ArgView, lo: Int, hi: Int) -> Int {
  var hits
  for i in lo..hi { if s[i - 1] < s[i] { hits += 2147483647 } }
  hits
}
@inline(never)
fn falls(s: ArgView, lo: Int) -> Int {
  var hits
  for i in lo..s.size { if s[i] < s[i - 1] { hits++ } }
  hits
}
@inline(never)
fn at_least(s: ArgView, lo: Int) -> Int {
  var hits
  for i in lo..s.size { if s[i] >= s[i - 1] { hits += 3 } }
  hits
}
@inline(never)
fn at_most(s: ArgView, lo: Int) -> Int {
  var hits
  for i in lo..s.size { if s[i - 1] >= s[i] { hits++ } }
  hits
}
@inline(never)
fn other_count(s: ArgView, short: ArgView) -> Int {
  var hits
  for i in 1..s.size { if s[i] != short[i - 1] { hits++ } }
  hits
}
@inline(never)
fn unguarded(s: ArgView) -> Int {
  var hits
  for i in s.size { if s[i] != s[i - 1] || i == 0 { hits++ } }
  hits
}
@inline(never)
fn large_step(s: ArgView) -> Int {
  var hits
  for i in 1..s.size { if s[i] == s[i - 1] { hits += 2147483648 } }
  hits
}
@inline(never)
fn weighted(s: ArgView, initial: Int) -> Int {
  var hits = initial
  for i in s.size { if i == 0 || s[i] == s[i - 1] { hits += 2147483647 } }
  hits
}
@inline(never)
fn equal_span(a: ArgView, b: ArgView, i: Int, j: Int) -> Int {
  var k
  while i+k < a.size && j+k < b.size && b[j+k] == a[i+k] { k++ }
  k
}
@inline(never)
fn equal_bytes(a: ArgView, b: ArgView) -> USize {
  var k = 0usize
  while k < a.len() && k < b.len() && a.byte_at(k) == b.byte_at(k) { k++ }
  k
}
@inline(never)
fn equal_strings(a: String, b: String) -> USize {
  var k = 0usize
  while k < #a && k < #b && a.byte_at(k) == b.byte_at(k) { k++ }
  k
}
// The read order differs from the order of the two guards. Short-circuit
// evaluation must still observe overflow in the first guard, and skip
// overflow in the second guard if the first was false.
@inline(never)
fn crossed_one(s: ArgView, i: Int, j: Int, m: Int, d: Int, lim: Int) -> Int {
  var k
  while i+k < m+d && j+k < lim && s[j+k] == s[i+k] { k++ }
  k
}
@inline(never)
fn crossed_two(a: ArgView, b: ArgView, i: Int, j: Int, m: Int, d: Int, lim: Int) -> Int {
  var k
  while i+k < m+d && j+k < lim && b[j+k] == a[i+k] { k++ }
  k
}
@inline(never)
fn crossed_skip(a: ArgView, b: ArgView, i: Int, j: Int, lim: Int, m: Int, d: Int) -> Int {
  var k
  while i+k < lim && j+k < m+d && b[j+k] == a[i+k] { k++ }
  k
}
@inline(never)
fn nested_prefix(a: ArgView, b: ArgView, i: Int) -> Int {
  var best
  for j in b.size {
    var k
    while i+k < a.size && j+k < b.size && a[i+k] == b[j+k] { k++ }
    best max= k
  }
  best
}
@inline(never)
fn inclusive_prefix(s: ArgView, i: Int, last: Int) -> Int {
  var best
  for j in 1..=last {
    var k
    while i+k < #s && j+k < #s && s[i+k] == s[j+k] { k++ }
    best max= k
  }
  best
}
@inline(never)
fn strided_prefix(s: ArgView, i: Int) -> Int {
  var best
  for j in 1..#s by 2 {
    var k
    while i+k < #s && j+k < #s && s[i+k] == s[j+k] { k++ }
    best max= k
  }
  best
}
@inline(never)
fn longest(s: ArgView, seed: Int) -> Int {
  let stop = #s / 3
  var best = seed
  for i in stop {
    for j in stop..#s {
      var k
      while i+k < stop && j+k < #s && s[j+k] == s[i+k] { k++ }
      best max= k
    }
  }
  best
}
@inline(never)
fn counted(s: ArgView, seed: Int) -> Int {
  let stop = #s / 3
  max(seed) i=stop for j=stop..#s: steps k while i+k < stop && j+k < #s && s[j+k] == s[i+k]
}
// A nonzero initial counter and an observable body both disqualify
// skipping. Every zero-length prefix still contributes one visit.
@inline(never)
fn different_seed(s: ArgView) -> Int {
  let stop = #s / 3
  max i=stop for j=stop..#s: steps(1) k while i+k < stop && j+k < #s && s[j+k] == s[i+k]
}
@inline(never)
fn count_visits(s: ArgView) -> Int {
  let stop = #s / 3
  var visits
  let longest = max i=stop for j=stop..#s {
    visits++
    steps k while i+k < stop && j+k < #s && s[j+k] == s[i+k]
  }
  visits + longest
}
@inline(never)
fn after_offset(s: ArgView) -> Int {
  let stop = #s / 2
  var best = -7
  for i in stop {
    for j in 32..#s {
      var k
      while j+k < #s && i+k < stop && s[i+k] == s[j+k] { k++ }
      if best < k { best = k }
    }
  }
  best
}
// A large seed cannot suppress a trap when the limit is unchecked.
@inline(never)
fn excess_prefix(s: ArgView, stop: Int) -> Int {
  var best = Int.max
  for i in stop {
    for j in 0..#s {
      var k
      while i+k < stop && j+k < #s && s[i+k] == s[j+k] { k++ }
      best max= k
    }
  }
  best
}
@inline(never)
fn excess_counted(s: ArgView, stop: Int) -> Int {
  max(Int.max) i=stop for j=0..#s: steps k while i+k < stop && j+k < #s && s[i+k] == s[j+k]
}
@inline(never)
fn guarded_center(s: ArgView) -> Int {
  let center = 2
  if #s < 5 || s[center] != 58 { return -1 }
  s[center-2] + s[center+2]
}
@inline(never)
fn adjusted_center(s: ArgView, delta: Int) -> Int {
  var center = 2
  if #s < 5 { return -1 }
  center += delta
  s[center+1]
}
@inline(never)
fn before_center(s: ArgView) -> Int {
  let center = 1
  if #s < 5 { return -1 }
  s[center - 2]
}
@inline(never)
fn past_center(s: ArgView) -> Int {
  let center = 2
  if #s < 5 { return -1 }
  s[center+3]
}
@inline(never)
fn other_center(s: ArgView, short: ArgView) -> Int {
  let center = 1
  if #s < 5 { return -1 }
  short[center+1]
}
// An anonymous read-only mapping supplies zero bytes without allocating
// a 4 GiB buffer. The vector prefix alone overflows signed multiplication.
// Scalar replay must still trap on the very first increment.
fn wide_view(original: ArgView) unsafe io -> Int {
  let size = 4294967313
  let base = syscall(9, 0, size, 1, 34, -1, 0)
  assert base > 0
  var view = original
  store_u64(addr_of(view), 0usize, to_u64(base))
  store_u64(addr_of(view), 8usize, to_u64(size))
  weighted(view, Int.max)
}
// Put the last byte immediately before an inaccessible page. A whole-block
// load in any incomplete tail (even if masked afterwards) would fault here.
fn page_end(original: ArgView) unsafe io {
  let page = syscall(9, 0, 20480, 3, 34, -1, 0)
  assert page > 0
  assert syscall(10, page, 4096, 0, 0, 0, 0) == 0
  assert syscall(10, page + 8192, 4096, 0, 0, 0, 0) == 0
  assert syscall(10, page + 16384, 4096, 0, 0, 0, 0) == 0
  let base = page + 4096
  for i in 0usize..4096usize { store_u8(ptr_from_int(to_usize(base)), i, 255u8) }
  // Each sequence ends at its own guard, even when lengths differ.
  let second = page + 16384 - 96
  let ptr = ptr_from_int(to_usize(second))
  for i in 0usize..96usize { store_u8(ptr, i, 255u8) }
  var peer = original
  store_u64(addr_of(peer), 0usize, to_u64(second))
  store_u64(addr_of(peer), 8usize, 96u64)
  for n in 0..=96 {
    // ArgView is a non-owning pointer/length pair. Only this test fixture
    // constructs a view of the mapping; no copy escapes the iteration.
    var view = original
    store_u64(addr_of(view), 0usize, to_u64(base + 4096 - n))
    store_u64(addr_of(view), 8usize, to_u64(n))
    assert view.size == n
    assert equal_span(peer, view, 0, 0) == n
    assert equal_span(view, peer, 0, 0) == n
    assert equal_bytes(view, peer) == to_usize(n)
    assert equal_bytes(peer, view) == to_usize(n)
    let third = n / 3
    assert longest(view, 0) == third
    assert longest(view, Int.max) == Int.max
    assert counted(view, 0) == third
    assert counted(view, Int.max) == Int.max
    assert count_visits(view) == third*(n-third) + third
    // A disjoint suffix forces both filters to run to the guard. A
    // first-byte hit in the last three lanes cannot improve a seed of 3.
    if third > 3 {
      let head = ptr_from_int(to_usize(base + 4096 - n))
      for i in 0..third { store_u8(head, to_usize(i), 0u8) }
      assert longest(view, -1) == 0
      assert longest(view, 3) == 3
      assert counted(view, -1) == 0 && different_seed(view) == 1
      for i in n-3..n { store_u8(head, to_usize(i), 0u8) }
      assert longest(view, 3) == 3
      assert longest(view, 0) == 3
      assert counted(view, 0) == 3
      // The last eligible word may straddle the old vector boundary.
      // Grow a match right up to the guard, leaving exactly one start
      // that can beat each seed. This also exercises unaligned matches.
      for span in 4..=third {
        store_u8(head, to_usize(n-span), 0u8)
        assert longest(view, span-1) == span
        assert counted(view, span-1) == span
      }
      for i in 0..third { store_u8(head, to_usize(i), 255u8) }
      for i in n-third..n { store_u8(head, to_usize(i), 255u8) }
    }
    let offset = after_offset(view)
    if n <= 32 { assert offset == -7 }
    else if n < 64 { assert offset == n - 32 }
    else { assert offset == n / 2 }
    if n > 0 {
      assert equal_span(peer, view, 96 - n, 1) == n - 1
      assert equal_span(view, peer, 1, 96 - n) == n - 1
    }
    if n == 96 {
      for lane in 0..96 {
        store_u8(ptr, to_usize(lane), 0u8)
        assert equal_span(view, peer, 0, 0) == lane
        assert equal_bytes(peer, view) == to_usize(lane)
        store_u8(ptr, to_usize(lane), 255u8)
      }
    }
    assert locate(view, 0, 0) == n
    assert skip(view, 0, 255) == n
    assert unsigned_skip(view, 0usize) == to_usize(n)
    assert typed(view, 0usize, 42u8) == to_usize(n)
    assert first(view, 0, n, 42) == -1
    assert different(view, 255) == -1
    assert pair(view, 1, 255, 42) == -1
    assert forward_find(view) == -1
    assert forward_pair(view, 0, n - 1) == -1
    assert forward_guard(view, n) == (n > 0)
    assert guarded_pair(view) == -1
    assert high_pair(view) == -1
    assert byte_words(view) == 0
    assert saved_needle(view) == -1
    let expected = if n >= 2 { 0 } else { -1 }
    assert pair(view, 1, 255, 255) == expected
    if n > 0 { assert locate(view, 1, 127) == n }
    assert suffix(view, 0usize, to_usize(n)) == to_usize(n)
    assert prefix(view, n, n) == n
    assert all_first(view, 0, n, 255)
    assert any_first(view, 0, n, 255) == (n > 0)
    assert all_diff(view, 255) == (n == 0)
    assert !any_diff(view, 255)
    assert !any_u8(view, 255u8)
    assert any_u8(view, 0u8) == (n > 0)
    assert high_span(view, 0) == n
    assert control_pos(view, n, 0) == -1
    assert high_count(view, -5) == n * 3 - 5
    assert all_high(view)
    assert !has_control(view)
    let run_count = if n == 0 { 0 } else { 2 }
    let comparisons = if n == 0 { 0 } else { n - 1 }
    assert runs(view, 0, n, 0) == run_count
    if n > 0 {
      // The first comparison is true. Reading view[n] would fault.
      assert skip_pair(view, 1, n) == n
      assert find_pair(view, 1, n - 1) == 1
      assert same(view, 1usize, to_usize(n), 0usize) == to_usize(n - 1)
      // Quantifier short-circuit: s[i-1] == s[n-1] always holds here, so
      // the out-of-bounds s[n] read must never be evaluated.
      assert sc_or(view, n)
      assert !quant_pair(view, 1)
      assert quant_pair_all(view)
      assert quant_pair_ne(view) == (n > 1)
      assert !quant_pair_mixed(view)
    }
    if n > 2 {
      assert !idx_all(view, 1, n - 1)
      assert !idx_pair(view, 1, n - 1)
    }
    if n > 1 { assert idx_any_prev(view, 1, n) }
    // A shifted load before the first byte would hit the leading guard.
    store_u64(addr_of(view), 0usize, to_u64(base))
    assert runs(view, 0, n, 0) == run_count
    assert at_least(view, 1) == 3 * comparisons
    assert !quant_pair(view, 1)
    assert quant_pair_ne(view) == (comparisons > 0)
  }
  // argv cannot contain NUL. Put two adjacent NULs in every possible
  // lane, including the pair that straddles two consecutive blocks.
  var binary = original
  let data = base + 4096 - 81
  store_u64(addr_of(binary), 0usize, to_u64(data))
  store_u64(addr_of(binary), 8usize, 81u64)
  let bytes = ptr_from_int(to_usize(data))
  store_u8(bytes, 79usize, 0u8)
  store_u8(bytes, 80usize, 0u8)
  for lane in 16..32 {
    store_u8(bytes, to_usize(lane), 0u8)
    store_u8(bytes, to_usize(lane + 1), 0u8)
    assert prefix(binary, 0, 80) == lane
    assert find_pair(binary, 1, 80) == lane + 1
    assert pair(binary, 1, 0, 0) == lane
    assert forward_find(binary) == lane
    assert high_span(binary, 0) == lane
    assert control_pos(binary, 81, -1) == lane - 1
    assert high_count(binary, 0) == 77 * 3
    assert !all_high(binary)
    assert has_control(binary)
    assert !idx_pair(binary, 1, 80)
    assert runs(binary, 0, 81, 0) == 8
    assert weighted(binary, -5) == 78 * 2147483647 - 5
    assert rises(binary, 1, 81) == 2147483647
    assert falls(binary, 1) == 2
    store_u8(bytes, to_usize(lane), 255u8)
    store_u8(bytes, to_usize(lane + 1), 255u8)
  }
  store_u8(bytes, 40usize, 58u8)
  store_u8(bytes, 41usize, 97u8)
  assert forward_find(binary) == 79
  assert forward_pair(binary, 0, 80) == 40
  assert forward_pair(binary, 41, 80) == -1
  assert forward_pair(binary, 0, 40) == -1
  assert forward_pair(binary, 40, 41) == 40
  assert forward_pair(binary, 0, 81) == 40
  assert quant_pair(binary, 1)
  assert !quant_pair_all(binary)
  assert !quant_pair_mixed(binary)
  assert syscall(11, page, 20480, 0, 0, 0, 0) == 0
}
fn main() io {
  let s = arg_view(1usize) else { return }
  let a = arg_view(2usize) else { return }
  let b = arg_view(3usize) else { return }
  let start = a.parse_int().unwrap_or(0)
  let delimiter = b.parse_int().unwrap_or(0)
  if start == -2 { println("{other(s, s.subslice(0usize, 15usize))}"); return }
  if start == -3 { println("{literal(s.to_string(), USize.max)} {unsigned_skip(s, USize.max)}"); return }
  if start == -4 { println("{foreign(s.to_string(), s.subslice(0usize, 15usize).to_string())}"); return }
  if start == -5 { unsafe { page_end(s) }; println("ok"); return }
  if start == -6 { println("{first(s, -1, s.size, 58)}"); return }
  if start == -7 { println("{first(s, 0, s.size + 1, 58)}"); return }
  if start == -8 { println("{pair(s, 0, 58, 97)}"); return }
  if start == -9 { println("{inclusive(s)}"); return }
  if start == -10 { println("{checked_hit(s, Int.max)}"); return }
  if start == -11 { println("{split_pair(s, s.subslice(0usize, 15usize))}"); return }
  if start == -12 { println("{prefix(s, 0, s.size)}"); return }
  if start == -13 { println("{find_pair(s, 0, s.size - 1)}"); return }
  if start == -14 { println("{separate(s, s.subslice(0usize, 3usize), s.size - 1)}"); return }
  if start == -15 { println("{runs(s, -1, s.size, 0)}"); return }
  if start == -16 { println("{runs(s, 0, s.size + 1, 0)}"); return }
  if start == -17 { println("{other_count(s, s.subslice(0usize, 3usize))}"); return }
  if start == -18 { println("{unguarded(s)}"); return }
  if start == -19 { println("{runs(s, 0, s.size, Int.max - delimiter)}"); return }
  if start == -20 { println("{same(s, 1usize, s.len(), USize.max - to_usize(delimiter))}"); return }
  if start == -21 { println("{find_pair(s, 0, 0)} {runs(s, -1, -1, 11)} {prefix(s, 0, -1)}"); return }
  if start == -22 { println("{rises(s, 0, s.size)}"); return }
  if start == -23 { println("{suffix(s, 0usize, s.len() + 1usize)}"); return }
  if start == -24 { println("{runs(s, 0, s.size + 1, Int.max)}"); return }
  if start == -25 { let value = unsafe { wide_view(s) }; println("{value}"); return }
  if start == -26 { println("{all_first(s, -1, s.size, 58)}"); return }
  if start == -27 { println("{all_first(s, 0, s.size + 1, 120)}"); return }
  if start == -28 { println("{idx_all(s, 0, s.size)}"); return }
  if start == -29 { println("{quant_pair(s, 0)}"); return }
  if start == -30 { println("{crossed_one(s, 5, 0, Int.max, 1, 0)}"); return }
  if start == -31 { println("{crossed_two(s, b, 5, 0, Int.max, 1, 0)}"); return }
  if start == -32 { println("{crossed_skip(s, b, 5, 0, 0, Int.max, 1)}"); return }
  if start == -33 { println("{crossed_two(s, b, 0, 0, s.size, 0, s.size)}"); return }
  if start == -34 { println("{crossed_two(s, b, 0, 0, b.size, 0, b.size)}"); return }
  if start == -35 { println("{equal_strings(s.to_string(), b.to_string())} {nested_prefix(s, b, 0)}"); return }
  if start == -36 { println("{high_span(s, -1)}"); return }
  if start == -37 { println("{control_pos(s, s.size + 1, 0)}"); return }
  if start == -38 { println("{control_pos(s, s.size, Int.max)}"); return }
  if start == -39 { println("{high_count(s, Int.max - 48)}"); return }
  if start == -40 { println("{other_binding(s, b)}"); return }
  if start == -41 { println("{forward_pair(s, 0, s.size)}"); return }
  if start == -42 { println("{forward_pair(s, -1, s.size - 1)}"); return }
  if start == -43 { println("{forward_split(s, b)}"); return }
  if start == -44 { println("{forward_string(s.to_string(), s.len() - 1usize)}"); return }
  if start == -45 { println("{saved_needle(s)}"); return }
  if start == -46 { println("{guarded_pair(s)}"); return }
  if start == -47 { println("{inclusive_prefix(s, 0, delimiter)} {strided_prefix(s, 0)}"); return }
  if start == -48 { println("{longest(s, delimiter)} {counted(s, delimiter)} {after_offset(s)}"); return }
  if start == -49 { println("{excess_prefix(s, #s + 1)}"); return }
  if start == -50 { println("{excess_counted(s, #s + 1)}"); return }
  if start == -51 { println("{guarded_center(s)}"); return }
  if start == -52 { println("{adjusted_center(s, delimiter)}"); return }
  if start == -53 { println("{before_center(s)}"); return }
  if start == -54 { println("{past_center(s)}"); return }
  if start == -55 { println("{other_center(s, b)}"); return }
  let view = s.subslice(1usize, s.len())
  let pos = locate(s, start, delimiter)
  let text = s.to_string()
  let end = if s.len() > 2usize { s.len() - 1usize } else { 1usize }
  let part = text.view(1usize, end)
  let pivot = s.get(0usize).unwrap_or(0u8)
  println("{pos} {skip(s, start, delimiter)} {literal(s.to_string(), to_usize(start))} {unsigned_skip(s, to_usize(start))} {locate(view, start, delimiter)} {changing(s)} {stride(s)} {count_tests(s)}")
  println("{typed(s, to_usize(start), pivot)} {pivot_first(s, start)} {fields(s)} {shortened(part)}")
  let lo = if start > 0 { start } else { 1 }
  var visits = 0
  let called = action(s, inout visits)
  println("{first(s, start, s.size - 1, delimiter)} {different(s, delimiter)} {pair(s, lo, delimiter, 97)} {string_pair(text)} {called} {visits} {evolving(s)}")
  let hi = s.size - 1
  println("{prefix(s, start, hi)} {suffix(s, to_usize(start), s.len())} {find_pair(s, lo, hi)} {skip_pair(s, lo, hi)} {mixed_pair(s, lo, hi)}")
  println("{runs(s, start, s.size, -7)} {same(s, to_usize(lo), s.len(), 4usize)} {rises(s, lo, s.size)} {falls(s, lo)} {at_least(s, lo)} {at_most(s, lo)} {large_step(s)}")
  println("{all_first(s, lo, hi, delimiter)} {any_first(s, lo, hi, delimiter)} {all_diff(s, delimiter)} {any_diff(s, delimiter)} {all_lit(text)} {any_u8(s, 58u8)} {quant_pair(s, lo)} {quant_pair_all(s)} {quant_pair_ne(s)} {quant_pair_mixed(s)} {idx_all(s, lo, hi)} {idx_any_prev(s, lo, hi)} {idx_pair(s, lo, hi)} {sc_or(s, hi)}")
  println("{byte_words(s)} {high_pair(s)} {near_pair(s)}")
}
"""


def check_asm(exe, simd, scalar_pairs):
    asm = run([OBJDUMP, "-d", exe])
    assert asm.returncode == 0, asm
    if scalar_pairs:
        body = re.search(r"^[\da-f]+ <\S*14guarded_center_[\da-f]+>:\n(.+?)(?:\n\n|\Z)",
                         asm.stdout, re.M | re.S)[1]
        assert "call" not in body and "0x2(%rdi)" in body and "0x4(%rdi)" in body, body
    searches = ("locate", "skip", "literal", "unsigned_skip", "typed", "pivot_first",
                "first", "different", "pair", "string_pair", "action", "checked_hit",
                "forward_find", "forward_pair", "forward_string", "forward_guard",
                "prefix", "suffix", "find_pair", "skip_pair",
                "all_first", "any_first", "all_diff", "any_diff", "all_lit", "any_u8",
                "quant_pair", "quant_pair_all", "quant_pair_ne",
                "idx_all", "idx_any_prev", "idx_pair", "equal_span", "equal_bytes", "equal_strings",
                "crossed_one", "crossed_two", "crossed_skip", "high_span", "control_pos", "has_control", "all_high",
                "longest", "counted", "after_offset")
    for name in ("different_seed", "count_visits", "excess_counted"):
        body = re.search(rf"^[\da-f]+ <\S*{len(name)}{name}_[\da-f]+>:\n(.+?)(?:\n\n|\Z)",
                         asm.stdout, re.M | re.S)[1]
        assert "pcmpeqd" not in body, body
    counts = ("runs", "same", "rises", "falls", "at_least", "at_most", "weighted", "high_count")
    for name in ("byte_words", "high_pair", "guarded_pair", "near_pair"):
        body = re.search(rf"^[\da-f]+ <\S*{len(name)}{name}_[\da-f]+>:\n(.+?)(?:\n\n|\Z)",
                         asm.stdout, re.M | re.S)[1]
        if scalar_pairs and name == "byte_words":
            assert re.search(r"\bmovzwl\s+-0x1\(", body) and re.search(r"\bcmp\s+-0x1\([^\n]+,%ax", body), body
        if scalar_pairs and name == "high_pair":
            assert re.search(r"\bcmpw\s+\$0x80ff,", body), body
        if name in ("guarded_pair", "near_pair"):
            assert "cmpw " not in body, body
    for name in (*searches, *counts, "changing", "stride", "count_tests", "other", "shortened", "foreign",
                 "split_pair", "evolving", "inclusive", "mixed_pair", "separate", "other_count",
                 "unguarded", "large_step", "other_binding", "saved_needle", "forward_split"):
        match = re.search(rf"^[\da-f]+ <\S*{len(name)}{name}_[\da-f]+>:\n(.+?)(?:\n\n|\Z)",
                          asm.stdout, re.M | re.S)
        assert match, name
        for insn, eligible in (("pcmpeqb", searches + counts), ("bsf", searches)):
            assert (insn in match[1]) == (simd and name in eligible), (name, simd, match[1])
        has_count_vec = ("psadbw" in match[1] and "paddq" in match[1]) or ("pmovmskb" in match[1] and "popcnt" in match[1])
        assert has_count_vec == (simd and name in counts), (name, simd, match[1])
        if simd and name in searches:
            assert "pmovmskb" in match[1], (name, match[1])
        elif not (simd and name in counts):
            assert "pmovmskb" not in match[1], (name, simd, match[1])
        if simd and name in ("longest", "counted", "after_offset"):
            assert "cmovs" in match[1] and match[1].count("pcmpeqd") == 4, match[1]
            assert "0x3(%rdi),%xmm1" in match[1], match[1]
            assert match[1].count("-0x10(%rdi,%rdx,1),%rdi") == 2, match[1]
            assert re.search(r"movdqu\s+\(%rsi,%\w+,1\),%xmm0", match[1]), match[1]
        if simd and name in ("pair", "string_pair", "find_pair", "quant_pair", "quant_pair_all", "idx_pair",
                             "forward_find", "forward_pair", "forward_string"):
            assert match[1].count("pcmpeqb") == 2 and "pand" in match[1], match[1]
        if simd and name.startswith("forward_") and name in searches:
            assert "0x1(%rax),%xmm3" in match[1], match[1]
        if simd and name in ("skip_pair", "quant_pair_ne"):
            assert match[1].count("pcmpeqb") == 2 and "por" in match[1] and "$0xffff," in match[1], match[1]
        if simd and name == "high_count":
            assert "movdqu" in match[1] and ("paddq" in match[1] or "popcnt" in match[1]) and "imul" in match[1], match[1]
        elif simd and name in counts:
            assert match[1].count("movdqu") >= 2 and ("paddq" in match[1] or "popcnt" in match[1]), match[1]
            if name in ("rises", "falls", "at_least", "at_most"):
                assert ("pminub" if name in ("falls", "at_least") else "pmaxub") in match[1], match[1]
            if name in ("runs", "rises", "at_least", "weighted"):
                assert re.search(r"imul\s+[^\n]+%rax,%rax\n[^\n]*\bjo\s", match[1]), match[1]
                assert match[1].count("jo ") >= 2, match[1]


def oracle(data, start, needle):
    def scan(data, pos, value, equal=False, step=1):
        while pos < len(data) and (data[pos] == value) == equal:
            pos += step
        return pos

    first = scan(data, 0, 58)
    same = next((i for i, c in enumerate(data) if i == c), len(data))
    fields = sum(m.start() + 1 for m in re.finditer(b"[^:]+", data))
    limited = next((i for i in range(start, len(data) - 1) if data[i] == needle), -1)
    diff = next((i for i, c in enumerate(data) if c != needle), -1)
    pair = next((i - 1 for i in range(max(1, start), len(data))
                 if data[i - 1] == needle and data[i] == 97), -1)
    string_pair = data.find(b":a")
    n = len(data)
    lo = max(1, start)
    hi = n - 1
    prefix = next((i for i in range(start, hi) if data[i] == data[hi]), max(start, hi))
    suffix = next((i for i in range(start, n) if data[i] != data[-1]), max(start, n))
    def paired(equal, previous):
        for i in range(lo, hi):
            if ((data[i] == data[hi]) != equal and
                    (data[i - 1] == data[hi - 1]) != previous):
                return i
        return max(lo, hi)
    neighbors = list(zip(data[lo-1:], data[lo:]))
    matches = sum(x == y for x, y in neighbors)
    rises = sum(x < y for x, y in neighbors)
    falls = sum(x > y for x, y in neighbors)
    all_same = sum(x == y for x, y in zip(data, data[1:]))
    def bstr(v):
        return "true" if v else "false"
    qrange = range(lo, hi)
    words = [data[i-1:i+1] for i in range(1, n)]
    unequal = sum(u != v for i, u in enumerate(words) for v in words[:i])
    high = data.find(b"\xff\x80")
    near = max(0, n-2) + sum(data[i] == 255 and data[i-2] == 128 for i in range(2, n))
    quant = " ".join(map(bstr, (
        all(data[i] == needle for i in qrange),
        any(data[i] == needle for i in qrange),
        all(c != needle for c in data),
        any(c != needle for c in data),
        all(c == 58 for c in data),
        any(58 != c for c in data),
        any(data[i - 1] == 58 and data[i] == 97 for i in range(lo, n)),
        all(data[i - 1] != 58 or data[i] != 97 for i in range(1, n)),
        any(data[i - 1] != 58 and data[i] != 97 for i in range(1, n)),
        any(data[i - 1] == 58 and data[i] != 97 for i in range(1, n)),
        all(data[i] != data[hi] for i in qrange),
        any(data[i] == data[hi - 1] for i in qrange),
        all(data[i] != data[hi] or data[i - 1] != data[hi - 1] for i in qrange),
        all(data[i - 1] == data[hi - 1] or data[i] == data[hi] for i in range(1, hi)),
    )))
    return ((scan(data, start, needle), scan(data, start, needle, True),
             scan(data, start, 58), scan(data, start, 255, True),
             scan(data[1:], start, needle), same, scan(data, 0, 58, step=2),
             first * (first - 1) // 2),
            (scan(data, start, data[0] if data else 0), scan(data, start, 58),
              fields, scan(data[1:-1], 0, 58)),
            (limited, diff, pair, string_pair + 1 if string_pair >= 0 else 2**64 - 1,
             data.find(b":") + 1, int(b":" in data), same if same < len(data) else -1),
            (prefix, suffix, paired(False, False), paired(True, True), paired(True, False)),
            (-7 + 2 * (rises + falls + (start == 0 and n > 0)), 4 + matches,
             rises * 2147483647, falls, 3 * (rises + matches), falls + matches, all_same * 2147483648),
             (quant,), (unequal, high + 1 if high >= 0 else -1, near))


def cases():
    for n in (0, 1, 14, 15, 16, 17, 30, 31, 32, 33, 47, 48, 49, 64, 255):
        for start in (0, 1, 5, n + 1):
            yield b"\xff" * n, start, 255
            yield b"x" * n + b":a:", start, 58
    for lane in range(16):
        yield b"a" * (16 + lane) + b"::" + b"a" * 32, 0, 58
        yield b"a" * (17 + lane) + b"!" + b"a" * 32, 1, 97
        yield b"x" * lane + b":a" + b"x" * 32 + b":a", 0, 58
        yield b"x" * (32 + lane) + b"\xffa" + b"x" * 32, 1, 255
        yield b"\x80\x80" + b"x" * lane + b"\xff\x80\xff\x80", 1, 255
    # A signed needle outside the byte range must never be truncated.
    for needle in (-1, -(1 << 63), 0, 256, 314, 2**16 + 58, 2**32 + 58,
                   58 - 2**32, 2**63 - 1):
        yield b":\xff" * 39, 0, needle
    yield b"A" * 96, 0, 65
    yield b":" * 33 + b"A" * 65 + b"::" + b"B" * 48 + b":", 3, 58
    yield b"\xff" + b"a" * 35 + b"\xff:", 1, 255
    yield b"\x80" * 32 + b"\xff", 1, 128
    yield b"x" * 33, 2**63 - 1, 120
    rng = random.Random(926)
    for _ in range(48):
        data = bytes(rng.choices([1, 2, 58, 127, 128, 254, 255], k=rng.randrange(15, 340)))
        yield data, rng.randrange(6), rng.choice(data)


def check_max_prefix(exe):
    def longest(data, stop, start, best):
        for i in range(stop):
            for j in range(start, len(data)):
                k = 0
                while i + k < stop and j + k < len(data) and data[i+k] == data[j+k]:
                    k += 1
                best = max(best, k)
        return best

    rng = random.Random(9755)
    for lane in range(32):
        data = b"abcd" + b"_"*20 + b"x"*lane + b"abcd" + b"y"*(44-lane)
        p = subprocess.run([exe, data, "-48", "3"], capture_output=True, timeout=5)
        expected = f"4 4 {longest(data, len(data)//2, 32, -7)}\n".encode()
        assert (p.returncode, p.stdout, p.stderr) == (0, expected, b""), (lane, p, expected)
    for n in (0, 1, 2, 3, 4, 5, 15, 16, 17, 31, 32, 33, 63, 64, 65):
        left = bytes(rng.choices([1, 2, 128, 255], k=n))
        # Place the winner last, preceded by a prefix shorter by one.
        near = left[:-1] + b"x" if n else b""
        for data in (left + near + left, left + near + near, bytes(rng.choices(b"ab", k=3*n + 2))):
            offset = longest(data, len(data)//2, 32, -7)
            best = longest(data, len(data)//3, len(data)//3, -(2**63))
            for seed in (-(2**63), rng.choice([0, 1, 2, 3, 4, 15, 16, 2**63-1])):
                p = subprocess.run([exe, data, "-48", str(seed)], capture_output=True, timeout=5)
                expected = f"{max(seed, best)} {max(seed, best)} {offset}\n".encode()
                assert (p.returncode, p.stdout, p.stderr) == (0, expected, b""), (p, expected)


def check(exe, source):
    check_max_prefix(exe)
    for data, start, needle in cases():
        p = subprocess.run([exe, data, str(start), str(needle)], capture_output=True, timeout=5)
        expected = "".join(" ".join(map(str, row)) + "\n" for row in oracle(data, start, needle))
        assert (p.returncode, p.stdout, p.stderr) == (0, expected.encode(), b""), (p, expected)
    for name, start, site, call in (("locate", -1, "s[i] != delimiter", "let pos = locate"),
                                    ("locate", -(1 << 63), "s[i] != delimiter", "let pos = locate"),
                                    ("other", -2, "short[j] != 58", "if start == -2")):
        p = run([exe, "q" * 65, start, 81], timeout=5)
        assert p.returncode == 101 and p.stdout == "", p
        assert p.stderr.startswith("panic: ArgView.byte_at out of bounds at "), p
        assert p.stderr.endswith(f"  #2 {name} ({source}:{line_of(SOURCE, site)})\n"
                                 f"  #3 main ({source}:{line_of(SOURCE, call)})\n"), p
    p = run([exe, "x" * 32, -3, 0])
    assert (p.returncode, p.stdout, p.stderr) == (0, f"{2**64-1} {2**64-1}\n", ""), p
    p = run([exe, "", -1, 256])
    assert p.returncode == 101 and p.stderr.startswith("panic: ArgView.byte_at out of bounds at "), p
    p = run([exe, "x" * 64, -4, 0])
    assert p.returncode == 101 and p.stderr.startswith("panic: String.byte_at out of bounds at "), p
    assert f"foreign ({source}:{line_of(SOURCE, 'short.byte_at(i)')})" in p.stderr, p
    p = run([exe, "x", -5, 0])
    assert (p.returncode, p.stdout, p.stderr) == (0, "ok\n", ""), p
    for lane in range(65):
        p = run([exe, "x" * lane + ":a" + "x" * (64 - lane), -44, 0])
        assert (p.returncode, p.stdout, p.stderr) == (0, f"{lane}\n", ""), p
    p = run([exe, "x" * 65 + "A", -45, 0])
    assert (p.returncode, p.stdout, p.stderr) == (0, "65\n", ""), p
    for mode, fn, site, data in ((-36, "high_span", "i < s.size && s[i] >= 128", "x" * 64),
                                 (-37, "control_pos", "let c = s[i]", "x" * 64),
                                 (-38, "control_pos", "return bias + i", "x" * 31 + "\t" + "x" * 32),
                                 (-39, "high_count", "total += 3", "ÿ" * 32),
                                 (-40, "other_binding", "let ignored = short[i]", "x" * 64)):
        p = run([exe, data, mode, "x" * 15])
        start = line_of(SOURCE, f"fn {fn}(")
        line = next(i for i, s in enumerate(SOURCE.splitlines(), 1) if i > start and site in s)
        assert p.returncode == 101 and p.stdout == "", p
        if mode in (-38, -39):
            assert p.stderr.startswith(f"panic: integer overflow at {source}:{line} in {fn}\n"), p
        else:
            assert p.stderr.startswith("panic: ArgView.byte_at out of bounds at "), p
        assert p.stderr.endswith(f"{fn} ({source}:{line})\n"
                                 f"  #{1 if mode in (-38, -39) else 3} main ({source}:{line_of(SOURCE, f'if start == {mode} ')})\n"), p
    # A successful short circuit must win over a bad later bound.
    p = run([exe, "x" * 31 + "\t" + "x" * 32, -37, 0])
    assert (p.returncode, p.stdout, p.stderr) == (0, "31\n", ""), p
    for mode, fn, site in ((-30, "crossed_one", "m+d && j+k < lim && s"),
                           (-31, "crossed_two", "m+d && j+k < lim && b")):
        p = run([exe, "x" * 65, mode, "y"])
        line = line_of(SOURCE, site)
        assert p.returncode == 101 and p.stdout == "", p
        assert p.stderr == (f"panic: integer overflow at {source}:{line} in {fn}\n"
                            f"  #0 {fn} ({source}:{line})\n"
                            f"  #1 main ({source}:{line_of(SOURCE, f'if start == {mode} ')})\n"), p
    p = run([exe, "x" * 65, -32, "y"])
    assert (p.returncode, p.stdout, p.stderr) == (0, "0\n", ""), p
    for n in (0, 1, 15, 16, 17, 31, 32, 63, 64, 65):
        short, long = "a" * n, "a" * 96
        for mode, left, right in ((-33, long, short), (-34, short, long)):
            p = run([exe, left, mode, right])
            assert p.returncode == 101 and p.stdout == "", p
            assert p.stderr.startswith("panic: ArgView.byte_at out of bounds at "), p
            assert f"crossed_two ({source}:{line_of(SOURCE, 'm+d && j+k < lim && b')})" in p.stderr, p
        p = run([exe, long, -35, short + "b" + long])
        assert (p.returncode, p.stdout, p.stderr) == (0, f"{n} 96\n", ""), p
    # The final candidate starts at the inclusive endpoint. The match
    # itself can extend beyond that endpoint. Only odd starts have stride 2.
    for last in (1, 2, 15, 16, 17, 31, 32, 33, 65):
        data = "a" + "x" * (last - 1)
        p = run([exe, data * 2, -47, last])
        assert (p.returncode, p.stdout, p.stderr) == (0, f"{last} {last if last % 2 else 0}\n", ""), p
        p = run([exe, data * 2, -47, last - 1])
        assert (p.returncode, p.stdout, p.stderr) == (0, f"0 {last if last % 2 else 0}\n", ""), p
    for start, name, site, data in (
            (-6, "first", "needle == s[i]", "x" * 64),
            (-7, "first", "needle == s[i]", "x" * 64),
            (-8, "pair", "a == s[i - 1]", "x" * 64),
            (-9, "inclusive", "0..=s.size", "x" * 64),
            (-11, "split_pair", "other[i] == 97", "x" * 31 + ":a" + "x" * 31),
            (-12, "prefix", "s[i] != s[hi] {", "x" * 65),
            (-13, "find_pair", "s[hi - 1] != s[i - 1]", "x" * 65),
            (-14, "separate", "short[hi]", "x" * 65),
            (-15, "runs", "hits += 2 }", "x" * 65),
            (-16, "runs", "hits += 2 }", "x" * 65),
            (-17, "other_count", "short[i - 1]", "x" * 65),
            (-18, "unguarded", "s[i - 1] || i == 0", "x" * 65),
            (-22, "rises", "hits += 2147483647", "x" * 65),
            (-23, "suffix", "s.byte_at(hi - 1usize)", "x" * 65),
            (-26, "all_first", "s[i] == needle", "x" * 65),
            (-27, "all_first", "s[i] == needle", "x" * 65),
            (-28, "idx_all", "s[i] != s[hi]", "x" * 65),
            (-29, "quant_pair", "s[i] == 97", "x" * 65),
            (-41, "forward_pair", "97 == s[i+1]", "x" * 64),
            (-42, "forward_pair", "97 == s[i+1]", "a" * 64),
            (-43, "forward_split", "short[i+1] == 97", "x" * 31 + ":a" + "x" * 31),
            (-46, "guarded_pair", "s[i] == 58 && s[i+1] == 97", "x" * 63 + ":"),
            (-49, "excess_prefix", "i+k < stop && j+k < #s && s[i+k]", "x" * 65),
            (-50, "excess_counted", "max(Int.max) i=stop for j=0..#s", "x" * 65),
            (-53, "before_center", "  s[center - 2]", "ab:de"),
            (-54, "past_center", "  s[center+3]", "ab:de"),
            (-55, "other_center", "  short[center+1]", "ab:de")):
        p = run([exe, data, start, 0])
        assert p.returncode == 101 and p.stdout == "", p
        assert p.stderr.startswith("panic: ArgView.byte_at out of bounds at "), p
        assert f"{name} ({source}:{line_of(SOURCE, site)})" in p.stderr, p
    for data, value in [("", -1), ("ab:d", -1), ("abcde", -1), ("ab:de", 198), ("ab:def", 198)]:
        p = run([exe, data, -51, 0])
        assert (p.returncode, p.stdout, p.stderr) == (0, f"{value}\n", ""), p
    for shift in (-4, -3, -1, 0, 1, 2):
        p = run([exe, "abcde", -52, shift])
        if 0 <= shift + 3 < 5:
            assert (p.returncode, p.stdout, p.stderr) == (0, f"{100+shift}\n", ""), p
        else:
            assert p.returncode == 101 and "adjusted_center" in p.stderr, p
    p = run([exe, "x" * 31 + ":" + "a" * 32, -7, 0])
    assert (p.returncode, p.stdout, p.stderr) == (0, "31\n", ""), p
    p = run([exe, "x" * 31 + ":" + "a" * 32, -10, 0])
    assert p.returncode == 101 and p.stderr.startswith("panic: integer overflow at "), p
    assert f"checked_hit ({source}:{line_of(SOURCE, 'return i + x')})" in p.stderr, p
    for case, name, site, data in ((-19, "runs", "hits += 2 }", "xy" * 49),
                                    (-20, "same", "hits += 1usize", "x" * 97),
                                    (-24, "runs", "hits += 2 }", "x" * 65)):
        for room in (0, 1, 15, 16, 31, 32, 70):
            p = run([exe, data, case, room])
            assert p.returncode == 101 and p.stderr.startswith("panic: integer overflow at "), p
            assert f"{name} ({source}:{line_of(SOURCE, site)})" in p.stderr, p
    p = run([exe, "", -21, 0])
    assert (p.returncode, p.stdout, p.stderr) == (0, "0 11 0\n", ""), p


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default=ROOT / "build/sweat-stage2")
    parser.add_argument("--large-view", action="store_true",
                        help="also exercise scaled-count overflow with a sparse 4 GiB mapping")
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        print("Byte search lowering tests require x86-64 Linux")
        return
    with tempfile.TemporaryDirectory(prefix="sweat-search-") as tmp:
        work = Path(tmp)
        src = write_source(work, "main.swt", SOURCE)
        for flags in (["--no-opt"], ["--release", "--strip"], ["--release", "--strip", "--no-simd"],
                      ["--release", "-g"], ["--release", "--strip", "--verify-codegen"]):
            exe = work / "search"
            build(compiler, src, exe, [*flags, "--no-cache"])
            check_asm(exe, "--strip" in flags and "--no-simd" not in flags, "--strip" in flags)
            check(exe, src)
            if args.large_view and flags == ["--release", "--strip"]:
                p = run([exe, "", -25, 0], timeout=60)
                assert p.returncode == 101 and p.stderr.startswith("panic: integer overflow at "), p
                assert f"weighted ({src}:{line_of(SOURCE, 's[i] == s[i - 1] { hits += 2147483647')})" in p.stderr, p
                print("byte search: scaled overflow above 2**32 hits passed")
            print("byte search:", " ".join(flags), "passed")


if __name__ == "__main__":
    main()
