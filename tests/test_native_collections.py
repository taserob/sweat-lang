"""Differential checks for std.collections, set algebra and byte-oriented search."""
import argparse
from collections import deque
import heapq
import itertools
import json
from pathlib import Path
import random
import subprocess
import tempfile

from test_backends import QEMU, run_wasm_wasi


SOURCE = r'''@forbid(unsafe)
module collection_tests

use std.collections (Windows, windows, chunks, Deque, BinaryHeap,
  lower_bound, upper_bound, binary_search,
  equal_range, is_sorted, partition_point, reverse, scan, sort_unstable, sort_ints, zip,
  heapsort_i64, percentile_sorted_i64)
use std.core (Map, Set, Slice)
use std.io (println)
use std.strings (Builder, lines, split)
use std.rt (heap_alloc_count, heap_live_count, to_usize, to_int, to_u8, hash_val, f64_bits, f32_from_bits, to_f64, to_u64)

// A push can reuse storage, detach a shared list or grow a full one.
// Check each byte on both sides of the short-copy boundaries.
fn push_span[T](seed: T) {
  let n = to_usize(@size_of(T))
  var ascending = seed
  var descending = seed
  for i in 0usize..n {
    ascending[i] = to_u8(i + 1usize)
    descending[i] = to_u8(n - i)
  }
  var rows: List[T] = List.with_capacity(3usize)
  rows.push(ascending)
  rows.push(descending)
  let snapshot = rows
  rows.push(rows[1usize])
  rows.push(rows[0usize])
  assert rows.len() == 4usize && snapshot.len() == 2usize
  for i in 0usize..n {
    assert snapshot[0usize][i] == ascending[i] && snapshot[1usize][i] == descending[i]
    assert rows[0usize][i] == ascending[i] && rows[1usize][i] == descending[i]
    assert rows[2usize][i] == descending[i] && rows[3usize][i] == ascending[i]
  }
}

struct NamedPair { first: String, second: String }

fn push_boundaries() {
  push_span([0u8; 15])
  push_span([0u8; 16])
  push_span([0u8; 17])
  push_span([0u8; 24])
  push_span([0u8; 31])
  push_span([0u8; 32])
  push_span([0u8; 33])
  // Dynamic strings exercise retain callbacks for a shared backing list.
  var pairs: List[NamedPair] = List.with_capacity(2usize)
  pairs.push(NamedPair(first: String.from_int(101), second: String.from_int(102)))
  let snapshot = pairs
  pairs.push(pairs[0usize])
  pairs.push(pairs[1usize])
  pairs[0usize].first = "changed"
  assert snapshot[0usize].first == "101" && pairs[1usize].first == "101"
  assert snapshot[0usize].second == "102" && pairs[2usize].second == "102"
}

struct Job { priority: Int, name: String }
impl Ord for Job {
  fn lt(ref self, ref other: Job) -> Bool { self.priority < other.priority }
}

fn heap_exchange() {
  var jobs: BinaryHeap[Job] = BinaryHeap.min_heap()
  let first = Job(priority: 2, name: String.from_int(101))
  let later = Job(priority: 2, name: String.from_int(102))
  let urgent = Job(priority: 1, name: String.from_int(103))
  let waiting = Job(priority: 4, name: String.from_int(104))
  assert jobs.replace_root(first).is_none()
  assert jobs.push_pop(first).name == "101" && jobs.is_empty()
  jobs.push(first)
  let saved = jobs
  let mark = heap_alloc_count()
  assert jobs.push_pop(later).name == "102" && jobs.push_pop(urgent).name == "103"
  assert heap_alloc_count() == mark && jobs.len() == 1usize
  let changed = jobs.replace_root(later) else panic("missing root")
  assert changed.name == "101"
  let prior = saved.peek() else panic("lost snapshot")
  assert prior.name == "101" && jobs.push_pop(waiting).name == "102"
  let end = jobs.pop() else panic("lost job")
  assert end.name == "104" && jobs.is_empty()
  jobs.push(first)
  jobs.push(waiting)
  jobs.push(urgent)
  let before = heap_alloc_count()
  let old = jobs.replace_root(later) else panic("missing priority")
  assert old.name == "103" && jobs.len() == 3usize
  assert jobs.push_pop(waiting).priority == 2
  assert heap_alloc_count() == before
}

fn heap_storage() {
  for minimum in [true, false] {
    var heap: BinaryHeap[Int] = BinaryHeap.with_capacity(0usize, minimum)
    assert heap.take_sorted().is_empty()
    heap = BinaryHeap.with_capacity(65usize, minimum)
    let reserved = heap_alloc_count()
    for i in 0..65 { heap.push(((i * 37 + 11) % 65) / 3) }
    let view = heap.to_list()
    assert heap_alloc_count() == reserved
    for k in 0usize..68usize {
      var copy = heap
      copy.truncate(k)
      let n = if k < 65usize { k } else { 65usize }
      assert copy.len() == n
      let selected = copy.take_sorted()
      assert copy.is_empty() && selected.len() == n
      for i in 0usize..n {
        let expected = if minimum { 64 - to_int(i) } else { to_int(i) }
        assert selected[i] == expected / 3
      }
    }
    assert heap.len() == 65usize
    let _ = heap.pop()
    let original = if minimum { 0 } else { 21 }
    assert view.len() == 65usize && view[0usize] == original
  }

  var jobs: BinaryHeap[Job] = BinaryHeap.with_capacity(7usize, true)
  for i in 0..7 { jobs.push(Job(priority: i, name: String.from_int(i))) }
  let before = heap_alloc_count()
  jobs.truncate(3usize)
  let retained = jobs.take_sorted()
  assert heap_alloc_count() == before && jobs.is_empty()
  assert retained[0usize].name == "6" && retained[1usize].name == "5" && retained[2usize].name == "4"
}

fn operations() io {
  push_boundaries()
  heap_exchange()
  heap_storage()
  var q: Deque[String] = Deque.with_capacity(3usize)
  var min: BinaryHeap[Int] = BinaryHeap.min_heap()
  var max: BinaryHeap[Int] = BinaryHeap.empty()
  assert min.is_empty() && max.peek().is_none()
  assert q.is_empty() && q.front().is_none() && q.back().is_none()
  assert q.pop_front().is_none() && q.pop_back().is_none()
  let commands = "COMMANDS"
  for i in 0usize..commands.len() {
    let op = commands.byte_at(i)
    let v = to_int(i * 32771usize % 127usize)
    let s = String.from_int(v)
    match op {
      65u8 { q.push_front(s) }
      66u8 { q.push_back(s) }
      67u8 { println(q.pop_front().unwrap_or("-")) }
      68u8 { println(q.pop_back().unwrap_or("-")) }
      69u8 { min.push(v); max.push(v) }
      70u8 {
        println(String.from_int(min.pop().unwrap_or(-1)))
        println(String.from_int(max.pop().unwrap_or(-1)))
      }
      71u8 {
        println(String.from_int(min.push_pop(v)))
        println(String.from_int(max.push_pop(v)))
      }
      72u8 {
        println(String.from_int(min.replace_root(v).unwrap_or(-1)))
        println(String.from_int(max.replace_root(v).unwrap_or(-1)))
      }
      _ { panic("bad operation") }
    }
    assert min.len() == max.len()
    assert q.len() <= q.capacity()
    assert q.get(q.len()).is_none()
    if i % 53usize == 0usize {
      println(q.front().unwrap_or("-"))
      println(q.back().unwrap_or("-"))
      println(String.from_int(min.peek().unwrap_or(-1)))
      println(String.from_int(max.peek().unwrap_or(-1)))
    }
  }
  let prior = q
  let reserved = heap_alloc_count()
  q.reserve(513usize)
  assert heap_alloc_count() - reserved <= 1u64
  assert q.capacity() - q.len() >= 513usize
  assert q.to_list().join(",") == prior.to_list().join(",")
  q.clear()
  assert q.is_empty()
  println(prior.to_list().join(","))
  let copy = min
  min.clear()
  assert min.len() == 0usize
  println(String.from_int(copy.peek().unwrap_or(-1)))
  var heap = copy
  while !heap.is_empty() { println(String.from_int(heap.pop().unwrap_or(-1))) }
  while !max.is_empty() { println(String.from_int(max.pop().unwrap_or(-1))) }
}

fn scans() {
  let empty: List[Int] = List.empty()
  let single = scan(empty, 42, fn(acc: Int, x: Int) -> Int { acc + x })
  assert single.len() == 1usize && single[0usize] == 42
  let digits = List.from([3, 2, 1])
  let radix = 10
  let sums = scan(digits, 4, fn(acc: Int, digit: Int) -> Int { acc * radix + digit })
  assert sums.len() == 4usize && sums[0usize] == 4 && sums[1usize] == 43
  assert sums[2usize] == 432 && sums[3usize] == 4321
  let parts = List.from(["é", "cat", ""])
  let before = heap_alloc_count()
  let offsets = scan(parts, 0usize, fn(at: USize, part: String) -> USize { at + part.len() })
  assert heap_alloc_count() - before == 1u64
  assert offsets[0usize] == 0usize && offsets[1usize] == 2usize
  assert offsets[2usize] == 5usize && offsets[3usize] == 5usize
  let words = scan(parts, ">", fn(acc: String, part: String) -> String { acc + part })
  assert words.join("|") == ">|>é|>écat|>écat"
}

// Visit every possible start, independent of the cursor's stepping logic.
fn check_windows(cursor: Windows[Int], n: USize, width: USize, step: USize, partial: Bool) {
  var ranges = cursor
  var slices = cursor
  for i in 0usize..n {
    if i % step != 0usize || (!partial && n - i < width) { continue }
    let count = if width < n - i { width } else { n - i }
    let (lo, hi) = ranges.next_range() else panic("missing range")
    let view = slices.next() else panic("missing window")
    assert lo == i && hi == i + count
    assert view.len() == count && view.get(count).is_none()
    for j in 0usize..count { assert view.get(j).unwrap_or(-1) == to_int(i + j) }
  }
  assert ranges.next_range().is_none() && ranges.next().is_none()
  assert slices.next().is_none() && slices.next_range().is_none()
}

fn held_window() -> Slice[String] {
  var xs: List[String] = List.empty()
  for i in 0..10 { xs.push(String.from_int(i)) }
  let view: Slice[String] = Slice.from_list(xs, 1usize, 8usize)
  var cursor: Windows[String] = Windows.new(view, 3usize, 2usize, true)
  let first = cursor.next() else panic("missing first window")
  xs[2usize] = "changed"
  xs[5usize] = "changed"
  assert xs[2usize] == "changed" && xs[5usize] == "changed"
  let (lo, hi) = cursor.next_range() else panic("missing second range")
  assert lo == 2usize && hi == 5usize
  var count = 0
  for part in cursor { count += to_int(part.len()) }
  assert count == 4
  for part in inout cursor {
    assert part.to_list().join(",") == "5,6,7"
    break
  }
  let last = cursor.next() else panic("missing short tail")
  assert last.len() == 1usize && last.get(0usize).unwrap_or("") == "7"
  assert cursor.next_range().is_none()
  first
}

struct WindowItem { count: Box[Int] }
impl Drop for WindowItem {
  fn drop(inout self) { self.count.set(self.count.get() + 1) }
}

fn drop_windows(count: Box[Int]) {
  var xs: List[Box[WindowItem]] = List.empty()
  for _ in 0..3 { xs.push(Box.new(WindowItem(count: count))) }
  for part in chunks(xs, 2usize) {
    xs = List.empty()
    assert part.len() == 2usize && count.get() == 0
    return
  }
  panic("missing chunk")
}

fn window_cases() {
  let sizes = [1usize, 2usize, 3usize, 4usize, 5usize, 6usize, 7usize, 8usize, 9usize, USize.max]
  var xs: List[Int] = List.with_capacity(9usize)
  for n in 0usize..9usize {
    let before = heap_alloc_count()
    let view: Slice[Int] = Slice.all(xs)
    for width in sizes {
      check_windows(windows(xs, width), n, width, 1usize, false)
      check_windows(chunks(xs, width), n, width, width, true)
      for step in sizes {
        for partial in [false, true] {
          let custom: Windows[Int] = Windows.new(view, width, step, partial)
          check_windows(custom, n, width, step, partial)
        }
      }
    }
    assert heap_alloc_count() == before
    xs.push(to_int(n))
  }
  assert held_window().to_list().join(",") == "1,2,3"
  let count = Box.new(0)
  drop_windows(count)
  assert count.get() == 3
}

fn ordered() {
  var xs: List[Int] = List.empty()
  assert binary_search(xs, 9).is_none() && is_sorted(xs)
  let (a, b) = equal_range(xs, 9)
  assert a == 0usize && b == a
  let spaced = List.from(["b", "d", "d", "f"])
  for key in List.from(["a", "b", "c", "d", "e", "f", "g"]) {
    let (left, right) = equal_range(spaced, key)
    assert left == lower_bound(spaced, key) && right == upper_bound(spaced, key)
  }
  for i in 0..128 { xs.push(i / 4) }
  assert lower_bound(xs, -1) == 0usize && lower_bound(xs, 33) == 128usize
  assert upper_bound(xs, -1) == 0usize && upper_bound(xs, 33) == 128usize
  for i in 0..32 {
    let lo = to_usize(i * 4)
    assert lower_bound(xs, i) == lo
    assert upper_bound(xs, i) == lo + 4usize
    let (first, end) = equal_range(xs, i)
    assert first == lo && end == lo + 4usize
    assert binary_search(xs, i).unwrap_or(999usize) == lo
    assert partition_point(xs, fn(v: Int) -> Bool { v < i }) == lo
  }
  let original = xs
  reverse(inout xs)
  assert !is_sorted(xs) && is_sorted(original)
  var min: BinaryHeap[Int] = BinaryHeap.from_list(xs, true)
  var max: BinaryHeap[Int] = BinaryHeap.from_list(original, false)
  let initial = heap_alloc_count()
  for i in 0usize..xs.len() {
    assert min.pop().unwrap_or(-1) == original[i]
    assert max.pop().unwrap_or(-1) == xs[i]
  }
  assert heap_alloc_count() == initial
  let allocated = heap_alloc_count()
  var q: Deque[Int] = Deque.with_capacity(23usize)
  assert q.capacity() == 23usize && heap_alloc_count() - allocated <= 1u64
  q.reserve(31usize)
  let before = heap_alloc_count()
  for i in 0..2000 {
    q.push_back(i)
    assert q.pop_front().unwrap_or(-1) == i
  }
  assert heap_alloc_count() == before
  var words: List[String] = List.empty()
  for i in 0..19 { words.push(String.from_int(i)) }
  let view: Slice[String] = Slice.all(words)
  let materialized = heap_alloc_count()
  var full = view.to_list()
  assert heap_alloc_count() == materialized
  let middle = view.subslice(1usize, 18usize).to_list()
  assert heap_alloc_count() - materialized <= 1u64
  full[1usize] = "changed"
  assert words[1usize] == "1" && middle[0usize] == "1" && middle.len() == 17usize
  var h: BinaryHeap[String] = BinaryHeap.from_list(words, false)
  assert h.peek().unwrap_or("") == "9"
  h.push("z")
  assert h.pop().unwrap_or("") == "z"
  assert words[0usize] == "0"
  reverse(inout words)
  assert words[0usize] == "18" && words[9usize] == "9"
}

fn rehash() {
  var m: Map[Int, String] = Map.empty()
  // The twelfth insertion would grow the initial 16 buckets. An overwrite
  // must leave the index alone, even at that threshold.
  for i in 0..11 { m.set(i, String.from_int(i)) }
  let initial = heap_alloc_count()
  m.set(3, "changed")
  assert heap_alloc_count() == initial
  let snapshot = m
  m.rehash(4096usize)
  assert heap_alloc_count() - initial <= 1u64
  assert m.remove(3).unwrap_or("") == "changed"
  m.set(3, "last")
  assert snapshot.get(3).unwrap_or("") == "changed"
  let before = heap_alloc_count()
  let keys = m.keys()
  let values = m.values()
  assert heap_alloc_count() - before <= 2u64
  let paired = heap_alloc_count()
  let pairs = m.entries()
  var j = 0usize
  for (key, value) in pairs {
    assert key == keys[j] && value == values[j]
    j += 1usize
  }
  assert j == keys.len() && heap_alloc_count() == paired
  assert keys.len() == 11usize && keys[3usize] == 4
  assert keys[10usize] == 3 && values[10usize] == "last"
  // Drop the removed entry and rebuild the index with a smaller mask.
  let sparse = m
  m.rehash(0usize)
  let dense_keys = m.keys()
  let dense_values = m.values()
  for i in 0usize..keys.len() {
    assert dense_keys[i] == keys[i] && dense_values[i] == values[i]
    assert m.get(keys[i]).unwrap_or("") == values[i]
  }
  m.set(3, "again")
  assert sparse.get(3).unwrap_or("") == "last" && dense_values[10usize] == "last"
  assert m.get(3).unwrap_or("") == "again"
}

fn reserved_entries() {
  for n in [0usize, 1usize, 7usize, 8usize, 9usize, 11usize, 12usize, 23usize, 257usize] {
    let initial = heap_alloc_count()
    var m: Map[USize, USize] = Map.with_capacity(n)
    var s: Set[USize] = Set.with_capacity(n)
    let before = heap_alloc_count()
    if n == 0usize { assert initial == before }
    for i in 0usize..n {
      m.set(i, i + 1usize)
      assert s.insert(i)
    }
    assert before == heap_alloc_count()
    assert m.len() == n && s.len() == n
    assert m.insert(n, n).is_none() && s.insert(n)
    assert m.get(n).unwrap_or(n + 1usize) == n && s.contains(n)
  }
  // Delete entries on either side of byte boundaries. Both snapshots
  // must retain insertion order when the sparse map compacts and grows.
  var m: Map[USize, USize] = Map.with_capacity(65usize)
  for i in 0usize..65usize { m.set(i, i + 1usize) }
  let full = m
  for i in [0usize, 1usize, 7usize, 8usize, 15usize, 32usize, 63usize, 64usize] {
    assert m.remove(i).unwrap_or(0usize) == i + 1usize
    assert !m.contains(i) && full.contains(i)
  }
  let sparse = m
  let keys = m.keys()
  let values = m.values()
  let pairs = m.entries()
  assert keys.len() == 57usize && keys[0usize] == 2usize && keys[56usize] == 62usize
  m.rehash(0usize)
  for i in 0usize..65usize { m.set(i, 200usize + i) }
  assert m.len() == 65usize && sparse.len() == 57usize && full.len() == 65usize
  let grown = m.keys()
  for i in 0usize..keys.len() {
    assert grown[i] == keys[i]
    assert values[i] == keys[i] + 1usize && sparse.get(keys[i]).unwrap_or(0usize) == values[i]
  }
  assert grown[57usize] == 0usize && grown[64usize] == 64usize
  var j = 0usize
  for (key, value) in pairs {
    assert key == keys[j] && value == values[j]
    j += 1usize
  }
  assert j == keys.len()
}

fn add(x: Int, y: Int) -> Int { x + y }

// A regular loop consumes a copy of the iterator, including its current
// cursor and the original hole mask. Only inout advances the caller.
fn remaining_entries() {
  var m: Map[Int, String] = Map.with_capacity(34usize)
  for k in 0..34 { m.set(k, String.from_int(k)) }
  for k in [0, 7, 8, 15, 16, 31, 32, 33] { assert m.remove(k).is_some() }
  var cursor = m.entries()
  for (k, _) in inout cursor { if k == 6 { break } }
  var sum = 0
  for (k, label) in cursor {
    if k == 9 { m.clear() }
    assert label == String.from_int(k)
    if k < 14 { continue }
    sum += k
  }
  assert sum == 343 && m.is_empty()
  let (k, v) = cursor.next() else panic("lost cursor")
  assert k == 9 && v == "9"
  for (_, label) in cursor {
    assert label == "10"
    return
  }
  panic("missing values")
}

fn paired_entries() {
  var labels = List.from(["alpha", "beta", "gamma"])
  var counts = List.from([4, 5])
  var m: Map[String, Int] = Map.with_capacity(2usize)
  let before = heap_alloc_count()
  let pairs = zip(labels, counts)
  for (k, v) in pairs { assert m.merge(k, v, add) == v }
  for (v, k) in zip(counts, labels) { assert m.merge(k, v, add) == 2 * v }
  assert m.len() == 2usize && !m.contains("gamma")
  let snapshot = m.entries()
  assert before == heap_alloc_count()
  labels[0usize] = "replacement"
  counts[1usize] = 999
  m.clear()
  for (_k, _v) in m.entries() { assert false }
  var empty = zip(m.keys(), counts)
  assert empty.next().is_none() && empty.next().is_none()
  var original = pairs
  for (k, v) in snapshot {
    let (key, count) = original.next() else panic("lost pair")
    assert key == k && v == 2 * count
  }
  assert original.next().is_none()
  var text: Map[Int, String] = Map.empty()
  let sep = String.from_int(42)
  let join = fn(a: String, b: String) -> String { a + sep + b }
  assert text.merge(1, "first", join) == "first"
  let old = text
  assert text.merge(1, "second", join) == "first42second"
  assert old.get(1).unwrap_or("") == "first"
  assert text.remove(1).unwrap_or("") == "first42second"
  assert text.merge(1, "new", join) == "new"
}

@derive(Eq, Hash)
struct FloatPair { x: F32, y: F64 }

fn equal_keys[T](a: T, b: T) {
  assert a == b && hash_val(a) == hash_val(b)
  var map: Map[T, Int] = Map.empty()
  var set: Set[T] = Set.empty()
  map.set(a, 42)
  assert set.insert(a)
  for n in [16usize, 32usize, 1024usize] {
    map.rehash(n)
    assert map.get_or_insert(b, 17) == 42 && map.len() == 1usize
    assert !set.insert(b) && set.contains(b) && set.len() == 1usize
  }
  let before = map
  assert map.insert(b, 89).unwrap_or(-1) == 42
  assert map.get(a).unwrap_or(-1) == 89 && before.get(b).unwrap_or(-1) == 42
  assert set.remove(b) && !set.contains(a)
  assert map.remove(b).unwrap_or(-1) == 89 && !map.contains(a)
}

fn float_keys() {
  let minus = f32_from_bits(0x80000000u32)
  let plus = f32_from_bits(0u32)
  equal_keys(-0.0, 0.0)
  equal_keys(plus, minus)
  equal_keys(Box.new(minus), Box.new(plus))
  let a: Option[F64] = Option.some(-0.0)
  let b: Option[F64] = Option.some(0.0)
  equal_keys(a, b)
  let c: Option[Box[F32]] = Option.some(Box.new(plus))
  let d: Option[Box[F32]] = Option.some(Box.new(minus))
  equal_keys(c, d)
  equal_keys(FloatPair(x: minus, y: 0.0), FloatPair(x: plus, y: -0.0))
  // Growing the index must not change which zero can find the first entry.
  var s: Set[F64] = Set.empty()
  assert s.insert(-0.0)
  for i in 1..256 {
    assert s.insert(to_f64(i))
    assert s.contains(0.0) && !s.insert(0.0)
  }
  assert f64_bits(s.to_list()[0usize]) == 0x8000000000000000u64
  for bits in [1u32, 0x80000001u32, 0x3fc00000u32, 0xbfc00000u32] {
    let x = f32_from_bits(bits)
    assert hash_val(x) == hash_val(to_u64(bits))
  }
}
fn colliding_entries() {
  // With 16 initial buckets, 33 keys guarantee a three-key probe chain.
  var first = [0; 16]
  var second = [0; 16]
  for i in 1..34 {
    let bucket = to_usize(hash_val(i)) & 15usize
    if first[bucket] == 0 { first[bucket] = i }
    else if second[bucket] == 0 { second[bucket] = i }
    else {
      let a = first[bucket]
      let b = second[bucket]
      var m: Map[Int, String] = Map.empty()
      m.set(a, "first{a}")
      m.set(b, "second{b}")
      assert m.remove(a).unwrap_or("") == "first{a}"
      let snapshot = m
      // A duplicate beyond the tombstone must win before a slot is reused.
      assert m.get_or_insert(b, "duplicate") == "second{b}"
      let old = m.insert(b, "updated{b}")
      assert m.insert(i, "last{i}").is_none()
      assert m.len() == 2usize && !m.contains(a)
      assert m.keys()[0usize] == b && m.keys()[1usize] == i
      assert m.get(b).unwrap_or("") == "updated{b}" && m.get(i).unwrap_or("") == "last{i}"
      assert snapshot.len() == 1usize && snapshot.get(b).unwrap_or("") == "second{b}"
      m.clear()
      assert old.unwrap_or("") == "second{b}"
      return
    }
  }
  panic("missing probe chain")
}

fn entries() {
  var index: Map[String, USize] = Map.empty()
  for i in 0usize..11usize {
    let id = index.get_or_insert("key{i}", i)
    assert id == i
  }
  let snapshot = index
  let before = heap_alloc_count()
  assert index.get_or_insert("key4", 99usize) == 4usize
  assert heap_alloc_count() == before
  assert index.insert("key4", 40usize).unwrap_or(0usize) == 4usize
  assert snapshot.get("key4").unwrap_or(0usize) == 4usize
  assert index.get("key4").unwrap_or(0usize) == 40usize
  // Existing keys keep their first position. Deleted keys append on reuse.
  assert index.remove("key2").is_some()
  assert index.insert("key2", 2usize).is_none()
  assert index.keys()[10usize] == "key2"
  for i in 11usize..160usize {
    assert index.get_or_insert("key{i}", i) == i
  }
  for i in 0usize..120usize { assert index.remove("key{i}").is_some() }
  for i in 0usize..160usize {
    let old = index.insert("key{i}", 1000usize + i)
    if i < 120usize { assert old.is_none() }
    else { assert old.unwrap_or(0usize) == i }
    assert index.get_or_insert("key{i}", 0usize) == 1000usize + i
  }
  assert index.len() == 160usize
  var groups: Map[Int, List[String]] = Map.empty()
  var names = groups.get_or_insert(1, List.from(["hello"]))
  names.push("outside")
  let previous = groups.insert(1, List.from(["new"])) else panic("missing group")
  assert previous.len() == 1usize && previous[0] == "hello"
  assert groups.get_or_insert(1, names)[0] == "new" && names.len() == 2usize
  var unique: Set[Int] = Set.empty()
  assert unique.insert(1)
  let other = unique
  let start = heap_alloc_count()
  assert !unique.insert(1)
  assert heap_alloc_count() == start && other.contains(1)
}

fn sets() {
  var a: Set[String] = Set.empty()
  var b: Set[String] = Set.empty()
  var m: Map[Int, String] = Map.empty()
  for i in 0..40 {
    let s = String.from_int(i)
    if i < 30 { assert a.insert(s); assert !a.insert(s) }
    if i > 9 { assert b.insert(s) }
    m.set(i, s)
  }
  let snapshot = m
  m.clear()
  assert snapshot.get(18).unwrap_or("") == "18" && m.is_empty()
  let both = a.intersection(b)
  let either = a.union(b)
  assert a.is_subset(either) && !b.is_subset(a)
  assert both.len() == 20usize && either.len() == 40usize
  assert either.to_list().join(",") == snapshot.values().join(",")
  assert a.difference(b).len() == 10usize
  assert both.is_disjoint(a.symmetric_difference(b))
  assert !a.is_disjoint(both)
  assert b.remove("17")
  var removed: Set[String] = Set.empty()
  assert removed.insert("17")
  let before_scan = heap_alloc_count()
  assert b.is_subset(either) && !b.is_subset(a)
  assert !b.is_disjoint(either) && !either.is_disjoint(b)
  assert b.is_disjoint(removed)
  assert before_scan == heap_alloc_count()
  assert a.symmetric_difference(b).len() == 21usize
  a.clear()
  assert a.is_empty() && both.contains("17") && either.contains("17")
  let before_union = heap_alloc_count()
  var joined = a.union(b)
  assert before_union == heap_alloc_count()
  assert joined.to_list().join(",") == b.to_list().join(",")
  assert joined.remove("16") && b.contains("16")
  var retained = b.difference(a)
  var retained2 = a.symmetric_difference(b)
  assert retained.remove("18") && retained2.remove("19")
  assert b.contains("18") && b.contains("19") && a.intersection(b).is_empty()
}

fn sparse_sets() {
  var src: Set[Int] = Set.empty()
  var kept: Set[Int] = Set.empty()
  var deleted: Set[Int] = Set.empty()
  for i in 0..40 {
    assert src.insert(i)
    if i % 3 == 1 { assert deleted.insert(i) } else { assert kept.insert(i) }
  }
  for i in deleted.to_list() { assert src.remove(i) }
  let before = heap_alloc_count()
  assert src.is_subset(kept) && kept.is_subset(src)
  assert src.is_disjoint(deleted) && deleted.is_disjoint(src)
  assert heap_alloc_count() == before
  assert src.insert(43) && !src.is_subset(kept)

  // Include a fully removed middle byte and every width of the last byte.
  // Keep the larger set disjoint except for holes or the very last key.
  for end in 24..32 {
    var all: Set[Int] = Set.empty()
    var outside: Set[Int] = Set.empty()
    for i in 0..end {
      assert all.insert(i) && outside.insert(i + 100)
    }
    var live = all
    for i in 0..end {
      if i == 0 || (i >= 8 && i < 16) || i == end - 2 {
        assert live.remove(i) && outside.insert(i)
      }
    }
    var missing = all
    assert missing.remove(end - 1)
    let start = heap_alloc_count()
    assert live.is_subset(all) && !live.is_subset(missing)
    assert live.is_disjoint(outside) && outside.is_disjoint(live)
    assert live.intersection(outside).is_empty() && live.difference(all).is_empty()
    assert live.symmetric_difference(live).is_empty() && live.union(live).len() == live.len()
    assert heap_alloc_count() == start
    let overlap = live.intersection(all).to_list()
    let distinct = live.difference(outside).to_list()
    let expected = live.to_list()
    assert overlap.len() == expected.len() && distinct.len() == expected.len()
    for i in 0usize..expected.len() {
      assert overlap[i] == expected[i] && distinct[i] == expected[i]
    }
    let saved = live
    assert live.insert(0) && !live.is_disjoint(outside) && saved.is_disjoint(outside)
    assert outside.insert(end - 1) && !outside.is_disjoint(saved)
  }
  var holes: Set[Int] = Set.empty()
  assert holes.insert(1) && holes.remove(1)
  assert holes.is_subset(holes) && holes.is_disjoint(holes)
}

fn strings() {
  let word = "π\0" + String.from_int(17)
  let singleton = List.from([word])
  let initial_join = heap_alloc_count()
  let one = singleton.join("unused")
  assert heap_alloc_count() == initial_join && one == word
  assert List.from(["", "", ""]).join("") == ""
  let sep = "🦊\0"
  assert List.from(["", word, "", word, ""]).join(sep) == sep + word + sep + sep + word + sep
  for n in 0usize..132usize {
    let run = String.from_bytes(Bytes.filled(n, 97u8))
    let pieces = List.from([run, run])
    let joined = pieces.join("\0")
    assert joined == run + "\0" + run
    assert joined.starts_with(run) && joined.ends_with(run)
    assert joined.starts_with(run + "\0") && joined.ends_with("\0" + run)
    assert !joined.starts_with(run + "b") && !joined.ends_with("b" + run)
    assert !run.starts_with(joined) && !run.ends_with(joined)
  }
  var out = Builder.new()
  assert out.is_empty() && out.as_string() == ""
  out.reserve(8usize)
  assert out.capacity() >= 8usize
  out.push_str("α")
  let before = out
  out.clear()
  out.push_str("xy")
  assert before.as_string() == "α" && out.as_string() == "xy"
  assert !out.try_push_str("🦊", 5usize)
  assert out.len() == 2usize && out.try_push_str("🦊", 6usize)
  assert !out.try_push_str("", 5usize)
  assert out.try_push_str("", 6usize)
  let snap = out.as_string()
  for _ in 0..1000 { out.push_str("abc\0") }
  assert snap == "xy🦊" && out.len() == 4006usize
  assert out.as_string().count_byte(0u8) == 1000usize
  var b = Builder.with_capacity(4000usize)
  let count = heap_alloc_count()
  for _ in 0..1000 { b.push_str("abβ") }
  assert heap_alloc_count() == count
  assert b.as_string().count_matches("abβ") == 1000usize
  let space = b.capacity()
  let alias = b
  let shared = heap_alloc_count()
  b.reserve(0usize)
  b.clear()
  b.reserve(64usize)
  b.push_str("")
  assert b.is_empty() && b.capacity() == space && heap_alloc_count() == shared
  b.push_str("!")
  assert b.as_string() == "!" && alias.len() == 4000usize
  assert alias.as_string().count_matches("abβ") == 1000usize
  let detached = heap_alloc_count()
  b.clear()
  for _ in 0..4000 { b.push_str("x") }
  assert b.len() == 4000usize && heap_alloc_count() == detached
  assert b.as_string().count_byte(120u8) == 4000usize
  let raw = "a\r\n\nb\r\r\nlast\r"
  var result: List[String] = List.empty()
  for line in lines(raw) { result.push(line) }
  assert result.join("|") == "a||b\r|last\r"
  var fields = split("1::2::::", "::")
  assert fields.next().unwrap_or("-") == "1"
  let (start, end) = fields.next_range() else panic("second field")
  assert start == 3usize && end == 4usize
  assert fields.next().unwrap_or("-") == ""
  assert fields.next().unwrap_or("-") == ""
  assert fields.next().is_none() && fields.next_range().is_none()
  var nothing = lines("")
  assert nothing.next().is_none()
  var empty = split("", "")
  assert empty.next().unwrap_or("-") == "" && empty.next().is_none()
  var values = lines("1\n22\r\n3\n")
  var sum = 0
  let text = "1\n22\r\n3\n"
  let initial = heap_alloc_count()
  loop {
    let (lo, hi) = values.next_range() else { break }
    sum += text.parse_int_range(lo, hi).unwrap_or(-1)
  }
  assert heap_alloc_count() == initial && sum == 26
}

fn text() io {
  let cases = "CASES"
  for row in cases.split("|") {
    let (s, pat) = row.split_once(":") else panic("missing separator")
    let bs = s.as_bytes()
    let needle = pat.as_bytes()
    let start = s.len() / 3usize
    let before = heap_alloc_count()
    let a = s.index_of(pat).unwrap_or(99999usize)
    let b = s.last_index_of(pat).unwrap_or(99999usize)
    let c = s.index_of_from(pat, start).unwrap_or(99999usize)
    let d = s.count_matches(pat)
    assert bs.index_of(needle).unwrap_or(99999usize) == a
    assert bs.last_index_of(needle).unwrap_or(99999usize) == b
    assert bs.index_of_from(needle, start).unwrap_or(99999usize) == c
    assert s.index_of_from(pat, s.len() + 1usize).is_none()
    assert bs.index_of_from(needle, s.len() + 1usize).is_none()
    let e = s.find_byte(97u8, start).unwrap_or(99999usize)
    let f = s.count_byte(97u8)
    assert bs.find_byte(97u8, start).unwrap_or(99999usize) == e
    assert bs.count_byte(97u8) == f
    assert heap_alloc_count() == before
    let replaced = s.replace(pat, "#")
    println("{a} {b} {c} {d} {e} {f} " + replaced)
    if !pat.is_empty() { assert s.split(pat).join("#") == replaced }
    if b == 99999usize {
      assert s.rsplit_once(pat).is_none()
    } else {
      let (l, r) = s.rsplit_once(pat) else panic("missing last match")
      assert l.len() == b && l + pat + r == s
    }
  }
  assert "go.rs".strip_suffix(".rs").unwrap_or("") == "go"
  assert "go.rs".strip_suffix("go").is_none()
  assert "abc".replace("abc", "") == ""
  assert "abc".replace("a", "long") == "longbc"
  assert "abc".replace("d", "none") == "abc"
  assert "abc".split("").len() == 1usize
  var invalid: Bytes = Bytes.empty()
  invalid.push(255u8)
  invalid.push(0u8)
  invalid.push(192u8)
  let raw = String.from_bytes(invalid)
  assert raw.replace("", "-").len() == 7usize
  assert raw.count_matches("") == 4usize
}

fn sorting() io {
  var words: List[String] = List.empty()
  for i in 0..513 { words.push(String.from_int(i * 41 % 73)) }
  let saved = words
  sort_unstable(inout words)
  for i in 0usize..words.len() {
    assert saved[i] == String.from_int(to_int(i) * 41 % 73)
    println(words[i])
  }
  for shift in 0..8 {
    var large: List[Int] = List.empty()
    let bound = 127 << (shift * 8)
    for i in 0..300 {
      large.push(bound - i)
      large.push(-bound - 1 + i)
    }
    if shift == 7 {
      large.push(9223372036854775807)
      large.push(-9223372036854775807 - 1)
    }
    let old = large
    sort_ints(inout large)
    assert old[0usize] == bound
    if shift == 7 { assert large[0usize] == -9223372036854775807 - 1 }
    var ref_sort = old
    sort_unstable(inout ref_sort)
    for i in 0usize..large.len() { assert ref_sort[i] == large[i] }
    assert is_sorted(large)
  }
  // Check every vector and scalar tail with a shared list. A single
  // inversion near either end must defeat the monotonic fast path.
  for n in 256..273 {
    for shape in 0..6 {
      var items: List[Int] = List.empty()
      for i in 0..n {
        let v = match shape {
          0 { n - i }
          1 { if i == n - 2 { n } else { i } }
          2 { if i == 1 { n } else { i } }
          3 { if i == n - 2 { -1 } else { n - i } }
          4 { (i * 1031 % 256) - 128 }
          _ { ((i * 71) << 46) ^ (i << 60) }
        }
        items.push(v)
      }
      let snapshot = items
      var expected: List[Int] = List.empty()
      for x in items { expected.push(x) }
      sort_ints(inout items)
      for j in 0usize..snapshot.len() { assert snapshot[j] == expected[j] }
      sort_unstable(inout expected)
      for j in 0usize..items.len() { assert items[j] == expected[j] }
    }
  }
  var seed = 71
  for n in [0, 1, 2, 15, 16, 17, 63, 256, 4097] {
    for shape in 0..7 {
      var xs: List[Int] = List.empty()
      for i in 0..n {
        seed = seed * 48271 % 2147483647
        let v = match shape {
          0 { i }
          1 { n - i }
          2 { 42 }
          3 { seed % 7 }
          4 { if i < n / 2 { i } else { n - i } }
          5 { if i == n - 1 { -1 } else { i } }
          _ { seed - 1073741824 }
        }
        xs.push(v)
      }
      var ints = xs
      var unique: List[Int] = List.empty()
      for value in xs { unique.push(value) }
      sort_ints(inout ints)
      for i in 0usize..xs.len() { assert xs[i] == unique[i] }
      let before = heap_alloc_count()
      sort_unstable(inout unique)
      assert heap_alloc_count() == before
      for i in 0usize..xs.len() {
        assert unique[i] == ints[i]
        println(String.from_int(unique[i]))
      }
    }
  }
}

fn heap_percentile_checks() {
  var xs: List[I64] = List.from([5i64, -1i64, 3i64, 3i64, 0i64, 9i64, -9223372036854775807i64 - 1i64])
  heapsort_i64(inout xs)
  assert xs[0usize] == -9223372036854775807i64 - 1i64 && xs[1usize] == -1i64 && xs[6usize] == 9i64
  assert is_sorted(xs)
  assert percentile_sorted_i64(xs, 0u32).unwrap_or(0i64) == xs[0usize]
  assert percentile_sorted_i64(xs, 10000u32).unwrap_or(0i64) == 9i64
  assert percentile_sorted_i64(xs, 5000u32).unwrap_or(0i64) == 3i64
  assert percentile_sorted_i64(xs, 10001u32).is_none()
  var empty: List[I64] = List.empty()
  assert percentile_sorted_i64(empty, 5000u32).is_none()
  heapsort_i64(inout empty)
  assert empty.len() == 0usize
}

fn main() io {
  sorting()
  heap_percentile_checks()
  operations()
  scans()
  window_cases()
  ordered()
  rehash()
  reserved_entries()
  paired_entries()
  remaining_entries()
  float_keys()
  colliding_entries()
  entries()
  sets()
  sparse_sets()
  strings()
  text()
  assert heap_live_count() == 0
}
'''


def reference():
    rng = random.Random(4096)
    commands = ''.join(rng.choices('ABCDEF', weights=[13, 14, 12, 12, 27, 22], k=4000))
    commands += ''.join(random.Random(537).choices('EFGH', weights=[10, 8, 17, 17], k=1024))
    queue, low, high, rows = deque(), [], [], []
    for i, op in enumerate(commands):
        v = i * 32771 % 127
        if op == 'A':
            queue.appendleft(str(v))
        elif op == 'B':
            queue.append(str(v))
        elif op == 'C':
            rows.append(queue.popleft() if queue else '-')
        elif op == 'D':
            rows.append(queue.pop() if queue else '-')
        elif op == 'E':
            heapq.heappush(low, v)
            heapq.heappush(high, -v)
        elif op == 'F':
            rows.extend([heapq.heappop(low) if low else -1, -heapq.heappop(high) if high else -1])
        elif op == 'G':
            rows.extend([heapq.heappushpop(low, v), -heapq.heappushpop(high, -v)])
        else:
            rows.extend([heapq.heapreplace(low, v) if low else -1,
                         -heapq.heapreplace(high, -v) if high else -1])
        if i % 53 == 0:
            rows.extend([queue[0] if queue else '-', queue[-1] if queue else '-',
                         low[0] if low else -1, -high[0] if high else -1])
    rows.extend([','.join(queue), low[0]])
    rows.extend(sorted(low))
    rows.extend(-v for v in sorted(high))

    cases = [('', ''), ('abc', ''), ('é東京', ''), ('\0πλ\0', '\0'), ('abc', 'abcd')]
    for size in range(1, 9):
        for chars in itertools.product('ab', repeat=size):
            pat = ''.join(chars)
            cases.append(('a' * 23 + pat * 3 + 'ab' * 7, pat))
    for _ in range(420):
        alphabet = rng.choice(['ab', 'aaaab', 'abc\0', 'øa🦊b'])
        text = ''.join(rng.choices(alphabet, k=rng.randrange(140)))
        pat = ''.join(rng.choices(alphabet, k=rng.randrange(35)))
        if rng.randrange(2):
            text += pat * 2
        cases.append((text, pat))
    for s, p in cases:
        data, pat = s.encode(), p.encode()
        start = len(data) // 3
        indices = [data.find(pat), data.rfind(pat), data.find(pat, start),
                   s.count(p), data.find(b'a', start), data.count(b'a')]
        rows.append(' '.join(str(i if i >= 0 else 99999) for i in indices) + ' ' + s.replace(p, '#'))
    inputs = '|'.join(s + ':' + p for s, p in cases).replace('\0', r'\0')
    ordered = sorted(str(i * 41 % 73) for i in range(513))
    seed = 71
    for n in (0, 1, 2, 15, 16, 17, 63, 256, 4097):
        for shape in range(7):
            xs = []
            for i in range(n):
                seed = seed * 48271 % 2147483647
                xs.append((i, n-i, 42, seed % 7, i if i < n//2 else n-i,
                           -1 if i == n-1 else i, seed-1073741824)[shape])
            ordered.extend(sorted(xs))
    rows = ordered + rows
    return SOURCE.replace('COMMANDS', commands).replace('CASES', inputs), list(map(str, rows))


def check_window_errors(compiler, src, exe):
    src.write_text("""module sample
use std.collections (windows)
use std.core (Slice)
fn fields() {
  var cursor = windows(List.from([1]), 1usize)
  let part = cursor.next() else panic("missing window")
  let _ = part.data
  let _ = part.start
  let _ = part.count
}
fn forge(xs: List[Int]) -> Slice[Int] {
  Slice(data: xs, start: 0usize, count: 1usize)
}
""")
    result = subprocess.run([compiler, 'check', src, '--human'], capture_output=True, text=True)
    # Three private reads and three private constructor arguments.
    assert result.returncode == 1 and result.stderr.count('struct field is private') == 6, result.stderr

    # Validate sizes even on empty input, before the first call to next().
    for expr in ('windows(xs, 0usize)', 'chunks(xs, 0usize)',
                 'Windows.new(Slice.all(xs), 0usize, 1usize, true)',
                 'Windows.new(Slice.all(xs), 1usize, 0usize, true)'):
        src.write_text(f"""module sample
use std.collections (Windows, windows, chunks)
use std.core (Slice)
fn main() {{
  let xs: List[Int] = List.empty()
  let cursor: Windows[Int] = {expr}
  let _ = cursor
}}
""")
        subprocess.run([compiler, 'build', src, '--release', '--no-cache', '-o', exe], check=True)
        result = subprocess.run([exe], capture_output=True, text=True, timeout=5)
        assert result.returncode == 101 and 'window width and step must be positive' in result.stderr, (
            expr, result.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', default='build/sweat-stage2')
    args = parser.parse_args()
    source, expected = reference()
    with tempfile.TemporaryDirectory() as temp:
        src, exe = Path(temp) / 'native.swt', Path(temp) / 'run'
        # Generic method table entries point to AST nodes, even when no
        # instance is used. Never query them as ordinary function symbols.
        src.write_text("""module sample
use std.collections (Deque)
struct Pair[T] { value: T }
impl[T] Pair[T] {
  pub fn item(ref self) -> T { self.value }
  pub fn extra(ref self) -> Bool { true }
}
fn get(x: Pair[Int]) -> Int { x.item() }
""")
        for filters, methods in [([], [('item', 5), ('extra', 6)]), (['item'], [('item', 5)])]:
            out = subprocess.check_output([args.compiler, 'query', 'impls', src, *filters])
            assert json.loads(out)['impls'] == [
                dict(type='Pair', method=method, file=str(src), line=line) for method, line in methods]
        check_window_errors(args.compiler, src, exe)
        src.write_text(source)
        for target, flags in [('x86_64', ['--no-opt']), ('x86_64', ['--release']),
                              ('x86_64', ['--release', '--strip']),
                              ('aarch64', ['--release', '--strip']),
                              ('wasm32', ['--release', '--strip']),
                              ('x86_64', ['--release', '--no-simd']),
                              ('aarch64', ['--no-opt']), ('aarch64', ['--release']),
                              ('wasm32', ['--no-opt']), ('wasm32', ['--release']),
                              ('wasm32', ['--release', '--no-simd'])]:
            subprocess.run([args.compiler, 'build', src, '--human', '--no-cache', '--target',
                            target, *flags, '-o', exe], check=True)
            if target == 'wasm32':
                result = run_wasm_wasi(str(exe))
            else:
                prefix = [QEMU] if target == 'aarch64' else []
                result = subprocess.run([*prefix, exe], capture_output=True, text=True, timeout=30)
            actual = result.stdout.splitlines()
            assert result.returncode == 0, (target, result.returncode, result.stderr[-1000:], len(actual))
            for n, (got, want) in enumerate(itertools.zip_longest(actual, expected)):
                assert got == want, (target, n, got, want)
            print(target, *flags, 'passed 5,024 collection operations plus 1,980 window, '
                  '174 sort and 935 search cases')


if __name__ == '__main__':
    main()
