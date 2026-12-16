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

use std.collections (Deque, BinaryHeap, lower_bound, upper_bound, binary_search,
  is_sorted, partition_point, reverse, sort_unstable, sort_ints)
use std.core (Map, Set)
use std.io (println)
use std.strings (Builder, lines, split)
use std.rt (heap_alloc_count, heap_live_count, to_usize, to_int)

fn operations() io {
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
  q.reserve(513usize)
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

fn ordered() {
  var xs: List[Int] = List.empty()
  assert binary_search(xs, 9).is_none() && is_sorted(xs)
  for i in 0..128 { xs.push(i / 4) }
  assert lower_bound(xs, -1) == 0usize && lower_bound(xs, 33) == 128usize
  assert upper_bound(xs, -1) == 0usize && upper_bound(xs, 33) == 128usize
  for i in 0..32 {
    let lo = to_usize(i * 4)
    assert lower_bound(xs, i) == lo
    assert upper_bound(xs, i) == lo + 4usize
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
  var q: Deque[Int] = Deque.empty()
  q.reserve(31usize)
  let before = heap_alloc_count()
  for i in 0..2000 {
    q.push_back(i)
    assert q.pop_front().unwrap_or(-1) == i
  }
  assert heap_alloc_count() == before
  var words: List[String] = List.empty()
  for i in 0..19 { words.push(String.from_int(i)) }
  var h: BinaryHeap[String] = BinaryHeap.from_list(words, false)
  assert h.peek().unwrap_or("") == "9"
  h.push("z")
  assert h.pop().unwrap_or("") == "z"
  assert words[0usize] == "0"
  reverse(inout words)
  assert words[0usize] == "18" && words[9usize] == "9"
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
  assert a.symmetric_difference(b).len() == 21usize
  a.clear()
  assert a.is_empty() && both.contains("17") && either.contains("17")
}

fn strings() {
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

fn main() io {
  sorting()
  operations()
  ordered()
  sets()
  strings()
  text()
  assert heap_live_count() == 0
}
'''


def reference():
    rng = random.Random(4096)
    commands = ''.join(rng.choices('ABCDEF', weights=[13, 14, 12, 12, 27, 22], k=4000))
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
        else:
            rows.extend([heapq.heappop(low) if low else -1, -heapq.heappop(high) if high else -1])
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
        src.write_text(source)
        for target, flags in [('x86_64', ['--no-opt']), ('x86_64', ['--release']),
                              ('x86_64', ['--release', '--no-simd']),
                              ('aarch64', ['--release']), ('wasm32', ['--release'])]:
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
            print(target, *flags, 'passed 4,000 collection operations plus 174 sort and 935 search cases')


if __name__ == '__main__':
    main()
