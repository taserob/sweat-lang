"""Check ordered set merges, borrowed sources and copy-on-write boundaries."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from test_backends import QEMU, run_wasm_wasi


SOURCE = r'''@forbid(unsafe)
module set_operations
use std.rt (f64_bits, f64_from_bits, heap_alloc_count, heap_live_count, to_f64)

@derive(Eq, Hash)
struct Key { name: String, index: Int }

fn batches() {
  var left: Set[Int] = Set.with_capacity(96usize)
  var source: Set[Int] = Set.empty()
  for i in 0..40 { assert source.insert(i) }
  for i in 8..16 { assert source.remove(i) }
  assert source.remove(38) && source.insert(8)
  let before = heap_alloc_count()
  left.union_with(source)
  // The first merge must preserve the reservation on an empty destination.
  for i in 40..80 { assert left.insert(i) }
  assert heap_alloc_count() == before
  let keys = left.to_list()
  assert keys[7usize] == 7 && keys[8usize] == 16
  assert keys[30usize] == 39 && keys[31usize] == 8 && keys[32usize] == 40
  let saved = left
  let start = heap_alloc_count()
  left.union_with(saved)
  left.union_with(source)
  assert heap_alloc_count() == start
  assert left.remove(8) && saved.contains(8) && source.contains(8)
  assert !saved.is_subset(left) && left.is_subset(saved)
  assert !left.is_disjoint(saved)
  var reverse: Set[Int] = Set.empty()
  for i in 0..40 { assert reverse.insert(39 - i) }
  assert source.is_subset(reverse) && !source.is_disjoint(reverse)
  assert reverse.remove(39)
  assert !source.is_subset(reverse)
  let copy = source.union(reverse)
  var mutable = source
  mutable.union_with(reverse)
  let a = copy.to_list()
  let b = mutable.to_list()
  assert a.len() == b.len()
  for i in 0usize..a.len() { assert a[i] == b[i] }
}

fn owners() {
  var a: Set[Key] = Set.empty()
  var b: Set[Key] = Set.empty()
  for i in 0..25 { assert b.insert(Key(name: "key-{i}", index: i)) }
  let start = heap_alloc_count()
  a.union_with(b)
  assert heap_alloc_count() == start
  let snapshot = a
  assert b.remove(Key(name: "key-7", index: 7))
  assert a.is_subset(snapshot) && b.is_subset(a) && !a.is_subset(b)
  assert !a.is_disjoint(b)
  assert a.insert(Key(name: "new", index: -1))
  b.union_with(a)
  a.clear()
  assert b.len() == 26usize && snapshot.len() == 25usize
  assert b.contains(Key(name: "key-7", index: 7))
  assert b.to_list()[24usize].name == "key-7" && b.to_list()[25usize].name == "new"
  var empty: Set[Key] = Set.empty()
  b.union_with(empty)
  assert empty.is_subset(b) && empty.is_disjoint(b) && b.len() == 26usize
  var x: Set[F64] = Set.empty()
  var y: Set[F64] = Set.empty()
  assert x.insert(0.0) && y.insert(-0.0)
  // Generic shortcuts must agree with actual membership, even for signed zero.
  assert x.is_subset(y) == y.contains(0.0)
  assert x.is_disjoint(y) == !y.contains(0.0)
}

fn snapshots() {
  var base: Set[Int] = Set.empty()
  for i in 0..32 { assert base.insert(i) }
  var left = base
  var right = base
  assert left.remove(1) && right.remove(2)
  // A shared key array can have two different removal masks.
  assert !left.is_subset(right) && !right.is_subset(left)
  assert left.is_subset(base) && right.is_subset(base)
  assert !left.is_disjoint(right)
  let before = heap_alloc_count()
  let all = base.union(right)
  let empty: Set[Int] = Set.empty()
  var copy = left.union(empty)
  assert all.len() == 32usize && copy.len() == 31usize
  assert heap_alloc_count() == before
  assert copy.remove(2) && left.contains(2)
  let joined = left.union(right).to_list()
  assert joined.len() == 32usize && joined[31usize] == 1

  let nan = f64_from_bits(0x7ff8000000000000u64)
  var floats: Set[F64] = Set.empty()
  assert floats.insert(nan)
  let saved = floats
  assert floats.is_subset(saved) == saved.contains(nan)
  assert floats.is_disjoint(saved) == !saved.contains(nan)
  assert floats.union(saved).len() == 2usize
}

fn filtered_sets() {
  var left: Set[Int] = Set.empty()
  var right: Set[Int] = Set.empty()
  for i in 0..512 {
    assert left.insert(i)
    assert right.insert(767 - i)
  }
  assert right.remove(258) && right.remove(300)
  let start = heap_alloc_count()
  var common = left.intersection(right)
  let only = left.difference(right)
  let either = left.symmetric_difference(right)
  // Each result needs a growing key list and one allocation per index,
  // value list and removal mask. Leave room for differing list capacities.
  assert heap_alloc_count() - start <= 48u64
  assert common.len() == 254usize && only.len() == 258usize && either.len() == 514usize
  let expected = either.to_list()
  assert expected[256usize] == 258 && expected[257usize] == 300
  assert expected[258usize] == 767 && expected[513usize] == 512
  assert common.remove(256) && common.insert(0)
  assert left.contains(256) && right.contains(256) && !right.contains(0)
  assert only.contains(258) && !only.contains(256) && either.contains(512)
}

fn floating_sets() {
  // Compare against inserting the selected keys in order. A rebuilding
  // strategy must preserve that result even for signed zeros and NaNs.
  var a: Set[F64] = Set.with_capacity(44usize)
  var b: Set[F64] = Set.with_capacity(45usize)
  for i in 1..44 { assert a.insert(to_f64(i)) }
  for i in 1..45 { assert b.insert(to_f64(45 - i)) }
  let nan = f64_from_bits(0x7ff8000000000001u64)
  let next = f64_from_bits(0x7ff8000000000002u64)
  for key in [nan, 0.0, nan, -0.0, next] { let _ = a.insert(key) }
  for key in [-0.0, nan, next, 0.0, next] { let _ = b.insert(key) }
  var expected: Set[F64] = Set.empty()
  for key in a.to_list() {
    if b.contains(key) { let _ = expected.insert(key) }
  }
  let want = expected.to_list()
  let got = a.intersection(b).to_list()
  assert want.len() == got.len()
  for i in 0usize..got.len() { assert f64_bits(want[i]) == f64_bits(got[i]) }
}

fn main() {
  filtered_sets()
  floating_sets()
  snapshots()
  batches()
  owners()
  assert heap_live_count() == 0
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', default='build/sweat-stage2')
    compiler = parser.parse_args().compiler
    with tempfile.TemporaryDirectory() as temp:
        src, exe = Path(temp) / 'sets.swt', Path(temp) / 'run'
        src.write_text(SOURCE)
        for target, mode in [('x86_64', '--no-opt'), ('x86_64', '--release'),
                             ('aarch64', '--release'), ('wasm32', '--release')]:
            subprocess.run([compiler, 'build', src, '--human', '--no-cache', '--check-leaks',
                            '--target', target, mode, '-o', exe], check=True)
            if target == 'wasm32':
                result = run_wasm_wasi(str(exe))
            else:
                command = [QEMU, exe] if target == 'aarch64' else [exe]
                result = subprocess.run(command, capture_output=True, text=True, timeout=30)
            assert result.returncode == 0, (target, mode, result.stderr)
            print(target, mode, 'ordered set operations passed')


if __name__ == '__main__':
    main()
