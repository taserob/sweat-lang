"""Compare fused scalar list operations to eager evaluation and count allocations."""

import argparse
from pathlib import Path
import shutil
from statistics import median
import subprocess
import tempfile
from time import perf_counter_ns

from test_backends import run_wasm_wasi


ROOT = Path(__file__).resolve().parents[1]
CASES = r'''@forbid(unsafe)
module pipeline
use std.io (println)
use std.rt (heap_alloc_count, heap_live_count, wrapping_add, wrapping_mul, saturating_add)

fn numbers(ref xs: List[Int]) io {
  let before = heap_alloc_count()
  let a = xs.map(fn(x) { 0 }).len()
  let b = xs.filter(fn(x) { x > 0 }).fold(0, fn(sum, x) { sum + x })
  let c = xs.map(fn(x) { x * 2 }).filter(fn(x) { x == 14 }).len
  let d = xs.filter(fn(x) { x > 2 }).map(fn(x) { x & 3 }).fold(0, fn(sum, x) { sum + x })
  let e = xs.filter(fn(x) { x > 2 }).any(fn(x) { x == 7 })
  let f = xs.map(fn(x) { x % 2 }).all(fn(x) { x == 1 })
  let g = xs.map(fn(x) { x == 7 }).filter(fn(x) { x }).len()
  let h = xs.filter(fn(x) { x > 2 }).map(fn(x) { 0 }).is_empty()
  let allocs = heap_alloc_count() - before
  println("{a} {b} {c} {d} {e} {f} {g} {h} {allocs}")
}

fn check() io {
  let xs = List.from([0, 2, 7, 8, 7])
  numbers(xs)
  let empty: List[Int] = List.empty()
  numbers(empty)
  let odds = xs.filter(fn(x) { x > 1 }).filter(fn(x) { x % 2 == 1 })
  assert odds.len() == 2usize && odds[0] == 7 && odds[1] == 7
  let bits = xs.map(fn(x) { x > 5 }).filter(fn(x) { !x })
  assert bits.len() == 2usize && !bits[0] && !bits[1]
  let mapped = xs.map(fn(x) { x & 7 }).map(fn(x) { x * 2 })
  assert mapped.len() == 5usize && mapped[2] == 14 && mapped[3] == 0
  let mixed = xs.filter(fn(x) { x > 5 }).map(fn(x) { x - 1 })
  assert mixed.len() == 3usize && mixed[0] == 6 && mixed[1] == 7
  let found = xs.map(fn(x) { x & 3 }).find(fn(x) { x > 1 })
  assert found.unwrap_or(99) == 2
  assert xs.map(fn(x) { x == 2 }).find(fn(x) { x }).unwrap_or(false)
  assert !empty.filter(fn(x) { x > 0 }).find(fn(x) { x > 4 }).is_some()
  let bound = 6
  let retained = xs.filter(fn(x) { x > bound }).map(fn(x) { x + 2 })
  assert retained[0] == 9 && retained[1] == 10 && retained[2] == 9
  let strings = List.from(["a", "bb"])
  assert strings.map(fn(s) { s + "b" }).filter(fn(s) { s == "bbb" }).len() == 1usize
  let bytes = List.from([0u8, 127u8, 255u8])
  assert bytes.map(fn(x) { x & 3u8 }).filter(fn(x) { x == 3u8 }).len() == 2usize
  assert xs[2] == 7
  let floats = List.from([0.5, 1.5, 2.0])
  let big = List.from([Int.max, 1, 7])
  let start = heap_alloc_count()
  assert big.map(fn(x) { wrapping_mul(x, 2) }).fold(0, fn(s, x) { wrapping_add(s, x) }) == 14
  assert floats.map(fn(x) { x * x }).fold(0.0, fn(s, x) { s + x }) == 6.5
  assert bytes.map(fn(x) { saturating_add(x, 130u8) }).any(fn(x) { x == 255u8 })
  let extra = heap_alloc_count() - start
  println("{extra}")
  // A longer chain can materialize the first stages at the plan's bound.
  let count = xs.map(fn(x) { x & 7 }).filter(fn(x) { x > 0 }).map(fn(x) { x % 3 }).filter(fn(x) { x != 0 }).filter(fn(x) { true }).map(fn(x) { x & 1 }).filter(fn(x) { x > 0 }).map(fn(x) { x == 1 }).filter(fn(b) { b }).map(fn(b) { !b }).len
  assert count == 2usize
}

fn main() io {
  check()
  assert heap_live_count() == 0
}
'''
ZIPPED = r'''@forbid(unsafe)
module pairs
use std.collections (zip)
use std.io (println)
use std.rt (heap_alloc_count, heap_live_count, wrapping_add)

fn odd(x: Int) -> Bool { (x & 1) != 0 }
fn nonzero(x: Int) -> Int { if x == 0 { 1 } else { x } }

fn last(ref xs: List[Int], ref ys: List[Int]) io {
  let before = heap_alloc_count()
  var total = 0
  for (keep, n) in zip(xs.map(nonzero).map(odd), ys.map(fn(y) { wrapping_add(y, y) })) {
    if !keep { continue }
    total += n
  }
  let count = heap_alloc_count() - before
  println("{total} {count}")
}

fn snapshot() {
  var a = List.from(["one", "two", "three"])
  var b = List.from([1, 2])
  var seen = ""
  for (name, n) in zip(a, b) {
    a[1usize] = "changed"
    b[1usize] = 42
    seen = seen + name + String.from_int(n)
  }
  assert seen == "one1two2"
  for (_, n) in zip(a, b) {
    if n == 1 { continue }
    assert n == 42
    break
  }
}

fn check() io {
  let xs = List.from([0, 2, 3, 5])
  let ys = List.from([7, 9, 11])
  let empty: List[Int] = List.empty()
  last(xs, ys)
  last(ys, xs)
  last(xs, empty)
  snapshot()
}

fn main() io {
  check()
  assert heap_live_count() == 0
}
'''

NAMED = r'''@forbid(unsafe)
module pipelines
use std.io (println)
use std.rt (heap_alloc_count, heap_live_count)

fn odd(x: Int) -> Bool { (x & 1) != 0 }
fn triple(x: Int) -> Int { return x * 3 }
fn keep(x: Int) -> Int { x & 63 }
fn add(x: Int, y: Int) -> Int { x + y }
fn choose(x: Int) -> Int { if x > 2 { x & 3 } else { x } }
@inline(never)
fn opaque(x: Int) -> Int { x & 63 }
fn values(ref xs: List[Int]) io {
  let before = heap_alloc_count()
  let total = xs.map(keep).filter(odd).fold(0, add)
  let count = xs.filter(odd).map(triple).len()
  let some = xs.map(choose).any(odd)
  let first = xs.map(keep).find(odd).unwrap_or(-1)
  let branch = xs.map(fn(x) { if x > 2 { x & 3 } else { x } }).fold(0, add)
  let allocs = heap_alloc_count() - before
  println("{total} {count} {some} {first} {branch} {allocs}")
}
fn check() io {
  let xs = List.from([0, 1, 2, 3, 71])
  values(xs)
  values(List.empty())
  let result = xs.map(keep).filter(odd)
  assert result.len() == 3usize && result[2] == 7
  let before = heap_alloc_count()
  assert xs.map(opaque).any(odd)
  assert heap_alloc_count() > before
}
fn main() io {
  check()
  assert heap_live_count() == 0
}
'''
BOXED = r'''@forbid(unsafe)
module boxed
use std.io (println)
use std.rt (heap_live_count)

fn same_values(ref a: List[Int], ref b: List[Int]) {
  assert a.len() == b.len()
  for i in 0usize..a.len() { assert a[i] == b[i] }
}

fn check() io {
  let xs = List.from([3, 1, 4, 2])
  let boxed = Box.new(List.from([3, 1, 4, 2]))
  let nested = Box.new(Box.new(List.from([3, 1, 4, 2])))

  let lm = xs.map(fn(x) { x * 2 })
  let bm = boxed.map(fn(x) { x * 2 })
  let nm = nested.map(fn(x) { x * 2 })
  same_values(ref lm, ref bm)
  same_values(ref bm, ref nm)

  let lf = xs.filter(fn(x) { x % 2 == 0 })
  let bf = boxed.filter(fn(x) { x % 2 == 0 })
  let nf = nested.filter(fn(x) { x % 2 == 0 })
  same_values(ref lf, ref bf)
  same_values(ref bf, ref nf)

  let lfold = xs.map(fn(x) { x & 3 }).filter(fn(x) { x != 0 }).fold(0, fn(s, v) { s + v })
  let bfold = boxed.map(fn(x) { x & 3 }).filter(fn(x) { x != 0 }).fold(0, fn(s, v) { s + v })
  let nfold = nested.map(fn(x) { x & 3 }).filter(fn(x) { x != 0 }).fold(0, fn(s, v) { s + v })
  assert lfold == bfold && bfold == nfold

  assert xs.any(fn(x) { x == 4 }) == boxed.any(fn(x) { x == 4 })
  assert boxed.any(fn(x) { x == 4 }) == nested.any(fn(x) { x == 4 })
  assert xs.all(fn(x) { x > 0 }) == boxed.all(fn(x) { x > 0 })
  assert boxed.all(fn(x) { x > 0 }) == nested.all(fn(x) { x > 0 })
  assert xs.find(fn(x) { x == 2 }).unwrap_or(-1) == boxed.find(fn(x) { x == 2 }).unwrap_or(-1)
  assert boxed.find(fn(x) { x == 2 }).unwrap_or(-1) == nested.find(fn(x) { x == 2 }).unwrap_or(-1)
  assert boxed.map(fn(x) { x > 2 }).filter(fn(b) { b }).len() == 2usize
  assert boxed.len() == xs.len() && boxed.is_empty() == xs.is_empty()
  assert nested.len() == xs.len() && nested.is_empty() == xs.is_empty()

  let ls = xs.sort()
  let bs = boxed.sort()
  let ns = nested.sort()
  same_values(ref ls, ref bs)
  same_values(ref bs, ref ns)
  let lsb = xs.sort_by(fn(a, b) { b - a })
  let bsb = boxed.sort_by(fn(a, b) { b - a })
  let nsb = nested.sort_by(fn(a, b) { b - a })
  same_values(ref lsb, ref bsb)
  same_values(ref bsb, ref nsb)

  // Auto-deref callbacks alias the Box's current List header, while an
  // explicit .get() copy snapshots the original list.
  let map_box = Box.new(List.from([1, 2, 3]))
  let mapped = map_box.map(fn(x) { map_box.set(List.from([9, 9, 9])); x * 2 })
  assert mapped.len() == 3usize && mapped[0] == 2 && mapped[1] == 18 && mapped[2] == 18
  assert map_box.get()[0] == 9
  let filter_box = Box.new(List.from([1, 2, 3]))
  let kept = filter_box.filter(fn(x) { filter_box.set(List.from([9, 9, 9])); x > 1 })
  assert kept.len() == 2usize && kept[0] == 9 && kept[1] == 9
  let fold_box = Box.new(List.from([1, 2, 3]))
  assert fold_box.fold(0, fn(s, x) { fold_box.set(List.from([9, 9, 9])); s + x }) == 19
  let any_box = Box.new(List.from([1, 2, 3]))
  assert any_box.any(fn(x) { any_box.set(List.from([9, 9, 9])); x == 1 })
  let sort_box = Box.new(List.from([3, 1, 4, 2]))
  let sorted = sort_box.sort_by(fn(a, b) { sort_box.set(List.from([9, 9, 9, 9])); a - b })
  same_values(ref sorted, ref ls)
  assert sort_box.get()[0] == 9
  let snapshot_box = Box.new(List.from([1, 2, 3]))
  let snap = snapshot_box.get().map(fn(x) { snapshot_box.set(List.from([9, 9, 9])); x * 2 })
  assert snap.len() == 3usize && snap[0] == 2 && snap[1] == 4 && snap[2] == 6
  assert snapshot_box.get()[0] == 9
  println("boxed ok")
}

fn main() io {
  check()
  assert heap_live_count() == 0
}
'''
# A later producer trap must be seen even if the consumer would stop or
# trap on the first value. Two traps must keep their original precedence.
TRAPS = [
    'xs.map(divide).any(is_twelve)',
    'xs.map(fn(x) { if x == 0 { 12 / x } else { 12 } }).any(is_twelve)',
    'xs.map(fn(x) { 12 / x }).any(fn(x) { x == 12 })',
    'xs.map(fn(x) { 12 / x }).find(fn(x) { x == 12 })',
    'xs.map(fn(x) { 12 / x }).len()',
    'xs.map(fn(x) { wrapping_add(12 / x, 1) }).any(fn(x) { x == 13 })',
    'xs.map(fn(x) { 12 / x }).fold(9223372036854775807, fn(sum, x) { sum + x })',
    'xs.map(fn(x) { 12 / x }).map(fn(x) { 9223372036854775807 + x }).len()',
]
BENCH = CASES.split('fn check()')[0] + '''
fn main() io {
  let xs = List.filled(500000usize, 7)
  numbers(xs)
}
'''


def build(compiler, folder, src, name, flags):
    path = folder / (name + ".swt")
    path.write_text(src)
    exe = folder / name
    subprocess.run([compiler, "build", path, "--no-cache", "--human", "-o", exe, *flags],
                   check=True, timeout=60)
    return exe


def run_text(exe, flags, runner):
    if 'wasm32' in flags:
        result = run_wasm_wasi(str(exe))
    else:
        result = subprocess.run([*runner, exe], capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, (flags, result)
    return result.stdout.splitlines()


def check_named(compiler, folder, flags, runner):
    exe = build(compiler, folder, NAMED, 'named', flags)
    row, empty = run_text(exe, flags, runner)
    assert empty == "0 0 false -1 0 0", (empty, flags)
    values, _, allocations = row.rpartition(" ")
    assert values == "11 3 true 1 9", (row, flags)
    assert (int(allocations) == 0) == ("--release" in flags), (row, flags)

    # Paired loop lowering leaves debug scopes intact in unstripped builds.
    exe = build(compiler, folder, ZIPPED, 'zipped', [*flags, '--strip'])
    rows = run_text(exe, flags, runner)
    assert len(rows) == 3
    for actual, expected in zip(rows, (36, 10, 0)):
        total, allocations = map(int, actual.split())
        assert total == expected and (allocations == 0) == ("--release" in flags), (rows, flags)

    exe = build(compiler, folder, BOXED, "boxed", flags)
    assert run_text(exe, flags, runner) == ["boxed ok"], flags


def check(compiler, folder, flags, runner):
    check_named(compiler, folder, flags, runner)
    exe = build(compiler, folder, CASES, "pipeline", flags)
    lines = subprocess.check_output([*runner, exe], timeout=15, text=True).splitlines()
    assert len(lines) == 3
    if "--release" in flags:
        assert lines[-1] == "0", (flags, lines)
    else:
        assert int(lines[-1]) > 0
    for row, want in zip(lines, ["5 24 2 6 true false 2 false", "0 0 0 0 false true 0 true"]):
        values, _, allocations = row.rpartition(" ")
        assert values == want, (row, flags)
        if "--release" in flags:
            assert allocations == "0", (row, flags)
    definitions = '''use std.rt (wrapping_add)
fn divide(x: Int) -> Int { 12 / x }
fn is_twelve(x: Int) -> Bool { x == 12 }
fn positive(x: Int) -> Int {
  requires x > 0
  x
}
'''
    traps = [(expr, 'zero') for expr in TRAPS]
    traps.append(('xs.map(positive).any(fn(x) { x == 1 })', 'precondition'))
    for index, (expr, expected) in enumerate(traps):
        trap = definitions + 'fn main() {\n  let xs = List.from([1, 0])\n  let _ = ' + expr + '\n}\n'
        exe = build(compiler, folder, trap, f"trap{index}", flags)
        result = subprocess.run([*runner, exe], capture_output=True, text=True, timeout=10)
        assert result.returncode == 101 and expected in result.stderr, (expr, flags, result)
    for callback, reason in [('divide', 'zero'), ('positive', 'precondition')]:
        trap = 'use std.collections (zip)\n' + definitions + f"""
fn main() {{
  let xs = List.from([1, 0])
  let one = List.from([1])
  for (_x, _y) in zip(xs.map({callback}), one) {{ break }}
}}
"""
        exe = build(compiler, folder, trap, "zip_" + callback, [*flags, "--strip"])
        result = subprocess.run([*runner, exe], capture_output=True, text=True, timeout=10)
        assert result.returncode == 101 and reason in result.stderr, (callback, flags, result)
    print("List pipelines, materialized values and trap order passed", *flags)


def benchmark(compiler, baseline, folder):
    programs = [build(cc, folder, BENCH, label, ["--release", "--strip"])
                for cc, label in [(baseline, "baseline"), (compiler, "updated")]]
    timings = [[], []]
    counts = [None, None]
    for trial in range(17):
        for index in (trial % 2, 1 - trial % 2):
            start = perf_counter_ns()
            line = subprocess.check_output([programs[index]], text=True, timeout=15).strip()
            duration = (perf_counter_ns() - start) / 1e6
            values, _, count = line.rpartition(" ")
            assert values == "500000 3500000 500000 1500000 true true 500000 false"
            counts[index] = int(count)
            if trial >= 2:
                timings[index].append(duration)
    for i, exe in enumerate(programs):
        print(f"{exe.name} median {median(timings[i]):.3f} ms, {counts[i]} allocations, {exe.stat().st_size} bytes")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--baseline-compiler", type=Path, help="also compare eight queries on 500,000 integers")
    args = parser.parse_args()
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        for mode in ("--no-opt", "--release"):
            check(args.compiler.resolve(), folder, [mode, "--check-leaks"], [])
            check_named(args.compiler.resolve(), folder, [mode, "--target", "wasm32"], [])
        if qemu:
            check(args.compiler.resolve(), folder, ["--release", "--target", "aarch64-linux"], [qemu])
        if args.baseline_compiler:
            benchmark(args.compiler.resolve(), args.baseline_compiler.resolve(), folder)


if __name__ == "__main__":
    main()
