#!/usr/bin/env python3
"""Check Wasm list fusion, callback effects, and eager trap order in Node."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from test_backends import run_wasm_wasi

PROGRAM = """@forbid(unsafe)
module main
use std.io (println)
use std.rt (heap_alloc_count, heap_live_count, wrapping_add, wrapping_mul, saturating_add)

fn check(ref xs: List[Int]) io {
  let flags = List.from([true, false])
  let floats = List.from([1.0, 2.0, 3.0])
  let start = heap_alloc_count()
  assert xs.map(fn(x) { x * 2 }).len() == 5usize
  assert xs.filter(fn(x) { x % 2 == 0 }).len == 2usize
  assert xs.filter(fn(x) { x > 5 }).map(fn(x) { 1 }).is_empty()
  assert xs.map(fn(x) { x > 1 }).filter(fn(b) { b }).len() == 4usize
  assert xs.filter(fn(x) { x > 2 }).map(fn(x) { x & 3 }).fold(10, fn(s, x) { s + x }) == 14
  assert xs.map(fn(x) { x == 5 }).any(fn(b) { b })
  assert !xs.filter(fn(x) { x < 3 }).all(fn(x) { x == 1 })
  assert xs.filter(fn(x) { false }).all(fn(x) { false })
  assert !xs.filter(fn(x) { false }).any(fn(x) { true })
  assert xs.map(fn(x) { x & 3 }).find(fn(x) { x == 0 }).unwrap_or(-1) == 0
  assert xs.map(fn(x) { x == 2 }).find(fn(b) { b }).unwrap_or(false)
  assert xs.filter(fn(x) { x == 1 }).find(fn(x) { x == 2 }).is_none()
  assert xs.map(fn(x) { x > 3 }).filter(fn(b) { b }).map(fn(b) { 9 }).len() == 2usize
  assert flags.filter(fn(x) { x }).map(fn(b) { 55 }).find(fn(x) { x > 50 }).unwrap_or(0) == 55
  assert floats.filter(fn(x) { x < 3.0 }).fold(0.0, fn(s, x) { s + x }) == 3.0
  assert xs.map(fn(x) { wrapping_mul(x, 2) }).fold(0, fn(s, x) { wrapping_add(s, x) }) == 30
  assert xs.map(fn(x) { saturating_add(x, 10) }).any(fn(x) { x == 15 })
  assert floats.map(fn(x) { x * x }).filter(fn(x) { x > 0.0 }).fold(0.0, fn(s, x) { s + x }) > 0.0
  let difference = heap_alloc_count() - start
  var materialized = xs.map(fn(x) { x % 2 }).filter(fn(x) { x != 0 }).map(fn(x) { x == 1 })
  let allocations = heap_alloc_count() - start - difference
  assert materialized.len() == 3usize
  assert materialized.get(1usize).unwrap_or(false)
  assert xs[4] == 5
  // Observe spare capacity through the allocation made by the first growing push.
  let before_push = heap_alloc_count()
  var room = 0
  while heap_alloc_count() == before_push && room < 64 {
    materialized.push(false)
    room += 1
  }
  assert room < 64
  println("{difference} {allocations} {room}")
}

fn owned() {
  let words = List.from(["ab" + "c", "de" + "f"])
  let kept = words.filter(fn(s) { s == "def" })
  assert kept.find(fn(s) { s == "def" }).unwrap_or("?") == "def"
  assert words.fold("", fn(s, x) { s + x }) == "abcdef"
  assert words.map(fn(s) { s + "!" }).len() == 2usize
  assert words[1] == "def"
}

effect Count {
  fn tick(x: Int) -> Int
}
fn effects() {
  let xs = List.from([1, 2, 3])
  var seen = 0
  handle {
    assert !xs.map(fn(x) { let _ = perform Count.tick(x); x }).is_empty()
    assert xs.map(fn(x) { let _ = perform Count.tick(x); x }).len == 3usize
    assert xs.filter(fn(x) { let _ = perform Count.tick(x); x == 1 }).len == 1usize
    let kept = xs.filter(fn(x) { let _ = perform Count.tick(x); x != 2 }).map(fn(x) { perform Count.tick(x) })
    assert kept.len() == 2usize
  } with Count {
    fn tick(n, resume) { seen = seen * 10 + n; resume(0) }
  }
  assert seen == 12312312312313
}

fn main() io {
  let before = heap_live_count()
  check(List.from([1, 2, 3, 4, 5]))
  owned()
  effects()
  assert before == heap_live_count()
}
"""

# An earlier match must not suppress a trap in a later eager map element.
TRAP = """@forbid(unsafe)
module main
fn main() {
  let xs = List.from([1, 0])
  let _ = xs.map(fn(x) { 20 / x }).TERMINAL
}
"""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default="build/sweat-stage2")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "main.swt"
        out = Path(td) / "main.wasm"

        def run(program, *flags):
            src.write_text(program)
            subprocess.run([args.compiler, "build", src, "--target", "wasm32", "--no-cache",
                            "--human", *flags, "-o", out], check=True, timeout=60)
            return run_wasm_wasi(str(out))

        capacity = None
        for mode in ("--no-opt", "--release"):
            result = run(PROGRAM, mode)
            assert result.returncode == 0, (mode, result.stderr)
            intermediates, collected, pushes = map(int, result.stdout.split())
            if mode == "--release":
                assert intermediates == 0 and collected == 1, result.stdout
                assert pushes == capacity, (pushes, capacity)
            else:
                assert intermediates > 0 and collected > 1, result.stdout
                capacity = pushes
            for terminal in ("len()", "is_empty()", "any(fn(x) { true })",
                             "all(fn(x) { false })", "find(fn(x) { true })"):
                result = run(TRAP.replace("TERMINAL", terminal), mode)
                assert result.returncode and "RuntimeError:" in result.stderr, (mode, terminal, result)
            print(f"wasm32 {mode} list pipelines passed ({intermediates} intermediate allocations)")


if __name__ == "__main__":
    main()
