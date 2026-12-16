#!/usr/bin/env python3
"""Compare x86-64 recursive array code with the checked --no-opt lowering."""

import argparse
import re
import subprocess
import tempfile
from pathlib import Path


HEADER = """module recursion
use std.io (println)
use std.env (args)
use std.rt (to_i32, to_usize)
"""

SCALAR = """
fn reorder(inout a: [I32; 5], n: USize) {
  a[4usize] += 3i32
  if n == 0usize { return }
  let i = n - 1usize
  let tmp = a[i]
  a[i] = a[0usize]
  a[0usize] = tmp
  reorder(inout a, i)
  a[3usize] -= 1i32
}
fn main() io {
  let argv = args()
  let n = argv[1usize].parse_int() else 0
  var a = [8i32, 7i32, 1i32, 10i32, 4i32]
  reorder(inout a, to_usize(n))
  for i in 0usize..5usize { println("{a[i]}") }
}
"""

CHOICE = """
fn choose(inout a: [I32; 10], level: USize) -> Bool {
  for i in 0usize..3usize {
    if a[i] != 0i32 { continue }
    let k = 3usize + level + i
    if a[k] != 0i32 { continue }
    a[i] = 2i32
    a[k] = 3i32
    a[9usize] = to_i32(i)
    if level == 2usize || choose(inout a, level + 1usize) { return true }
    a[i] = 0i32
    a[k] = 0i32
  }
  false
}
fn main() io {
  let argv = args()
  let n = argv[1usize].parse_int() else 0
  var a = [0i32; 10]
  let ok = choose(inout a, to_usize(n))
  println("{ok}")
  for i in 0usize..10usize { println("{a[i]}") }
}
"""

LOOP = """
fn walk(inout a: [I32; 6], depth: USize) -> Bool {
  for i in 0usize..6usize {
    if a[i] != 0i32 { continue }
    if i == 5usize { break }
    a[i] = to_i32(depth)
    if depth == 1usize || walk(inout a, depth - 1usize) { return true }
    a[i] = 0i32
  }
  false
}
fn main() io {
  let argv = args()
  let n = argv[1usize].parse_int() else 0
  var a = [0i32, 4i32, 0i32, 0i32, 2i32, 0i32]
  let found = walk(inout a, to_usize(n))
  println("{found}")
  for i in 0usize..6usize { println("{a[i]}") }
}
"""

COUNTER = """
fn count(inout a: [U64; 2], n: USize) {
  a[0usize] -= 2u64
  var i = n
  while i > 0usize {
    i -= 1usize
    count(inout a, i)
    a[1usize] += 3u64
  }
}
fn main() io {
  var a = [32u64, 1u64]
  count(inout a, 4usize)
  println("{a[0usize]} {a[1usize]}")
}
"""

TAIL = """
fn swap(inout a: [I32; 2], inout b: [I32; 2], n: USize) -> I32 {
  a[1usize] = a[0usize]
  if n == 0usize { return a[0usize] }
  swap(inout b, inout a, n - 1usize)
}
fn main() io {
  var a = [3i32, 0i32]
  var b = [7i32, 0i32]
  let x = swap(inout a, inout b, 15usize)
  println("{x} {a[1usize]} {b[1usize]}")
}
"""

UPDATE = """
fn update(inout a: [USize; 6], stop: USize) -> USize {
  var total = 0usize
  for i in 0usize..6usize {
    if i == stop { break }
    if a[i] == 2usize { continue }
    total += a[i]
    a[i] = i
    if total == 10usize { return total }
  }
  total
}
fn main() io {
  let argv = args()
  let n = argv[1usize].parse_int() else 0
  var a = [1usize, 2usize, 4usize, 5usize, 9usize, 1usize]
  let total = update(inout a, to_usize(n))
  println("{total}")
  for i in 0usize..6usize { println("{a[i]}") }
}
"""


def compare(compiler, tmp, name, source, cases, specialized=None):
    path = tmp / (name + ".swt")
    path.write_text(HEADER + source)
    outputs = []
    for mode in ("--no-opt", "--release"):
        binary = tmp / (name + mode)
        subprocess.run([compiler, "build", path, "--no-cache", "--human", "--strip",
                        mode, "-o", binary], check=True, timeout=30)
        results = []
        for arg, expected in cases.items():
            run = subprocess.run([binary, str(arg)], text=True, capture_output=True, timeout=5)
            if expected.startswith("panic:"):
                assert run.returncode == 101 and run.stderr.startswith(expected), run
            else:
                assert run.returncode == 0 and run.stdout.split() == expected.split(), run
            # Tail calls can shorten a backtrace. Match the original error and source line.
            results.append((run.returncode, run.stdout, run.stderr.splitlines()[:1]))
        outputs.append(results)
    assert outputs[0] == outputs[1], (name, outputs)
    if specialized is not None:
        asm = subprocess.check_output(["objdump", "-d", "-Mintel", "--no-show-raw-insn", binary],
                                      text=True)
        fn, expected = specialized
        entry = re.search(rf"<_SW\w*\d{fn}_\w+>:\n(.*)", asm)
        assert entry and bool(re.search(r"\bcmp\s+rsi,", entry.group(1))) == expected, (name, entry)
    print(f"PASS {name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default="./build/sweat-stage2")
    opts = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        def check(*args):
            compare(opts.compiler, Path(directory), *args)

        check("permutation", SCALAR, {0: "8 7 1 10 7", 1: "8 7 1 9 10",
                                      3: "7 1 8 7 16", 6: "panic: index"}, ("reorder", True))
        check("invalid_index", SCALAR.replace("let i = n - 1usize", "let i = n + 5usize"),
              {0: "8 7 1 10 7", 3: "panic: index"}, ("reorder", False))
        check("checked_add", SCALAR.replace("10i32, 4i32", "10i32, 2147483640i32"),
              {3: "panic: integer overflow"}, ("reorder", True))
        check("counter", COUNTER, {0: "0 46"}, ("count", True))
        check("checked_sub", COUNTER.replace("32u64", "31u64"),
              {0: "panic: integer overflow"}, ("count", True))
        check("opposite_deltas", SCALAR.replace("a[3usize] -= 1i32", "a[4usize] -= 1i32"),
              {3: "7 1 8 10 13"}, ("reorder", False))
        check("discarded_overflow", SCALAR.replace("10i32, 4i32", "10i32, 2147483640i32")
              .replace("a[3usize] -= 1i32", "a[4usize] = 0i32"),
              {3: "panic: integer overflow"}, ("reorder", False))
        check("unknown_input", SCALAR.replace("if n ==", "if a[0usize] == 8i32 { return }\n  if n =="),
              {3: "8 7 1 10 7"}, ("reorder", False))
        # Trial inputs 0 to 4 do not terminate. The actual caller uses 5.
        check("bounded_trials", SCALAR.replace("if n == 0usize { return }",
              "if n > 4usize { return }\n  while n < 5usize { }"),
              {5: "8 7 1 10 7"}, ("reorder", False))
        check("foreign_call", "fn bump(inout a: [I32; 5], i: USize) { a[i] += 1i32 }\n" +
              SCALAR.replace("reorder(inout a, i)", "bump(inout a, i)\n  reorder(inout a, i)"),
              {3: "8 2 9 7 16"}, ("reorder", False))
        check("disabled", "@inline(never)" + SCALAR, {3: "7 1 8 7 16"}, ("reorder", False))
        check("rebind_array", TAIL, {0: "7 3 7"})
        check("choice", CHOICE, {0: "true 2 2 2 3 0 3 0 3 0 2",
                                 2: "true 2 0 0 0 0 3 0 0 0 0", 8: "panic: index"}, ("choose", True))
        check("backtrack", CHOICE.replace("a = [0i32; 10]", "a = [0i32; 10]\n  a[1usize] = 7i32"),
              {0: "false 0 7 0 0 0 0 0 0 0 0"}, ("choose", True))
        check("unsafe_store", CHOICE.replace("a[9usize]", "a[9usize + level]"),
              {0: "panic: index"}, ("choose", False))
        check("search", LOOP, {3: "true 3 4 2 1 2 0", 4: "false 0 4 0 0 2 0"})
        check("mutable_loop", UPDATE, {0: "0 1 2 4 5 9 1", 3: "5 0 2 2 5 9 1", 6: "10 0 2 2 3 9 1"})
        check("short_array", UPDATE.replace("0usize..6usize", "0usize..7usize", 1)
              .replace("total == 10usize", "total == 11usize"),
              {6: "20 0 2 2 3 4 5", 7: "panic: index"})
        check("nonzero_start", LOOP.replace("in 0usize..6usize {\n    if", "in 1usize..6usize {\n    if"),
              {2: "true 0 4 2 1 2 0", 3: "false 0 4 0 0 2 0"})


if __name__ == "__main__":
    main()
