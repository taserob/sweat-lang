#!/usr/bin/env python3
"""Native integer select regression tests and optional paired timing.

Run with --baseline-compiler /path/to/original for paired release measurements.
Use --words FILE to time one-row Wagner-Fischer over ordered pairs of words.
"""
import argparse
import platform
import re
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path


SOURCE = """\
use std.io (println)
use std.env (args)
use std.rt (wrapping_add, wrapping_mul, to_int)

@inline(never)
fn pick_min(a: Int, b: Int) -> Int { if a < b { a } else { b } }
@inline(never)
fn pick_max(a: U64, b: U64) -> U64 { if a <= b { b } else { a } }
@inline(never)
fn update(a: Int, b: Int) -> Int {
  var best = a
  if best > b { best = b }
  best
}
@inline(never)
fn narrow(a: I8, b: I8) -> I8 { if b >= a { b } else { a } }
@inline(never)
fn clamp(a: U16) -> U16 { if a < 40000u16 { 40000u16 } else { a } }
@inline(never)
fn direct(a: Int, b: Int) -> Int { if a == b { 1 } else { 0 } }
@inline(never)
fn inverse(a: U32, b: U32) -> Int { if a >= b { 0 } else { 1 } }
@inline(never)
fn guard(a: Int, b: Int) -> Int { if a < b { a } else { 1 / b } }
@inline(never)
fn count(inout n: Int) -> Int {
  n += 1
  n
}
@inline(never)
fn fallback(inout a: Int, b: Int) -> Int {
  if b < a { a = b }
  if a < b { a } else { b }
}

@inline(never)
fn distance(a: String, b: String) -> Int {
  var row: List[Int] = List.empty()
  for j in 0usize..b.len() + 1usize { (inout row).push(to_int(j)) }
  for i in 1usize..a.len() + 1usize {
    var diag = row[0usize]
    row[0usize] = to_int(i)
    let letter = a.byte_at(i - 1usize)
    for j in 1usize..b.len() + 1usize {
      let cost = if letter == b.byte_at(j - 1usize) { 0 } else { 1 }
      let prev = row[j]
      let ins = row[j - 1usize] + 1
      let del = prev + 1
      let sub = diag + cost
      let best = if ins < del { ins } else { del }
      let val = if best < sub { best } else { sub }
      row[j] = val
      diag = prev
    }
  }
  row[b.len()]
}

@inline(never)
fn run_work(iter: Int) -> Int {
  var k = 17
  var total = 0
  for _ in 0..iter {
    k = wrapping_add(wrapping_mul(k,1664525),1013904223)
    let a = k & 65535
    let b = (k >> 16) & 65535
    let c = (k >> 32) & 65535
    var best = a
    if b < best { best = b }
    if c < best { best = c }
    total += best
  }
  total
}
fn main() io {
  let words = args()
  if words.len() == 2usize {
    println(String.from_int(run_work(10000000)))
    return
  }
  if words.len() > 2usize {
    var checksum = 0
    for i in 1usize..words.len() {
      for j in 1usize..words.len() {
        if i != j { checksum += distance(words[i], words[j]) }
      }
    }
    println(String.from_int(checksum))
    return
  }
  assert pick_min(-12, 5) == -12
  assert pick_min(12, -5) == -5
  assert pick_min(1, 1) == 1
  assert pick_max(1u64, 0xffffffffffffffffu64) == 0xffffffffffffffffu64
  assert pick_max(0x8000000000000000u64, 1u64) == 0x8000000000000000u64
  assert update(8, -2) == -2
  assert update(-2, 8) == -2
  assert narrow(-128i8, 127i8) == 127i8
  assert narrow(-1i8, -128i8) == -1i8
  assert clamp(2u16) == 40000u16
  assert clamp(50000u16) == 50000u16
  assert direct(-1, -1) == 1 && direct(-1, 0) == 0
  assert inverse(19u32, 20u32) == 1 && inverse(0xffffffffu32, 10u32) == 0
  assert guard(-1, 0) == -1
  var n = 0
  let once = if count(inout n) == 1 { 0 } else { 1 }
  assert once == 0 && n == 1
  assert fallback(inout n, -1) == -1
  assert n == -1
  assert distance("kitten", "sitting") == 3
  println(String.from_int(run_work(10000)))
}
"""


def run(*cmd):
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
    if proc.returncode:
        raise RuntimeError(f"{cmd[0]} exited with {proc.returncode}\n{proc.stderr}")
    return proc.stdout.strip()


def check_asm(binary, arm):
    tool = shutil.which("llvm-objdump") or shutil.which(
        "aarch64-linux-gnu-objdump" if arm else "objdump")
    if not tool:
        print(f"Skipping assembly check for {binary.name}, missing disassembler")
        return
    asm = run(tool, "-d", binary)
    branch = r"\b(?:cbn?z|b\.\w+)\b" if arm else r"\bj(?!mp)\w+\b"
    select = r"\bcsel\b" if arm else r"\bcmov\w+\b"
    bit = r"\bcset\b" if arm else r"\bset\w+\b"
    for name in ("pick_min", "pick_max", "update", "narrow", "clamp", "direct", "inverse"):
        match = re.search(rf"(?ms)^\w+ <_SW\w+\d{name}_\w+>:\n(.*?)(?=^\w+ <|\Z)", asm)
        assert match, f"missing symbol for {name}"
        body = match.group(1)
        expected = bit if name in ("direct", "inverse") else select
        assert re.search(expected, body) and not re.search(branch, body), body
    print(f"PASS {binary.name} branchless integer selects and comparison bits")


def benchmark(binaries, label, args):
    # Alternate order after one warm-up each. Timings are informational only.
    samples = {binary: [] for binary in binaries}
    checksum = run(binaries[0], *args)
    assert run(binaries[1], *args) == checksum
    for i in range(6):
        for binary in binaries[::(-1 if i % 2 else 1)]:
            start = time.perf_counter()
            result = run(binary, *args)
            samples[binary].append((time.perf_counter() - start) * 1000)
            assert result == checksum
    old, new = map(statistics.median, samples.values())
    print(f"{label} checksum {checksum}, paired medians {old:.2f} -> {new:.2f} ms ({old / new:.2f}x)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default="./build/sweat-stage2")
    parser.add_argument("--baseline-compiler")
    parser.add_argument("--words", type=Path)
    opts = parser.parse_args()
    if opts.words and not opts.baseline_compiler:
        parser.error("--words requires --baseline-compiler")
    with tempfile.TemporaryDirectory() as tmp:
        source = Path(tmp) / "main.swt"
        source.write_text(SOURCE)
        native_arm = platform.machine() == "aarch64"
        for target in ("x86_64", "aarch64"):
            arm = target == "aarch64"
            qemu = shutil.which(f"qemu-{target}-static") or shutil.which(f"qemu-{target}")
            for mode in ("--no-opt", "--release"):
                binary = Path(tmp) / (target + mode)
                run(opts.compiler, "build", source, "--human", "--no-cache",
                    "--target", target + "-linux", mode, "-o", binary)
                if arm == native_arm:
                    result = run(binary)
                elif qemu:
                    result = run(qemu, binary)
                else:
                    print(f"Skipping execution of {binary.name}, missing QEMU")
                    result = None
                if result is not None:
                    assert result == "164753343", (binary.name, result)
                    print(f"PASS {binary.name} checked arithmetic, side effects and results")
                if mode == "--release":
                    check_asm(binary, arm)
        if opts.baseline_compiler:
            old = Path(tmp) / "before"
            new = Path(tmp) / ("aarch64--release" if native_arm else "x86_64--release")
            run(opts.baseline_compiler, "build", source, "--human", "--no-cache",
                "--release", "-o", old)
            benchmark([old, new], "10M minima", ["min"])
            if opts.words:
                words = opts.words.read_text().split()
                if len(words) < 2:
                    parser.error("--words requires at least two words")
                benchmark([old, new], "Wagner-Fischer", words)


if __name__ == "__main__":
    main()
