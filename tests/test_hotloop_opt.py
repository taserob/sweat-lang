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
fn arithmetic(x: Int, narrow: I32) {
  assert (x & 127) == 127
  assert (x & 128) == 128
  assert (x & 129) == 129
  assert (x & 2147483647) == 2147483647
  assert (x & -128) == -128
  assert (x & -129) == -129
  assert (x & -2147483648) == -2147483648
  assert (x + 127) == 126 && (x + 128) == 127
  assert (x - 128) == -129 && (x - 129) == -130
  assert (x ^ 65535) == -65536 && (x | 65535) == -1
  assert (narrow & 2147483647i32) == 2147483647i32
  assert (narrow & -2147483648i32) == -2147483648i32
  assert (narrow + 128i32) == 127i32 && (narrow - 129i32) == -130i32
}

@inline(never)
fn masks(v: U64, word: U32) {
  assert (v & 255u64) == 239u64 && v % 256u64 == 239u64
  assert (v & 65535u64) == 0xcdefu64 && v % 65536u64 == 0xcdefu64
  assert (v & 0xffffffffu64) == 0x89abcdefu64 && v % 4294967296u64 == 0x89abcdefu64
  assert (v & 0xffffffff80000000u64) == 0xf123456780000000u64
  assert (word & 0x80000001u32) == 0x80000001u32
}
@inline(never)
fn loop_sum(n: Int) -> Int {
  var sum = 0
  for i in 0..16 { sum += i }
  for j in 0..n { sum += j }
  sum
}

@inline(never)
fn endpoints(first: Int, last: Int) -> Int {
  var end = last
  var sum = 0
  for i in first..end {
    end = 0
    sum += i
  }
  for i in first..=last { sum -= i }
  sum
}
@inline(never)
fn last_unsigned(first: U64, last: U64) -> U64 {
  var n = 0u64
  for _i in first..=last { n += 1u64 }
  n
}
@inline(never)
fn checked_update(a: Int, b: Int, i: Int) -> Int {
  let data = [b, a]
  var best = a
  if data[i] + 1 < best { best = data[i] + 1 }
  if best < b - 1 { best = b - 1 }
  best
}
@inline(never)
fn guarded_update(i: Int, n: Int) -> Int {
  let data = [n, 6]
  var best = 10
  if i >= 1 && data[i - 1] + 1 < best {
    best = data[i - 1] + 1
  }
  if i >= 1 && i < 3 && best < n { best = n }
  best
}
@inline(never)
fn shifted_guard(flag: Bool, x: Int, i: Int) -> Int {
  let data = [Int.max, -2, 9, 11]
  if flag && data[i] > x {
    x = data[i] + 1
  }
  x
}
@inline(never)
fn shifted_alias(i: Int) -> Int {
  let data = [8, 7, 1]
  if i <= data[i] { i = data[i] - 2 }
  i
}
@inline(never)
fn shifted_unsigned(x: U32, e: U32) -> U32 {
  if x >= e { x = e - 1u32 }
  x
}
@inline(never)
fn shifted_narrow(x: I8, e: I8) -> I8 {
  if e >= x { x = e + 1i8 }
  x
}
var calls: Int = 0
struct Changing { value: Int }
impl Changing {
  pub fn index(ref self, i: Int) -> Int {
    calls += 1
    self.value + i + calls
  }
}
@inline(never)
fn shifted_effect(flag: Bool, x: Int) -> Int {
  let obj = Changing(value: 20)
  var i = 0
  if flag && count(inout i) == 1 && obj[i] >= x { x = obj[i] + 1 }
  x + i
}
@inline(never)
fn choose(x: Int, a: Int, b: Int) -> Int {
  var v = a
  if x > b { v = b } else { v = 0 }
  if x < 0 { v += 3 } else { v -= 2 }
  if x >= a { v } else { 0 }
}
@inline(never)
fn step(x: Int, branch: Int) -> Int {
  var v = x
  if branch < 0 { v -= 2 } else { v += 1 }
  v
}
@inline(never)
fn carry(x: U32, branch: Int) -> U32 {
  var v = x
  if branch > 0 { v += 1u32 } else { v += 0u32 }
  if branch < 0 { v -= 2u32 } else { v -= 0u32 }
  v
}
@inline(never)
fn distinct_sites(x: U64, branch: Int) -> U64 {
  var v = x
  if branch > 0 {
    v += 3u64
  } else {
    v -= 1u64
  }
  v
}

@inline(never)
fn tally(x: Int, v: Int) -> Int {
  if x == 0 { v++ }
  if 0 != x { v-- }
  v
}
@inline(never)
fn unsigned_tally(x: U64, v: U64) -> U64 {
  if x != 0u64 { v++ }
  if 0u64 == x { v-- }
  v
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
    match words[1usize] {
      "bounds" { let _ = checked_update(0, Int.max, 2) }
      "sum" { let _ = checked_update(0, Int.max, 0) }
      "diff" { let _ = checked_update(0, Int.min, 1) }
      "guard-bounds" { let _ = guarded_update(3, Int.max) }
      "guard-sum" { let _ = guarded_update(1, Int.max) }
      "shift-bounds" { let _ = shifted_guard(true, 0, 4) }
      "shift-sum" { let _ = shifted_guard(true, 0, 0) }
      "shift-unsigned" { let _ = shifted_unsigned(1u32, 0u32) }
      "shift-narrow" { let _ = shifted_narrow(0i8, 127i8) }
      "min" { let _ = step(Int.min, -1) }
      "max" { let _ = step(Int.max, 1) }
      "carry" { let _ = carry(0xffffffffu32, 1) }
      "borrow" { let _ = carry(1u32, -1) }
      "then" { let _ = distinct_sites(0xffffffffffffffffu64, 1) }
      "else" { let _ = distinct_sites(0u64, 0) }
      "add" { let _ = tally(0, Int.max) }
      "sub" { let _ = tally(Int.min, Int.min) }
      "adc" { let _ = unsigned_tally(1u64, U64.max) }
      "sbb" { let _ = unsigned_tally(0u64, 0u64) }
      _ {}
    }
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
  arithmetic(-1, -1i32)
  masks(0xf123456789abcdefu64, 0x89abcdefu32)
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
  assert loop_sum(9) == 156 && loop_sum(0) == 120
  assert endpoints(-4, 5) == -5 && endpoints(6, 5) == 0 && endpoints(-3, -3) == 3
  assert endpoints(Int.max, Int.max) == -Int.max
  assert last_unsigned(0xfffffffffffffffeu64, 0xffffffffffffffffu64) == 2u64
  assert last_unsigned(0xffffffffffffffffu64, 0u64) == 0u64
  assert checked_update(10, -4, 0) == -3 && checked_update(0, 10, 1) == 9
  assert guarded_update(Int.min, Int.max) == 10 && guarded_update(0, 100) == 10
  assert guarded_update(1, -9) == -8 && guarded_update(2, 3) == 7 && guarded_update(2, 20) == 20
  assert shifted_guard(false, 9, -1) == 9 && shifted_guard(true, Int.max, 0) == Int.max
  assert shifted_guard(true, -7, 1) == -1 && shifted_guard(true, 0, 2) == 10
  assert shifted_alias(1) == 5 && shifted_alias(2) == 2
  assert shifted_unsigned(0xffffffffu32, 2u32) == 1u32 && shifted_unsigned(0u32, 2u32) == 0u32
  assert shifted_narrow(-9i8, -2i8) == -1i8
  assert shifted_effect(false, 3) == 3 && calls == 0
  assert shifted_effect(true, 3) == 25 && calls == 2
  assert choose(7, 2, 6) == 4 && choose(-2, -3, 1) == 3 && choose(0, 1, 2) == 0
  assert step(Int.min, 1) == Int.min + 1 && step(Int.max, -1) == Int.max - 2
  assert carry(0xffffffffu32, 0) == 0xffffffffu32 && carry(2u32, -1) == 0u32
  assert distinct_sites(0u64, 1) == 3u64 && distinct_sites(5u64, 0) == 4u64
  assert tally(-1, Int.max) == Int.max - 1 && tally(0, Int.min) == Int.min + 1
  assert unsigned_tally(0u64, U64.max) == U64.max - 1u64
  assert unsigned_tally(U64.max, 0u64) == 1u64
  println(String.from_int(run_work(10000)))
}
"""


def run(*cmd):
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
    if proc.returncode:
        raise RuntimeError(f"{cmd[0]} exited with {proc.returncode}\n{proc.stderr}")
    return proc.stdout.strip()


def check_traps(source, *cmd):
    lines = SOURCE.splitlines()
    for arg, name, site in (
            ("bounds", "checked_update", "if data[i] + 1"),
            ("sum", "checked_update", "if data[i] + 1"),
            ("diff", "checked_update", "if best < b - 1"),
            ("guard-bounds", "guarded_update", "&& data[i - 1] + 1"),
            ("guard-sum", "guarded_update", "&& data[i - 1] + 1"),
            ("shift-bounds", "shifted_guard", "if flag && data[i] > x"),
            ("shift-sum", "shifted_guard", "x = data[i] + 1"),
            ("shift-unsigned", "shifted_unsigned", "x = e - 1u32"),
            ("shift-narrow", "shifted_narrow", "x = e + 1i8"),
            ("min", "step", "if branch < 0 { v -= 2 }"),
            ("max", "step", "if branch < 0 { v -= 2 }"),
            ("carry", "carry", "if branch > 0 { v += 1u32 }"),
            ("borrow", "carry", "if branch < 0 { v -= 2u32 }"),
            ("then", "distinct_sites", "v += 3u64"),
            ("else", "distinct_sites", "v -= 1u64"),
            ("add", "tally", "if x == 0 { v++ }"),
            ("sub", "tally", "if 0 != x { v-- }"),
            ("adc", "unsigned_tally", "if x != 0u64 { v++ }"),
            ("sbb", "unsigned_tally", "if 0u64 == x { v-- }")):
        p = subprocess.run([*cmd, arg], capture_output=True, text=True, timeout=5)
        msg = "index out of bounds" if arg.endswith("bounds") else "integer overflow"
        line, = (i for i, text in enumerate(lines, 1) if site in text)
        expected = f"panic: {msg} at {source}:{line} in {name}"
        assert p.returncode == 101 and not p.stdout and p.stderr.startswith(expected + "\n"), (arg, p)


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
    if not arm:
        guarded = re.search(r"(?ms)^\w+ <_SW\w+\dguarded_update_\w+>:\n(.*?)(?=^\w+ <|\Z)", asm)
        assert guarded and len(re.findall(select, guarded[1])) == 2, guarded and guarded[1]
        shifted = re.search(r"(?ms)^\w+ <_SW\w+\dshifted_guard_\w+>:\n(.*?)(?=^\w+ <|\Z)", asm)
        assert shifted, "missing shifted_guard"
        assert len(re.findall(r"\bcmp\w*\s+\$0x4,", shifted[1])) == 1, shifted[1]
        assert re.search(r"\bjo\b", shifted[1]), shifted[1]
        for name in ("tally", "unsigned_tally"):
            tally = re.search(rf"(?ms)^\w+ <_SW\w+\d{name}_\w+>:\n(.*?)(?=^\w+ <|\Z)", asm)
            assert tally, name
            for op in ("adc", "sbb"):
                assert re.search(rf"\b{op}q?\b", tally[1]), tally[1]
        alu = re.search(r"(?ms)^\w+ <_SW\w+10arithmetic_\w+>:\n(.*?)(?=^\w+ <|\Z)", asm)
        assert alu, "missing arithmetic"
        # AND 127 fits a signed byte. Single-bit AND 128 == 128 lowers to
        # testb, while multi-bit AND 129 uses the EAX opcode with no REX.W
        # prefix. ADD 128 must preserve the whole 64-bit value.
        for opcode in ("83 e0 7f", "f6 c0 80", "25 81 00 00 00", "48 05 80 00 00 00"):
            assert opcode in alu[1], alu[1]
        loop = re.search(r"(?ms)^\w+ <_SW\w+8loop_sum_\w+>:\n(.*?)(?=^\w+ <|\Z)", asm)
        assert loop, "missing loop_sum"
        # Short Jcc/JMP backedges with signed negative one-byte displacements (no near loop backedges).
        backedges = re.findall(r"(?m)^\s*\w+:\s+(?:7[0-9a-f]|eb)\s+[89a-f][0-9a-f]\s+j", loop[1])
        assert len(backedges) >= 2 and not re.search(r"(?m)^\s*\w+:\s+(?:0f 8[0-9a-f]|e9)\b", loop[1]), loop[1]
        for name in ("checked_update", "choose", "step", "carry", "endpoints", "last_unsigned"):
            body = re.search(rf"(?ms)^\w+ <_SW\w+\d{name}_\w+>:\n(.*?)(?=^\w+ <|\Z)", asm)
            assert body, name
            if name in ("endpoints", "last_unsigned"):
                # Inclusive ranges emit a short backward JMP and compare against the
                # bound captured before the loop (either hoisted in a register or on the stack).
                assert re.search(r"(?m)^\s*\w+:\s+eb\s+[89a-f][0-9a-f]\s+jmp", body[1]), body[1]
                assert re.search(r"\bcmpq?\s+(?:[^,\n]*\(%rbp\)|%\w+),", body[1]), body[1]
            else:
                assert re.search(select, body[1]), body[1]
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
                if result is not None:
                    check_traps(source, *([qemu] if arm != native_arm else []), binary)
        if opts.baseline_compiler:
            old = Path(tmp) / "before"
            new = Path(tmp) / ("aarch64--release" if native_arm else "x86_64--release")
            run(opts.baseline_compiler, "build", source, "--human", "--no-cache",
                "--release", "-o", old)
            benchmark([old, new], "10M minima", ["minima"])
            if opts.words:
                words = opts.words.read_text().split()
                if len(words) < 2:
                    parser.error("--words requires at least two words")
                benchmark([old, new], "Wagner-Fischer", words)


if __name__ == "__main__":
    main()
