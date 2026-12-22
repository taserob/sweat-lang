"""Exercise indexed String reads, operand lifetimes and evaluation order."""

import argparse
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = r'''
@forbid(unsafe)
module string_operands
use std.env (args)
use std.io (println)
use std.rt (heap_live_count)

struct Row { names: List[String] }

@inline(never)
fn make(label: String) -> String { label + "!" }

impl Row {
  fn fresh(ref self) -> List[String] {
    var xs: List[String] = List.empty()
    xs.push(self.names[0usize] + "!")
    xs
  }
}

fn values() -> List[String] {
  var xs: List[String] = List.empty()
  xs.push(make("one"))
  xs.push(make("two"))
  xs
}

@inline(never)
fn matches(ref row: Row, i: USize, ref key: String) -> Bool {
  row.names[i] == key
}

@inline(never)
fn pair(ref xs: List[String], i: USize, j: USize) -> Bool {
  xs[i] != xs[j]
}

@inline(never)
fn change(inout xs: List[String]) -> String {
  xs = List.empty()
  xs.push(make("new"))
  make("one")
}

@inline(never)
fn replace(inout s: String) -> String {
  s = ""
  s = make("new")
  make("one")
}

@inline(never)
fn change_index(inout xs: List[String]) -> USize {
  xs[0usize] = make("new")
  0usize
}

fn reject() fails String -> String { fail make("rejected") }

fn check_fail() fails String -> Bool {
  let xs = values()
  xs[0usize] == reject()?
}

@inline(never)
fn gated(ref input: String, mode: String, count: Int, skip: Int) -> Int {
  var score = 0
  for i in 0..count {
    if i < skip { continue }
    if i == 5 { break }
    if i != 3 && input == mode { score += i }
    if "two!" != mode { score += 10 }
  }
  score
}

@inline(never)
fn guarded_while(ref input: String, ref expected: String, limit: Int) -> Int {
  var count = 0
  while count < limit && input == expected { count += 1 }
  count
}

fn replace_mode(mode: String, ref expected: String) -> Int {
  var count = 0
  for _ in 0..3 {
    if mode == expected { count += 1 }
    mode = make("two")
  }
  count
}

fn observed(inout calls: Int) -> String {
  calls += 1
  make("one")
}

fn loop_checks() {
  let one = make("one")
  assert gated(one, one, 0, 0) == 0
  assert gated(one, one, 4, 5) == 0
  assert gated(one, one, 9, 2) == 36
  assert gated(one, make("two"), 9, 2) == 0

  assert guarded_while(one, one, 3) == 3
  assert guarded_while(one, make("two"), 3) == 0
  assert replace_mode(one, one) == 1

  // The inner test can be cached only for one invocation of its loop.
  var hits = 0
  for label in values() {
    if label == one { hits += 1 }
    for i in 0..4 {
      if label == one { hits += i }
    }
  }
  assert hits == 7

  // The right operand may replace the owner after the left was read.
  var name = make("one")
  var calls = 0
  var i = 0
  var total = 0
  while i < 4 {
    let label = if i == 1 { one } else { make("two") }
    if label != one { total += 1 }
    if i > 1 && one == observed(inout calls) { total += 10 }
    if name == replace(inout name) { total += 100 }
    i += 1
  }
  assert total == 123 && calls == 2 && name == "new!"
}

fn checks() {
  loop_checks()
  let row = Row(names: values())
  assert matches(row, 0usize, "one!")
  assert !matches(row, 1usize, "one!")
  assert pair(row.names, 0usize, 1usize)
  assert row.names[0usize] < row.names[1usize]
  assert row.names[1usize] > "one!"
  assert "one!" <= row.names[0usize]
  assert row.names[1usize] >= "two!"
  assert row.names[0usize] + row.names[1usize] == "one!two!"
  assert values()[1usize] == make("two")
  assert row.fresh[0usize] == "one!!"
  assert row.names[0usize][0usize..3usize] == "one"
  let fixed = [make("abc"), make("xyz")]
  assert fixed[1usize] == "xyz!" && "abc!" == fixed[0usize]
  var xs = values()
  assert xs[0usize] == change(inout xs)
  assert xs[0usize] == "new!"
  xs = values()
  assert xs[0usize] != xs[change_index(inout xs)]
  assert xs[0usize] == "new!"
  xs = values()
  let alias = xs
  assert xs[0usize] + change(inout xs) == "one!one!"
  assert alias[0usize] == "one!"
  var s = make("one")
  assert s == replace(inout s)
  assert s == "new!"
  s = make("one")
  assert s + replace(inout s) == "one!one!"
  assert check_fail().is_err()
}

fn log_rhs() io -> String {
  println("evaluated RHS")
  make("one")
}

test "borrowed and retained strings" { checks() }

fn main() io {
  checks()
  assert heap_live_count() == 0
  if args().len() > 1usize {
    let row = Row(names: values())
    if args()[1usize] == "left" { assert row.names[2usize] == log_rhs() }
    assert row.names[0usize] == row.names[2usize]
  }
}
'''


# The main fixture forbids unsafe code. Exercise the raw alias separately.
RAW_ALIAS = r'''
use std.rt (heap_alloc, store_u8, str_from_parts)

struct Buffer { ptr: RawPtr }

impl Buffer {
  @inline(never)
  fn write(ref self) -> Bool {
    unsafe { advance(self.ptr) }
    true
  }
}

@inline(never)
fn update(ref buffer: Buffer) {
  unsafe { advance(buffer.ptr) }
}

@inline(never)
fn advance(p: RawPtr) unsafe {
  store_u8(p, 0usize, 98u8)
}

@inline(never)
fn count(ref input: String, p: RawPtr) -> Int {
  var hits = 0
  for _ in 0..4 {
    if input == "a" { hits += 1 }
    unsafe { advance(p) }
  }
  hits
}

@inline(never)
fn wrapped(ref input: String, ref buffer: Buffer) {
  var hits = 0
  for i in 0..4 {
    if input == "a" { hits += 1 }
    if i == 0 {
      match i {
        0 { update(buffer) }
        _ {}
      }
    }
  }
  assert hits == 1
  unsafe { store_u8(buffer.ptr, 0usize, 97u8) }
  hits = 0
  for i in 0..4 {
    if input == "a" { hits += 1 }
    if i == 1 { let _ = buffer.write() }
  }
  assert hits == 2
  unsafe { store_u8(buffer.ptr, 0usize, 97u8) }
  hits = 0
  for i in 0..4 {
    if input == "a" { hits += 1 }
    if i == 2 { let _ = buffer.write }
  }
  assert hits == 3
}

fn main() {
  let p = unsafe { heap_alloc(2usize) }
  unsafe {
    store_u8(p, 0usize, 97u8)
    store_u8(p, 1usize, 0u8)
  }
  let input = unsafe { str_from_parts(p, 1usize) }
  assert count(input, p) == 1
  let buffer = Buffer(ptr: p)
  unsafe { store_u8(p, 0usize, 97u8) }
  wrapped(input, buffer)
}
'''


def check_calls(exe, arm):
    tool = shutil.which('llvm-objdump') or shutil.which('aarch64-linux-gnu-objdump' if arm else 'objdump')
    if not tool:
        print('Skipping assembly checks, no matching disassembler available')
        return
    asm = subprocess.check_output([tool, '-d', '--no-show-raw-insn', exe], text=True, timeout=20)
    for name in ('matches', 'pair'):
        match = re.search(rf'(?ms)^\w+ <_SW\w+{len(name)}{name}_\w+>:\n(.*?)(?=^\w+ <|\Z)', asm)
        assert match, f'{name} symbol missing'
        body = match.group(1)
        # A bounds panic and one equality call suffice. Retain/release
        # helpers would add calls even when the element has static storage.
        calls = re.findall(r'\b(?:bl|callq?)\s+([^\n]+)', body)
        assert sum('_SW_str_eq' in call for call in calls) == 1, body
        assert all('_SW_str_eq' in call or 'panic' in call for call in calls), body


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, default=ROOT / 'build/sweat-stage2')
    compiler = parser.parse_args().compiler.resolve()
    x86 = platform.machine() == 'x86_64'
    targets = [([], [])]
    qemu = shutil.which('qemu-aarch64-static') or shutil.which('qemu-aarch64')
    if x86 and qemu:
        targets.append((['--target', 'aarch64-linux'], [qemu]))
    with tempfile.TemporaryDirectory(prefix='sweat-string-operands-') as tmp:
        src = Path(tmp) / 'main.swt'
        src.write_text(SOURCE)
        exe = Path(tmp) / 'compare'
        for target, runner in targets:
            for mode, symbols in (('--no-opt', '-g'), ('--release', '-g'), ('--release', '--strip')):
                subprocess.run([compiler, 'build', src, '--human', '--no-cache', mode, *target,
                                '--features', 'leak-check', symbols, '-o', exe], check=True, timeout=60)
                subprocess.run([*runner, exe], check=True, timeout=10)
                for case in ('left', 'right'):
                    result = subprocess.run([*runner, exe, case], capture_output=True, text=True, timeout=10)
                    assert result.returncode == 101 and 'index out of bounds' in result.stderr, result
                    assert not result.stdout, result
                if mode == '--release' and symbols == '-g':
                    check_calls(exe, arm=not x86 or bool(target))
        if x86:
            for flag in ('--check-leaks', '--sanitize', '--race'):
                subprocess.run([compiler, 'test', src, '--no-cache', '--human', flag],
                               cwd=tmp, check=True, timeout=60)
        src.write_text(RAW_ALIAS)
        for target, runner in targets:
            subprocess.run([compiler, 'build', src, '--human', '--no-cache', '--release', '--strip',
                            *target, '-o', exe], check=True, timeout=60)
            subprocess.run([*runner, exe], check=True, timeout=10)
    print('Indexed string comparisons, concatenation, mutation and bounds checks passed')


if __name__ == '__main__':
    main()
