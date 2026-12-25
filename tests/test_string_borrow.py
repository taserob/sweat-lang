"""Check String.byte_at code generation and string lifetimes at call boundaries."""

import argparse
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile

from test_backends import run_wasm_wasi

ROOT = Path(__file__).resolve().parents[1]
SOURCE = r'''module string_borrow
use std.env (args)
use std.io (println)
use std.rt (hash_val, heap_live_count, load_u8, str_len, str_ptr, to_int)

fn suffix(s: String) -> String { s + "!" }

const SAMPLE: String = "a\0π"

@inline(never)
fn second(ref text: String) -> U8 {
  unsafe { load_u8(str_ptr(text), 1usize) }
}

@inline(never)
fn static_text() -> Int {
  let c = unsafe { load_u8(str_ptr(SAMPLE), 2usize) }
  to_int(second("xy")) + to_int(second(SAMPLE)) + to_int(str_len(SAMPLE)) + to_int(c)
}

@inline(never)
fn replace(inout text: String, before: U64) -> U64 {
  text = "changed"
  before
}

@inline(never)
fn check_temporary(ptr: RawPtr, before: U64) unsafe {
  // A successful read alone can happen to see the old contents after a drop.
  assert heap_live_count() > before
  assert load_u8(ptr, 3usize) == 33u8
}

fn append(inout s: String) {
  s = suffix(s)
  assert s.byte_at(s.len() - 1usize) == 33u8
}

@inline(never)
fn borrowed_hash(ref s: String) -> U64 { hash_val(s) }

struct Name { text: String }

impl Name {
  fn len(ref self) -> USize { self.text.len() + 7usize }
}

@inline(never)
fn field_len(ref rows: List[Name], i: USize) -> USize {
  rows[i].text.len()
}

fn check_hashes() {
  let x = suffix("π\0")
  let target = borrowed_hash(x)
  let item = Name(text: x)
  let rows = List.from([item])
  assert field_len(rows, 0usize) == 4usize
  assert rows[0usize].len() == 11usize
  assert str_len(rows[0usize].text) == 4usize
  assert hash_val(item.text) == target
  assert hash_val(rows[0usize].text) == target
  var i = 0usize
  assert hash_val(rows[advance(inout i)].text) == target && i == 1usize
  i = 0usize
  assert rows[advance(inout i)].text.len() == 4usize && i == 1usize
  i = 0usize
  assert str_len(rows[advance(inout i)].text) == 4usize && i == 1usize
  let before = heap_live_count()
  for _ in 0..20 { assert hash_val(suffix("π\0")) == target }
  assert heap_live_count() == before
}

@inline(never)
fn longest(ref texts: List[String]) -> String {
  var best = ""
  for text in texts {
    if text.len() > best.len() { best = text }
  }
  best
}

fn lifetimes() {
  assert static_text() == 332 && str_len("") == 0usize
  // Another argument can replace the original owner before the call.
  let baseline = heap_live_count()
  var changing = suffix("abc")
  unsafe { check_temporary(str_ptr(changing), replace(inout changing, baseline)) }
  assert changing == "changed" && heap_live_count() == baseline

  let held = longest(List.from([suffix("aa"), "", suffix("ccc"), suffix("b")]))
  assert held == "ccc!"

  check_hashes()
  var s = suffix("X")
  append(inout s)
  assert suffix(s).byte_at(3usize) == 33u8
  assert str_len(suffix(s)) == 4usize
  assert suffix(s).len() == 4usize
  // The pointer to an owned temporary must survive the enclosing load.
  let before = heap_live_count()
  for _ in 0..33 {
    unsafe { check_temporary(str_ptr(suffix(s)), before) }
    assert heap_live_count() == before
  }
  let f = fn() -> U8 { s.byte_at(1usize) }
  assert f() == 33u8
  assert "á".byte_at(0usize) == 195u8 && "á".byte_at(1usize) == 161u8
}

fn advance(inout index: USize) -> USize {
  let i = index
  index += 1usize
  i
}

@inline(never)
fn scan(ref s: String) -> Int {
  var result = 0
  for i in 0usize..str_len(s) { result += to_int(s.byte_at(i)) }
  result
}

@inline(never)
fn scan_for(ref s: String) -> Int {
  var result = 0
  for i in 1usize..s.len() {
    let c = s.byte_at(i)
    result += to_int(c)
  }
  result
}

@inline(never)
fn scan_while(ref s: String) -> Int {
  var result = 0
  var i = 0usize
  while i < s.len() {
    result += to_int(s.byte_at(i))
    i += 1usize
  }
  result
}

@inline(never)
fn scan_range(ref s: String, start: USize, seed: Int) -> Int {
  var result = seed
  var i = start
  while i < s.len() {
    let c = s.byte_at(i)
    result += to_int(c)
    i += 1usize
  }
  let end = if start < s.len() { s.len() } else { start }
  assert i == end
  result
}

@inline(never)
fn scan_into(ref s: String, inout result: Int) {
  for i in 0usize..s.len() { result += to_int(s.byte_at(i)) }
}

@inline(never)
fn decoy(ref s: String, value: U8) -> Int {
  var result = 0
  for i in 0usize..s.len() {
    let _unused = s.byte_at(i)
    result += to_int(value)
  }
  result
}

fn checked(ref s: String, ref other: String, mode: String) -> Int {
  var result = 0
  if mode == "inclusive" {
    for i in 0usize..=s.len() { result += to_int(s.byte_at(i)) }
  } else if mode == "different" {
    for i in 0usize..s.len() { result += to_int(other.byte_at(i)) }
  } else if mode == "offset" {
    for i in 0usize..s.len() { result += to_int(s.byte_at(i + 1usize)) }
  } else if mode == "changed" {
    var t = s
    for i in 0usize..t.len() {
      t = ""
      result += to_int(t.byte_at(i))
    }
  } else if mode == "changed-index" {
    var i = 0usize
    while i < s.len() {
      if i == 0usize { i += 1usize }
      result += to_int(s.byte_at(i))
      i += 1usize
    }
  } else if mode == "after-loop" {
    var i = 0usize
    while i < s.len() {
      result += to_int(s.byte_at(i))
      i += 1usize
    }
    result += to_int(s.byte_at(i))
  } else if mode == "overflow-last" {
    // The test string contains only 'x' (120). The last add must trap,
    // whether inside a full group or in the remaining scalar bytes.
    return scan_range(s, 0usize, Int.max - (to_int(s.len()) - 1) * 120)
  } else if mode == "overflow" {
    result = 9223372036854775807
    for i in 0usize..s.len() { result += to_int(s.byte_at(i)) }
  } else {
    result += to_int(s.byte_at(s.len()))
  }
  result
}

test "string lifetimes" {
  lifetimes()
  assert scan(suffix("ab")) == 228
  assert scan_for(suffix("ab")) == 131
  assert scan_while(suffix("ab")) == 228
}

@cfg(not(target_arch = "wasm32"))
fn scan_args() io {
  let inputs = args()
  let text = inputs[1usize]
  if inputs.len() > 2usize {
    let result = checked(text, "", inputs[2usize])
    println("{result}")
  }
  var index = 0usize
  if !text.is_empty() {
    assert text.byte_at(advance(inout index)) == text.byte_at(0usize)
    assert index == 1usize
  }
  var position = 0usize
  var sum = 0
  for i in 0usize..text.len() {
    assert position == i
    sum += to_int(text.byte_at(advance(inout position)))
  }
  assert position == text.len() && scan(text) == sum && scan_while(text) == sum
  var tail = sum
  if !text.is_empty() { tail -= to_int(text.byte_at(0usize)) }
  assert scan_for(text) == tail
  assert scan_range(text, 0usize, Int.max - sum) == Int.max
  assert scan_range(text, 1usize, -1234) == tail - 1234
  assert scan_range(text, USize.max, 99) == 99
  var total = -1
  scan_into(text, inout total)
  assert total == sum - 1
  assert decoy(text, 5u8) == to_int(text.len()) * 5
  println("{sum}")
}

@cfg(target_arch = "wasm32")
fn scan_args() io {
  assert scan(suffix("ab")) == 228
}

fn main() io {
  lifetimes()
  scan_args()
  assert heap_live_count() == 0
}
'''


def check_assembly(exe, arm, simd):
    tool = shutil.which('llvm-objdump') or shutil.which('aarch64-linux-gnu-objdump' if arm else 'objdump')
    if not tool:
        print('Skipping assembly check, no matching disassembler available')
        return
    asm = subprocess.check_output([tool, '-d', '--no-show-raw-insn', exe],
                                  text=True, timeout=20)
    if not arm:
        match = re.search(r'(?ms)^\w+ <_SW\w+\dbyte_at_\w+>:\n(.*?)(?=^\w+ <|\Z)', asm)
        assert match, 'String.byte_at symbol missing'
        body = match.group(1)
        calls = re.findall(r'\bcallq?\s+([^\n]+)', body)
        assert len(calls) <= 1 and all('panic' in call for call in calls), body
        assert not re.search(r'\block\b', body), body

    digest = re.search(r'(?ms)^\w+ <_SW\w+13borrowed_hash_\w+>:\n(.*?)(?=^\w+ <|\Z)', asm)
    assert digest, 'borrowed_hash symbol missing'
    # Only the hash helper needs a call. No temporary retain or release.
    assert len(re.findall(r'\b(?:bl|callq?)\s+', digest.group(1))) == 1, digest.group(1)

    for name in ('second', 'static_text'):
        match = re.search(rf'(?ms)^\w+ <_SW\w+{len(name)}{name}_\w+>:\n(.*?)(?=^\w+ <|\Z)', asm)
        assert match, f'{name} symbol missing'
        assert not re.search(r'<_SW_rc_(?:inc|dec)>', match.group(1)), match.group(1)

    # String slots hold the payload pointer in the first word.
    # Retain and release it directly without a wrapper per element.
    loop = re.search(r'(?ms)^\w+ <_SW\w+7longest_\w+>:\n(.*?)(?=^\w+ <|\Z)', asm)
    assert loop, 'longest symbol missing'
    assert '<_SW_rc_inc>' in loop.group(1) and '<_SW_rc_dec>' in loop.group(1), loop.group(1)
    instruction = r'\buaddlv\s+' if arm else r'\bpsadbw\s+'
    for name in ('scan', 'scan_for', 'scan_while', 'scan_range', 'scan_into', 'decoy'):
        scan = re.search(rf'(?ms)^\w+ <_SW\w+{len(name)}{name}_\w+>:\n(.*?)(?=^\w+ <|\Z)', asm)
        assert scan, f'{name} symbol missing'
        body = scan.group(1)
        expected = simd and name not in ('scan_into', 'decoy')
        assert bool(re.search(instruction, body)) == expected, body
        if name in ('scan_range', 'scan_into', 'decoy'):
            continue
        # One loop comparison covers the byte load (rotated bottom-tested AArch64
        # loops repeat that exact same comparison at the entry guard and backedge).
        # Arithmetic overflow can still call panic. No per-iteration byte_at or retain/release.
        load = r'\bldu?rb\s+' if arm else r'\bmovzb[qwl]?\s+\([^)]*,[^)]*\)'
        assert re.search(load, body), body
        cmps = re.findall(r'\bcmpq?\s+([^\n]+)', body)
        assert len(cmps) == 1 or (arm and len(cmps) == 2 and cmps[0] == cmps[1]), body
        calls = re.findall(r'\b(?:bl|callq?)\s+([^\n]+)', body)
        assert all('panic' in call for call in calls), body


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, default=ROOT / 'build/sweat-stage2')
    compiler = parser.parse_args().compiler.resolve()
    x86 = platform.machine() == 'x86_64'
    with tempfile.TemporaryDirectory(prefix='sweat-string-borrow-') as tmp:
        src = Path(tmp) / 'main.swt'
        src.write_text(SOURCE)
        exe = Path(tmp) / 'scan'
        builds = [('--no-opt', [], []), ('--release', [], [])]
        qemu = shutil.which('qemu-aarch64-static') or shutil.which('qemu-aarch64')
        if x86 and qemu:
            builds.append(('--release', ['--target', 'aarch64-linux'], [qemu]))
        builds += [(mode, [*target, '--no-simd'], runner)
                   for mode, target, runner in builds if mode == '--release']
        for mode, target, runner in builds:
            subprocess.run([compiler, 'build', src, '--human', '--no-cache', mode, *target,
                            '--features', 'leak-check', '-g', '-o', exe], check=True, timeout=60)
            samples = ['', 'a', 'naïve 🦀' * 512]
            samples += ['z' * n for n in (15, 16, 17, 31, 32, 33, 63, 64, 65)]
            for text in samples:
                output = subprocess.check_output([*runner, exe, text], text=True, timeout=10)
                assert int(output) == sum(text.encode()), (mode, output)
            cases = [('', 'past-end'), ('abc', 'past-end'), ('', 'inclusive')]
            cases += [('x', case) for case in ('inclusive', 'different', 'offset', 'changed',
                                              'changed-index', 'after-loop', 'overflow')]
            cases += [('x' * 32, case) for case in ('different', 'offset', 'changed', 'overflow')]
            cases += [('x' * n, 'overflow-last') for n in (16, 32, 33)]
            for text, case in cases:
                proc = subprocess.run([*runner, exe, text, case], capture_output=True,
                                      text=True, timeout=10)
                expected = 'overflow' if case.startswith('overflow') else 'String.byte_at out of bounds'
                assert proc.returncode == 101 and expected in proc.stderr, proc
            if mode == '--release':
                check_assembly(exe, arm=not x86 or bool(runner), simd='--no-simd' not in target)
        for mode in ('--no-opt', '--release'):
            subprocess.run([compiler, 'build', src, '--human', '--no-cache', mode, '--target',
                            'wasm32', '--features', 'leak-check', '-o', exe], check=True, timeout=60)
            result = run_wasm_wasi(str(exe))
            assert result.returncode == 0, (mode, result.stderr)
        if x86:
            for flag in ('--sanitize', '--race', '--coverage'):
                subprocess.run([compiler, 'test', src, '--no-cache', '--human', flag],
                               cwd=tmp, check=True, timeout=60)
    print('String byte reads, bounds, temporary lifetimes and leak checks passed')


if __name__ == '__main__':
    main()
