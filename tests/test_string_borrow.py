"""Check String.byte_at code generation and string lifetimes at call boundaries."""

import argparse
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = r'''module string_borrow
use std.env (args)
use std.io (println)
use std.rt (heap_live_count, load_u8, str_len, str_ptr, to_int)

fn suffix(s: String) -> String { s + "!" }

fn append(inout s: String) {
  s = suffix(s)
  assert s.byte_at(s.len() - 1usize) == 33u8
}

fn lifetimes() {
  var s = suffix("X")
  append(inout s)
  assert suffix(s).byte_at(3usize) == 33u8
  assert str_len(suffix(s)) == 4usize
  // The pointer to an owned temporary must survive the enclosing load.
  unsafe { assert load_u8(str_ptr(suffix(s)), 3usize) == 33u8 }
  let f = fn() -> U8 { s.byte_at(1usize) }
  assert f() == 33u8
  assert "á".byte_at(0usize) == 195u8 && "á".byte_at(1usize) == 161u8
}

fn scan(ref s: String) -> Int {
  var result = 0
  for i in 0usize..s.len() { result += to_int(s.byte_at(i)) }
  result
}

test "string lifetimes" {
  lifetimes()
  assert scan(suffix("ab")) == 228
}

fn run() io {
  lifetimes()
  let inputs = args()
  let text = inputs[1usize]
  if inputs.len() > 2usize { println("{text.byte_at(text.len())}") }
  println("{scan(text)}")
}

fn main() io {
  run()
  assert heap_live_count() == 0
}
'''


def check_assembly(exe):
    tool = shutil.which('llvm-objdump') or shutil.which('objdump')
    if not tool:
        print('Skipping x86-64 assembly check, no disassembler available')
        return
    asm = subprocess.check_output([tool, '-d', '--no-show-raw-insn', exe],
                                  text=True, timeout=20)
    match = re.search(r'(?ms)^\w+ <_SW\w+\dbyte_at_\w+>:\n(.*?)(?=^\w+ <|\Z)', asm)
    assert match, 'String.byte_at symbol missing'
    body = match.group(1)
    # The bounds panic is the only call allowed. Ownership helpers can lack
    # symbols, so avoid relying on their names, addresses or instruction bytes.
    calls = re.findall(r'\bcallq?\s+([^\n]+)', body)
    assert len(calls) <= 1 and all('panic' in call for call in calls), body
    assert not re.search(r'\block\b', body), body


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, default=ROOT / 'build/sweat-stage2')
    compiler = parser.parse_args().compiler.resolve()
    x86 = platform.machine() == 'x86_64'
    with tempfile.TemporaryDirectory(prefix='sweat-string-borrow-') as tmp:
        src = Path(tmp) / 'main.swt'
        src.write_text(SOURCE)
        exe = Path(tmp) / 'scan'
        for mode in ('--no-opt', '--release'):
            subprocess.run([compiler, 'build', src, '--human', '--no-cache', mode,
                            '--features', 'leak-check', '-g', '-o', exe], check=True, timeout=60)
            for text in ('', 'a', 'naïve 🦀' * 512):
                output = subprocess.check_output([exe, text], text=True, timeout=10)
                assert int(output) == sum(text.encode()), (mode, output)
            for text in ('', 'abc'):
                proc = subprocess.run([exe, text, 'past-end'], capture_output=True,
                                      text=True, timeout=10)
                assert proc.returncode == 101 and 'String.byte_at out of bounds' in proc.stderr, proc
            if x86 and mode == '--release':
                check_assembly(exe)
        if x86:
            for flag in ('--sanitize', '--race', '--coverage'):
                subprocess.run([compiler, 'test', src, '--no-cache', '--human', flag],
                               cwd=tmp, check=True, timeout=60)
    print('String byte reads, bounds, temporary lifetimes and leak checks passed')


if __name__ == '__main__':
    main()
