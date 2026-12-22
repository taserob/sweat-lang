"""Check numeric branches, short-circuit evaluation and unreachable calls."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from test_backends import QEMU, run_wasm_wasi

VALID = """
use std.io (println)
const ENABLE: Bool = false
const LIMIT: U64 = 0xffffffffffffffffu64

@inline(never)
fn dead() -> Bool {
  panic("DEAD_GUARD_SENTINEL")
}

@inline(never)
fn counted(inout n: Int) -> Bool {
  n += 1
  n < 3
}

fn guards() {
  let a = !ENABLE || dead()
  let b = unlikely(ENABLE) && dead()
  assert a && !b
  if 1 > 3 || ENABLE || 4u64 * 5u64 >= 21u64 { let _ = dead() }
  while LIMIT < 123u64 { let _ = dead() }
  while !true { let _ = dead() }
  var n = 0
  // Both left operands must run, regardless of the constant on the right.
  if counted(inout n) && false { panic("false") }
  assert counted(inout n) || true
  assert !counted(inout n) && n == 3
  assert Int.min < Int.max && LIMIT > 0u64
}

fn choose(i: Int) -> Int {
  let x = if i == 0 { -9223372036854775807 - 1 } else { 65536 + 5 }
  x
}
fn narrow(i: Int) -> U8 {
  let x = match i {
    0 { if i == 0 { 100 + 155 } else { 66 } }
    _ { 1u8 }
  }
  x
}
// Both strict and inclusive upper limits. Corrections must rejoin the
// exact next statement even when both coordinates cross on the same step.
fn reflect(start: Int, seed: Int) -> Int {
  var x = start
  var y = start
  var dx = (seed & 3) - 1
  var dy = (seed & 3) - 1
  for _ in 0..71 {
    x += dx
    y += dy
    if x < 0 {
      x = -x
      dx = -dx
    } else if x > 50 {
      x = 100 - x
      dx = -dx
    }
    if y < 0 {
      y = -y
      dy = -dy
    } else if y >= 51 {
      y = 100 - y
      dy = -dy
    }
  }
  assert x == y && dx == dy
  x
}
fn main() io {
  guards()
  for x in 0..51 {
    for seed in 0..4 {
      let phase = (x + 71 * (seed - 1) + 100) % 100
      let expected = if phase <= 50 { phase } else { 100 - phase }
      assert reflect(x, seed) == expected
    }
  }
  var dense = 7
  for _ in 0..19 {
    dense += 1024
    if dense < 0 { dense = -dense } else if dense > 512 { dense = 1024 - dense }
  }
  assert dense == -7
  assert choose(0) == Int.min && choose(1) == 65541
  assert narrow(0) == 255u8
  let y = if choose(0) > 0 { 7.5f32 } else { -1.25 + 0.5 }
  assert y == -0.75f32
  let q = match choose(1) {
    0 { 0 }
    _ { -70000 - 32 }
  }
  assert q == -70032
  for i in 0..128 {
    let v = i - 32
    var closed = 0
    var open = 0
    if v < 0 { closed = -1 } else if v > 42 { closed = 1 }
    if v < 0 { open = -1 } else if v >= 42 { open = 1 }
    assert (closed == -1) == (i < 32) && (closed == 1) == (i > 74)
    assert (open == -1) == (i < 32) && (open == 1) == (i >= 74)
  }
  println("ok")
}
"""

INVALID = [
    'if b { 300 } else { 1u8 }',
    'if b { 0i8 } else { if b { -129 } else { 10 } }',
    'match b { true { 256 } false { 1u8 } }',
    'match b { true { -1 } false { 0u8 } }',
    'if b { unsafe { 127 + 130 } } else { 1i8 }',
]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', default='build/sweat-stage2')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        src = Path(temp) / 'branches.swt'
        exe = Path(temp) / 'run'
        for expr in INVALID:
            src.write_text('fn f(b: Bool) { let _ = ' + expr + ' }\nfn main() { f(true) }\n')
            check = subprocess.run([args.compiler, 'check', src, '--human'], capture_output=True, text=True)
            assert check.returncode and 'integer literal out of range' in check.stderr, (expr, check.stderr)
        src.write_text('fn main() { let _ = false && 42 }')
        check = subprocess.run([args.compiler, 'build', src, '--release', '--human'],
                               capture_output=True, text=True)
        assert check.returncode and 'E0601' in check.stderr, check.stderr
        src.write_text(VALID)
        for target in ('x86_64', 'aarch64', 'wasm32'):
            modes = [('--no-opt',), ('--release',)]
            if target == 'x86_64':
                modes.append(('--release', '--strip'))  # Signed range folding skips debug builds.
            for mode in modes:
                subprocess.run([args.compiler, 'build', src, '--no-cache', '--human', '--target', target,
                                *mode, '-o', exe], check=True, timeout=30)
                if '--release' in mode:
                    assert b'DEAD_GUARD_SENTINEL' not in exe.read_bytes(), (target, mode)
                if target == 'wasm32':
                    result = run_wasm_wasi(str(exe))
                else:
                    prefix = [QEMU] if target == 'aarch64' else []
                    result = subprocess.run([*prefix, exe], capture_output=True, text=True, timeout=10)
                assert not result.returncode and result.stdout.strip() == 'ok', (target, mode, result)
        src.write_text('fn f(b: Bool) -> U8 { let v = if b { 255 + 1 } else { 1u8 }\n v }\n'
                       'fn main() { let _ = f(true) }\n')
        for mode in ('--no-opt', '--release'):
            subprocess.run([args.compiler, 'build', src, '--no-cache', '--human', mode, '-o', exe],
                           check=True, timeout=30)
            result = subprocess.run([exe], capture_output=True, text=True, timeout=10)
            assert result.returncode and 'overflow' in result.stderr, result
        # The exceptional arms can move behind the back edge. Retain the
        # first failing operation and its source line in the stripped build.
        for start, speed, line in [('Int.min + 1', '1', 7), ('99', 'Int.min', 11)]:
            src.write_text(f'''fn adjust(start: Int, speed: Int) -> Int {{
  var x = start
  var v = speed
  for _ in 0..9 {{
    x -= 1
    if x < 0 {{
      x = -x
      v = -v
    }} else if x >= 51 {{
      x = 100 - x
      v = -v
    }}
  }}
  x + v
}}
fn main() {{ let _ = adjust({start}, {speed}) }}
''')
            subprocess.run([args.compiler, 'build', src, '--no-cache', '--human', '--release',
                            '--strip', '--verify-codegen', '-o', exe], check=True, timeout=30)
            result = subprocess.run([exe], capture_output=True, text=True, timeout=10)
            assert result.returncode == 101 and 'integer overflow' in result.stderr, result
            assert f'branches.swt:{line} in adjust' in result.stderr, result.stderr
        print('Inferred branches passed numeric width, literal range and overflow checks')


if __name__ == '__main__':
    main()
