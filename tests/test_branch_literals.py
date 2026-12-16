"""Inferred numeric branches must retain signed arithmetic and check narrow ranges."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from test_backends import QEMU, run_wasm_wasi

VALID = """
use std.io (println)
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
fn main() io {
  assert choose(0) == Int.min && choose(1) == 65541
  assert narrow(0) == 255u8
  let y = if choose(0) > 0 { 7.5f32 } else { -1.25 + 0.5 }
  assert y == -0.75f32
  let q = match choose(1) {
    0 { 0 }
    _ { -70000 - 32 }
  }
  assert q == -70032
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
        src.write_text(VALID)
        for target in ('x86_64', 'aarch64', 'wasm32'):
            for mode in ('--no-opt', '--release'):
                subprocess.run([args.compiler, 'build', src, '--no-cache', '--human', '--target', target,
                                mode, '-o', exe], check=True, timeout=30)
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
        print('Inferred branches passed numeric width, literal range and overflow checks')


if __name__ == '__main__':
    main()
