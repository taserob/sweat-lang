"""Check the std.math dot products against independent references with mixed offsets."""
import argparse
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import tempfile

SOURCE = """module dot_test
@forbid(unsafe)
use std.io (println)
use std.math (dot_f32, dot_f64, is_nan)
use std.rt (to_f32, f32_bits, to_f64, f64_bits, f64_from_bits)
fn compound(x: F32) -> F32 {
  var v = x
  v += 0.25f32
  v *= 4.0f32
  v -= 3.0f32
  v /= 2.0f32
  v
}
// Keep the accumulator live across iterations to exercise register promotion.
fn squares(ref xs: List[F32], n: USize) -> F32 {
  var sum = 0.0f32
  for i in 0usize..n { sum += xs[i] * xs[i] }
  sum
}
fn main() io {
  var input: List[F32] = List.empty()
  for i in 1..11 { input.push(to_f32(i)) }
  assert squares(input, input.len()) == 385.0f32
  assert compound(1.5f32) == 2.0f32
  assert compound(-0.5f32) == -2.0f32
  var a: List[F32] = List.empty()
  var b: List[F32] = List.empty()
  assert dot_f32(a, 0usize, b, 0usize, 0usize) == 0.0f32
  var x: List[F64] = List.empty()
  var y: List[F64] = List.empty()
  assert dot_f64(x, 0usize, y, 0usize, 0usize) == 0.0
  for i in 0..1050 {
    x.push(to_f64((i * 59) % 131 - 65) / 17.0)
    y.push(to_f64((i * 11) % 47 - 23) / 23.0)
    a.push(to_f32((i * 59) % 131 - 65) / 17.0f32)
    b.push(to_f32((i * 11) % 47 - 23) / 23.0f32)
  }
  for width in 0usize..85usize {
    let n = if width < 81usize { width } else if width == 81usize { 128usize }
      else if width == 82usize { 384usize } else if width == 83usize { 1024usize } else { 1025usize }
    for off in 0usize..4usize {
      let bits = f32_bits(dot_f32(a, off, b, 3usize - off, n))
      let same = f32_bits(dot_f32(a, off, a, 0usize, n))
      let wide = f64_bits(dot_f64(x, off, y, 3usize - off, n))
      let alias = f64_bits(dot_f64(x, off, x, 0usize, n))
      println("{bits} {same} {wide} {alias}")
    }
  }
  assert dot_f64(x, x.len(), y, y.len(), 0usize) == 0.0
  let ones = List.filled(4usize, 1.0)
  let cancel = List.from([1.0e30, 1.0, -1.0e30, 1.0])
  assert dot_f64(cancel, 0usize, ones, 0usize, 4usize) == 2.0
  let tail = List.from([1.0e30, -1.0e30, 1.0])
  assert dot_f64(tail, 0usize, ones, 0usize, 3usize) == 1.0
  let special = List.from([-0.0, -0.0, f64_from_bits(0x7ff8000000000001u64)])
  assert f64_bits(dot_f64(special, 0usize, ones, 0usize, 2usize)) == 0u64
  assert is_nan(dot_f64(special, 1usize, ones, 0usize, 2usize))
  assert is_nan(dot_f64(special, 0usize, ones, 0usize, 3usize))
  assert dot_f32(a, a.len(), b, b.len(), 0usize) == 0.0f32
  assert dot_f32(a, 1042usize, b, 1042usize, 8usize) == dot_f32(b, 1042usize, a, 1042usize, 8usize)
  assert dot_f32(a, 986usize, b, 986usize, 64usize) == dot_f32(b, 986usize, a, 986usize, 64usize)
}
@should_panic
test "f64 invalid empty range" {
  let a: List[F64] = List.empty()
  let _ = dot_f64(a, 0usize, a, 1usize, 0usize)
}
@should_panic
test "f64 pair exceeds second slice" {
  let a = List.filled(2usize, 1.0)
  let _ = dot_f64(a, 0usize, a, 1usize, 2usize)
}
@should_panic
test "f64 tail exceeds first slice" {
  let a = List.filled(3usize, 1.0)
  let _ = dot_f64(a, 1usize, a, 0usize, 3usize)
}
@should_panic
test "f64 offset cannot wrap" {
  let a = List.filled(2usize, 1.0)
  let _ = dot_f64(a, 0xffffffffffffffffusize, a, 0usize, 2usize)
}
@should_panic
test "f64 slice end cannot wrap" {
  let a = List.filled(2usize, 1.0)
  let _ = dot_f64(a, 1usize, a, 0usize, 0xffffffffffffffffusize)
}
@should_panic
test "invalid offset" {
  let a: List[F32] = List.empty()
  let _ = dot_f32(a, 1usize, a, 0usize, 0usize)
}
@should_panic
test "invalid width" {
  var a: List[F32] = List.empty()
  a.push(1.0f32)
  let _ = dot_f32(a, 0usize, a, 1usize, 1usize)
}
@should_panic
test "vector width exceeds second slice" {
  var a: List[F32] = List.empty()
  for i in 0..32 { a.push(to_f32(i)) }
  let _ = dot_f32(a, 0usize, a, 1usize, 32usize)
}
@should_panic
test "vector offset cannot wrap" {
  var a: List[F32] = List.empty()
  for i in 0..32 { a.push(to_f32(i)) }
  let _ = dot_f32(a, 0xffffffffffffffffusize, a, 0usize, 32usize)
}
@should_panic
test "slice end cannot wrap" {
  var a: List[F32] = List.empty()
  a.push(1.0f32)
  let _ = dot_f32(a, 1usize, a, 1usize, 0xffffffffffffffffusize)
}
"""

WASI = """
const {WASI} = require('node:wasi');
const mod = new WebAssembly.Module(require('node:fs').readFileSync(process.argv[1]));
const wasi = new WASI({version: 'preview1', returnOnExit: true});
process.exitCode = wasi.start(new WebAssembly.Instance(mod, wasi.getImportObject()));
"""


def f32(x):
    return struct.unpack('<f', struct.pack('<f', x))[0]


def reference(a, b, width):
    lanes = [0.] * 8
    n = width - width % 8
    for i in range(n):
        lanes[i % 8] = f32(lanes[i % 8] + f32(a[i] * b[i]))
    for stride in (4, 2, 1):
        lanes = [f32(lanes[i] + lanes[i + stride]) for i in range(stride)]
    dot = lanes[0]
    for i in range(n, width):
        dot = f32(dot + f32(a[i] * b[i]))
    return struct.unpack('<I', struct.pack('<f', dot))[0]


def reference64(a, b, width):
    even = odd = 0.
    for i in range(0, width - 1, 2):
        even += a[i] * b[i]
        odd += a[i + 1] * b[i + 1]
    dot = even + odd
    if width % 2:
        dot += a[width - 1] * b[width - 1]
    return struct.unpack('<Q', struct.pack('<d', dot))[0]


def expected_lines():
    a = [f32((i * 59 % 131 - 65) / 17) for i in range(1050)]
    b = [f32((i * 11 % 47 - 23) / 23) for i in range(1050)]
    x = [(i * 59 % 131 - 65) / 17 for i in range(1050)]
    y = [(i * 11 % 47 - 23) / 23 for i in range(1050)]
    return [f'{reference(a[o:], b[3-o:], n)} {reference(a[o:], a, n)} '
            f'{reference64(x[o:], y[3-o:], n)} {reference64(x[o:], x, n)}'
            for n in (*range(81), 128, 384, 1024, 1025) for o in range(4)]


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--compiler', default='build/sweat-stage2')
    args = p.parse_args()
    expected = expected_lines()
    qemu = shutil.which('qemu-aarch64') or shutil.which('qemu-aarch64-static')
    qemu_x86 = shutil.which('qemu-x86_64') or shutil.which('qemu-x86_64-static')
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / 'dot.swt'
        src.write_text(SOURCE)
        subprocess.run([args.compiler, 'test', src, '--release', '--human'], check=True)
        for name, flags, runner in [
            ('debug', ['--no-opt'], []),
            ('release', ['--release'], []),
            ('fast-math', ['--release', '--fast-math'], []),
            ('scalar', ['--release', '--no-simd'], []),
            ('aarch64', ['--release', '--target', 'aarch64-linux'], [qemu]),
            ('wasm', ['--release', '--target', 'wasm32'], [shutil.which('node'), '--no-warnings', '-e', WASI]),
        ]:
            exe = Path(td) / name
            subprocess.run([args.compiler, 'build', src, *flags, '--no-cache', '--human', '-o', exe], check=True)
            if name in ('release', 'scalar') and platform.machine() == 'x86_64' and shutil.which('objdump'):
                code = subprocess.check_output(['objdump', '-d', exe], text=True).split()
                for op in ('mulps', 'addps', 'vmulps', 'vaddps', 'mulpd', 'addpd'):
                    assert (op in code) == (name == 'release'), (name, op)
            if name == 'release' and platform.machine() == 'x86_64' and qemu_x86:
                sse = subprocess.check_output([qemu_x86, '-cpu', 'Nehalem', exe], text=True, timeout=30)
                assert sse.splitlines() == expected, 'SSE2 fallback differs from the reference'
                print('SSE2 fallback passed', 4 * len(expected), 'dot products')
            if runner and not runner[0]:
                print(name, 'compiled, runner unavailable')
                continue
            got = subprocess.check_output([*runner, exe], text=True, timeout=30).splitlines()
            assert len(got) == len(expected), (name, len(got))
            for i, (actual, want) in enumerate(zip(got, expected)):
                assert actual == want, (name, i, actual, want)
            print(name, 'passed', 4 * len(got), 'dot products')


if __name__ == '__main__':
    main()
