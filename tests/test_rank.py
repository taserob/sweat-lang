"""Check selection against independent sorted results, including shared inputs."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from test_backends import QEMU, run_wasm_wasi

SOURCE = r'''@forbid(unsafe)
module selection
use std.collections (nth_int, select_nth_unstable, sort_ints)
use std.rt (heap_alloc_count, heap_live_count, to_int, to_usize)
use std.io (println)

fn check(ref xs: List[Int], rank: USize) io {
  let before = heap_alloc_count()
  let expected = nth_int(xs, rank) else panic("missing rank")
  assert before == heap_alloc_count()
  var work = xs
  let actual = select_nth_unstable(inout work, rank) else panic("missing pivot")
  assert expected == actual && work[rank] == expected
  for i in 0usize..rank { assert work[i] <= actual }
  for i in (rank + 1usize)..work.len() { assert work[i] >= actual }
  var sorted = xs
  sort_ints(inout sorted)
  sort_ints(inout work)
  for i in 0usize..xs.len() { assert sorted[i] == work[i] }
  println(String.from_int(actual))
}

fn cases() io {
  var words: List[String] = List.empty()
  for i in 0..91 { words.push(String.from_int(i * 37 % 47)) }
  let original = words
  let mid = select_nth_unstable(inout words, 45usize) else panic("string")
  assert words[45usize] == mid
  for i in 0usize..91usize {
    assert original[i] == String.from_int(to_int(i) * 37 % 47)
    if i < 45usize { assert !(mid < words[i]) }
    if i > 45usize { assert !(words[i] < mid) }
  }
  println(mid)
  var seed = 37
  for n in [0, 1, 2, 15, 16, 17, 33, 128, 129, 255, 256, 257, 1025] {
    for shape in 0..9 {
      var xs: List[Int] = List.empty()
      for i in 0..n {
        seed = seed * 48271 % 2147483647
        let x = match shape {
          0 { i }
          1 { -i }
          2 { 0 }
          3 { seed % 256 - 128 }
          4 { seed - 1073741824 }
          5 { (seed << 33) ^ i }
          6 { if i == 0 { 0 } else { (seed << 33) ^ i } }
          7 { if i % 3 == 0 { -9223372036854775807 - 1 } else { 9223372036854775807 } }
          _ { (seed % 5) - 9223372036854775807 }
        }
        xs.push(x)
      }
      let snapshot = xs
      let before = heap_alloc_count()
      assert nth_int(xs, xs.len()).is_none()
      let invalid = xs.len() + 1usize
      assert select_nth_unstable(inout xs, invalid).is_none()
      assert heap_alloc_count() == before
      for i in 0..n {
        if n <= 33 || i == 0 || i == n / 2 || i == n - 1 {
          check(xs, to_usize(i))
        }
      }
      for j in 0usize..xs.len() {
        assert xs[j] == snapshot[j]
        println(String.from_int(xs[j]))
      }
    }
  }
}
fn main() io {
  cases()
  assert heap_live_count() == 0
}
'''


def reference():
    expected = [sorted(str(i*37 % 47) for i in range(91))[45]]
    seed = 37
    queries = 1
    for n in [0, 1, 2, 15, 16, 17, 33, 128, 129, 255, 256, 257, 1025]:
        for shape in range(9):
            xs = []
            for i in range(n):
                seed = seed * 48271 % 2147483647
                wide = ((seed << 33) ^ i) % (1 << 64)
                if wide >= 1 << 63:
                    wide -= 1 << 64
                xs.append((i, -i, 0, seed % 256 - 128, seed - 1073741824, wide,
                           0 if i == 0 else wide, -(1 << 63) if i % 3 == 0 else (1 << 63)-1,
                           seed % 5 - ((1 << 63)-1))[shape])
            ordered = sorted(xs)
            answers = ordered if n <= 33 else [ordered[0], ordered[n//2], ordered[-1]]
            queries += len(answers)
            expected.extend(map(str, answers + xs))
    return queries, expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', default='build/sweat-stage2')
    args = parser.parse_args()
    queries, expected = reference()
    with tempfile.TemporaryDirectory() as temp:
        src = Path(temp) / 'selection.swt'
        src.write_text(SOURCE)
        exe = Path(temp) / 'rank'
        for target, flags in [('x86_64', ['--no-opt']), ('x86_64', ['--release']),
                              ('x86_64', ['--release', '--no-simd']),
                              ('aarch64', ['--release']), ('wasm32', ['--release'])]:
            subprocess.run([args.compiler, 'build', src, '--target', target, *flags, '--human',
                            '--no-cache', '-o', exe], check=True, timeout=60)
            if target == 'wasm32':
                result = run_wasm_wasi(str(exe))
            else:
                prefix = [QEMU] if target == 'aarch64' else []
                result = subprocess.run([*prefix, exe], capture_output=True, text=True, timeout=60)
            lines = result.stdout.splitlines()
            if result.returncode or lines != expected:
                bad = next((i for i, pair in enumerate(zip(lines, expected)) if pair[0] != pair[1]),
                           min(len(lines), len(expected)))
                raise AssertionError((target, result.returncode, result.stderr[-350:], bad,
                                      lines[bad:bad+2], expected[bad:bad+2]))
            print(target, *flags, queries, 'ranks, partition and preservation passed')


if __name__ == '__main__':
    main()
