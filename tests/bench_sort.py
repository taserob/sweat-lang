"""Compare in-memory integer sorting. Timings exclude generation and verification."""
import argparse
from pathlib import Path
import statistics
import subprocess
import tempfile

SWEAT = """@forbid(unsafe)
module bench
use std.collections (sort_unstable)
use std.time (monotonic_ns)
use std.io (println)
fn main() io {
  for shape in 0..4 {
    var xs: List[Int] = List.empty()
    var seed = 71
    for i in 0..200000 {
      seed = seed * 48271 % 2147483647
      let value = match shape {
        0 { seed - 1073741824 }
        1 { seed % 7 }
        2 { i }
        _ { 200000 - i }
      }
      xs.push(value)
    }
    let start = monotonic_ns()
    sort_unstable(inout xs)
    let elapsed = monotonic_ns() - start
    var h = 0
    for v in xs { h = (h * 31 + v + 1073741824) % 2147483647 }
    println("{elapsed} {h}")
  }
}
"""
GO = """package main
import ("fmt"; "time"; "slices")
func main() {
    for shape := 0; shape < 4; shape++ {
        xs := make([]int64, 200000)
        seed := int64(71)
        for i := range xs {
            seed = seed * 48271 % 2147483647
            xs[i] = [4]int64{seed-1073741824, seed%7, int64(i), 200000-int64(i)}[shape]
        }
        start := time.Now()
        slices.Sort(xs)
        elapsed := time.Since(start)
        var h int64
        for _, v := range xs { h = (h * 31 + v + 1073741824) % 2147483647 }
        fmt.Println(elapsed.Nanoseconds(), h)
    }
}
"""
RUST = """fn main() {
    for shape in 0..4 {
        let mut seed = 71i64;
        let mut xs = Vec::with_capacity(200000);
        for i in 0..200000 {
            seed = seed * 48271 % 2147483647;
            xs.push([seed-1073741824, seed%7, i, 200000-i][shape]);
        }
        let start = std::time::Instant::now();
        xs.sort_unstable();
        let elapsed = start.elapsed();
        let mut h = 0i64;
        for v in xs { h = (h * 31 + v + 1073741824) % 2147483647; }
        println!("{} {}", elapsed.as_nanos(), h);
    }
}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', default='build/sweat-stage2')
    parser.add_argument('--runs', type=int, default=9)
    opts = parser.parse_args()
    if opts.runs < 1:
        parser.error('positive run count required')
    sweat = [opts.compiler, 'build', '--no-cache', '--release', '--human']
    variants = [
        ('Sweat in-place', sweat, 'swt', SWEAT),
        ('Sweat integer', sweat, 'swt', SWEAT.replace('sort_unstable', 'sort_ints')),
        ('Sweat stable copy', sweat, 'swt', SWEAT.replace('sort_unstable(inout xs)', 'xs = xs.sort()')),
        ('Go', ['go', 'build'], 'go', GO),
        ('Rust', ['rustc', '-O'], 'rs', RUST),
        ('Rust native', ['rustc', '-O', '-C', 'target-cpu=native'], 'rs', RUST),
    ]
    with tempfile.TemporaryDirectory() as temp:
        paths = []
        for i, (_, cmd, ext, source) in enumerate(variants):
            path = Path(temp) / f'bench{i}'
            src = path.with_suffix('.' + ext)
            src.write_text(source)
            subprocess.run([*cmd, '-o', path, src], check=True, timeout=120)
            paths.append(path)
        samples = {path: [] for path in paths}
        reference = None
        for trial in range(opts.runs + 1):
            start = trial % len(paths)
            for path in paths[start:] + paths[:start]:
                lines = subprocess.check_output([path], text=True, timeout=30).splitlines()
                times, sums = zip(*(map(int, line.split()) for line in lines))
                if reference is None:
                    reference = sums
                if len(times) != 4 or sums != reference or min(times) <= 0:
                    raise ValueError((path, times, sums, reference))
                if trial:
                    samples[path].append(times)
        print('Median ms for 200,000 signed 64-bit integers, random / seven keys / sorted / reversed')
        for path, (name, *_) in zip(paths, variants):
            print(name, *(f'{statistics.median(col)/1e6:.3f}' for col in zip(*samples[path])))


if __name__ == '__main__':
    main()
