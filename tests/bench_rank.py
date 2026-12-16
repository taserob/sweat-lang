"""Time p95 selection with an immutable input. Measure Linux peak RSS outside the timed region."""
import argparse
import os
from pathlib import Path
import select
import statistics
import subprocess
import tempfile

SWEAT = """@forbid(unsafe)
module bench
use std.collections (nth_int)
use std.io (println, read_line)
use std.rt (heap_alloc_count, heap_live_count)
use std.time (monotonic_ns)

fn bench(shape: Int) io {
  var values: List[Int] = List.empty()
  var seed = 71
  for i in 0..1048576 {
    seed = seed * 48271 % 2147483647
    let v = match shape {
      0 { seed - 1073741824 }
      1 { seed % 64 }
      2 { i }
      _ { (seed << 33) ^ i }
    }
    values.push(v)
  }
  let before = heap_alloc_count()
  let start = monotonic_ns()
  let answer = nth_int(values, 996147usize) else panic("rank")
  let elapsed = monotonic_ns() - start
  assert heap_alloc_count() == before
  var hash = 0u64
  for v in values { hash = ((hash << 1u64) | (hash >> 63u64)) ^ std.rt.to_u64(v) }
  println("{answer} {elapsed} {hash}")
}
fn main() io {
  for i in 0..4 { bench(i) }
  assert heap_live_count() == 0
  println("ready")
  let _ = read_line() else panic("stdin")
}
"""

RUST = """
use std::time::Instant;
use std::io::{self, Write};

fn main() {
    for shape in 0..4 {
        let mut seed = 71i64;
        let values: Vec<i64> = (0..1048576).map(|i| {
            seed = seed * 48271 % 2147483647;
            match shape {
                0 => seed - 1073741824,
                1 => seed % 64,
                2 => i,
                _ => (seed << 33) ^ i,
            }
        }).collect();
        let start = Instant::now();
        let mut scratch = values.clone();
        let answer = *scratch.select_nth_unstable(996147).1;
        let elapsed = start.elapsed().as_nanos();
        let hash = values.iter().fold(0u64, |h, &v| h.rotate_left(1) ^ v as u64);
        println!("{answer} {elapsed} {hash}");
    }
    println!("ready");
    io::stdout().flush().unwrap();
    io::stdin().read_line(&mut String::new()).unwrap();
}
"""


def measure(exe):
    with subprocess.Popen([exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
        try:
            output = b''
            while not output.endswith(b'ready\n'):
                if not select.select([child.stdout], [], [], 20)[0]:
                    raise TimeoutError(exe)
                chunk = os.read(child.stdout.fileno(), 4096)
                if not chunk or len(output) > 4096:
                    raise ValueError((exe, output))
                output += chunk
            status = Path(f'/proc/{child.pid}/status').read_text()
            peak = next(int(row.split()[1]) for row in status.splitlines() if row.startswith('VmHWM:'))
            child.communicate(b'\n', timeout=5)
            if child.returncode:
                raise RuntimeError((exe, child.returncode))
        finally:
            if child.poll() is None:
                child.kill()
    rows = [tuple(map(int, line.split())) for line in output.splitlines()[:-1]]
    answers, times, hashes = zip(*rows)
    if answers != (966002634, 60, 996147, 8303049047419078230) or min(times) <= 0:
        raise ValueError((exe, rows))
    return times, peak, hashes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', default='build/sweat-stage2')
    parser.add_argument('--runs', type=int, default=11)
    args = parser.parse_args()
    if args.runs < 1:
        parser.error('positive run count required')
    with tempfile.TemporaryDirectory() as d:
        base = Path(d)
        src = base / 'rank.swt'
        rust = base / 'rank.rs'
        src.write_text(SWEAT)
        rust.write_text(RUST)
        # Give callers that repeatedly query fresh input a second baseline
        # with an 8 MiB workspace already allocated and touched.
        reuse = base / 'reuse.rs'
        reuse.write_text(RUST.replace(
            '    for shape in 0..4 {',
            '    let mut scratch = std::hint::black_box(vec![1i64; 1048576]);\n    for shape in 0..4 {',
        ).replace('let mut scratch = values.clone();', 'scratch.copy_from_slice(&values);'))
        commands = {
            'Sweat': [args.compiler, 'build', src, '--release', '--strip', '--no-cache', '--human'],
            'Rust': ['rustc', '-O', '-Cstrip=symbols', rust],
            'Rust-reuse-native': ['rustc', '-O', '-Cstrip=symbols', '-Ctarget-cpu=native', reuse],
            'Rust-native': ['rustc', '-O', '-Cstrip=symbols', '-Ctarget-cpu=native', rust],
        }
        for name, cmd in commands.items():
            subprocess.run([*cmd, '-o', base/name], check=True, timeout=90)
        samples = {name: [] for name in commands}
        names = list(commands)
        reference = None
        for i in range(args.runs + 1):
            for name in names:
                times, peak, hashes = measure(base/name)
                if reference is None:
                    reference = hashes
                if hashes != reference:
                    raise ValueError('input mismatch')
                if i:
                    samples[name].append((*times, peak))
            names = names[1:] + names[:1]
        print('Median ms, 31-bit / 64 keys / sorted / 64-bit, peak KiB, stripped bytes')
        for name, records in samples.items():
            *ns, peak = map(statistics.median, zip(*records))
            print(name, *(f'{t/1e6:.3f}' for t in ns), peak, (base/name).stat().st_size)


if __name__ == '__main__':
    main()
