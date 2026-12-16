"""Compare checked string searches and set insertions across two Sweat builds."""
import argparse
import json
import os
from pathlib import Path
from statistics import median
import subprocess
import tempfile

SOURCE = r'''@forbid(unsafe)
module search_bench

use std.core (Set)
use std.env (args)
use std.fs (read_to_string)
use std.io (println)
use std.rt (heap_alloc_count, heap_live_count, to_int)
use std.time (monotonic_ns)

fn probe(s: String, pat: String, repeats: Int) io {
  var total = 0
  let alloc = heap_alloc_count()
  let start = monotonic_ns()
  for _ in 0..repeats {
    total += to_int(s.index_of(pat).unwrap_or(s.len()))
  }
  let elapsed = monotonic_ns() - start
  let allocations = heap_alloc_count() - alloc
  println("{total} {elapsed} {allocations}")
}

fn run() io {
  let argv = args()
  var i = 1usize
  while i < argv.len() {
    let text = read_to_string(argv[i]) else panic("input")
    let pattern = read_to_string(argv[i + 1usize]) else panic("pattern")
    let repeats = argv[i + 2usize].parse_int() else panic("repeats")
    probe(text, pattern, repeats)
    i += 3usize
  }
  let alloc = heap_alloc_count()
  let start = monotonic_ns()
  var set: Set[Int] = Set.empty()
  var total = 0
  for i in 0..200000 {
    if set.insert(i % 50000) { total += i }
  }
  let elapsed = monotonic_ns() - start
  let allocations = heap_alloc_count() - alloc
  assert set.len() == 50000usize
  println("{total} {elapsed} {allocations}")
}

fn main() io {
  run()
  assert heap_live_count() == 0
}
'''


# These optional test programs measure equivalent library calls. They are
# generated in the temporary test directory and never linked into Sweat.
GO = r'''package main

import ("fmt"; "os"; "time"; "strconv"; "strings")

func main() {
    for i := 1; i < len(os.Args); i += 3 {
        data, err := os.ReadFile(os.Args[i])
        if err != nil { panic(err) }
        pattern, err := os.ReadFile(os.Args[i+1])
        if err != nil { panic(err) }
        repeats, err := strconv.Atoi(os.Args[i+2])
        if err != nil { panic(err) }
        s, p := string(data), string(pattern)
        total := 0
        start := time.Now()
        for j := 0; j < repeats; j++ {
            index := strings.Index(s, p)
            if index < 0 { index = len(s) }
            total += index
        }
        elapsed := time.Since(start)
        fmt.Println(total, elapsed.Nanoseconds())
    }
}
'''

RUST = r'''use std::{env, fs, hint::black_box, time::Instant};

fn main() {
    let args: Vec<_> = env::args().skip(1).collect();
    for case in args.chunks_exact(3) {
        let s = fs::read_to_string(&case[0]).unwrap();
        let p = fs::read_to_string(&case[1]).unwrap();
        let repeats: usize = case[2].parse().unwrap();
        let mut total = 0;
        let start = Instant::now();
        for _ in 0..repeats {
            total += black_box(s.as_str()).find(black_box(p.as_str())).unwrap_or(s.len());
        }
        let ns = start.elapsed().as_nanos();
        println!("{} {}", total, ns);
    }
}
'''


def fixtures(work):
    run = b'a' * (1024 * 1024) + b'betaz'
    records = b'level=INFO id=42 region=us-east latency=101ms\n' * 22000
    cases = [
        ('Byte x32', run, b'z', 32),
        ('Literal x32', run, b'beta', 32),
        ('Repeated prefix', run, b'a' * 127 + b'ca', 1),
        ('Frequent endpoints', b'ab' * 524288, b'ab' * 31 + b'cb' + b'ab' * 32, 1),
        ('Log search x8', records + b'level=ERROR', b'level=ERROR', 8),
    ]
    argv, labels, expected = [], [], []
    for i, (name, data, pattern, count) in enumerate(cases):
        path, needle = work / f'input{i}', work / f'pattern{i}'
        path.write_bytes(data)
        needle.write_bytes(pattern)
        argv.extend([path, needle, str(count)])
        labels.append(name)
        pos = data.find(pattern)
        expected.append((pos if pos >= 0 else len(data)) * count)
    return argv, labels, expected


def build(work, args):
    src = work / 'search.swt'
    src.write_text(SOURCE)
    builds = [('Updated', args.compiler)]
    if args.baseline_compiler:
        builds.insert(0, ('Baseline', args.baseline_compiler))
    names = []
    for name, cc in builds:
        subprocess.run([cc, 'build', src, '--no-cache', '--release', '--strip',
                        '--human', '-o', work / name], check=True)
        names.append(name)
    if args.go:
        src = work / 'search.go'
        src.write_text(GO)
        env = dict(os.environ, CGO_ENABLED='0', GOPROXY='off', GOTOOLCHAIN='local')
        subprocess.run([args.go, 'build', '-o', work / 'Go', src], check=True, env=env)
        names.append('Go')
    if args.rustc:
        src = work / 'search.rs'
        src.write_text(RUST)
        subprocess.run([args.rustc, '-O', src, '-o', work / 'Rust'], check=True)
        names.append('Rust')
    return names


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', default='build/sweat-stage2')
    parser.add_argument('--baseline-compiler')
    parser.add_argument('--runs', type=int, default=9)
    parser.add_argument('--go', help='optional Go compiler for strings.Index')
    parser.add_argument('--rustc', help='optional Rust compiler for str.find')
    parser.add_argument('--output', type=Path, help='write all timings as a Sweat Charts JSON file')
    args = parser.parse_args()
    if args.runs < 1:
        parser.error('expected a positive run count')
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        argv, labels, expected = fixtures(work)
        names = build(work, args)
        samples = {}
        for trial in range(args.runs + 1):
            for name in (names if trial % 2 else reversed(names)):
                out = subprocess.check_output([work / name, *argv], text=True, timeout=30)
                rows = [list(map(int, row.split())) for row in out.splitlines()]
                sweat = name in ('Baseline', 'Updated')
                want = expected + ([sum(range(50000))] if sweat else [])
                assert [row[0] for row in rows] == want, (name, rows)
                if trial:
                    for label, (_, ns, *allocs) in zip(labels + ['Set insert x200k'], rows):
                        samples.setdefault((label, name), []).append((ns, allocs[0] if sweat else None))
        subtitle = f"Median of {args.runs} timed runs after one warmup. File I/O excluded."
        print(subtitle)
        groups = []
        for label in labels + ['Set insert x200k']:
            for name in names:
                if (label, name) not in samples:
                    continue
                ns, allocs = zip(*samples[label, name])
                extra = f" {median(allocs):5g} allocations" if allocs[0] is not None else ''
                print(f"{label:19} {name:8} {median(ns)/1e6:9.3f} ms{extra}")
                groups.append(dict(category=label, series=name, values=ns))
        if args.output:
            doc = dict(title="Native search and sets", subtitle=subtitle, unit="ms",
                       divisor=1000000, groups=groups)
            args.output.write_text(json.dumps(doc, indent=2) + '\n')


if __name__ == '__main__':
    main()
