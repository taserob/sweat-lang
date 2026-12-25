"""Compare native summaries with a full sort, optionally time a baseline package."""

import argparse
from fractions import Fraction
import json
import math
from pathlib import Path
import random
import statistics
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PROGRAM = r'''module chart_stats.main

use charts (summarize)
use std.env (args)
use std.fs (read_to_string)
use std.io (println)
use std.rt (heap_live_count, to_usize, f64_bits, f64_from_bits)
use std.time (monotonic_ns)

fn check() io {
  let text = read_to_string(args()[1usize]) else panic("fixture")
  for line in text.split("\n") {
    if line.is_empty() { continue }
    let tokens = line.split(" ")
    let repeat = to_usize(tokens[0usize].parse_u64() else panic("repeat"))
    var data: List[F64] = List.empty()
    for i in 1usize..tokens.len() {
      let bits = tokens[i].parse_u64() else panic("input")
      (inout data).push(f64_from_bits(bits))
    }
    match summarize(data) {
      .none { println("none") }
      .some(s) {
        println("{s.count} {f64_bits(s.sum)} {f64_bits(s.mean)} {f64_bits(s.median)} {f64_bits(s.p95)} {f64_bits(s.min)} {f64_bits(s.max)}")
        if repeat > 0usize {
          let start = monotonic_ns()
          for _ in 0usize..repeat {
            let next = summarize(data) else panic("summary")
            assert next.median == s.median && next.p95 == s.p95
          }
          let elapsed = monotonic_ns() - start
          println("{elapsed}")
        }
      }
    }
    assert data.len() + 1usize == tokens.len()
    for i in 0usize..data.len() {
      let bits = tokens[i + 1usize].parse_u64() else panic("original")
      assert f64_bits(data[i]) == bits
    }
  }
}

fn main() io {
  check()
  assert heap_live_count() == 0
}
'''


def build(compiler, work, package, name, flags):
    app = work / name
    (app / 'src').mkdir(parents=True)
    (app / 'src/main.swt').write_text(PROGRAM)
    (app / 'sweat.json').write_text(json.dumps({
        'name': 'chart_stats', 'dependencies': {'charts': {'path': str(package.resolve())}},
        'lints': {'unsafe': 'forbid', 'unused_must_use': 'deny'}}))
    exe = work / (name + '-test')
    subprocess.run([compiler, 'build', app, '--no-cache', '--human', '-o', exe, *flags],
                   check=True, timeout=60)
    return exe


def bits(x):
    return struct.unpack('>Q', struct.pack('>d', x))[0]


def number(x):
    return struct.unpack('>d', struct.pack('>Q', int(x)))[0]


def reference(values):
    if not values or not all(map(math.isfinite, values)):
        return None
    # Use an independent high-accuracy reference on these fixtures.
    try:
        total = math.fsum(values)
    except OverflowError:
        return None
    ordered = sorted(values)
    n = len(values)
    middle = ordered[n // 2]
    if n % 2 == 0:
        middle = float((Fraction(ordered[n // 2 - 1]) + Fraction(middle)) / 2)
    return (n, total, total / n, middle, ordered[(95 * n + 99) // 100 - 1],
            ordered[0], ordered[-1])


def cases():
    rng = random.Random(197)
    high = float.fromhex('0x1.fffffffffffffp1023')
    tiny = math.ulp(0.0)
    yield from ([], [high], [high, high], [-high, -high], [-high, high],
                [tiny, tiny], [1e16, 1.0, 1.0, -1e16], [-0.0, 0.0, -0.0],
                [1e16, 1.0, -1e16], [1.0, 1e100, 1.0, -1e100],
                [tiny, 5 * tiny], [-tiny, -tiny], [-3.0 * 2**970, high],
                [-high, high * 0.625, high * 0.625, high * 0.625])
    for invalid in (math.inf, -math.inf, math.nan):
        yield [invalid]
        yield [2.0, 5.0, 0.0, invalid]
    for n in [*range(1, 102), 127, 128, 129, 999, 1000, 1001, 4096]:
        values = [rng.randrange(-10, 11) for _ in range(n)]
        yield values
        yield sorted(values)
        yield sorted(values, reverse=True)
        yield [rng.uniform(-1e8, 1e8) for _ in range(n)]
        yield [3.25] * n
    # Median-of-three pivots split the organ pipe very unevenly.
    yield list(range(16384)) + list(reversed(range(16384)))
    yield [i % 2 for i in range(32769)]
    yield [1] * 16384 + [0] + [1] * 16384


def prepare(path, rows):
    with path.open('w') as f:
        for repeat, values in rows:
            f.write(str(repeat) + ''.join(f' {bits(x)}' for x in values) + '\n')
    return [(repeat, reference(values)) for repeat, values in rows]


def run(exe, fixture, expected):
    output = iter(subprocess.check_output([exe, fixture], text=True, timeout=60).splitlines())
    timings = []
    for i, (repeat, want) in enumerate(expected):
        row = next(output)
        if want is None:
            assert row == 'none', (i, row)
            continue
        n, *values = row.split()
        got = (int(n), *map(number, values))
        assert got == want, (i, got, want)
        if repeat:
            timings.append(int(next(output)) / repeat)
    assert next(output, None) is None
    return timings


def benchmark(work, programs, runs):
    fixture = work / 'bench.txt'
    rng = random.Random(321)
    rows = {}
    for size, repeat in [(21, 10000), (100000, 1)]:
        data = [rng.random() for _ in range(size)]
        rows[f'random-{size}'] = repeat, data
        rows[f'reverse-{size}'] = repeat, sorted(data, reverse=True)
        rows[f'identical-{size}'] = repeat, [0.125] * size
        rows[f'sorted-{size}'] = repeat, sorted(data)
    expected = prepare(fixture, list(rows.values()))
    samples = {name: [] for name in programs}
    order = list(programs)
    for iteration in range(runs + 2):
        for name in order:
            timings = run(programs[name], fixture, expected)
            if iteration >= 2:
                samples[name].append(timings)
        order.reverse()
    print('Median nanoseconds per summary,', runs, 'runs after two warmups')
    print('case', *programs)
    for i, label in enumerate(rows):
        print(label, *(round(statistics.median(row[i] for row in values))
                       for values in samples.values()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, default=ROOT / 'build/sweat-stage2')
    parser.add_argument('--benchmark', action='store_true')
    parser.add_argument('--baseline', type=Path, help='earlier charts package to benchmark')
    parser.add_argument('--runs', type=int, default=7)
    opts = parser.parse_args()
    if opts.runs < 1:
        parser.error('runs must be positive')
    with tempfile.TemporaryDirectory(prefix='sweat-charts-stats-') as tmp:
        work = Path(tmp)
        fixture = work / 'values.txt'
        expected = prepare(fixture, [(0, v) for v in cases()])
        compiler = opts.compiler.resolve()
        package = ROOT / 'packages/charts'
        release = ('--release', '--strip')
        # Numeric comparison treats the two signs of zero as equal.
        ties = work / 'ties.txt'
        prepare(ties, [(0, [-0.0] * 10 + [-1.0] + [0.0] * 9)])
        seen_ties = None
        for name, flags in [('debug', ('--no-opt', '--features', 'leak-check')), ('release', release)]:
            exe = build(compiler, work, package, name, flags)
            run(exe, fixture, expected)
            row = subprocess.check_output([exe, ties], text=True, timeout=60).split()
            got_ties = list(map(int, row[3:5]))
            assert all(b in (bits(0.0), bits(-0.0)) for b in got_ties), (name, got_ties)
            if seen_ties is None:
                seen_ties = got_ties
            else:
                assert got_ties == seen_ties, (name, got_ties, seen_ties)
        print(f'{len(expected)} chart summary cases passed in debug and release builds')
        if opts.benchmark or opts.baseline:
            programs = {'candidate': exe}
            if opts.baseline:
                programs['baseline'] = build(compiler, work, opts.baseline, 'baseline', release)
            benchmark(work, programs, opts.runs)


if __name__ == '__main__':
    main()
