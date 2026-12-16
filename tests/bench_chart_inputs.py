"""Benchmark analytics from process startup and file input through HTML on stdout.

Rows count observations, including in grouped JSON. Sorted input groups rows by
category and series. Shuffled input reorders the same observations. Grouped JSON
preserves first-seen group order and each group's observation order.
"""

import argparse
import html
import json
from pathlib import Path
import random
import re
from statistics import median
import subprocess
import tempfile
from time import perf_counter_ns

ROOT = Path(__file__).resolve().parents[1]
FORMATS = ('json', 'csv', 'tsv', 'ndjson')
TITLE = 'Measures by category'


def fixtures(work, opts, formats):
    rng = random.Random(opts.seed)
    keys = [(f'category-{c:04d}', f'series-{s:04d}')
            for c in range(opts.categories) for s in range(opts.series)]
    values = [rng.randint(-100000, 100000) for _ in range(opts.rows)]
    order = list(range(opts.rows))
    for layout in ('sorted', 'shuffled'):
        if layout == 'shuffled':
            rng.shuffle(order)
        groups = {}
        for i in order:
            key = keys[i * len(keys) // opts.rows]
            groups.setdefault(key, []).append(values[i])
        expected = []
        for (category, series), samples in groups.items():
            ordered = sorted(samples)
            n, total = len(samples), sum(samples)
            expected.append([category, series, n, total, total / n, median(ordered),
                             ordered[-1 - n // 20], ordered[0], ordered[-1]])

        for fmt in formats:
            path = work / f'{layout}.{fmt}'
            with path.open('w', encoding='utf-8', newline='\n') as out:
                if fmt == 'json':
                    rows = [dict(category=c, series=s, values=v) for (c, s), v in groups.items()]
                    json.dump(dict(title=TITLE, groups=rows), out, separators=(',', ':'))
                else:
                    sep = ',' if fmt == 'csv' else '\t'
                    if fmt != 'ndjson':
                        out.write(sep.join(('category', 'series', 'value')) + '\n')
                    for i in order:
                        category, series = keys[i * len(keys) // opts.rows]
                        value = values[i]
                        if fmt == 'ndjson':
                            # Generated labels contain only ASCII letters, digits and hyphens.
                            out.write(f'{{"category":"{category}","series":"{series}","value":{value}}}\n')
                        else:
                            out.write(f'{category}{sep}{series}{sep}{value}\n')
            yield layout, fmt, path, expected


def summaries(page, static):
    if not static:
        data = re.search(r'<div id="dataset" hidden>(.*?)</div>', page, re.S)
        if not data:
            raise ValueError('Missing interactive dataset')
        return json.loads(html.unescape(data.group(1)))[3]
    rows = []
    for category, body in re.findall(r'<tr><th scope="row">([^<]*)</th>(.*?)</tr>', page, re.S):
        series, *numbers = re.findall(r'<td>([^<]*)</td>', body)
        rows.append([html.unescape(category), html.unescape(series), *map(float, numbers)])
    return rows


def verify(path, rows, expected):
    if len(rows) != len(expected):
        raise ValueError(f'{path.name} rendered {len(rows)} groups, expected {len(expected)}')
    for row, ref in zip(rows, expected):
        # The renderer rounds the mean to six places. All other generated
        # measures are integers or half-integers and exactly representable.
        if (len(row) != 9 or row[:4] != ref[:4] or row[5:] != ref[5:]
                or not abs(row[4] - ref[4]) <= 5.01e-7):
            raise ValueError(f'{path.name} summary {row!r} differs from {ref!r}')


def run(command):
    start = perf_counter_ns()
    result = subprocess.run(command, capture_output=True, timeout=60)
    elapsed = perf_counter_ns() - start
    if result.returncode or result.stderr:
        raise RuntimeError(f'{command} exited {result.returncode} with {result.stderr[:1024]!r}')
    return result.stdout, elapsed


def benchmark(work, exe, opts):
    formats = opts.only or FORMATS
    cases = []
    samples = {}
    for layout, fmt, path, expected in fixtures(work, opts, formats):
        command = [exe]
        if opts.static:
            command.append('--static')
        if fmt != 'json':
            command.append('--' + fmt)
        command.append(path)
        page, _ = run(command)
        verify(path, summaries(page.decode('utf-8'), opts.static), expected)
        cases.append((layout, fmt, command, page))
        samples[path] = []

    # Interleave the cases to spread load and CPU frequency changes across inputs.
    rng = random.Random(opts.seed)
    schedule = cases.copy()
    for trial in range(opts.warmups + opts.runs):
        rng.shuffle(schedule)
        for _, _, command, reference in schedule:
            page, ns = run(command)
            if page != reference:
                raise ValueError(f'{command[-1].name} output changed during benchmarking')
            if trial >= opts.warmups:
                samples[command[-1]].append(ns)

    mode = 'static' if opts.static else 'interactive'
    warmups = 'warmup' if opts.warmups == 1 else 'warmups'
    runs = 'run' if opts.runs == 1 else 'runs'
    subtitle = (f'{opts.rows:,} observations, {opts.categories} categories, {opts.series} series, '
                f'seed {opts.seed}. One verification pass, {opts.warmups} {warmups}, {opts.runs} timed {runs}.')
    print(f'Analytics {mode} HTML. {subtitle}')
    print('order     input        bytes   median ms       MB/s        rows/s')
    groups = []
    for layout, fmt, command, _ in cases:
        path = command[-1]
        size = path.stat().st_size
        ns = median(samples[path])
        print(f'{layout:9} {fmt:7} {size:10} {ns / 1e6:11.3f} {size * 1e3 / ns:10.2f} {opts.rows * 1e9 / ns:13,.0f}')
        groups.append(dict(category=layout, series=fmt, values=samples[path]))
    if opts.output:
        report = dict(title=f'Analytics {mode} HTML latency', subtitle=subtitle,
                      unit='ms', divisor=1000000, groups=groups)
        opts.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    binaries = parser.add_mutually_exclusive_group()
    binaries.add_argument('--compiler', type=Path, default=ROOT / 'build/sweat-stage2')
    binaries.add_argument('--analytics', type=Path, help='use an existing analytics executable')
    parser.add_argument('--static', action='store_true', help='render the script-free table')
    parser.add_argument('--only', choices=FORMATS, action='append', help='select input formats (repeatable)')
    parser.add_argument('--seed', type=int, default=427)
    parser.add_argument('--rows', type=int, default=100000, help='1 to 1,000,000 (default %(default)s)')
    parser.add_argument('--categories', type=int, default=64, help='category count (default %(default)s)')
    parser.add_argument('--series', type=int, default=4, help='series per category (default %(default)s)')
    parser.add_argument('--runs', type=int, default=7, help='timed trials per case (default %(default)s)')
    parser.add_argument('--warmups', type=int, default=1, help='untimed runs after verification (default %(default)s)')
    parser.add_argument('--output', type=Path, help='save nanosecond timings as a grouped JSON report')
    opts = parser.parse_args()
    if not 1 <= opts.rows <= 1000000:
        parser.error('--rows must be in 1..1000000')
    if min(opts.categories, opts.series) < 1 or opts.categories * opts.series > min(opts.rows, 4096):
        parser.error('use positive dimensions with at most 4096 groups and at least one row per group')
    if not 1 <= opts.runs <= 101 or not 0 <= opts.warmups <= 10:
        parser.error('--runs must be in 1..101 and --warmups in 0..10')
    if opts.only and len(opts.only) != len(set(opts.only)):
        parser.error('specify each format only once')
    with tempfile.TemporaryDirectory(prefix='sweat-chart-inputs-') as tmp:
        work = Path(tmp)
        if opts.analytics:
            exe = opts.analytics.resolve()
        else:
            exe = work / 'analytics'
            subprocess.run([opts.compiler.resolve(), 'build', ROOT / 'examples/analytics',
                            '--no-cache', '--release', '--strip', '--human', '-o', exe],
                           check=True, timeout=60)
        benchmark(work, exe, opts)


if __name__ == '__main__':
    main()
