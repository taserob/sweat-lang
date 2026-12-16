"""Measure single-threaded cosine search against an exhaustive reference on Linux.

    python3 tests/bench_vector_search.py --rows 100000 --dimensions 64 --query-count 256

The generated dataset uses independent Gaussian draws around shared centers.
Use --centers 0 for isotropic vectors, or pass --base and --queries to load
external matrices with two little-endian uint32 fields (rows, width) followed
by row-major float32 values. Optional truth uses the same header (queries, k)
and zero-based uint32 row IDs. Each index runs in a fresh process. Peak RSS
includes the decoded inputs, temporary allocations, index, and query results.
Build and query timings exclude file I/O, decoding, validation, and printing.
"""

import argparse
import hashlib
import heapq
import json
import math
from pathlib import Path
import random
from statistics import median
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
HEADER = struct.Struct('<II')


def generate(work, args):
    rng = random.Random(args.seed)
    row = struct.Struct(f'<{args.dimensions}f')
    centers = [[rng.gauss(0, 1) for _ in range(args.dimensions)] for _ in range(args.centers)]
    base, queries = work / 'base.bin', work / 'queries.bin'
    for path, count, noise in [(base, args.rows, 0.7), (queries, args.query_count, 0.8)]:
        with path.open('wb') as f:
            f.write(HEADER.pack(count, args.dimensions))
            for _ in range(count):
                center = rng.choice(centers) if centers else [0] * args.dimensions
                f.write(row.pack(*(rng.gauss(x, noise) for x in center)))
    return base, queries


def shape(path):
    with path.open('rb') as f:
        n, width = HEADER.unpack(f.read(HEADER.size))
    if not n or not width or path.stat().st_size != HEADER.size + n * width * 4:
        raise ValueError(f'invalid matrix shape or size in {path}')
    return n, width


def read_rows(path, width, kind='f'):
    row = struct.Struct(f'<{width}{kind}')
    with path.open('rb') as f:
        f.seek(HEADER.size)
        while data := f.read(row.size):
            yield row.unpack(data)


def validate_ids(batch, rows, k):
    for ids in batch:
        if len(ids) != k or len(set(ids)) != k or min(ids) < 0 or max(ids) >= rows:
            raise ValueError(f'invalid top-{k} row IDs: {ids}')


def check_exact(base, queries, d, exact, k):
    # Independently check all small workloads and at least one full scan at scale.
    # Dividing by the positive query norm would not change the order.
    budget = max(1, 2_000_000 // (shape(base)[0] * d))
    for i, q in zip(range(budget), read_rows(queries, d)):
        scores = (sum(a * b for a, b in zip(q, row)) / math.sqrt(sum(x * x for x in row))
                  for row in read_rows(base, d))
        best = heapq.nlargest(k, enumerate(scores), key=lambda pair: pair[1])
        actual = tuple(j for j, _ in best)
        if exact[i] != actual:
            raise ValueError(f'query {i} differs from independent ranking: {exact[i]} != {actual}')
    return min(len(exact), budget)


def recall(batch, reference):
    found = sum(len(set(row).intersection(truth)) for row, truth in zip(batch, reference, strict=True))
    return found / (len(reference) * len(reference[0]))


def run(exe, base, queries, rows, nq, args, widths):
    params = [args.k, args.runs, args.m, args.ef_construction, args.seed, *widths]
    proc = subprocess.run([exe, base, queries, *map(str, params)], check=True, text=True,
                          stdout=subprocess.PIPE, timeout=args.timeout)
    lines = iter(proc.stdout.splitlines())
    build_ns, payload = map(int, next(lines).split())
    measurements = []
    for ef in widths:
        times = []
        result = None
        for _ in range(args.runs):
            got_ef, elapsed_ns = map(int, next(lines).split())
            if got_ef != ef or elapsed_ns <= 0:
                raise ValueError('invalid timing record')
            times.append(elapsed_ns / 1e6)
            batch = [tuple(map(int, next(lines).split())) for _ in range(nq)]
            validate_ids(batch, rows, args.k)
            if result is not None and batch != result:
                raise ValueError(f'non-repeatable rankings for ef={ef}')
            result = batch
        measurements.append((dict(ef=ef, batches_ms=times, median_ms=median(times),
                                  queries_per_second=1000 * nq / median(times)), result))
    key, peak, unit = next(lines).split()
    if key != 'VmHWM:' or unit != 'kB' or next(lines, None) is not None:
        raise ValueError('missing peak RSS or extra output')
    return dict(build_ms=build_ns / 1e6, payload_bytes=payload, peak_rss_kib=int(peak)), measurements


def build(compiler, work):
    (work / 'src').mkdir()
    (work / 'src/main.swt').write_bytes((ROOT / 'tests/fixtures/vector_search_bench.swt').read_bytes())
    (work / 'sweat.json').write_text(json.dumps({
        'name': 'vector_bench',
        'dependencies': {'vector_search': {'path': str(ROOT / 'packages/vector-search')}},
        'lints': {'unsafe': 'forbid', 'unused_must_use': 'deny'}}))
    exe = work / 'probe'
    subprocess.run([compiler, 'build', work, '--release', '--strip', '--no-cache', '--human',
                    '-o', exe], check=True, timeout=60)
    return exe


def benchmark(work, args):
    base, queries = (args.base, args.queries) if args.base else generate(work, args)
    rows, d = shape(base)
    nq, qd = shape(queries)
    if qd != d or args.k > rows:
        raise ValueError('vector widths must match and k cannot exceed the number of rows')
    if args.truth and shape(args.truth) != (nq, args.k):
        raise ValueError('truth dimensions must be query count and k')
    exe = build(args.compiler, work)
    flat, [(exact_timing, exact)] = run(exe, base, queries, rows, nq, args, [0])
    flat['independent_checks'] = check_exact(base, queries, d, exact, args.k)
    graph, sweep = run(exe, base, queries, rows, nq, args, args.ef)
    flat.update(exact_timing)
    del flat['ef']
    truth = None
    if args.truth:
        truth = list(read_rows(args.truth, args.k, 'I'))
        validate_ids(truth, rows, args.k)
        flat['recall_vs_file'] = recall(exact, truth)
    graph['search'] = []
    for metrics, batch in sweep:
        metrics['recall'] = recall(batch, exact)
        metrics['speedup'] = flat['median_ms'] / metrics['median_ms']
        if truth is not None:
            metrics['recall_vs_file'] = recall(batch, truth)
        graph['search'].append(metrics)
    dataset = dict(rows=rows, dimensions=d, queries=nq, centers=None if args.base else args.centers)
    for label, path in [('base', base), ('queries', queries), ('truth', args.truth)]:
        if path:
            with path.open('rb') as f:
                digest = hashlib.sha256()
                for block in iter(lambda: f.read(1 << 20), b''):
                    digest.update(block)
                dataset[label + '_sha256'] = digest.hexdigest()
    return dict(dataset=dataset, k=args.k, seed=args.seed, m=args.m, ef_construction=args.ef_construction,
                runs=args.runs, exact=flat, hnsw=graph)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--compiler', type=Path, default=ROOT / 'build/sweat-stage2')
    p.add_argument('--rows', type=int, default=20000)
    p.add_argument('--dimensions', type=int, default=128)
    p.add_argument('--query-count', type=int, default=100)
    p.add_argument('--centers', type=int, default=16, help='cluster centers, 0 for isotropic random data')
    p.add_argument('--base', type=Path)
    p.add_argument('--queries', type=Path)
    p.add_argument('--truth', type=Path)
    p.add_argument('--seed', type=int, default=42)
    p.add_argument('--k', type=int, default=10)
    p.add_argument('--runs', type=int, default=3, help='timed batches per search setting')
    p.add_argument('--m', type=int, default=16)
    p.add_argument('--ef-construction', type=int, default=128)
    p.add_argument('--ef', type=int, nargs='+', default=[32, 64, 128])
    p.add_argument('--timeout', type=int, default=1800, help='seconds per index')
    a = p.parse_args()
    if bool(a.base) != bool(a.queries) or (a.truth and not a.base):
        p.error('use --base and --queries together, optionally with --truth')
    if min(a.rows, a.dimensions, a.query_count, a.k, a.runs, a.timeout) < 1 or min(a.seed, a.centers) < 0:
        p.error('sizes, runs and timeout must be positive, seed and centers nonnegative')
    if not 2 <= a.m <= 64 or a.ef_construction < a.m or min(a.ef) < a.k:
        p.error('require 2 <= m <= 64, ef-construction >= m and all ef >= k')
    with tempfile.TemporaryDirectory(prefix='sweat-vector-') as tmp:
        result = benchmark(Path(tmp), a)
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == '__main__':
    main()
