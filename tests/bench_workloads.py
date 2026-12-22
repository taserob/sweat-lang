#!/usr/bin/env python3
"""Check and benchmark threaded Sweat workloads. See docs/WORKLOADS.md."""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import random
import statistics
import subprocess
import sys
import tempfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/workloads"
CASES = ("particles", "memory", "json", "stream", "paired", "mixed")
SCHEMA = "sweat.workloads/1"


def particles(scale):
    # The initial conditions repeat every 1024 particles.
    checksum = 0
    for seed in range(1024):
        x, y = seed * 3, seed * 5
        vx, vy = seed % 128 - 64, seed * 11 % 256 - 128
        for _ in range(96):
            vy -= 3
            x, y = x + vx, y + vy
            if not 0 <= x <= 4096:
                x, vx = (abs(x) if x < 0 else 8192 - x), -vx
            if not 0 <= y <= 8192:
                y, vy = (abs(y) if y < 0 else 16384 - y), -vy
        checksum += 17 * x + 31 * y + 7 * vx + vy
    return checksum * 128 * scale


def memory(scale):
    # Sum affine transformations directly without allocating a second array.
    n = 4194304 * scale
    checksum = n * 1023 // 2
    for i in range(1, 9):
        checksum = 3 * checksum + n * i
    return checksum


def prepare(directory, scale, cases, block_size):
    """Generate deterministic shards and compute independent reference values."""
    parsed = size = crc = 0
    rows = 256 * scale
    for shard in range(64):
        if "json" in cases or "mixed" in cases:
            with (directory / f"log-{shard}").open("wb") as out:
                for j in range(rows):
                    seq = shard * rows + j
                    path = ('/item/', '/café/', '/"quoted"/', '/a\\b/')[seq % 4] + str(seq % 127)
                    status = (200, 204, 404, 502, 301)[seq % 5]
                    data = {"id": seq, "request": {"path": path, "status": status}}
                    out.write(json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode())
                    if j + 1 < rows or shard % 2:
                        out.write(b"\n")
                    parsed += (seq + 1) * (status + len(path.encode()))
        if "stream" in cases or "paired" in cases or "mixed" in cases:
            data = hashlib.shake_256(bytes([shard])).digest(65536 * scale + shard + 1)
            (directory / f"data-{shard}").write_bytes(data)
            size += len(data)
            for index, offset in enumerate(range(0, len(data), block_size), shard * 1024 + 1):
                crc += index * zlib.crc32(data[offset:offset + block_size])

    cpu = particles(scale)
    mem = memory(scale)
    # Units, amount processed, output checksum vector. Distinct fields prevent
    # a missing mixed-mode branch from being masked by another workload.
    return {
        "particles": ("Mstep/s", 131072 * 96 * scale / 1e6, [cpu, 0, 0, 0, 0]),
        "memory": ("GiB/s", 4194304 * scale * 8 * 17 / 2**30, [0, mem, 0, 0, 0]),
        "json": ("rows/s", rows * 64, [0, 0, parsed, 0, 0]),
        "stream": ("MiB/s", size / 2**20, [0, 0, 0, size, crc]),
        "paired": ("MiB/s", size / 2**20, [0, 0, 0, size, crc]),
        "mixed": ("batches/s", 1, [cpu, mem, parsed, size, crc]),
    }


def invoke(directory, command, timeout):
    proc = subprocess.run(command, cwd=directory, capture_output=True, text=True, timeout=timeout)
    if proc.returncode:
        raise RuntimeError(f"{command} exited with {proc.returncode}\n{proc.stdout}{proc.stderr}")
    return proc.stdout


def run_suite(args, directory, reference):
    binaries = [directory / "workloads"]
    compilers = [args.compiler]
    if args.baseline_compiler:
        binaries.append(directory / "before")
        compilers.append(args.baseline_compiler.resolve())
    for compiler, binary in zip(compilers, binaries):
        invoke(directory, [compiler, "build", FIXTURE, "--release", "--strip",
                           "--no-cache", "--human", "-o", binary], args.timeout)
    jobs = [(case, n) for case in args.case for n in args.workers]
    measurements = {exe: {key: [] for key in jobs} for exe in binaries}
    for trial in range(args.warmup + args.runs):
        # Rotate cases to reduce fixed-order bias without introducing RNG.
        offset = trial % len(jobs)
        for case, n in jobs[offset:] + jobs[:offset]:
            for binary in (binaries if trial % 2 == 0 else reversed(binaries)):
                samples = measurements[binary]
                cmd = [binary, case, str(n), str(args.scale), str(args.capacity),
                       str(args.chunk_kib * 1024), str(args.cycles)]
                lines = invoke(directory, cmd, args.timeout).splitlines()
                if len(lines) != args.cycles:
                    raise RuntimeError(f"{case}/{n}: expected {args.cycles} results, got {len(lines)}")
                expected = reference[case][2]
                for cycle, line in enumerate(lines, 1):
                    elapsed, *actual = map(int, line.split())
                    if elapsed <= 0 or actual != expected:
                        raise RuntimeError(f"{case}/{n}, trial {trial + 1}, cycle {cycle}: got {line!r}, "
                                           f"expected positive ns and {expected}")
                    if trial >= args.warmup:
                        samples[case, n].append(elapsed)
    hashes = [hashlib.sha256(exe.read_bytes()).hexdigest() for exe in binaries]
    return measurements[binaries[0]], hashes, measurements.get(directory / "before")


def load_baseline(path, settings):
    if not path:
        return {}
    with path.open() as file:
        data = json.load(file)
    if not isinstance(data, dict) or data.get("schema") != SCHEMA or data.get("settings") != settings:
        raise ValueError("baseline must match the schema, workload, scale, cycles, chunk size and queue capacity")
    rows = data["results"]
    if not isinstance(rows, list):
        raise ValueError("invalid baseline rows")
    baseline = {(row["case"], row["workers"]): row for row in rows}
    if len(baseline) != len(rows) or not rows:
        raise ValueError("empty or duplicate baseline rows")
    return baseline


def latency_change(before, after):
    return 100 * (after / before - 1)


def latency_summary(times):
    """Median and nearest-rank p95, preserving trial order for paired analysis."""
    ordered = sorted(times)
    n = len(ordered)
    if not n:
        raise ValueError("expected at least one timing")
    middle = n // 2
    median = ordered[middle] if n % 2 else (ordered[middle - 1] + ordered[middle]) / 2
    return median, ordered[(95 * n - 1) // 100]


def validate_interval(parser, args):
    if args.paired_interval and (not args.baseline_compiler or args.runs < 10):
        parser.error("--paired-interval needs --baseline-compiler and at least 10 runs")


def paired_interval(before, after, cycles):
    """Resample pairs of processes together, keeping their cycles intact."""
    if cycles < 1 or len(before) != len(after) or not before or len(before) % cycles:
        raise ValueError("expected complete paired workload runs")
    pairs = [(before[i:i + cycles], after[i:i + cycles]) for i in range(0, len(before), cycles)]
    rng = random.Random(427)
    changes = []
    for _ in range(2000):
        sample = rng.choices(pairs, k=len(pairs))
        old = statistics.median(t for a, _ in sample for t in a)
        new = statistics.median(t for _, b in sample for t in b)
        changes.append(latency_change(old, new))
    cuts = statistics.quantiles(changes, n=40, method="inclusive")
    return cuts[0], cuts[-1]


def report(args, settings, reference, samples, baseline, hashes):
    results = []
    print("workload    workers  median ms     p95 ms     throughput      speedup   latency Δ"
          + ("   paired 95% interval" if args.paired_interval else ""))
    for (case, n), times in samples.items():
        unit, amount, expected = reference[case]
        elapsed, p95 = latency_summary(times)
        rate = amount * 1e9 / elapsed
        speedup = statistics.median(samples[case, 1]) / elapsed if (case, 1) in samples else None
        change = None
        regressed = False
        if baseline or args.baseline_compiler:
            prev = baseline.get((case, n))
            if prev is None or prev["checksum"] != expected:
                raise ValueError(f"missing or incompatible baseline for {case}/{n}")
            old = prev["median_ns"]
            if type(old) not in (float, int) or old <= 0 or not math.isfinite(old):
                raise ValueError(f"invalid baseline median for {case}/{n}")
            change = latency_change(old, elapsed)
            regressed = args.max_regression_pct is not None and change > args.max_regression_pct
        scaling = "-" if speedup is None else f"{speedup:.2f}x"
        delta = "-" if change is None else f"{change:+.1f}%"
        row = dict(case=case, workers=n, checksum=expected, samples_ns=times, median_ns=elapsed,
                   p95_ns=p95, rate=rate, unit=unit, speedup=speedup,
                   latency_change_pct=change, regressed=regressed)
        interval = ""
        if args.baseline_compiler:
            row.update(baseline_median_ns=old, baseline_samples_ns=prev["samples_ns"])
            if args.paired_interval:
                lo, hi = paired_interval(prev["samples_ns"], times, args.cycles)
                row["latency_change_ci95_pct"] = [lo, hi]
                interval = f"   [{lo:+.1f}%, {hi:+.1f}%]"
        results.append(row)
        print(f"{case:<10} {n:8} {elapsed / 1e6:10.3f} {p95 / 1e6:10.3f} "
              f"{rate:10.2f} {unit:<9} {scaling:>6} {delta:>10}{interval}" + (" REGRESSION" if regressed else ""))

    if args.output:
        payload = dict(schema=SCHEMA, settings=settings, machine=platform.machine(), system=platform.system(),
                       cpus=len(os.sched_getaffinity(0)), compiler=str(args.compiler), binary_sha256=hashes[0],
                       runs=args.runs, warmup=args.warmup, max_regression_pct=args.max_regression_pct,
                       results=results)
        if args.baseline_compiler:
            payload.update(baseline_compiler=str(args.baseline_compiler.resolve()), baseline_binary_sha256=hashes[1])
        args.output.write_text(json.dumps(payload, indent=2, allow_nan=False) + "\n")
    return int(any(row["regressed"] for row in results))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--workers", default="1,2,4", help="comma-separated workers per stage (1..64)")
    parser.add_argument("--case", action="append", choices=CASES, help="select a workload, repeatable")
    parser.add_argument("--scale", type=int, default=1, help="multiply data sizes (1..8)")
    parser.add_argument("--capacity", type=int, default=8, help="chunks in the stream queue (1..4096)")
    parser.add_argument("--chunk-kib", type=int, choices=(4, 8, 16, 32, 64), default=4, help="stream block size in KiB")
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--cycles", type=int, default=1, help="repeat inside each process and check live heap counts")
    parser.add_argument("--warmup", type=int, default=1)
    parser.add_argument("--timeout", type=float, default=60, help="seconds per build or invocation")
    parser.add_argument("--output", type=Path, help="write JSON samples and summary")
    comparison = parser.add_mutually_exclusive_group()
    comparison.add_argument("--baseline-compiler", type=Path, help="alternate runs with an older compiler build")
    comparison.add_argument("--baseline", type=Path, help="compare with a prior JSON report")
    parser.add_argument("--paired-interval", action="store_true",
                        help="estimate a 95%% bootstrap interval with --baseline-compiler and at least 10 runs")
    parser.add_argument("--max-regression-pct", type=float, help="fail when median latency increases beyond this percent")
    args = parser.parse_args()
    args.compiler = args.compiler.resolve()
    args.case = list(dict.fromkeys(args.case or CASES))
    try:
        args.workers = list(dict.fromkeys(int(w) for w in args.workers.split(",")))
    except ValueError:
        parser.error("--workers must be a comma-separated list of integers")
    if not all(1 <= n <= 64 for n in args.workers):
        parser.error("workers must be between 1 and 64")
    if not (1 <= args.scale <= 8 and 1 <= args.capacity <= 4096):
        parser.error("scale must be 1..8 and capacity 1..4096")
    if args.runs < 1 or args.warmup < 0 or not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("runs and timeout must be positive and warmup nonnegative")
    if not 1 <= args.cycles <= 10000:
        parser.error("--cycles must be between 1 and 10000")
    validate_interval(parser, args)
    if args.max_regression_pct is not None:
        if not (args.baseline or args.baseline_compiler) or args.max_regression_pct < 0 or not math.isfinite(args.max_regression_pct):
            parser.error("--max-regression-pct needs a baseline and a finite, nonnegative limit")
    if args.baseline and args.output and args.baseline.resolve() == args.output.resolve():
        parser.error("use separate paths for the baseline and the new report")
    fixture_hash = hashlib.sha256((FIXTURE / "src/main.swt").read_bytes()).hexdigest()
    settings = dict(scale=args.scale, capacity=args.capacity, chunk_kib=args.chunk_kib, cycles=args.cycles,
                    fixture_sha256=fixture_hash)
    baseline = load_baseline(args.baseline, settings)
    with tempfile.TemporaryDirectory(prefix="sweat-workloads-") as tmp:
        directory = Path(tmp)
        reference = prepare(directory, args.scale, args.case, args.chunk_kib * 1024)
        samples, hashes, before = run_suite(args, directory, reference)
    if before:
        baseline = {key: dict(median_ns=statistics.median(times), samples_ns=times, checksum=reference[key[0]][2])
                    for key, times in before.items()}
    return report(args, settings, reference, samples, baseline, hashes)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired) as exc:
        sys.exit(f"workload benchmark failed: {exc}")
