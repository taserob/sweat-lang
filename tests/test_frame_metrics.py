"""Check the frame histogram against sorted samples on native and emulated CPUs."""

import argparse
import json
import math
import os
from pathlib import Path
import random
import re
import shutil
from statistics import median, pstdev
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "packages/frame-metrics"
BUDGET = 8_333_334

SAMPLE = """module timing.main

use frame_metrics (FrameMetrics)
use std.io (println)
use std.rt (heap_alloc_count, to_u64)

@realtime
fn sample(inout metrics: FrameMetrics, elapsed: U64) -> Unit {
  metrics.record(elapsed)
}

@realtime
fn rollover(inout metrics: FrameMetrics) -> Unit {
  metrics.reset()
  assert metrics.try_record(0xffffffffffffffffu64)
  assert !metrics.try_record(1u64)
  assert metrics.try_record(0u64)
  assert metrics.stats().count == 2u64 && metrics.stats().total_ns == 0xffffffffffffffffu64
  assert metrics.over_budget() == 1u64
  metrics.reset()
  assert metrics.stats().count == 0u64 && metrics.over_budget() == 0u64
  assert metrics.try_record(5000000000u64)
  assert metrics.try_record(6000000000u64)
  assert metrics.try_record(7000000000u64)
  assert metrics.over_budget() == 3u64
  metrics.reset()
  for _ in 0usize..8usize {
    assert metrics.try_record(5000000u64)
    assert metrics.try_record(15000000u64)
  }
  assert metrics.over_budget() == 8u64
}

fn report(ref metrics: FrameMetrics) io {
  let stats = metrics.stats()
  println("{stats.count} {stats.total_ns} {stats.min_ns} {stats.max_ns} {metrics.over_budget()} {stats.mean_ns()} {stats.stddev_ns()}")
  for k in 0usize..1002usize { println("{metrics.percentile_ns(to_u64(k))}") }
}

fn main() io {
  var metrics = FrameMetrics.new(BUDGETu64)
  let allocated = heap_alloc_count()
  rollover(inout metrics)
  assert metrics.percentile_ns(500u64) == 5023999u64
  assert metrics.percentile_ns(501u64) == 15000000u64
  metrics.reset()
  assert heap_alloc_count() == allocated
  report(metrics)
  var unlimited = FrameMetrics.new(0u64)
  unlimited.record(6000000000u64)
  assert unlimited.over_budget() == 0u64
  let values: [U64; LENGTH] = [VALUES]
  var i = 0usize
  let ends = [ENDS]
  for k in 0usize..NCASEusize {
    let end = ends[k]
    let before = heap_alloc_count()
    while i < end {
      sample(inout metrics, values[i])
      i += 1usize
    }
    let _ = metrics.percentile_ns(999u64)
    assert heap_alloc_count() == before
    report(metrics)
  }
}
"""

BENCH = """module timing.main

use frame_metrics (FrameMetrics)
use std.io (println)
use std.rt (heap_alloc_count)
use std.time (monotonic_ns)

fn main() io {
  var metrics = FrameMetrics.new(8333334u64)
  let before = heap_alloc_count()
  let start = monotonic_ns()
  var i = 0u64
  while i < 1000000u64 {
    metrics.record(4000000u64 + (i * 4799u64) % 12000000u64)
    i += 1u64
  }
  let elapsed = monotonic_ns() - start
  let query_start = monotonic_ns()
  var sum = 0u64
  for j in 0u64..10000u64 {
    sum += metrics.percentile_ns(990u64 + j % 10u64)
  }
  let query_elapsed = monotonic_ns() - query_start
  assert heap_alloc_count() == before
  let stats = metrics.stats()
  assert stats.count == i
  println("{elapsed} {metrics.over_budget()} {stats.total_ns} {metrics.percentile_ns(990u64)} {query_elapsed} {sum}")
}
"""


def run(cmd):
    return subprocess.run(cmd, text=True, capture_output=True, timeout=60)


def build(compiler, package, dest, *flags):
    result = run([compiler, "build", package, "--no-cache", "--human", "--forbid-unsafe",
                  "-o", dest, *flags])
    assert result.returncode == 0, result.stderr


def cases():
    rng = random.Random(1583)
    # Each set extends the same stream. Include exact thresholds, bin edges,
    # long tails, an overflow bin, and a sample count above 1,000.
    edges = [(256_000 << i) + d for i in range(15) for d in (-1, 0, 1)]
    return [[BUDGET], [BUDGET - 1, BUDGET + 1], [0, 999, 1000, 1001], edges,
            [rng.randrange(1_000_000, 42_000_000) for _ in range(1003)],
            [4_177_920_000, 5_000_000_000, 6_000_000_000]]


def fixture():
    samples, ends = [], []
    for segment in cases():
        samples.extend(segment)
        ends.append(len(samples))
    return (SAMPLE.replace("BUDGET", str(BUDGET))
            .replace("LENGTH", str(len(samples)))
            .replace("NCASE", str(len(ends)))
            .replace("VALUES", ", ".join(f"{s}u64" for s in samples))
            .replace("ENDS", ", ".join(f"{end}usize" for end in ends)))


def check(command):
    result = run(command)
    assert result.returncode == 0, result.stderr
    lines = iter(result.stdout.splitlines())
    samples = []
    for segment in [[], *cases()]:
        samples.extend(segment)
        n = len(samples)
        stats = next(lines).split()
        maximum = max(samples, default=0)
        expected_stats = [n, sum(samples), min(samples, default=0), maximum, sum(v > BUDGET for v in samples)]
        assert list(map(int, stats[:5])) == expected_stats, stats
        assert math.isclose(float(stats[5]), sum(samples) / n if n else 0, abs_tol=1e-5), stats
        assert math.isclose(float(stats[6]), pstdev(samples) if n else 0, abs_tol=0.02), stats
        ordered = sorted(samples)
        last = 0
        for p in range(1002):
            actual = int(next(lines))
            rank = min(n, max(1, math.ceil(n * p / 1000)))
            expected = ordered[rank - 1] if n else 0
            assert last <= actual <= maximum, (p, last, actual)
            assert expected <= actual, (p, expected, actual)
            if expected >= 4_177_920_000 or rank == n:
                assert actual == maximum, (p, expected, actual)
            elif rank == 1:
                assert actual == expected, (p, expected, actual)
            else:
                assert actual - expected <= max(999, expected // 128), (p, expected, actual)
            last = actual
    assert next(lines, None) is None


def benchmark(compiler, root):
    (root / "src/main.swt").write_text(BENCH)
    exe = root / "bench"
    build(compiler, root, exe, "--release")
    times, queries = [], []
    # Independent check of all samples. The percentile is an upper bound.
    count = 0
    total = 0
    for i in range(1_000_000):
        ns = 4_000_000 + i * 4799 % 12_000_000
        total += ns
        count += ns > BUDGET
    for _ in range(6):
        result = run([exe])
        assert result.returncode == 0, result.stderr
        elapsed, late, duration, p99, query_elapsed, query_sum = map(int, result.stdout.split())
        assert (late, duration) == (count, total) and 15_800_000 <= p99 <= 16_000_000, result
        assert p99 * 10_000 <= query_sum <= 16_000_000 * 10_000, result
        times.append(elapsed / 1_000_000)
        queries.append(query_elapsed / 10_000)
    print(f"1M samples, zero heap allocations, median {median(times[1:]):.2f} ns/sample")
    print(f"10k p99–p99.9 queries, zero heap allocations, median {median(queries[1:]):.2f} ns/query")


def example(compiler, root):
    exe = root / "triangle"
    build(compiler, ROOT / "examples/vk-triangle", exe, "--release", "--link-c")
    for fps in ["bad", "-1", "0", "1000000001"]:
        result = run([exe, "--target-fps", fps, "--frames", "1"])
        assert result.returncode == 1 and "invalid value for --target-fps" in result.stderr, result
    for value in ["-1", "0", "257", "bad", "18446744073709551617"]:
        result = run([exe, "--layers", value, "--frames", "1"])
        assert result.returncode == 1 and "invalid value for --layers" in result.stderr, result
    if os.getenv("SWEAT_VK_WINDOW") == "1" and os.getenv("WAYLAND_DISPLAY"):
        result = run([exe, "--target-fps", "120", "--frames", "30", "--layers", "32"])
        assert result.returncode == 0, result.stderr
        # A resized surface can require a fresh submission before presentation.
        draws = re.search(r"^layers=32 submitted_draws=(\d+)$", result.stdout, re.M)
        assert draws and int(draws[1]) >= 960 and int(draws[1]) % 32 == 0, result.stdout
        for text in ["presented 30 frames", "host frame timing", "p99.9<=",
                     "target_fps=120 budget_ns=8333334 over_budget=", "sweat_draw_allocations=0\n"]:
            assert text in result.stdout, result.stdout
        print("Vulkan presentation report verified")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--benchmark", action="store_true")
    args = parser.parse_args()
    compiler = args.compiler.resolve()
    with tempfile.TemporaryDirectory() as name:
        root = Path(name)
        (root / "src").mkdir()
        (root / "sweat.json").write_text(json.dumps({
            "name": "timing", "src": "src", "dependencies": {"frame_metrics": {"path": str(PACKAGE)}}
        }))
        (root / "src/main.swt").write_text(fixture())
        exe = root / "metrics"
        for flag in ["--no-opt", "--release"]:
            build(compiler, root, exe, flag)
            check([exe])
            print(f"Frame metrics passed {flag}")
        if os.uname().machine == "x86_64":
            qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
            if qemu:
                build(compiler, root, exe, "--release", "--target", "aarch64-linux")
                check([qemu, exe])
                print("Frame metrics passed AArch64 QEMU")
            example(compiler, root)
        if args.benchmark:
            benchmark(compiler, root)


if __name__ == "__main__":
    main()
