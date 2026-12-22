"""Verify adaptive sizing, helper ownership and the file pipeline example."""

import argparse
import json
from pathlib import Path
import shutil
from statistics import median
import subprocess
import tempfile
import zlib


ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "adaptive-pipeline"
PROGRAM = r'''module sizing_test.main

use pipeline.adaptive (AdaptivePool, WorkerTuner, WorkerWindow)
use std.io (println)
use std.rt (heap_alloc_count, heap_live_count, to_int)
use std.thread (AtomicInt)
use std.time (monotonic_ns)

fn reject(low: USize, high: USize, budget: U64) {
  match WorkerTuner.new(low, high, budget) {
    .ok(_) { panic("invalid configuration accepted") }
    .err(_) {}
  }
}

fn window(inout tuner: WorkerTuner, duration: U64, tail: U64) -> WorkerWindow {
  let workers = tuner.workers()
  for _ in 0..18 {
    assert tuner.record(64usize, duration).is_none()
    assert tuner.workers() == workers
  }
  assert tuner.record(64usize, tail).is_none()
  let w = tuner.record(64usize, tail) else panic("missing window")
  assert w.workers == workers && w.next_workers == tuner.workers()
  assert w.p95_ns == tail && w.items_per_second > 0.0
  w
}

fn decisions() {
  reject(0usize, 1usize, 1u64)
  reject(2usize, 1usize, 1u64)
  reject(1usize, 257usize, 1u64)
  reject(1usize, 2usize, 0u64)

  var t = WorkerTuner.new(1usize, 4usize, 100u64) else panic("config")
  assert t.record(0usize, 1u64).is_none()
  assert t.record(1usize, 0u64).is_none()
  for _ in 0..18 { assert t.record(5usize, 100u64).is_none() }
  assert t.record(7usize, 300u64).is_none()
  let first = t.record(13usize, 100u64) else panic("missing window")
  assert first.p95_ns == 100u64 && first.items_per_second == 50000000.0
  assert first.workers == 1usize && first.next_workers == 2usize
  // This probe has higher throughput but crosses the tail budget.
  assert window(inout t, 10u64, 101u64).next_workers == 1usize
  for _ in 0..2 { assert window(inout t, 100u64, 100u64).next_workers == 1usize }
  assert window(inout t, 100u64, 100u64).next_workers == 2usize
  // 4.2% more throughput is below the growth threshold. Back off longer.
  assert window(inout t, 96u64, 96u64).next_workers == 1usize
  for _ in 0..4 { assert window(inout t, 100u64, 100u64).next_workers == 1usize }
  assert window(inout t, 100u64, 100u64).next_workers == 2usize
  assert window(inout t, 60u64, 60u64).next_workers == 4usize
  assert window(inout t, 50u64, 50u64).next_workers == 4usize
  for _ in 0..2 { assert window(inout t, 50u64, 50u64).next_workers == 4usize }
  assert window(inout t, 50u64, 50u64).next_workers == 3usize
  // Release workers if throughput stays within 3% of the baseline.
  assert window(inout t, 51u64, 51u64).next_workers == 1usize
  assert window(inout t, 90u64, 90u64).next_workers == 3usize

  var slow = WorkerTuner.new(1usize, 8usize, 100u64) else panic("config")
  assert window(inout slow, 40u64, 200u64).next_workers == 2usize
  assert window(inout slow, 60u64, 180u64).next_workers == 4usize
  assert window(inout slow, 75u64, 100u64).next_workers == 8usize

  // Accept the exact 5% gain even when the two rounded rates disagree.
  var exact = WorkerTuner.new(1usize, 4usize, 100u64) else panic("config")
  assert window(inout exact, 63u64, 63u64).next_workers == 2usize
  assert window(inout exact, 60u64, 60u64).next_workers == 4usize

  // Keep single-nanosecond distinctions at the top of the U64 range.
  var above = WorkerTuner.new(1usize, 4usize, 100u64) else panic("config")
  assert window(inout above, 1u64, 18446744073709551600u64).next_workers == 2usize
  assert window(inout above, 1u64, 17524406870024074021u64).next_workers == 1usize
  var on = WorkerTuner.new(1usize, 4usize, 100u64) else panic("config")
  assert window(inout on, 1u64, 18446744073709551600u64).next_workers == 2usize
  assert window(inout on, 1u64, 17524406870024074020u64).next_workers == 4usize

  var tiny = WorkerTuner.new(1usize, 8usize, 200u64) else panic("config")
  let alloc = heap_alloc_count()
  for _ in 0..1000 {
    match tiny.record(1usize, 18446744073709551615u64) {
      .some(sample) {
        assert sample.p95_ns == 18446744073709551615u64
        assert sample.items_per_second > 0.0 && sample.items_per_second < 0.000000001
      }
      .none {}
    }
    assert tiny.workers() == 1usize
  }
  assert heap_alloc_count() == alloc
}

fn identity(i: USize) io -> Int { to_int(i) }

fn fixed(workers: USize) io {
  var pool = AdaptivePool.new(workers, workers, 500000u64) else panic("config")
  let gate = AtomicInt.new(0)
  let end = monotonic_ns() + 5000000000u64
  let count = pool.parallel_for(workers, fn(i: USize) -> Int {
    let _ = gate.fetch_add(1)
    while gate.load() != to_int(workers) { assert monotonic_ns() < end }
    1
  })
  assert count == to_int(workers)
  let _ = pool.parallel_for(8195usize, identity)
  let alloc = heap_alloc_count()
  for _ in 0..100 {
    let v = pool.parallel_for(8195usize, identity)
    assert v == 8195 * 8194 / 2
    assert pool.workers() == workers
  }
  assert heap_alloc_count() == alloc
}

fn stress() io {
  var pool = AdaptivePool.new(1usize, 5usize, 2000000u64) else panic("config")
  var seen: List[AtomicInt] = List.empty()
  for _ in 0..257 { (inout seen).push(AtomicInt.new(0)) }
  for round in 0..400 {
    let sum = pool.parallel_for(257usize, fn(i: USize) -> Int {
      assert seen[i].fetch_add(1) == round
      to_int(i)
    })
    assert sum == 257 * 128
    assert pool.workers() >= 1usize && pool.workers() <= 5usize
    if round == 19 { assert pool.workers() == 2usize }
    if round % 20 == 19 {
      let w = pool.window() else panic("missing metrics")
      assert w.next_workers == pool.workers()
    } else { assert pool.window().is_none() }
  }
  assert pool.parallel_for(0usize, fn(i: USize) -> Int { panic("empty range") }) == 0
  assert pool.window().is_none()
  assert pool.parallel_for(1usize, fn(i: USize) -> Int { 9 }) == 9
  for v in seen { assert v.load() == 400 }
}

fn main() io {
  decisions()
  fixed(1usize)
  fixed(4usize)
  stress()
  assert heap_live_count() == 0
  println("sizing ok")
}
'''


def run(command, success=True):
    p = subprocess.run(command, text=True, capture_output=True, timeout=30)
    expected = 0 if success else 1
    assert p.returncode == expected, (command, p.returncode, p.stdout, p.stderr)
    return p.stdout if success else p.stderr


def fixture(path, batches):
    block = bytes(range(256)) * 64
    with path.open("wb") as f:
        for i in range(batches * 16):
            f.write(i.to_bytes(4, "little") + block[4:])
        f.write(b"short last block")
    with path.open("rb") as f:
        return batches * 16 + 1, sum(zlib.crc32(b) for b in iter(lambda: f.read(16384), b""))


def checked(exe, path, expected, low, high):
    rows = run([*exe, path, str(low), str(high)]).splitlines()
    kind, blocks, checksum, ns = rows.pop().split()
    assert kind == "result" and (int(blocks), int(checksum)) == expected
    assert len(rows) == (expected[0] + 15) // (20 * 16)
    sizes = []
    tails = []
    prior = low
    for row in rows:
        tag, current, upcoming, p95, rate = row.split()
        assert tag == "window" and prior == int(current)
        assert low <= int(upcoming) <= high and int(p95) > 0 and float(rate) > 0
        sizes.append(prior)
        tails.append(int(p95))
        prior = int(upcoming)
    if len(rows) > 1 and low < high:
        assert sizes[1] == low + 1
    return int(ns), tails, sizes


def benchmark(exe, path):
    expected = fixture(path, 200)
    cases = [(1, 1), (2, 2), (4, 4), (1, 4)]
    samples = {c: [] for c in cases}
    for i in range(8):
        start = i % len(cases)
        for case in cases[start:] + cases[:start]:
            result = checked(exe, path, expected, *case)
            if i:
                samples[case].append(result)
    print("50 MiB + short final block, one warmup, seven measured passes")
    for (low, high), runs in samples.items():
        ns = median(row[0] for row in runs)
        p95 = median(tail for _, tails, _ in runs for tail in tails)
        print(f"workers {low}..{high}   {ns/1e6:.2f} ms   {50e9/ns:.1f} MiB/s   "
              f"median window p95 {p95/1e3:.1f} us")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--aarch64", action="store_true")
    parser.add_argument("--benchmark", action="store_true")
    opts = parser.parse_args()
    modes = [([], ["--features", "leak-check"]), ([], ["--release", "--strip"])]
    if opts.aarch64:
        qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        if not qemu:
            parser.error("--aarch64 requires qemu-aarch64-static or qemu-aarch64")
        modes.append(([qemu], ["--release", "--target", "aarch64-linux"]))
    with tempfile.TemporaryDirectory(prefix="sweat-adaptive-") as tmp:
        app = Path(tmp)
        (app / "src").mkdir()
        (app / "sweat.json").write_text(json.dumps({
            "name": "sizing_test",
            "dependencies": {"pipeline": {"path": str(ROOT / "packages/pipeline")}},
            "lints": {"unsafe": "forbid", "unused_must_use": "deny"},
        }))
        (app / "src/main.swt").write_text(PROGRAM)
        exe = app / "sizing-test"
        build = [opts.compiler.resolve(), "build", "--human", "--no-cache", "-o", exe]
        data = app / "input"
        empty = app / "empty"
        empty.touch()
        for runner, flags in modes:
            run([*build, app, *flags])
            assert run([*runner, exe]).strip() == "sizing ok"
            run([*build, EXAMPLE, *flags])
            program = [*runner, exe]
            checked(program, empty, (0, 0), 1, 1)
            checked(program, data, fixture(data, 61), 1, 4)
            assert "cannot read" in run([*program, app / "missing", "1", "4"], False)
            assert "expected" in run([*program, data, "1", "17"], False)
            print(f"Adaptive pool and file checks passed ({' '.join(flags)})")
            if opts.benchmark and "--strip" in flags:
                benchmark(program, data)


if __name__ == "__main__":
    main()
