"""Measure JSON parsing and serialization at increasing widths, excluding file I/O."""

import argparse
import json
from pathlib import Path
from statistics import median
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = r'''module wide_json
use std.env (args)
use std.fs (read_to_string)
use std.io (println)
use std.json (parse, J_ARR, J_OBJ)
use std.rt (heap_alloc_count, heap_live_count, to_int, to_usize)
use std.time (monotonic_ns)

fn run() io {
  let argv = args()
  let data = read_to_string(argv[1usize]) else panic("input")
  let initial = heap_alloc_count()
  let start = monotonic_ns()
  let doc = parse(data) else panic("invalid JSON")
  let ns = monotonic_ns() - start
  let allocations = heap_alloc_count() - initial
  let root = doc.nodes[to_usize(doc.root)]
  var n = root.items.len()
  if root.kind == J_OBJ {
    n = root.keys.len()
    assert root.vals.len() == n
  } else {
    assert root.kind == J_ARR
  }
  for i in 0usize..n {
    var id = 0
    if root.kind == J_OBJ {
      assert root.keys[i] == "key-{i}"
      id = root.vals[i]
    } else {
      id = root.items[i]
    }
    assert doc.as_int(id).unwrap_or(-1) == to_int(i)
  }
  let before = heap_alloc_count()
  let write_start = monotonic_ns()
  let encoded = doc.serialize()
  let write_ns = monotonic_ns() - write_start
  let write_allocations = heap_alloc_count() - before
  assert encoded == data
  println("{n} {ns} {allocations} {write_ns} {write_allocations}")
}

fn main() io {
  run()
  assert heap_live_count() == 0
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--baseline-compiler", type=Path)
    parser.add_argument("--runs", type=int, default=7)
    opts = parser.parse_args()
    if opts.runs < 1:
        parser.error("runs must be positive")
    with tempfile.TemporaryDirectory(prefix="sweat-json-") as tmp:
        work = Path(tmp)
        source = work / "wide.swt"
        source.write_text(SOURCE)
        binaries = []
        for name, compiler in [("after", opts.compiler), ("before", opts.baseline_compiler)]:
            if compiler:
                binaries.append(work / name)
                subprocess.run([compiler.resolve(), "build", source, "--no-cache", "--human",
                                "--release", "--strip", "-o", binaries[-1]], check=True, timeout=60)
        path = work / "input.json"
        print("shape  width  build      parse ms  allocations   serialize ms  allocations")
        for width in (128, 1024, 4096):
            for shape in ("array", "object"):
                data = list(range(width)) if shape == "array" else {f"key-{i}": i for i in range(width)}
                path.write_text(json.dumps(data, separators=(",", ":")))
                results = {exe: [] for exe in binaries}
                for trial in range(opts.runs + 1):
                    for exe in (binaries if trial % 2 else reversed(binaries)):
                        row = subprocess.check_output([exe, path], text=True, timeout=30)
                        n, elapsed, count, write_ns, write_count = map(int, row.split())
                        if n != width or elapsed <= 0 or write_ns <= 0:
                            raise ValueError(row)
                        if trial:
                            results[exe].append((elapsed / 1e6, count, write_ns / 1e6, write_count))
                for exe, rows in results.items():
                    times, allocations, write_times, write_allocations = zip(*rows)
                    print(f"{shape:6} {width:5}  {exe.name:7} {median(times):10.3f}  {median(allocations):11.0f}"
                          f"  {median(write_times):13.3f}  {median(write_allocations):11.0f}")


if __name__ == "__main__":
    main()
