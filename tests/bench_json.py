"""Measure JSON parsing, serialization or string quoting, excluding I/O."""

import argparse
import json
from pathlib import Path
import random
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


QUOTES = r'''@forbid(unsafe)
module json_quotes
use std.env (args)
use std.io (BufReader, println)
use std.rt (heap_alloc_count, heap_live_count, to_usize)
use std.time (monotonic_ns)

fn run() io {
  let timed = args().len() > 1usize
  var reader = BufReader.new(0)
  let data = reader.read_all_bounded(8388608usize) else panic("input")
  var pos = 0usize
  while pos < data.len() {
    let width = to_usize(data.byte_at(pos)) * 256usize + to_usize(data.byte_at(pos + 1usize))
    pos += 2usize
    assert width <= data.len() - pos
    let value = data.slice(pos, pos + width)
    pos += width
    if !timed {
      println(value.json_quote())
      continue
    }
    let calls = 2500000usize / (width + 10usize)
    var bytes = 0usize
    let before = heap_alloc_count()
    let start = monotonic_ns()
    for _ in 0usize..calls { bytes += value.json_quote().len() }
    let ns = monotonic_ns() - start
    let allocs = heap_alloc_count() - before
    println("{calls} {bytes} {ns} {allocs}")
  }
}

fn main() io {
  run()
  assert heap_live_count() == 0
}
'''


def quote_cases():
    rng = random.Random(4117)
    yield b""
    for width in (1, 2):
        for i in range(1 << (8 * width)):
            yield i.to_bytes(width, "big")
    for offset in range(24):
        for byte in range(256):
            yield b"A" * offset + bytes([byte]) + b"a" * 24
    for _ in range(12500):
        yield rng.randbytes(rng.randrange(128))
    multilingual = b'\0\x7f"\t' + ("🙂水💧é" * 110).encode()
    for length in range(1390):
        yield multilingual[:length]
    yield from (b"\t" * 65535, b"a" * 65535, b"\xff" * 65535, ("😀" * 16000).encode())


def benchmark_quotes(binaries, runs):
    # Length prefixes keep all byte values, including zero and line breaks.
    def pack(values):
        return b"".join(len(v).to_bytes(2, "big") + v for v in values)

    groups = {
        "empty": b"", "short": b"symbol", "label": b"module.message_12345",
        "path": b"src/lib/file_02/parse/string.cpp", "ascii": b"0123456789abcdefghijklmnopqrstuv" * 128,
        "sparse": (b"abc d" + b"1234567890" * 6 + b"\n") * 128, "control": b"\0\t\n\r\0\t" * 128,
        "backslash": b"c:\\data\\folder\\" * 128, "unicode": "💧水🚀🥹é".encode() * 128,
        "mixed": 'hello 😀 test\n☻\0"'.encode() * 128,
    }
    cases = list(quote_cases())
    samples = pack(groups.values())
    data = pack(cases) + samples
    reference = None
    for exe in binaries:
        output = subprocess.check_output([exe], input=data, timeout=30)
        if reference is None:
            lines = output.removesuffix(b"\n").split(b"\n")
            assert len(lines) == len(cases) + len(groups)
            for raw, line in zip(cases + list(groups.values()), lines):
                assert json.loads(line) == raw.decode("utf-8", "replace"), raw[:32]
            lengths = [len(line) for line in lines[len(cases):]]
            reference = output
        else:
            assert output == reference, "JSON string encoding changed between builds"
    print(f"Verified {len(cases):,} byte strings and all {len(groups)} timed inputs")
    results = {(name, exe): [] for name in groups for exe in binaries}
    for trial in range(runs + 2):
        for exe in (binaries if trial % 2 else reversed(binaries)):
            rows = subprocess.check_output([exe, "time"], input=samples, timeout=30).splitlines()
            assert len(rows) == len(groups)
            for name, row, length in zip(groups, rows, lengths):
                calls, size, ns, count = map(int, row.split())
                assert calls > 0 and ns > 0 and size == length * calls
                if trial >= 2:
                    results[name, exe].append((ns / 1e6, count / calls))
    print("case        build    batch ms  allocations per call")
    for (name, exe), records in results.items():
        times, allocations = zip(*records)
        print(f"{name:11} {exe.name:7} {median(times):9.3f} {median(allocations):21.2f}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--baseline-compiler", type=Path)
    parser.add_argument("--runs", type=int, default=7)
    parser.add_argument("--quotes", action="store_true", help="check arbitrary bytes and time String.json_quote")
    opts = parser.parse_args()
    if opts.runs < 1:
        parser.error("runs must be positive")
    with tempfile.TemporaryDirectory(prefix="sweat-json-") as tmp:
        work = Path(tmp)
        source = work / "wide.swt"
        source.write_text(QUOTES if opts.quotes else SOURCE)
        binaries = []
        for name, compiler in [("after", opts.compiler), ("before", opts.baseline_compiler)]:
            if compiler:
                binaries.append(work / name)
                subprocess.run([compiler.resolve(), "build", source, "--no-cache", "--human",
                                "--release", "--strip", "-o", binaries[-1]], check=True, timeout=60)
        if opts.quotes:
            benchmark_quotes(binaries, opts.runs)
            return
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
