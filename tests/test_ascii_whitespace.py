"""Check lazy byte ranges against Rust, and optionally time field scans."""
import argparse
from pathlib import Path
import random
import re
import statistics
import subprocess
import tempfile

from test_backends import QEMU, run_wasm_wasi

ROOT = Path(__file__).resolve().parents[1]
SEPARATOR = "🧵"
FIELD = re.compile(rb"[^\t\n\f\r ]+")

CHECK = r'''
@forbid(unsafe)
module check
use std.strings (split_ascii_whitespace)
use std.io (println)
use std.rt (heap_alloc_count, heap_live_count)

fn check(text: String) io {
  let before = heap_alloc_count()
  var fields = split_ascii_whitespace(text)
  var copy = fields
  let count = copy.count()
  assert copy.count() == 0usize && copy.next_range().is_none()
  assert heap_alloc_count() == before
  var owned = fields
  var seen = 0usize
  loop {
    let prior = heap_alloc_count()
    let (lo, hi) = fields.next_range() else { break }
    assert heap_alloc_count() == prior
    assert lo < hi && hi <= text.len()
    let token = owned.next() else panic("missing token")
    assert token == text.slice(lo, hi)
    seen += 1usize
    if seen == 1usize {
      var suffix = fields
      assert suffix.count() == count - seen
      assert suffix.next().is_none()
    }
    println("{lo} {hi}")
  }
  assert seen == count && owned.next().is_none()
  assert fields.next().is_none() && fields.next_range().is_none()
  println("-")
}
fn run() io {
  for text in "CORPUS".split("🧵") { check(text) }
  var it = split_ascii_whitespace("temp" + " \0文\tnext")
  assert it.next().unwrap_or("") == "temp"
  let (lo, hi) = it.next_range() else panic("missing range")
  assert lo == 5usize && hi == 9usize
  assert it.next().unwrap_or("") == "next" && it.count() == 0usize
  var joined = ""
  for word in split_ascii_whitespace(" x \n  y\t") { joined = joined + word }
  assert joined == "xy"
}
fn main() io {
  run()
  assert heap_live_count() == 0
}
'''

RUST = r'''
use std::time::Instant;

// Build this separately so allocation instrumentation never changes the timed baseline.
#[cfg(alloc_check)]
mod counter {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::atomic::{AtomicUsize, Ordering};
    pub static ALLOCS: AtomicUsize = AtomicUsize::new(0);
    struct Counter;
    #[global_allocator]
    static GLOBAL: Counter = Counter;
    unsafe impl GlobalAlloc for Counter {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            ALLOCS.fetch_add(1, Ordering::Relaxed);
            unsafe { System.alloc(layout) }
        }
        unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
            unsafe { System.dealloc(p, layout) }
        }
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let data = std::fs::read_to_string(args.next().unwrap()).unwrap();
    match args.next().as_deref() {
        Some(mode) => {
            let count_only = mode == "count";
            #[cfg(alloc_check)]
            let before = counter::ALLOCS.load(std::sync::atomic::Ordering::Relaxed);
            let start = Instant::now();
            let mut total = 0usize;
            let mut count = 0usize;
            if count_only {
                count = data.split_ascii_whitespace().count();
            } else {
                for token in data.split_ascii_whitespace() {
                    count += 1;
                    total += token.len();
                }
            }
            #[cfg(alloc_check)]
            assert_eq!(before, counter::ALLOCS.load(std::sync::atomic::Ordering::Relaxed));
            println!("{} {count} {total}", start.elapsed().as_nanos());
        }
        None => {
            for text in data.split('🧵') {
                for field in text.split_ascii_whitespace() {
                    let lo = field.as_ptr() as usize - text.as_ptr() as usize;
                    println!("{} {}", lo, lo + field.len());
                }
                println!("-");
            }
        }
    }
}
'''

BENCH = r'''
@forbid(unsafe)
module bench
use std.rt (heap_live_count, heap_alloc_count)
use std.env (args)
use std.fs (read_to_string)
use std.time (monotonic_ns)
use std.io (println)
use std.strings (split_ascii_whitespace)

fn run(text: String, count_only: Bool) io {
  let before = heap_alloc_count()
  let start = monotonic_ns()
  var it = split_ascii_whitespace(text)
  var total = 0usize
  var count = 0usize
  if count_only {
    count = it.count()
  } else {
    loop {
      let (lo, hi) = it.next_range() else { break }
      total += hi - lo
      count += 1usize
    }
  }
  let ns = monotonic_ns() - start
  let allocs = heap_alloc_count() - before
  assert allocs == 0u64
  println("{ns} {count} {total}")
}
fn main() io {
  run(read_to_string(args()[1]) else panic("read failed"), args()[2] == "count")
  assert heap_live_count() == 0
}
'''


def cases():
    yield ""
    yield " \t\n\f\r"
    yield "\0\v\u00a0\u2003\u2028\u3000"
    for lane in range(8):
        for c in range(128):
            yield "a" * lane + chr(c) + "!\0" + "中\tword  \n"
    for n in range(33):
        yield "x" * n
        yield " " * n
        yield " \t\r\n\f\0\vΩ" * n
    rng = random.Random(10911)
    for _ in range(512):
        yield "".join(rng.choices("ab!9\0\t\n\v\f\r  中☀\u00a0", k=rng.randrange(128)))
    yield "\n" * 8193 + "a" * 8193 + "\t" * 4096 + "é"
    yield ""


def build(compiler, work, code, name, *flags):
    src = work / (name + ".swt")
    out = work / name
    src.write_text(code)
    subprocess.run([compiler, "build", src, "--no-cache", "--human", *flags, "-o", out],
                   check=True, timeout=60)
    return out


def check(compiler, work, rust):
    rows = list(cases())
    data = SEPARATOR.join(rows)
    literal = "".join(f"\\u{{{ord(c):x}}}" if ord(c) < 32 or c in '\\"{}' else c for c in data)
    expected = []
    for row in rows:
        expected.extend(f"{m.start()} {m.end()}" for m in FIELD.finditer(row.encode()))
        expected.append("-")
    if rust:
        (work / "cases").write_text(data)
        actual = subprocess.check_output([rust, work / "cases"], timeout=30, text=True)
        assert actual.splitlines() == expected
        print(f"PASS Rust reference, {len(rows)} cases")
    for label, flags in [("debug", ["--no-opt", "--features", "leak-check"]),
                         ("release", ["--release"]), ("portable", ["--release", "--no-simd"]),
                         ("arm64", ["--release", "--target", "aarch64"]),
                         ("wasm", ["--release", "--target", "wasm32"])]:
        binary = build(compiler, work, CHECK.replace("CORPUS", literal), "check", *flags)
        if label == "wasm":
            result = run_wasm_wasi(str(binary))
            assert result.returncode == 0, result.stderr
            actual = result.stdout
        else:
            prefix = [QEMU] if label == "arm64" else []
            actual = subprocess.check_output([*prefix, binary], timeout=60, text=True)
        for n, (got, want) in enumerate(zip(actual.splitlines(), expected, strict=True)):
            assert got == want, (label, n, got, want)
        print(f"PASS {label}, {len(rows)} cases")


def benchmark(compiler, work, rust):
    sweat = build(compiler, work, BENCH, "bench", "--release")
    source = work / "input"
    measured = work / "rust_allocs"
    subprocess.run(["rustc", "-O", "--cfg", "alloc_check", work / "ref.rs", "-o", measured],
                   check=True)
    rng = random.Random(1829)
    variable = "".join(rng.choice(["Ω", "asset", "東京", "x", "verb", "雪", "z" * 30])
                       + rng.choice([" ", " ", "\t", "   ", "\r\n", "\f"])
                       for _ in range(1024)).encode()
    for label, block in [
        ("words", b"alpha beta gamma delta\r\n"), ("dense", b"a b c "),
        ("long", b"a" * 130 + b"\t"), ("whitespace", b"   \t \f   "),
        ("mixed", b"x" * 48 + b"\r\nword      hello\tx  "),
        ("controls", b"x\x00\x0by z \t\n"), ("variable", variable),
    ]:
        copies = 8 * 1024 * 1024 // len(block)
        source.write_bytes(block * copies)
        fields = FIELD.findall(block)
        count = len(fields) * copies
        for mode in ("count", "ranges"):
            size = 0 if mode == "count" else sum(map(len, fields)) * copies
            _, got, total = map(int, subprocess.check_output([measured, source, mode], timeout=30).split())
            assert (got, total) == (count, size)
            samples = {sweat: [], rust: []}
            for trial in range(10):
                for exe in (samples if trial % 2 else reversed(samples)):
                    ns, got, total = map(int, subprocess.check_output(
                        [exe, source, mode], timeout=30).split())
                    assert (got, total) == (count, size)
                    if trial:
                        samples[exe].append(ns)
            a, b = (statistics.median(times) / 1e6 for times in samples.values())
            print(f"{label:12} {mode:6} Sweat {a:.3f} ms Rust {b:.3f} ms "
                  f"Rust/Sweat {b/a:.2f}x allocations 0/0")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--rust", action="store_true", help="also compare to rustc -O")
    parser.add_argument("--benchmark", action="store_true", help="time both languages")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        rust = None
        if args.rust or args.benchmark:
            rust = work / "reference"
            (work / "ref.rs").write_text(RUST)
            subprocess.run(["rustc", "-O", work / "ref.rs", "-o", rust], check=True)
        check(args.compiler, work, rust)
        if args.benchmark:
            benchmark(args.compiler, work, rust)
