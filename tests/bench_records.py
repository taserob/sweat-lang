"""Local binary record scans with fixed input, warm cache and per-run heap accounting."""
import argparse
from pathlib import Path
import random
from statistics import median
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
RUST = r'''
use std::alloc::{GlobalAlloc, Layout, System};
use std::io::{self, BufRead, BufReader, Read};
use std::os::fd::AsFd;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

struct Count;
static ALLOCS: AtomicUsize = AtomicUsize::new(0);
#[global_allocator]
static ALLOCATOR: Count = Count;
unsafe impl GlobalAlloc for Count {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        System.dealloc(p, layout)
    }
}
fn main() {
    let file = std::fs::File::from(io::stdin().as_fd().try_clone_to_owned().unwrap());
    let mut input = BufReader::with_capacity(65536, file);
    let mut record = Vec::with_capacity(8192);
    let (mut records, mut total, mut checksum) = (0usize, 0usize, 0usize);
    let before = ALLOCS.load(Ordering::Relaxed);
    let start = Instant::now();
    loop {
        record.clear();
        // At most one excess byte is needed to signal an oversized record.
        let n = input.by_ref().take(8193).read_until(0, &mut record).unwrap();
        assert!(n <= 8192);
        if n == 0 { break; }
        records += 1;
        total += n;
        checksum += record[0] as usize + record[n/2] as usize + record[n-1] as usize;
    }
    let elapsed = start.elapsed().as_nanos();
    let allocations = ALLOCS.load(Ordering::Relaxed) - before;
    println!("{records} {total} {checksum} {allocations} {elapsed}");
}
'''


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", type=Path, default=ROOT / "build/sweat")
    ap.add_argument("--rounds", type=int, default=9)
    args = ap.parse_args()
    if args.rounds < 1:
        ap.error("rounds must be positive")
    with tempfile.TemporaryDirectory(prefix="sweat-records-") as td:
        d = Path(td)
        subprocess.run([args.compiler.resolve(), "build", ROOT / "tests/fixtures/record_bench.swt",
                        "--no-cache", "--human", "--release", "-o", d / "sweat"], check=True, timeout=120)
        (d / "records.rs").write_text(RUST)
        subprocess.run(["rustc", "-O", "-C", "target-cpu=native", d / "records.rs", "-o", d / "rust"],
                       check=True, timeout=120)
        rng = random.Random(1979)
        nonzero = bytes([1]) + bytes(range(1, 256))
        for label, maximum in [("short", 127), ("long", 8192)]:
            total = count = check = 0
            with (d / "input").open("wb") as stream:
                while total < 32 * 1024 * 1024:
                    n = rng.randint(1, maximum)
                    record = rng.randbytes(n - 1).translate(nonzero) + b"\0"
                    stream.write(record)
                    total += n
                    count += 1
                    check += record[0] + record[n // 2] + record[-1]
            names = ["sweat", "rust"]
            samples = {name: [] for name in names}
            for i in range(args.rounds + 1):
                for name in names:
                    with (d / "input").open("rb") as inp:
                        out = subprocess.check_output([d / name], stdin=inp, timeout=30, text=True)
                    records, length, checksum, allocs, ns = map(int, out.split())
                    if (records, length, checksum, allocs) != (count, total, check, 0) or ns <= 0:
                        raise ValueError(f"{name} {label}: {out!r}")
                    if i:
                        samples[name].append(ns)
                names.reverse()
            print(f"{label} {total} bytes {count} records checksum {check}")
            for name, times in samples.items():
                print(f"{name}: {median(times) / 1e6:.3f} ms median, "
                      f"{min(times) / 1e6:.3f}..{max(times) / 1e6:.3f} ms, "
                      f"{total * 1e9 / median(times) / 2**30:.2f} GiB/s, 0 allocations")


if __name__ == "__main__":
    main()
