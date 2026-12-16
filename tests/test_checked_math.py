"""Checked Int operations against unbounded Python integers and optional optimized Rust."""
import argparse
from pathlib import Path
import shutil
import statistics
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests/fixtures"
MIN = -(1 << 63)
MAX = (1 << 63) - 1
EDGES = [MIN, MIN + 1, MIN + 2, -(1 << 62), -(1 << 32), -3037000500, -3037000499,
         -2147483649, -2147483648, -2147483647, -3, -2, -1, 0, 1, 2, 3, 2147483647,
         2147483648, 3037000499, 3037000500, 4294967295, 4294967296, 1 << 62,
         MAX - 2, MAX - 1, MAX]

RUST = """
use std::time::Instant;
fn main() {
    let mut seed = 0x41cebeefu64;
    let mut checksum = 0i64;
    let start = Instant::now();
    for i in 0..2000000i64 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let a = seed as i64;
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let mut b = seed as i64;
        if i & 1 == 0 { b %= 31; }
        let add = a.checked_add(b).unwrap_or(11);
        let sub = a.checked_sub(b).unwrap_or(13);
        let mul = a.checked_mul(b).unwrap_or(17);
        let div = a.checked_div(b).unwrap_or(19);
        let rem = a.checked_rem(b).unwrap_or(23);
        let neg = a.checked_neg().unwrap_or(29);
        let mag = a.checked_abs().unwrap_or(31);
        checksum = checksum.wrapping_add(add ^ sub ^ mul ^ div ^ rem ^ neg ^ mag);
    }
    println!("{} {}", start.elapsed().as_nanos(), checksum);
}
"""

WASI = """
const {WASI} = require('node:wasi');
const mod = new WebAssembly.Module(require('node:fs').readFileSync(process.argv[1]));
const wasi = new WASI({version: 'preview1', returnOnExit: true});
process.exitCode = wasi.start(new WebAssembly.Instance(mod, wasi.getImportObject()));
"""


def run(*args):
    return subprocess.check_output(args, text=True, timeout=90).strip()


def build(compiler, src, exe, *flags):
    run(compiler, "build", FIX / src, "--human", "--no-cache", "-o", exe, *flags)


def signed(x):
    return ((x - MIN) % (1 << 64)) + MIN


def remainder(value, modulus):
    return value % (modulus if value >= 0 else -modulus)


def pairs():
    for x in EDGES:
        for y in EDGES:
            yield x, y
    seed = 0x41CEBEEF
    for _ in range(2048):
        x = signed(seed * 6364136223846793005 + 1442695040888963407)
        seed = signed(x * 6364136223846793005 + 1442695040888963407)
        yield x, seed
        yield x, remainder(seed, 31)
        yield remainder(x, 1 << 31), remainder(seed, 1 << 31)


def expected(x, y):
    quot = rem = None
    if y and (x, y) != (MIN, -1):
        quot = abs(x) // abs(y)
        if (x < 0) != (y < 0):
            quot = -quot
        rem = x - quot * y
    values = (x, y, x + y, x - y, x * y, quot, rem, -x, abs(x))
    return " ".join(str(n) if n is not None and MIN <= n <= MAX else "_" for n in values)


def regression(compiler, work):
    qemu = shutil.which("qemu-aarch64") or shutil.which("qemu-aarch64-static")
    node = shutil.which("node")
    rows = [expected(a, b) for a, b in pairs()]
    for name, flags, runner in [
        ("debug", ["--no-opt"], []),
        ("release", ["--release"], []),
        ("arm64", ["--release", "--target", "aarch64-linux"], [qemu]),
        ("wasm32", ["--release", "--target", "wasm32"], [node, "--no-warnings", "-e", WASI]),
    ]:
        exe = work / name
        build(compiler, "checked_math.swt", exe, *flags)
        if runner and not runner[0]:
            print(f"{name} compiled, no runner available")
            continue
        got = run(*runner, exe).splitlines()
        assert len(got) == len(rows), (name, len(got), len(rows))
        for result, want in zip(got, rows):
            assert result == want, (name, result, want)
        print(f"{name} passed {len(rows)} pairs × 7 checked operations, no heap allocations")


def constant_divisors():
    return sorted({3, 7, 10, 31, 127, 1000, 1000000007, 2147483647}
                  | {2**k + offset for k in range(2, 31) for offset in (-1, 1)})


def constant_division(compiler, work):
    # Exercise the high-half multiply with exact multiples and adjacent
    # dividends, every reciprocal shift and both signed endpoints.
    divisors = constant_divisors()
    source = work / "constants.swt"
    lines = ["use std.io (println)", "fn check(a: Int) io {"]
    for d in divisors:
        lines.append(f'  println("{{a / {d}}} {{a % {d}}}")')
    lines.extend(["}", "fn main() io {"])
    values = EDGES + [x for d in divisors for x in (d, -d, MAX // d * d, -(MAX // d * d))]
    expected_rows = []
    for x in values:
        lines.append("  check(" + ("Int.min" if x == MIN else str(x)) + ")")
        for d in divisors:
            r = remainder(x, d)
            expected_rows.append(f"{(x-r)//d} {r}")
    source.write_text("\n".join([*lines, "}"]) + "\n")
    exe = work / "constants"
    build(compiler, source, exe, "--release")
    rows = run(exe).splitlines()
    assert len(rows) == len(expected_rows)
    for i, (got, want) in enumerate(zip(rows, expected_rows)):
        assert got == want, (values[i // len(divisors)], divisors[i % len(divisors)], got, want)
    print(f"passed {len(rows)} constant quotient and remainder pairs")


def benchmark(compiler, work):
    source = work / "reference.rs"
    source.write_text(RUST)
    print(run("rustc", "--version"))
    rust, sweat = work / "rust", work / "sweat"
    run("rustc", "-O", "-C", "strip=symbols", source, "-o", rust)
    build(compiler, "checked_math_bench.swt", sweat, "--release", "--strip")
    native = work / "rust-native"
    run("rustc", "-O", "-Ctarget-cpu=native", "-Cstrip=symbols", source, "-o", native)
    order = [sweat, rust, native]
    results = {exe: [] for exe in order}
    for i in range(22):
        order = order[1:] + order[:1]
        for exe in order:
            ns, checksum = map(int, run(exe).split())
            assert ns > 0 and checksum == 7273608827842315011, (exe, ns, checksum)
            if i:
                results[exe].append(ns)
    for exe, samples in results.items():
        print(f"{exe.name} {statistics.median(samples)/2000000:.3f} ns/pair, "
              f"{exe.stat().st_size:,} executable bytes, raw ns {samples}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--bench", action="store_true", help="compare against rustc -O")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Python assertions required")
    with tempfile.TemporaryDirectory() as tmp:
        regression(args.compiler.resolve(), Path(tmp))
        constant_division(args.compiler.resolve(), Path(tmp))
        if args.bench:
            benchmark(args.compiler.resolve(), Path(tmp))
