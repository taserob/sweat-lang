"""Exercise bounded pools and measure record churn and full-buffer reuse."""
import argparse
from pathlib import Path
import shutil
from statistics import median
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "packages/pool"
N = 200_000


def run(*args):
    proc = subprocess.run(args, capture_output=True, text=True, timeout=90, cwd=ROOT)
    assert proc.returncode == 0, (args, proc.returncode, proc.stdout, proc.stderr)
    return proc.stdout


def measure(command):
    rows = {}
    for line in run(*command).splitlines():
        label, checksum, allocs, ns = line.split()
        rows[label] = (int(checksum), int(allocs), int(ns))
    # One cycle visits every slot exactly once. The last 1,024 inserted
    # records remain live, so the records consumed have IDs 0 through N-1.
    expected = sum(i * 12 + (i & 65535) for i in range(N))
    for name in ("boxes", "weak", "remove_insert", "recycle"):
        assert rows[name][0] == expected, rows
    # Each of 64 columns visits every byte twice. Two bytes are sampled.
    for name in ("fresh", "frame"):
        assert rows[name][0] == 64 * 2 * 2 * sum(range(256)), rows
    for name in ("remove_insert", "recycle", "frame"):
        assert rows[name][1] == 0, rows
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--benchmark", action="store_true")
    parser.add_argument("--aarch64", action="store_true", help="run cross-built stress binary with QEMU")
    args = parser.parse_args()
    compiler = args.compiler.resolve()
    print(run(compiler, "test", PACKAGE, "--features", "leak-check", "--human"), end="")
    with tempfile.TemporaryDirectory() as temp:
        exe = Path(temp) / "stress"

        def build(*flags):
            run(compiler, "build", PACKAGE / "bench", "--no-cache", "--human", *flags, "-o", exe)

        build("--no-opt", "--features", "leak-check")
        measure([exe])
        build("--release")
        measure([exe])
        print("Pool checks passed for debug and release, including four concurrent owners")
        if args.benchmark:
            runs = [measure([exe]) for _ in range(7)]
            print("Median of seven timed runs after one warmup")
            for name in runs[0]:
                ns = median(r[name][2] for r in runs)
                allocs = median(r[name][1] for r in runs)
                print(f"{name:15} {ns / 1e6:9.3f} ms  {allocs:7} allocations")
        if args.aarch64:
            qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
            if not qemu:
                parser.error("--aarch64 requires qemu-aarch64-static or qemu-aarch64")
            build("--release", "--features", "leak-check", "--target", "aarch64-linux")
            measure([qemu, exe])
            print("Pool checks passed for AArch64 under QEMU")


if __name__ == "__main__":
    main()
