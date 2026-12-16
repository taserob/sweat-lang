"""Stress thread-pool progress, then optionally compare checked native timings."""

import argparse
from pathlib import Path
import shutil
from statistics import median
import subprocess
import tempfile

SOURCES = Path(__file__).resolve().parent / "concurrency"
CHECKSUMS = {
    "mappings": 3456,
    "loop-0-1": 4177920, "loop-0-4": 4177920, "loop-1-4": 523122,
    "loop-2-4": 519592, "queue-1-1": 33550336, "queue-4-1": 33550336,
    "queue-4-4": 536854528, "queue-8-4": 536854528,
}


def build(compiler, source, exe, *flags):
    subprocess.run([compiler.resolve(), "build", SOURCES / source, "--no-cache",
                    "--human", *flags, "-o", exe], check=True, timeout=60)


def stress(exe, *prefix):
    out = subprocess.check_output([*prefix, exe], text=True, timeout=60 if prefix else 15)
    if out.strip() != "stress ok":
        raise RuntimeError(out)


def instrumented(compiler, path):
    source = (SOURCES / "progress.swt").read_text()
    assert source.count("exercise(1, 8)") == 1
    suite = path / "progress.swt"
    for first in range(1, 257, 8):
        suite.write_text(source.replace("exercise(1, 8)", f"exercise({first}, 8)"))
        for flag in ("--race", "--sanitize"):
            subprocess.run([compiler.resolve(), "test", suite, flag, "--human"],
                           check=True, timeout=60)
    print("Checked 256 channel schedules under both detectors")
    for case in ("reactor", "stress"):
        source = (SOURCES / f"{case}.swt").read_text()
        assert source.count("fn main() io {") == 1
        suite = path / f"{case}_test.swt"
        suite.write_text(source.replace("fn main() io {", 'test "' + case + '" {'))
        for flag in ("--race", "--sanitize"):
            subprocess.run([compiler.resolve(), "test", suite, flag, "--human"],
                           check=True, timeout=60)


def invalid_sends(compiler, path):
    source = path / "invalid.swt"
    for argument, detail in [('"wrong"', "element type mismatch"), ("", "takes 1 argument")]:
        source.write_text(f"""use std.thread (SyncChannel)
fn main() io {{
  let q: SyncChannel[Int] = SyncChannel.new(1usize)
  let _ = q.try_send({argument})
}}
""")
        p = subprocess.run([compiler.resolve(), "check", source, "--human"],
                           capture_output=True, text=True, timeout=15)
        if p.returncode == 0 or f"`SyncChannel.try_send` {detail}" not in p.stdout + p.stderr:
            raise RuntimeError(p.stdout + p.stderr)


def measure(args, path):
    compilers = {"candidate": args.compiler}
    if args.baseline_compiler:
        compilers["baseline"] = args.baseline_compiler
    samples = {}
    for name, compiler in compilers.items():
        build(compiler, "throughput.swt", path / name, "--release", "--strip")
        build(compiler, "mappings.swt", path / (name + "-mappings"), "--release", "--strip")
        samples[name] = {k: [] for k in CHECKSUMS}
    order = list(compilers)
    for iteration in range(2 + args.runs):
        for name in order:
            out = subprocess.check_output([path / name], timeout=30, text=True)
            out += subprocess.check_output([path / (name + "-mappings")], timeout=30, text=True)
            checks = {}
            for line in out.splitlines():
                key, ns, value = line.split()
                if key in checks or int(ns) <= 0:
                    raise ValueError(line)
                checks[key] = int(value)
                if iteration >= 2:
                    samples[name][key].append(int(ns) / 1e6)
            if checks != CHECKSUMS:
                raise ValueError(checks)
        order.reverse()
    print(f"Milliseconds over {args.runs} runs after two warmups")
    print("case          candidate median      p95" +
          ("   baseline median      p95  speedup" if args.baseline_compiler else ""))
    rank = (95 * args.runs - 1) // 100
    for key in CHECKSUMS:
        times = sorted(samples["candidate"][key])
        current = median(times)
        row = f"{key:11} {current:17.3f} {times[rank]:8.3f}"
        if "baseline" in samples:
            previous = sorted(samples["baseline"][key])
            old = median(previous)
            row += f" {old:17.3f} {previous[rank]:8.3f} {old/current:7.2f}x"
        print(row)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=SOURCES.parents[1] / "build/sweat-stage2")
    parser.add_argument("--repeat", type=int, default=5)
    parser.add_argument("--aarch64", action="store_true")
    parser.add_argument("--instrumented", action="store_true",
                        help="also check channels, reactor and pool under --race and --sanitize on x86-64 Linux")
    parser.add_argument("--billions", action="store_true",
                        help="also run two billion small allocations on eight threads (Linux x86-64)")
    parser.add_argument("--benchmark", action="store_true")
    parser.add_argument("--baseline-compiler", type=Path)
    parser.add_argument("--runs", type=int, default=7)
    args = parser.parse_args()
    if min(args.repeat, args.runs) < 1:
        parser.error("repeat and runs must be positive")
    with tempfile.TemporaryDirectory(prefix="sweat-concurrency-") as tmp:
        path = Path(tmp)
        invalid_sends(args.compiler, path)
        if args.instrumented:
            instrumented(args.compiler, path)
        if args.billions:
            build(args.compiler, "allocations.swt", path / "allocations", "--release", "--hardened")
            output = subprocess.check_output([path / "allocations"], text=True, timeout=600)
            assert output.splitlines() == [f"allocations {i * 200000000} live 0" for i in range(1, 11)]
            print(output.splitlines()[-1])
        for flag in ("--no-opt", "--release"):
            build(args.compiler, "progress.swt", path / "progress", flag)
            subprocess.run([path / "progress"], check=True, timeout=60)
        reactor = path / "reactor"
        for flags in [("--no-opt", "--features", "leak-check"), ("--release",)]:
            build(args.compiler, "reactor.swt", reactor, *flags)
            for _ in range(args.repeat if "--release" in flags else 1):
                stress(reactor)
        exe = path / "stress"
        build(args.compiler, "stress.swt", exe, "--no-opt", "--features", "leak-check")
        stress(exe)
        build(args.compiler, "stress.swt", exe, "--release")
        for _ in range(args.repeat):
            stress(exe)
        for flags in [("--no-opt", "--features", "leak-check"), ("--release",)]:
            build(args.compiler, "mappings.swt", path / "mappings", *flags)
            for _ in range(args.repeat if "--release" in flags else 1):
                key, ns, total = subprocess.check_output(
                    [path / "mappings"], timeout=30, text=True).split()
                if key != "mappings" or int(ns) <= 0 or int(total) != CHECKSUMS["mappings"]:
                    raise ValueError((key, ns, total))
        if args.aarch64:
            qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
            if not qemu:
                parser.error("--aarch64 requires qemu-aarch64")
            build(args.compiler, "stress.swt", exe, "--release", "--target", "aarch64-linux")
            stress(exe, qemu)
            build(args.compiler, "reactor.swt", reactor, "--release", "--target", "aarch64-linux")
            stress(reactor, qemu)
        print("Shared joins, idle deadlines, one-shot replacement and reactor cleanup passed")
        print("Pool saturation, nested ranges, shutdown races, channel ownership and concurrent mappings passed")
        if args.benchmark or args.baseline_compiler:
            measure(args, path)


if __name__ == "__main__":
    main()
