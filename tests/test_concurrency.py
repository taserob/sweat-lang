"""Stress thread-pool progress, then optionally compare checked native timings."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from bench_workloads import latency_change, latency_summary, paired_interval, validate_interval

SOURCES = Path(__file__).resolve().parent / "concurrency"
CHECKSUMS = {
    "mappings": 3456,
    "loop-0-1": 4177920, "loop-0-4": 4177920, "loop-1-4": 523122,
    "loop-2-4": 519592, "queue-1-1": 33550336, "queue-4-1": 33550336,
    "queue-4-4": 536854528, "queue-8-4": 536854528,
    "empty": 1000000, "nonblocking": 31249875000, "blocking": 31249875000,
}
CHUNK_CHECKSUMS = {"per-item": 2139095040, "per-chunk": 2139095040}


def build(compiler, source, exe, *flags):
    subprocess.run([compiler.resolve(), "build", SOURCES / source, "--no-cache",
                    "--human", *flags, "-o", exe], check=True, timeout=60)


def stress(exe, *prefix):
    out = subprocess.check_output([*prefix, exe], text=True, timeout=60 if prefix else 15)
    if out.strip() != "stress ok":
        raise RuntimeError(out)


def pqc_startup(compiler, path, qemu=None):
    # Each process gets exactly one concurrent first use of these tables.
    exe = path / "pqc_startup"
    target = ["--target", "aarch64-linux"] if qemu else []
    build(compiler, "pqc_startup.swt", exe, "--release", *target)
    for _ in range(8 if qemu else 32):
        stress(exe, *([qemu] if qemu else []))


def instrumented(compiler, path):
    def check(suite, source, *flags):
        suite.write_text(source)
        for flag in flags:
            subprocess.run([compiler.resolve(), "test", suite, flag, "--human"],
                           check=True, timeout=60)

    source = (SOURCES / "progress.swt").read_text()
    assert source.count("exercise(1, 8)") == 1
    suite = path / "progress.swt"
    for first in range(1, 257, 8):
        check(suite, source.replace("exercise(1, 8)", f"exercise({first}, 8)"),
              "--race", "--sanitize")
    print("Checked 256 channel schedules under both detectors")
    for case in ("reactor", "stress", "pqc_startup"):
        source = (SOURCES / f"{case}.swt").read_text()
        suite = path / f"{case}_test.swt"
        combined = source + f'\ntest "{case}" {{ main() }}\n'
        check(suite, combined, "--sanitize")
        if case == "pqc_startup":
            # The full signing trace exceeds --race's byte budget. The
            # security suite runs this workload under Helgrind instead.
            continue
        if case == "reactor":
            check(suite, combined, "--race")
            continue
        # The detector bounds events per process and synchronization locations
        # per test. Give each independent scenario its own trace and leak check.
        # Read the calls from main so the two modes always cover the same cases.
        helpers, body = source.split("fn main() io {")
        calls, final = body.split("  assert heap_live_count() == 0")
        assert calls.strip()
        for call in calls.strip().splitlines():
            call = call.strip()
            assert call.endswith(")") and '"' not in call, call
            check(suite, helpers + f'test "{call}" {{\n  {call}\n  assert heap_live_count() == 0' + final,
                  "--race")


def invalid_sends(compiler, path):
    for method in ("send", "try_send", "try_send_or_return"):
        check_invalid_send(compiler, path, method)
    source = path / "moved.swt"
    source.write_text("""use std.thread (SyncChannel)
resource struct Job { id: Int }
fn main() {
  let q: SyncChannel[Job] = SyncChannel.new(1usize)
  let item = Job(id: 4)
  let _ = q.try_send_or_return(item)
  let _ = item.id
}
""")
    p = subprocess.run([compiler.resolve(), "check", source, "--human"],
                       capture_output=True, text=True, timeout=15)
    if p.returncode == 0 or "E1044" not in p.stdout + p.stderr:
        raise RuntimeError(p.stdout + p.stderr)


def check_invalid_send(compiler, path, method):
    source = path / "invalid.swt"
    for argument, detail in [('"wrong"', "element type mismatch"), ("", "takes 1 argument")]:
        source.write_text(f"""use std.thread (SyncChannel)
fn main() io {{
  let q: SyncChannel[Int] = SyncChannel.new(1usize)
  let _ = q.{method}({argument})
}}
""")
        p = subprocess.run([compiler.resolve(), "check", source, "--human"],
                           capture_output=True, text=True, timeout=15)
        if p.returncode == 0 or f"`SyncChannel.{method}` {detail}" not in p.stdout + p.stderr:
            raise RuntimeError(p.stdout + p.stderr)


def reductions(compiler, path, qemu=None):
    """Check width selection and compare every optimized result to scalar execution."""
    for case, widths in [("reductions", ["four lanes", "two lanes", "two lanes"]),
                         ("reduction_edges", ["four lanes"] * 5)]:
        check_reduction(compiler, path / case, SOURCES / (case + ".swt"), widths, qemu)


def check_reduction(compiler, exe, source, widths, qemu):
    target = ["--target", "aarch64-linux"] if qemu else []
    reference = None
    for flags, expected in [(("--no-opt", "--strip"), []), (("--release", "-g"), []),
                            (("--release", "--strip"), widths)]:
        proc = subprocess.run([compiler.resolve(), "build", source, "--no-cache", *flags,
                               *target, "--opt-notes", "--verify-codegen", "--json", "-o", exe],
                              text=True, capture_output=True, timeout=60)
        if proc.returncode:
            raise RuntimeError(proc.stdout + proc.stderr)
        notes = [json.loads(line) for line in proc.stderr.splitlines() if line.strip()]
        applied = [n for n in notes if n.get("pass") == "unroll-and-jam" and n["status"] == "applied"]
        lanes = sorted(n["detail"].split(", ")[-1] for n in applied)
        assert lanes == expected, (source, flags, target, applied)
        command = [qemu, exe] if qemu else [exe]
        output = subprocess.check_output(command, timeout=30, text=True)
        if reference is None:
            reference = output
            if source.name == "reductions.swt":
                assert output == "reductions ok\n"
        assert output == reference, (source, flags, target, output, reference)


PARMAP_CHECKSUM = 10931240023520374078


def parallel_maps(compiler, path):
    """One and four workers must reproduce scalar chunk outputs exactly."""
    exe = path / "parmap"
    build(compiler, "parmap.swt", exe, "--release", "--strip")
    expected = {key: PARMAP_CHECKSUM for key in ("scalar", "par1", "par4")}
    for extra in ([], ["--swap"]):
        out = subprocess.check_output([exe, *extra], timeout=60, text=True)
        checked_times(out, expected)


def invalid_ranges(compiler, path):
    source = path / "invalid_range.swt"
    exe = path / "invalid_range"
    sizing = "parallel range needs positive lanes and chunks"
    cases = [
        ("parallel_chunks(1usize, 0usize, 0usize, fn(a: USize, b: USize) -> Int { 1 })",
         "parallel chunk width must be positive"),
        ("ParallelRange.new(0usize, 0usize, 4usize, fn(i: USize) -> Int { 1 })", sizing),
        ("ParallelRange.new(9usize, 4usize, 0usize, fn(i: USize) -> Int { 1 })", sizing),
    ]
    for call, detail in cases:
        source.write_text("use std.thread (ParallelRange, parallel_chunks)\n"
                          f"fn main() io {{ let _ = {call} }}\n")
        build(compiler, source, exe, "--release")
        ran = subprocess.run([exe], capture_output=True, text=True, timeout=10)
        if ran.returncode != 101 or detail not in ran.stderr:
            raise RuntimeError((call, ran))


def checked_times(out, expected):
    checks = {}
    times = {}
    for line in out.splitlines():
        key, ns, value = line.split()
        if key in checks or int(ns) <= 0:
            raise ValueError(line)
        checks[key] = int(value)
        times[key] = int(ns) / 1e6
    if checks != expected:
        raise ValueError((checks, expected))
    return times


def measure(args, path, programs, expected, baseline=None):
    compilers = {"candidate": args.compiler}
    if baseline:
        compilers["baseline"] = baseline
    samples = {}
    for name, compiler in compilers.items():
        for program in programs:
            build(compiler, program + ".swt", path / f"{name}-{program}", "--release", "--strip")
        samples[name] = {k: [] for k in expected}
    order = list(compilers)
    for iteration in range(2 + args.runs):
        for name in order:
            out = ""
            for program in programs:
                cmd = [path / f"{name}-{program}"]
                if program == "chunks" and iteration % 2:
                    cmd.append("--chunks-first")
                out += subprocess.check_output(cmd, timeout=30, text=True)
            times = checked_times(out, expected)
            if iteration >= 2:
                for key, ms in times.items():
                    samples[name][key].append(ms)
        order.reverse()
    print(f"Milliseconds over {args.runs} runs after two warmups")
    intervals = baseline and args.paired_interval
    print("case          candidate median      p95" +
          ("   baseline median      p95  speedup" if baseline else "") +
          ("  latency Δ   paired 95% interval" if intervals else ""))
    for key in expected:
        times = samples["candidate"][key]
        current, p95 = latency_summary(times)
        row = f"{key:11} {current:17.3f} {p95:8.3f}"
        if "baseline" in samples:
            previous = samples["baseline"][key]
            old, old_p95 = latency_summary(previous)
            row += f" {old:17.3f} {old_p95:8.3f} {old/current:7.2f}x"
            if intervals:
                lo, hi = paired_interval(previous, times, 1)
                row += f" {latency_change(old, current):+9.1f}%   [{lo:+.1f}%, {hi:+.1f}%]"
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
    parser.add_argument("--paired-interval", action="store_true",
                        help="estimate a 95%% bootstrap interval with --baseline-compiler and at least 10 runs")
    parser.add_argument("--runs", type=int, default=7)
    args = parser.parse_args()
    if min(args.repeat, args.runs) < 1:
        parser.error("repeat and runs must be positive")
    validate_interval(parser, args)
    with tempfile.TemporaryDirectory(prefix="sweat-concurrency-") as tmp:
        path = Path(tmp)
        invalid_sends(args.compiler, path)
        invalid_ranges(args.compiler, path)
        reductions(args.compiler, path)
        parallel_maps(args.compiler, path)
        pqc_startup(args.compiler, path)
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
                out = subprocess.check_output([path / "mappings"], timeout=30, text=True)
                checked_times(out, {"mappings": CHECKSUMS["mappings"]})
        if not (args.benchmark or args.baseline_compiler):
            poll = {k: CHECKSUMS[k] for k in ("empty", "nonblocking", "blocking")}
            for case, expected in (("poll", poll), ("chunks", CHUNK_CHECKSUMS)):
                build(args.compiler, case + ".swt", path / case, "--release", "--strip")
                checked_times(subprocess.check_output([path / case], timeout=30, text=True), expected)
        if args.aarch64:
            qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
            if not qemu:
                parser.error("--aarch64 requires qemu-aarch64")
            reductions(args.compiler, path, qemu)
            pqc_startup(args.compiler, path, qemu)
            build(args.compiler, "stress.swt", exe, "--release", "--target", "aarch64-linux")
            stress(exe, qemu)
            build(args.compiler, "reactor.swt", reactor, "--release", "--target", "aarch64-linux")
            stress(reactor, qemu)
        print("Shared joins, idle deadlines, one-shot replacement and reactor cleanup passed")
        print("Concurrent first use of Ed25519, SHA-2, SHA-3 and AES-GCM passed")
        print("Pool saturation, nested ranges, shutdown races, channel ownership and concurrent mappings passed")
        if args.benchmark or args.baseline_compiler:
            measure(args, path, ("throughput", "mappings", "poll"), CHECKSUMS, args.baseline_compiler)
            # Earlier compilers lack parallel_chunks. Compare both APIs on the same pool.
            print("Current compiler, four workers, 16,777,216 items, 1,024 items per chunk")
            measure(args, path, ("chunks",), CHUNK_CHECKSUMS)


if __name__ == "__main__":
    main()
