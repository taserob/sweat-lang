#!/usr/bin/env python3
"""Compile the native Linux profiler and validate its command and accounting behavior."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "apps" / "sprof"


def compile_app(compiler, target, *flags, app=APP):
    subprocess.run([compiler, "build", app, "--release", "--strip", "--no-cache",
                    *flags, "-o", target, "--human"], check=True, cwd=ROOT, timeout=60)
    headers = subprocess.check_output(["readelf", "-lW", target], text=True)
    assert "INTERP" not in headers and " RWE " not in headers, headers
    assert any("GNU_STACK" in line and " RW " in line for line in headers.splitlines()), headers


def median(values):
    # Keep both middle values exact even above 2**53.
    ordered = sorted(values)
    n = len(ordered)
    return (ordered[(n - 1) // 2] + ordered[n // 2]) // 2


def check_stats(command, runs):
    samples = command["samples"]
    assert len(samples) == runs
    for sample in samples:
        assert all(type(value) is int and value >= 0 for value in sample.values()), sample
        assert sample["exit_code"] == sample["signal"] == 0
    times = sorted(s["wall_ns"] for s in samples)
    assert times[0] > 0
    expected = {
        "min_wall_ns": times[0],
        "max_wall_ns": times[-1],
        "p95_wall_ns": times[(runs * 95 - 1) // 100],
        "p99_wall_ns": times[(runs * 99 - 1) // 100],
        "peak_rss_kib": max(s["peak_rss_kib"] for s in samples),
        "median_cpu_us": median(s["user_us"] + s["system_us"] for s in samples),
    }
    for key in ["wall_ns", "user_us", "system_us", "minor_faults", "major_faults",
                "input_blocks", "output_blocks", "voluntary_switches", "involuntary_switches"]:
        expected["median_" + key] = median(s[key] for s in samples)
    assert expected == command["summary"], (expected, command["summary"])


def check_fixed_samples(compiler, root):
    # Exercise selection on tied, shuffled, sorted and reverse-sorted data
    # without launching a process per sample or relying on kernel counters.
    app = root / "fixture"
    shutil.copytree(APP / "src", app / "src")
    shutil.copy(APP / "sweat.json", app)
    (app / "src/main.swt").write_text("""module sprof.main
use sprof.linux (Sample)
use sprof.report (report)
use std.io (println)
use std.rt (heap_live_count, to_u64)

fn main() io {
  for n in [1usize, 2usize, 15usize, 16usize, 17usize, 42usize, 257usize, 1024usize] {
    var data: List[Sample] = List.with_capacity(n)
    var seed = 42u64
    for i in 0usize..n {
      let v = to_u64(i)
      seed = (seed * 16807u64) % 2147483647u64
      let x = seed % to_u64(n)
      let high = 18446744073709551615u64
      let blocks = if i < n / 2usize { 0u64 } else { high }
      // Put the upper median at the pivot with an unsorted lower partition.
      let split = if i > 0usize && i < n / 2usize { to_u64(n / 2usize - i) } else { v }
      data.push(Sample(wall_ns: x + 1u64, user_us: x, system_us: v, peak_rss_kib: v,
        minor_faults: 0u64, major_faults: high - x, input_blocks: x % 3u64,
        output_blocks: blocks,
        voluntary_switches: to_u64(n) - v, involuntary_switches: split, exit_code: 0i32, signal: 0i32))
    }
    println(report(List.from([data]), 0usize, true))
    if n == 1usize {
      var s = data[0usize]
      var times: List[Sample] = List.empty()
      for ns in [1u64, 10u64, 11u64, 12u64, 13u64, 14u64, 15u64, 16u64, 100u64] {
        s.wall_ns = ns
        times.push(s)
      }
      s.wall_ns = 0u64
      let zero = List.filled(times.len(), s)
      let groups = List.from([times, zero, times])
      println(report(groups, 0usize, true))
    }
  }
  assert heap_live_count() == 0
}
""")
    binary = root / "report"
    compile_app(compiler, binary, app=app)
    reports = subprocess.check_output([binary], cwd=root, timeout=30).splitlines()
    # B has a zero median. C must still compare against A, with exact ties.
    comparison = json.loads(reports.pop(1))
    assert comparison["median_wall_ratio_a_over_b"] is None
    assert [s["outliers"] for s in comparison["statistics"]] == [2, 0, 2]
    b, c = comparison["comparisons"]
    assert b["candidate"] == "B" and b["median_wall_ratio"] is None and b["mann_whitney_u"] == 0
    assert c["candidate"] == "C" and c["median_wall_ratio"] == 1 and c["mann_whitney_u"] == 40.5
    for line, n in zip(reports, (1, 2, 15, 16, 17, 42, 257, 1024), strict=True):
        command = json.loads(line)["commands"][0]
        check_stats(command, n)
        assert [s["peak_rss_kib"] for s in command["samples"]] == list(range(n))


def checks(compiler, root):
    check_fixed_samples(compiler, root)
    binary = root / "sprof"
    compile_app(compiler, binary)

    def run(*args, code=0, data=b"", env=None):
        proc = subprocess.run([binary, *args], input=data, capture_output=True, env=env,
                              cwd=root, timeout=30)
        assert proc.returncode == code, (args, proc.returncode, proc.stdout, proc.stderr)
        return proc

    assert b"Usage:" in run("--help").stdout
    assert run("--version").stdout.startswith(b"sprof ")
    for bad_args in [[], ["--"], ["--other"], ["-o"], ["-w", "-1", "true"],
                     ["--runs", "0", "true"], ["-n", "10001", "true"], ["--runs"],
                     ["-n", "18446744073709551616", "true"], ["--compare", "true"],
                     ["--compare", ":::", "true"], ["--compare", "true", ":::"]]:
        assert b"sprof:" in run(*bad_args, code=2).stderr, bad_args

    # Preserve argument boundaries and standard streams, even when the child
    # writes enough output to fill a pipe. The report goes to a separate file.
    values = ["", "with spaces", "--json", ":::", "line\nbreak", "é", "$(touch should-not-exist)"]
    output = root / "with spaces.json"
    output.write_text("previous report")
    child = """import json, os, sys
print(json.dumps([sys.argv[1:], sys.stdin.read(), os.environ['SPROF_TEST']]))
print("a" * 131072, file=sys.stderr)
"""
    proc = run("--json", "--output", output, "--", sys.executable, "-c", child, *values,
               data=b"input\n", env={**os.environ, "SPROF_TEST": "env"})
    assert json.loads(proc.stdout) == [values, "input\n", "env"]
    assert proc.stderr == b"a" * 131072 + b"\n"
    assert not (root / "should-not-exist").exists()
    check_stats(json.loads(output.read_bytes())["commands"][0], 1)

    # Reopen regular files before each invocation. A pipe or a path that
    # aliases the report must never be used as the repeatable input file.
    source = root / "input"
    blob = b"binary input\0\x00\xff\r\n" * 2000
    source.write_bytes(blob)
    proc = run("-n", "3", "--warmup", "1", "--json", "--compare", "--input",
               source, "cat", ":::", "cat", data=b"ignored")
    assert proc.stdout == blob * 8
    for command in json.loads(proc.stderr)["commands"]:
        check_stats(command, 3)
    os.mkfifo(root / "fifo")
    run("-i", "fifo", "true", code=125)
    run("-i", "missing", "true", code=125)
    run("-i", "missing", "-o", output, "--json", "true", code=125)
    assert json.loads(output.read_bytes())["errno"] == 2
    run("-i", "missing", "-o", "missing", "true", code=2)
    assert not (root / "missing").exists()
    run("-i", "./input", "-o", source, "true", code=2)
    run("-o", "fifo", "true", code=2)
    assert source.read_bytes() == blob

    # Validate the measured Linux rusage fields against the same child before
    # it exits. Its final process teardown can add to these counters.
    child = """import json, os, resource, time
data = bytearray(16 * 1024 * 1024)
with open("data.bin", "wb") as f:
    f.write(memoryview(data)[:65536])
    f.flush()
    os.fsync(f.fileno())
time.sleep(.012)
r = resource.getrusage(resource.RUSAGE_SELF)
print(json.dumps(dict(peak_rss_kib=r.ru_maxrss, minor_faults=r.ru_minflt,
    major_faults=r.ru_majflt, input_blocks=r.ru_inblock, output_blocks=r.ru_oublock,
    voluntary_switches=r.ru_nvcsw, involuntary_switches=r.ru_nivcsw,
    user_us=int(r.ru_utime * 1e6), system_us=int(r.ru_stime * 1e6))))
"""
    proc = run("--json", "--", sys.executable, "-c", child)
    measured = json.loads(proc.stderr)["commands"][0]["samples"][0]
    assert measured["wall_ns"] >= 12_000_000, measured
    assert measured["peak_rss_kib"] >= 16 * 1024 and measured["minor_faults"] > 0, measured
    for key, minimum in json.loads(proc.stdout).items():
        assert measured[key] >= minimum, (key, minimum, measured)

    # Two commands run in alternating order, warmups excluded from aggregates.
    proc = run("--compare", "--json", "--warmup", "1", "-n", "22", "--",
               "printf", "A", ":::", "printf", "B")
    assert proc.stdout == b"ABBA" * 11 + b"AB", proc.stdout
    result = json.loads(proc.stderr)
    assert result["ok"] and result["warmups"] == 1 and result["runs"] == 22, result
    a, b = result["commands"]
    assert a["label"] == "A" and b["label"] == "B"
    for command in (a, b):
        check_stats(command, 22)
    ratio = a["summary"]["median_wall_ns"] / b["summary"]["median_wall_ns"]
    assert abs(result["median_wall_ratio_a_over_b"] - ratio) <= 1e-6, result

    # PATH fallback skips non-executable files. Exit status, signals, and
    # profiler errors stay distinguishable in reports.
    blocked = root / "true"
    blocked.write_text("no")
    proc = run("true", env={**os.environ, "PATH": f"{root}:/usr/bin:/bin"})
    assert b"Peak RSS" in proc.stderr and b"p99" in proc.stderr
    assert json.loads(run("--json", blocked, code=126).stderr)["errno"] == 13
    assert json.loads(run("--json", "does-not-exist-sprof", code=127).stderr)["errno"] == 2
    proc = run("--json", "-w", "2", "-n", "4", "--", sys.executable, "-c",
               'print("stop"); raise SystemExit(37)', code=37)
    failed = json.loads(proc.stderr)
    assert not failed["ok"] and failed["phase"] == "warmup" and failed["attempt"] == 1
    assert failed["sample"]["exit_code"] == 37 and proc.stdout == b"stop\n"
    proc = run("--json", "--compare", "-n", "2", "true", ":::", sys.executable, "-c",
               "import os, signal; os.kill(os.getpid(), signal.SIGTERM)", code=143)
    failed = json.loads(proc.stderr)
    assert failed["label"] == "B" and failed["phase"] == "run"
    assert failed["sample"]["signal"] == 15 and failed["sample"]["exit_code"] == -1
    assert b"cannot write report" in run("-o", "missing/file", "true", code=125).stderr
    assert b"cannot write report" in run("-o", "missing/file", "false", code=1).stderr

    compile_app(compiler, binary, "--features", "leak-check")
    proc = run("--compare", "--json", "-n", "3", "-i", source, "true", ":::", "true")
    for command in json.loads(proc.stderr)["commands"]:
        check_stats(command, 3)

    compile_app(compiler, binary, "--target", "aarch64-linux")
    emulator = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    if emulator:
        proc = subprocess.run([emulator, binary, "--json", "-n", "2", "-i", source, "--", "cat"],
                              cwd=root, capture_output=True, check=True, timeout=30)
        assert proc.stdout == blob * 2
        check_stats(json.loads(proc.stderr)["commands"][0], 2)
        print("sprof AArch64 QEMU smoke test passed")
    print("sprof process accounting, repeatability, argument boundaries and exit status passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build" / "sweat-stage2")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        checks(args.compiler.resolve(), Path(temp))
