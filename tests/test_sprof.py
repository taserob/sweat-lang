#!/usr/bin/env python3
"""Compile the native Linux profiler and validate its command and accounting behavior."""

import argparse
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "apps" / "sprof"


def compile_app(compiler, target, *flags):
    subprocess.run([compiler, "build", APP, "--release", "--strip", "--no-cache",
                    *flags, "-o", target, "--human"], check=True, cwd=ROOT, timeout=60)
    headers = subprocess.check_output(["readelf", "-lW", target], text=True)
    assert "INTERP" not in headers and " RWE " not in headers, headers
    assert any("GNU_STACK" in line and " RW " in line for line in headers.splitlines()), headers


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
        "median_cpu_us": int(statistics.median(s["user_us"] + s["system_us"] for s in samples)),
    }
    for key in ["wall_ns", "user_us", "system_us", "minor_faults", "major_faults",
                "input_blocks", "output_blocks", "voluntary_switches", "involuntary_switches"]:
        expected["median_" + key] = int(statistics.median(s[key] for s in samples))
    assert expected == command["summary"], (expected, command["summary"])


def checks(compiler, root):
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
