"""Exercise stress test scheduling, process isolation, failures and cleanup."""

import argparse
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]
WORKLOAD = r'''module stress_suite

use std.fs (write_string)
use std.time (monotonic_ns, sleep_ns)
use std.io (println)
use std.rt (syscall)
use std.thread (Thread, AtomicInt)

test "parallel timing" {
  let start = monotonic_ns()
  let pid = unsafe { syscall(GETPID) }
  sleep_ns(50000000u64)
  let end = monotonic_ns()
  write_string("TEMP/run-{pid}", "{start} {end}") else panic("marker")
}

test "parallel threads" {
  let count = AtomicInt.new(0)
  let other = Thread.start(fn() -> Int {
    for _ in 0..100 { let _ = count.fetch_add(1) }
    0
  })
  for _ in 0..100 { let _ = count.fetch_add(1) }
  assert other.join() == 0 && count.load() == 200
}

test "failure" {
  println("before failure")
  assert false
}

test "slow" {
  let pid = unsafe { syscall(GETPID) }
  write_string("TEMP/pid-{pid}", "running") else panic("marker")
  sleep_ns(10000000000u64)
  write_string("TEMP/escaped", "should never finish") else panic("marker")
}

test "noise" {
  for _ in 0..2000 {
    println("012345678901234567890123456789012345678901234567890123456789")
  }
  println("last line with \"quotes\" and tab\t")
  assert false
}

test "success" {
  assert true
}
'''


def exercise(compiler, root):
    path = root / "work.swt"
    syscall = "172" if platform.machine() == "aarch64" else "39"
    path.write_text(WORKLOAD.replace("GETPID", syscall).replace("TEMP", str(root)))

    def invoke(*flags, code=0, command="test", human=False):
        args = [compiler, command, path, "--human" if human else "--json", *flags]
        run = subprocess.run(args, text=True, capture_output=True, timeout=15, cwd=root)
        assert run.returncode == code, (args, run)
        if human or code == 2:
            return run
        parsed = json.loads(run.stdout)
        assert parsed["kind"] == "stress_summary" and parsed["ok"] == (code == 0), run
        assert parsed["started"] == parsed["passed"] + parsed["failed"]
        assert parsed["timedOut"] <= parsed["failed"]
        assert 1 <= parsed["peakJobs"] <= parsed["jobs"]
        assert parsed["started"] <= parsed["repeat"]
        return parsed

    report = invoke("--stress", "--repeat", "9", "--jobs", "3", "--filter", "parallel")
    assert report["started"] == report["passed"] == 9
    assert report["testsPerRun"] == 2 and report["peakJobs"] == 3
    assert report["elapsedNs"] >= 150_000_000 and "firstFailure" not in report
    intervals = []
    for mark in root.glob("run-*"):
        begin, end = map(int, mark.read_text().split())
        assert end > begin
        intervals.extend([(begin, 1), (end, -1)])
    active = peak = 0
    for _, delta in sorted(intervals):
        active += delta
        peak = max(active, peak)
    assert len(intervals) == 18 and active == 0 and 1 < peak <= 3, intervals

    report = invoke("--filter", "success", "--stress")
    assert report["repeat"] == report["passed"] == 100 and report["jobs"] == 1
    small = invoke("--jobs", "64", "--repeat", "2", "--stress", "--filter", "success")
    assert small["jobs"] == small["passed"] == 2
    human = invoke("--stress", "--repeat", "2", "--filter", "success", human=True)
    assert "stress runs passed 2, failed 0" in human.stderr and not human.stdout
    failure = invoke("--stress", "--repeat", "200", "--jobs", "3", "--filter", "failure", code=1)
    assert failure["started"] == failure["failed"] == 3
    assert failure["firstFailure"]["exitCode"] == 1
    assert "[FAIL] failure" in failure["firstFailure"]["output"]
    assert "before failure" in failure["firstFailure"]["output"]
    noisy = invoke("--stress", "--filter", "noise", "--repeat", "2", code=1)
    assert noisy["started"] == 1 and noisy["firstFailure"]["truncated"]
    log = noisy["firstFailure"]["output"]
    assert len(log.encode()) <= 16384 and "[FAIL] noise" in log and '"quotes"' in log

    start = time.monotonic()
    timed = invoke("--stress", "--filter", "slow", "--timeout-ms", "300",
                   "--repeat", "10", "--jobs", "2", code=1)
    assert time.monotonic() - start < 5
    assert timed["timedOut"] == timed["failed"] == timed["started"] == 2
    assert timed["firstFailure"]["exitCode"] == 124
    pids = [int(p.name.split("-")[1]) for p in root.glob("pid-*")]
    assert len(pids) == 2, pids
    for pid in pids:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            continue
        raise AssertionError(f"timeout left child {pid} running or unreaped")
    assert not (root / "escaped").exists()
    invalid = invoke("--stress", "--filter", "missing", code=2)
    assert "no tests selected" in invalid.stderr
    for flag, bad in [("--repeat", "100001"), ("--jobs", "65"), ("--timeout-ms", "86400001")]:
        for value in ("0", "", "x", "-1", "1.5", "9" * 100, bad):
            invoke("--stress", flag, value, code=2)
        invoke("--stress", flag, code=2)
        invoke("--stress", flag, "1", flag, "1", code=2)
        invoke(flag, "1", code=2)
    for flag in ("--race", "--sanitize", "--coverage", "--fuzz", "--affected", "--workspace", "--stress"):
        invoke("--stress", flag, code=2)
    invoke("--stress", command="check", code=2)
    path.write_text("module main\nfn main() {}\n")
    invoke("--stress", code=2)
    print("Stress passed scheduler bounds, concurrency, output limits, timeout cleanup and flags")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    with tempfile.TemporaryDirectory() as tmp:
        exercise(parser.parse_args().compiler.resolve(), Path(tmp))
