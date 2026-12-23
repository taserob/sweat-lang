#!/usr/bin/env python3
"""Linux per-test allocation transport, including descriptor and output edge cases."""

import argparse
import json
import os
from pathlib import Path
import resource
import subprocess
import tempfile
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
BASE = """module report
use std.rt (heap_alloc, heap_free, exit, syscall, store_u64)
use std.io (println, eprint)

fn temp() { unsafe { heap_free(heap_alloc(64usize)) } }
"""

OUTPUT = r'''
test "noisy" {
  for _ in 0..1100 { eprint("012345678901234567890123456789012345678901234567890123456789") }
  temp()
}
test "partial" { eprint("sweat alloc-report: 999"); temp(); temp() }
test "printed" { println("sweat alloc-report: 888") }
test "early" { println("sweat alloc-report: 777"); exit(0i32) }
test "panics" { println("sweat alloc-report: 666"); assert false }
test "leaks" { let _p = unsafe { heap_alloc(64usize) } }
'''

# Run these fixtures only with fd 1023 available. An intentionally closed
# writer or an incomplete frame must leave the measurement absent.
DESCRIPTORS = '''
use std.proc (Command)
@cfg(target_arch = "aarch64")
const WRITE: Int = 64
@cfg(target_arch = "x86_64")
const WRITE: Int = 1
@cfg(target_arch = "aarch64")
const CLOSE: Int = 57
@cfg(target_arch = "x86_64")
const CLOSE: Int = 3

test "truncated" {
  unsafe {
    let buf = heap_alloc(16usize)
    store_u64(buf, 0usize, 0x53574131u64)
    store_u64(buf, 8usize, 123u64)
    assert syscall(WRITE, 1023, buf, 16usize) == 16
    heap_free(buf)
    assert syscall(CLOSE, 1023) == 0
  }
}
test "badtails" {
  unsafe {
    let buf = heap_alloc(72usize)
    store_u64(buf, 0usize, 0x53574131u64)
    store_u64(buf, 8usize, 123u64)
    store_u64(buf, 16usize, 0u64)
    store_u64(buf, 24usize, 64u64)
    store_u64(buf, 32usize, 0u64)
    store_u64(buf, 40usize, 64u64)
    store_u64(buf, 48usize, 0u64)
    store_u64(buf, 56usize, 0u64)
    store_u64(buf, 64usize, 0u64)
    assert syscall(WRITE, 1023, buf, 72usize) == 72
    heap_free(buf)
    assert syscall(CLOSE, 1023) == 0
  }
}
test "closed" { unsafe { assert syscall(CLOSE, 1023) == 0 } }
test "normal" { temp() }
test "exec" {
  var cmd = Command.new("/bin/test")
  cmd.arg("-e")
  cmd.arg("/proc/self/fd/1023")
  let spawned = cmd.spawn_child() else { panic("spawn") }
  var child = spawned
  let status = child.wait() else { panic("wait") }
  assert !status.success()
}
'''


def check(compiler, root):
    src = root / "cases.swt"

    def run(*args, code=0, limit=None, closed=(), fmt="json"):
        def setup():
            for fd in closed:
                os.close(fd)
            if limit:
                resource.setrlimit(resource.RLIMIT_NOFILE, (limit, limit))

        p = subprocess.run([compiler, "test", src, "--report-allocs", "--format", fmt, *args],
                           text=True, capture_output=True, cwd=root, timeout=30,
                           preexec_fn=setup if limit or closed else None)
        assert p.returncode == code, (args, p.returncode, p.stdout, p.stderr)
        if fmt != "json" or code == 2 or 1 in closed:
            return p.stdout + p.stderr
        return {t["name"]: t for t in json.loads(p.stdout)["tests"]}

    src.write_text(BASE + OUTPUT)
    for extra, field in (([], "leak_check"), (["--sanitize"], "sanitizer")):
        cases = run("--check-leaks", "--max-allocs", "2", "-j", "3", *extra, code=1)
        assert {k: v.get("allocations") for k, v in cases.items()} == {
            "noisy": 1, "partial": 2, "printed": 0, "early": None, "panics": None, "leaks": 1,
        }, cases
        assert field in cases["leaks"] and cases["panics"]["status"] == "fail", cases
        if extra:
            assert all("peak_bytes" not in t and "copy_bytes" not in t for t in cases.values()), cases
        else:
            assert all("peak_bytes" in t and "copy_bytes" in t
                       for t in cases.values() if t.get("allocations") is not None), cases
    assert "[FAIL] leaks (allocations: 1, alloc_bytes: 64, peak_bytes: " in run("--check-leaks", "--filter", "leaks", fmt="human", code=1)
    assert ET.fromstring(run("--filter", "partial", fmt="junit")).get("tests") == "1"
    assert "ok 1 - partial" in run("--filter", "partial", fmt="tap")

    # More than 256 shuffled tests exercise full-width indices and slot reuse.
    expected = {f"case{i}": i % 9 for i in range(271)}
    src.write_text(BASE + "".join(f'test "{k}" {{ {"temp(); " * n} }}\n' for k, n in expected.items()))
    cases = run("--shuffle", "--shuffle-seed", "42", "-j", "16")
    assert {k: t["allocations"] for k, t in cases.items()} == expected
    assert run("--exact", "--filter", "case268", "--coverage")["case268"]["allocations"] == 7

    src.write_text(BASE + 'test "first" { temp() }\ntest "second" { temp(); temp() }\n')
    for opts in ({"closed": (0,)}, {"closed": (2,)}, {"closed": (0, 2)}, {"limit": 8}):
        assert run(**opts)["second"]["allocations"] == 2
    run(closed=(0, 1, 2))
    assert "could not reserve" in run(limit=4, code=2)
    run("-j", "2", limit=8, code=2)

    src.write_text(BASE + 'test "hang" { temp(); while true {} }\ntest "ok" { temp() }')
    cases = run("-j", "2", "--test-timeout-ms", "500", code=1)
    assert cases["hang"]["reason"] == "timeout" and "allocations" not in cases["hang"]
    assert cases["ok"]["allocations"] == 1

    if resource.getrlimit(resource.RLIMIT_NOFILE)[0] >= 1024:
        src.write_text(BASE.replace("fn temp()", DESCRIPTORS + "\nfn temp()"))
        cases = run()
        assert "allocations" not in cases["closed"] and "allocations" not in cases["truncated"]
        assert "allocations" not in cases["badtails"] and "peak_bytes" not in cases["badtails"]
        assert cases["normal"]["allocations"] == 1 and "allocations" in cases["exec"]

    # Peak live capacity and copied payload: calibrate budgets from a
    # measured run so the checks do not depend on exact allocator size
    # classes or list growth factors.
    src.write_text(BASE + '''
test "plain" { temp() }
test "sequential" {
  let a = unsafe { heap_alloc(4096usize) }
  unsafe { heap_free(a) }
  let b = unsafe { heap_alloc(4096usize) }
  unsafe { heap_free(b) }
}
test "simultaneous" {
  let a = unsafe { heap_alloc(4096usize) }
  let b = unsafe { heap_alloc(4096usize) }
  unsafe { heap_free(a); heap_free(b) }
}
test "grow" {
  var xs = List[Int]()
  for i in 0..100 { xs.push(i) }
  assert xs.len() == 100usize
}
''')
    measured = run("-j", "2")
    assert measured["plain"]["copy_bytes"] == 0 and measured["plain"]["alloc_bytes"] == 64, measured
    assert measured["sequential"]["alloc_bytes"] == measured["simultaneous"]["alloc_bytes"] == 8192, measured
    assert measured["sequential"]["peak_bytes"] < measured["simultaneous"]["peak_bytes"], measured
    assert measured["grow"]["copy_bytes"] > 0, measured
    human = run("--filter", "simultaneous", fmt="human")
    assert "[PASS] simultaneous (allocations: 2, alloc_bytes: 8192, peak_bytes: " in human, human
    assert ", copy_bytes: " in human, human

    def run_plain(*args, code=0, fmt="json"):
        p = subprocess.run([compiler, "test", src, "--format", fmt, *args],
                           text=True, capture_output=True, cwd=root, timeout=30)
        assert p.returncode == code, (args, p.returncode, p.stdout, p.stderr)
        if fmt != "json" or code == 2:
            return p.stdout + p.stderr
        return {t["name"]: t for t in json.loads(p.stdout)["tests"]}

    sim_peak = measured["simultaneous"]["peak_bytes"]
    grow_copy = measured["grow"]["copy_bytes"]
    bad = run_plain("--max-peak-bytes", str(sim_peak - 1), "--filter", "simultaneous", code=1)["simultaneous"]
    assert bad["status"] == "fail" and bad["reason"] == "allocation_peak_limit", bad
    assert bad["max_peak_bytes"] == sim_peak - 1, bad
    assert "allocations" not in bad and "peak_bytes" not in bad and "copy_bytes" not in bad, bad
    assert run_plain("--max-peak-bytes", str(sim_peak), "--filter", "simultaneous")["simultaneous"]["status"] == "pass"
    bad = run_plain("--max-copy-bytes", str(grow_copy - 1), "--filter", "grow", code=1)["grow"]
    assert bad["status"] == "fail" and bad["reason"] == "allocation_copy_limit", bad
    assert bad["max_copy_bytes"] == grow_copy - 1, bad
    assert "allocations" not in bad and "peak_bytes" not in bad and "copy_bytes" not in bad, bad
    assert run_plain("--max-copy-bytes", str(grow_copy), "--filter", "grow")["grow"]["status"] == "pass"
    assert f"peak bytes exceed --max-peak-bytes {sim_peak - 1}" in run_plain(
        "--max-peak-bytes", str(sim_peak - 1), "--filter", "simultaneous", fmt="human", code=1)
    assert f"copied bytes exceed --max-copy-bytes {grow_copy - 1}" in run_plain(
        "--max-copy-bytes", str(grow_copy - 1), "--filter", "grow", fmt="human", code=1)
    assert 'message="allocation_copy_limit"' in run_plain(
        "--max-copy-bytes", str(grow_copy - 1), "--filter", "grow", fmt="junit", code=1)
    assert "reason: allocation_peak_limit" in run_plain(
        "--max-peak-bytes", str(sim_peak - 1), "--filter", "simultaneous", fmt="tap", code=1)

    for flag in ("--max-peak-bytes", "--max-copy-bytes"):
        for args in ([flag], [flag + "="], [flag + "=-1"], [flag + "=9223372036854775808"],
                     [flag + "=1", flag + "=2"], [flag + "=0", "--sanitize"],
                     [flag + "=0", "--race"], [flag + "=0", "--doc"], [flag + "=0", "--list"]):
            assert flag in run(*args, code=2), args


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    with tempfile.TemporaryDirectory(prefix="sweat-alloc-reports-") as tmp:
        check(parser.parse_args().compiler.resolve(), Path(tmp))
    print("Allocation reporting: parallelism, output, leaks, timeouts and descriptors passed")
