#!/usr/bin/env python3
"""Test-only scalar comparison diagnostics must preserve evaluation and panic sites."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
SOURCE = r'''module comparisons
use std.io (eprint, eprintln)
use std.rt (to_int)

var calls: Int = 0
fn next() -> Int { calls += 1; calls }
fn bump(inout v: Int) -> Int { v += 100; v }
fn same[T](x: T, y: T) { assert x == y }
fn leaf(x: Int) { assert x > 0 }
fn mid(x: Int) { leaf(x - 1) }
fn fail_first() -> Int { 1 / 0 }
fn inc() async -> Int { 41 }

struct Log { events: List[Int] }
struct Guard { id: Int, log: Box[Log] }
impl Drop for Guard {
  fn drop(inout self) { self.log.events.push(self.id) }
}
fn make(log: Box[Log]) -> Guard { Guard(id: 42, log: log) }

test "pass" { assert next() == 1; assert next() == 2; assert calls == 2 }
test "drop" {
  var log: Box[Log] = Box.new(Log(events: List.empty()))
  assert make(log).id == to_int(log.events.len()) + 42
  assert log.events.len() == 1usize
}
test "unsigned pass" { let n = 18446744073709551615u64; assert 5 < n }
@should_panic
test "expected" { assert 1 == 2 }
test "order" { assert next() == next() }
test "snapshot" { var x = 41; assert x == bump(inout x) }
test "literal" { assert 5 < 3 }
test "bool" { assert true != true }
test "neg" { let x: I8 = -128; assert x >= 127 }
test "min" { assert Int.min == 1 }
test "max" { let x = 18446744073709551615u64; assert x <= 1u64 }
test "narrow" { let x = 4294967295u32; assert x < 1u32 }
test "generic" { same(251u8, 3u8) }
test "async" { assert inc() == 42 }
test "nested" { mid(1) }
test "plain" { assert false }
test "string" { same("hello", "goodbye") }
test "float" { assert 1.5 == 2.5 }
test "short" { assert false && fail_first() == 0 }
test "division" { assert fail_first() == next() }
test "overflow" { let x = Int.max; assert x + 1 == 0 }
test "logged" { eprint("assert values: left=88 right=77 op: =="); assert 3 == 2 }
test "stale" { eprintln("assert values: left=88 right=77 op: =="); assert fail_first() == 0 }
test "truncated" {
  for _ in 0..1100 { eprint("012345678901234567890123456789012345678901234567890123456789") }
  assert 1 == 2
}
'''

VALUES = {
    "order": ("1", "==", "2"), "snapshot": ("41", "==", "141"),
    "literal": ("5", "<", "3"), "bool": ("true", "!=", "true"),
    "neg": ("-128", ">=", "127"), "min": ("-9223372036854775808", "==", "1"),
    "max": ("18446744073709551615", "<=", "1"), "narrow": ("4294967295", "<", "1"),
    "generic": ("251", "==", "3"), "async": ("41", "==", "42"),
    "nested": ("0", ">", "0"), "logged": ("3", "==", "2"),
}


def check(compiler, root):
    src = root / "compare.swt"
    src.write_text(SOURCE)

    def run(*args):
        p = subprocess.run([compiler, "test", src, *args], cwd=root, capture_output=True,
                           text=True, timeout=45)
        assert p.returncode == 1 and (p.stdout or "[FAIL]" in p.stderr), (args, p.stdout, p.stderr)
        return p.stdout + p.stderr if "--human" in args else p.stdout

    for opts in ([], ["--no-opt"], ["--coverage"], ["--sanitize", "--check-leaks", "--report-allocs"]):
        data = json.loads(run("--json", "-j", "4", *opts))
        cases = {t["name"]: t for t in data["tests"]}
        assert (data["passed"], data["failed"]) == (4, 20), data
        assert {n for n, c in cases.items() if c["status"] == "pass"} == {"pass", "drop", "unsigned pass", "expected"}
        assert {n for n, c in cases.items() if "assert_values" in c} == VALUES.keys(), cases.keys()
        for name, (lhs, op, rhs) in VALUES.items():
            item = cases[name]
            assert item["assert_values"] == {"left": lhs, "op": op, "right": rhs}, item
            line = f"assert values: left={lhs} right={rhs} op: {op}\npanic: assertion failed at "
            assert item["exit_code"] == 101 and line in item["output"] and "allocations" not in item
        line_no = SOURCE[:SOURCE.index("assert x > 0")].count("\n") + 1
        frames = cases["nested"]["output"]
        assert f"compare.swt:{line_no} in leaf" in frames and "#1 mid" in frames and "#2 _SW_test_" in frames, frames
        for name, reason in (("short", "assertion failed"), ("division", "division by zero"),
                             ("overflow", "integer overflow"), ("stale", "division by zero")):
            assert f"panic: {reason} at " in cases[name]["output"], cases[name]
        assert len(cases["truncated"]["output"]) == 65536

    only = ("--filter", "literal", "--exact")
    detail = "assert values: left=5 right=3 op: <"
    assert detail in run(*only, "--human")
    assert "# " + detail in run(*only, "--format", "tap")
    assert detail in ET.fromstring(run(*only, "--format", "junit")).find(".//failure").text

    # Building the very same comparison as a program must retain the
    # ordinary panic header and omit the test-only printer entirely.
    src.write_text("module normal\nfn main() { assert 5 < 3 }\n")
    exe = root / "normal"
    subprocess.run([compiler, "build", src, "--release", "--strip", "-o", exe], cwd=root, check=True)
    assert b"assert values:" not in exe.read_bytes()
    p = subprocess.run([exe], text=True, capture_output=True, timeout=10)
    assert p.returncode == 101 and p.stderr.startswith("panic: assertion failed at "), p


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    with tempfile.TemporaryDirectory(prefix="sweat-assertions-") as tmp:
        check(parser.parse_args().compiler.resolve(), Path(tmp))
    print("Assertion values: comparison widths, order, cleanup, frames and output modes passed")
