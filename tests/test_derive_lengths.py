#!/usr/bin/env python3
"""Regressions for @derive with fixed-array lengths.

Supported length forms (const names, arithmetic, `comptime` calls, forward
and imported consts) are covered positively by
tests/fixtures/lang_derive_lengths.swt through LANGUAGE_CASES and by the
build-and-run cases below. Lengths sema rejects (plain calls, variables)
and lengths whose Binary materialization is not representable must fail
with a diagnostic instead of silently deriving zero-length behaviour or
expanding without bound.
"""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWEAT = os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2"))

PASS = 0
FAIL = 0


def check(cond, name, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}: {detail}")


def run(cmd, timeout=120):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def check_rejected(td, name, src, expect_code):
    fpath = os.path.join(td, f"{name}.swt")
    with open(fpath, "w") as f:
        f.write(src)
    r = run([SWEAT, "check", fpath, "--json"], timeout=60)
    codes = []
    for line in r.stderr.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                codes.append(json.loads(line).get("code", ""))
            except json.JSONDecodeError:
                pass
    check(
        r.returncode != 0 and expect_code in codes,
        f"derive length {name} -> {expect_code}",
        f"rc={r.returncode}, codes={codes}, stderr={r.stderr.strip()[:250]}",
    )


def check_runs(td, name, src, expect):
    fpath = os.path.join(td, f"{name}.swt")
    bpath = os.path.join(td, f"{name}.bin")
    with open(fpath, "w") as f:
        f.write(src)
    br = run([SWEAT, "build", fpath, "-o", bpath])
    if br.returncode != 0:
        check(False, f"derive length {name} builds", br.stderr.strip()[:250])
        return
    rr = run([bpath], timeout=60)
    check(
        rr.returncode == 0 and expect in rr.stdout,
        f"derive length {name} runs",
        f"rc={rr.returncode}, stdout={rr.stdout.strip()!r}, stderr={rr.stderr.strip()[:250]}",
    )


def check_compiles(td, name, src):
    fpath = os.path.join(td, f"{name}.swt")
    with open(fpath, "w") as f:
        f.write(src)
    r = run([SWEAT, "check", fpath], timeout=60)
    check(
        r.returncode == 0,
        f"derive length {name} compiles",
        f"rc={r.returncode}, stderr={r.stderr.strip()[:250]}",
    )


def check_collision_package(td):
    # Same-named consts in two modules must not be confused: the main
    # module's forward `LEN` (3) and the helper module's `LEN` (2, reached
    # qualified) size their respective fields, and an imported `BIG` (4)
    # composes arithmetically. A name-scanning expansion picked the wrong
    # module's value here.
    pkg = os.path.join(td, "collpkg")
    os.makedirs(os.path.join(pkg, "src"))
    with open(os.path.join(pkg, "sweat.json"), "w") as f:
        f.write('{"name": "collpkg"}\n')
    with open(os.path.join(pkg, "src", "helper.swt"), "w") as f:
        f.write("module collpkg.helper\npub const LEN: Int = 2\npub const BIG: Int = 4\n")
    with open(os.path.join(pkg, "src", "main.swt"), "w") as f:
        f.write(
            """module collpkg.main
use std.io (print)
use std.rt (heap_live_count)
use collpkg.helper (BIG)
use collpkg.helper

@derive(Eq, Debug, Binary)
struct A { xs: [U8; LEN] }

@derive(Eq, Debug, Binary)
struct B { xs: [U8; helper.LEN] }

@derive(Eq, Debug, Binary)
struct C2 { xs: [U8; BIG + LEN] }

const LEN: Int = 3

fn main() io {
  let a = A(xs: [1u8, 2u8, 3u8])
  assert a.debug() == "A(xs: [1, 2, 3])"
  match A.from_bin(ref a.to_bin()) {
    .ok(v) { assert v == a }
    .err(_e) { assert false }
  }
  let b = B(xs: [7u8, 8u8])
  assert b.debug() == "B(xs: [7, 8])"
  match B.from_bin(ref b.to_bin()) {
    .ok(v) { assert v == b }
    .err(_e) { assert false }
  }
  let c = C2(xs: [1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8])
  assert c.debug() == "C2(xs: [1, 2, 3, 4, 5, 6, 7])"
  match C2.from_bin(ref c.to_bin()) {
    .ok(v) { assert v == c }
    .err(_e) { assert false }
  }
  print("collision-ok\\n")
  assert heap_live_count() == 0
}
"""
        )
    bpath = os.path.join(td, "collpkg.bin")
    br = run([SWEAT, "build", pkg, "-o", bpath])
    if br.returncode != 0:
        check(False, "derive length collision package builds", br.stderr.strip()[:250])
        return
    rr = run([bpath], timeout=60)
    check(
        rr.returncode == 0 and "collision-ok" in rr.stdout,
        "derive length collision package runs",
        f"rc={rr.returncode}, stdout={rr.stdout.strip()!r}, stderr={rr.stderr.strip()[:250]}",
    )


def check_test_derives(td):
    # Test-only types and generated implementations have the same cfg.
    # The test harness's io permission never extends to an ordinary body.
    root = Path(td) / "test_derives"
    root.mkdir()
    path = root / "fixture.swt"
    source = """module fixture
@cfg(test)
const WIDTH: Int = 3
@cfg(test)
@derive(Eq, Debug, Binary)
struct Event { data: [U8; WIDTH] }
@cfg(test)
fn record(e: Event) io { std.io.println(e.debug()) }
@cfg(test)
test "event" {
  let e = Event(data: [2u8, 3u8, 4u8])
  record(e)
  match Event.from_bin(ref e.to_bin()) {
    .ok(copy) { assert copy == e }
    .err(_) { assert false }
  }
}
@cfg(test)
test "second" { assert Event(data: [0u8; WIDTH]).debug() == "Event(data: [0, 0, 0])" }
fn main() {}
"""
    path.write_text(source)
    for cmd in ("check", "test", "check"):
        args = ["--affected", "--json"] if cmd == "test" else ["--incremental"]
        result = run([SWEAT, cmd, path, "--cache-dir", root / "cache", *args])
        ok = result.returncode == 0 and (cmd != "test" or json.loads(result.stdout)["passed"] == 2)
        check(ok, f"test-only derives and test helper: {cmd}", result.stderr[:600])
    path.write_text(source + "fn bad() { record(Event(data: [0u8; WIDTH])) }\n")
    for cmd, code in (("check", "E0401"), ("test", "E0801")):
        p = run([SWEAT, cmd, path, "--json", "--no-cache"])
        check(p.returncode == 1 and code in p.stderr, f"{cmd} keeps test effects scoped", p.stderr[:600])


def main():
    with tempfile.TemporaryDirectory(prefix="sweat_derive_lengths_") as td:
        check_test_derives(td)
        check_rejected(
            td,
            "plain_call",
            """
use std.io (print)
fn three(x: Int) -> Int { x }
@derive(Eq, Binary)
struct S { xs: [U8; three(3)] }
fn main() io { print("hi\\n") }
""".lstrip(),
            "E1301",
        )
        check_rejected(
            td,
            "global_var",
            """
use std.io (print)
var gv: Int = 3
@derive(Eq, Zeroize)
struct S { xs: [U8; gv] }
fn main() io { print("hi\\n") }
""".lstrip(),
            "E1301",
        )
        # Forward const with resource (String) elements: Binary read-back
        # materializes the array exactly as the literal spelling does.
        check_runs(
            td,
            "forward_resource_binary",
            """
use std.io (print)
use std.rt (heap_live_count)
@derive(Binary, Eq, Debug)
struct S { xs: [String; FWD_N] }
const FWD_N: Int = 2
fn main() io {
  let a = S(xs: ["alpha-value", "beta-value"])
  match S.from_bin(ref a.to_bin()) {
    .ok(v) {
      assert v == a
      assert v.xs[0] == "alpha-value" && v.xs[1] == "beta-value"
    }
    .err(_e) { assert false }
  }
  print("forward-resource-ok\\n")
  assert heap_live_count() == 0
}
""".lstrip(),
            "forward-resource-ok",
        )
        check_collision_package(td)
        # Large Copy arrays take the compact loop path at any length.
        check_runs(
            td,
            "huge_copy_binary",
            """
use std.io (print)
use std.rt (heap_live_count)
const HUGE: Int = 100000
@derive(Eq, Binary)
struct Big { xs: [U8; HUGE] }
fn main() io {
  var xs: [U8; HUGE] = [7u8; HUGE]
  xs[0] = 1u8
  xs[99999] = 2u8
  let b = Big(xs: xs)
  match Big.from_bin(ref b.to_bin()) {
    .ok(v) { assert v == b }
    .err(_e) { assert false }
  }
  print("huge-copy-ok\\n")
  assert heap_live_count() == 0
}
""".lstrip(),
            "huge-copy-ok",
        )
        # Large non-Copy arrays cannot be materialized by unrolling; the
        # compiler must diagnose cleanly instead of expanding without bound.
        check_rejected(
            td,
            "huge_resource_binary",
            """
use std.io (print)
const HUGE: Int = 100000
@derive(Binary)
struct BigS { xs: [String; HUGE] }
fn main() io { print("hi\\n") }
""".lstrip(),
            "E1301",
        )
        check_rejected(
            td,
            "len_of_non_array",
            """
fn main() { let _n = @len_of(Int) }
""".lstrip(),
            "E1301",
        )
        check_rejected(
            td,
            "len_of_list",
            """
fn main() { let _n = @len_of(List[Int]) }
""".lstrip(),
            "E1301",
        )
        # The from-list lowering is only for the generated `__rev` binder;
        # an ordinary user repeat of a non-Copy value keeps the normal
        # Copy requirement diagnostic.
        check_rejected(
            td,
            "repeat_noncopy_user",
            """
fn main() { let _x = [Box.new(3); 2] }
""".lstrip(),
            "E1042",
        )
        # Direct `@len_of` in user code: const lengths, zero lengths, and
        # use in a type position.
        check_runs(
            td,
            "len_of_direct",
            """
use std.io (print)
const TLEN: Int = 3
fn main() io {
  assert @len_of([U8; TLEN]) == 3
  assert @len_of([String; 0]) == 0
  var arr: [Int; @len_of([Bool; 4])] = [1, 2, 3, 4]
  assert arr[3] == 4
  print("len-of-direct-ok\\n")
}
""".lstrip(),
            "len-of-direct-ok",
        )
        # Zero-length arrays via forward consts, Copy and non-Copy alike,
        # round-trip through Binary.
        check_runs(
            td,
            "zero_forward_binary",
            """
use std.io (print)
use std.rt (heap_live_count)
const ZLEN: Int = 0
@derive(Eq, Debug, Binary)
struct Zed {
  zs: [String; ZLEN]
  zc: [U8; ZLEN]
  ts: [String; 2]
}
fn main() io {
  let z = Zed(zs: [], zc: [], ts: ["aa", "bb"])
  assert z.debug() == "Zed(zs: [], zc: [], ts: [aa, bb])"
  match Zed.from_bin(ref z.to_bin()) {
    .ok(v) { assert v == z }
    .err(_e) { assert false }
  }
  print("zero-forward-ok\\n")
  assert heap_live_count() == 0
}
""".lstrip(),
            "zero-forward-ok",
        )
        # Nested literal Copy arrays beyond the straight-line bound take
        # the compact loops at both levels: round-trip works and a
        # truncated encoding is an error, not a panic or partial value.
        check_runs(
            td,
            "nested_large_binary",
            """
use std.io (print)
use std.rt (heap_live_count)
@derive(Eq, Binary)
struct Nest { xs: [[U8; 64]; 64] }
fn probe() io {
  let v = Nest(xs: [[3u8; 64]; 64])
  var b = v.to_bin()
  match Nest.from_bin(ref b) {
    .ok(r) { assert r == v }
    .err(_e) { assert false }
  }
  let short = b.copy_range(0usize, 100usize)
  match Nest.from_bin(ref short) {
    .ok(_r) { assert false }
    .err(_e) {}
  }
}
fn main() io {
  probe()
  print("nested-large-ok\\n")
  assert heap_live_count() == 0
}
""".lstrip(),
            "nested-large-ok",
        )
        # The aggregate unroll bound applies before sema: this shape used
        # to expand to a million straight-line reads at parse time.
        check_compiles(
            td,
            "nested_huge_check",
            """
@derive(Eq, Debug, Binary)
struct Nest { xs: [[U8; 1024]; 1024] }
fn main() {}
""".lstrip(),
        )

    print(f"derive-lengths: {PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
