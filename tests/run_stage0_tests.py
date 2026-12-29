#!/usr/bin/env python3
"""End-to-end test suite for the Sweat Stage 0 compatibility compiler."""

import hashlib
import json
import os
import re
import resource
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SWEAT = Path(os.environ.get("SWEAT_BIN", str(ROOT / "build" / "sweat-stage2")))
SPEC = ROOT / "SPEC.md"

passed = 0
failed = 0


def ok(name):
    global passed
    passed += 1
    print(f"  [PASS] {name}")


def fail(name, detail):
    global failed
    failed += 1
    print(f"  [FAIL] {name}: {detail}")


def run_cmd(args, cwd=None, env=None):
    if args[0] == str(SWEAT) and len(args) > 1 and args[1] in ("check", "build", "run"):
        args = [*args, "--stage0"]
        if args[1] == "build":
            args.append("--strip")
    return subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True)


def parse_diag_jsonl(stderr_text):
    diags = []
    for line in stderr_text.splitlines():
        line = line.strip()
        if not line:
            continue
        diags.append(json.loads(line))
    return diags


def compile_and_run(name, code, expected_rc=0, expected_stdout=None, expected_stderr=None):
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "main.swt"
        out = Path(td) / "prog"
        src.write_text(code, encoding="utf-8")
        res = run_cmd([str(SWEAT), "build", str(src), "-o", str(out), "--json"])
        if res.returncode != 0:
            fail(name, f"compile failed (rc={res.returncode}): {res.stderr}")
            return None
        run = run_cmd([str(out)])
        if run.returncode != expected_rc:
            fail(name, f"expected rc={expected_rc}, got rc={run.returncode} (stdout={run.stdout!r}, stderr={run.stderr!r})")
            return None
        if expected_stdout is not None and run.stdout != expected_stdout:
            fail(name, f"expected stdout={expected_stdout!r}, got {run.stdout!r}")
            return None
        if expected_stderr is not None and run.stderr != expected_stderr.format(src=src):
            fail(name, f"expected stderr={expected_stderr!r}, got {run.stderr!r}")
            return None
        ok(name)
        return out.read_bytes()


def expect_diag(name, code, expected_code, expect_rc=1, check_fn=None):
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "test.swt"
        src.write_text(code, encoding="utf-8")
        res = run_cmd([str(SWEAT), "check", str(src), "--json"])
        if res.returncode != expect_rc:
            fail(name, f"expected rc={expect_rc}, got rc={res.returncode}, stderr={res.stderr}")
            return
        try:
            diags = parse_diag_jsonl(res.stderr)
        except Exception as e:
            fail(name, f"invalid JSONL diagnostics: {e}\n{res.stderr}")
            return
        matches = [d for d in diags if d.get("code") == expected_code]
        if not matches:
            fail(name, f"expected code {expected_code}, got {[d.get('code') for d in diags]} ({res.stderr})")
            return
        d = matches[0]
        # Validate normative schema from docs/diagnostics.md
        for req_key in ("version", "severity", "code", "message", "primary", "notes", "fixes"):
            if req_key not in d:
                fail(name, f"missing diagnostic key {req_key}")
                return
        if d["version"] != 1:
            fail(name, f"expected version=1, got {d['version']}")
            return
        if check_fn:
            err = check_fn(d)
            if err:
                fail(name, err)
                return
        ok(name)


def test_hello_world():
    print("\n=== 1. Hello World Acceptance & ELF Determinism ===")
    with tempfile.TemporaryDirectory() as td:
        out1 = Path(td) / "hello1"
        out2 = Path(td) / "hello2"
        r1 = run_cmd([str(SWEAT), "build", str(ROOT / "examples/hello"), "-o", str(out1), "--json"])
        r2 = run_cmd([str(SWEAT), "build", str(ROOT / "examples/hello"), "-o", str(out2), "--json"])
        if r1.returncode != 0 or r2.returncode != 0:
            fail("hello build", r1.stderr + r2.stderr)
            return
        b1, b2 = out1.read_bytes(), out2.read_bytes()
        if b1 != b2:
            fail("hello deterministic", "two builds differed byte-for-byte")
        else:
            ok(f"hello deterministic ({len(b1)} bytes, sha256={hashlib.sha256(b1).hexdigest()[:12]})")

        if len(b1) >= 1024:
            fail("hello size < 1024", f"size was {len(b1)} bytes")
        else:
            ok(f"hello size < 1024 ({len(b1)} bytes)")

        run = run_cmd([str(out1)])
        if run.returncode == 0 and run.stdout == "Hello, world!\n":
            ok("hello executes and prints 'Hello, world!'")
        else:
            fail("hello exec", f"rc={run.returncode}, stdout={run.stdout!r}")

        ph = run_cmd(["readelf", "-l", str(out1)])
        if "INTERP" in ph.stdout or "DYNAMIC" in ph.stdout:
            fail("hello static ELF", "contains INTERP or DYNAMIC")
        else:
            ok("hello static ELF (no PT_INTERP, no PT_DYNAMIC, no libc)")

        rr = run_cmd([str(SWEAT), "run", str(ROOT / "examples/hello")])
        if rr.returncode == 0 and rr.stdout == "Hello, world!\n":
            ok("sweat run examples/hello")
        else:
            fail("sweat run examples/hello", f"rc={rr.returncode}, out={rr.stdout!r}, err={rr.stderr!r}")


def test_core_semantics():
    print("\n=== 2. Core Stage 0 Language & Runtime Semantics ===")

    # Arithmetic, bitwise, const, arrays, control flow
    compile_and_run(
        "arithmetic, const, bitwise, short-circuit, loops",
        """module core_test.main

use std.io

const FOUR: Int = 2 + 2
const TEN: Int = FOUR * 2 + 2

fn fact(n: Int) -> Int {
  var acc = 1
  for i in 1 ..= n {
    acc *= i
  }
  acc
}

fn fib(n: Int) -> Int {
  if n <= 1 {
    n
  } else {
    fib(n - 1) + fib(n - 2)
  }
}

fn main() io -> Unit {
  assert FOUR == 4
  assert TEN == 10
  assert fact(6) == 720
  assert fib(10) == 55
  assert (0xff & 0x0f) == 15
  assert (0b1010 | 0b0101) == 15
  assert (1 << 4) == 16
  assert (32 >> 2) == 8
  assert (-16 >> 2) == -4
  assert (17 % 5) == 2
  assert !(false && (1 / 0 == 0))
  assert true || (1 / 0 == 0)

  var sum = 0
  for i in 0 .. 10 {
    if i % 2 == 0 {
      continue
    }
    sum += i
  }
  assert sum == 25

  var u8sum: U8 = 0u8
  for k in 253u8 ..= 255u8 {
    if k == 255u8 {
      u8sum = k
    }
  }
  assert u8sum == 255u8

  var n = 0
  let found = loop {
    n += 1
    if n * n == 49 {
      break n
    }
  }
  assert found == 7

  var arr: [Int; FOUR] = [10, 20, 30, 40]
  arr[2] = 99
  assert arr[0] + arr[2] + arr[3] == 149

  io.println("core-ok")
}
""",
        expected_stdout="core-ok\n",
    )

    # Structs (small, 16-byte, >16-byte sret), >6 args, tuples, enums, match, if let
    compile_and_run(
        "structs, sret, >6 args, tuples, enums, match, if let",
        """module agg.main

use std.io

struct Small {
  a: I32
}

struct Point {
  x: Int
  y: Int
}

struct Big {
  a: Int
  b: Int
  c: Int
  d: Int
}

enum Shape {
  empty
  circle(r: Int)
  rect(w: Int, h: Int)
  pair(Int, Int)
}

fn make_small(v: I32) -> Small {
  Small(a: v)
}

fn add_points(p: Point, q: Point) -> Point {
  Point(y: p.y + q.y, x: p.x + q.x)
}

fn make_big(x: Int) -> Big {
  Big(a: x, b: x + 1, c: x + 2, d: x + 3)
}

fn sum_big(b: Big) -> Int {
  b.a + b.b + b.c + b.d
}

fn sum8(a: Int, b: Int, c: Int, d: Int, e: Int, f: Int, g: Int, h: Int) -> Int {
  a + b + c + d + e + f + g + h
}

fn swap(t: (Int, Int)) -> (Int, Int) {
  let (a, b) = t
  (b, a)
}

fn area(s: Shape) -> Int {
  match s {
    .empty {
      0
    }
    .circle(r: r) if r < 0 {
      -1
    }
    .circle(r: r) {
      3 * r * r
    }
    .rect(h: h, w: w) {
      w * h
    }
    .pair(x, y) {
      x + y
    }
  }
}

fn main() io -> Unit {
  let sm = make_small(42i32)
  assert sm.a == 42i32

  let p = add_points(Point(x: 1, y: 2), Point(x: 10, y: 20))
  assert p.x == 11 && p.y == 22

  let big = make_big(10)
  assert sum_big(big) == 46

  assert sum8(1, 2, 3, 4, 5, 6, 7, 8) == 36

  let (x, y) = swap((3, 9))
  assert x == 9 && y == 3

  assert area(Shape.empty) == 0
  assert area(Shape.circle(r: -2)) == -1
  assert area(Shape.circle(r: 4)) == 48
  assert area(Shape.rect(w: 5, h: 6)) == 30
  assert area(Shape.pair(7, 8)) == 15

  let bonus = if let .circle(r: rad) = Shape.circle(r: 9) {
    rad * 2
  } else {
    0
  }
  assert bonus == 18

  let kind = match 2 {
    1 | 2 {
      100
    }
    _ {
      0
    }
  }
  assert kind == 100

  io.println("agg-ok")
}
""",
        expected_stdout="agg-ok\n",
    )

    # ref, inout, nested places, scoped borrows, Buf mmap/munmap, load/store, syscall, runtime println
    compile_and_run(
        "ref, inout, Buf mmap/munmap, load/store, syscall, extern/export",
        """module mem.main

use std.io
use std.rt (Buf, buf_alloc, buf_free, load_u8, store_u8, load_u64, store_u64, syscall, str_ptr, str_len, wrapping_add)

extern "C" {
  struct CRec {
    a: I32
    b: Int
  }
  fn exported_mul(a: Int, b: Int) -> Int
}

export "exported_mul" fn my_mul(a: Int, b: Int) -> Int {
  a * b
}

struct Counter {
  n: Int
}

fn inc(inout x: Int) -> Unit {
  x = x + 1
}

fn bump_counter(inout c: Counter) -> Unit {
  inc(inout c.n)
}

fn read_counter(ref c: Counter) -> Int {
  c.n
}

fn main() unsafe io -> Unit {
  var c = Counter(n: 41)
  if true {
    let r = ref c
    assert r.n == 41
  }
  bump_counter(inout c)
  assert read_counter(c) == 42

  var arr: [Int; 3] = [1, 2, 3]
  inc(inout arr[1])
  assert arr[1] == 3

  let b: Buf = buf_alloc(4096usize)
  store_u8(b.ptr, 0usize, 65u8)
  store_u8(b.ptr, 1usize, 66u8)
  store_u64(b.ptr, 8usize, 0x1122334455667788u64)
  assert load_u8(b.ptr, 0usize) == 65u8
  assert load_u8(b.ptr, 1usize) == 66u8
  assert load_u64(b.ptr, 8usize) == 0x1122334455667788u64
  buf_free(b)

  let cr = CRec(a: 7i32, b: 9)
  assert cr.a == 7i32 && cr.b == 9
  assert exported_mul(6, 7) == 42
  assert wrapping_add(Int.max, 1) == Int.min

  let msg = "mem-ok"
  io.println(msg)
  let raw = "raw-ok\\n"
  let written = syscall(1, 1, str_ptr(raw), str_len(raw))
  assert written == 7
}
""",
        expected_stdout="mem-ok\nraw-ok\n",
    )

    # Overflow, div0, shift, bounds, assert, and panic traps (exit 101)
    traps = [
        ("trap signed add overflow", "module t\nfn main() -> Unit {\n  var x = Int.max\n  x = x + 1\n  let _ = x\n}\n"),
        ("trap unsigned sub underflow", "module t\nfn main() -> Unit {\n  var x: U8 = 0u8\n  x = x - 1u8\n  let _ = x\n}\n"),
        ("trap div by zero", "module t\nfn main() -> Unit {\n  var z = 0\n  let _ = 10 / z\n}\n"),
        ("trap INT_MIN / -1", "module t\nfn main() -> Unit {\n  var m = Int.min\n  var d = -1\n  let _ = m / d\n}\n"),
        ("trap shift >= bitwidth", "module t\nfn main() -> Unit {\n  var s = 64\n  let _ = 1 << s\n}\n"),
        ("trap array OOB positive", "module t\nfn main() -> Unit {\n  let a: [Int; 2] = [1, 2]\n  var i = 2\n  let _ = a[i]\n}\n"),
        ("trap array OOB negative", "module t\nfn main() -> Unit {\n  let a: [Int; 2] = [1, 2]\n  var i = -1\n  let _ = a[i]\n}\n"),
        ("trap assert false", "module t\nfn main() -> Unit {\n  assert 1 == 2\n}\n"),
    ]
    for tname, code in traps:
        compile_and_run(tname, code, expected_rc=101)

    compile_and_run(
        "trap std.rt.panic writes stderr and exits 101",
        """module t
fn main() -> Unit {
  std.rt.panic("boom")
}
""",
        expected_rc=101,
        expected_stderr="panic: boom at {src}:3 in main\n  #0 main ({src}:3)\n",
    )


def test_multifile_package():
    print("\n=== 3. Multi-file Package & Visibility ===")
    with tempfile.TemporaryDirectory() as td:
        pkg = Path(td) / "demo"
        (pkg / "src/geom").mkdir(parents=True)
        (pkg / "sweat.json").write_text('{"name": "demo", "version": "0.1.0", "src": "src"}\n')
        empty = run_cmd([str(SWEAT), "check", str(pkg)])
        if empty.returncode == 2 and "no `.swt` source files" in empty.stderr:
            ok("empty package produces a discovery error")
        else:
            fail("empty package discovery", empty.stderr)
        (pkg / "src/geom/point.swt").write_text(
            """module demo.geom.point

pub struct Point {
  pub x: Int
  pub y: Int
}

pub(pkg) fn make_point(x: Int, y: Int) -> Point {
  Point(x: x, y: y)
}
"""
        )
        (pkg / "src/math.swt").write_text(
            """module demo.math

pub use demo.geom.point (Point, make_point as mk)

pub const SCALE: Int = 3

pub fn dot(ref a: Point, ref b: Point) -> Int {
  a.x * b.x + a.y * b.y
}
"""
        )
        (pkg / "src/main.swt").write_text(
            """module demo.main

use std.io
use demo.math (Point, mk, dot, SCALE)

fn main() io -> Unit {
  let a: Point = mk(2, 3)
  let b: Point = mk(4, 5)
  assert dot(a, b) * SCALE == 69
  io.println("pkg-ok")
}
"""
        )
        out = Path(td) / "demo_bin"
        res = run_cmd([str(SWEAT), "build", str(pkg), "-o", str(out), "--json"])
        if res.returncode != 0:
            fail("multifile package build", res.stderr)
            return
        run = run_cmd([str(out)])
        if run.returncode == 0 and run.stdout == "pkg-ok\n":
            ok("multifile package build & run")
        else:
            fail("multifile package run", f"rc={run.returncode}, out={run.stdout!r}")

        # Test E0410 module path mismatch in package mode
        bad_pkg = Path(td) / "badpkg"
        (bad_pkg / "src").mkdir(parents=True)
        (bad_pkg / "sweat.json").write_text('{"name": "badpkg", "version": "0.1.0", "src": "src"}\n')
        (bad_pkg / "src/lib.swt").write_text("module wrong.path\nfn f() -> Unit {}\n")
        br = run_cmd([str(SWEAT), "check", str(bad_pkg), "--json"])
        bdiags = parse_diag_jsonl(br.stderr)
        if br.returncode == 1 and any(d["code"] == "E0410" for d in bdiags):
            ok("package module path mismatch -> E0410")
        else:
            fail("package module path mismatch -> E0410", f"rc={br.returncode}, err={br.stderr}")

        # Test library-only sweat check (src/lib.swt, no main)
        lib_pkg = Path(td) / "mylib"
        (lib_pkg / "src").mkdir(parents=True)
        (lib_pkg / "sweat.json").write_text('{"name": "mylib", "version": "0.1.0", "src": "src"}\n')
        (lib_pkg / "src/lib.swt").write_text("module mylib\npub fn add(a: Int, b: Int) -> Int {\n  a + b\n}\n")
        lr = run_cmd([str(SWEAT), "check", str(lib_pkg), "--json"])
        if lr.returncode == 0:
            ok("library package sweat check (no main)")
        else:
            fail("library package sweat check", lr.stderr)


def test_negative_diagnostics():
    print("\n=== 4. Required Stage 0 Negative Tests & Diagnostics JSON ===")

    for arity in (0, 8):
        args = ", ".join(["0"] * arity)
        expect_diag(f"syscall with {arity} arguments rejected before code generation",
                    "module arity\nuse std.rt (syscall)\n"
                    + f"fn invoke() unsafe -> Int {{ syscall({args}) }}\n", "E0601")

    # 3 mandatory acceptance negative tests from SPEC.md section 21 line 1780
    expect_diag(
        "REQUIRED: generic function -> E1601",
        "module g\nfn id[T](x: T) -> T {\n  x\n}\n",
        "E1601",
    )
    expect_diag(
        "REQUIRED: async effect -> E1601",
        "module a\nfn f() async -> Unit {\n}\n",
        "E1601",
    )
    expect_diag(
        "REQUIRED: let r = ref n + inc(inout n) -> E1048",
        """module b

fn inc(inout x: Int) -> Unit {
  x = x + 1
}

fn bad() -> Unit {
  var n = 1
  let r = ref n
  inc(inout n)
  let _ = r
}
""",
        "E1048",
        check_fn=lambda d: None if len(d["notes"]) >= 1 else "expected borrow note",
    )

    # Other E1601 rejections
    expect_diag("trait -> E1601", "module t\ntrait Foo {\n  fn f(ref self) -> Int\n}\n", "E1601")
    expect_diag("impl -> E1601", "module t\nstruct S {\n  x: Int\n}\nimpl S {\n  fn f(ref self) -> Int {\n    self.x\n  }\n}\n", "E1601")
    expect_diag("fails -> E1601", "module t\nenum E {\n  a\n}\nfn f() fails E -> Int {\n  1\n}\n", "E1601")
    expect_diag("closure -> E1601", "module t\nfn f() -> Unit {\n  let g = fn(x) x + 1\n  let _ = g\n}\n", "E1601")
    expect_diag("scope/spawn -> E1601", "module t\nfn f() -> Unit {\n  scope {\n  }\n}\n", "E1601")
    expect_diag("scoped all -> E1601", "module t\nfn f() -> Unit {\n  let _ = all(pool) { read(), read() }\n}\n", "E1601")
    expect_diag("contracts -> E1601", "module t\nfn f(x: Int) -> Int {\n  requires x > 0\n  x\n}\n", "E1601")
    expect_diag("test item -> E1601", 'module t\ntest "a" {\n  assert true\n}\n', "E1601")
    expect_diag("hash import -> E1601", 'module t\nuse "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" as x\n', "E1601")
    expect_diag("List type -> E1601", "module t\nfn f(xs: List[Int]) -> Unit {\n}\n", "E1601")

    # Memory / borrow / mutability errors
    expect_diag(
        "use of moved resource Buf -> E1044",
        """module m
use std.rt (Buf, buf_alloc, buf_free)
fn f() unsafe io -> Unit {
  let b: Buf = buf_alloc(64usize)
  buf_free(b)
  buf_free(b)
}
""",
        "E1044",
    )
    expect_diag(
        "inout aliasing inout -> E1040",
        """module m
fn two(inout a: Int, inout b: Int) -> Unit {
  a += 1
  b += 1
}
fn f() -> Unit {
  var n = 0
  two(inout n, inout n)
}
""",
        "E1040",
    )
    expect_diag(
        "inout aliasing ref -> E1040",
        """module m
fn both(inout a: Int, ref b: Int) -> Unit {
  a += b
}
fn f() -> Unit {
  var n = 1
  both(inout n, ref n)
}
""",
        "E1040",
    )
    expect_diag(
        "missing inout -> E1049 with machine-applicable fix",
        """module m
fn inc(inout x: Int) -> Unit {
  x = x + 1
}
fn f() -> Unit {
  var n = 1
  inc(n)
}
""",
        "E1049",
        check_fn=lambda d: None
        if len(d["fixes"]) == 1
        and d["fixes"][0]["is_machine_applicable"] is True
        and d["fixes"][0]["edits"][0]["new_text"] == "inout "
        else f"bad fix: {d['fixes']}",
    )
    expect_diag(
        "returning ref -> E1042",
        """module m
fn f() -> Int {
  let x = 1
  return ref x
}
""",
        "E1042",
    )
    expect_diag(
        "assign to let -> E0660",
        "module m\nfn f() -> Unit {\n  let x = 1\n  x = 2\n}\n",
        "E0660",
    )

    # Effects
    expect_diag(
        "missing io effect -> E0801",
        "module m\nuse std.io\nfn f() -> Unit {\n  io.println(\"hi\")\n}\n",
        "E0801",
    )
    expect_diag(
        "missing unsafe effect -> E0801",
        "module m\nuse std.rt (load_u8)\nfn f(p: RawPtr) -> U8 {\n  load_u8(p, 0usize)\n}\n",
        "E0801",
    )
    expect_diag(
        "non-canonical effect order -> E0804 with machine-applicable fix",
        "module m\nfn f() io unsafe -> Unit {\n}\n",
        "E0804",
        check_fn=lambda d: None
        if len(d["fixes"]) == 1
        and d["fixes"][0]["is_machine_applicable"] is True
        and d["fixes"][0]["edits"][0]["new_text"] == "unsafe io"
        else f"bad fix: {d['fixes']}",
    )

    # Lexer, parser, exhaustiveness, lints
    expect_diag("tab -> E0001", "module m\n\tfn f() -> Unit {}\n", "E0001")
    expect_diag("trailing space -> E0003", "module m \n", "E0003")
    expect_diag("unknown escape -> E0004", 'module m\nfn f() -> String {\n  "\\q"\n}\n', "E0004")
    expect_diag("reserved ## -> E0005", "module m\n##foo\n", "E0005")
    expect_diag("unclosed string -> E0007", 'module m\nfn f() -> String {\n  "abc\n}\n', "E0007")
    expect_diag("orphan doc comment -> E0203", "module m\nfn f() -> Unit {\n  /// stray\n}\n", "E0203")
    expect_diag("chained comparisons -> E0210", "module m\nfn f(a: Int, b: Int, c: Int) -> Bool {\n  a < b < c\n}\n", "E0210")
    expect_diag("compound expr as arg -> E0220", "module m\nfn g(x: Int) -> Unit {\n  let _ = x\n}\nfn f() -> Unit {\n  g(if true { 1 } else { 2 })\n}\n", "E0220")
    expect_diag("const cycle -> E0404", "module m\nconst A: Int = B\nconst B: Int = A\n", "E0404")
    expect_diag("unused non-Unit value -> E0650", "module m\nfn f() -> Unit {\n  1 + 2\n  ()\n}\n", "E0650")
    expect_diag(
        "non-exhaustive enum match -> E0901",
        "module m\nenum E {\n  a\n  b\n}\nfn f(e: E) -> Int {\n  match e {\n    .a {\n      1\n    }\n  }\n}\n",
        "E0901",
    )
    expect_diag(
        "refutable let pattern -> E0902",
        "module m\nenum E {\n  a\n  b\n}\nfn f(e: E) -> Unit {\n  let .a = e\n}\n",
        "E0902",
    )
    expect_diag(
        "mixed break -> E0904",
        "module m\nfn f(c: Bool) -> Int {\n  loop {\n    if c {\n      break\n    }\n    break 1\n  }\n}\n",
        "E0904",
    )
    expect_diag("non-C extern ABI -> E1401", 'module m\nextern "Rust" {\n}\n', "E1401")
    expect_diag("duplicate fails clause -> E0803", "module m\nenum E {\n  a\n}\nfn f() fails E fails E -> Int {\n  1\n}\n", "E0803")
    expect_diag("import collides with local item -> E0408", "module m\nuse std.io (println)\nfn println() -> Unit {\n}\n", "E0408")
    expect_diag("unread local binding -> L2211 (exit 0)", "module m\nfn f() -> Unit {\n  let unused_var = 42\n}\n", "L2211", expect_rc=0)
    expect_diag(
        "variant binding without dot -> L2212 warning (exit 0)",
        """module m
enum Color {
  red
  blue
}
fn f(c: Color) -> Int {
  match c {
    red {
      let _ = red
      1
    }
  }
}
""",
        "L2212",
        expect_rc=0,
        check_fn=lambda d: None
        if d["severity"] == "warning"
        and len(d["fixes"]) == 1
        and d["fixes"][0]["is_machine_applicable"] is True
        and d["fixes"][0]["edits"][0]["new_text"] == "."
        else f"bad L2212: {d}",
    )


def test_parse_all_spec_blocks():
    print("\n=== 5. Stage 0 Full-Grammar Parse Check on All SPEC.md Blocks ===")
    spec_text = SPEC.read_text(encoding="utf-8")
    # Minimum-count guard (mirrors tests/check_spec.py): regex-found blocks
    # must equal the '^```sweat$' fence count and stay >= 32 (current count).
    fence_count = len(re.findall(r"^```sweat$", spec_text, re.MULTILINE))
    pos = 0
    idx = 0
    bad = 0
    with tempfile.TemporaryDirectory() as td:
        while True:
            m = re.search(r"```sweat\n(.*?)\n```", spec_text[pos:], re.DOTALL)
            if not m:
                break
            idx += 1
            start_line = spec_text[: pos + m.start()].count("\n") + 1
            code = m.group(1) + "\n"
            f = Path(td) / f"block_{idx}.swt"
            f.write_text(code, encoding="utf-8")
            res = run_cmd([str(SWEAT), "check", str(f), "--json"])
            diags = parse_diag_jsonl(res.stderr)
            lex_parse_errs = [d for d in diags if d["code"].startswith(("E00", "E02"))]
            if lex_parse_errs:
                bad += 1
                fail(f"SPEC block #{idx} (line {start_line})", f"lex/parse error: {lex_parse_errs}")
            pos += m.end()
    if idx != fence_count:
        fail("SPEC block count",
             f"regex found {idx} sweat blocks but SPEC.md has {fence_count} ```sweat fences")
    elif idx < 32:
        fail("SPEC block count", f"only {idx} SPEC.md sweat blocks found, expected at least 32")
    if bad == 0 and idx == fence_count and idx >= 32:
        ok(f"Stage 0 compatibility parser parsed all {idx}/{fence_count} SPEC.md sweat blocks with 0 lex/parse errors")


def test_seed_integrity():
    # Never execute a modified binary. Stage 0 only verifies and unpacks it.
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        shutil.copyfile(ROOT / "Makefile", root / "Makefile")
        (root / "bootstrap").mkdir()
        archive = root / "bootstrap/sweat-linux-x86_64.xz"
        seed = root / "sweat"
        cmd = ["make", "stage0", "CC=false", "SWEAT_SEED=./sweat"]
        archive.write_bytes(b"corrupt archive")
        if run_cmd(cmd, cwd=root).returncode == 0 or seed.exists():
            fail("seed archive integrity", "invalid input was accepted")
            return
        shutil.copyfile(ROOT / "bootstrap/sweat-linux-x86_64.xz", archive)
        result = run_cmd(cmd, cwd=root)
        if result.returncode or not os.access(seed, os.X_OK):
            fail("seed extraction", result.stderr)
            return
        with seed.open("r+b") as f:
            f.write(b"invalid")
        if run_cmd(cmd, cwd=root).returncode == 0:
            fail("unpacked seed integrity", "modified compiler was accepted")
            return
        ok("bootstrap accepts only the pinned archive and intact executable")


def test_encoder_primitives():
    with tempfile.TemporaryDirectory() as td:
        binary = Path(td) / "encoder"
        package = Path(td) / "encoder-test"
        src = package / "src"
        src.mkdir(parents=True)
        (package / "sweat.json").write_text('{"name":"sweatc"}')
        for name in ("host.swt", "sys.swt", "mem.swt", "x64.swt"):
            shutil.copyfile(ROOT / "compiler/src" / name, src / name)
        shutil.copyfile(ROOT / "tests/fixtures/stage0_encoding.swt", src / "main.swt")
        result = subprocess.run([str(SWEAT), "build", str(package), "--no-cache", "-o", str(binary)],
                                capture_output=True, text=True)
        if result.returncode == 0:
            result = run_cmd([str(binary)])
        if result.returncode:
            fail("bootstrap encoder reference vectors", result.stderr)
        else:
            ok("30 x86 instruction encodings and unaligned 64-bit patch match reference bytes")


def test_nested_borrow_state():
    with tempfile.TemporaryDirectory() as td:
        src = Path(td, "nested.swt")
        body = "1"
        for _ in range(24):
            body = "choose(" + body + ")"
        src.write_text("module nested\nfn choose(n: Int) -> Int { if n > 0 { n } else { 0 } }\n"
                       + "fn main() -> Unit { let _ = " + body + " }\n")
        def bound_stack():
            soft, hard = resource.getrlimit(resource.RLIMIT_STACK)
            limit = 2 * 1024 * 1024
            resource.setrlimit(resource.RLIMIT_STACK, (min(soft, limit) if soft >= 0 else limit, hard))
        result = subprocess.run([str(SWEAT), "check", str(src), "--stage0"], capture_output=True, text=True,
                                preexec_fn=bound_stack)
        if result.returncode == 0:
            ok("nested calls typecheck with a 2 MiB stack")
        else:
            fail("bounded recursive checker stack", result.stderr)


def main():
    test_seed_integrity()
    test_encoder_primitives()
    test_nested_borrow_state()
    test_hello_world()
    test_core_semantics()
    test_multifile_package()
    test_negative_diagnostics()
    no_args = run_cmd([str(SWEAT)])
    if no_args.returncode == 2 and "sweat check" in no_args.stderr:
        ok("missing command prints usage and exits 2")
    else:
        fail("missing command prints usage and exits 2", no_args.stderr)
    expect_diag("missing parameter colon reports a syntax diagnostic",
                "module m\nfn example(a Int) -> Int { 1 }\n", "E0200")
    expect_diag("unsupported extern member produces a syntax diagnostic",
                'module m\nextern "C" {\n  const value: Int = 1\n}\n', "E0200")
    expect_diag("unrecognized top-level item permits parser recovery",
                "module m\n42\nfn valid() {}\n", "E0200")
    nested = "(" * 80 + "1" + ")" * 80
    expect_diag("expression over the parser nesting budget gets a diagnostic",
                f"module m\nfn value() -> Int {{ {nested} }}\n", "E0204")
    test_parse_all_spec_blocks()
    print(f"\nTOTAL: {passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
