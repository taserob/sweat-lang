"""Read-only subscripts use the same method, argument and lifetime rules as calls."""

import argparse
import json
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile

from test_backends import run_wasm_wasi


SAMPLES = """
struct Samples { values: [Int; 4] }
impl Samples {
  pub fn index(ref self, i: Int) -> Int { self.values[i] }
  pub fn sum(ref self) -> Int { self[0] + self[1] + self[2] + self[3] }
}
"""

FUNCTIONAL = """@forbid(unsafe)
module index_methods
use std.io (println)
use std.rt (heap_live_count)
""" + SAMPLES + """
struct Row[T] { items: [T; 2] }
impl[T] Row[T] {
  fn index(ref self, ref i: Int) -> T { self.items[i] }
  fn first -> T { self[0] }
}
enum Offset {
  base(Int)
  zero
}
impl Offset {
  fn index(ref self, i: Int) fails String -> Int {
    if i < 0 { fail "negative" }
    match self {
      .base(x) { x + i }
      .zero { i }
    }
  }
}
fn try_it() fails String -> Int {
  let f = Offset.base(10)
  let ok = f[2]?
  let bad = f[-1] else -5
  ok + bad
}
var drops: Int = 0
resource struct Ticket { xs: List[Int] }
impl Drop for Ticket { fn drop(inout self) { drops += 1 } }
impl Ticket {
  fn index(ref self, i: Int) -> Int { self.xs[i] }
}
@inline(never)
fn receiver(inout log: Int) -> Ticket {
  log = log * 10 + 1
  Ticket(xs: List.from([10, 20, 30]))
}
@inline(never)
fn key(inout log: Int) -> Int {
  log = log * 10 + 2
  1
}
@inline(never)
fn read(inout s: Samples, i: Int) -> Int { s[i] }
@inline(never)
fn range_start() {
  var log = 0
  var sum = 0
  let a = 11
  let b = 12
  let c = 13
  let d = 14
  let e = 15
  // The index is live when the temporary range endpoint is dropped.
  for i in receiver(inout log)[key(inout log)]..23 { sum += i }
  var check = 0
  for _ in 0..4 {
    for _ in 0..8 { check += a+b+c+d+e }
  }
  assert log == 12 && drops == 51 && sum == 63 && check == 2080
}
fn main() io {
  var a = Samples(values: [10, 20, 30, 40])
  assert a.sum() == 100 && read(inout a, 2) == 30
  let b = Box.new(a)
  assert b[3] == b.index(3) && b[1] == 20
  let r: Row[Samples] = Row(items: [a, a])
  assert r[0][2] == 30 && r.first[3] == 40
  let names: Row[String] = Row(items: ["one", "two"])
  assert names[1] == "two"
  let answer = try_it() else 0
  assert answer == 7
  let before = heap_live_count()
  for i in 0..50 {
    var log = 0
    // Keep the preserved registers busy. The temporary's destructor runs
    // after the subscript result is bound and can overwrite scratch registers.
    let a0 = i + 1
    let a1 = i + 2
    let a2 = i + 3
    let a3 = i + 4
    let a4 = i + 5
    let a5 = i + 6
    let a6 = i + 7
    let v = receiver(inout log)[key(inout log)]
    assert a0 == i + 1 && a1 == i + 2 && a2 == i + 3 && a3 == i + 4
    assert a4 == i + 5 && a5 == i + 6 && a6 == i + 7 && log == 12 && drops == i + 1 && v == 20
  }
  range_start()
  assert heap_live_count() == before
  println("ok")
}
"""

NEGATIVE = """module invalid
""" + SAMPLES + """
struct Inner { x: Int }
struct Holder { v: Inner }
impl Holder { fn index(ref self, i: Int) -> Inner { self.v } }
struct Missing { v: Int }
struct Mut { v: Int }
impl Mut { fn index(inout self, i: Int) -> Int { self.v } }
struct Owned { v: Int }
impl Owned { fn index(self, i: Int) -> Int { self.v } }
struct Key { v: Int }
impl Key { fn index(ref self, inout i: Int) -> Int { self.v } }
struct Extra { v: Int }
impl Extra { fn index(ref self, i: Int, j: Int) -> Int { self.v } }
struct Fallible { v: Int }
impl Fallible { fn index(ref self, i: Int) fails String -> Int { self.v } }
fn take(inout x: Int) {}
fn borrow(ref x: Int) {}
fn probe() fails String -> Unit {
  var a = Samples(values: [1, 2, 3, 4])
  let h = Holder(v: Inner(x: 1))
  let f = Fallible(v: 1)
  // Negative expressions inserted here.
}
"""


def check_errors(compiler, path):
    p = subprocess.run([compiler, "check", path, "--no-cache", "--json"],
                       capture_output=True, text=True, timeout=30)
    assert p.returncode > 0, (p.returncode, p.stdout, p.stderr)
    return [json.loads(s) for s in (p.stdout + p.stderr).splitlines() if s.startswith("{")]


def check_rejections(compiler, path):
    signature = "subscript requires `fn index(ref self, key: Type)`"
    borrow = "cannot borrow the result of an `index` method"
    place = "assignment target is not a mutable place"
    expected = {
        "a[0] = 9": place,
        "a[1] += 2": place,
        "take(inout a[2])": "`inout` argument must be a mutable place",
        "borrow(ref a[3])": borrow,
        "let _ = (inout a[1])": borrow,
        "let _ = ref h[0].x": borrow,
        "let _ = ref (f[0]?)": borrow,
        "let _ = ref (f[0] else 0)": borrow,
        "unsafe { let _ = std.rt.addr_of(h[0].x) }": "`addr_of` requires a place",
        "let _ = (inout a)[0]": "unexpected `inout` receiver",
        'let _ = a["bad"]': "argument type mismatch",
        'let _ = "abc"[0]': "cannot index into non-array/non-list type",
        "let _ = a[0..2]": "slice syntax requires",
        "let _ = Missing(v: 1)[0]": "without an `index` method",
        **{f"let _ = {name}(v: 1)[0]": signature for name in ("Mut", "Owned", "Key", "Extra")},
    }
    src = NEGATIVE.replace("// Negative expressions inserted here.", "\n  ".join(expected))
    path.write_text(src)
    errors = check_errors(compiler, path)
    for expression, message in expected.items():
        line = src.splitlines().index(f"  {expression}") + 1
        assert any(d["primary"]["start"]["line"] == line and message in d["message"]
                   for d in errors), (expression, errors)

    for effect, code in (("io", "E0801"), ("async", "E0801"), ("Ask", "E0801"), ("unsafe", "E1801")):
        path.write_text(f"""@forbid(unsafe)
module effects
effect Ask {{ fn get() -> Int }}
struct S {{ v: Int }}
impl S {{ fn index(ref self, i: Int) {effect} -> Int {{ self.v + i }} }}
fn pure() -> Int {{ S(v: 42)[0] }}
""")
        errors = check_errors(compiler, path)
        assert any(d["code"] == code and d["primary"]["start"]["line"] == 6 for d in errors), errors

    pkg = path.parent / "private"
    (pkg / "src").mkdir(parents=True)
    (pkg / "sweat.json").write_text('{"name":"privpkg","src":"src"}')
    (pkg / "src/secret.swt").write_text("""module privpkg.secret
pub struct S { pub v: Int }
impl S { fn index(ref self, i: Int) -> Int { self.v + i } }
""")
    (pkg / "src/lib.swt").write_text("""module privpkg
use privpkg.secret (S)
pub fn probe() -> Int { S(v: 1)[0] }
""")
    errors = check_errors(compiler, pkg)
    assert any(d["code"] == "E0412" and "method is private" in d["message"] for d in errors), errors


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="build/sweat-stage2")
    compiler = Path(ap.parse_args().compiler).resolve()
    targets = [([], [])]
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    if platform.machine() == "x86_64" and qemu:
        targets.append((["--target", "aarch64-linux"], [qemu]))
    if shutil.which("node"):
        targets.append((["--target", "wasm32"], None))
    with tempfile.TemporaryDirectory() as temp:
        path, out = Path(temp) / "index.swt", Path(temp) / "prog"
        check_rejections(compiler, path)
        for flags, runner in targets:
            for mode in ("--release", "--no-opt"):
                for idx in (None, -1, 4):
                    path.write_text(FUNCTIONAL if idx is None else
                                    "module trap\n" + SAMPLES + """
fn main() {
  let a = Samples(values: [1, 2, 3, 4])
  let _ = a[%d]
}
""" % idx)
                    subprocess.run([compiler, "build", path, "--no-cache", "--human",
                                    mode, *flags, "-o", out], check=True, timeout=60)
                    p = (run_wasm_wasi(str(out)) if runner is None else
                         subprocess.run([*runner, out], capture_output=True, text=True, timeout=30))
                    if idx is None:
                        assert p.returncode == 0 and p.stdout == "ok\n", (flags, mode, p)
                    elif runner is None:
                        assert p.returncode != 0, (mode, idx, p)
                    else:
                        assert p.returncode == 101 and "bounds" in p.stderr, (flags, mode, idx, p)
    print("Read-only subscript checks passed")


if __name__ == "__main__":
    main()
