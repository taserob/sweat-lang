"""Tests for block-scoped `defer` (SPEC 12.8, E0652)."""

from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
SWEAT = ROOT / "build" / "sweat-stage2"
FIXTURE = ROOT / "tests" / "fixtures" / "lang_defer.swt"


def _run_sweat(args, cwd=None):
    return subprocess.run(
        [str(SWEAT), *args],
        cwd=cwd or ROOT,
        capture_output=True,
        text=True,
        timeout=120,
    )


class TestDefer(unittest.TestCase):
    def _check_fails(self, src: str, expected_code: str, extra_args=()):
        with tempfile.TemporaryDirectory(prefix="sweat_defer_") as td:
            p = Path(td) / "main.swt"
            p.write_text(src)
            r = _run_sweat(["check", str(p), *extra_args])
            combined = r.stdout + r.stderr
            self.assertNotEqual(r.returncode, 0, f"expected failure {expected_code}, got ok:\n{combined}")
            self.assertIn(expected_code, combined, f"expected {expected_code} in:\n{combined}")

    def test_fixture_native_x86_64(self):
        with tempfile.TemporaryDirectory(prefix="sweat_defer_") as td:
            out = Path(td) / "prog"
            r = _run_sweat(["build", str(FIXTURE), "-o", str(out)])
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            run = subprocess.run([str(out)], capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertEqual(run.stdout.strip(), "defer-ok")

    def test_conditional_continue_without_owned_drops(self):
        # An optimized `if cond continue` must still run the deferred
        # statements for this iteration, in LIFO order, before stepping.
        src = """module p
fn add(inout v: Int, i: Int) { v=v*10+i }
fn main() {
  var v
  for i=1..9 {
    defer add(inout v,i)
    defer add(inout v,0)
    if i==2 continue
    if i==5 break
  }
  assert v==102030405
  var j
  v=0
  while j<6 {
    j++
    defer add(inout v,j)
    if j%2==0 { continue }
    add(inout v,1)
  }
  assert v==112134156
}
"""
        with tempfile.TemporaryDirectory(prefix="sweat_defer_") as td:
            p, out = Path(td) / "main.swt", Path(td) / "prog"
            p.write_text(src)
            for mode in (["--no-opt"], ["--release", "--strip"]):
                r = _run_sweat(["build", str(p), *mode, "--no-cache", "-o", str(out)])
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                result = subprocess.run([out], capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, (mode, result))

    def test_move_after_defer_read_rejected(self):
        src = """module p
resource struct Token { v: Int }
fn consume(t: Token) -> Int { t.v }
fn read_tok(ref t: Token) -> Int { t.v }
fn f() -> Int {
  let t = Token(v: 7)
  defer { let _ = read_tok(ref t) }
  consume(t)
}
fn main() { let _ = f() }
"""
        self._check_fails(src, "E1044")

    def test_move_outer_local_in_loop_defer_rejected(self):
        src = """module p
resource struct Token { v: Int }
fn consume(t: Token) -> Unit { let _ = t }
fn f() -> Unit {
  let t = Token(v: 1)
  var i = 0
  while i < 2 {
    i += 1
    defer consume(t)
  }
}
fn main() { f() }
"""
        self._check_fails(src, "E1044")

    def test_forbidden_control_flow_in_defer(self):
        cases = [
            "module p\nfn f() -> Int { defer return 1\n 0 }\n",
            "module p\nfn f() -> Unit { while true { defer break } }\n",
            "module p\nfn f() -> Unit { while true { defer continue } }\n",
            "module p\nstruct E {}\nfn f() fails E -> Int { defer fail E()\n 0 }\n",
            "module p\nstruct E {}\nfn g() fails E -> Int { 1 }\nfn f() fails E -> Int { defer { let _ = g()? }\n 0 }\n",
            "module p\nfn f() -> Unit { defer defer { () } }\n",
            "module p\nfn f() -> Unit { defer let x = 1 }\n",
            "module p\nfn f() -> Unit { defer var x = 1 }\n",
        ]
        for src in cases:
            with self.subTest(src=src.splitlines()[1]):
                self._check_fails(src, "E0652")

    def test_comptime_defer_rejected(self):
        src = """module p
comptime fn cf() -> Int {
  defer { () }
  1
}
fn main() { let _ = cf() }
"""
        self._check_fails(src, "E0652")

    def test_async_in_defer_after_prior_async_rejected(self):
        src = """module p
fn tick() async -> Unit { () }
fn f() async -> Unit {
  tick()
  defer tick()
}
fn main() async { f() }
"""
        self._check_fails(src, "E0652")

    def test_io_in_defer_pure_fn_rejected(self):
        src = """module p
use std.io (print)
fn f() -> Unit {
  defer print("nope")
}
fn main() { f() }
"""
        self._check_fails(src, "E0801")

    def test_stage0_defer_rejected(self):
        src = """module p
fn f() -> Unit {
  defer { () }
}
fn main() { f() }
"""
        self._check_fails(src, "E1601", extra_args=["--stage0"])

    def test_panic_does_not_run_defer(self):
        src = """module p
use std.io (print)
fn main() io {
  defer print("DEFER_SHOULD_NOT_RUN")
  assert false
}
"""
        with tempfile.TemporaryDirectory(prefix="sweat_defer_") as td:
            p = Path(td) / "main.swt"
            out = Path(td) / "prog"
            p.write_text(src)
            r = _run_sweat(["build", str(p), "-o", str(out)])
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            run = subprocess.run([str(out)], capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 101, run.stdout + run.stderr)
            self.assertNotIn("DEFER_SHOULD_NOT_RUN", run.stdout + run.stderr)

    def test_explain_e0652(self):
        r = _run_sweat(["explain", "E0652", "--json"])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("E0652", r.stdout)

    def test_fmt_spacing(self):
        with tempfile.TemporaryDirectory(prefix="sweat_defer_") as td:
            p = Path(td) / "main.swt"
            p.write_text("module p\nfn f() {\n  defer{()}\n}\n")
            r = _run_sweat(["fmt", "--check", str(p)])
            self.assertNotEqual(r.returncode, 0)
            r2 = _run_sweat(["fmt", str(p)])
            self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)
            self.assertIn("defer {", p.read_text())

    def test_macho_pe_reject_loudly(self):
        src = """module p
fn main() {
  defer { () }
}
"""
        for target in ("macos-aarch64", "windows-x64"):
            with self.subTest(target=target), tempfile.TemporaryDirectory(prefix="sweat_defer_") as td:
                p = Path(td) / "main.swt"
                out = Path(td) / "prog"
                p.write_text(src)
                r = _run_sweat(["build", str(p), "--target", target, "-o", str(out)])
                combined = r.stdout + r.stderr
                self.assertNotEqual(r.returncode, 0, f"expected E1401 for {target}")
                self.assertIn("E1401", combined, f"expected E1401 for {target}:\n{combined}")

    def test_hello_size_zero_cost(self):
        with tempfile.TemporaryDirectory(prefix="sweat_defer_") as td:
            out = Path(td) / "hello"
            r = _run_sweat(["build", str(ROOT / "examples" / "hello"), "--release", "--strip", "-o", str(out)])
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertEqual(out.stat().st_size, 840)


if __name__ == "__main__":
    unittest.main()
