#!/usr/bin/env python3
"""Two-cursor byte scans: guard dominance, mutations and exact failure sites."""
import argparse
import platform
import random
import re
import subprocess
import tempfile
from pathlib import Path

from test_native_layout import OBJDUMP, QEMU, ROOT, build, run, write_source


SOURCE = """module ordered_bytes
use std.env (ArgView, arg_view)
use std.io (println)

@inline(never)
fn inward(s: ArgView) -> Int {
  var i
  var j = s.size - 1
  var total
  while i <= j {
    let a = s[i]
    let b = s[j]
    if a < b { total += a; i++; continue }
    total += b
    j--
  }
  total
}

@inline(never)
fn outward(s: ArgView, at: Int) -> Int {
  var i = at / 3
  var j = (at + 2) / 3
  var total
  while i >= 0 && j < #s && s[i] == s[j] {
    total += s[i]
    i = i - 1
    j = j + 1
  }
  total
}

@inline(never)
fn split(s: ArgView, at: Int) -> Int {
  var total
  var i = at
  var j = i
  while i >= 0 && j < s.size {
    if s[i] != s[j] { break }
    i--
    total += s[j]
    j++
  }
  total
}

@inline(never)
fn reset(s: ArgView) -> Int {
  var i
  var total
  for at in 0..(s.size * 2) {
    i = at / 2
    var j = (at + 1) / 2
    while i >= 0 && j < #s && s[i] == s[j] {
      total++
      i--
      j++
    }
  }
  total
}

fn move_past(inout i: Int) { i = -1 }
"""

# A one-byte view exposes a reversed interval or a read after a cursor
# moves. In each failing body the original access must still be checked.
REJECT = {
    "negative": "var i = -1; var j = #s - 1; while i <= j { return s[i] }",
    "past": "var i; var j = #s; while i <= j { return s[j] }",
    "different": "var i; var j = #s - 1; while i <= j { return s[i] + other[j] }",
    "late_left": "var i; var j = #s - 1; while i <= j { i++; return s[i] }",
    "late_right": "var i; var j = #s - 1; while i <= j { j--; return s[j] }",
    "branch": "var i; var j = #s - 1; while i <= j { if s[i] > 0 { i++ }; return s[i] }",
    "nested": "var i; var j = #s - 1; while i <= j { for _ in 0..2 { v += s[i]; i++ }; break }",
    "inout_call": "var i; var j = #s - 1; while i <= j { move_past(inout i); return s[i] }",
    "other_seed": "var i; var j = #s - 1; i = 2; while i >= 0 && j < #s { return s[i] }",
    "intervening": "var i; var j = #s - 1; move_past(inout i); while i <= j { return s[i] }",
    "wrong_step": "var i; var j = #s - 1; while i <= j { v += s[i]; i-- }",
    "displaced": "var i; var j = #s - 1; while i <= j { return s[i] + s[j + 1] }",
    "out_of_scope": "var i; var j = #s - 1; while i <= j { v += s[j]; i++ }; return s[i]",
    "reverse": "var i = 1; var j = 0; while i >= 0 && j < #s && s[i] == s[j] { break }",
    "wrong_quotient": "var i = at / 2; var j = (at + 1) / 4; while i >= 0 && j < #s { return s[i] }",
    "before_test": "var i = 1; var j = i; while i >= 0 && s[i] == s[j] && j < #s { break }",
    "or_test": "var i = 1; var j = i; while i >= 0 || j < #s { return s[j] }",
    "wrong_direction": "var i; var j = i; while i >= 0 && j < #s { v += s[i]; i++ }",
    "loose_upper": "var i = 1; var j = i; while i >= 0 && j <= #s { return s[j] }",
    "overwritten": "var i; var j = #s - 1; while i <= j { v += s[j]; j = #s }",
    "deferred": "var i; var j = #s - 1; while i <= j { defer { v += s[i] } i++ }",
    "shrunk": "var view = s; var i; var j = #view - 1; while i <= j { view = other; return view[j] }",
    "condition_write": "var i; var j = i; while i >= 0 && j < #s && (if at > 0 { i--; true } else { false }) { return s[i] }",
    "short_circuit": "var i; var j = #s - 1; while i <= j { if s[j] > 0 && (if at > 0 { i++; true } else { false }) { return s[i] }; break }",
    "two_steps": "var i; var j = #s - 1; while i <= j { v += s[i]; i++; i = Int.max; i++ }",
    # A read on each side makes these look profitable. Keep the checks
    # when a later operand invalidates either bound or reads another view.
    "third_read": "var i; var j = #s - 1; while i <= j { v += s[i] + s[j]; return other[i] }",
    "after_else": "var i; var j = #s - 1; while i <= j { if s[i] < s[j] { i++ } else { j-- }; return s[j] }",
    "branch_rhs": "var i; var j = #s - 1; while i <= j { v += s[i] + s[j]; v += (if at > 0 { i++; 1 } else { 2 }) + s[i]; break }",
    "after_header_write": "var view = s; var i; var j = #view - 1; while i <= j { v += view[i] + view[j]; view = other; return view[j] }",
    "after_continue": "var i; var j = #s - 1; while i <= j { v += s[i] + s[j]; if at == 2 { j++; continue }; break }",
    "bad_subscript": "var i; var j = #s - 1; while i <= j { v += s[i] + s[j]; return s[i + 1] }",
    "delayed": "var i; var j = #s - 1; while i <= j { defer { v += s[j] } v += s[i] + s[j]; j-- }",
    "rebound_seed": "var a = at; var i = a / 2; a = 0; var j = (a + 1) / 2; while i >= 0 && j < #s { return s[i] + s[j] }",
    "late_exit": "var i; var j = i; while i >= 0 && j < #s && s[i] == s[j] { i--; return s[i] }",
    "escaping": "var i; var j = i; while i >= 0 && j < #s && s[i] == s[j] { move_past(inout i); return s[i] }",
    "extra_guard": "var i; var j = i; while i >= 0 && j < #s && (if s[i] == s[j] { j++; true } else { false }) { return s[j] }",
    "retired": "var i; var j = i; while i >= 0 && j < #s && s[i] == s[j] { i--; j++ }; return s[i]",
}


def program():
    functions = [SOURCE]
    calls = []
    for mode, (name, body) in enumerate(REJECT.items(), 1):
        functions.append(f"""@inline(never)
fn {name}(s: ArgView, other: ArgView, at: Int) -> Int {{
  var v
  {body}
  v
}}
""")
        calls.append(f"  if mode == {mode} {{ println(\"{{{name}(s, other, at)}}\"); return }}")
    return "\n".join(functions) + """
fn main() io {
  let s = arg_view(1usize) else { return }
  let other = s.subslice(0usize, 0usize)
  let at = (arg_view(2usize) else { return }).parse_int().unwrap_or(0)
  let mode = (arg_view(3usize) else { return }).parse_int().unwrap_or(0)
""" + "\n".join(calls) + """
  println("{inward(s)} {outward(s, at)} {split(s, at)} {reset(s)}")
}
"""


def oracle(s, at):
    def expand(i, j, weighted):
        total = 0
        while i >= 0 and j < len(s) and s[i] == s[j]:
            total += s[i] if weighted else 1
            i -= 1
            j += 1
        return total

    def div3(x):
        return x // 3 if x >= 0 else -(-x // 3)

    a = expand(div3(at), div3(at + 2), True)
    b = expand(at, at, True)
    c = sum(expand(i // 2, (i + 1) // 2, False) for i in range(2 * len(s)))
    return f"{sum(s)} {a} {b} {c}\n".encode()


def cases():
    rng = random.Random(937)
    for size in (0, 1, 2, 3, 7, 15, 16, 17, 32, 65, 129):
        for s in (b"x" * size, bytes(rng.choice([1, 33, 128, 255]) for _ in range(size))):
            for at in (-(1 << 63), -3, -2, -1, 0, size // 2, size - 1, size, 3 * size, (1 << 63) - 3):
                yield (s, str(at), "0"), oracle(s, at)


def check_asm(exe):
    asm = run([OBJDUMP, "-d", exe])
    assert asm.returncode == 0, asm
    for name in ("inward", "outward", "split", "reset"):
        match = re.search(rf"^[\da-f]+ <\S*{len(name)}{name}_[\da-f]+>:\n(.+?)(?:\n\n|\Z)",
                          asm.stdout, re.M | re.S)
        assert match, name
        assert not re.search(r"\bjae\b", match[1]), (name, match[1])
        assert "movzb" in match[1], (name, match[1])


def check(compiler, work):
    text = program()
    source = write_source(work, "main.swt", text)
    modes = [["--no-opt"], ["--release", "--strip", "--verify-codegen"],
             ["--release", "--strip", "--no-simd"], ["--release", "-g"]]
    if QEMU and Path(QEMU).is_file():
        modes.append(["--release", "--strip", "--target", "aarch64-linux"])
    reference = {}
    for flags in modes:
        exe = work / "scan"
        build(compiler, source, exe, [*flags, "--no-cache"], timeout=30)
        arm = "--target" in flags
        cmd = [QEMU, exe] if arm else [exe]
        if not arm and "--strip" in flags:
            check_asm(exe)
        for args, want in cases():
            p = subprocess.run([*cmd, *args], timeout=5, capture_output=True)
            assert (p.returncode, p.stdout, p.stderr) == (0, want, b""), (flags, p, want)
        failures = [(name, "x", 2, mode) for mode, name in enumerate(REJECT, 1)]
        failures.append(("outward", "", (1 << 63) - 1, 0))
        for name, data, at, mode in failures:
            p = run([*cmd, data, at, mode], timeout=5)
            reason = ("integer overflow" if name in ("two_steps", "outward")
                      else "ArgView.byte_at out of bounds")
            assert (p.returncode, p.stdout) == (101, ""), (flags, p)
            assert p.stderr.startswith(f"panic: {reason} at "), (flags, p)
            assert f"{name} ({source}:" in p.stderr and f"main ({source}:" in p.stderr, (flags, p)
            assert p.stderr == reference.setdefault(name, p.stderr), (flags, p, reference[name])
        print("ordered byte scans:", *flags, "passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    args = parser.parse_args()
    if platform.system() == "Linux" and platform.machine() == "x86_64":
        with tempfile.TemporaryDirectory(prefix="sweat-ordered-") as tmp:
            check(args.compiler.resolve(), Path(tmp))


if __name__ == "__main__":
    main()
