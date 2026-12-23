"""Checked integer-set predicates (`x == k0 || ...`, `x in [...]`) vs a Python oracle.

Behavioral contract for the `int-set-or` x86-64 and AArch64 optimization: membership
results match plain `value in set` for every probed value (exhaustive for
8/16-bit types), signed/unsigned extremes and out-of-range values whose
low 6 bits collide with a set bit included. Effectful, overloaded, and
trapping operands keep sequential short-circuit behavior and panic
locations. Independently reconstruct every JSON mask from the source keys
and require the same behavior without optimization and on portable targets.
"""
import argparse
import itertools
import json
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path

from test_backends import run_wasm_wasi

PASS = "int-set-or"
OPT = ("--release", "--strip", "--verify-codegen")
PLAIN = ("--no-opt",)


def build(compiler, root, name, source, flags):
    src, exe = root / f"{name}.swt", root / name
    src.write_text(source)
    run = subprocess.run([compiler, "build", src, "--no-cache", "--human", *flags, "-o", exe],
                         capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, (name, flags, run.stdout, run.stderr)
    return exe


def native_targets():
    yield (), ()
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    if platform.machine() == "x86_64" and qemu:
        yield ("--target", "aarch64-linux"), (qemu,)


def run_exe(exe, runner):
    run = subprocess.run([*runner, exe], capture_output=True, text=True, timeout=30)
    assert run.returncode == 0, (exe, run.stdout, run.stderr)
    return run.stdout.splitlines()


def member(value, members):
    return 1 if value in members else 0


EXHAUSTIVE = """module membership
use std.io (println)
use std.rt (to_i32, to_int, to_char)

@inline(never)
fn i8v(x: I8) -> Int { if x == -5i8 || x == 3i8 || x == 7i8 { return 1 } 0 }
@inline(never)
fn u8v(x: U8) -> Int { if x == 97u8 || x == 101u8 || x == 105u8 { return 1 } 0 }
@inline(never)
fn i16v(x: I16) -> Int { if x == -300i16 || x == 97i16 || x == 10145i16 { return 1 } 0 }
@inline(never)
fn i16span(x: I16) -> Int { if x == 100i16 || x == 120i16 || x == 162i16 { return 1 } 0 }
@inline(never)
fn u16v(x: U16) -> Int { var hit = x == 97u16 || x == 101u16 || x == 105u16; if hit { return 1 } 0 }
@inline(never)
fn i32v(x: I32) -> Int { if x == -5i32 || x == 3i32 || x == 7i32 { return 1 } 0 }
@inline(never)
fn u32v(x: U32) -> Int { if x == 97u32 || x == 101u32 || x == 105u32 { return 1 } 0 }
@inline(never)
fn i64v(x: Int) -> Int { if x == 97 || x == 101 || x == 105 || x == 111 || x == 117 { return 1 } 0 }
@inline(never)
fn i64val(x: Int) -> Int { var hit = x == -5 || x == 3 || x == 7; if hit { return 1 } 0 }
@inline(never)
fn u64v(x: U64) -> Int { if x == 69 || x == 70 || x == 72 { return 1 } 0 }
@inline(never)
fn charv(c: Char) -> Int { if c == 'a' || c == 'e' || c == 'i' || c == 'o' || c == 'u' { return 1 } 0 }
@inline(never)
fn span63(x: Int) -> Int { if x == 10 || x == 30 || x == 72 { return 1 } 0 }
@inline(never)
fn span64(x: Int) -> Int { if x == 10 || x == 30 || x == 73 { return 1 } 0 }
@inline(never)
fn dup(x: Int) -> Int { if x == 97 || x == 97 || x == 101 { return 1 } 0 }
@inline(never)
fn inneg(x: Int) -> Int { if x in [-5, 3, 7] { return 1 } 0 }
@inline(never)
fn belowi32(x: Int) -> Int { if x == -4000000000 || x == 0 || x == 3 { return 1 } 0 }
@inline(never)
fn rev(x: Int) -> Int { if 97 == x || 101 == x || 105 == x { return 1 } 0 }
@inline(never)
fn notset(x: Int) -> Int { if !(x == 97 || x == 101 || x == 105) { return 1 } 0 }
@inline(never)
fn andset(x: Int, y: Int) -> Int { if (x == 97 || x == 101 || x == 105) && y > 0 { return 1 } 0 }

fn main() io {
  var a: I8 = -128i8
  while a < 127i8 { println("i8 {a} {i8v(a)}"); a += 1i8 }
  println("i8 {a} {i8v(a)}")
  var b: U8 = 0u8
  while b < 255u8 { println("u8 {b} {u8v(b)}"); b += 1u8 }
  println("u8 {b} {u8v(b)}")
  var s: I16 = -32768i16
  var c1 = 0
  var w1 = 0
  var w2 = 0
  while s < 32767i16 { let r = i16v(s); c1 += r; w1 += to_int(s) * r; w2 += to_int(s) * to_int(s) * r; s += 1i16 }
  let r1 = i16v(s)
  c1 += r1
  w1 += to_int(s) * r1
  w2 += to_int(s) * to_int(s) * r1
  println("i16 {c1} {w1} {w2}")
  var t: I16 = -32768i16
  var c2 = 0
  var u1 = 0
  var u2 = 0
  while t < 32767i16 { let r = i16span(t); c2 += r; u1 += to_int(t) * r; u2 += to_int(t) * to_int(t) * r; t += 1i16 }
  let r2 = i16span(t)
  c2 += r2
  u1 += to_int(t) * r2
  u2 += to_int(t) * to_int(t) * r2
  println("i16span {c2} {u1} {u2}")
  var u: U16 = 0u16
  var c3 = 0
  var v1 = 0
  var v2 = 0
  while u < 65535u16 { let r = u16v(u); c3 += r; v1 += to_int(u) * r; v2 += to_int(u) * to_int(u) * r; u += 1u16 }
  let r3 = u16v(u)
  c3 += r3
  v1 += to_int(u) * r3
  v2 += to_int(u) * to_int(u) * r3
  println("u16 {c3} {v1} {v2}")
SUFFIXLINES
}
"""

INT_VALUES = [-4000000000, -2147483649, -2147483648, -1000, -300, -129, -128,
              -69, -54, -31, -6, -5, -1, 0, 3, 7, 8, 9, 10, 30, 33, 37, 59, 67, 71, 72, 73, 74, 96, 97,
              100, 101, 105, 111, 117, 118, 136, 137, 161, 165, 181, 225, 1000, 5000000000,
              2147483647, 2147483648, 9223372036854775807]

SETS = {
    "i64v": {97, 101, 105, 111, 117},
    "i64val": {-5, 3, 7},
    "span63": {10, 30, 72},
    "span64": {10, 30, 73},
    "dup": {97, 101},
    "inneg": {-5, 3, 7},
    "belowi32": {-4000000000, 0, 3},
    "rev": {97, 101, 105},
    "notset": {97, 101, 105},
}


def sampled_lines():
    lines, expected = [], []
    for name, members in SETS.items():
        for v in INT_VALUES:
            neg = name == "notset"
            lines.append(f'  println("{name} {v} {{{name}({v})}}")')
            want = member(v, members)
            expected.append(f"{name} {v} {1 - want if neg else want}")
    for v in INT_VALUES:
        if not -(1 << 31) <= v < (1 << 31):
            continue
        lines.append(f'  println("i32v {v} {{i32v(to_i32({v}))}}")')
        expected.append(f"i32v {v} {member(v, {-5, 3, 7})}")
        lines.append(f'  println("andset {v} 1 {{andset({v}, 1)}} {{andset({v}, 0)}}")')
        hit = member(v, {97, 101, 105})
        expected.append(f"andset {v} 1 {hit} 0")
    for v in [0, 1, 69, 70, 72, 97, 101, 105, 4294967295]:
        lines.append(f'  println("u32v {v} {{u32v({v}u32)}}")')
        expected.append(f"u32v {v} {member(v, {97, 101, 105})}")
    for v in [0, 1, 69, 70, 72, 73, 133, 134, 4294967295, 18446744073709551615]:
        lines.append(f'  println("u64v {v} {{u64v({v}u64)}}")')
        expected.append(f"u64v {v} {member(v, {69, 70, 72})}")
    for cp in [0, 9, 10, 32, 64, 65, 97, 98, 101, 105, 111, 117, 122, 127, 255, 256, 0x110000 - 1]:
        lines.append(f'  println("charv {cp} {{charv(to_char({cp}))}}")')
        expected.append(f"charv {cp} {member(cp, {97, 101, 105, 111, 117})}")
    lines.append('  let lo64 = Int.min')
    lines.append('  println("i64v {lo64} {i64v(lo64)}")')
    expected.append(f"i64v {-9223372036854775807 - 1} 0")
    lines.append('  println("belowi32 {lo64} {belowi32(lo64)}")')
    expected.append(f"belowi32 {-9223372036854775807 - 1} 0")
    return lines, expected


def check_exhaustive(compiler, root):
    lines, expected = sampled_lines()
    source = EXHAUSTIVE.replace("SUFFIXLINES", "\n".join(lines))
    want = [f"i8 {v} {member(v, {-5, 3, 7})}" for v in range(-128, 128)]
    want += [f"u8 {v} {member(v, {97, 101, 105})}" for v in range(256)]

    def moments(values, members):
        hits = [v for v in values if v in members]
        return f"{len(hits)} {sum(hits)} {sum(v * v for v in hits)}"

    want += [f"i16 {moments(range(-32768, 32768), {-300, 97, 10145})}",
             f"i16span {moments(range(-32768, 32768), {100, 120, 162})}",
             f"u16 {moments(range(65536), {97, 101, 105})}"]
    want += expected
    for (target, runner), flags in itertools.product(native_targets(), (PLAIN, OPT, ("-g",))):
        got = run_exe(build(compiler, root, "exhaustive", source, target + flags), runner)
        assert got == want, (target, flags, next(((i, g, w) for i, (g, w) in enumerate(zip(got, want)) if g != w),
                                                 (len(got), len(want))))


EFFECTS = """module effects
use std.io (println)
var calls: Int = 0
struct Cell { v: Int }
impl Eq for Cell {
  fn eq(ref self, ref other: Cell) -> Bool { calls += 1; self.v == other.v }
}
fn h(inout c: Int) io -> Int { c += 1; println("call{c}"); 100 + c }
fn k(inout c: Int) io -> Int { c += 1; println("kcall{c}"); 97 }
fn main() io {
  var c1 = 0
  println("seq {h(inout c1) == 97 || h(inout c1) == 101 || h(inout c1) == 103}")
  var c2 = 0
  println("short {k(inout c2) == 97 || k(inout c2) == 101 || k(inout c2) == 103}")
  let a = Cell(v: 1)
  let b = Cell(v: 2)
  let d = Cell(v: 1)
  let r1 = a == b || a == d || a == b
  println("cell {r1} calls={calls}")
  calls = 0
  let r2 = a == d || a == b || a == b
  println("cell {r2} calls={calls}")
  let s = "beta"
  println("str {s == \\"alpha\\" || s == \\"beta\\" || s == \\"gamma\\"}")
}
"""

TRAP_INDEX = """module trapindex
use std.io (println)
@inline(never)
fn f(t: List[Int], i: Int) -> Int {
  if t[i] == 97 || t[i] == 101 || t[i] == 105 { return 1 }
  0
}
fn main() io {
  var t: List[Int] = List.empty()
  t.push(97)
  t.push(98)
  println("{f(t, 1)}")
  println("{f(t, 5)}")
}
"""

TRAP_CALL = """module trapcall
use std.io (println)
fn h(t: List[Int], inout c: Int) io -> Int {
  c += 1
  println("call{c}")
  if c == 2 { return t[9] }
  100 + c
}
fn main() io {
  var t: List[Int] = List.empty()
  t.push(1)
  var c = 0
  println("{h(t, inout c) == 97 || h(t, inout c) == 101 || h(t, inout c) == 103}")
}
"""


def check_effects_and_traps(compiler, root, flags, runner):
    exe = build(compiler, root, "effects", EFFECTS, flags)
    assert run_exe(exe, runner) == ["call1", "call2", "call3", "seq true",
                                    "kcall1", "short true",
                                    "cell true calls=2", "cell true calls=1", "str true"]
    for name, source, needle, stdout in (
            ("trapindex", TRAP_INDEX, "t[i] == 97", "0\n"),
            ("trapcall", TRAP_CALL, "t[9]", "call1\ncall2\n")):
        exe = build(compiler, root, name, source, flags)
        line = next(i + 1 for i, text in enumerate(source.splitlines()) if needle in text)
        run = subprocess.run([*runner, exe], capture_output=True, text=True, timeout=30)
        assert run.returncode == 101, (name, run.returncode, run.stdout, run.stderr)
        assert run.stdout == stdout, (name, run.stdout)
        assert f"{root / name}.swt:{line} " in run.stderr, (name, line, run.stderr)


ELIGIBLE = """module eligible
use std.io (println)
var calls: Int = 0
struct Cell { v: Int }
impl Eq for Cell {
  fn eq(ref self, ref other: Cell) -> Bool { calls += 1; self.v == other.v }
}
fn h(inout c: Int) io -> Int { c += 1; 100 + c }
@inline(never)
fn elig_jcc(x: Int) -> Int { if x == 97 || x == 101 || x == 105 || x == 111 || x == 117 { return 1 } 0 }
@inline(never)
fn elig_in(x: Int) -> Int { if x in [97, 101, 105, 111, 117] { return 1 } 0 }
@inline(never)
fn elig_span63(x: Int) -> Int { if x == 10 || x == 30 || x == 72 { return 1 } 0 }
@inline(never)
fn elig_u8(x: U8) -> Int { if x == 97u8 || x == 101u8 || x == 105u8 { return 1 } 0 }
@inline(never)
fn decl_span64(x: Int) -> Int { if x == 10 || x == 30 || x == 73 { return 1 } 0 }
@inline(never)
fn decl_below(x: Int) -> Int { if x == -4000000000 || x == 0 || x == 3 { return 1 } 0 }
@inline(never)
fn decl_call(inout c: Int) io -> Int { if h(inout c) == 97 || h(inout c) == 101 || h(inout c) == 103 { return 1 } 0 }
@inline(never)
fn decl_index(t: List[Int], i: Int) -> Int { if t[i] == 97 || t[i] == 101 || t[i] == 105 { return 1 } 0 }
@inline(never)
fn decl_mixed(x: Int, y: Int) -> Int { if x == 97 || y == 101 || x == 105 { return 1 } 0 }
@inline(never)
fn decl_noneq(x: Int) -> Int { if x == 97 || x < 101 || x == 105 { return 1 } 0 }
@inline(never)
fn decl_overload(a: Cell, b: Cell, c: Cell) -> Int { if a == b || a == c || a == b { return 1 } 0 }
fn main() io {
  var c = 0
  var t: List[Int] = List.empty()
  t.push(97)
  let a = Cell(v: 1)
  let b = Cell(v: 2)
  var total = elig_jcc(97) + elig_in(97) + elig_span63(10) + elig_u8(97u8)
  total += decl_span64(10) + decl_below(0) + decl_call(inout c) + decl_index(t, 0)
  total += decl_mixed(97, 0) + decl_noneq(97) + decl_overload(a, b, a)
  println("ok {total} {calls}")
}
"""

APPLIED = {
    "elig_jcc": [97, 101, 105, 111, 117],
    "elig_in": [97, 101, 105, 111, 117],
    "elig_span63": [10, 30, 72],
    "elig_u8": [97, 101, 105],
}
DECLINED = ("decl_span64", "decl_below", "decl_call", "decl_index", "decl_mixed", "decl_noneq", "decl_overload")


def check_notes(compiler, root, name, source, accepted, rejected):
    path, exe = root / f"{name}.swt", root / name
    path.write_text(source)
    for target, flags in itertools.product(("x86_64-linux", "aarch64-linux"), (OPT, PLAIN)):
        p = subprocess.run([compiler, "build", path, "--target", target, "--no-cache",
                            *flags, "--opt-notes", "--json", "-o", exe], text=True, capture_output=True, timeout=60)
        assert p.returncode == 0, (p.stdout, p.stderr)
        rows = [json.loads(line) for line in p.stderr.splitlines() if line.startswith("{")]
        notes = [r for r in rows if r.get("kind") == "opt_note" and r["pass"] == PASS]
        if flags == PLAIN:
            assert not notes, notes
            continue
        for fn, keys in accepted.items():
            applied = [r for r in notes if r["fn"] == fn and r["status"] == "applied"]
            assert len(applied) == 1, (target, fn, applied)
            line = next(i for i, s in enumerate(source.splitlines(), 1) if s.startswith(f"fn {fn}("))
            low, high = min(keys), max(keys)
            mask = sum(1 << (k - low) for k in set(keys))
            assert applied[0]["evidence"] == {
                "line": line, "terms": len(keys), "low": low, "high": high, "mask": str(mask),
            }, applied
        for fn in rejected:
            declined = [r for r in notes if r["fn"] == fn]
            assert declined and all(r["status"] == "declined" and "evidence" not in r for r in declined), (fn, notes)


def check_eligibility(compiler, root):
    src = root / "eligible.swt"
    check_notes(compiler, root, "eligible", ELIGIBLE, APPLIED, DECLINED)
    run = subprocess.run([compiler, "asm", src, "--target", "x86_64-linux", *OPT, "--opt-notes"],
                         capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, (run.stdout, run.stderr)
    notes = [line for line in (run.stdout + run.stderr).splitlines()
             if f"[{PASS}]" in line]

    def applied(fn):
        return any(f"] {fn}:" in line and "applied" in line for line in notes)

    for fn in APPLIED:
        assert applied(fn), (fn, notes)
    for fn in DECLINED:
        assert not applied(fn), (fn, notes)


def check_boundaries(compiler, root):
    # Descending minima exercise repeated mask rebasing. Duplicates count
    # towards the work limit but set just one bit in the certificate.
    lo, hi = -(1 << 31), (1 << 31) - 1
    accepted = {
        "down": [62, 43, 39, 1, 0, 43],
        "cross": [31, 30, 0, -1, -31, 0],
        "lowest": [lo + 62, lo + 22, lo],
        "highest": [hi - 32, hi, hi - 62],
        "many": list(range(62, -1, -1)) + [2],
    }
    rejected = {"same": [7, 7, 7], "above": [hi, hi + 1, hi + 2],
                "below": [lo, lo - 1, lo - 2], "spread": [-30, 0, 33]}
    # The 65-term expression can still have individually optimized subtrees.
    sets = {**accepted, **rejected, "large": [i % 17 for i in range(64)] + [60]}
    lines = ["module boundaries", "use std.io (println)"]
    checks = []
    for fn, keys in sets.items():
        lines += ["@inline(never)", f"fn {fn}(x: Int) -> Bool {{ x in [{', '.join(map(str, keys))}] }}"]
        values = {-(1 << 63), (1 << 63) - 1, 0, *keys}
        for key in (min(keys), max(keys)):
            values.update(key + delta for delta in (-128, -64, -1, 1, 64, 128))
        for value in sorted(values):
            checks.append(f"  assert {fn}({value}) == {str(value in keys).lower()}")
    source = "\n".join([*lines, "fn main() io {", *checks, '  println("ok")', "}", ""])
    check_notes(compiler, root, "boundaries", source, accepted, rejected)
    targets = list(native_targets())
    if shutil.which("node"):
        targets.append((["--target", "wasm32"], None))
    for target, runner in targets:
        for flags in (OPT, PLAIN):
            exe = build(compiler, root, "boundaries", source, [*target, *flags])
            r = (run_wasm_wasi(str(exe)) if runner is None else
                 subprocess.run([*runner, exe], capture_output=True, text=True, timeout=30))
            assert r.returncode == 0 and r.stdout == "ok\n", (target, flags, r)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default="build/sweat-stage2")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Python assertions required")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        check_exhaustive(args.compiler, root)
        for (target, runner), flags in itertools.product(native_targets(), (PLAIN, OPT)):
            check_effects_and_traps(args.compiler, root, target + flags, runner)
        check_eligibility(args.compiler, root)
        check_boundaries(args.compiler, root)
    print("integer membership checks passed")


if __name__ == "__main__":
    main()
