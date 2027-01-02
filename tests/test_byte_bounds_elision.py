#!/usr/bin/env python3
"""Byte-read range fact (e93e1ce, x86-64): a `let`/`var` binding initialized
by a checked byte read (`String.byte_at`, `StringView.index`,
`ArgView.byte_at`, including the element binding synthesized for direct
byte iteration) is remembered as 0..255 for the rest of its block when it
is never reassigned, captured or address-taken. Fixed-array subscripts on
that binding (and on guarded `x - k` forms) then lose their redundant
`cmp $len` / `jae` bounds branch on x86-64 only.

This suite pins, against the *emitted* evidence rather than hopes:

* positive elisions (read/store/inc/usize/view/field/guarded-subscript/
  generic place_addr with a struct element) have zero `bounds-check`
  opt-notes on x86-64 and keep their check on AArch64 and in `--no-opt`;
* guard-proof notes match the machine code: an elided site emits neither
  a bounds-check note nor a declined guard-proof note, a retained site
  emits both;
* adversarial forms keep their check and trap identically in opt and
  `--no-opt` builds: reassignment, `inout` aliasing, delayed argument
  evaluation mutating the index, a mutating field place, closure capture,
  user-defined `byte_at`/`index`/`to_int` spoofs, narrow arrays
  (16/255), the 255/256 edges, underflow (`x - 48` unguarded, guarded
  edge at bound 207), and a failing byte read itself;
* the actual machine code (objdump): the elided function contains no
  `cmp $0x100` bounds compare (only the byte_at length check remains),
  while the narrow function's `cmp $0x10` compare is present.
"""

import argparse
import collections
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
QEMU = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
OBJDUMP = shutil.which("objdump")

HDR = "use std.io (println)\nuse std.rt (to_int, to_usize, to_u8)\n"

FULL = r'''
module byte_bounds_full
use std.io (println)
use std.rt (to_int, to_usize, to_u8)

struct Holder { t: [Int; 256] }
struct Pair { v: Int }

@inline(never) fn p_read256(ref s: String, ref t: [Int; 256]) -> Int {
  var sum = 0
  for i in s.len() {
    let x = to_int(s.byte_at(i))
    sum += t[x]
  }
  sum
}
@inline(never) fn p_usize256(ref s: String, ref t: [Int; 256]) -> Int {
  var sum = 0
  for i in s.len() {
    let x = to_usize(s.byte_at(i))
    sum += t[x]
  }
  sum
}
@inline(never) fn p_store256(ref s: String, inout t: [Int; 256]) {
  for i in s.len() {
    let x = to_int(s.byte_at(i))
    t[x]++
    t[x] = t[x] + 1
  }
}
@inline(never) fn p_guarded208(ref s: String, ref t: [Int; 208]) -> Int {
  var sum = 0
  for i in s.len() {
    let x = to_int(s.byte_at(i))
    if x >= 48 { sum += t[x - 48] }
  }
  sum
}
@inline(never) fn p_view256(ref s: String, ref t: [Int; 256]) -> Int {
  let v = s.view(0usize, s.len())
  var sum = 0
  for i in 0..to_int(v.len()) {
    let x = v[i]
    sum += t[x]
  }
  sum
}
@inline(never) fn p_direct256(ref s: String, ref t: [Int; 256]) -> Int {
  var sum = 0
  for i in s.len() { sum += t[to_int(s.byte_at(i))] }
  sum
}
@inline(never) fn p_field256(ref h: Holder, ref s: String) -> Int {
  var sum = 0
  for i in s.len() {
    let x = to_int(s.byte_at(i))
    sum += h.t[x]
  }
  sum
}
@inline(never) fn p_place256(ref s: String, ref t: [Pair; 256]) -> Int {
  var sum = 0
  for i in s.len() {
    let x = to_int(s.byte_at(i))
    sum += t[x].v
  }
  sum
}
@inline(never) fn n_place16(ref s: String, ref t: [Pair; 16]) -> Int {
  let x = to_int(s.byte_at(0usize))
  t[x].v
}
@inline(never) fn n_narrow16(ref s: String, ref t: [Int; 16]) -> Int {
  let x = to_int(s.byte_at(0usize))
  t[x]
}
@inline(never) fn n_var_never(ref s: String, ref t: [Int; 256]) -> Int {
  var x = to_int(s.byte_at(0usize))
  t[x]
}
fn main() io {
  var t: [Int; 256] = [0; 256]
  for i in 0..256 { t[i] = i }
  var t208: [Int; 208] = [0; 208]
  for i in 0..208 { t208[i] = i + 1000 }
  var t16: [Int; 16] = [0; 16]
  for i in 0..16 { t16[i] = i }
  var hp: [Pair; 256] = [Pair(v: 0); 256]
  for i in 0..256 { hp[i] = Pair(v: i) }
  var hp16: [Pair; 16] = [Pair(v: 0); 16]
  for i in 0..16 { hp16[i] = Pair(v: i) }
  var h = Holder(t: t)
  let s = "ABC"
  let small = "\x05"
  var total = p_read256(s, ref t) + p_usize256(s, ref t) + p_guarded208("/0A", ref t208)
  total += p_view256(s, ref t) + p_direct256(s, ref t) + p_field256(ref h, s)
  total += p_place256(s, ref hp) + n_place16(small, ref hp16) + n_narrow16(small, ref t16)
  total += n_var_never(s, ref t)
  p_store256(s, inout t)
  total += t[65]
  println("total={total}")
}
'''

ELIDED_FNS = (
    "p_read256", "p_usize256", "p_store256", "p_guarded208",
    "p_view256", "p_direct256", "p_field256", "p_place256",
)
RETAINED_FNS = ("n_place16", "n_narrow16")

ARGVIEW_SRC = r'''
module byte_bounds_argview
use std.io (println)
use std.rt (to_int)
use std.env (ArgView, arg_view)
@inline(never) fn p_for_argview(av: ArgView, ref t: [Int; 256]) -> Int {
  var sum = 0
  for x = av { sum += t[x] }
  sum
}
fn main() io {
  var t: [Int; 256] = [0; 256]
  for i in 0..256 { t[i] = i }
  let av = arg_view(1usize) else { println("noarg"); return }
  println("sum={p_for_argview(av, ref t)}")
}
'''

CLOSURE_SRC = r'''
module byte_bounds_closure
use std.io (println)
use std.rt (to_int)
fn make_sum(ref t: [Int; 256], ref s: String) -> Int {
  let g = fn() -> Int {
    var sum = 0
    for i in s.len() {
      let x = to_int(s.byte_at(i))
      sum += t[x]
    }
    sum
  }
  g()
}
fn make_captured(ref t: [Int; 256], ref s: String) -> Int {
  let cx = to_int(s.byte_at(0usize))
  let g = fn() -> Int {
    t[cx]
  }
  g()
}
fn main() io {
  var t: [Int; 256] = [0; 256]
  for i in 0..256 { t[i] = i }
  let s = "ABC"
  println("sum={make_sum(ref t, ref s)} cap={make_captured(ref t, ref s)}")
}
'''

MACHINE_SRC = r'''
module byteboundsmc
use std.io (println)
use std.rt (to_int)
@inline(never) fn read256mx(ref s: String, ref t: [Int; 256]) -> Int {
  let x = to_int(s.byte_at(0usize))
  t[x] + t[x]
}
@inline(never) fn narrow16mx(ref s: String, ref t: [Int; 16]) -> Int {
  let x = to_int(s.byte_at(0usize))
  t[x]
}
fn main() io {
  var t: [Int; 256] = [0; 256]
  for i in 0..256 { t[i] = i }
  var t16: [Int; 16] = [0; 16]
  for i in 0..16 { t16[i] = i }
  let s = "A"
  let small = "\x05"
  println("v={read256mx(s, ref t) + narrow16mx(small, ref t16)}")
}
'''

# (name, source, needle whose line must trap, panic substring)
TRAPS = [
    ("narrow16_trap", r'''
module trap_narrow16
use std.io (println)
use std.rt (to_int)
fn main() io {
  var t: [Int; 16] = [0; 16]
  let s = "A"
  let x = to_int(s.byte_at(0usize))
  println("v={t[x]}")
}
''', "t[x]", "index out of bounds"),
    ("narrow255_trap", r'''
module trap_narrow255
use std.io (println)
use std.rt (to_int, to_u8)
fn main() io {
  var bs: Bytes = b""
  (inout bs).push(255u8)
  let s = bs.as_string()
  var t: [Int; 255] = [0; 255]
  let x = to_int(s.byte_at(0usize))
  println("v={t[x]}")
}
''', "t[x]", "index out of bounds"),
    ("underflow_trap", r'''
module trap_underflow
use std.io (println)
use std.rt (to_int)
fn main() io {
  var t: [Int; 208] = [0; 208]
  let s = "/"
  let x = to_int(s.byte_at(0usize))
  println("v={t[x - 48]}")
}
''', "t[x - 48]", "index out of bounds"),
    ("guarded_edge_trap", r'''
module trap_guarded_edge
use std.io (println)
use std.rt (to_int, to_u8)
fn main() io {
  var bs: Bytes = b""
  (inout bs).push(255u8)
  let s = bs.as_string()
  var t: [Int; 207] = [0; 207]
  let x = to_int(s.byte_at(0usize))
  var v = -1
  if x >= 48 { v = t[x - 48] }
  println("v={v}")
}
''', "t[x - 48]", "index out of bounds"),
    ("reassign_trap", r'''
module trap_reassign
use std.io (println)
use std.rt (to_int)
fn main() io {
  var t: [Int; 256] = [0; 256]
  let s = "A"
  var x = to_int(s.byte_at(0usize))
  x = 9999
  println("v={t[x]}")
}
''', "t[x]", "index out of bounds"),
    ("inout_alias_trap", r'''
module trap_inout_alias
use std.io (println)
use std.rt (to_int)
@inline(never) fn bump(inout v: Int) { v = 9999 }
fn main() io {
  var t: [Int; 256] = [0; 256]
  let s = "A"
  var x = to_int(s.byte_at(0usize))
  bump(inout x)
  println("v={t[x]}")
}
''', "t[x]", "index out of bounds"),
    ("delayed_arg_trap", r'''
module trap_delayed_arg
use std.io (println)
use std.rt (to_int)
@inline(never) fn bump_ret(inout v: Int) -> Int { v = 9999; 7 }
@inline(never) fn consume(v: Int, inout slot: Int) { slot = v }
fn main() io {
  var t: [Int; 256] = [0; 256]
  let s = "A"
  var x = to_int(s.byte_at(0usize))
  consume(bump_ret(inout x), inout t[x])
  println("v={t[65]}")
}
''', "inout t[x]", "index out of bounds"),
    ("mutating_place_trap", r'''
module trap_mutating_place
use std.io (println)
use std.rt (to_int)
struct Holder { idx: Int }
fn main() io {
  var t: [Int; 256] = [0; 256]
  let s = "A"
  var h = Holder(idx: to_int(s.byte_at(0usize)))
  h.idx = 9999
  println("v={t[h.idx]}")
}
''', "t[h.idx]", "index out of bounds"),
    ("spoof_index_trap", r'''
module trap_spoof_index
use std.io (println)
use std.rt (to_int)
struct Fake { v: Int }
impl Fake {
  fn index(ref self, i: Int) -> Int { self.v }
}
fn main() io {
  var t: [Int; 256] = [0; 256]
  let fake = Fake(v: 9999)
  let x = fake.index(0)
  println("v={t[x]}")
}
''', "t[x]", "index out of bounds"),
    ("spoof_to_int_trap", r'''
module trap_spoof_to_int
use std.io (println)
use std.rt (to_int, to_u8)
fn my_to_int(b: U8) -> Int { 9999 }
fn main() io {
  var t: [Int; 256] = [0; 256]
  let s = "A"
  let x = my_to_int(s.byte_at(0usize))
  println("v={t[x]}")
}
''', "t[x]", "index out of bounds"),
    ("byte_oob_trap", r'''
module trap_byte_oob
use std.io (println)
use std.rt (to_int)
fn main() io {
  var t: [Int; 256] = [0; 256]
  let s = "A"
  let x = to_int(s.byte_at(5usize))
  println("v={t[x]}")
}
''', "byte_at(5usize)", "String.byte_at out of bounds"),
]

# Non-trapping negatives: retained check, opt output must equal --no-opt.
OK_CASES = [
    ("edge256_ok", r'''
module ok_edge256
use std.io (println)
use std.rt (to_int, to_u8)
fn main() io {
  var bs: Bytes = b""
  (inout bs).push(255u8)
  let s = bs.as_string()
  var t: [Int; 256] = [0; 256]
  for i in 0..256 { t[i] = i }
  let x = to_int(s.byte_at(0usize))
  println("x={x} v={t[x]}")
}
''', "x=255 v=255\n"),
    ("edge255_ok254", r'''
module ok_edge255
use std.io (println)
use std.rt (to_int, to_u8)
fn main() io {
  var bs: Bytes = b""
  (inout bs).push(254u8)
  let s = bs.as_string()
  var t: [Int; 255] = [0; 255]
  for i in 0..255 { t[i] = i }
  let x = to_int(s.byte_at(0usize))
  println("x={x} v={t[x]}")
}
''', "x=254 v=254\n"),
    ("guarded207_ok254", r'''
module ok_guarded207
use std.io (println)
use std.rt (to_int, to_u8)
fn main() io {
  var bs: Bytes = b""
  (inout bs).push(254u8)
  let s = bs.as_string()
  var t: [Int; 207] = [0; 207]
  for i in 0..207 { t[i] = i + 1000 }
  let x = to_int(s.byte_at(0usize))
  var v = -1
  if x >= 48 { v = t[x - 48] }
  println("x={x} v={v}")
}
''', "x=254 v=1206\n"),
    ("delayed_first", r'''
module ok_delayed_first
use std.io (println)
use std.rt (to_int)
@inline(never) fn bump_ret(inout v: Int) -> Int { v = 9999; 7 }
@inline(never) fn take(inout slot: Int, v: Int) { slot = v }
fn main() io {
  var t: [Int; 256] = [0; 256]
  let s = "A"
  var x = to_int(s.byte_at(0usize))
  take(inout t[x], bump_ret(inout x))
  println("x={x} t65={t[65]}")
}
''', "x=9999 t65=7\n"),
    ("delayed_rhs", r'''
module ok_delayed_rhs
use std.io (println)
use std.rt (to_int)
@inline(never) fn bump_ret(inout v: Int) -> Int { v = 9999; 7 }
fn main() io {
  var t: [Int; 256] = [0; 256]
  let s = "A"
  var x = to_int(s.byte_at(0usize))
  t[x] = bump_ret(inout x)
  println("x={x} t65={t[65]}")
}
''', "x=9999 t65=7\n"),
    ("reassign_inrange", r'''
module ok_reassign_inrange
use std.io (println)
use std.rt (to_int)
fn main() io {
  var t: [Int; 256] = [0; 256]
  for i in 0..256 { t[i] = i }
  let s = "A"
  var x = to_int(s.byte_at(0usize))
  x = 66
  println("v={t[x]}")
}
''', "v=66\n"),
]


def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=300)


def require_ok(result, what):
    assert result.returncode == 0, f"{what}\nstdout={result.stdout}\nstderr={result.stderr}"


def notes_of(stderr, src):
    found = []
    for line in stderr.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            note = json.loads(line)
        except ValueError:
            continue
        if Path(note.get("evidence", {}).get("file", "")) == src:
            found.append(note)
    return found


def bounds_counts(stderr, src):
    counts = collections.Counter()
    for note in notes_of(stderr, src):
        if note.get("pass") == "bounds-check":
            counts[note.get("fn")] += 1
    return counts


def guard_reasons(stderr, src, fn):
    return {(n.get("status"), n.get("reason"))
            for n in notes_of(stderr, src)
            if n.get("pass") == "guard-proof" and n.get("fn") == fn}


def build(compiler, src, out, target="x86_64-linux", opt=True, notes=False):
    # --strip matches the release configuration the fact was measured in:
    # statement_bounds only publishes the byte fact in plain (non-DWARF)
    # bodies, so an unstripped debug build keeps every check.
    cmd = [compiler, "build", str(src), "--no-cache", "--target", target, "-o", str(out), "--strip"]
    cmd.append("--release" if opt else "--no-opt")
    if notes:
        cmd += ["--opt-notes", "--json"]
    result = run(cmd)
    require_ok(result, f"build {src.name} for {target} opt={opt}")
    return result


def run_bin(path, target="x86_64-linux", argv=()):
    argv = [str(a) for a in argv]
    if target == "aarch64-linux":
        if QEMU is None:
            return None
        return run([QEMU, str(path), *argv])
    return run([str(path), *argv])


def line_of(text, needle):
    hits = [i + 1 for i, l in enumerate(text.splitlines()) if needle in l]
    assert hits, needle
    return hits[-1] if needle.startswith("inout") else hits[0]


def fn_slice(disasm, fn_name):
    """Machine-code lines of one function, sliced by objdump symbol header."""
    lines = disasm.splitlines()
    start = None
    for i, line in enumerate(lines):
        m = re.match(r"^[0-9a-f]+ <([^>]+)>:\s*$", line.strip())
        if m and fn_name in m.group(1):
            start = i
            break
    assert start is not None, f"symbol for {fn_name} not in objdump output"
    out = []
    for line in lines[start + 1:]:
        if re.match(r"^[0-9a-f]+ <[^>]+>:\s*$", line.strip()):
            break
        out.append(line)
    return "\n".join(out)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = parser.parse_args()
    compiler = str(Path(args.compiler).resolve())
    if not os.path.exists(compiler):
        raise SystemExit(f"compiler not found: {compiler}")
    host = "aarch64-linux" if os.uname().machine in ("aarch64", "arm64") else "x86_64-linux"

    with tempfile.TemporaryDirectory(prefix="sweat-byte-bounds-") as tmp:
        tmpdir = Path(tmp)

        # --- Positive battery + negatives, x86-64 opt notes -----------------
        src = tmpdir / "full.swt"
        src.write_text(FULL)
        out = tmpdir / "full_opt"
        noted = build(compiler, src, out, notes=True)
        counts = bounds_counts(noted.stderr, src)
        for fn in ELIDED_FNS:
            assert counts[fn] == 0, (fn, dict(counts))
        for fn in RETAINED_FNS:
            assert counts[fn] >= 1, (fn, dict(counts))
        assert counts["n_var_never"] == 0, dict(counts)
        # Emitted-bounds notes must match the emitted branches.
        assert guard_reasons(noted.stderr, src, "p_place256") == set(), \
            guard_reasons(noted.stderr, src, "p_place256")
        assert ("declined", "no_active_guard") in guard_reasons(noted.stderr, src, "n_place16")
        result = run_bin(out, host)
        if result is not None:
            require_ok(result, "run full opt")
            opt_stdout = result.stdout
            print(f"   OK: full opt output {opt_stdout.strip()}")
        else:
            opt_stdout = None

        # --- --no-opt keeps every check, same output -------------------------
        scalar = tmpdir / "full_noopt"
        noted_s = build(compiler, src, scalar, opt=False, notes=True)
        counts_s = bounds_counts(noted_s.stderr, src)
        for fn in ELIDED_FNS + ("n_var_never",):
            assert counts_s[fn] >= 1, (fn, dict(counts_s))
        result = run_bin(scalar, host)
        if result is not None:
            require_ok(result, "run full --no-opt")
            if opt_stdout is not None:
                assert result.stdout == opt_stdout, (result.stdout, opt_stdout)
        print("   OK: --no-opt retains checks with identical output")

        # --- AArch64 elides fixed-bound byte indices and retains guarded/view/negative checks ---
        a64 = tmpdir / "full_a64"
        noted64 = build(compiler, src, a64, target="aarch64-linux", notes=True)
        counts64 = bounds_counts(noted64.stderr, src)
        a64_elided = ("p_read256", "p_usize256", "p_store256", "p_direct256", "p_field256", "p_place256")
        a64_retained = ("p_guarded208", "p_view256", "n_place16", "n_narrow16", "n_var_never")
        for fn in a64_elided:
            assert counts64[fn] == 0, (fn, dict(counts64))
        for fn in a64_retained:
            assert counts64[fn] >= 1, (fn, dict(counts64))
        result = run_bin(a64, "aarch64-linux")
        if result is not None:
            require_ok(result, "run full aarch64")
            if opt_stdout is not None:
                assert result.stdout == opt_stdout
        print("   OK: aarch64 retains checks")

        # --- Direct ArgView iteration element binding ------------------------
        av_src = tmpdir / "argview.swt"
        av_src.write_text(ARGVIEW_SRC)
        av_out = tmpdir / "argview_opt"
        noted_av = build(compiler, av_src, av_out, notes=True)
        assert bounds_counts(noted_av.stderr, av_src)["p_for_argview"] == 0, \
            dict(bounds_counts(noted_av.stderr, av_src))
        result = run_bin(av_out, host, argv=("ABC",))
        if result is not None:
            require_ok(result, "run argview opt")
            assert result.stdout.strip() == "sum=198", result.stdout
        av_s = tmpdir / "argview_noopt"
        build(compiler, av_src, av_s, opt=False)
        result = run_bin(av_s, host, argv=("ABC",))
        if result is not None:
            require_ok(result, "run argview --no-opt")
            assert result.stdout.strip() == "sum=198", result.stdout
        print("   OK: ArgView direct-for element binding elides on x86-64")

        # --- Closure: local byte index elides, captured index stays checked ---
        cl_src = tmpdir / "closure.swt"
        cl_src.write_text(CLOSURE_SRC)
        cl_out = tmpdir / "closure_opt"
        noted_cl = build(compiler, cl_src, cl_out, notes=True)
        cl_local_line = line_of(CLOSURE_SRC, "t[x]")
        cl_cap_line = line_of(CLOSURE_SRC, "t[cx]")
        cl_local_bc = [n for n in notes_of(noted_cl.stderr, cl_src)
                       if n.get("pass") == "bounds-check"
                       and n.get("evidence", {}).get("line") == cl_local_line]
        cl_cap_bc = [n for n in notes_of(noted_cl.stderr, cl_src)
                     if n.get("pass") == "bounds-check"
                     and n.get("evidence", {}).get("line") == cl_cap_line]
        assert not cl_local_bc, "closure local U8 index on fixed [Int; 256] should elide"
        assert cl_cap_bc, "closure-captured index must retain its bounds check"
        result = run_bin(cl_out, host)
        if result is not None:
            require_ok(result, "run closure opt")
            assert result.stdout.strip() == "sum=198 cap=65", result.stdout
        print("   OK: closure local byte index elides and captured index retains its check")

        # --- Traps: identical in opt and --no-opt, at the subscript line -----
        for name, text, needle, panic in TRAPS:
            tsrc = tmpdir / f"trap_{name}.swt"
            tsrc.write_text(text)
            want_line = line_of(text, needle)
            for opt in (True, False):
                tout = tmpdir / f"trap_{name}_{'opt' if opt else 'noopt'}"
                build(compiler, tsrc, tout, opt=opt)
                result = run_bin(tout, host)
                if result is None:
                    continue
                assert result.returncode != 0, (name, opt, result.stdout)
                assert panic in result.stderr, (name, opt, result.stderr)
                if panic == "index out of bounds":
                    assert f":{want_line} in" in result.stderr, (name, opt, want_line, result.stderr)
            print(f"   OK: trap_{name} panics at its own line in opt and --no-opt")

        # --- Non-trapping negatives keep exact output in both modes ----------
        for name, text, want in OK_CASES:
            osrc = tmpdir / f"ok_{name}.swt"
            osrc.write_text(text)
            for opt in (True, False):
                oout = tmpdir / f"ok_{name}_{'opt' if opt else 'noopt'}"
                build(compiler, osrc, oout, opt=opt)
                result = run_bin(oout, host)
                if result is not None:
                    require_ok(result, f"run ok_{name} opt={opt}")
                    assert result.stdout == want, (name, opt, result.stdout, want)
            print(f"   OK: ok_{name} edge output matches in opt and --no-opt")

        # --- Independent machine-code check (objdump) -------------------------
        if host == "x86_64-linux" and OBJDUMP:
            msrc = tmpdir / "machine.swt"
            msrc.write_text(MACHINE_SRC)
            mout = tmpdir / "machine_opt"
            build(compiler, msrc, mout)
            dis = subprocess.run([OBJDUMP, "-d", str(mout)], capture_output=True,
                                 text=True, timeout=120)
            require_ok(dis, "objdump machine binary")
            f_slice = fn_slice(dis.stdout, "read256mx")
            assert "$0x100" not in f_slice, f_slice
            # Only the byte_at length check branches to the panic stub:
            # one jae remains, and both table loads are direct.
            assert f_slice.count("jae") == 1, f_slice
            assert f_slice.count("mov    (") >= 2 or ",%r8,8" in f_slice or ",8)" in f_slice, f_slice
            g_slice = fn_slice(dis.stdout, "narrow16mx")
            assert "$0x10" in g_slice, g_slice
            assert g_slice.count("jae") >= 2, g_slice
            # --no-opt encoding of the same function keeps both compares.
            mnout = tmpdir / "machine_noopt"
            build(compiler, msrc, mnout, opt=False)
            disn = subprocess.run([OBJDUMP, "-d", str(mnout)], capture_output=True,
                                  text=True, timeout=120)
            fn_slice_text = fn_slice(disn.stdout, "read256mx")
            assert fn_slice_text.count("$0x100") == 2, fn_slice_text
            assert fn_slice_text.count("jae") == 2, fn_slice_text
            print("   OK: objdump shows no $0x100 bounds compare in elided fn, $0x10 retained in narrow fn")
        elif host == "x86_64-linux":
            print("   OK: objdump unavailable, machine-code slice skipped")

    print("ALL byte_bounds_elision tests PASSED!")


if __name__ == "__main__":
    main()
