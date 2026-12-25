#!/usr/bin/env python3
"""Differential tests for the x64 byte predicate reduction.

Covers let-bound and direct OR chains over ArgView, String (byte_at) and
StringView receivers, dynamic/inclusive/reversed ranges, count overflow
trap locations, and optimizer rejects that must stay scalar.
"""
import argparse
import platform
import random
import re
import tempfile
from pathlib import Path

from test_native_layout import OBJDUMP, ROOT, build, execute, run, write_source

SOURCE = r'''module byte_classification
use std.core (StringView)
use std.env (ArgView, arg_view)
use std.io (println)
use std.rt (to_int, to_usize, to_u32)

@inline(never)
fn arg_let_or(s: ArgView) -> Int {
  var v
  for i in s.size {
    let c = s[i]
    if c == 97 || c == 101 || c == 105 || c == 111 || c == 117 { v++ }
  }
  v
}
@inline(never)
fn arg_short(s: ArgView) -> Int {
  var v
  for i in s.size {
    c := s[i]
    if c == 97 || c == 101 || c == 105 || c == 111 || c == 117 { v++ }
  }
  v
}
@inline(never)
fn arg_direct_or(s: ArgView) -> Int {
  var v
  for i in s.size {
    if s[i] == 97 || s[i] == 98 { v++ }
  }
  v
}
@inline(never)
fn arg_byte_at(s: ArgView) -> Int {
  var v
  for i in s.size {
    let c = to_int(s.byte_at(to_usize(i)))
    if c == 97 || c == 200 { v++ }
  }
  v
}
@inline(never)
fn arg_conv_result(s: ArgView) -> Int {
  var v
  for i in s.size {
    let c = to_u32(s[i])
    if c == 97u32 || c == 101u32 { v++ }
  }
  v
}
@inline(never)
fn arg_conv_index(s: ArgView) -> Int {
  var v
  for i in s.size {
    let c = s.byte_at(to_usize(i))
    if c == 97u8 || c == 101u8 { v++ }
  }
  v
}
@inline(never)
fn str_let_or(s: String) -> Int {
  var v
  for i in s.len() {
    let c = s.byte_at(i)
    if c == 97u8 || c == 101u8 { v++ }
  }
  v
}
@inline(never)
fn view_let_or(v: StringView) -> Int {
  var n
  for i in v.size {
    let c = v[i]
    if c == 97 || c == 101 { n++ }
  }
  n
}
@inline(never)
fn var_temp(s: ArgView) -> Int {
  var v
  for i in s.size {
    var c = s[i]
    if c == 97 || c == 101 { v++ }
  }
  v
}
@inline(never)
fn eight_vals(s: ArgView) -> Int {
  var v
  for i in s.size {
    let c = s[i]
    if c == 0 || c == 1 || c == 97 || c == 98 || c == 99 || c == 200 || c == 255 || c == 66 { v++ }
  }
  v
}
@inline(never)
fn nine_vals(s: ArgView) -> Int {
  var v
  for i in s.size {
    let c = s[i]
    if c == 0 || c == 1 || c == 97 || c == 98 || c == 99 || c == 200 || c == 255 || c == 66 || c == 67 { v++ }
  }
  v
}
@inline(never)
fn nine_runs(s: ArgView) -> Int {
  var v
  for i in s.size {
    let c = s[i]
    if c == 97 || c == 99 || c == 101 || c == 103 || c == 105 || c == 107 || c == 109 || c == 111 || c == 113 { v++ }
  }
  v
}
@inline(never)
fn dup_vals(s: ArgView) -> Int {
  var v
  for i in s.size {
    let c = s[i]
    if c == 97 || c == 97 || c == 101 { v++ }
  }
  v
}
@inline(never)
fn dyn_pivot(s: ArgView, p: Int) -> Int {
  var v
  for i in s.size {
    let c = s[i]
    if c == p || c == 101 { v++ }
  }
  v
}
@inline(never)
fn with_else(s: ArgView) -> Int {
  var v
  for i in s.size {
    let c = s[i]
    if c == 97 || c == 101 { v++ } else { v += 2 }
  }
  v
}
@inline(never)
fn rev_range(s: ArgView, a: Int, b: Int) -> Int {
  var v
  for i in a..b {
    let c = s[i]
    if c == 97 || c == 101 { v++ }
  }
  v
}
@inline(never)
fn incl_range(s: ArgView, a: Int, b: Int) -> Int {
  var v
  for i in a..=b {
    let c = s[i]
    if c == 97 || c == 101 { v++ }
  }
  v
}
@inline(never)
fn usize_count(s: ArgView, start: USize) -> USize {
  var v = start
  for i in s.size {
    let c = s[i]
    if c == 97 || c == 101 { v++ }
  }
  v
}
@inline(never)
fn ovf_count(s: ArgView, start: Int) -> Int {
  var v = start
  for i in s.size {
    let c = s[i]
    if c == 97 || c == 101 { v++ }
  }
  v
}
@inline(never)
fn hi_string() -> String {
  var s = ""
  for _ in 64 { s = s + String.from_byte(200u8) + String.from_byte(255u8) + String.from_byte(128u8) + String.from_byte(97u8) }
  s
}
@inline(never)
fn high_vals(s: String) -> Int {
  var v
  for i in s.len() {
    let c = s.byte_at(i)
    if c == 200u8 || c == 255u8 || c == 128u8 { v++ }
  }
  v
}
@inline(never)
fn single_128(s: String) -> Int {
  var v
  for i in s.len() {
    let c = s.byte_at(i)
    if c == 128u8 { v++ }
  }
  v
}
@inline(never)
fn eight_str(s: String) -> Int {
  var v
  for i in s.len() {
    let c = s.byte_at(i)
    if c == 0u8 || c == 1u8 || c == 97u8 || c == 98u8 || c == 99u8 || c == 200u8 || c == 255u8 || c == 66u8 { v++ }
  }
  v
}
@inline(never)
fn block_string() -> String {
  var blk = String.from_byte(0u8) + String.from_byte(1u8) + String.from_byte(97u8) + String.from_byte(98u8) + String.from_byte(99u8) + String.from_byte(200u8) + String.from_byte(255u8) + String.from_byte(66u8) + String.from_byte(67u8) + String.from_byte(120u8)
  var s = ""
  for _ in 8 { s = s + blk }
  s
}
@inline(never)
fn shorten(inout s: String) -> USize {
  let n = s.len()
  s = "ZZ"
  n
}
@inline(never)
fn end_shortens(orig: String) -> Int {
  var s = orig
  var v
  for i in 0usize..shorten(inout s) {
    let c = s.byte_at(i)
    if c == 97u8 || c == 101u8 { v++ }
  }
  v
}
@inline(never)
fn pivot_empty(s: ArgView, j: Int) -> Int {
  var v
  for i in s.size {
    if s[i] > s[j] { v++ }
  }
  v
}
fn parse_i(idx: USize) io -> Int { match arg_view(idx) { .some(v) { v.parse_int().unwrap_or(0) } .none { 0 } } }
fn parse_u(idx: USize) io -> USize { match arg_view(idx) { .some(v) { match v.parse_u64() { .some(u) { to_usize(u) } .none { 0usize } } } .none { 0usize } } }
fn main() io {
  let mode = parse_i(1usize)
  let a = parse_i(2usize)
  let u = parse_u(3usize)
  let av = arg_view(4usize) else { return }
  let t = av.to_string()
  let v = if av.len() >= 2usize { t.view(1usize, av.len() - 1usize) } else { t.view(0usize, 0usize) }
  match mode {
    0 { println("{arg_let_or(av)} {arg_short(av)} {arg_direct_or(av)} {arg_byte_at(av)} {str_let_or(t)} {view_let_or(v)} {var_temp(av)} {arg_conv_result(av)} {arg_conv_index(av)}") }
    1 { println("{eight_vals(av)} {nine_vals(av)} {nine_runs(av)} {dup_vals(av)} {dyn_pivot(av, a)} {with_else(av)}") }
    2 { println("{usize_count(av, u)}") }
    3 { println("{ovf_count(av, a)}") }
    4 { println("{rev_range(av, a, to_int(u))} {incl_range(av, a, to_int(u))}") }
    5 { let h = hi_string(); let b = block_string(); println("{high_vals(h)} {single_128(h)} {eight_str(b)} {str_let_or(b)}") }
    6 { println("{end_shortens(t)}") }
    7 { println("{pivot_empty(av, a)}") }
    _ { println("ok") }
  }
}
'''


def fn_site(fn_name, needle):
    lines = SOURCE.splitlines()
    start = next(i for i, l in enumerate(lines) if l.startswith(f"fn {fn_name}("))
    for i in range(start, min(start + 20, len(lines))):
        if needle in lines[i]:
            return i + 1
    raise AssertionError((fn_name, needle))


def mainline(mode):
    hits = [n for n, line in enumerate(SOURCE.splitlines(), 1) if line.startswith(f"    {mode} {{")]
    assert len(hits) == 1, (mode, hits)
    return hits[0]


def trap(exe, mode, a, u, msg, frames, text):
    p = execute(exe, mode, a, u, text, timeout=5)
    lines = p.stderr.splitlines()
    assert p.returncode == 101 and not p.stdout and len(lines) == 1 + len(frames), p
    for n, (name, path, ln) in enumerate(frames):
        pos = r"\d+" if ln is None else str(ln)
        frame = re.fullmatch(rf"  #{n} {re.escape(name)} \(({re.escape(path)}:{pos})\)", lines[1 + n])
        assert frame, (lines[1 + n], frames[n])
        if n == 0:
            assert lines[0] == f"panic: {msg} at {frame[1]} in {name}", lines


def count8(data):
    return sum(data.count(bytes([b])) for b in (0, 1, 97, 98, 99, 200, 255, 66))


def check_all(exe, sp):
    env = "<std>/env.swt"
    # Lengths 0..33 plus longer tails crossing several 16-byte vectors.
    alphabet = b"aeioubcxyzAB "
    texts = []
    for n in range(34):
        texts.append(bytes(alphabet[i % len(alphabet)] for i in range(n)))
    rng = random.Random(20261221)
    pool = "aeioubcxyzABéÿ🚀\u00e9\u0080"
    for n in (0, 1, 15, 16, 17, 31, 32, 33, 48, 64, 100):
        texts.append("".join(rng.choice(pool) for _ in range(n)).encode())
    texts.append("éÿ🚀aéÿ🚀aéÿ🚀aéÿ🚀a".encode())
    texts.append(b"x" * 16 + b"a" + b"x" * 15 + b"e")
    for data in texts:
        text = data.decode()
        raw = text.encode()
        view = raw[1:-1] if len(raw) >= 2 else b""
        want0 = " ".join(str(x) for x in (
            sum(raw.count(bytes([b])) for b in (97, 101, 105, 111, 117)),
            sum(raw.count(bytes([b])) for b in (97, 101, 105, 111, 117)),
            raw.count(97) + raw.count(98),
            raw.count(97) + raw.count(200),
            raw.count(97) + raw.count(101),
            sum(view.count(bytes([b])) for b in (97, 101)),
            raw.count(97) + raw.count(101),
            raw.count(97) + raw.count(101),
            raw.count(97) + raw.count(101),
        )) + "\n"
        p = execute(exe, 0, 0, 0, text, timeout=5)
        assert (p.returncode, p.stdout, p.stderr) == (0, want0, ""), (raw, p)
        want1 = " ".join(str(x) for x in (
            count8(raw), count8(raw) + raw.count(67), sum(c in range(97, 114, 2) for c in raw),
            raw.count(97) + raw.count(101),
            raw.count(97) + raw.count(101),
            sum(1 if b in (97, 101) else 2 for b in raw),
        )) + "\n"
        p = execute(exe, 1, 97, 0, text, timeout=5)
        assert (p.returncode, p.stdout, p.stderr) == (0, want1, ""), (raw, p)
        for start in (0, 5):
            p = execute(exe, 2, 0, start, text, timeout=5)
            want = f"{start + raw.count(97) + raw.count(101)}\n"
            assert (p.returncode, p.stdout, p.stderr) == (0, want, ""), (raw, start, p)
    # In-program byte strings: exact 0/1/128/200/255 values, 256 and 80 bytes.
    p = execute(exe, 5, 0, 0, "ignored", timeout=5)
    assert (p.returncode, p.stdout, p.stderr) == (0, "192 64 64 8\n", ""), p
    # Range shapes on a 28-byte text.
    text = "aeiouaaaeiouaaaeiouaaaeiouaa"
    data = text.encode()
    for a, u in ((0, 27), (5, 27), (6, 3), (0, 0), (27, 27), (26, 27)):
        rev = sum(b in (97, 101) for b in data[a:u]) if u > a else 0
        incl = sum(b in (97, 101) for b in data[a:u + 1]) if u >= a else 0
        want = f"{rev} {incl}\n"
        p = execute(exe, 4, a, u, text, timeout=5)
        assert (p.returncode, p.stdout, p.stderr) == (0, want, ""), (a, u, p)
    imax = 9223372036854775807
    umax = 18446744073709551615
    inc_ovf = fn_site("ovf_count", "if c == 97")
    inc_usize = fn_site("usize_count", "if c == 97")
    # Overflow traps report the original increment, scalar tail or vector fold.
    for start, text in ((imax, "aeiou"), (imax, "a" + "x" * 19), (imax - 1, "aa" + "x" * 18)):
        trap(exe, 3, start, 0, "integer overflow",
             [("ovf_count", sp, inc_ovf), ("main", sp, mainline(3))], text)
    for start, text in ((umax, "aeiou"), (umax, "a" + "x" * 19)):
        trap(exe, 2, 0, start, "integer overflow",
             [("usize_count", sp, inc_usize), ("main", sp, mainline(2))], text)
    # Negative start and over-long bound trap at the byte read, unchanged.
    read_site = fn_site("rev_range", "let c = s[i]")
    frames = [("byte_at", env, None), ("index", env, None),
              ("rev_range", sp, read_site), ("main", sp, mainline(4))]
    trap(exe, 4, -1, 3, "ArgView.byte_at out of bounds", frames, "aeiouaa")
    trap(exe, 4, 2, 99, "ArgView.byte_at out of bounds", frames, "aeiouaa")
    # The range end shortens the receiver: the guard must defer to the
    # scalar read trap instead of vector-loading past the new length.
    trap(exe, 6, 0, 0, "String.byte_at out of bounds",
         [("byte_at", "<std>/core.swt", None),
          ("end_shortens", sp, fn_site("end_shortens", "let c = s.byte_at(i)")),
          ("main", sp, mainline(6))], "aeiouaaaeiouaaaeiouaa")
    # An out-of-range dynamic pivot is never touched on a zero-trip loop.
    p = execute(exe, 7, 99, 0, "", timeout=5)
    assert (p.returncode, p.stdout, p.stderr) == (0, "0\n", ""), p
    data28 = "aeiouaaaeiouaaaeiouaaaeiouaa".encode()
    p = execute(exe, 7, 0, 0, data28.decode(), timeout=5)
    assert (p.returncode, p.stdout, p.stderr) == (0, f"{sum(b > 97 for b in data28)}\n", ""), p


def check_instructions(exe):
    disasm = run([OBJDUMP, "-d", exe])
    assert disasm.returncode == 0, disasm

    def body(name):
        m = re.search(rf"^[\da-f]+ <\S*{name}_[\da-f]+>:\n(.+?)(?:\n\n|\Z)",
                      disasm.stdout, flags=re.M | re.S)
        assert m, name
        return m.group(1)

    for name in ("arg_let_or", "arg_short", "arg_direct_or", "arg_byte_at",
                 "arg_conv_result", "arg_conv_index", "str_let_or",
                 "view_let_or", "var_temp", "eight_vals", "nine_vals", "nine_runs", "dup_vals",
                 "usize_count", "ovf_count", "high_vals", "single_128", "eight_str"):
        b = body(name)
        assert ("psadbw" in b or ("pmovmskb" in b and "popcnt" in b)), (name, b)
        # A contiguous pair is one interval; a singleton needs only equality.
        # Multi-byte sets lower to either interval-union `por` or nibble-LUT `v?pshufb`.
        if name not in ("arg_direct_or", "single_128"):
            assert re.search(r"\b(por|v?pshufb)\b", b), (name, b)
    assert "psubb" in body("arg_direct_or")
    assert "pcmpeqb" in body("single_128")
    for name in ("dyn_pivot", "with_else"):
        b = body(name)
        assert "psadbw" not in b and "pmovmskb" not in b, name


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", default=ROOT / "build/sweat-stage2")
    cc = Path(ap.parse_args().compiler).resolve()
    if platform.machine() != "x86_64" or platform.system() != "Linux":
        print("Byte classification tests require x86-64 Linux")
        return
    modes = [["--release", "--strip"], ["--no-opt"], ["--release", "--strip", "--no-simd"]]
    with tempfile.TemporaryDirectory(prefix="sweat-byte-class-") as td:
        sp = str(write_source(Path(td), "main.swt", SOURCE))
        for mi, flags in enumerate(modes):
            exe = Path(td) / f"byteclass-{mi}"
            build(cc, sp, exe, [*flags, "--no-cache"])
            if mi == 0:
                check_instructions(exe)
            check_all(exe, sp)
    print("Byte classification tests passed")


if __name__ == "__main__":
    main()
