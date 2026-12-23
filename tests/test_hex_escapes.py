#!/usr/bin/env python3
r"""GAP-13: `\xNN` hex byte escapes in Sweat literals.

Byte strings (`b"..."`) accept exactly two hex digits, 00-FF, decoded as the
single raw byte (never UTF-8 encoded). Normal strings accept 00-7F only, so
a decoded string can never contain invalid UTF-8 from a hex escape. Raw
strings (`r"..."`, `b#"..."#`) and hash-delimited forms are unchanged.
Existing escapes (`\n`, `\0`, `\u{N}`, ...) keep their exact spans and
diagnostics (E0004). Character literals do not accept `\xNN`.

Usage: python3 tests/test_hex_escapes.py [--compiler PATH]
"""

import argparse
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PASS = 0
FAIL = 0
SWEAT = None


def check(cond, name, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail}")


def run(args, **kw):
    return subprocess.run([SWEAT, *args], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True, timeout=120, **kw)


def write(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


# Prints byte/length values so Python can verify exact decoding without
# needing raw non-UTF-8 bytes on stdout.
VALID_PROGRAM = r'''module main
use std.io (println)
use std.rt (to_int)

fn f(s: String) -> String {
  s
}

fn main() io {
  let b: Bytes = b"\x41\x00\xff\x80\x7f\x0a\x5c\x22\xAB"
  println(String.from_int(to_int(#b)))
  for i in 0usize..#b {
    println(String.from_int(to_int(b[i])))
  }
  let s = "A\x42\x00\x7f\x1b\x414"
  println(String.from_int(to_int(#s)))
  for i in 0usize..#s {
    println(String.from_int(to_int(s.byte_at(i))))
  }
  let raw = r"\x41\xff"
  println(raw)
  println(String.from_int(to_int(#raw)))
  let rawb: Bytes = b#"\x41"#
  println(String.from_int(to_int(#rawb)))
  let u_str = "\u{41}\u{e9}\n\t\\\""
  println(String.from_int(to_int(#u_str)))
  let u_bytes: Bytes = b"\u{e9}"
  println(String.from_int(to_int(#u_bytes)))
  println(String.from_int(to_int(u_bytes[0usize])))
  println(String.from_int(to_int(u_bytes[1usize])))
  let n = 65
  let interp = "v={n}\x42"
  println(interp)
  let nested = "{f(\"\x41\")}"
  println(nested)
  let triple = """a\x41b"""
  println(triple)
  println(String.from_int(to_int(#triple)))
}
'''

EXPECTED_STDOUT = "\n".join([
    "9",                      # b"\x41\x00\xff\x80\x7f\x0a\x5c\x22\xAB"
    "65", "0", "255", "128", "127", "10", "92", "34", "171",
    "7",                      # "A\x42\x00\x7f\x1b\x414"  (\x41 then '4')
    "65", "66", "0", "127", "27", "65", "52",
    r"\x41\xff", "8",         # raw string unchanged
    "4",                      # raw byte string b#"\x41"# unchanged
    "7",                      # "\u{41}\u{e9}\n\t\\\"" -> A + é(2) + 4 escapes
    "2", "195", "169",        # b"\u{e9}" stays UTF-8, unlike b"\xe9"
    "v=65B",                  # interpolation + \x42
    "A",                      # nested literal inside interpolation
    "aAb", "3",               # triple-quoted string
]) + "\n"

# (name, source expression statement, expected diagnostic code or None)
INVALID = [
    (r"string \x80 out of range", r'let s = "\x80"', "hex escape out of range in string literal"),
    (r"string \xFF out of range", r'let s = "\xFF"', "hex escape out of range in string literal"),
    ("string one digit", r'let s = "\x1"', "expected two hex digits after"),
    ("string no digits", r'let s = "\x"', "expected two hex digits after"),
    ("string \\xGG", r'let s = "\xGG"', "expected two hex digits after"),
    ("string \\x1G", r'let s = "\x1G"', "expected two hex digits after"),
    ("string \\xG1", r'let s = "\xG1"', "expected two hex digits after"),
    ("bytes one digit", r'let b: Bytes = b"\x1"', "expected two hex digits after"),
    ("bytes no digits", r'let b: Bytes = b"\x"', "expected two hex digits after"),
    ("bytes \\xGG", r'let b: Bytes = b"\xGG"', "expected two hex digits after"),
    ("char literal \\x41", r"let c = '\x41'", "unknown escape in character literal"),
    ("uppercase \\X41", r'let s = "\X41"', "unknown escape sequence"),
    ("triple-quoted \\x80", r'let s = """\x80"""', "hex escape out of range in string literal"),
    # Pre-existing diagnostics are preserved exactly (code + message):
    ("unknown escape \\q", r'let s = "\q"', "unknown escape sequence"),
    ("bad unicode scalar", r'let s = "\u{110000}"', "invalid unicode scalar"),
]


def main():
    global SWEAT
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=os.environ.get(
        "SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2")))
    args = ap.parse_args()
    SWEAT = os.path.abspath(args.compiler)
    check(os.path.isfile(SWEAT), f"compiler exists: {SWEAT}")

    with tempfile.TemporaryDirectory() as td:
        # --- valid decoding, end to end --------------------------------
        src = os.path.join(td, "prog.swt")
        exe = os.path.join(td, "prog")
        write(src, VALID_PROGRAM)
        r = run(["check", src, "--human"])
        check(r.returncode == 0, "valid program type-checks", r.stderr)
        r = run(["build", src, "--no-cache", "-o", exe, "--human"])
        check(r.returncode == 0, "valid program builds", r.stderr)
        if r.returncode == 0:
            out = subprocess.run([exe], stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, text=True, timeout=30)
            check(out.returncode == 0 and out.stdout == EXPECTED_STDOUT,
                  "byte/string/raw/\\u/interp/triple decoding exact",
                  f"exit={out.returncode}\n{out.stdout!r}\n{out.stderr!r}")

        # --- formatter round-trip preserves \xNN spelling ---------------
        r = run(["fmt", src, "--check"])
        check(r.returncode == 0, "fmt --check on canonical \\xNN source", r.stderr)
        r = run(["fmt", src])  # in-place; must be a no-op rewrite
        after = open(src, encoding="utf-8").read()
        check(r.returncode == 0 and r"\xff" in after and r"\x41" in after
              and after == VALID_PROGRAM,
              "fmt preserves \\xNN spelling verbatim", r.stderr)
        r = run(["fmt", src, "--check"])
        check(r.returncode == 0, "fmt --check still passes after fmt", r.stderr)

        # --- exactly two hex digits: \x123 is \x12 + '3' -----------------
        two = os.path.join(td, "two.swt")
        write(two, 'module main\nfn main() {\n  let b: Bytes = b"\\x123"\n  let _ = b\n}\n')
        r = run(["check", two, "--human"])
        check(r.returncode == 0, r"\x123 consumes exactly two digits", r.stderr)

        # Raw strings are not escape-processed, even for invalid hex:
        raw = os.path.join(td, "raw.swt")
        write(raw, 'module main\nfn main() {\n  let s = r"\\xGG\\x80"\n  let _ = s\n}\n')
        r = run(["check", raw, "--human"])
        check(r.returncode == 0, "raw string \\xGG\\x80 unchanged and valid", r.stderr)

        # --- invalid forms: E0004 with the exact message -----------------
        for name, expr, msg in INVALID:
            p = os.path.join(td, "case.swt")
            write(p, f"module main\nfn main() {{\n  {expr}\n}}\n")
            r = run(["check", p, "--human"])
            check(r.returncode != 0 and "E0004" in r.stderr and msg in r.stderr,
                  f"invalid: {name}", r.stderr.strip().splitlines()[:1])

    print(f"\nTOTAL: {PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
