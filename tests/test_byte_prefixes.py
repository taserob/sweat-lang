#!/usr/bin/env python3
"""Check coupled byte sums, exact checked fallbacks and read boundaries."""

import argparse
import json
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
MAX = 2**63 - 1
MIN = -2**63
# Include a power of two, the largest supported divisor and initial values
# above the modulus. Empty ranges must leave both initial values unchanged.
CASES = {
    "power": (2, 1, 0),
    "small": (255, 254, 254),
    "named": (4093, 19, 29),
    "saved": (65521, 1, 0),
    "large": (1048575, 1048574, 1048574),
    "unreduced": (997, 2096155, 255),
}

HEADER = r'''module prefixes
use std.env (ArgView, arg_view)
use std.io (println)
use std.rt (addr_of, ptr_from_int, store_u8, store_u64, syscall, to_u8, to_u64, to_usize)
const PRIME: Int = 4093
'''


def positive(name, divisor, prefix, total):
    save = "  let limit = s.size\n" if name == "saved" else ""
    bound = "limit" if save else "s.size"
    d = "PRIME" if name == "named" else divisor
    return f"""
@inline(never)
fn {name}(s: ArgView) -> Int {{
  var p = {prefix}
  var q = {total}
{save}  for i in 0..{bound} {{
    p = (p + s[i]) % {d}
    q = (q + p) % {d}
  }}
  p + 2097152 * q
}}
"""


# Every function here must retain the ordinary checked loop. In particular,
# reassociation may not suppress a negative remainder, observer, or trap.
REJECT = {
    "mixed": ("", "p = (p + s[i]) % 997; q = (q + p) % 991"),
    "reversed": ("", "q = (q + p) % 997; p = (p + s[i]) % 997"),
    "different": ("", "p = (p + s[i]) % 997; q = (q + q) % 997"),
    "same": ("", "p = (p + s[i]) % 997; p = (p + p) % 997"),
    "effect": ("", "p = (p + s[i]) % 997; seen += p; q = (q + p) % 997"),
    "escaped": ("set_negative(inout q)", "p = (p + s[i]) % 997; q = (q + p) % 997"),
    "negative": ("if s.size > 1 { p = -19 }", "p = (p + s[i]) % 997; q = (q + p) % 997"),
    "too_high": ("", "p = (p + s[i]) % 997; q = (q + p) % 997"),
    "wide": ("", "p = (p + s[i]) % 1048576; q = (q + p) % 1048576"),
    "dynamic": ("let d = s.size + 2", "p = (p + s[i]) % d; q = (q + p) % d"),
    "foreign": ("let v = Row(base: 13)", "p = (p + v[i]) % 997; q = (q + p) % 997"),
    "outer": ("", "p = (p + s[i]) % 997; if i == 3 { break }; q = (q + p) % 997"),
}


def rejected(name, before, body):
    setup = f"  {before}\n" if before else ""
    initial = 2096156 if name == "too_high" else 1
    return f"""
@inline(never)
fn {name}(s: ArgView) -> Int {{
  var p = {initial}
  var q = 2
{setup}  for i in 0..s.size {{ {body} }}
  p + 2097152 * q
}}
"""


OTHERS = r'''
var seen: Int = 0
struct Row { base: Int }
impl Row {
  fn index(ref self, i: Int) -> Int { seen++; self.base + i }
}
@inline(never)
fn set_negative(inout v: Int) { v = -1000 }

@inline(never)
fn with_seeds(s: ArgView, a: Int, b: Int) -> Int {
  var p = a
  var q = b
  for i in s.size {
    p = (p + s[i]) % 997
    q = (q + p) % 997
  }
  p + q
}
@inline(never)
fn shifted(s: ArgView) -> Int {
  var p = 1
  var q = 0
  for i in s.size {
    p = (p + s[i + 1]) % 997
    q = (q + p) % 997
  }
  p + q
}
@inline(never)
fn other_view(s: ArgView, t: ArgView) -> Int {
  var p = 1
  var q = 0
  for i in s.size {
    p = (p + t[i]) % 997
    q = (q + p) % 997
  }
  p + q
}
@inline(never)
fn changed(s: ArgView) -> Int {
  var p = 1
  var q = 0
  var n = s.size
  n++
  for i in n {
    p = (p + s[i]) % 997
    q = (q + p) % 997
  }
  p + q
}
@inline(never)
fn conditional(s: ArgView) -> Int {
  var p = 1
  var q = 0
  if s.size > 0 {
    if s[0] == 254 { q = 9223372036854775807 }
    else { p = 9223372036854775807 }
  }
  for i in s.size {
    p = (p + s[i]) % 997
    q = (q + p) % 997
  }
  p + q
}
@inline(never)
fn after(s: ArgView) -> Int {
  var p = 1
  var q = 0
  for i in s.size {
    p = (p + s[i]) % 997
    q = (q + p) % 997
  }
  if s.size == 5 { q = -1 }
  p + q
}
@inline(never)
fn zero_modulus(s: ArgView, d: Int) -> Int {
  var p = 1
  var q = 0
  for i in s.size {
    p = (p + s[i]) % d
    q = (q + p) % d
  }
  p + q
}
'''

MAIN = r'''
// Sandwich 33 pages between guard pages. Check both ends independently,
// including partial last groups and an empty view on an inaccessible page.
fn pages(original: ArgView) unsafe io {
  let size = 33 * 4096
  let area = syscall(9, 0, size + 8192, 3, 34, -1, 0)
  assert area > 0
  let first = area + 4096
  assert syscall(10, area, 4096, 0, 0, 0, 0) == 0
  assert syscall(10, first + size, 4096, 0, 0, 0, 0) == 0
  let p = ptr_from_int(to_usize(first))
  for i in 0usize..to_usize(size) { store_u8(p, i, to_u8(i * 73usize + 19usize)) }
  var s = original
  for n in [LENGTHS] {
    store_u64(addr_of(s), 8usize, to_u64(n))
    store_u64(addr_of(s), 0usize, to_u64(first))
    show(s)
    store_u64(addr_of(s), 0usize, to_u64(first + size - n))
    show(s)
  }
  assert syscall(11, area, size + 8192, 0, 0, 0, 0) == 0
}

fn main() io {
  let mode = arg_view(1usize) else { return }
  let s = arg_view(2usize) else { return }
  let k = mode.parse_int().unwrap_or(-1)
  if k == 0 { show(s); return }
  if k == 1 { unsafe { pages(s) }; return }
  if k == 2 { rejected_cases(s); return }
  let value = match k {
    3 { shifted(s) }
    4 { other_view(s, mode) }
    5 { changed(s) }
    6 { conditional(s) }
    7 { zero_modulus(s, 0) }
    _ {
      let a = arg_view(3usize) else { return }
      let b = arg_view(4usize) else { return }
      with_seeds(s, a.parse_int().unwrap_or(0), b.parse_int().unwrap_or(0))
    }
  }
  println("{value}")
}
'''

LENGTHS = [*range(33), 63, 64, 65, 1016, 1023, 1024, 1025, 1032, 2047, 2048,
           2049, 65528, 65535, 65536, 65537, 65543, 65544, 131071, 131072, 131073]


def show_fn(name, names, extra=""):
    calls = " ".join("{" + n + "(s)}" for n in names)
    return f'\nfn {name}(s: ArgView) io {{ println("{calls}{extra}") }}\n'


def source():
    return (HEADER + "".join(positive(n, *v) for n, v in CASES.items()) + OTHERS
            + "".join(rejected(n, *v) for n, v in REJECT.items())
            + show_fn("show", CASES) + show_fn("rejected_cases", [*REJECT, "after"], " {seen}")
            + MAIN.replace("LENGTHS", ", ".join(map(str, LENGTHS))))


def show(data):
    # Closed form independent of both the scalar lowering and block sizes.
    weight = sum((len(data) - i) * b for i, b in enumerate(data))
    values = []
    for d, p, q in CASES.values():
        if data:
            q = (q + len(data)*p + weight) % d
            p = (p + sum(data)) % d
        values.append(p + 2097152*q)
    return (" ".join(map(str, values)) + "\n").encode()


def rem(n, d):
    return n % d if n >= 0 else -((-n) % d)


def reject_values(data):
    values = []
    seen = 0
    for name in [*REJECT, "after"]:
        p = 2096156 if name == "too_high" else 1
        if name == "negative" and len(data) > 1:
            p = -19
        q = -1000 if name == "escaped" else 0 if name == "after" else 2
        d = {"wide": 1048576, "dynamic": len(data) + 2}.get(name, 997)
        for i, x in enumerate(data):
            if name == "foreign":
                x = 13 + i
                seen += 1
            old = p
            p = rem(p+x, d)
            if name == "same":
                p = rem(p+p, d)
                continue
            if name == "outer" and i == 3:
                break
            if name == "effect":
                seen += p
            y = old if name == "reversed" else q if name == "different" else p
            q = rem(q+y, 991 if name == "mixed" else d)
        if name == "after":
            values.append(p + (-1 if len(data) == 5 else q))
        else:
            values.append(p + 2097152*q)
    return (" ".join(map(str, [*values, seen])) + "\n").encode()


def checked_seeds(data, p, q):
    for x in data:
        if not MIN <= p + x <= MAX:
            return b"integer overflow"
        p = rem(p+x, 997)
        if not MIN <= q + p <= MAX:
            return b"integer overflow"
        q = rem(q+p, 997)
    return f"{p+q}\n".encode()


def cases():
    buf = bytes((73*i+19) & 255 for i in range(33*4096))
    yield (1, b""), b"".join(show(b) for n in LENGTHS for b in (buf[:n], buf[len(buf)-n:]))
    for n in LENGTHS:
        if n > 131071:  # Linux's per-argument byte limit, including NUL
            continue
        data = bytes((i*171 + n*13) % 255 + 1 for i in range(n))
        yield (0, data), show(data)
        if n < 2050:
            yield (2, data), reject_values(data)
    for n in (8, 1024, 65536, 131071):
        yield (0, b"\xff"*n), show(b"\xff"*n)
    for n in (1, 8, 17, 1025):
        for mode in (3, 4, 5):
            yield (mode, b"x"*(n+1)), b"ArgView.byte_at out of bounds"
        for first in (b"\xfe", b"\xff"):
            yield (6, first * n), b"integer overflow"
        yield (7, b"z"*n), b"division by zero"
    for a in (MIN, -2001, -1, 0, 2097152, MAX-1, MAX):
        for b in (MIN, -1, 1, MAX):
            for data in (b"\x01"*9, b"\xff"*16):
                yield (8, data, str(a), str(b)), checked_seeds(data, a, b)


def emission(exe, log, simd, text):
    applied = {}
    for line in log.splitlines():
        if not line.startswith("{"):
            continue
        row = json.loads(line)
        if row.get("pass") != "byte-prefixes":
            continue
        assert row["reason"] == "verified_dependency" and row["status"] == "applied", row
        evidence = row["evidence"]
        assert "p = (p + s[i])" in text.splitlines()[evidence["line"] - 1], row
        applied[row["fn"]] = evidence["divisor"]
    expected = {k: v[0] for k, v in CASES.items()} if simd else {}
    assert applied == expected, (applied, expected)
    if dump := shutil.which("objdump"):
        asm = subprocess.check_output([dump, "-d", "-Mintel", exe], text=True)
        assert len(re.findall(r"\bpmaddwd\b", asm)) == len(expected)
        for name in expected:
            body = re.search(rf"^[\da-f]+ <\S*{len(name)}{name}_[\da-f]+>:\n(.+?)(?:\n\n|\Z)", asm, re.M | re.S)[1]
            assert re.search(r"\bshr\b.*\bje\b.*\bmovq\b.*\bpsadbw\b.*\bpunpcklbw\b.*\bpmaddwd\b.*"
                             r"\bpaddd\b.*\bpshufd\b.*\bpshufd\b", body, re.S), body


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    compiler = parser.parse_args().compiler.resolve()
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        print("Byte prefix tests require x86-64 Linux")
        return
    with tempfile.TemporaryDirectory(prefix="sweat-prefixes-") as tmp:
        src = Path(tmp) / "prefixes.swt"
        exe = Path(tmp) / "prefixes"
        text = source()
        src.write_text(text)
        tests = list(cases())
        traps = {}
        for flags in (("--no-opt",), ("--release", "--no-simd"), ("--release",)):
            build = subprocess.run([compiler, "build", src, *flags, "--strip", "--no-cache", "--verify-codegen",
                                    "--opt-notes", "--json", "-o", exe], text=True, capture_output=True, timeout=60)
            assert build.returncode == 0, build.stderr[-3000:]
            emission(exe, build.stderr, flags == ("--release",), text)
            for i, ((mode, *args), expected) in enumerate(tests):
                got = subprocess.run([exe, str(mode), *args], capture_output=True, timeout=10)
                if expected.endswith(b"\n"):
                    assert (got.returncode, got.stdout, got.stderr) == (0, expected, b""), (
                        i, mode, got.returncode, got.stderr[:300], got.stdout[:200], expected[:200])
                else:
                    assert got.returncode == 101 and not got.stdout and expected in got.stderr, (i, mode, got.stderr)
                    assert traps.setdefault(i, got.stderr) == got.stderr, (i, mode, traps[i], got.stderr)
            print(*flags, "passed", len(tests), "byte prefix cases including guard pages and", len(traps), "exact traps")


if __name__ == "__main__":
    main()
