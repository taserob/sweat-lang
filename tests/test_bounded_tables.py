#!/usr/bin/env python3
"""Private Int table layout, checked scalar accesses and SSE2 prefix minima."""

import argparse
import json
from pathlib import Path
import platform
import random
import re
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
HEADER = """module tables
use std.env (arg_view, ArgView)
use std.io (println)
use std.rt (addr_of, ptr_from_int, store_u8, store_u64, syscall, to_u8, to_u64, to_usize)
"""

ROW = """
@inline(never)
fn NAME(s: ArgView) -> Int {
  var table: [Int; 257] = [0; 257]
  var v = 0
  let half = s.size / 2
  let width = s.size - half
  for j in 0..=width { table[j] = j }
  for i in 1..=half {
    var diag = table[0]
    table[0] = i
    for j in 1..=width {
      let old = table[j]
      v = diag
      if s[i-1] != s[half+j-1] { v += 1 }
      v min= old + 1
      v min= table[j-1] + 1
      table[j] = v
      diag = old
    }
  }
  table[width]
}
"""

ROWS = {
    "distance": ROW,
    "implicit": ROW.replace(": [Int; 257]", "").replace("0..=width", "0..width+1")
                   .replace("let old", "var old").replace("s[i-1] != s[half+j-1]", "s[j+half-1] != s[i-1]"),
    "reordered": ROW.replace("v min= old + 1\n      v min= table[j-1] + 1",
                             "v min= table[j-1] + 1\n      v min= old + 1"),
    "surviving": ROW.replace("  table[width]\n", "  let last = table[width]\n  last + v\n"),
    "unfilled": ROW.replace("  table[width]\n", "  table[23]\n"),
    "first": ROW.replace("  table[width]\n", "  table[0]\n"),
}

# None of these have the vector loop's exact dependence and byte addresses.
DECLINE = {
    "step": ROW.replace("1..=width", "1..=width by 2"),
    "stepped_fill": ROW.replace("0..=width", "0..=width by 2"),
    "mutated": ROW.replace("let width", "var width").replace("  for i in", "  width -= 1\n  for i in"),
    "observer": ROW.replace("      diag = old", "      diag = old\n      v += 1"),
    "swapped": ROW.replace("      v = diag", "      v = old").replace("v min= old", "v min= diag"),
    "nonunit": ROW.replace("v += 1", "v += 2"),
    "different": ROW.replace(" != ", " == "),
    "outside": ROW.replace("s[half+j-1]", "s[half+j]"),
    "too_high": ROW.replace("var diag = table[0]", "var diag = 16384"),
    "conditional": ROW.replace("table[j] = j", "if j > 1 { table[j] = j }"),
}

LAG = """
@inline(never)
fn NAME(k: Int) -> Int {
  var table: [Int; 35] = [0; 35]
  table[0] = 32768
  for j in 1..=10 {
    let previous = table[j-1]
    table[j] = previous
  }
  table[k]
}
"""

EXTRA = """
@inline(never)
fn change(inout t: [Int; 35]) { t[0] = 65536 }

@inline(never)
fn borrow(ref t: [Int; 35]) -> Int { t[0] }

@inline(never)
fn variable(k: Int) -> Int {
  var table = [0; 35]
  for i in 0..=k { table[i] = i }
  for j in 1..=10 {
    let old = table[j-1]
    table[j] = old
  }
  table[20]
}

@inline(never)
fn failing(k: Int) -> Int {
  var table = [0; 35]
  for j in 1..=k {
    let old = table[j-1]
    table[j] = old
  }
  table[0]
}

@inline(never)
fn overflow(k: Int) -> Int {
  var table = [0; 35]
  for j in 1..=k {
    let old = table[j-1]
    let v = 9223372036854775773 + j
    table[j] = old
    if v == 0 { return v }
  }
  table[0]
}

fn guards(original: ArgView) unsafe io {
  let base = syscall(9, 0, 12288, 3, 34, -1, 0)
  assert base > 0
  assert syscall(10, base, 4096, 0, 0, 0, 0) == 0
  assert syscall(10, base + 8192, 4096, 0, 0, 0, 0) == 0
  var view = original
  for n in [LENGTHS] {
    for side in 0..2 {
      let start = if side == 0 { base + 4096 } else { base + 8192 - n }
      let ptr = ptr_from_int(to_usize(start))
      store_u64(addr_of(view), 0usize, to_u64(start))
      store_u64(addr_of(view), 8usize, to_u64(n))
      for j in n { store_u8(ptr, to_usize(j), to_u8((j*131+n)%256)) }
      print_rows(view)
    }
  }
  assert syscall(11, base, 12288, 0, 0, 0, 0) == 0
}
"""

LENGTHS = [*range(35), 47, 48, 49, 63, 64, 65, 127, 128, 129, 255, 256, 257, 510, 511, 512]
EDGES = [0, 16383, 16384, 32767, 32768, 65534, 65535, 65536, 65537, 2**63 - 1, -1]
SCALARS = {
    "lag": LAG,
    "changed": LAG.replace("  table[k]", "  change(inout table)\n  table[k]"),
    "borrowed": LAG.replace("  table[k]", "  borrow(ref table)"),
    "copied": LAG.replace("  table[k]", "  let copy = table\n  copy[k]"),
    "dependent": LAG.replace("table[0] = 32768", "table[0] = k"),
    "nonzero": LAG.replace("[0; 35]", "[42; 35]"),
    "negative": LAG.replace("32768", "-1"),
    "before": LAG.replace("  table[0] = 32768", "  let saved = table[k]\n  table[0] = 32768")
                 .replace("  table[k]\n", "  saved\n"),
}


def source():
    parts = [HEADER, EXTRA.replace("LENGTHS", ", ".join(map(str, LENGTHS)))]
    for group in (ROWS, DECLINE, SCALARS):
        parts.extend(body.replace("NAME", name) for name, body in group.items())
    for k, value in enumerate(EDGES):
        parts.append(LAG.replace("NAME", f"edge{k}").replace("  table[k]\n", f"  table[0] = {value}\n  table[0]\n"))
    for name, group, arg, ty in (("print_rows", ROWS, "s", "ArgView"),
                                  ("print_edges", [f"edge{k}" for k in range(len(EDGES))], "k", "Int")):
        calls = " ".join("{" + fn + "(" + arg + ")}" for fn in group)
        parts.append(f'fn {name}({arg}: {ty}) io {{ println("{calls}") }}')
    parts.append("""fn main() io {
  let m = arg_view(1usize) else { return }
  let s = arg_view(2usize) else { return }
  let k = s.parse_int().unwrap_or(0)
  let mode = m.parse_int().unwrap_or(-1)
  if mode == 0 { print_rows(s); return }
  if mode == 1 { unsafe { guards(s) }; return }
  if mode == 2 { print_edges(k); return }
  let value = match mode {""")
    modes = {}
    for name in [*DECLINE, *SCALARS, "variable", "failing", "overflow", "implicit"]:
        modes[name] = len(modes) + 3
        arg = "s" if name in DECLINE or name == "implicit" else "k"
        parts.append(f"    {modes[name]} {{ {name}({arg}) }}")
    parts.append('    _ { 0 }\n  }\n  println("{value}")\n}\n')
    return "\n".join(parts), modes


def numbers(*values):
    return (" ".join(map(str, values)) + "\n").encode()


def expected(data):
    # Keep the entire previous row: independent of the in-place update,
    # its diagonal/left carries, and the signed-word bias.
    half = len(data) // 2
    right = data[half:]
    row = list(range(len(right) + 1))
    for i, x in enumerate(data[:half], 1):
        next_row = [i]
        for j, y in enumerate(right):
            next_row.append(min(row[j] + (x != y), row[j+1] + 1, next_row[j] + 1))
        row = next_row
    result = row[-1]
    return numbers(result, result, result, result * (2 if half else 1),
                   row[23] if len(row) > 23 else 0, half)


def check_emission(log, exe, release, simd):
    notes = [json.loads(x) for x in log.splitlines() if x.startswith("{")]
    packed = {x["fn"]: "initialized" in x["detail"] for x in notes
              if x.get("pass") == "storage" and x["status"] == "applied"}
    rows = {x["fn"] for x in notes if x.get("pass") == "rows" and x["status"] == "applied"}
    assert rows == (set(ROWS) if simd else set()), rows
    if not release:
        assert not packed, packed
        return
    for fn in ROWS:
        assert packed[fn] == (fn != "unfilled"), packed
    for fn in ("variable", "lag", "before", "failing"):
        assert packed[fn] is False, packed
    for k, value in enumerate(EDGES):
        assert (f"edge{k}" in packed) == (0 <= value <= 65535), (value, packed)
    decline = {"changed", "borrowed", "copied", "dependent", "nonzero", "negative", "step", "stepped_fill"}
    assert not (decline & packed.keys()), packed
    for fn in ("conditional", "mutated"):
        assert not packed.get(fn), packed
    if not (dump := shutil.which("objdump")):
        return
    asm = subprocess.check_output([dump, "-d", "-Mintel", "--no-show-raw-insn", exe], text=True)

    def function(name):
        match = re.search(rf"^[\da-f]+ <\S*{len(name)}{name}_[\da-f]+>:\n(.+?)(?:\n\n|\Z)", asm, re.M | re.S)
        assert match, name
        return re.sub(r"\s+", "", match[1].lower())

    for fn in ROWS:
        body = function(fn)
        assert ("repstos" in body) == (fn == "unfilled"), (fn, body)
        assert "movwordptr[" in body and re.search(r"movzx\w+,wordptr\[.*?\*2", body), body
        assert body.count("pminsw") == (5 if simd else 0), body
        if simd:
            for opcode in ("pcmpeqw", "pshufhw", "psrldqxmm3,0xe", "pextrwedi,xmm0,0x7",
                           "pslldqxmm1,0x2", "pslldqxmm1,0x4", "pslldqxmm1,0x8"):
                assert opcode in body, body
            assert re.search(r"movdquxmm0,xmmwordptr\[rcx\+\w+\*2\]", body), body
            assert re.search(r"movdquxmmwordptr\[rcx\+\w+\*2\],xmm0", body), body
    lag = function("lag")
    if simd:
        assert "movecx,0x5" in lag and "movupsxmmwordptr[rax],xmm0" in lag, lag
    else:
        assert "movecx,0xa" in lag and "repstos" in lag, lag
    assert re.search(r"movzxeax,wordptr\[r\w+\+", lag), lag


def cases(modes):
    rng = random.Random(5482)
    for n in LENGTHS:
        for data in (bytes(rng.randrange(1, 256) for _ in range(n)),
                     bytes(rng.choice([1, 127, 128, 255]) for _ in range(n)),
                     b"\xff" * n):
            yield 0, data, expected(data)
    for n in (513, 514, 1023):
        for mode in (0, modes["implicit"]):
            yield mode, b"b" * n, b"index out of bounds"
    guarded = b"".join(expected(bytes((j * 131 + n) % 256 for j in range(n))) * 2 for n in LENGTHS)
    yield 1, b"", guarded
    yield 2, b"", numbers(*EDGES)
    for name in DECLINE:
        for n in (0, 1, 14, 15, 16, 17, 31, 32, 33, 64, 127, 255, 512, 513):
            data = bytes(rng.randrange(1, 256) for _ in range(n))
            yield modes[name], data, None
    for k in (-(2**63), -(2**32), -65536, -1, 0, 1, 9, 10, 11, 19, 20, 34, 35, 36,
              65535, 65536, 2**32 + 1, 2**63 - 1):
        arg = str(k)
        for name in SCALARS:
            if name == "borrowed":
                want = numbers(32768)
            elif not 0 <= k < 35:
                want = b"index out of bounds"
            elif name == "before":
                want = numbers(0)
            elif k > 10:
                want = numbers(42 if name == "nonzero" else 0)
            else:
                want = numbers({"dependent": k, "negative": -1, "changed": 65536 if k == 0 else 32768}.get(name, 32768))
            yield modes[name], arg, want
        for name in ("variable", "failing", "overflow"):
            if k >= 35:
                want = b"integer overflow" if name == "overflow" else b"index out of bounds"
            else:
                want = numbers(20 if name == "variable" and k >= 20 else 0)
            yield modes[name], arg, want


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    compiler = parser.parse_args().compiler.resolve()
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        print("Bounded table tests require x86-64 Linux")
        return
    with tempfile.TemporaryDirectory(prefix="sweat-tables-") as tmp:
        src, exe = Path(tmp) / "tables.swt", Path(tmp) / "tables"
        text, modes = source()
        src.write_text(text)
        tests = list(cases(modes))
        reference = {}
        for flags in (("--no-opt",), ("--release", "--no-simd"), ("--release",)):
            build = subprocess.run([compiler, "build", src, *flags, "--strip", "--no-cache", "--verify-codegen",
                                    "--opt-notes", "--json", "-o", exe], text=True, capture_output=True, timeout=90)
            assert build.returncode == 0, build.stderr[-4000:]
            check_emission(build.stderr, exe, "--release" in flags, flags == ("--release",))
            traps = 0
            for i, (mode, arg, want) in enumerate(tests):
                p = subprocess.run([exe, str(mode), arg], capture_output=True, timeout=10)
                result = (p.returncode, p.stdout, p.stderr)
                assert result == reference.setdefault(i, result), (flags, mode, arg[:40], result, reference[i])
                if want is not None and want.endswith(b"\n"):
                    assert result == (0, want, b""), (flags, mode, arg[:40], result, want)
                elif want is not None:
                    assert p.returncode == 101 and want in p.stderr, (flags, mode, arg[:40], result, want)
                else:
                    assert p.returncode in (0, 101), (flags, mode, arg[:40], result)
                traps += p.returncode == 101
            if flags == ("--release",) and (qemu := shutil.which("qemu-x86_64")):
                p = subprocess.run([qemu, "-cpu", "qemu64", exe, "1", ""], capture_output=True, timeout=30)
                assert (p.returncode, p.stdout, p.stderr) == reference[next(i for i, t in enumerate(tests) if t[0] == 1)]
            print("bounded tables:", " ".join(flags), len(tests), "cases,", traps, "exact traps")


if __name__ == "__main__":
    main()
