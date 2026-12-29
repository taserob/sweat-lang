#!/usr/bin/env python3
"""Run x86-64 byte scans and integer popcounts with independent CPU features."""
import argparse
import operator
import platform
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from elf_checks import PF_W, PT_LOAD, parse_elf64
from test_c10_x64_polish import AVX2_PSHUFB_SRC, NOBSS_AVX2_SRC
from test_native_layout import OBJDUMP, ROOT, build, run, write_source


WIDTHS = """
@inline(never)
fn widths(a: I8, b: I16, c: I32, d: Int, e: U8, f: U16, g: U32, h: U64) {
  assert a.count_ones() == 7u32
  assert b.count_ones() == 15u32
  assert c.count_ones() == 31u32
  assert d.count_ones() == 63u32
  assert e.count_ones() == 4u32
  assert f.count_ones() == 8u32
  assert g.count_ones() == 16u32
  assert h.count_ones() == 33u32
}

fn exercise() {
  for _ in 0..2 {
    widths(-2i8, -3i16, -5i32, -9, 0xa5u8, 0xa5a5u16, 0xaaaaaaaau32, 0x80000000ffffffffu64)
  }
}
"""

COUNTS = """
use std.env (arg_view, ArgView)
use std.io (StackBufWriter)
""" + WIDTHS + """
@inline(never)
fn repeats(s: ArgView) -> Int {
  var n: Int = 7
  for i in 1..s.size { if s[i] == s[i - 1] { n += 3 } }
  n
}

@inline(never)
fn transitions(s: ArgView) -> Int {
  count i=1..#s:s[i-1]>=97&&s[i]<=90
}

@inline(never)
fn starts(s: ArgView) -> Int {
  count i=#s:s[i]!=32&&(i==0||s[i-1]==32)
}

@inline(never)
fn symbols(s: ArgView) -> Int {
  count i=#s:s[i]==45||s[i]>=48&&s[i]<=57||s[i]>=65&&s[i]<=90||s[i]>=97&&s[i]<=122
}

@inline(never)
fn rejected(s: ArgView) -> Int {
  for i in 0..#s {
    if s[i]!=95&&(s[i]<97||s[i]>122)&&(i==0||s[i]<48||s[i]>57) { return i }
  }
  -1
}

@inline(never)
fn covers(s: ArgView) -> Int {
  all k=192..=255:any j=#s:s[j]==k?1:0
}

@inline(never)
fn intersects(s: ArgView) -> Int {
  any k=188..193:any c=s:k==c?1:0
}

@inline(never)
fn visited(s: ArgView) -> Int {
  var visits
  let ok = all k=192..=255 { any c=s { visits++; c==k } }
  if ok { -visits } else { visits }
}

@inline(never)
fn different(s: ArgView, t: ArgView) -> Int {
  all k=1..20 { any j=#s { let c = t[j]; c == k } } ? 1 : 0
}

@inline(never)
fn shifted(s: ArgView) -> Int {
  all k=1..20 { any j=#s { let c = s[j+1]; c == k } } ? 1 : 0
}

fn main() io fails IoError -> Unit {
  exercise()
  var out = StackBufWriter.new(1)
  match arg_view(1usize) {
    .some(s) {
      if let t = arg_view(2usize) {
        if #t == 0 { out.write_int_line(different(s, t))? }
        else { out.write_int_line(shifted(s))? }
      }
      out.write_int_line(repeats(s))?
      out.write_int_line(transitions(s))?
      out.write_int_line(starts(s))?
      out.write_int_line(symbols(s))?
      out.write_int_line(rejected(s))?
      out.write_int_line(covers(s))?
      out.write_int_line(intersects(s))?
      out.write_int_line(visited(s))?
    }
    .none {}
  }
  out.flush()?
}
"""

PIVOT_OPS = {"eq": "==", "ne": "!=", "lt": "<", "le": "<=", "gt": ">", "ge": ">="}
PIVOTS = """
use std.env (arg_view, ArgView)
use std.io (StackBufWriter)
""" + "".join(f"""
@inline(never)
fn scan_{name}(s: ArgView) -> Int {{
  var total = -7
  for i in 0..s.size {{
    for j in 0..i {{ if s[j] {op} s[i] {{ total += 3 }} }}
  }}
  total
}}
""" for name, op in PIVOT_OPS.items()) + """
@inline(never)
fn suffix(s: ArgView) -> Int {
  var total
  for i in 0..s.size {
    for j in i+1..s.size { if s[i] > s[j] { total++ } }
  }
  total
}

fn main() io fails IoError -> Unit {
  var out = StackBufWriter.new(1)
  let s = arg_view(1usize) else { return }
""" + "".join(f"  out.write_int_line(scan_{name}(s))?\n" for name in PIVOT_OPS) + """
  out.write_int_line(suffix(s))?
  out.flush()?
}
"""

WINDOWS = """
use std.env (arg_view, ArgView)
use std.io (StackBufWriter)

@inline(never)
fn prefix(s: ArgView, i: Int, last: Int) -> Int {
  var best
  for j in 1..=last {
    var k
    while i+k < #s && j+k < #s && s[i+k] == s[j+k] { k++ }
    best max= k
  }
  best
}
@inline(never)
fn single(s: ArgView) -> Int {
  var best
  let half = #s / 2
  for i in 0..half {
    for j in half..=half {
      var k
      while i+k < half && j+k < #s && s[i+k] == s[j+k] { k++ }
      best max= k
    }
  }
  best
}
@inline(never)
fn across(s: ArgView) -> Int {
  var best
  let half = #s / 2
  for i in 0..half {
    for j in half..#s {
      var k
      while i+k < half && j+k < #s && s[i+k] == s[j+k] { k++ }
      best max= k
    }
  }
  best
}
@inline(never)
fn residues(low: Int, n: Int, pos: Int) -> Int {
  var values[73]
  values[0] = 16
  values[4] = 15
  values[7] = 14
  for lag in low..=low {
    for i in lag..n { values[i] = (values[i] + values[i-lag]) % 17 }
  }
  values[pos]
}
fn main() io fails IoError -> Unit {
  let data = arg_view(1usize) else { return }
  var out = StackBufWriter.new(1)
  out.write_int_line(prefix(data, 0, #data-1))?
  out.write_int_line(prefix(data, 0, 1))?
  out.write_int_line(single(data))?
  out.write_int_line(across(data))?
  for lag in 0..=13 {
    for pos in 0..73 { out.write_int_line(residues(lag, 73, pos))? }
  }
  out.flush()?
}
"""


def window_oracle(data):
    n = len(data)
    half = n // 2

    def matching(i, j, stop):
        k = 0
        while i+k < stop and j+k < n and data[i+k] == data[j+k]:
            k += 1
        return k

    answers = [max((matching(0, j, n) for j in range(1, n)), default=0),
               matching(0, 1, n),
               max((matching(i, half, half) for i in range(half)), default=0),
               max((matching(i, j, half) for i in range(half) for j in range(half, n)), default=0)]
    for lag in range(14):
        row = [0] * 73
        row[0], row[4], row[7] = 16, 15, 14
        for i in range(lag, len(row)):
            row[i] = (row[i] + row[i-lag]) % 17
        answers.extend(row)
    return "".join(f"{v}\n" for v in answers).encode()


FIELDS = """
use std.env (arg_view)
use std.io (StackBufWriter)

fn main() io fails IoError -> Unit {
  let data = arg_view(1usize) else { return }
  var fields = data
  var output = StackBufWriter.new(1)
  loop {
    let part = (inout fields).read_until(255u8) else { break }
    output.write_int_line(part.size)?
  }
  output.flush()?
}
"""

CONCURRENT = """
use std.io (println)
use std.pqc (blake3_256, bytes_to_hex)
use std.rt (to_u8)
use std.thread (AtomicInt, Thread)
""" + WIDTHS + """
fn worker(ref ready: AtomicInt) -> Int {
  let _ = ready.fetch_add(1)
  while ready.load() < 4 {}
  exercise()
  1
}

fn main() io {
  let ready = AtomicInt.new(0)
  var threads: List[Thread] = List.empty()
  for _ in 0..4 {
    (inout threads).push(Thread.start_io(fn() -> Int { worker(ready) }))
  }
  for thread in threads { assert thread.join() == 1 }
  // Exercise the runtime AVX2 byte shuffle on a multi-chunk input.
  var data = Bytes.with_capacity(16384usize)
  for i in 0..16384 { (inout data).push(to_u8(i % 251)) }
  println(bytes_to_hex(blake3_256(data)))
}
"""


def check_output(cmd, expected):
    result = subprocess.run(cmd, capture_output=True, timeout=30)
    assert result.returncode == 0 and result.stdout == expected, (
        cmd[:4], result.returncode, result.stdout, result.stderr, expected)


def check(compiler, work):
    qemu = shutil.which("qemu-x86_64") or shutil.which("qemu-x86_64-static")
    runners = [[]]
    if qemu:
        # Do not infer SSSE3 from POPCNT, or either feature from AVX2.
        models = ("qemu64", "qemu64,+ssse3", "qemu64,+popcnt", "core2duo",
                  "Nehalem", "max,-ssse3", "max,-popcnt", "max")
        runners.extend([qemu, "-cpu", cpu] for cpu in models)
    else:
        print("[SKIP] CPU feature combinations require qemu-x86_64")

    def compile_case(name, text, writable, *flags):
        exe = work / name
        src = write_source(work, name + ".swt", text)
        build(compiler, src, exe, ["--release", "--strip", "--no-cache", *flags])
        _, _, phdrs, _ = parse_elf64(exe)
        assert any(ph[0] == PT_LOAD and ph[1] & PF_W for ph in phdrs) == writable, name
        return exe

    # Reuse the full 0..255 byte matrix, including 16/32-byte tails and
    # the 8160-byte accumulator flush. Establish the oracle without SIMD.
    args = [bytes(range(1, 256)) + bytes(range(1, 128)), bytes(range(128, 256))]
    scalar = compile_case("scalar", AVX2_PSHUFB_SRC, True, "--no-simd")
    expected = subprocess.check_output([scalar, *args], timeout=30)
    assert re.fullmatch(rb"AVX2_MATRIX:\d+\n", expected), expected
    matrix = compile_case("matrix", AVX2_PSHUFB_SRC, True)
    asm = run([OBJDUMP, "-d", matrix]).stdout
    assert all(re.search(rf"\b{op}\b", asm) for op in ("pshufb", "vpshufb", "popcnt"))
    vowels = compile_case("vowels", NOBSS_AVX2_SRC, False)
    unbuffered = run([OBJDUMP, "-d", vowels]).stdout
    # Check the branch around the probe, as well as both sides of it on
    # CPUs with the shuffle, bit count and AVX features varied separately.
    def guarded_probe(asm, minimum):
        assert re.search(
            rf"cmp\s+\$0x{minimum:x},%rcx\n[^\n]+\bjb\s+[^\n]+\n[^\n]*\bcall\s+\w+ <_SW_byte_cpu>",
            asm,
        ), minimum

    guarded_probe(unbuffered, 256)
    counts = compile_case("counts", COUNTS, False)
    # Materializing a string uses a heap and provides storage for the
    # feature cache. Run the very same count functions on both paths.
    cached_counts = compile_case(
        "cached_counts", COUNTS.replace("      out.write_int_line(repeats(s))?",
            "      assert s.to_string().len() == s.len()\n      out.write_int_line(repeats(s))?"), True)
    for program in (counts, cached_counts):
        asm = run([OBJDUMP, "-d", program]).stdout
        for name in ("covers", "intersects", "visited"):
            fn = re.search(rf"<\S*{len(name)}{name}_[\da-f]+>:\n(.*?)(?:\n\n|\Z)", asm, re.S)
            assert fn, name
            if name == "covers":
                assert "bts" in fn[1] and re.search(r"\bcmp\s+\$0x40,%rdx", fn[1]), fn[1]
            else:
                assert "bts" not in fn[1], fn[1]
            if name == "intersects":
                assert re.search(r"\bcmp\s+\$0x5,%eax\n[^\n]*\bjb\s+", fn[1]), fn[1]
        for other in (b"", b"x"):
            # A one-byte input cannot cover this range. The skipped
            # equality must still be proved safe before using that fact.
            p = subprocess.run([program, b"x", other], capture_output=True, timeout=10)
            assert p.returncode == 101 and b"out of bounds" in p.stderr and not p.stdout, p
        for name in ("repeats", "transitions", "starts", "symbols", "rejected"):
            fn = re.search(rf"<\S*{len(name)}{name}_[\da-f]+>:\n(.*?)(?:\n\n|\Z)", asm, re.S)
            assert fn, name
            if program == counts:
                if name == "rejected":
                    assert "pmovmskb" in fn[1] and "bsf" in fn[1], fn[1]
                else:
                    assert "psadbw" in fn[1] and "paddq" in fn[1], fn[1]
                assert "popcnt" not in fn[1] and "_SW_byte_cpu" not in fn[1], fn[1]
                if name in ("symbols", "rejected"):
                    assert "por" in fn[1] and "pshufb" not in fn[1], fn[1]
            else:
                assert "pmovmskb" in fn[1] and "_SW_byte_cpu" in fn[1], fn[1]
                if name != "rejected":
                    assert "popcnt" in fn[1], fn[1]
                if name in ("symbols", "rejected"):
                    assert "vpshufb" in fn[1] and "pshufb" in fn[1], fn[1]
    pivots = compile_case("pivots", PIVOTS, False)
    pivot_asm = run([OBJDUMP, "-d", pivots]).stdout
    # A cacheless CPU probe in each inner scan costs more than the loop.
    assert not re.search(r"\b(cpuid|popcnt)\b", pivot_asm)
    for name in [*(f"scan_{op}" for op in PIVOT_OPS), "suffix"]:
        fn = re.search(rf"<\S*{len(name)}{name}_[\da-f]+>:\n(.*?)(?:\n\n|\Z)", pivot_asm, re.S)
        assert fn and all(op in fn[1] for op in ("pcmpeqb", "psadbw", "paddq")), name
    samples = []
    for n in (0, 1, 16, 17, 32, 33, 66, 257):
        data = (b"\xffA\x80\x01AA\x7f" * 37)[:n]
        pairs = [(x, y) for i, y in enumerate(data) for x in data[:i]]
        answers = [-7 + 3 * sum(getattr(operator, op)(x, y) for x, y in pairs)
                   for op in PIVOT_OPS]
        answers.append(sum(x > y for x, y in pairs))
        samples.append((data, "".join(f"{v}\n" for v in answers).encode()))
    fields = compile_case("fields", FIELDS, False, "--forbid-unsafe")
    windows = compile_case("windows", WINDOWS, False, "--forbid-unsafe")
    code = run([OBJDUMP, "-d", windows]).stdout
    for name in ("prefix", "single", "across", "residues"):
        fn = re.search(rf"<\S*{len(name)}{name}_[\da-f]+>:\n(.*?)(?:\n\n|\Z)", code, re.S)
        assert fn and not re.search(r"\b(cpuid|popcnt|pshufb|v\w+)\s", fn[1]), name
        if name == "residues":
            assert fn[1].count("paddd") == fn[1].count("pcmpgtd") == 2, fn[1]
            assert re.search(r"\badd\s+\(%r\w+,%rdx,8\),%rax", fn[1]), fn[1]
        else:
            assert ("pcmpeqd" in fn[1]) == (name == "across"), fn[1]
    cases_windows = [(data, window_oracle(data)) for data in (
        b"", b"x", b"aa", b"xabcabc", b"ab" * 65, b"\xff" * 99,
        bytes(range(1, 65)) + b"z" * 31 + bytes(range(1, 34)),
    )]
    scan = run([OBJDUMP, "-d", fields]).stdout
    assert "pcmpeqb" in scan and "pmovmskb" in scan and "cpuid" not in scan
    lengths = [0, 0, 1, 15, 16, 17, 31, 32, 33, 127, 128, 129, 4096, 3]
    separated = b"\xff".join(b"x" * n for n in lengths)
    lengths_out = "".join(f"{n}\n" for n in lengths).encode()
    cached = compile_case("cached", CONCURRENT, True)
    portable = compile_case("portable", CONCURRENT, True, "--no-simd")
    digest = subprocess.check_output([portable], timeout=30)
    assert re.fullmatch(rb"[0-9a-f]{64}\n", digest), digest
    assert "_SW_blake3_hash8_avx2" in run([OBJDUMP, "-d", cached]).stdout

    # Standalone PE and firmware have no CPU cache or desktop runtime.
    src = write_source(work, "widths.swt", WIDTHS + "fn main() { exercise() }\n")
    for target, flags in (("windows-x64", []), ("uefi-x64", []), ("x86_64-linux", ["--kernel"])):
        exe = work / target
        build(compiler, src, exe, ["--target", target, "--release", "--no-cache", *flags])
        assert not re.search(r"\bpopcnt\s", run([OBJDUMP, "-d", exe]).stdout), target

    for prefix in runners:
        check_output([*prefix, matrix, *args], expected)
        check_output([*prefix, cached], digest)
        for data, result in cases_windows:
            check_output([*prefix, windows, data], result)
        for data in (separated, separated + b"\xff"):
            check_output([*prefix, fields, data], lengths_out)
        check_output([*prefix, fields, b""], b"")
        for data, result in samples:
            check_output([*prefix, pivots, data], result)
        for n in (15, 16, 17, 31, 32, 33, 47, 48, 49, 255, 256, 257, 272, 513):
            data = (b"abbcde" * 86)[:n]
            check_output([*prefix, vowels, data], f"{data.count(b'a') + data.count(b'e')}\n".encode())
        cases = [(b"abbA   b\xff\x01\x80" * 47)[:n]
                 for n in (0, 1, 16, 17, 32, 33, 127, 128, 129, 130, 165, 256, 513)]
        cases += [bytes(range(1, 256)) * 2, b"0" + b"b" * 40, b"_" + b"0abc9_" * 80]
        high = bytes(range(192, 256))
        cases += [high, high[::-1], high[:-1], high[:-1] + high[:1], b"\xbc", b"a" * 513 + b"\xbf"]
        cases += [(b"az09_" * 100)[:n] + b"\x80" + b"b" * 33
                  for n in (1, 15, 16, 17, 31, 32, 33, 255, 256, 257)]
        for data in cases:
            answers = [7 + 3 * sum(x == y for x, y in zip(data, data[1:])),
                       sum(x >= 97 and y <= 90 for x, y in zip(data, data[1:])),
                       sum(x == 32 and y != 32 for x, y in zip(b" " + data, data)),
                       sum(x == 45 or 48 <= x <= 57 or 65 <= x <= 90 or 97 <= x <= 122 for x in data),
                       next((i for i, x in enumerate(data)
                             if not (x == 95 or 97 <= x <= 122 or i and 48 <= x <= 57)), -1)]
            visits = 0
            for k in high:
                if k not in data:
                    visits += len(data)
                    break
                visits += data.index(k) + 1
            else:
                visits = -visits
            answers += [int(set(high) <= set(data)), int(any(188 <= x < 193 for x in data)), visits]
            for program in (counts, cached_counts):
                check_output([*prefix, program, data], "".join(f"{x}\n" for x in answers).encode())
        print("x86-64 SSSE3 and POPCNT dispatch passed:", prefix[-1] if prefix else "native")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    args = parser.parse_args()
    if platform.system() == "Linux" and platform.machine() == "x86_64":
        with tempfile.TemporaryDirectory(prefix="sweat-cpu-") as tmp:
            check(args.compiler.resolve(), Path(tmp))
    else:
        print("CPU dispatch tests require x86-64 Linux")
