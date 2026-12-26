#!/usr/bin/env python3
"""Run x86-64 byte scans and integer popcounts with independent CPU features."""
import argparse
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

fn main() io fails IoError -> Unit {
  exercise()
  var out = StackBufWriter.new(1)
  match arg_view(1usize) {
    .some(s) { out.write_int_line(repeats(s))? }
    .none {}
  }
  out.flush()?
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
    counts = compile_case("counts", COUNTS, False)
    body = run([OBJDUMP, "-d", counts]).stdout
    repeats = re.search(r"<\S*7repeats_[\da-f]+>:\n(.*?)(?:\n\n|\Z)", body, re.S)
    assert repeats and "pmovmskb" in repeats[1] and "popcnt" in repeats[1]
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
        for n in (15, 16, 17, 31, 32, 33, 47, 48, 49, 255):
            data = (b"abbcde" * 43)[:n]
            check_output([*prefix, vowels, data], f"{data.count(b'a') + data.count(b'e')}\n".encode())
        data = b"abba" * 41 + b"a"
        answer = 7 + 3 * sum(x == y for x, y in zip(data, data[1:]))
        check_output([*prefix, counts, data], f"{answer}\n".encode())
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
