#!/usr/bin/env python3
"""Check x86-64 frame rules against final, relaxed instruction addresses."""
import argparse
from pathlib import Path
import platform
import re
import shutil
import tempfile

from test_native_layout import (
    OBJDUMP, READELF, ROOT, build, execute, nm_symbols, run, symbol_addr, write_source,
)

SOURCE = """module unwind_test
use std.io (println)
use std.math (dot_f64, dot_f32)
@inline(never)
fn pick(i: Int) -> Int {
  if i < 0 { return -1 }
  let a = [3, 5, 7]
  a[i] + 1
}
@naked
fn zero_a() {}
@naked
fn zero_b() {}
@cold
@inline(never)
fn cold_after(x: Int) -> Int { x + 9 }
fn main() io {
  let a = List.from([1.0f32, 2.0f32, 3.0f32, 4.0f32, 5.0f32, 6.0f32, 7.0f32, 8.0f32])
  let b = List.from([1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0])
  let f = dot_f32(a, 0usize, a, 0usize, 8usize)
  let d = dot_f64(b, 0usize, b, 0usize, 8usize)
  println("{f} {d} {pick(-1)} {pick(2)} {cold_after(4)}")
}
"""


def frames(exe):
    result = run([READELF, "--debug-dump=frames-interp", exe], env={"LC_ALL": "C"})
    assert result.returncode == 0, result.stderr
    fdes = {}
    for part in re.split(r"\n\s*\n", result.stdout):
        match = re.search(r"FDE cie=\S+ pc=([\da-f]+)\.\.([\da-f]+)", part)
        if not match:
            continue
        start, end = map(lambda s: int(s, 16), match.groups())
        rows = [(int(addr, 16), cfa) for addr, cfa in
                re.findall(r"^([\da-f]{16})\s+(\S+)", part, re.M)]
        assert start < end and start not in fdes, part
        assert rows and rows[0] == (start, "rsp+8"), part
        fdes[start] = (end, rows)
    return fdes


def check_frames(exe, fast_entry):
    symbols = nm_symbols(exe)
    assert symbol_addr(symbols, "zero_a") == symbol_addr(symbols, "zero_b")
    dis = run([OBJDUMP, "-d", "-Mintel", "--no-show-raw-insn", exe])
    assert dis.returncode == 0, dis.stderr
    insns = {int(pc, 16): " ".join(op.split()) for pc, op in
             re.findall(r"^\s*([\da-f]+):[ \t]+(.+)$", dis.stdout, re.M)}
    fdes = frames(exe)
    for name in ("dot_f32", "dot_f64", "pick", "cold_after", "main"):
        start = symbol_addr(symbols, name)
        end, rows = fdes[start]
        pcs = [pc for pc in insns if start <= pc < end]
        ops = [insns[pc] for pc in pcs]
        changes = [pc for pc, _ in rows]
        assert changes == sorted(set(changes)) and set(changes) <= set(pcs), (name, rows)
        prologue = ops.index("mov rbp,rsp")
        assert prologue and ops[prologue - 1] == "push rbp", (name, ops)
        leave = ops.index("leave")
        assert ops[leave + 1] == "ret", name
        if name == "pick":
            assert ops[leave + 2].startswith("call "), "expected a cold bounds stub"
        if fast_entry and name == "dot_f32":
            assert "ret" in ops[:prologue], "missing fast return"
            assert any("has_avx2" in op for op in ops[:prologue]), "missing detection call"

        # Before the frame pointer exists, include temporary pushes around
        # feature detection. After ret, cold checks resume with the body CFA.
        depth = 8
        at = dict(rows)
        actual = None
        for i, pc in enumerate(pcs):
            actual = at.get(pc, actual)
            if i <= prologue:
                expected = f"rsp+{depth}"
                if ops[i].startswith("push "):
                    depth += 8
                elif ops[i].startswith("pop "):
                    depth -= 8
            else:
                expected = "rsp+8" if i == leave + 1 else "rbp+16"
            assert actual == expected, (name, hex(pc), ops[i], actual, expected, rows)


def check_gdb(exe):
    if not shutil.which("gdb"):
        return
    result = run(["gdb", "-nx", "-q", "-batch", "-iex", "set auto-load off",
                  "-ex", "break _SW_has_avx2", "-ex", "run", "-ex", "bt 3", exe],
                 env={"DEBUGINFOD_URLS": "", "LC_ALL": "C"}, timeout=60)
    if "Operation not permitted" in result.stderr and "#0 " not in result.stdout:
        print("SKIP GDB: tracing unavailable")
        return
    for i, name in enumerate(("_SW_has_avx2", "dot_f32", "main")):
        assert re.search(rf"^#{i}\s+.*\b{name}\b", result.stdout, re.M), result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", default=ROOT / "build/sweat-stage2")
    compiler = Path(ap.parse_args().compiler).resolve()
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        print("SKIP debug unwind: requires x86-64 Linux")
        return
    with tempfile.TemporaryDirectory() as tmp:
        src = write_source(Path(tmp), "unwind_test.swt", SOURCE)
        exe = Path(tmp) / "unwind"
        for mode in (["--release"], ["--no-opt"], ["--release", "--hardened"]):
            build(compiler, src, exe, [*mode, "-g", "--no-cache"])
            result = execute(exe)
            assert result.returncode == 0 and result.stdout == "204.000000 204.000000 -1 8 13\n", result
            fast_entry = mode == ["--release"]
            check_frames(exe, fast_entry)
            if fast_entry:
                check_gdb(exe)
        # Relocate the body and its late bounds stub together. The CFA
        # records must still describe the actual relaxed instructions.
        src.write_text(SOURCE.replace("@inline(never)\nfn pick",
                                      '@section(".hot")\n@align(256)\n@inline(never)\nfn pick'))
        build(compiler, src, exe, ["--release", "-g", "--no-cache"])
        check_frames(exe, True)
    print("Debug frame rules passed for fast entries, relaxed bodies, returns and cold stubs")


if __name__ == "__main__":
    main()
