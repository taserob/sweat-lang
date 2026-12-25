#!/usr/bin/env python3
"""AArch64 C-ABI homogeneous float aggregates (HFA) regression tests.

Extern/export functions taking or returning structs/arrays of 1..4 identical
F32/F64 scalars must pass them in consecutive S/D registers (AAPCS64/Darwin),
spilling to the stack once fewer than that many FP registers remain (with
the FP register file then exhausted for following FP arguments). Sweat-internal
calls keep the GPR convention. Verified by disassembly (llvm-objdump) and, when
qemu-aarch64 is available, by running the AArch64 Linux binary.

Run with a Sweat compiler:
  python3 test_a64_hfa_abi.py --compiler /abs/path/to/sweat
"""
import argparse
import platform
import re
import shutil
import tempfile
from pathlib import Path

from test_native_layout import QEMU, ROOT, build, execute, run, write_source

FIXTURES = ROOT / "tests" / "fixtures"
OBJDUMP = shutil.which("llvm-objdump") or shutil.which("objdump") or "/usr/bin/objdump"
LINUX_FLAGS = ["--target", "aarch64-linux", "--emit-obj", "--no-cache"]
EXE_FLAGS = ["--target", "aarch64-linux", "--no-cache"]


def disasm(obj):
    p = run([OBJDUMP, "-d", "--no-show-raw-insn", obj])
    if p.returncode != 0:
        p = run([OBJDUMP, "-d", obj])
    assert p.returncode == 0, p.stderr
    return p.stdout


def fn_bodies(text):
    """Map symbol name -> disassembly text for that function."""
    bodies = {}
    current = None
    for line in text.splitlines():
        m = re.match(r"^[0-9a-f]+ <([^>]+)>:", line)
        if m:
            current = m.group(1)
            bodies[current] = []
        elif current is not None:
            bodies[current].append(line)
    return {k: "\n".join(v) for k, v in bodies.items()}


def find_body(bodies, needle):
    for name, body in bodies.items():
        if needle in name:
            return body
    raise AssertionError(f"symbol containing {needle!r} not in {sorted(bodies)}")


def has(pattern, text):
    return re.search(pattern, text) is not None


def test_linux_obj(compiler, work):
    obj = work / "hfa-a64.o"
    build(compiler, FIXTURES / "a64_hfa_abi.swt", obj, LINUX_FLAGS)
    bodies = fn_bodies(disasm(obj))

    # Callee prologues: HFA params materialize from D0../S0..
    sum_d2 = find_body(bodies, "sw_hfa_sum_d2")
    assert has(r"\b(stur|str)\s+d0,", sum_d2), sum_d2
    assert has(r"\b(stur|str)\s+d1,", sum_d2), sum_d2
    sum_f2 = find_body(bodies, "sw_hfa_sum_f2")
    assert has(r"fmov\s+\w+, s0\b", sum_f2), sum_f2
    assert has(r"fmov\s+\w+, s1\b", sum_f2), sum_f2
    # Callee return: HFA result leaves in D0/D1
    make_d2 = find_body(bodies, "sw_hfa_make_d2")
    assert has(r"\b(ldur|ldr)\s+d0,", make_d2), make_d2
    assert has(r"\b(ldur|ldr)\s+d1,", make_d2), make_d2
    # Spilled tail scalar (stack offset 24, X29-relative 16+24=40=0x28)
    big = find_body(bodies, "sw_hfa_big")
    assert has(r"\[x29, #0x28\]", big), big

    # Callers: D0/D1 (and S0/S1,..) loaded before the call, D0/D1 collected after
    main = find_body(bodies, "4main")
    lines = main.splitlines()
    call_at = next(i for i, l in enumerate(lines) if "<sw_hfa_sum_d2>" in l and "\tbl" in l or re.search(r"\bbl\s+.*<sw_hfa_sum_d2>", l))
    before = "\n".join(lines[max(0, call_at - 6):call_at])
    assert has(r"\b(ldur|ldr)\s+d0,", before), before
    assert has(r"\b(ldur|ldr)\s+d1,", before), before
    call_at = next(i for i, l in enumerate(lines) if re.search(r"\bbl\s+.*<sw_hfa_sum_f2>", l))
    before = "\n".join(lines[max(0, call_at - 8):call_at])
    assert has(r"fmov\s+s0, w9", before), before
    assert has(r"fmov\s+s1, w9", before), before
    call_at = next(i for i, l in enumerate(lines) if re.search(r"\bbl\s+.*<sw_hfa_make_d2>", l))
    after = "\n".join(lines[call_at:call_at + 4])
    assert has(r"\b(stur|str)\s+d0,", after), after
    assert has(r"\b(stur|str)\s+d1,", after), after
    # Spilled big() call: tail double stored at [sp, #0x18] (24)
    assert has(r"\[sp, #0x18\]", main), main

    # Internal (non-export) callee keeps the GPR convention: X0/X1, no D spill
    inner = find_body(bodies, "inner_sum_d2")
    assert has(r"\b(stur|str|stp)\s+x0,", inner), inner
    assert not has(r"\b(stur|str|stp)\s+d0,", inner), inner

    # Fn-pointer to an exported HFA function: the synthesized internal-ABI
    # closure thunk (_SW_fnref_) must repack to the C entry (D0/D1 loaded
    # right before the call), never branch to it with internal GPR args.
    thunk_calls = []
    for name, body in bodies.items():
        if "_SW_fnref_" in name:
            lines = body.splitlines()
            for idx, line in enumerate(lines):
                if re.search(r"\bbl\s+.*<sw_hfa_sum_d2>", line):
                    before = "\n".join(lines[max(0, idx - 4):idx])
                    thunk_calls.append(before)
    assert thunk_calls, sorted(bodies)
    assert any(has(r"\b(ldur|ldr)\s+d0,", b) and has(r"\b(ldur|ldr)\s+d1,", b) for b in thunk_calls), thunk_calls
    # HFA result through a fn-pointer: the _SW_fnref_ thunk for make_d4
    # calls the exported entry (whose D4 result it must repack).
    assert any(re.search(r"\bbl\s+.*<sw_hfa_make_d4>", body) for name, body in bodies.items() if "_SW_fnref_" in name)
    # Dyn dispatch stays internal: the impl method for HFA-Calc keeps the
    # internal GPR convention (it is not SF_EXPORT, so no adaptor thunk is
    # emitted and the vtable branches straight to it).
    impl_sum = find_body(bodies, "sum_hfa")
    assert has(r"\b(stur|str|stp)\s+x1,", impl_sum), impl_sum
    assert not has(r"\b(stur|str|stp)\s+d0,", impl_sum), impl_sum


def test_linux_exe_qemu(compiler, work):
    if not Path(QEMU).exists():
        return
    exe = work / "hfa-a64"
    build(compiler, FIXTURES / "a64_hfa_abi.swt", exe, EXE_FLAGS)
    p = execute(exe, qemu=True)
    assert (p.returncode, p.stdout.strip()) == (0, "a64-hfa-ok"), p


def test_host_consistency(compiler, work):
    if platform.machine() != "x86_64" or platform.system() != "Linux":
        return
    exe = work / "hfa-host"
    build(compiler, FIXTURES / "a64_hfa_abi.swt", exe, ["--no-cache"])
    p = execute(exe)
    assert (p.returncode, p.stdout.strip()) == (0, "a64-hfa-ok"), p


def test_darwin_obj(compiler, work):
    obj = work / "hfa-darwin.o"
    build(compiler, FIXTURES / "a64_hfa_darwin.swt", obj,
          ["--target", "macos-aarch64", "--emit-obj", "--no-cache"])
    bodies = fn_bodies(disasm(obj))
    sum_d2 = find_body(bodies, "sw_hfa_sum_d2")
    assert has(r"\b(stur|str)\s+d0,", sum_d2), sum_d2
    assert has(r"\b(stur|str)\s+d1,", sum_d2), sum_d2
    # Scalar FP params of exported fns also arrive in D registers (D0..D6 here),
    # then the spilled D2 at stack 16, F2 at 32, tail at 40 (X29-relative).
    big = find_body(bodies, "sw_hfa_big")
    assert has(r"\b(stur|str)\s+d6,", big), big
    for off in ("0x10", "0x20", "0x28"):
        assert has(r"\[x29, #" + off + r"\]", big), big
    inner = find_body(bodies, "inner_sum_d2")
    assert not has(r"\b(stur|str)\s+d0,", inner), inner
    # Fn-pointer thunk repacks to the C entry on Mach-O too.
    assert any(re.search(r"\bbl\s+.*<_\w*sw_hfa_sum_d2>", body) for name, body in bodies.items() if "_SW_fnref_" in name), sorted(bodies)
    assert any(re.search(r"\bbl\s+.*<_\w*sw_hfa_make_d2>", body) for name, body in bodies.items() if "_SW_fnref_" in name), sorted(bodies)


def test_syscall_xattr_translation(compiler, work):
    obj = work / "sys-a64.o"
    build(compiler, FIXTURES / "a64_syscall_xattr.swt", obj, LINUX_FLAGS)
    text = disasm(obj)
    for nr in ("0x7", "0x5", "0x8", "0x10"):
        assert has(r"mov\s+x0, #" + nr + r"\b", text), text
    for x64_nr in ("0xbe", "0xbf", "0xc7"):
        assert not has(r"mov\s+x0, #" + x64_nr + r"\b", text), text


def test_clang_reference(work):
    clang = shutil.which("clang")
    if not clang:
        return
    src = write_source(work, "ref.c", """
struct D2 { double x, y; };
double sum_d2(struct D2 p) { return p.x + p.y; }
double big(double a,double b,double c,double d,double e,double f,double g, struct D2 h, double tail) { return a+b+c+d+e+f+g+h.x+h.y+tail; }
""")
    asm = work / "ref.s"
    p = run([clang, "--target=aarch64-linux-gnu", "-O1", "-S", "-o", asm, src])
    assert p.returncode == 0, p.stderr
    text = asm.read_text()
    assert "fadd\td0, d0, d1" in text, text
    assert has(r"\[sp, #16\]", text), text


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    compiler = ap.parse_args().compiler.resolve()
    with tempfile.TemporaryDirectory(prefix="sweat-a64-hfa-") as td:
        work = Path(td)
        test_clang_reference(work)
        test_linux_obj(compiler, work)
        test_linux_exe_qemu(compiler, work)
        test_host_consistency(compiler, work)
        test_darwin_obj(compiler, work)
        test_syscall_xattr_translation(compiler, work)
    print("AArch64 HFA and xattr syscall translation tests passed")


if __name__ == "__main__":
    main()
