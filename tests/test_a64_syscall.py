#!/usr/bin/env python3
"""AArch64 syscall-number policy regressions.

Policy: std.rt.syscall takes a target-native syscall number, passed through
unchanged in literal, const, computed and variable form. Only callsites
inside builtin std.* modules (which hardcode x86-64 numbers) are translated
x86-64 -> AArch64 by the AArch64 backend.

Before this policy the Linux AArch64 backend translated literal/const
numbers from ANY caller, so native code broke: sweatc.host SYS_CLOSE=57
became clone(220) (spawning a child process) and cache_io's native
CIO_SYS_LSEEK=62 became kill(129); variable forms passed through, so the
same program behaved differently depending on how the number was written.

Run with a Sweat compiler:
  python3 test_a64_syscall.py --compiler /abs/path/to/sweat
"""
import argparse
import shutil
import tempfile
from pathlib import Path

from test_native_layout import QEMU, ROOT, build, execute

FIXTURES = ROOT / "tests" / "fixtures"
A64_FLAGS = ["--target", "aarch64-linux", "--no-cache"]
X64_FLAGS = ["--target", "x86_64-linux", "--no-cache"]


def run_ok(exe, arg, marker, work, qemu=False):
    p = execute(exe, arg, qemu=qemu, timeout=60)
    assert p.returncode == 0, f"{exe} rc={p.returncode}\n{p.stdout}\n{p.stderr}"
    assert marker in p.stdout, f"{marker} missing from:\n{p.stdout}\n{p.stderr}"
    assert "panic" not in (p.stdout + p.stderr), p.stdout + p.stderr


def test_native_both_arches(compiler, work):
    exe = work / "native-x64"
    build(compiler, FIXTURES / "a64_syscall_native.swt", exe, X64_FLAGS)
    run_ok(exe, work / "native-x64.tmp", "A64_SYSCALL_NATIVE_OK", work)


def test_native_aarch64(compiler, work):
    exe = work / "native-a64"
    build(compiler, FIXTURES / "a64_syscall_native.swt", exe, A64_FLAGS)
    run_ok(exe, work / "native-a64.tmp", "A64_SYSCALL_NATIVE_OK", work, qemu=True)

    lit = work / "native-lit-a64"
    build(compiler, FIXTURES / "a64_syscall_native_literals.swt", lit, A64_FLAGS)
    run_ok(lit, work / "native-lit-a64.tmp", "A64_SYSCALL_NATIVE_LITERALS_OK", work, qemu=True)


def test_stdlib_aarch64(compiler, work):
    # std.fs uses x86-64 numbers internally; translation for std.* callsites
    # must keep it functional on AArch64.
    exe = work / "stdlib-a64"
    build(compiler, FIXTURES / "a64_syscall_stdlib.swt", exe, A64_FLAGS)
    run_ok(exe, work / "stdlib-a64-dir", "A64_SYSCALL_STDLIB_OK", work, qemu=True)

    exe64 = work / "stdlib-x64"
    build(compiler, FIXTURES / "a64_syscall_stdlib.swt", exe64, X64_FLAGS)
    run_ok(exe64, work / "stdlib-x64-dir", "A64_SYSCALL_STDLIB_OK", work)


def test_xattr_numbers(compiler, work):
    # The xattr fixture now uses native @cfg numbers; the AArch64 object must
    # contain the native immediates (5, 7, 8, 16), not the x86-64 ones.
    import re
    objdump = shutil.which("llvm-objdump") or "/usr/bin/objdump"
    obj = work / "xattr-a64.o"
    build(compiler, FIXTURES / "a64_syscall_xattr.swt", obj,
          ["--target", "aarch64-linux", "--emit-obj", "--no-cache"])
    from test_native_layout import run
    p = run([objdump, "-d", "--no-show-raw-insn", obj])
    assert p.returncode == 0, p.stderr
    for nr in ("0x7", "0x5", "0x8", "0x10"):
        assert re.search(r"mov\s+x0, #" + nr + r"\b", p.stdout), p.stdout
    for x64_nr in ("0xbe", "0xbf", "0xc7"):
        assert not re.search(r"mov\s+x0, #" + x64_nr + r"\b", p.stdout), p.stdout


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    compiler = ap.parse_args().compiler.resolve()
    with tempfile.TemporaryDirectory(prefix="sweat-a64-syscall-") as td:
        work = Path(td)
        test_native_both_arches(compiler, work)
        test_stdlib_aarch64(compiler, work)
        test_xattr_numbers(compiler, work)
        if QEMU and Path(QEMU).exists():
            test_native_aarch64(compiler, work)
        else:
            print("SKIP aarch64 execution: qemu-aarch64-static not found")
    print("AArch64 syscall policy tests passed")


if __name__ == "__main__":
    main()
