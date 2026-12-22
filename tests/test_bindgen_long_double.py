#!/usr/bin/env python3
"""Regression checks for C `long double` in `sweat bindgen`.

x86-64 SysV (and AArch64 AAPCS64) C `long double` is a 16-byte, 16-byte-aligned
extended/quad type. Sweat bindgen must not lower it to F64 by value; it rejects
unsupported by-value uses with a diagnostic while keeping pointers as RawPtr.
Targets where the C ABI defines `long double` as 8-byte double keep F64.
"""

import argparse
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SWEAT = ROOT / "build" / "sweat-stage2"
CC = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")

PASSED = 0
FAILED = 0


def check(cond, name, detail=""):
    global PASSED, FAILED
    if cond:
        PASSED += 1
        print(f"  [PASS] {name}")
    else:
        FAILED += 1
        print(f"  [FAIL] {name}")
        if detail:
            for line in str(detail).splitlines()[:20]:
                print(f"         {line}")


def run_cmd(cmd, cwd=None, timeout=60):
    return subprocess.run([str(c) for c in cmd], cwd=cwd, capture_output=True, text=True, timeout=timeout)


def bindgen(compiler, header, out, *extra):
    return run_cmd([compiler, "bindgen", header, "-o", out, *extra])


def test_c_oracle(td):
    print("\n=== C layout oracle (Linux SysV/AAPCS64) ===")
    if platform.system() != "Linux" or platform.machine() not in ("x86_64", "amd64", "aarch64", "arm64"):
        print("  [SKIP] host C layout may differ")
        return
    if not CC:
        print("  [SKIP] no host C compiler")
        return
    hdr = td / "oracle.h"
    src = td / "oracle.c"
    exe = td / "oracle"
    hdr.write_text(
        "struct LongDoubleOnly { long double value; };\n"
        "struct LongDoubleMixed { char tag; long double value; int tail; };\n"
        "union LongDoubleUnion { long double value; char bytes[16]; };\n"
    )
    src.write_text(
        '#include <stddef.h>\n#include <stdio.h>\n#include "oracle.h"\n'
        "int main(void) {\n"
        '  printf("ld=%zu/%zu only=%zu/%zu/%zu mixed=%zu/%zu/%zu/%zu/%zu union=%zu/%zu ptr=%zu\\n",\n'
        "    sizeof(long double), _Alignof(long double),\n"
        "    sizeof(struct LongDoubleOnly), _Alignof(struct LongDoubleOnly), offsetof(struct LongDoubleOnly, value),\n"
        "    sizeof(struct LongDoubleMixed), _Alignof(struct LongDoubleMixed),\n"
        "    offsetof(struct LongDoubleMixed, tag), offsetof(struct LongDoubleMixed, value), offsetof(struct LongDoubleMixed, tail),\n"
        "    sizeof(union LongDoubleUnion), _Alignof(union LongDoubleUnion), sizeof(long double *));\n"
        "  return 0;\n"
        "}\n"
    )
    cc = run_cmd([CC, "-std=c11", "-Wall", "-Wextra", "-I", td, src, "-o", exe])
    if cc.returncode != 0:
        check(False, "compile C layout oracle", cc.stderr)
        return
    rr = run_cmd([exe])
    got = rr.stdout.strip()
    want = "ld=16/16 only=16/16/0 mixed=48/16/0/16/32 union=16/16 ptr=8"
    check(rr.returncode == 0 and got == want, "C oracle confirms 16-byte align-16 long double and offsets", got + rr.stderr)


def test_by_value_rejected(compiler, td):
    print("\n=== By-value long double rejected with diagnostic ===")
    cases = {
        "struct field": "struct S { long double x; };\n",
        "mixed struct field": "struct S { char c; long double x; int tail; };\n",
        "typedef alias field": "typedef long double LD; struct S { LD x; };\n",
        "array field": "struct S { long double x[2]; };\n",
        "union field": "union U { long double x; int y; };\n",
        "function param": "void f(long double x);\n",
        "function return": "long double f(void);\n",
        "typedef alias param": "typedef long double LD; void f(LD x);\n",
        "callback param": "struct S { void (*cb)(long double x); };\n",
        "callback return": "struct S { long double (*cb)(int x); };\n",
    }
    for name, text in cases.items():
        hdr = td / f"reject_{name.replace(' ', '_')}.h"
        out = td / f"reject_{name.replace(' ', '_')}.swt"
        hdr.write_text(text)
        r = bindgen(compiler, hdr, out, "--check-layout")
        check(
            r.returncode == 2
            and "long double" in r.stderr
            and not out.exists(),
            f"rejects long double by value: {name}",
            f"rc={r.returncode} out={out.exists()} stderr={r.stderr}",
        )

    hdr = td / "reject_dlopen.h"
    out = td / "reject_dlopen.swt"
    hdr.write_text("long double ld_scale(long double x);\n")
    r = bindgen(compiler, hdr, out, "--dlopen", "/tmp/libnope.so")
    check(
        r.returncode == 2 and "long double" in r.stderr and not out.exists(),
        "rejects long double by value with --dlopen",
        f"rc={r.returncode} out={out.exists()} stderr={r.stderr}",
    )


def test_pointers_and_supported_types(compiler, td):
    print("\n=== Pointers and supported types remain safe ===")
    hdr = td / "pointers.h"
    out = td / "pointers.swt"
    hdr.write_text(
        "typedef long double LD;\n"
        "typedef long double *LDPtr;\n"
        "struct Holder { LD *value; long double *raw; LDPtr alias; double d; };\n"
        "long double *ld_ptr(long double *p);\n"
        "LD *ld_alias_ptr(LD *p);\n"
        "void ld_ptrs(LD *a, long double **b);\n"
        "void ld_array_param(long double values[4]);\n"
        "struct CallbackHolder { long double *(*cb)(long double *x); };\n"
        "struct Forward;\n"
        "struct Forward *forward_ptr(void);\n"
        "struct Mixed { char c; short s; int i; long l; float f; double d; void *p; };\n"
        "double scale(double x, float y);\n"
    )
    r = bindgen(compiler, hdr, out, "--check-layout")
    txt = out.read_text() if out.exists() else ""
    check(
        r.returncode == 0
        and "pub value: RawPtr" in txt
        and "pub raw: RawPtr" in txt
        and "pub alias: RawPtr" in txt
        and "pub d: F64" in txt
        and "fn ld_ptr(p: RawPtr) -> RawPtr" in txt
        and "fn ld_alias_ptr(p: RawPtr) -> RawPtr" in txt
        and "fn ld_ptrs(a: RawPtr, b: RawPtr) -> Unit" in txt
        and "fn ld_array_param(values: RawPtr) -> Unit" in txt
        and "pub cb: RawPtr" in txt
        and "fn scale(x: F64, y: F32) -> F64" in txt
        and "@size_of(Holder) == 32" in txt
        and "@align_of(Holder) == 8" in txt
        and "@field_offset(Holder, \"value\") == 0" in txt
        and "@field_offset(Holder, \"raw\") == 8" in txt
        and "@field_offset(Holder, \"alias\") == 16" in txt
        and "@field_offset(Holder, \"d\") == 24" in txt
        and "@size_of(Mixed) == 40" in txt,
        "pointers to long double lower to RawPtr; supported types/layouts preserved",
        f"rc={r.returncode} stderr={r.stderr}\n{txt}",
    )
    if out.exists():
        chk = run_cmd([compiler, "check", out])
        check(chk.returncode == 0, "generated pointer bindings pass `sweat check`", chk.stdout + chk.stderr)


def test_target_matrix(compiler, td):
    print("\n=== Target-aware long double handling ===")
    hdr = td / "target.h"
    hdr.write_text("struct S { long double value; };\n")
    rejected = (
        "x86_64-linux",
        "aarch64-linux",
        "macos-x86_64",
        "x86_64-w64-mingw32",
        "wasm32",
    )
    for target in rejected:
        out = td / f"target_{target}.swt"
        r = bindgen(compiler, hdr, out, "--target", target)
        check(
            r.returncode == 2 and "long double" in r.stderr and not out.exists(),
            f"--target {target} rejects long double by value",
            f"rc={r.returncode} out={out.exists()} stderr={r.stderr}",
        )
    f64_targets = (
        "windows-x64",
        "x86_64-pc-windows-msvc",
        "uefi-x64",
        "macos-aarch64",
        "ios-arm64",
        "ios-simulator-arm64",
    )
    for target in f64_targets:
        out = td / f"target_{target}.swt"
        r = bindgen(compiler, hdr, out, "--target", target, "--check-layout")
        txt = out.read_text() if out.exists() else ""
        check(
            r.returncode == 0
            and "pub value: F64" in txt
            and "@size_of(S) == 8" in txt
            and "@align_of(S) == 8" in txt,
            f"--target {target} keeps 8-byte double ABI as F64",
            f"rc={r.returncode} stderr={r.stderr}\n{txt}",
        )
        if out.exists():
            chk = run_cmd([compiler, "check", out])
            check(chk.returncode == 0, f"--target {target} generated bindings pass `sweat check`", chk.stdout + chk.stderr)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(DEFAULT_SWEAT))
    args = ap.parse_args()
    compiler = Path(args.compiler).resolve()
    with tempfile.TemporaryDirectory(prefix="sweat-bindgen-ld-") as raw:
        td = Path(raw)
        test_c_oracle(td)
        test_by_value_rejected(compiler, td)
        test_pointers_and_supported_types(compiler, td)
        test_target_matrix(compiler, td)
    print(f"\nbindgen long double: {PASSED} passed, {FAILED} failed")
    sys.exit(0 if FAILED == 0 else 1)


if __name__ == "__main__":
    main()
