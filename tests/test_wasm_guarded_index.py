#!/usr/bin/env python3
"""Wasm32 guarded-index elision (SWT-047/070/071 on wasm32).

Ports the behavioural corpus from tests/test_guarded_index.py to the
wasm32 node runner: own-length/fixed-length guarded reads and
helper-carried bounds run trap-free with exact outputs, while
unproven forms (unguarded, wrong buffer, shortened buffer, bare
helper) still trap. Wasm rt_panic is a kindless trap; the runner
maps it to the native panic exit code 101.
"""
import argparse
import subprocess
import tempfile
from pathlib import Path

from test_guarded_index import (
    FULL, GUARDED_ELSE, HELPER_FIXED_OK, HELPER_OK,
    TRAP_FIRST_FAILING, TRAP_HELPER_BARE, TRAP_SHORTENED, TRAP_UNGUARDED,
    UNSAFE_SRC,
)

WASI = """
const fs = require('fs');
const { WASI } = require('wasi');
const buf = fs.readFileSync(process.argv[1]);
if (!WebAssembly.validate(buf)) { console.error('validate'); process.exit(2); }
const wasi = new WASI({ version: 'preview1', returnOnExit: true });
const mod = new WebAssembly.Module(buf);
const inst = new WebAssembly.Instance(mod, wasi.getImportObject());
try { process.exitCode = wasi.start(inst); }
catch (e) { process.exitCode = 101; }
"""

POSITIVE = [
    ("full", FULL, "total=267"),
    ("guarded_else", GUARDED_ELSE, "v=2"),
    ("helper_ok", HELPER_OK, "t=120"),
    ("helper_fixed_ok", HELPER_FIXED_OK, "t=30"),
    ("unsafe_src", UNSAFE_SRC, "v=5"),
]

NEGATIVE = [
    ("trap_unguarded", TRAP_UNGUARDED),
    ("trap_shortened", TRAP_SHORTENED),
    ("trap_first_failing", TRAP_FIRST_FAILING),
    ("trap_helper_bare", TRAP_HELPER_BARE),
]


def run_case(compiler, work, name, source):
    src = work / f"{name}.swt"
    src.write_text(source)
    exe = work / f"{name}.wasm"
    b = subprocess.run(
        [str(compiler), "build", str(src), "--release", "--target", "wasm32",
         "--no-cache", "-o", str(exe)],
        capture_output=True, text=True, timeout=120)
    assert b.returncode == 0, (name, b.stderr)
    return subprocess.run(
        ["node", "--no-warnings", "-e", WASI, str(exe)],
        capture_output=True, text=True, timeout=60)


def main(cc):
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        for name, source, want in POSITIVE:
            r = run_case(cc, work, name, source)
            assert r.returncode == 0, (name, r.returncode, r.stdout, r.stderr)
            assert r.stdout.strip() == want, (name, r.stdout)
            print(f"{name}: {want} ok")
        for name, source in NEGATIVE:
            r = run_case(cc, work, name, source)
            assert r.returncode == 101, (name, r.returncode, r.stdout, r.stderr)
            assert r.stdout.strip() == "", (name, r.stdout)
            print(f"{name}: trap exit 101 ok")
    print("ALL wasm_guarded_index tests PASSED!")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default="build/sweat-stage2")
    main(parser.parse_args().compiler.resolve())
