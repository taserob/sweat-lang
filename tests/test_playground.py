#!/usr/bin/env python3
"""End-to-end tests for the pure-Sweat Wasm32 browser playground compiler."""

from __future__ import annotations

import json
import os
import runpy
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BUILD_SCRIPT = REPO_ROOT / "tools" / "playground" / "build.py"


NODE_DRIVER = r"""
const assert = require("node:assert/strict");
const fs = require("node:fs");
const { WASI } = require("node:wasi");

const wasmPath = process.argv[1];
const bytes = fs.readFileSync(wasmPath);
assert.equal(bytes[0], 0x00);
assert.equal(bytes[1], 0x61);
assert.equal(bytes[2], 0x73);
assert.equal(bytes[3], 0x6d);

const mod = new WebAssembly.Module(bytes);
const imports = WebAssembly.Module.imports(mod);
assert.equal(imports.length, 0, `expected 0 imports, got ${JSON.stringify(imports)}`);

const inst = new WebAssembly.Instance(mod, {});
const ex = inst.exports;
const state = ex.pg_init();
assert.ok(state > 0, "pg_init returned null state");

function runMode(mode, src) {
  const enc = new TextEncoder().encode(src);
  const ptr = ex.pg_input_ptr(state, enc.length);
  new Uint8Array(ex.memory.buffer, ptr, enc.length).set(enc);
  const rc = mode === "compile"
    ? ex.pg_compile(state, enc.length)
    : ex.pg_check(state, enc.length);
  const dptr = ex.pg_diag_ptr(state);
  const dlen = ex.pg_diag_len(state);
  const diag = dlen ? new TextDecoder().decode(new Uint8Array(ex.memory.buffer, dptr, dlen)) : "";
  const wptr = ex.pg_wasm_ptr(state);
  const wlen = ex.pg_wasm_len(state);
  const wasm = wlen ? new Uint8Array(ex.memory.buffer, wptr, wlen).slice() : new Uint8Array(0);
  return { rc, warn: ex.pg_warn_count(state), diag, wasm };
}

function execWasiCapture(wasmBytes) {
  const tmpFile = process.argv[2];
  const script = `
    const fs = require("node:fs");
    const { WASI } = require("node:wasi");
    const b = fs.readFileSync(process.argv[1]);
    const m = new WebAssembly.Module(b);
    const w = new WASI({ version: "preview1", returnOnExit: true });
    const i = new WebAssembly.Instance(m, w.getImportObject());
    const rc = w.start(i);
    process.exit(rc);
  `;
  fs.writeFileSync(tmpFile, wasmBytes);
  const res = require("node:child_process").spawnSync(
    process.execPath,
    ["--no-warnings", "-e", script, tmpFile],
    { encoding: "utf8", timeout: 10000 },
  );
  return { status: res.status, stdout: res.stdout, stderr: res.stderr };
}

// 1. Check valid Sweat code -> 0 errors.
const okCheck = runMode("check", `use std.io (println)
fn double(x: Int) -> Int { x * 2 }
fn main() io {
  println("{double(21)}")
}
`);
assert.equal(okCheck.rc, 0, `expected 0 errors, got ${okCheck.rc}: ${okCheck.diag}`);
assert.equal(okCheck.diag, "");

// 2. Check invalid Sweat code (missing io effect) -> valid JSONL with E0801.
const badEff = runMode("check", `use std.io (println)
fn main() {
  println("oops")
}
`);
assert.equal(badEff.rc, 1, `expected 1 error, got ${badEff.rc}`);
const effLines = badEff.diag.trim().split("\n").map((l) => JSON.parse(l));
assert.equal(effLines.length, 1);
assert.equal(effLines[0].version, 1);
assert.equal(effLines[0].severity, "error");
assert.equal(effLines[0].code, "E0801");

// 3. Compile valid Sweat code (print + arithmetic) to .wasm bytes inside Wasm32 and run.
const helloRes = runMode("compile", `use std.io (println)
fn add(a: Int, b: Int) -> Int { a + b }
fn main() io {
  println("Hello, playground!")
  println("{add(19, 23)}")
}
`);
assert.equal(helloRes.rc, 0, `hello compile failed: ${helloRes.diag}`);
assert.ok(helloRes.wasm.length > 0, "expected non-empty wasm bytes");
assert.equal(helloRes.wasm[0], 0x00);
assert.equal(helloRes.wasm[1], 0x61);
assert.equal(helloRes.wasm[2], 0x73);
assert.equal(helloRes.wasm[3], 0x6d);
const helloExec = execWasiCapture(helloRes.wasm);
assert.equal(helloExec.status, 0, helloExec.stderr);
assert.equal(helloExec.stdout, "Hello, playground!\n42\n");

// 4. Reuse the same PlayState for a second program with std.math + recursion.
const mathRes = runMode("compile", `use std.io (println)
use std.math (sqrt)
fn fib(n: Int) -> Int {
  if n <= 1 { return n }
  fib(n - 1) + fib(n - 2)
}
fn main() io {
  println("fib={fib(10)} sqrt={sqrt(144.0)}")
}
`);
assert.equal(mathRes.rc, 0, `math compile failed: ${mathRes.diag}`);
const mathExec = execWasiCapture(mathRes.wasm);
assert.equal(mathExec.status, 0, mathExec.stderr);
assert.equal(mathExec.stdout, "fib=55 sqrt=12.000000\n");

// 5. Reuse the same PlayState for structs, enums, and match.
const enumRes = runMode("compile", `use std.io (println)
enum Shape {
  Circle(Int)
  Rect(Int, Int)
}
fn area(s: Shape) -> Int {
  match s {
    .Circle(r) { 3 * r * r }
    .Rect(w, h) { w * h }
  }
}
fn main() io {
  println("area={area(Shape.Rect(6, 7))}")
}
`);
assert.equal(enumRes.rc, 0, `enum compile failed: ${enumRes.diag}`);
const enumExec = execWasiCapture(enumRes.wasm);
assert.equal(enumExec.status, 0, enumExec.stderr);
assert.equal(enumExec.stdout, "area=42\n");

// 6. Invalid compile returns non-zero rc, empty wasm, valid JSON diagnostic (E0401).
const badCompile = runMode("compile", `fn main() {
  missing_symbol()
}
`);
assert.ok(badCompile.rc > 0);
assert.equal(badCompile.wasm.length, 0);
const badLines = badCompile.diag.trim().split("\n").map((l) => JSON.parse(l));
assert.equal(badLines[0].code, "E0401");

// The browser and the desktop compiler use the same typo diagnostics.
const source = `struct Item { count: Int }
fn main() {
  let _ = Item(cout /* keep */ :
    42)
}
`;
const typo = runMode("check", source);
assert.equal(typo.rc, 1, typo.diag);
const diagnostic = JSON.parse(typo.diag);
assert.equal(diagnostic.code, "E0401");
assert.equal(diagnostic.fixes.length, 1);
const fix = diagnostic.fixes[0];
assert.equal(fix.is_machine_applicable, false);
const [edit] = fix.edits;
assert.equal(source.slice(edit.start.byte, edit.end.byte), "cout");
assert.equal(edit.new_text, "count");
assert.equal(runMode("check", source.replace("cout", edit.new_text)).rc, 0);

// The browser checks the same independence rules, then emits scalar Wasm.
const loop = `use std.io (println)
fn main() io {
  let src: [I64; 3] = [1i64, 2i64, 3i64]
  var dst: [I64; 3] = [0i64; 3]
  par simd for i in 0usize..3usize {
    dst[i] = src[i]
  }
  println("{dst[0]} {dst[1]} {dst[2]}")
}
`;
const dependent = runMode("compile", loop.replace("= src[i]", "= dst[i]"));
assert.ok(dependent.rc > 0);
assert.equal(dependent.wasm.length, 0);
assert.ok(dependent.diag.trim().split("\n").some(line => JSON.parse(line).code === "E0661"), dependent.diag);
const independent = runMode("compile", loop);
assert.equal(independent.rc, 0, independent.diag);
const loopExec = execWasiCapture(independent.wasm);
assert.equal(loopExec.status, 0, loopExec.stderr);
assert.equal(loopExec.stdout, "1 2 3\n");

console.log(JSON.stringify({
  compiler_bytes: bytes.length,
  hello_wasm_bytes: helloRes.wasm.length,
  math_wasm_bytes: mathRes.wasm.length,
  enum_wasm_bytes: enumRes.wasm.length,
  status: "ok",
}));
"""


def main() -> int:
    node = shutil.which("node")
    if not node:
        print("skipping playground test: node not found", file=sys.stderr)
        return 0

    with tempfile.TemporaryDirectory() as td:
        wasm_out = Path(td) / "sweatc-playground.wasm"
        user_out = Path(td) / "user.wasm"

        cmd = [sys.executable, str(BUILD_SCRIPT), "-o", str(wasm_out)]
        env = os.environ.copy()
        if len(sys.argv) > 1:
            cmd.extend(["--compiler", sys.argv[1]])
        build = subprocess.run(cmd, env=env, text=True)
        if build.returncode != 0:
            return build.returncode

        staging = runpy.run_path(str(BUILD_SCRIPT))
        staging["stage_sources"](Path(td))
        for key, base in (("COMPILER_MODULES", REPO_ROOT / "compiler/src"),
                          ("SHIM_MODULES", BUILD_SCRIPT.parent / "src")):
            for module in staging[key]:
                staged = Path(td) / "src" / f"{module}.swt"
                assert not staged.is_symlink()
                assert staged.read_bytes() == (base / staged.name).read_bytes()
        run = subprocess.run(
            [node, "--no-warnings", "-e", NODE_DRIVER, str(wasm_out), str(user_out)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if run.returncode != 0:
            sys.stderr.write(run.stdout)
            sys.stderr.write(run.stderr)
            return run.returncode
        summary = json.loads(run.stdout.strip())
        print(f"PASS test_playground: {json.dumps(summary)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
