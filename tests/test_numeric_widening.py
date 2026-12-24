#!/usr/bin/env python3
"""Track 2C: Implicit lossless numeric widening (SPEC sections 2, 10.1, 12.7).

Verifies:
  1. Positive runtime parity across x86-64, AArch64 (QEMU when available),
     and wasm32 (Node WASI when available):
     - Signed negative minimums (-1i8, -128i8, -1i16, -32768i16, -1i32,
       -2147483648i32) and unsigned maximums (255u8, 65535u16, 4294967295u32)
     - I8 -> I16 and U8 -> I16 via INTR_TO_I16 (both implicit and `as`)
     - Widening in let/var, assignment RHS (+=), call args, method args,
       closure args, return/tail, tuple returns/literals, struct fields,
       enum payloads, array literals/repeats, List[Int].push(...), if/else
       and match arms (with and without expected type), const/comptime,
       static, String.from_int(...), and F32 -> F64 / I16 -> F32 / I32 -> F64
     - `.to_string()` on Int, I8, I16, I32, U8, U16, U32, U64, USize, ISize
  2. Negative diagnostics (E0601):
     - Lossy narrowing and sign changes remain rejected
     - ref/inout parameter mismatch stays rejected
     - Generic invariance (List[I32] -> List[Int]) stays rejected
     - Ambiguous I8 vs U8 without expected type stays rejected
     - Assignment LHS stays exact
     - Const narrowing stays rejected
     - Non-numeric types (Bool, Char) stay rejected
"""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


POSITIVE_SRC = """\
module widening

use std.io (println)

const MY_I8: I8 = -128i8
const MY_U8: U8 = 255u8
const MY_I16: I16 = -32768i16
const MY_U16: U16 = 65535u16
const MY_I32: I32 = -2147483648i32
const MY_U32: U32 = 4294967295u32
const MY_F32: F32 = 1.5f32

const W_I8_I16: I16 = MY_I8
const W_U8_I16: I16 = MY_U8
const W_I32_INT: Int = MY_I32
const W_U32_INT: Int = MY_U32
const W_F32_F64: F64 = MY_F32
const W_AS_F32_F64: F64 = (1.5f32) as F64
const W_I32_F64: F64 = MY_I32
const W_CT_INT: Int = comptime { MY_I32 }

struct Pair {
  pub a: Int
  pub b: I16
}

enum Payload {
  wide(Int)
  tiny(I16)
}

fn take_int(x: Int) -> Int { x }
fn take_i16(x: I16) -> I16 { x }
fn take_f32(x: F32) -> F32 { x }
fn take_f64(x: F64) -> F64 { x }

fn ret_i8_as_int(x: I8) -> Int { return x }
fn tail_u8_as_i16(x: U8) -> I16 { x }
fn ret_tuple(a: I8, b: U8, c: I32) -> (Int, I16, F64) {
  return (a, b, c)
}

fn payload_val(v: Payload) -> Int {
  match v {
    .wide(x) { x }
    .tiny(y) { y }
  }
}

fn branch_no_exp(c: Bool, a: I8, b: I32) -> Int {
  let v = if c { a } else { b }
  v
}

fn branch_exp_i16(c: Bool, a: I8, b: U8) -> I16 {
  if c { a } else { b }
}

fn match_arms(k: Int, a: I8, b: I16, c: I32) -> Int {
  let v = match k {
    0 { a }
    1 { b }
    _ { c }
  }
  v
}

fn match_exp_i16(k: Int, a: I8, b: U8) -> I16 {
  match k {
    0 { a }
    _ { b }
  }
}

struct Acc {
  pub v: Int
}

impl Acc {
  pub fn add(inout self, d: Int) -> Unit {
    self.v += d
  }
}

fn main() io {
  let n_i8: I8 = -1i8
  let m_i8: I8 = -128i8
  let n_i16: I16 = -1i16
  let m_i16: I16 = -32768i16
  let n_i32: I32 = -1i32
  let m_i32: I32 = -2147483648i32
  let x_u8: U8 = 255u8
  let x_u16: U16 = 65535u16
  let x_u32: U32 = 4294967295u32
  let x_u64: U64 = 18446744073709551615u64
  let x_us: USize = 42usize
  let x_is: ISize = -7isize
  let x_f32: F32 = 2.25f32

  // let / var + I8/U8 -> I16 (implicit and explicit `as` via INTR_TO_I16)
  let li16_a: I16 = n_i8
  let li16_b: I16 = m_i8
  let li16_c: I16 = x_u8
  let li16_as_a = n_i8 as I16
  let li16_as_b = x_u8 as I16
  var v_int: Int = n_i32
  println(v_int.to_string())
  v_int = m_i32
  println(v_int.to_string())
  v_int = 0
  v_int += x_u32
  println(v_int.to_string())

  // Calls, returns, tails, tuples, structs, enums
  println(take_int(n_i8).to_string())
  println(take_int(m_i8).to_string())
  println(take_int(n_i16).to_string())
  println(take_int(m_i16).to_string())
  println(take_int(n_i32).to_string())
  println(take_int(m_i32).to_string())
  println(take_int(x_u8).to_string())
  println(take_int(x_u16).to_string())
  println(take_int(x_u32).to_string())
  println(take_i16(li16_a).to_string())
  println(take_i16(li16_b).to_string())
  println(take_i16(li16_c).to_string())
  println(take_i16(li16_as_a).to_string())
  println(take_i16(li16_as_b).to_string())
  println(ret_i8_as_int(m_i8).to_string())
  println(tail_u8_as_i16(x_u8).to_string())

  let (t0, t1, t2) = ret_tuple(m_i8, x_u8, m_i32)
  println(t0.to_string())
  println(t1.to_string())
  let t2_ok = t2 == -2147483648.0
  println("{t2_ok}")

  let pair = Pair(a: x_u32, b: n_i8)
  println(pair.a.to_string())
  println(pair.b.to_string())
  println(payload_val(Payload.wide(m_i32)).to_string())
  println(payload_val(Payload.tiny(x_u8)).to_string())

  // Method & closure args
  var acc = Acc(v: 10)
  acc.add(n_i8)
  acc.add(x_u8)
  println(acc.v.to_string())
  let cl = fn(z: Int) -> Int { z + 1 }
  println(cl(x_u32).to_string())

  // List[Int].push(...) and array literals / repeats
  var xs: List[Int] = List.empty()
  xs.push(m_i8)
  xs.push(m_i16)
  xs.push(m_i32)
  xs.push(x_u8)
  xs.push(x_u16)
  xs.push(x_u32)
  for item in xs {
    println(item.to_string())
  }
  let arr_exp: [Int; 3] = [m_i8, x_u16, m_i32]
  println("{arr_exp[0]}:{arr_exp[1]}:{arr_exp[2]}")
  let arr_inf = [m_i8, m_i32]
  println("{arr_inf[0]}:{arr_inf[1]}")
  let arr_i16 = [m_i8, x_u8, n_i16]
  println("{arr_i16[0]}:{arr_i16[1]}:{arr_i16[2]}")
  let arr_rep: [I16; 2] = [x_u8; 2]
  println("{arr_rep[0]}:{arr_rep[1]}")

  // if / else and match arm unification
  println(branch_no_exp(true, m_i8, m_i32).to_string())
  println(branch_no_exp(false, m_i8, m_i32).to_string())
  println(branch_exp_i16(true, m_i8, x_u8).to_string())
  println(branch_exp_i16(false, m_i8, x_u8).to_string())
  println(match_arms(0, m_i8, m_i16, m_i32).to_string())
  println(match_arms(1, m_i8, m_i16, m_i32).to_string())
  println(match_arms(2, m_i8, m_i16, m_i32).to_string())
  println(match_exp_i16(0, m_i8, x_u8).to_string())
  println(match_exp_i16(1, m_i8, x_u8).to_string())

  // Float widening: F32 -> F64, I16 -> F32, I32 -> F64
  let wf_a = take_f64(x_f32)
  let wf_b = take_f32(m_i16)
  let wf_c = take_f64(m_i32)
  let wf_d = take_f64(x_u32)
  let f_ok = wf_a == 2.25 && wf_b == -32768.0f32 && wf_c == -2147483648.0 && wf_d == 4294967295.0
  println("{f_ok}")

  // const / comptime widening
  println("{W_I8_I16}:{W_U8_I16}:{W_I32_INT}:{W_U32_INT}:{W_CT_INT}")
  let cw_ok = W_F32_F64 == 1.5 && W_AS_F32_F64 == 1.5 && W_I32_F64 == -2147483648.0
  println("{cw_ok}")

  // String.from_int direct widening
  println(String.from_int(n_i8))
  println(String.from_int(m_i8))
  println(String.from_int(n_i16))
  println(String.from_int(m_i16))
  println(String.from_int(n_i32))
  println(String.from_int(m_i32))
  println(String.from_int(x_u8))
  println(String.from_int(x_u16))
  println(String.from_int(x_u32))

  // .to_string() on every integer type
  let i_v: Int = -99
  println(i_v.to_string())
  println(m_i8.to_string())
  println(m_i16.to_string())
  println(m_i32.to_string())
  println(x_u8.to_string())
  println(x_u16.to_string())
  println(x_u32.to_string())
  println(x_u64.to_string())
  println(x_us.to_string())
  println(x_is.to_string())
}
"""

EXPECTED_LINES = [
    "-1", "-2147483648", "4294967295",
    "-1", "-128", "-1", "-32768", "-1", "-2147483648", "255", "65535", "4294967295",
    "-1", "-128", "255", "-1", "255",
    "-128", "255",
    "-128", "255", "true",
    "4294967295", "-1",
    "-2147483648", "255",
    "264", "4294967296",
    "-128", "-32768", "-2147483648", "255", "65535", "4294967295",
    "-128:65535:-2147483648",
    "-128:-2147483648",
    "-128:255:-1",
    "255:255",
    "-128", "-2147483648",
    "-128", "255",
    "-128", "-32768", "-2147483648",
    "-128", "255",
    "true",
    "-128:255:-2147483648:4294967295:-2147483648",
    "true",
    "-1", "-128", "-1", "-32768", "-1", "-2147483648", "255", "65535", "4294967295",
    "-99", "-128", "-32768", "-2147483648", "255", "65535", "4294967295",
    "18446744073709551615", "42", "-7",
]

NEGATIVE_CASES = [
    ("int_to_i32", "module n\nfn f(x: Int) -> I32 { x }\n"),
    ("u64_to_int", "module n\nfn f(x: U64) -> Int { x }\n"),
    ("usize_to_int", "module n\nfn f(x: USize) -> Int { x }\n"),
    ("i32_to_u32", "module n\nfn f(x: I32) -> U32 { x }\n"),
    ("u32_to_i32", "module n\nfn f(x: U32) -> I32 { x }\n"),
    ("i8_to_u8", "module n\nfn f(x: I8) -> U8 { x }\n"),
    ("f64_to_f32", "module n\nfn f(x: F64) -> F32 { x }\n"),
    ("f64_to_int", "module n\nfn f(x: F64) -> Int { x }\n"),
    ("int_to_f64", "module n\nfn f(x: Int) -> F64 { x }\n"),
    ("i32_to_f32", "module n\nfn f(x: I32) -> F32 { x }\n"),
    ("ref_i32_to_ref_int", "module n\nfn g(ref x: Int) -> Int { x }\nfn f(x: I32) -> Int { g(ref x) }\n"),
    ("inout_i32_to_inout_int", "module n\nfn g(inout x: Int) -> Unit { x += 1 }\nfn f(var_x: I32) -> Unit { var y = var_x; g(inout y) }\n"),
    ("list_i32_to_list_int", "module n\nfn g(xs: List[Int]) -> USize { xs.len() }\nfn f(xs: List[I32]) -> USize { g(xs) }\n"),
    ("if_i8_u8_no_exp", "module n\nfn f(c: Bool, a: I8, b: U8) -> Int { let v = if c { a } else { b }; v }\n"),
    ("assign_lhs_narrow", "module n\nfn f(y: Int) -> Unit { var x: I32 = 0i32; x = y }\n"),
    ("const_int_to_i32", "module n\nconst A: Int = 5\nconst B: I32 = A\nfn main() {}\n"),
    ("const_f64_to_f32", "module n\nconst A: F64 = 1.5\nconst B: F32 = A\nfn main() {}\n"),
    ("bool_to_int", "module n\nfn f(b: Bool) -> Int { b }\n"),
    ("char_to_int", "module n\nfn f(c: Char) -> Int { c }\n"),
]


def run(args, timeout=120):
    return subprocess.run(list(map(str, args)), capture_output=True, text=True, timeout=timeout)


def check_diags(compiler, path):
    p = run([compiler, "check", path, "--json", "--no-cache"])
    diags = []
    for line in (p.stdout + p.stderr).splitlines():
        line = line.strip()
        if line.startswith("{"):
            diags.append(json.loads(line))
    return p.returncode, diags


def run_wasm_wasi(node, wasm_path):
    script = f"""
const fs = require('fs');
const {{ WASI }} = require('wasi');
const buf = fs.readFileSync({str(wasm_path)!r});
if (!WebAssembly.validate(buf)) {{
  console.error('WebAssembly.validate failed');
  process.exit(2);
}}
const wasi = new WASI({{ version: 'preview1' }});
const mod = new WebAssembly.Module(buf);
const inst = new WebAssembly.Instance(mod, wasi.getImportObject());
const rc = wasi.start(inst);
if (rc) process.exit(rc);
"""
    return run([node, "-e", script])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="./build/sweat-stage2")
    args = ap.parse_args()
    compiler = str(Path(args.compiler).resolve())
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    node = shutil.which("node")

    with tempfile.TemporaryDirectory(prefix="sweat_widening_") as td:
        temp = Path(td)
        src_path = temp / "widening.swt"
        src_path.write_text(POSITIVE_SRC)

        # 1. x86-64 native
        x64_bin = temp / "widening_x64"
        b = run([compiler, "build", src_path, "--no-cache", "-o", x64_bin, "--human"])
        assert b.returncode == 0, ("x86-64 build failed", b.stdout, b.stderr)
        rx = run([x64_bin])
        assert rx.returncode == 0, ("x86-64 run failed", rx.stdout, rx.stderr)
        lines = rx.stdout.strip().splitlines()
        assert lines == EXPECTED_LINES, ("x86-64 mismatch", lines, EXPECTED_LINES)
        print("[PASS] x86-64 numeric widening parity")

        # 2. AArch64 (QEMU)
        if qemu:
            a64_bin = temp / "widening_a64"
            ba = run([compiler, "build", src_path, "--target", "aarch64", "--no-cache", "-o", a64_bin, "--human"])
            assert ba.returncode == 0, ("aarch64 build failed", ba.stdout, ba.stderr)
            ra = run([qemu, a64_bin])
            assert ra.returncode == 0, ("aarch64 run failed", ra.stdout, ra.stderr)
            alines = ra.stdout.strip().splitlines()
            assert alines == EXPECTED_LINES, ("aarch64 mismatch", alines, EXPECTED_LINES)
            print("[PASS] AArch64 (QEMU) numeric widening parity")
        else:
            print("[SKIP] AArch64 QEMU not available")

        # 3. wasm32 (Node WASI)
        if node:
            wasm_bin = temp / "widening.wasm"
            bw = run([compiler, "build", src_path, "--target", "wasm32", "--no-cache", "-o", wasm_bin, "--human"])
            assert bw.returncode == 0, ("wasm32 build failed", bw.stdout, bw.stderr)
            rw = run_wasm_wasi(node, wasm_bin)
            assert rw.returncode == 0, ("wasm32 run failed", rw.stdout, rw.stderr)
            wlines = rw.stdout.strip().splitlines()
            assert wlines == EXPECTED_LINES, ("wasm32 mismatch", wlines, EXPECTED_LINES)
            print("[PASS] wasm32 (Node WASI) numeric widening parity")
        else:
            print("[SKIP] node not available")

        # 4. Negative cases must stay E0601
        for name, src in NEGATIVE_CASES:
            np = temp / f"{name}.swt"
            np.write_text(src)
            rc, diags = check_diags(compiler, np)
            assert rc != 0, (name, "expected failure", diags)
            assert any(d.get("code") == "E0601" for d in diags), (name, "expected E0601", diags)
        print(f"[PASS] {len(NEGATIVE_CASES)} negative cases rejected with E0601")

        # 5. Regression: Unit function ending in discardable tail expression (e.g. ch.send)
        unit_tail = temp / "unit_tail_discard.swt"
        unit_tail.write_text(
            """
fn worker(ch: Channel[String]) async {
  ch.send("ok")
}
fn main() async io {
  let ch = Channel[String](1)
  scope {
    spawn worker(ch)
    if let s = ch.recv() { print(s) }
  }
}
"""
        )
        rc, diags = check_diags(compiler, unit_tail)
        assert rc == 0, ("unit tail discard regression", diags)
        print("[PASS] Unit function discardable tail expression preserved")

    return 0


if __name__ == "__main__":
    sys.exit(main())
