#!/usr/bin/env python3
"""Wave 6 regression tests: x86-64 logic-flags peephole, identity-cast cheap-scalar
unwrapping, and AArch64 zero-spill indexed/immediate load_u*/store_u* + peepholes."""

import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMPILER = os.environ.get("SWEAT", os.path.join(ROOT, "build", "sweat-stage2"))

TEST_SRC = r'''module wave6_opt
use std.io (println)
use std.rt (
  addr_of, load_u8, load_u16, load_u32, load_u64,
  store_u8, store_u16, store_u32, store_u64,
  to_u8, to_u16, to_u32, to_u64, to_int, to_usize, to_isize,
  wrapping_add, wrapping_sub, wrapping_mul, heap_live_count
)

@inline(never)
fn logic_branch_check(a: U64, b: U64, mask: U64) -> Int {
  var score = 0
  if (a & mask) != 0u64 { score += 1 }
  if (a & 0xffu64) == 0u64 { score += 2 }
  if (a | b) == 0u64 { score += 4 }
  if (a ^ b) != 0u64 { score += 8 }
  if (a & 0x7fu64) != 0u64 { score += 16 }
  // Signed comparison after add must NOT elide flags unsafely.
  let s = wrapping_add(a, b)
  if to_int(s) < 0 { score += 32 }
  if to_int(s) > 0 { score += 64 }
  score
}

@inline(never)
fn id64_cast_mix(a: Int, b: U64, c: USize) -> U64 {
  let x = wrapping_add(to_u64(a), b)
  let y = wrapping_mul(x, to_u64(c))
  let z = wrapping_sub(y, to_u64(to_int(b)))
  z ^ to_u64(a)
}

@inline(never)
fn raw_copy_u64_loop(dst: RawPtr, src: RawPtr, n: USize) unsafe -> U64 {
  var i: USize = 0usize
  var acc: U64 = 0u64
  while i < n {
    let v = load_u64(src, i)
    store_u64(dst, i, v)
    acc = wrapping_add(acc, v)
    i += 8usize
  }
  acc
}

@inline(never)
fn raw_widths_and_casts(dst: RawPtr, src: RawPtr, idx_i: Int) unsafe -> U64 {
  let u = to_usize(idx_i)
  let b0 = load_u8(src, 0usize)
  let b1 = load_u8(src, u)
  let h0 = load_u16(src, 2usize)
  let h1 = load_u16(src, to_usize(idx_i + 2))
  let w0 = load_u32(src, 4usize)
  let w1 = load_u32(src, u + 4usize)
  let q0 = load_u64(src, 8usize)
  let q1 = load_u64(src, u + 8usize)

  store_u8(dst, 0usize, to_u8(to_u64(b0) + 1u64))
  store_u8(dst, u, to_u8(to_u64(b1) ^ 0x5au64))
  store_u16(dst, 2usize, h0)
  store_u16(dst, to_usize(idx_i + 2), h1)
  store_u32(dst, 4usize, w0)
  store_u32(dst, u + 4usize, w1)
  store_u64(dst, 8usize, q0)
  store_u64(dst, u + 8usize, q1)

  // Verify load_u8/u16 zero-extension stays exact with uxtb/uxth peepholes.
  let rb0 = to_u64(to_u8(load_u8(dst, 0usize)))
  let rh0 = to_u64(to_u16(load_u16(dst, 2usize)))
  let rw0 = to_u64(load_u32(dst, 4usize))
  let rq0 = load_u64(dst, 8usize)
  wrapping_add(wrapping_add(rb0, rh0), wrapping_add(rw0, rq0))
}

@inline(never)
fn branch_chain_check(x: I32, flag: Bool) -> Int {
  var r = 0
  if !flag {
    r += 10
  } else {
    r += 20
  }
  if x == 0i32 {
    r += 1
  } else if x < -10i32 {
    r += 2
  } else if x > 4096i32 {
    r += 4
  } else if x != 42i32 {
    r += 8
  } else {
    r += 16
  }
  r
}

fn run_all() io -> U64 {
  var total: U64 = 0u64
  total = wrapping_add(total, to_u64(branch_chain_check(0i32, false)))
  total = wrapping_add(total, to_u64(branch_chain_check(-11i32, true)))
  total = wrapping_add(total, to_u64(branch_chain_check(5000i32, false)))
  total = wrapping_add(total, to_u64(branch_chain_check(42i32, true)))
  total = wrapping_add(total, to_u64(branch_chain_check(7i32, true)))
  total = wrapping_add(total, to_u64(logic_branch_check(0u64, 0u64, 0xffu64)))
  total = wrapping_add(total, to_u64(logic_branch_check(0x100u64, 0x100u64, 0xffu64)))
  total = wrapping_add(total, to_u64(logic_branch_check(0x7fffffffffffffffu64, 1u64, 0x80u64)))
  total = wrapping_add(total, to_u64(logic_branch_check(0xffffffffffffffffu64, 0xffffffffffffffffu64, 1u64)))
  total = wrapping_add(total, id64_cast_mix(-42, 1337u64, 99usize))
  total = wrapping_add(total, id64_cast_mix(123456789, 0xfeedfaceu64, 17usize))

  var src = Bytes.filled(64usize, 0u8)
  var dst = Bytes.filled(64usize, 0u8)
  for k in 0usize..64usize {
    src[k] = to_u8((k * 13usize + 7usize) & 255usize)
  }
  unsafe {
    let sp = addr_of(src[0usize])
    let dp = addr_of(dst[0usize])
    total = wrapping_add(total, raw_copy_u64_loop(dp, sp, 64usize))
    for k in 0usize..64usize {
      assert dst[k] == src[k]
    }
    var dst2 = Bytes.filled(64usize, 0u8)
    let dp2 = addr_of(dst2[0usize])
    total = wrapping_add(total, raw_widths_and_casts(dp2, sp, 16))
    assert dst2[0usize] == to_u8((to_u64(src[0usize]) + 1u64) & 255u64)
    assert dst2[16usize] == to_u8(to_u64(src[16usize]) ^ 0x5au64)
    for k in 2usize..16usize {
      assert dst2[k] == src[k]
    }
    for k in 18usize..32usize {
      assert dst2[k] == src[k]
    }
  }
  total
}

fn main() io {
  let ans = run_all()
  assert heap_live_count() == 0
  println("WAVE6_OK:{ans}")
}
'''


def run(cmd, **kw):
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, **kw)
    if r.returncode != 0:
        raise RuntimeError(f"Command failed ({r.returncode}): {' '.join(cmd)}\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
    return r.stdout


def extract_fn_disasm(disasm, fn_substr):
    lines = disasm.splitlines()
    out = []
    inside = False
    for line in lines:
        if re.match(r"^[0-9a-f]+ <.*>:", line):
            inside = fn_substr in line
        if inside:
            out.append(line)
    return "\n".join(out)


def main():
    print(f"Testing Wave 6 codegen optimizations with {COMPILER}...")
    with tempfile.TemporaryDirectory(prefix="sweat_w6_") as td:
        src = os.path.join(td, "wave6.swt")
        with open(src, "w") as f:
            f.write(TEST_SRC)

        # 1. x86-64 --release --strip --verify-codegen vs --no-opt
        x64_rel = os.path.join(td, "w6_x64_rel")
        x64_noopt = os.path.join(td, "w6_x64_noopt")
        run([COMPILER, "build", src, "-o", x64_rel, "--release", "--strip", "--verify-codegen", "--no-cache"])
        run([COMPILER, "build", src, "-o", x64_noopt, "--no-opt", "--strip", "--no-cache"])
        out_rel = run([x64_rel]).strip()
        out_noopt = run([x64_noopt]).strip()
        assert out_rel.startswith("WAVE6_OK:") and out_rel == out_noopt, f"x64 mismatch: {out_rel} vs {out_noopt}"

        # Disassembly audit on x86-64: verify no back-to-back `and`/`or`/`xor` + `test`
        objdump = shutil.which("objdump") or shutil.which("llvm-objdump")
        if objdump:
            d = run([objdump, "-d", x64_rel])
            fn_d = extract_fn_disasm(d, "logic_branch_check")
            assert fn_d, "logic_branch_check not found in x86-64 disassembly"
            insns = [l.split("\t")[-1].strip() for l in fn_d.splitlines() if "\t" in l]
            for i in range(len(insns) - 1):
                if re.match(r"^(and|or|xor)\b", insns[i]) and re.match(r"^test\s+(%\w+),\s*\1\b", insns[i + 1]):
                    raise AssertionError(f"Redundant test after logic op:\n  {insns[i]}\n  {insns[i+1]}")
            print(f"  [PASS] x86-64 logic_branch_check: 0 redundant test after and/or/xor ({out_rel})")

        # 2. AArch64 --release --strip --verify-codegen vs --no-opt (QEMU + disassembly)
        a64_rel = os.path.join(td, "w6_a64_rel")
        a64_noopt = os.path.join(td, "w6_a64_noopt")
        run([COMPILER, "build", src, "-o", a64_rel, "--target", "aarch64-linux", "--release", "--strip", "--verify-codegen", "--no-cache"])
        run([COMPILER, "build", src, "-o", a64_noopt, "--target", "aarch64-linux", "--no-opt", "--strip", "--no-cache"])

        qemu = shutil.which("qemu-aarch64") or shutil.which("qemu-aarch64-static")
        if qemu:
            out_a64_rel = run([qemu, a64_rel]).strip()
            out_a64_noopt = run([qemu, a64_noopt]).strip()
            assert out_a64_rel == out_rel and out_a64_noopt == out_rel, (
                f"AArch64 parity mismatch: {out_a64_rel} / {out_a64_noopt} vs {out_rel}"
            )
            print(f"  [PASS] AArch64 QEMU parity (--release & --no-opt == x86-64): {out_a64_rel}")

        llvm_objdump = shutil.which("llvm-objdump")
        if llvm_objdump:
            d_a64 = run([llvm_objdump, "-d", a64_rel])
            loop_d = extract_fn_disasm(d_a64, "raw_copy_u64_loop")
            assert loop_d, "raw_copy_u64_loop not found in AArch64 disassembly"
            assert re.search(r"\bldr\s+x\d+,\s*\[x\d+,\s*x\d+\]", loop_d), f"Expected register-indexed ldr on AArch64:\n{loop_d}"
            assert re.search(r"\bstr\s+x\d+,\s*\[x\d+,\s*x\d+\]", loop_d), f"Expected register-indexed str on AArch64:\n{loop_d}"
            # Verify zero frame spills [x29, ...] inside the loop body (between cmp and back-edge b)
            loop_lines = loop_d.splitlines()
            body_start = next((idx for idx, l in enumerate(loop_lines) if "\tcmp\t" in l), 0)
            body_end = next((idx for idx, l in enumerate(loop_lines) if idx > body_start and re.search(r"\bb\t", l)), len(loop_lines))
            body_text = "\n".join(loop_lines[body_start:body_end + 1])
            spills = re.findall(r"\b(?:stur|ldur|str|ldr)\s+x\d+,\s*\[x29,", body_text)
            assert not spills, f"Unexpected frame spills in AArch64 raw_copy_u64_loop body: {spills}\n{body_text}"
            assert "\tcset\t" not in body_text, f"Expected fused cmp+b.cond without cset in while loop:\n{body_text}"
            assert re.search(r"\badds\s+x\d+,\s*x\d+,\s*#0x8\b", body_text), f"Expected immediate adds #8 in loop:\n{body_text}"
            print(f"  [PASS] AArch64 raw_copy_u64_loop: register-indexed ldr/str [xN, xM], fused cmp+b.cond, immediate adds #8, 0 frame spills")
            bc_d = extract_fn_disasm(d_a64, "branch_chain_check")
            assert bc_d, "branch_chain_check not found in AArch64 disassembly"
            assert "\tcset\t" not in bc_d, f"Expected fused branches without cset in branch_chain_check:\n{bc_d}"
            assert re.search(r"\b(?:cbz|cbnz)\s+x\d+,", bc_d), f"Expected cbz/cbnz in branch_chain_check:\n{bc_d}"
            print(f"  [PASS] AArch64 branch_chain_check: 0 cset, fused cbz/cbnz + cmp+b.cond across if/else-if/!flag")

        # 3. WASM32 parity (Node WASI)
        node = shutil.which("node")
        if node:
            wasm_rel = os.path.join(td, "w6.wasm")
            run([COMPILER, "build", src, "-o", wasm_rel, "--target", "wasm32", "--release", "--strip", "--no-cache"])
            runner = os.path.join(td, "run.mjs")
            with open(runner, "w") as f:
                f.write(
                    "import fs from 'fs'; import { WASI } from 'wasi';\n"
                    "const wasi = new WASI({ version: 'preview1', args: ['w6'], env: {} });\n"
                    f"const mod = await WebAssembly.compile(fs.readFileSync({wasm_rel!r}));\n"
                    "const inst = await WebAssembly.instantiate(mod, wasi.getImportObject());\n"
                    "wasi.start(inst);\n"
                )
            out_wasm = run([node, runner]).strip()
            assert out_wasm == out_rel, f"WASM32 parity mismatch: {out_wasm} vs {out_rel}"
            print(f"  [PASS] WASM32 Node parity: {out_wasm}")

    print("ALL Wave 6 tests PASSED!")


if __name__ == "__main__":
    main()
