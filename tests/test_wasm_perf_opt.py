#!/usr/bin/env python3
"""Comprehensive regression & structural suite for Wasm32 performance & size opts.

Verifies:
  1. Zero-frame elision & zero shadow-stack spills on scalar intrinsics
     (load_u8/32/64, store_u8/32/64 with dynamic & constant folded offsets,
     wrapping_*/unchecked_*/saturating_*, rotl/rotr, atomic_store, copy_bytes,
     mem_count_byte) and direct-export i32 signatures (including internal-caller
     exports still using wrappers cleanly).
  2. Narrow-scalar direct-stack evaluation (U8/I8/U16/I16/U32/I32/Bool) with
     negative signed narrow values, const-folded negative narrow values,
     strict left-to-right side-effect ordering, and preserved overflow traps.
  3. 64B-unrolled batched SIMD128 mem_count_byte exactness across boundary
     lengths (0..100,000 including 3839/3840/3841, 4031/4032/4033, 7680, 8064),
     all-matching, zero-matching, edge byte values, and --no-simd/--no-opt parity.
  4. Branchless bitmask lowering for equality disjunctions (`||` of `==`) and
     inequality conjunctions (`&&` of `!=`) across 32-bit and 64-bit integer
     types, positive & inverted conditions, negative signed values, and
     exhaustive 0..255 / -128..127 checks.
  5. For-loop inversion, induction local aliasing, step-block omission,
     power-of-2 constant multiply strength reduction, if-join & bounded
     loop accumulator VRF proofs (plus negative overflow-trap preservation).
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NODE = shutil.which("node") or "/usr/bin/node"


def uleb(d: bytes, i: int) -> tuple[int, int]:
    r, s = 0, 0
    while True:
        b = d[i]
        i += 1
        r |= (b & 0x7F) << s
        s += 7
        if not (b & 0x80):
            return r, i


def sleb(d: bytes, i: int) -> tuple[int, int]:
    r, s = 0, 0
    while True:
        b = d[i]
        i += 1
        r |= (b & 0x7F) << s
        s += 7
        if not (b & 0x80):
            if b & 0x40:
                r -= 1 << s
            return r, i


def parse_wasm(data: bytes) -> dict:
    assert data[:4] == b"\x00asm", "bad wasm magic"
    i = 8
    exports: dict[str, int] = {}
    func_types: list[int] = []
    types: list[tuple[list[int], list[int]]] = []
    bodies: list[dict] = []
    n_globals = 0
    n_imports = 0
    while i < len(data):
        sid = data[i]
        i += 1
        sz, i = uleb(data, i)
        end = i + sz
        p = i
        if sid == 1:
            n, p = uleb(data, p)
            for _ in range(n):
                assert data[p] == 0x60
                p += 1
                np, p = uleb(data, p)
                ps = list(data[p:p + np])
                p += np
                nr, p = uleb(data, p)
                rs = list(data[p:p + nr])
                p += nr
                types.append((ps, rs))
        elif sid == 2:
            n, p = uleb(data, p)
            n_imports = n
        elif sid == 3:
            n, p = uleb(data, p)
            for _ in range(n):
                ti, p = uleb(data, p)
                func_types.append(ti)
        elif sid == 6:
            n_globals, p = uleb(data, p)
        elif sid == 7:
            n, p = uleb(data, p)
            for _ in range(n):
                nl, p = uleb(data, p)
                name = data[p:p + nl].decode()
                p += nl
                kind = data[p]
                p += 1
                idx, p = uleb(data, p)
                if kind == 0:
                    exports[name] = idx
        elif sid == 10:
            n, p = uleb(data, p)
            for _ in range(n):
                blen, p = uleb(data, p)
                bend = p + blen
                nlg, p = uleb(data, p)
                nlocs = 0
                for _ in range(nlg):
                    c, p = uleb(data, p)
                    p += 1
                    nlocs += c
                ops: list[int] = []
                calls: list[int] = []
                simd_ops: list[int] = []
                mem_offsets: list[tuple[int, int]] = []
                while p < bend:
                    op = data[p]
                    p += 1
                    ops.append(op)
                    if op in (0x02, 0x03, 0x04):
                        _, p = sleb(data, p)
                    elif op == 0x10:
                        tgt, p = uleb(data, p)
                        calls.append(tgt)
                    elif op in (0x0C, 0x0D, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26):
                        _, p = uleb(data, p)
                    elif op == 0x0E:
                        cnt, p = uleb(data, p)
                        for _ in range(cnt + 1):
                            _, p = uleb(data, p)
                    elif op == 0x11:
                        _, p = uleb(data, p)
                        _, p = uleb(data, p)
                    elif 0x28 <= op <= 0x3E:
                        al, p = uleb(data, p)
                        if al & 0x40:
                            _, p = uleb(data, p)
                        off, p = uleb(data, p)
                        mem_offsets.append((op, off))
                    elif op in (0x3F, 0x40):
                        p += 1
                    elif op in (0x41, 0x42):
                        _, p = sleb(data, p)
                    elif op == 0x43:
                        p += 4
                    elif op == 0x44:
                        p += 8
                    elif op == 0xFC:
                        sub, p = uleb(data, p)
                        if sub in (8, 10, 12, 14):
                            _, p = uleb(data, p)
                            _, p = uleb(data, p)
                        elif sub in (9, 11, 13, 15, 16, 17):
                            _, p = uleb(data, p)
                    elif op == 0xFD:
                        sub, p = uleb(data, p)
                        simd_ops.append(sub)
                        if sub <= 11 or sub in (92, 93):
                            al, p = uleb(data, p)
                            if al & 0x40:
                                _, p = uleb(data, p)
                            _, p = uleb(data, p)
                        elif sub in (12, 13):
                            p += 16
                        elif 21 <= sub <= 34:
                            p += 1
                        elif 84 <= sub <= 91:
                            al, p = uleb(data, p)
                            if al & 0x40:
                                _, p = uleb(data, p)
                            _, p = uleb(data, p)
                            p += 1
                assert p == bend
                bodies.append({
                    "nlocs": nlocs,
                    "ops": ops,
                    "calls": calls,
                    "simd_ops": simd_ops,
                    "mem_offsets": mem_offsets,
                    "size": blen,
                })
        i = end
    return {
        "exports": exports,
        "types": types,
        "func_types": func_types,
        "bodies": bodies,
        "n_globals": n_globals,
        "n_imports": n_imports,
        "size": len(data),
    }


def compile_wasm(cc: Path, src: str, tmp: Path, name: str, flags: list[str]) -> Path:
    src_path = tmp / f"{name}.swt"
    out_path = tmp / f"{name}.wasm"
    src_path.write_text(src)
    cmd = [str(cc), "build", str(src_path), "--target", "wasm32", "--no-cache", "-o", str(out_path)] + flags
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise AssertionError(f"compile failed ({name}, {flags}):\n{r.stdout}\n{r.stderr}")
    return out_path


def run_node(js: str) -> str:
    r = subprocess.run([NODE, "--input-type=module", "-e", js], capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise AssertionError(f"node failed:\n{r.stdout}\n{r.stderr}")
    return r.stdout.strip()


INTRINSICS_AND_NARROW_SRC = """\
module perf_opt_test
use std.rt (
  load_u8, load_u32, load_u64, store_u8, store_u32, store_u64,
  ptr_from_int, to_usize, to_u32, to_u64, to_u8, to_i32,
  wrapping_add, wrapping_sub, wrapping_mul,
  unchecked_add, unchecked_sub, unchecked_mul,
  saturating_add, saturating_sub, saturating_mul,
  rotl, rotr, atomic_store_i64, atomic_load_i64, copy_bytes, mem_count_byte
)

const NEG_I8: I8 = -1i8
const MIN_I8: I8 = -128i8
const MIN_I16: I16 = -32768i16
const MIN_I32: I32 = -2147483648i32

export fn test_mem_const_off(base: U32) unsafe -> U64 {
  let p = ptr_from_int(to_usize(base))
  store_u8(p, 0usize, 0xabu8)
  store_u8(p, 7usize, to_u8(0x1cdusize))
  store_u32(p, 8usize, 0x12345678u32)
  store_u32(p, 12usize, to_u32(0x100000042usize))
  store_u64(p, 16usize, 0x1122334455667788u64)
  let b0 = to_u64(load_u8(p, 0usize))
  let b7 = to_u64(load_u8(p, 7usize))
  let w8 = to_u64(load_u32(p, 8usize))
  let w12 = to_u64(load_u32(p, 12usize))
  let q16 = load_u64(p, 16usize)
  wrapping_add(wrapping_add(wrapping_add(b0, b7 << 8u64), wrapping_add(w8, w12)), q16)
}

export fn test_mem_dyn_and_ops(base: U32, off: U32, dst_base: U32) unsafe -> U64 {
  let p = ptr_from_int(to_usize(base))
  let d = ptr_from_int(to_usize(dst_base))
  let o = to_usize(off)
  store_u8(p, o, 99u8)
  store_u32(p, o + 4usize, 0xdeadbeefu32)
  store_u64(p, o + 8usize, 0x0102030405060708u64)
  atomic_store_i64(ptr_from_int(to_usize(base) + o + 16usize), 777)
  copy_bytes(d, p, o + 24usize)
  let v0 = to_u64(load_u8(d, o))
  let v1 = to_u64(load_u32(d, o + 4usize))
  let v2 = load_u64(d, o + 8usize)
  let v3 = to_u64(atomic_load_i64(ptr_from_int(to_usize(dst_base) + o + 16usize)))
  let r1 = rotl(0x12345678u32, 8u32)
  let r2 = rotr(r1, 8u32)
  let s1 = saturating_add(250u8, 20u8)
  let s2 = saturating_sub(5u8, 20u8)
  let s3 = saturating_mul(20u8, 20u8)
  let w1 = wrapping_mul(to_u64(r2), 16u64)
  let u1 = unchecked_add(unchecked_sub(unchecked_mul(v0, 8u64), 2u64), to_u64(s1) + to_u64(s2) + to_u64(s3))
  wrapping_add(wrapping_add(v1, v2), wrapping_add(v3, wrapping_add(w1, u1)))
}

export fn test_narrow_signed(x8: I8, y16: I16, z32: I32) -> I32 {
  var acc: I32 = 0i32
  if x8 == NEG_I8 { acc += 1i32 }
  if x8 == MIN_I8 { acc += 2i32 }
  if x8 < 0i8 { acc += 4i32 }
  if x8 > -2i8 { acc += 8i32 }
  if wrapping_add(127i8, 1i8) == MIN_I8 { acc += 16i32 }
  if y16 == MIN_I16 { acc += 32i32 }
  if y16 < 0i16 { acc += 64i32 }
  if z32 == MIN_I32 { acc += 128i32 }
  if z32 < 0i32 { acc += 256i32 }
  if (x8 & -1i8) == x8 { acc += 512i32 }
  acc
}

fn bump_mem(base: USize, cell: USize, delta: U8) unsafe -> U8 {
  let p = ptr_from_int(base)
  let v = load_u8(p, cell) + delta
  store_u8(p, cell, v)
  v
}

export fn test_side_effect_order(base: U32) unsafe -> U32 {
  let b = to_usize(base)
  let p = ptr_from_int(b)
  store_u8(p, 0usize, 0u8)
  // Verify left-to-right operand evaluation on store_u8 (offset before value)
  store_u8(p, to_usize(bump_mem(b, 0usize, 1u8)), bump_mem(b, 0usize, 10u8))
  // p[1] must be 11 (offset=1 evaluated before value=11!)
  let a = load_u8(p, 1usize)
  // Narrow binary op left-to-right order:
  store_u8(p, 2usize, 2u8)
  let res = bump_mem(b, 2usize, 3u8) * bump_mem(b, 2usize, 1u8)
  // lhs=5, rhs=6 -> 30
  to_u32(a) * 100u32 + to_u32(res)
}

export fn count_byte_fn(ptr: U32, len: U32, b: U32) unsafe -> U32 {
  to_u32(mem_count_byte(ptr_from_int(to_usize(ptr)), to_usize(len), to_u8(b)))
}

// Exported function ALSO called internally -> tests non-direct-export wrapper path!
export fn dual_add(a: U32, b: U32) -> U32 {
  a + b
}

export fn call_dual(a: U32, b: U32) -> U32 {
  dual_add(a, b) + 1u32
}
"""

BITMASK_SRC = """\
module bitmask_test
use std.rt (to_u8)

@inline(always)
fn is_space(b: U8) -> Bool {
  b == 32u8 || b == 9u8 || b == 10u8 || b == 13u8
}

export fn check_u8_or(b: U32) -> U32 {
  let x = to_u8(b)
  if is_space(x) { 1u32 } else { 0u32 }
}

export fn check_u8_not(b: U32) -> U32 {
  let x = to_u8(b)
  if !is_space(x) { 1u32 } else { 0u32 }
}

export fn check_u8_and_ne(b: U32) -> U32 {
  let x = to_u8(b)
  if x != 32u8 && x != 9u8 && x != 10u8 && x != 13u8 { 1u32 } else { 0u32 }
}

export fn check_u8_val(b: U32) -> U32 {
  let x = to_u8(b)
  let ok = x == 0u8 || x == 1u8 || x == 31u8
  if ok { 1u32 } else { 0u32 }
}

export fn check_i8_neg(x: I8) -> U32 {
  if x == -10i8 || x == 0i8 || x == 10i8 || x == 20i8 { 1u32 } else { 0u32 }
}

export fn check_i8_min(x: I8) -> U32 {
  if x == -128i8 || x == -127i8 || x == -97i8 { 1u32 } else { 0u32 }
}

export fn check_i32_span31(x: I32) -> U32 {
  if x == -1000i32 || x == -985i32 || x == -969i32 { 1u32 } else { 0u32 }
}

export fn check_u64_span63(x: U64) -> U32 {
  if x == 1000u64 || x == 1031u64 || x == 1063u64 { 1u32 } else { 0u32 }
}

export fn check_u64_high(x: U64) -> U32 {
  if x == 18446744073709551600u64 || x == 18446744073709551610u64 || x == 18446744073709551615u64 { 1u32 } else { 0u32 }
}

export fn check_i64_extremes(x: I64) -> U32 {
  if x == -9223372036854775807i64 || x == -9223372036854775800i64 || x == -9223372036854775750i64 { 1u32 } else { 0u32 }
}
"""

LOOP_AND_VRF_SRC = """\
module loop_vrf_test
use std.rt (load_u8, store_u8, store_u32, ptr_from_int, to_usize, to_u32, to_u64, to_int)

export fn for_variants(n: U32) -> U64 {
  let total = to_usize(n)
  var sum = 0usize
  // Exclusive unit-step (inverted loop, no continue)
  for i in 0usize..total {
    sum += i
  }
  // Empty range
  for _i in 5usize..5usize { sum += 1000usize }
  for _i in 10usize..3usize { sum += 1000usize }
  // With continue
  for i in 0usize..total {
    if (i & 1usize) == 0usize { continue }
    sum += i
  }
  // With break
  for i in 0usize..total {
    if i == 5usize { break }
    sum += i
  }
  // Inclusive U8 full range 0..=255
  var u8_cnt = 0usize
  for _b in 0u8..=255u8 {
    u8_cnt += 1usize
  }
  // Inclusive I8 full range -128..=127
  var i8_sum: Int = 0
  for s in -128i8..=127i8 {
    i8_sum += to_int(s)
  }
  // Stepped range
  var step_sum = 0usize
  for i in 1usize..10usize by 3usize {
    step_sum += i
  }
  // Nested loops with inner continue (outer loop has no continue)
  var nest = 0usize
  for r in 0usize..4usize {
    for c in 0usize..4usize {
      if c == 2usize { continue }
      nest += r * 4usize + c
    }
  }
  to_u64(sum + u8_cnt + to_usize(i8_sum + 200) + step_sum + nest)
}

// Bounded accumulator + if-join VRF: zero overflow checks -> zero rt_panic!
export fn two_pass_filter(ptr: U32, len: U32, filter: U32, out: U32) unsafe -> U32 {
  let src = ptr_from_int(to_usize(ptr))
  let dst = ptr_from_int(to_usize(out))
  let total = to_usize(len)
  var n = 0usize
  if filter != 2u32 {
    for i in 0usize..total {
      if load_u8(src, i) == 48u8 {
        store_u32(dst, n * 4usize, to_u32(i))
        n += 1usize
      }
    }
  }
  if filter != 1u32 {
    for i in 0usize..total {
      if load_u8(src, i) == 49u8 {
        store_u32(dst, n * 4usize, to_u32(i))
        n += 1usize
      }
    }
  }
  to_u32(n)
}

export fn if_join_safe(len: U32) -> U32 {
  let total = to_usize(len)
  var n = 0usize
  var i = 0usize
  var gap = false
  while i < total && n <= 120usize {
    if (i & 3usize) == 0usize {
      gap = true
    } else {
      if gap {
        n += 1usize
        gap = false
      }
      n += 1usize
    }
    i += 1usize
  }
  to_u32(n)
}

export fn pow2_mul(x: U32) -> U64 {
  let v = to_usize(x)
  var a = v * 4usize + 8usize * v
  a *= 16usize
  to_u64(a)
}
"""

TRAP_PROGRAMS = {
    "i8_add_overflow": """export fn run(x: I8) -> I8 { x + 1i8 }""",
    "i8_sub_underflow": """export fn run(x: I8) -> I8 { x - 1i8 }""",
    "u8_add_overflow": """export fn run(x: U8) -> U8 { x + 1u8 }""",
    "u8_sub_underflow": """export fn run(x: U8) -> U8 { x - 1u8 }""",
    "u8_mul_overflow": """export fn run(x: U8) -> U8 { x * 2u8 }""",
    "i16_add_overflow": """export fn run(x: I16) -> I16 { x + 1i16 }""",
    "i32_add_overflow": """export fn run(x: I32) -> I32 { x + 1i32 }""",
    "i32_sub_underflow": """export fn run(x: I32) -> I32 { x - 1i32 }""",
    "u32_add_overflow": """export fn run(x: U32) -> U32 { x + 1u32 }""",
    "pow2_mul_overflow": """export fn run(x: U64) -> U64 { x * 4u64 }""",
    "for_accum_u8_overflow": """
export fn run(n: U32) -> U8 {
  var x: U8 = 100u8
  for i in 0u32..n {
    x += 1u8
  }
  x
}
""",
    "if_join_u8_overflow": """
export fn run(c: U32) -> U8 {
  var x: U8 = 0u8
  if c != 0u32 {
    x = 255u8
  }
  x += 1u8
  x
}
""",
}


def test_intrinsics_and_narrow(cc: Path, tmp: Path) -> None:
    rel = compile_wasm(cc, INTRINSICS_AND_NARROW_SRC, tmp, "intr_rel", ["--release"])
    noopt = compile_wasm(cc, INTRINSICS_AND_NARROW_SRC, tmp, "intr_noopt", ["--no-opt"])
    nosimd = compile_wasm(cc, INTRINSICS_AND_NARROW_SRC, tmp, "intr_nosimd", ["--release", "--no-simd"])

    # Structural assertions on --release build:
    info = parse_wasm(rel.read_bytes())
    assert info["n_globals"] == 0, f"expected 0 globals (zero-frame), got {info['n_globals']}"

    # test_mem_const_off must be zero-frame with constant folded memarg offsets 7, 8, 12, 16
    f_const = info["bodies"][info["exports"]["test_mem_const_off"] - info["n_imports"]]
    assert 0x23 not in f_const["ops"] and 0x24 not in f_const["ops"], "unexpected global ops in test_mem_const_off"
    folded_offs = {off for _, off in f_const["mem_offsets"]}
    for need_off in (0, 7, 8, 12, 16):
        assert need_off in folded_offs, f"expected folded offset {need_off} in {folded_offs}"

    # test_mem_dyn_and_ops must have 0 globals (zero shadow spills)
    f_dyn = info["bodies"][info["exports"]["test_mem_dyn_and_ops"] - info["n_imports"]]
    assert 0x23 not in f_dyn["ops"] and 0x24 not in f_dyn["ops"], "unexpected global ops in test_mem_dyn_and_ops"

    # test_narrow_signed must have 0 globals & 0 memory loads/stores
    f_ns = info["bodies"][info["exports"]["test_narrow_signed"] - info["n_imports"]]
    assert 0x23 not in f_ns["ops"] and 0x24 not in f_ns["ops"], "unexpected global ops in test_narrow_signed"
    assert len(f_ns["mem_offsets"]) == 0, f"unexpected memory spills in test_narrow_signed: {f_ns['mem_offsets']}"

    # count_byte_fn should use direct-export i32 signature (no wrapper func)
    cb_idx = info["exports"]["count_byte_fn"] - info["n_imports"]
    cb_ty = info["types"][info["func_types"][cb_idx]]
    assert cb_ty == ([0x7F, 0x7F, 0x7F], [0x7F]), f"expected direct-export i32 sig, got {cb_ty}"

    # SIMD128 rt_mem_count_byte uses i8x16.sub (113) & extadd_pairwise_u (125, 127)
    all_simd = [s for b in info["bodies"] for s in b["simd_ops"]]
    assert 113 in all_simd and 125 in all_simd and 127 in all_simd, f"expected 64B SIMD128 ops, got {set(all_simd)}"

    # --no-simd build must emit zero SIMD ops
    info_ns = parse_wasm(nosimd.read_bytes())
    assert all(len(b["simd_ops"]) == 0 for b in info_ns["bodies"]), "unexpected SIMD ops under --no-simd"

    # Behavioral parity across --release, --no-opt, and --no-simd in Node/V8
    js = f"""
import fs from "node:fs";
const paths = {json.dumps([str(rel), str(noopt), str(nosimd)])};
const outs = [];
for (const p of paths) {{
  const inst = new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(p)), {{}});
  const e = inst.exports;
  const mem = new Uint8Array(e.memory.buffer);
  const base = 65536, dst = 131072;

  const rConst = e.test_mem_const_off(base);
  const wantConst = (0xabn + (0xcdn << 8n) + 0x12345678n + 0x42n + 0x1122334455667788n) & ((1n << 64n) - 1n);
  if (BigInt.asUintN(64, rConst) !== wantConst) throw new Error(`const_off: got ${{rConst}} want ${{wantConst}}`);

  const rDyn = e.test_mem_dyn_and_ops(base + 1024, 3, dst);
  const wantDyn = (0xdeadbeefn + 0x0102030405060708n + 777n + (0x12345678n * 16n) + (99n * 8n - 2n + 255n + 0n + 255n)) & ((1n << 64n) - 1n);
  if (BigInt.asUintN(64, rDyn) !== wantDyn) throw new Error(`dyn_ops: got ${{BigInt.asUintN(64, rDyn)}} want ${{wantDyn}}`);

  // Narrow signed checks:
  // x8=-1 (NEG_I8 +1, <0 +4, >-2 +8, wrap +16, mask +512)
  // y16=-32768 (MIN_I16 +32, <0 +64)
  // z32=-2147483648 (MIN_I32 +128, <0 +256)
  const ns1 = e.test_narrow_signed(-1n, -32768n, -2147483648);
  const wantNs1 = 1 + 4 + 8 + 16 + 32 + 64 + 128 + 256 + 512;
  if (ns1 !== wantNs1) throw new Error(`ns1: got ${{ns1}} want ${{wantNs1}}`);
  const ns2 = e.test_narrow_signed(-128n, 5n, 7);
  const wantNs2 = 2 + 4 + 16 + 512;
  if (ns2 !== wantNs2) throw new Error(`ns2: got ${{ns2}} want ${{wantNs2}}`);
  const ns3 = e.test_narrow_signed(127n, 32767n, 2147483647);
  const wantNs3 = 8 + 16 + 512;
  if (ns3 !== wantNs3) throw new Error(`ns3: got ${{ns3}} want ${{wantNs3}}`);

  const se = e.test_side_effect_order(base + 2048);
  if (se !== 1130) throw new Error(`side_effect: got ${{se}} want 1130`);

  if (e.dual_add(17, 25) !== 42) throw new Error("dual_add");
  if (e.call_dual(17, 25) !== 43) throw new Error("call_dual");

  // 64B SIMD128 mem_count_byte torture across all boundary lengths
  const bufOff = 262144;
  if (mem.length < bufOff + 110000) e.memory.grow(4);
  const m = new Uint8Array(e.memory.buffer);
  const lens = [0, 1, 2, 15, 16, 17, 31, 32, 47, 48, 63, 64, 65, 127, 128, 129,
                3839, 3840, 3841, 4031, 4032, 4033, 7680, 8064, 8065, 10000, 100000];
  for (const n of lens) {{
    // All matching (tests u8 lane accumulation up to 252 and unsigned pairwise extension!)
    m.fill(0x30, bufOff, bufOff + n);
    let got = e.count_byte_fn(bufOff, n, 0x30) >>> 0;
    if (got !== n) throw new Error(`all-match n=${{n}}: got ${{got}}`);
    // None matching
    got = e.count_byte_fn(bufOff, n, 0x31) >>> 0;
    if (got !== 0) throw new Error(`no-match n=${{n}}: got ${{got}}`);
    // Edge byte values 0x00, 0x7f, 0x80, 0xff
    if (n <= 8192) {{
      for (const bv of [0x00, 0x7f, 0x80, 0xff]) {{
        m.fill(bv ^ 0x55, bufOff, bufOff + n);
        let expect = 0;
        for (let k = 0; k < n; k += 7) {{ m[bufOff + k] = bv; expect++; }}
        if (n > 0) {{ m[bufOff + n - 1] = bv; if ((n - 1) % 7 !== 0) expect++; }}
        got = e.count_byte_fn(bufOff, n, bv) >>> 0;
        if (got !== expect) throw new Error(`sparse bv=${{bv}} n=${{n}}: got ${{got}} want ${{expect}}`);
      }}
    }}
  }}
  outs.push("ok");
}}
console.log(outs.join(","));
"""
    assert run_node(js) == "ok,ok,ok"
    print("[PASS] 1. Intrinsics zero-spill, narrow signed/const/ordering, 64B SIMD128 mem_count_byte (--release/--no-opt/--no-simd)")


def test_bitmask(cc: Path, tmp: Path) -> None:
    rel = compile_wasm(cc, BITMASK_SRC, tmp, "bm_rel", ["--release"])
    noopt = compile_wasm(cc, BITMASK_SRC, tmp, "bm_noopt", ["--no-opt"])

    info = parse_wasm(rel.read_bytes())
    assert info["n_globals"] == 0, f"expected 0 globals in bitmask module, got {info['n_globals']}"
    # check_u8_or should use 32-bit bitmask i32.shr_u (0x76) + i32.and (0x71) and branchless select (0x1b), ZERO `if` (0x04)
    f_or = info["bodies"][info["exports"]["check_u8_or"] - info["n_imports"]]
    assert 0x76 in f_or["ops"] and 0x71 in f_or["ops"], f"expected 32-bit bitmask ops in check_u8_or: {f_or['ops']}"
    assert 0x1B in f_or["ops"], f"expected branchless select (0x1b) in check_u8_or: {f_or['ops']}"
    assert f_or["ops"].count(0x04) == 0, f"expected 0 `if` branches in check_u8_or, got {f_or['ops'].count(0x04)}"
    # check_u64_span63 should use i64.shr_u (0x88)
    f_u64 = info["bodies"][info["exports"]["check_u64_span63"] - info["n_imports"]]
    assert 0x88 in f_u64["ops"], f"expected 64-bit bitmask shr_u in check_u64_span63"

    js = f"""
import fs from "node:fs";
for (const p of {json.dumps([str(rel), str(noopt)])}) {{
  const e = new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(p)), {{}}).exports;
  const spaces = new Set([9, 10, 13, 32]);
  for (let b = 0; b < 256; b++) {{
    const want = spaces.has(b) ? 1 : 0;
    if (e.check_u8_or(b) !== want) throw new Error(`u8_or(${{b}})`);
    if (e.check_u8_not(b) !== (1 - want)) throw new Error(`u8_not(${{b}})`);
    if (e.check_u8_and_ne(b) !== (1 - want)) throw new Error(`u8_and_ne(${{b}})`);
    const wantVal = (b === 0 || b === 1 || b === 31) ? 1 : 0;
    if (e.check_u8_val(b) !== wantVal) throw new Error(`u8_val(${{b}})`);
  }}
  const sNeg = new Set([-10, 0, 10, 20]);
  const sMin = new Set([-128, -127, -97]);
  for (let x = -128; x <= 127; x++) {{
    if (e.check_i8_neg(BigInt(x)) !== (sNeg.has(x) ? 1 : 0)) throw new Error(`i8_neg(${{x}})`);
    if (e.check_i8_min(BigInt(x)) !== (sMin.has(x) ? 1 : 0)) throw new Error(`i8_min(${{x}})`);
  }}
  const s32 = new Set([-1000, -985, -969]);
  for (const x of [-2147483648, -1032, -1001, -1000, -999, -985, -969, -968, -937, 0, 2147483647]) {{
    if (e.check_i32_span31(x) !== (s32.has(x) ? 1 : 0)) throw new Error(`i32(${{x}})`);
  }}
  const s64 = new Set([1000n, 1031n, 1063n]);
  for (const x of [0n, 936n, 999n, 1000n, 1001n, 1031n, 1063n, 1064n, 1127n, (1n << 64n) - 1n]) {{
    if (e.check_u64_span63(x) !== (s64.has(x) ? 1 : 0)) throw new Error(`u64(${{x}})`);
  }}
  const sHigh = new Set([18446744073709551600n, 18446744073709551610n, 18446744073709551615n]);
  for (const x of [0n, 1n, 18446744073709551599n, 18446744073709551600n, 18446744073709551610n, 18446744073709551615n]) {{
    if (e.check_u64_high(x) !== (sHigh.has(x) ? 1 : 0)) throw new Error(`u64_high(${{x}})`);
  }}
  const sExt = new Set([-9223372036854775807n, -9223372036854775800n, -9223372036854775750n]);
  for (const x of [-9223372036854775808n, -9223372036854775807n, -9223372036854775800n, -9223372036854775750n, -9223372036854775749n, 0n, 9223372036854775807n]) {{
    if (e.check_i64_extremes(x) !== (sExt.has(x) ? 1 : 0)) throw new Error(`i64_ext(${{x}})`);
  }}
}}
console.log("ok");
"""
    assert run_node(js) == "ok"
    print("[PASS] 2. Bitmask equality disjunctions & conjunctions (32-bit + 64-bit, signed + unsigned, inverted, exhaustive)")


def test_loops_vrf_and_traps(cc: Path, tmp: Path) -> None:
    rel = compile_wasm(cc, LOOP_AND_VRF_SRC, tmp, "loop_rel", ["--release"])
    noopt = compile_wasm(cc, LOOP_AND_VRF_SRC, tmp, "loop_noopt", ["--no-opt"])

    info = parse_wasm(rel.read_bytes())
    assert info["n_globals"] == 0, f"expected 0 globals in loop_vrf module, got {info['n_globals']}"
    # two_pass_filter, if_join_safe, pow2_mul must have ZERO calls (all overflow checks proven away!)
    for fname in ("two_pass_filter", "if_join_safe", "pow2_mul"):
        fb = info["bodies"][info["exports"][fname] - info["n_imports"]]
        assert 0x10 not in fb["ops"], f"unexpected call (overflow check) in {fname}"
    # pow2_mul must use shl (0x86) and no i64.mul (0x7e)
    f_pm = info["bodies"][info["exports"]["pow2_mul"] - info["n_imports"]]
    assert 0x86 in f_pm["ops"] and 0x7E not in f_pm["ops"], f"expected shl strength reduction in pow2_mul"

    js = f"""
import fs from "node:fs";
const out = [];
for (const p of {json.dumps([str(rel), str(noopt)])}) {{
  const e = new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(p)), {{}}).exports;
  const r0 = e.for_variants(0);
  const r10 = e.for_variants(10);
  const m = new Uint8Array(e.memory.buffer);
  const inp = 65536, outp = 131072;
  const flags = [48, 49, 48, 48, 49, 50, 49, 48];
  m.set(flags, inp);
  const nAll = e.two_pass_filter(inp, flags.length, 0, outp);
  const idxs = Array.from(new Uint32Array(e.memory.buffer, outp, nAll));
  const wantIdxs = [0, 2, 3, 7, 1, 4, 6];
  if (JSON.stringify(idxs) !== JSON.stringify(wantIdxs)) throw new Error(`filter0: ${{idxs}}`);
  const nOpen = e.two_pass_filter(inp, flags.length, 1, outp);
  if (nOpen !== 4) throw new Error(`filter1: ${{nOpen}}`);
  const nDone = e.two_pass_filter(inp, flags.length, 2, outp);
  if (nDone !== 3) throw new Error(`filter2: ${{nDone}}`);
  const j1 = e.if_join_safe(500);
  const pm = e.pow2_mul(12345);
  if (pm !== 12345n * 12n * 16n) throw new Error(`pow2_mul: ${{pm}}`);
  out.push([r0.toString(), r10.toString(), j1, pm.toString()]);
}}
if (JSON.stringify(out[0]) !== JSON.stringify(out[1])) {{
  throw new Error(`release vs no-opt mismatch: ${{JSON.stringify(out)}}`);
}}
// Check exact value of for_variants(10):
// sum(0..10)=45 + odd(0..10)=25 + sum(0..5)=10 = 80
// u8_cnt = 256, i8_sum = -128 -> -128+200 = 72, step_sum(1,4,7)=12
// nest: r=0..3, c in {{0,1,3}}: 3*(0+4+8+12) + 4*(0+1+3) = 72 + 16 = 88
// total = 80 + 256 + 72 + 12 + 88 = 508
if (out[0][1] !== "508") throw new Error(`for_variants(10): got ${{out[0][1]}} want 508`);
console.log("ok");
"""
    assert run_node(js) == "ok"

    # Negative overflow trap verification (must trap under BOTH --release and --no-opt!)
    trap_cases = [
        ("i8_add_overflow", "127n"),
        ("i8_sub_underflow", "-128n"),
        ("u8_add_overflow", "255n"),
        ("u8_sub_underflow", "0n"),
        ("u8_mul_overflow", "200n"),
        ("i16_add_overflow", "32767n"),
        ("i32_add_overflow", "2147483647"),
        ("i32_sub_underflow", "-2147483648"),
        ("u32_add_overflow", "4294967295"),
        ("pow2_mul_overflow", "4611686018427387904n"),
        ("for_accum_u8_overflow", "200"),
        ("if_join_u8_overflow", "1"),
    ]
    for name, arg_js in trap_cases:
        src = TRAP_PROGRAMS[name]
        for mode in ("--release", "--no-opt"):
            wp = compile_wasm(cc, src, tmp, f"trap_{name}_{mode[2:]}", [mode])
            js_trap = f"""
import fs from "node:fs";
const e = new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync({json.dumps(str(wp))})), {{}}).exports;
let trapped = false;
try {{ e.run({arg_js}); }} catch (err) {{ trapped = true; }}
if (!trapped) throw new Error("expected trap for {name} {mode}");
console.log("trapped");
"""
            assert run_node(js_trap) == "trapped"
    print(f"[PASS] 3. For-loop inversion, VRF if-join & bounded accumulators, pow2 mul, and {len(trap_cases)}/12 overflow traps (--release & --no-opt)")


def test_constant_products(cc: Path, tmp: Path) -> None:
    # For x * 3 the first negative overflow wraps to Int.max if the
    # comparison rounds the magnitude of the lower bound up.
    src = ["""module products
@inline(never) fn operand(x: Int) -> Int { x }
@inline(never) fn count(inout calls: Int, x: Int) -> Int { calls += 1; x }
export fn once(x: Int) -> Int {
  var calls = 0
  let a = count(inout calls, x) * 0
  assert calls == 1
  let b = count(inout calls, x) * 1
  assert calls == 2
  let c = count(inout calls, x) * (-1)
  assert calls == 3
  let d = count(inout calls, x) * 4
  assert calls == 4
  let e = count(inout calls, x) * 3
  assert calls == 5
  a + b + c + d + e
}
export fn zero(x: Int) -> Int { operand(x + 1) * 0 }
"""]
    cases = {"once": [["7", "49"], ["-5", "-35"]],
             "zero": [["-1", "0"], [str((1 << 63) - 1), None]]}
    for i, k in enumerate((2, 3, 5, 10, 1 << 32, (1 << 62) + 1, (1 << 63) - 1)):
        lo, hi = -((1 << 63) // k), ((1 << 63) - 1) // k
        inputs = sorted({lo - 1, lo, lo + 1, 0, hi - 1, hi, hi + 1})
        for form, expr in (("local", f"x * {k}"), ("staged", f"operand(x) * {k}"),
                           ("assign", f"x *= {k}; x"), ("left", f"{k} * x")):
            name = f"{form}_{i}"
            src.append(f"export fn {name}(x: Int) -> Int {{ {expr} }}")
            cases[name] = [[str(x), str(x * k) if -(1 << 63) <= x * k < (1 << 63) else None]
                           for x in inputs]
    for mode in ("--release", "--no-opt"):
        wasm = compile_wasm(cc, "\n".join(src) + "\n", tmp, "products_" + mode[2:], [mode])
        js = f"""
import fs from "node:fs";
const mod = new WebAssembly.Module(fs.readFileSync({json.dumps(str(wasm))}));
for (const [name, rows] of Object.entries({json.dumps(cases)})) {{
  for (const [x, expected] of rows) {{
    const e = new WebAssembly.Instance(mod, {{}}).exports;
    let actual;
    try {{ actual = e[name](BigInt(x)).toString(); }}
    catch (err) {{
      if (!(err instanceof WebAssembly.RuntimeError) || !err.message.includes("unreachable")) throw err;
      actual = null;
    }}
    if (actual !== expected) throw new Error(`{mode} ${{name}}(${{x}}): ${{actual}} vs ${{expected}}`);
  }}
}}
console.log("ok");
"""
        assert run_node(js) == "ok"
    print(f"[PASS] {sum(map(len, cases.values()))} constant product boundaries (--release & --no-opt)")


def test_conditional_writes(cc: Path, tmp: Path) -> None:
    # The stored value from one arm cannot be used while emitting its sibling.
    # Force both scalar and aggregate results, with and without an if-let spine.
    programs = []
    # Reachability omits every callee after a constant-true arm, even in
    # --no-opt. Test scalar and aggregate chains with a live prefix.
    programs += [
        ("dead_scalar", "let x=if true {7} else if flag {dead()} else {2}; x", 7, 7),
        ("dead_tail", "let x=if flag {5} else if true {7} else {dead()}; x", 5, 7),
        ("dead_cond", "let x=if flag {5} else if true {7} else if dead()==0 {3} else {4}; x", 5, 7),
        ("dead_pair", "let x=if flag {(5,1)} else if true {(7,2)} else {(dead(),3)}; x.0", 5, 7),
        ("dead_pat", "let x=if let .some(j)=empty() {j} else if true {7} else {dead()}; x", 7, 7),
    ]
    pat = "if let .some(j) = (if flag { Option.some(5) } else { empty() })"
    for name, head, tail, a, b, result in [
        ("pattern", pat, "", "11", "22", "k"),
        ("pattern_chain", pat, "else if x>0", "11", "22", "k"),
        ("aggregate", "if flag", "else if x>0", "(11,12)", "(22,21)", "k.0"),
        ("both", pat, "else if x>0", "(11,12)", "(22,21)", "k.0"),
    ]:
        fallback = f"{tail} {{CHECK; {b}}} else {{{a}}}" if tail else f"else {{CHECK; {b}}}"
        expr = f"let k={head} {{x=1; {a}}} {fallback}"
        programs.append((name, "var x=3; " + expr.replace("CHECK", "if x>2 {return 31}") +
                         f"; {result}+x", 12, 31))
        programs.append((name + "_trap", "var x=Int.max; " + expr.replace("CHECK", "x++") +
                         f"; {result}", 11, None))

    # Writes during conditional evaluation and inline arguments outlive
    # temporary facts used to emit the expression, including on fallthrough.
    for name, statement in [
        ("pattern_join", f"{pat} {{x=V}}"),
        ("arg", "let _=identity(if flag {x=V; 0} else {1})"),
        ("and_left", "if (if flag {x=V; false} else {false}) && flag {return -1}"),
        ("and_right", "if flag && (if flag {x=V; true} else {false}) {USE} else {USE}"),
        ("or_right", "if !flag || (if flag {x=V; true} else {false}) {USE} else {USE}"),
        ("and_guard", "if x<3 && (if flag {x=V; true} else {false}) {USE} else {}"),
        ("or_guard", "if x>=3 || (if flag {x=V; true} else {false}) {USE}"),
        ("survive", "if x<3 && (if flag {x=V; true} else {false}) {} else {return 1}"),
    ]:
        use = "if x>2 {return 31}"
        programs.append((name, "var x=1; " + statement.replace("V", "9").replace("USE", use) +
                         f"; {use}; 1", 31, 1))
        programs.append((name + "_trap", "var x=1; " + statement.replace("V", "Int.max").replace(
            "USE", "return x+1") + "; x+1", None, 1 if name == "survive" else 2))

    # The left operand (or condition) runs before the right operand (or
    # selected arm). A proof about x on entry need not hold at that read.
    for name, expr in [
        ("operand", "((if flag {x=V; 1} else {1}) & 1) + (x+0)"),
        ("selected", "if (if flag {x=V; true} else {false}) {x} else {1}"),
        ("selected_arg", "if identity(if flag {x=V; 0} else {1})==0 {x} else {1}"),
    ]:
        body = "var x=1; let y=" + expr
        programs.append((name, body.replace("V", "9") + "; if y>3 {return 31} 1", 31, 1))
        programs.append((name + "_trap", body.replace("V", "Int.max") + "; y+1",
                         None, 3 if name == "operand" else 2))
        programs.append((name + "_index", "let a=[3,4,5]; " + body.replace("V", "6") +
                         "; a[y]", None, 5 if name == "operand" else 4))
    programs += [
        ("rhs_zero", "var x=0; if (if flag {x=1; 1} else {1})==x {return 31} 1", 31, 1),
        ("rhs_narrow", "var x=1u8; let y=((if flag {x=255u8; 1u8} else {1u8}) & 1u8)+x; to_int(y)", None, 2),
        ("rhs_mul", "var x=1; ((if flag {x=Int.max; 2} else {2}) & 3)*x", None, 2),
        ("rhs_shl", "var x=1; (if flag {x=64; 1} else {1}) << x", None, 2),
        ("rhs_shr", "var x=1; (if flag {x=64; 2} else {2}) >> x", None, 1),
        ("rhs_div", "var x=1; (if flag {x=0; 2} else {2}) / x", None, 2),
        ("rhs_rem", "var x=1; (if flag {x=0; 2} else {2}) % (x+0)", None, 0),
        ("saved_left", "var x=9; x+((if flag {x=0; 1} else {1}) & 1)", 10, 10),
    ]

    # A later write can narrow x without narrowing the saved index or
    # scrutinee. Exercise both the direct and stack-slot match paths.
    for label, default in (("wild", "_"), ("bind", "other")):
        body = ("var x=if flag {4294967296} else {1}; "
                "match x+((if flag {x=0; 0} else {x=0; 0})&1) "
                "{0 {17} 1 {1} 2 {2} 3 {3} 4 {4} 5 {5} 6 {6} 7 {7} 8 {8} " + default + " {31}}")
        programs.append(("saved_match_" + label, body, 31, 1))
    before = "var a=[[4,5,6]; 2]; var x=if flag {4usize} else {1usize}; "
    place = "a[identity(0)][x+((if flag {x=0usize; 0usize} else {x=0usize; 0usize})&1usize)]"
    programs.append(("saved_read", before + place, None, 5))
    programs.append(("saved_write", before + place + "=7; a[0][1]", None, 7))

    # A compound update reads the current destination after the RHS. A
    # binary expression or the first step of a chain takes its left value
    # before evaluating the next operand.
    for name, op, updated, yes, no in [
        ("add", "+=", 13, 15, 7), ("sub", "-=", 13, 11, 3), ("mul", "*=", 13, 26, 10),
        ("div", "/=", 13, 6, 2), ("rem", "%=", 14, 0, 1), ("min", "min=", 1, 1, 2),
        ("max", "max=", 13, 13, 5),
    ]:
        body = f"var x=5; x {op} identity(if flag {{x={updated}; 2}} else {{2}}); x"
        programs.append(("update_" + name, body, yes, no))
    programs += [
        ("nested_update", "var x=1; x+=if flag {x+=(if flag {x=9; 1} else {1})&1; 2} else {1}; x", 12, 2),
        ("update_chain", "var x=5; x+=if flag {x=13; 2} else {2} *=2; x", 14, 14),
        ("update_safe", "var x=Int.max; x+=if flag {x=0; 1} else {1}; x", 1, None),
        ("update_trap", "var x=1; x+=(if flag {x=Int.max; 1} else {1})&1; x", None, 2),
        ("update_post", "var x=1; x+=(if flag {x=Int.max-1; 1} else {1})&1; x+1", None, 3),
        ("update_u8", "var x=2u8; x*=(if flag {x=255u8; 2u8} else {2u8})&2u8; to_int(x)", None, 4),
        ("update_i8", "var x=2i8; x-=(if flag {x=-128i8; 1i8} else {1i8})&1i8; to_int(x)", None, 1),
        ("update_rem_trap", "var x=5; x%=if flag {x=Int.min; -1} else {2}; x", None, 1),
    ]
    for ty in ("F32", "F64"):
        body = f"var x: {ty}=5.0; x/=if flag {{x=13.0; 2.0}} else {{2.0}}; if x==6.5 {{31}} else {{1}}"
        programs.append(("update_" + ty, body, 31, 1))

    # Cross the 512-entry range table boundary in just the first branch.
    for count in (510, 511, 512):
        writes = "; ".join(f"t={1 + i % 2}" for i in range(count))
        body = f"if flag {{var t=1; {writes}; x=1}} else "
        programs.append((f"many_{count}", "var x=3; " + body + "{if x>2 {return 31}} x", 1, 31))
        programs.append((f"many_trap_{count}", "var x=Int.max; " + body + "{x++} x", 1, None))

    src = ["module conditional_writes", "use std.rt (to_int)", "fn empty() -> Option[Int] { Option.none }",
           "@inline(never)", 'fn dead() -> Int { panic("unused") }',
           "@inline(always)", "fn identity(v: Int) -> Int { v }"]
    for name, body, _, _ in programs:
        src += ["@inline(never)", f"fn probe_{name}(flag: Bool) -> Int {{ {body} }}",
                f"export fn {name}(p: U32) -> Int {{ probe_{name}(p!=0u32) }}"]
    expected = {name: [no, yes] for name, _, yes, no in programs}
    for mode in ("--release", "--no-opt"):
        wasm = compile_wasm(cc, "\n".join(src) + "\n", tmp, f"writes_{mode[2:]}", [mode])
        js = f"""
import fs from "node:fs";
const module = new WebAssembly.Module(fs.readFileSync({json.dumps(str(wasm))}));
for (const [name, answers] of Object.entries({json.dumps(expected)})) {{
  for (const [flag, want] of answers.entries()) {{
    const e = new WebAssembly.Instance(module, {{}}).exports;
    let got;
    try {{ got = Number(e[name](flag)); }}
    catch (err) {{
      if (!(err instanceof WebAssembly.RuntimeError) || !err.message.includes("unreachable")) throw err;
      got = null;
    }}
    if (got !== want) throw new Error(`{mode} ${{name}}(${{flag}}): ${{got}} vs ${{want}}`);
  }}
}}
console.log("ok");
"""
        assert run_node(js) == "ok"
    print(f"[PASS] {len(programs)} conditional writes, both branches (--release & --no-opt)")


WAVE2_SRC = """\
module wave2_test
use std.rt (
  load_u8, store_u8, ptr_from_int, to_usize, to_u32, to_u8, mem_count_byte
)

@inline(always)
fn is_ws(b: U8) -> Bool {
  b == 32u8 || b == 9u8 || b == 10u8 || b == 13u8
}

// 1. Direct i32 params + (i32,i32,i32)->i32 mem_count_byte + dead-extend strip + tail return
export fn count_zero(ptr: U32, len: U32) unsafe -> U32 {
  to_u32(mem_count_byte(ptr_from_int(to_usize(ptr)), to_usize(len), 0u8))
}

// 2. Signed i32 param comparison (direct i32.lt_s, zero i64.extend_i32_s)
export fn cmp_i32_signed(a: I32, b: I32) -> U32 {
  if a < b { 1u32 } else { 0u32 }
}

// 3. Mutated U32 param must NOT be aliased to immutable i32 param local
export fn mut_param_loop(n: U32) -> U32 {
  var acc = 0u32
  while n > 0u32 {
    acc += n
    n -= 1u32
  }
  acc
}

// 4. Narrowing let must NOT alias wider source
export fn narrow_no_alias(x: U32) -> U32 {
  let lo = to_u8(x)
  to_u32(lo)
}

// 5. Branchless void if { x = val } and if/else { x = v1 } else { x = v2 }
export fn void_select(a: U32, b: U32) -> U32 {
  var r = 10u32
  if a > 0u32 { r = 20u32 }
  var s = 0u32
  if b == 1u32 { s = 7u32 } else { s = 3u32 }
  r + s
}

// 6. Branchless conditional-prefix store_u8 fusion + inverted while + guarded bitmask
export fn cond_prefix_fuse(ptr: U32, len: U32, out: U32) unsafe -> U32 {
  let src = ptr_from_int(to_usize(ptr))
  let dst = ptr_from_int(to_usize(out))
  let total = to_usize(len)
  var n = 0usize
  var gap = false
  var i = 0usize
  while i < total && n <= 64usize {
    let b = load_u8(src, i)
    if is_ws(b) {
      if n > 0usize { gap = true }
    } else {
      if gap {
        store_u8(dst, n, 32u8)
        n += 1usize
        gap = false
      }
      store_u8(dst, n, b)
      n += 1usize
    }
    i += 1usize
  }
  to_u32(n)
}

// 7. Negative aliasing case: val loads from dst[n], MUST NOT fuse prefix store!
export fn cond_prefix_no_fuse_alias(dst_p: U32, flag_in: U32) unsafe -> U32 {
  let dst = ptr_from_int(to_usize(dst_p))
  var n = 0usize
  var gap = flag_in != 0u32
  if gap {
    store_u8(dst, n, 32u8)
    n += 1usize
    gap = false
  }
  store_u8(dst, n, load_u8(dst, n))
  to_u32(load_u8(dst, 0usize)) * 256u32 + to_u32(load_u8(dst, 1usize))
}

// 8. While loop with continue must NOT skip re-testing condition
export fn while_with_continue(limit: U32) -> U32 {
  var i = 0u32
  var sum = 0u32
  while i < limit {
    i += 1u32
    if (i & 1u32) == 0u32 { continue }
    sum += i
  }
  sum
}

// 9. Short-circuit while with memory load & n-1 subtraction must not trap when n == 0
export fn while_short_circuit_safe(ptr: U32, n_in: U32) unsafe -> U32 {
  let dst = ptr_from_int(to_usize(ptr))
  var n = to_usize(n_in)
  while n > 0usize && load_u8(dst, n - 1usize) == 32u8 {
    n -= 1usize
  }
  to_u32(n)
}

// 10. Zero-init inside a loop or after an earlier set must NOT be elided
export fn zero_init_soundness(rounds: U32, flag: U32) -> U32 {
  var total = 0u32
  var r = 0u32
  var acc = 0u32
  while r < rounds {
    acc = 0u32
    acc += r + 1u32
    total += acc
    r += 1u32
  }
  var x = 0u32
  if flag == 1u32 { x = 99u32 }
  if flag == 2u32 { x = 0u32 }
  var y = 0u32
  if flag == 1u32 { y = 5u32 }
  y = 0u32
  total + x + y
}

// 11. VRF soundness across loop { ... break }, match arms, and sequential if-chains
export fn vrf_control_soundness(a: U32) -> U32 {
  var k = 0u32
  let lv = loop {
    k += 1u32
    if k == 4u32 { break k * 10u32 }
  }
  var m = 0u32
  if a == 0u32 {
    m = 1u32
  } else if a == 1u32 {
    m = 2u32
  }
  if a == 0u32 {
    m += 10u32
  }
  lv + m
}
"""


def test_wave2_i32_fusion_and_compaction(cc: Path, tmp: Path) -> None:
    rel = compile_wasm(cc, WAVE2_SRC, tmp, "w2_rel", ["--release"])
    noopt = compile_wasm(cc, WAVE2_SRC, tmp, "w2_noopt", ["--no-opt"])

    info = parse_wasm(rel.read_bytes())
    for zname in ("count_zero", "cmp_i32_signed", "void_select", "cond_prefix_fuse"):
        zfb = info["bodies"][info["exports"][zname] - info["n_imports"]]
        assert 0x23 not in zfb["ops"] and 0x24 not in zfb["ops"], f"expected zero-frame (no globals) in {zname}"

    # count_zero: 0 locals, 0 i64.extend_i32_u (0xad), 0 return (0x0f), 0 unreachable (0x00)
    f_cz = info["bodies"][info["exports"]["count_zero"] - info["n_imports"]]
    assert f_cz["nlocs"] == 0, f"expected 0 locals in count_zero, got {f_cz['nlocs']}"
    assert 0xAD not in f_cz["ops"], f"dead i64.extend_i32_u not stripped in count_zero: {f_cz['ops']}"
    assert 0x0F not in f_cz["ops"] and 0x00 not in f_cz["ops"], f"expected tail fallthrough in count_zero: {f_cz['ops']}"
    # Callee rt_mem_count_byte must have (i32, i32, i32) -> i32 signature
    assert len(f_cz["calls"]) == 1
    mcb_idx = f_cz["calls"][0] - info["n_imports"]
    mcb_ty = info["types"][info["func_types"][mcb_idx]]
    assert mcb_ty == ([0x7F, 0x7F, 0x7F], [0x7F]), f"expected (i32,i32,i32)->i32 for rt_mem_count_byte, got {mcb_ty}"

    # cmp_i32_signed: uses i32.lt_s (0x48), zero i64.extend_i32_s (0xac)
    f_cs = info["bodies"][info["exports"]["cmp_i32_signed"] - info["n_imports"]]
    assert 0x48 in f_cs["ops"], f"expected i32.lt_s in cmp_i32_signed: {f_cs['ops']}"
    assert 0xAC not in f_cs["ops"], f"dead i64.extend_i32_s not stripped in cmp_i32_signed: {f_cs['ops']}"

    # void_select: uses OP_SELECT (0x1b) and zero OP_IF (0x04)
    f_vs = info["bodies"][info["exports"]["void_select"] - info["n_imports"]]
    assert f_vs["ops"].count(0x1B) >= 2 and f_vs["ops"].count(0x04) == 0, f"expected 2 selects and 0 ifs in void_select: {f_vs['ops']}"

    # cond_prefix_fuse: uses OP_SELECT (0x1b), OP_LOCAL_TEE (0x22), zero OP_BR (0x0c) inside inverted while,
    # zero OP_RETURN (0x0f), zero OP_UNREACHABLE (0x00)
    f_cf = info["bodies"][info["exports"]["cond_prefix_fuse"] - info["n_imports"]]
    assert 0x1B in f_cf["ops"], f"expected branchless select in cond_prefix_fuse"
    assert 0x22 in f_cf["ops"], f"expected local.tee compaction in cond_prefix_fuse"
    assert 0x0C not in f_cf["ops"], f"expected inverted while with no unconditional br in cond_prefix_fuse"
    assert 0x0F not in f_cf["ops"] and 0x00 not in f_cf["ops"], f"expected tail fallthrough in cond_prefix_fuse"

    js = f"""
import fs from "node:fs";
for (const p of {json.dumps([str(rel), str(noopt)])}) {{
  const e = new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(p)), {{}}).exports;
  const m = new Uint8Array(e.memory.buffer);

  // count_zero
  const zoff = 65536;
  for (let i = 0; i < 200; i++) m[zoff + i] = (i % 5 === 0) ? 0 : 7;
  if (e.count_zero(zoff, 200) !== 40) throw new Error("count_zero 200");
  if (e.count_zero(zoff, 0) !== 0) throw new Error("count_zero 0");

  // cmp_i32_signed
  if (e.cmp_i32_signed(-1, 0) !== 1) throw new Error("cmp -1 < 0");
  if (e.cmp_i32_signed(0, -1) !== 0) throw new Error("cmp 0 < -1");
  if (e.cmp_i32_signed(-2147483648, 2147483647) !== 1) throw new Error("cmp min < max");
  if (e.cmp_i32_signed(5, 5) !== 0) throw new Error("cmp 5 < 5");

  // mut_param_loop & narrow_no_alias
  if (e.mut_param_loop(10) !== 55) throw new Error("mut_param_loop");
  if (e.narrow_no_alias(0x123456AB) !== 0xAB) throw new Error("narrow_no_alias");

  // void_select
  if (e.void_select(0, 0) !== 13) throw new Error("vs 0,0");
  if (e.void_select(0, 1) !== 17) throw new Error("vs 0,1");
  if (e.void_select(5, 0) !== 23) throw new Error("vs 5,0");
  if (e.void_select(5, 1) !== 27) throw new Error("vs 5,1");

  // cond_prefix_fuse
  const s = Buffer.from("   hi\\t\\tthere\\n  world   ");
  const ioff = 70000, ooff = 71000;
  m.set(s, ioff);
  const n = e.cond_prefix_fuse(ioff, s.length, ooff);
  const got = Buffer.from(m.slice(ooff, ooff + n)).toString("utf8");
  if (got !== "hi there world") throw new Error(`cond_prefix_fuse: ${{JSON.stringify(got)}}`);

  // cond_prefix_no_fuse_alias: when flag==0, dst[0] must stay 65 ('A'), NOT overwritten with 32!
  const aoff = 72000;
  m[aoff] = 65; m[aoff + 1] = 66;
  const r0 = e.cond_prefix_no_fuse_alias(aoff, 0);
  if (r0 !== (65 * 256 + 66)) throw new Error(`alias flag=0 corrupted dst[0]: ${{r0}}`);
  m[aoff] = 65; m[aoff + 1] = 66;
  const r1 = e.cond_prefix_no_fuse_alias(aoff, 1);
  if (r1 !== (32 * 256 + 66)) throw new Error(`alias flag=1: ${{r1}}`);

  // while_with_continue: sum of odd numbers in 1..10 = 1+3+5+7+9 = 25
  if (e.while_with_continue(10) !== 25) throw new Error("while_with_continue");
  if (e.while_with_continue(0) !== 0) throw new Error("while_with_continue 0");

  // while_short_circuit_safe: n==0 must NOT trap on load_u8(0, -1)!
  if (e.while_short_circuit_safe(0, 0) !== 0) throw new Error("short_circuit 0");
  const woff = 73000;
  m.set(Buffer.from("abc   "), woff);
  if (e.while_short_circuit_safe(woff, 6) !== 3) throw new Error("short_circuit trim");

  // zero_init_soundness: rounds=5 => 1+2+3+4+5 = 15, plus x (99 if flag==1 else 0), plus y (0)
  if (e.zero_init_soundness(5, 0) !== 15) throw new Error("zero_init 5,0");
  if (e.zero_init_soundness(5, 1) !== 114) throw new Error("zero_init 5,1");
  if (e.zero_init_soundness(5, 2) !== 15) throw new Error("zero_init 5,2");

  // vrf_control_soundness: lv = 40; a=0 -> 40+1+10=51, a=1 -> 40+2=42, a=2 -> 40
  if (e.vrf_control_soundness(0) !== 51) throw new Error("vrf_ctrl 0");
  if (e.vrf_control_soundness(1) !== 42) throw new Error("vrf_ctrl 1");
  if (e.vrf_control_soundness(2) !== 40) throw new Error("vrf_ctrl 2");
}}
console.log("ok");
"""
    assert run_node(js) == "ok"
    print("[PASS] 4. Direct i32 param aliasing, dead-extend/zero-init/tee compaction, void select, prefix-store fusion & negative aliasing, inverted while (--release & --no-opt)")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    args = parser.parse_args()
    cc = args.compiler.resolve()
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        test_intrinsics_and_narrow(cc, tmp)
        test_bitmask(cc, tmp)
        test_loops_vrf_and_traps(cc, tmp)
        test_constant_products(cc, tmp)
        test_conditional_writes(cc, tmp)
        test_wave2_i32_fusion_and_compaction(cc, tmp)
    print("ALL wasm_perf_opt tests PASSED!")


if __name__ == "__main__":
    main()
