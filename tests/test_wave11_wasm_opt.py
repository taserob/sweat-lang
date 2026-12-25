#!/usr/bin/env python3
"""Wave 11 WASM32 codegen, peephole, VRF, and inline-heuristic verification & benchmark suite."""

from __future__ import annotations

import argparse
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_COMPILER = ROOT / "build" / "sweat-stage2"


def read_uleb(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7


def read_sleb(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        shift += 7
        if (b & 0x80) == 0:
            if b & 0x40:
                val -= 1 << shift
            return val, pos


def parse_wasm_sections(data: bytes) -> dict[int, bytes]:
    assert data[:8] == b"\x00asm\x01\x00\x00\x00", "invalid wasm header"
    pos = 8
    secs: dict[int, bytes] = {}
    while pos < len(data):
        sid = data[pos]
        pos += 1
        slen, pos = read_uleb(data, pos)
        secs[sid] = data[pos : pos + slen]
        pos += slen
    return secs


def decode_code_bodies(data: bytes) -> list[tuple[list[tuple[int, int]], list[tuple[int, object]]]]:
    secs = parse_wasm_sections(data)
    code = secs.get(10, b"")
    if not code:
        return []
    pos = 0
    nf, pos = read_uleb(code, pos)
    out = []
    for _ in range(nf):
        blen, pos = read_uleb(code, pos)
        body = code[pos : pos + blen]
        pos += blen
        p = 0
        ng, p = read_uleb(body, p)
        locs: list[tuple[int, int]] = []
        for _ in range(ng):
            cnt, p = read_uleb(body, p)
            ty = body[p]
            p += 1
            locs.append((cnt, ty))
        insns: list[tuple[int, object]] = []
        while p < len(body):
            op = body[p]
            p += 1
            arg: object = None
            if op in (0x02, 0x03, 0x04):
                arg = body[p]
                p += 1
            elif op in (0x0C, 0x0D, 0x10, 0x20, 0x21, 0x22, 0x23, 0x24):
                arg, p = read_uleb(body, p)
            elif op == 0x0E:
                n, p = read_uleb(body, p)
                targets = []
                for _ in range(n + 1):
                    t, p = read_uleb(body, p)
                    targets.append(t)
                arg = targets
            elif op == 0x11:
                tidx, p = read_uleb(body, p)
                tbl = body[p]
                p += 1
                arg = (tidx, tbl)
            elif 0x28 <= op <= 0x3E:
                al, p = read_uleb(body, p)
                off, p = read_uleb(body, p)
                arg = (al, off)
            elif op in (0x3F, 0x40):
                arg = body[p]
                p += 1
            elif op in (0x41, 0x42):
                arg, p = read_sleb(body, p)
            elif op == 0x43:
                arg = body[p : p + 4]
                p += 4
            elif op == 0x44:
                arg = body[p : p + 8]
                p += 8
            elif op == 0xFC:
                sub, p = read_uleb(body, p)
                if sub == 10:
                    p += 2
                elif sub == 11:
                    p += 1
                arg = sub
            elif op == 0xFD:
                sub, p = read_uleb(body, p)
                if sub in (0, 11):
                    _, p = read_uleb(body, p)
                    _, p = read_uleb(body, p)
                elif sub == 12:
                    p += 16
                elif sub in (27, 29, 30, 31, 32):
                    p += 1
                arg = sub
            insns.append((op, arg))
        out.append((locs, insns))
    return out


def build_wasm(compiler: pathlib.Path, src: pathlib.Path, out: pathlib.Path, extra: list[str] | None = None) -> bytes:
    cmd = [str(compiler), "build", str(src), "--target", "wasm32", "-o", str(out)]
    if extra:
        cmd.extend(extra)
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"wasm build failed ({' '.join(cmd)}):\n{r.stdout}\n{r.stderr}")
    return out.read_bytes()


def build_native(compiler: pathlib.Path, src: pathlib.Path, out: pathlib.Path, extra: list[str] | None = None) -> None:
    cmd = [str(compiler), "build", str(src), "-o", str(out)]
    if extra:
        cmd.extend(extra)
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"native build failed ({' '.join(cmd)}):\n{r.stdout}\n{r.stderr}")


def run_node_js(js: str) -> str:
    r = subprocess.run(["node", "-e", js], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"node failed:\n{r.stdout}\n{r.stderr}")
    return r.stdout.strip()


KERNEL_SRC = r"""
module wave11_kernels

const MASK_A: U64 = 0x55aa55aa12345678u64
const MASK_B: U64 = 0xaa55aa5587654321u64

struct Board6 {
  a: [U64; 12]
  b: [U64; 12]
  c: [U64; 12]
}

fn leaf_mix(x: U64, y: U64, z: U64) -> U64 {
  let t0 = (x ^ y) + (z & 0xffffu64)
  let t1 = (t0 << 3u64) ^ (t0 >> 5u64)
  let t2 = (t1 | 1u64) ^ (x & 0xffu64)
  t2 + (y & 0xfffu64)
}

export "C" fn test_leaf_inline(a: U64, b: U64, c: U64) -> U64 {
  var acc = leaf_mix(a, b, c)
  acc = acc ^ leaf_mix(acc, a, b)
  acc = acc ^ leaf_mix(acc, b, c)
  acc = acc ^ leaf_mix(acc, c, a)
  acc = acc ^ leaf_mix(acc, a ^ 1u64, b ^ 2u64)
  acc = acc ^ leaf_mix(acc, b ^ 3u64, c ^ 4u64)
  acc
}

export "C" fn test_const_select(x: U64) -> U64 {
  if x != 0u64 { MASK_A } else { MASK_B }
}

export "C" fn test_void_and_shortcircuit(a: U64, b: U64) -> U64 {
  var arr: [U64; 8] = [10u64, 20u64, 30u64, 40u64, 50u64, 60u64, 70u64, 80u64]
  var hits: U64 = 0u64
  if a < 8u64 && b < 8u64 && arr[a] + arr[b] >= 50u64 {
    hits = arr[a] + arr[b]
  }
  hits
}

export "C" fn test_loop_br_if(n: U64) -> U64 {
  var i: U64 = 0u64
  var sum: U64 = 0u64
  while i < n {
    let cur = i
    i += 1u64
    if (cur & 1u64) == 0u64 { continue }
    if cur >= 20u64 { break }
    sum += cur
  }
  sum
}

export "C" fn test_loop_defer_continue(n: U64) -> U64 {
  var i: U64 = 0u64
  var log: U64 = 0u64
  while i < n {
    let cur = i
    i += 1u64
    defer { log += 100u64 }
    if (cur & 1u64) == 0u64 { continue }
    if cur >= 5u64 { break }
    log += cur
  }
  log
}

export "C" fn test_vrf_compound_and_if_join(flag: U64, base: U64) -> U64 {
  var bd = Board6(a: [0u64; 12], b: [0u64; 12], c: [0u64; 12])
  var k: U64 = 0u64
  while k < 12u64 {
    bd.a[k] = k + 1u64
    bd.b[k] = k * 3u64 + 2u64
    bd.c[k] = k * 5u64 + 7u64
    k += 1u64
  }
  let top = bd.a[base + 5u64]
  let mid = bd.a[base + 2u64] + bd.a[base + 4u64]
  var acc: U64 = top + mid
  if flag != 0u64 {
    acc += bd.b[base]
  } else {
    acc += bd.c[base]
  }
  acc += bd.b[base] + bd.c[base]
  acc
}

export "C" fn test_zero_fill(idx: U64, salt: U64) -> U64 {
  var buf: [U64; 128] = [0u64; 128]
  buf[idx & 127u64] = salt
  var sum: U64 = 0u64
  var i: U64 = 0u64
  while i < 128u64 {
    sum += buf[i]
    i += 1u64
  }
  sum
}

export "C" fn trap_add_u64(x: U64) -> U64 { x + 5u64 }
export "C" fn trap_sub_u64(x: U64) -> U64 { x - 5u64 }
export "C" fn trap_add_i64(x: Int) -> Int { x + 5 }
export "C" fn trap_sub_i64(x: Int) -> Int { x - 5 }
export "C" fn trap_mul_u64(x: U64) -> U64 { x * 6u64 }
export "C" fn trap_shl_u64(x: U64, s: U64) -> U64 { x << s }
export "C" fn trap_oob_compound(base: U64) -> U64 {
  let arr: [U64; 12] = [1u64; 12]
  arr[base + 5u64]
}
"""

PARITY_MAIN_SRC = r"""
module wave11_parity
use std.io (println)

const MASK_A: U64 = 0x55aa55aa12345678u64
const MASK_B: U64 = 0xaa55aa5587654321u64

struct Board6 {
  a: [U64; 12]
  b: [U64; 12]
  c: [U64; 12]
}

fn leaf_mix(x: U64, y: U64, z: U64) -> U64 {
  let t0 = (x ^ y) + (z & 0xffffu64)
  let t1 = (t0 << 3u64) ^ (t0 >> 5u64)
  let t2 = (t1 | 1u64) ^ (x & 0xffu64)
  t2 + (y & 0xfffu64)
}

fn test_leaf_inline(a: U64, b: U64, c: U64) -> U64 {
  var acc = leaf_mix(a, b, c)
  acc = acc ^ leaf_mix(acc, a, b)
  acc = acc ^ leaf_mix(acc, b, c)
  acc = acc ^ leaf_mix(acc, c, a)
  acc = acc ^ leaf_mix(acc, a ^ 1u64, b ^ 2u64)
  acc = acc ^ leaf_mix(acc, b ^ 3u64, c ^ 4u64)
  acc
}

fn test_const_select(x: U64) -> U64 {
  if x != 0u64 { MASK_A } else { MASK_B }
}

fn test_void_and_shortcircuit(a: U64, b: U64) -> U64 {
  var arr: [U64; 8] = [10u64, 20u64, 30u64, 40u64, 50u64, 60u64, 70u64, 80u64]
  var hits: U64 = 0u64
  if a < 8u64 && b < 8u64 && arr[a] + arr[b] >= 50u64 {
    hits = arr[a] + arr[b]
  }
  hits
}

fn test_loop_br_if(n: U64) -> U64 {
  var i: U64 = 0u64
  var sum: U64 = 0u64
  while i < n {
    let cur = i
    i += 1u64
    if (cur & 1u64) == 0u64 { continue }
    if cur >= 20u64 { break }
    sum += cur
  }
  sum
}

fn test_loop_defer_continue(n: U64) -> U64 {
  var i: U64 = 0u64
  var log: U64 = 0u64
  while i < n {
    let cur = i
    i += 1u64
    defer { log += 100u64 }
    if (cur & 1u64) == 0u64 { continue }
    if cur >= 5u64 { break }
    log += cur
  }
  log
}

fn test_vrf_compound_and_if_join(flag: U64, base: U64) -> U64 {
  var bd = Board6(a: [0u64; 12], b: [0u64; 12], c: [0u64; 12])
  var k: U64 = 0u64
  while k < 12u64 {
    bd.a[k] = k + 1u64
    bd.b[k] = k * 3u64 + 2u64
    bd.c[k] = k * 5u64 + 7u64
    k += 1u64
  }
  let top = bd.a[base + 5u64]
  let mid = bd.a[base + 2u64] + bd.a[base + 4u64]
  var acc: U64 = top + mid
  if flag != 0u64 {
    acc += bd.b[base]
  } else {
    acc += bd.c[base]
  }
  acc += bd.b[base] + bd.c[base]
  acc
}

fn test_zero_fill(idx: U64, salt: U64) -> U64 {
  var buf: [U64; 128] = [0u64; 128]
  buf[idx & 127u64] = salt
  var sum: U64 = 0u64
  var i: U64 = 0u64
  while i < 128u64 {
    sum += buf[i]
    i += 1u64
  }
  sum
}

fn main() io {
  let r0 = test_leaf_inline(17u64, 29u64, 43u64)
  let r1 = test_const_select(0u64)
  let r2 = test_const_select(9u64)
  let r3 = test_void_and_shortcircuit(100u64, 2u64)
  let r4 = test_void_and_shortcircuit(3u64, 4u64)
  let r5 = test_loop_br_if(50u64)
  let r6 = test_loop_defer_continue(10u64)
  let r7 = test_vrf_compound_and_if_join(0u64, 6u64)
  let r8 = test_vrf_compound_and_if_join(1u64, 6u64)
  let r9 = test_zero_fill(73u64, 987654321u64)
  println("{r0} {r1} {r2} {r3} {r4} {r5} {r6} {r7} {r8} {r9}")
}
"""

ADD_SRC = """\
module w11_add
export "C" fn add(a: Int, b: Int) -> Int { a + b }
"""

SINGLE_EXPORT_LEAF_SRC = """\
module w11_leaf_only
fn leaf_mix(x: U64, y: U64, z: U64) -> U64 {
  let t0 = (x ^ y) + (z & 0xffffu64)
  let t1 = (t0 << 3u64) ^ (t0 >> 5u64)
  let t2 = (t1 | 1u64) ^ (x & 0xffu64)
  t2 + (y & 0xfffu64)
}
export "C" fn run(a: U64, b: U64, c: U64) -> U64 {
  var acc = leaf_mix(a, b, c)
  acc = acc ^ leaf_mix(acc, a, b)
  acc = acc ^ leaf_mix(acc, b, c)
  acc = acc ^ leaf_mix(acc, c, a)
  acc = acc ^ leaf_mix(acc, a ^ 1u64, b ^ 2u64)
  acc = acc ^ leaf_mix(acc, b ^ 3u64, c ^ 4u64)
  acc
}
"""

SINGLE_ZEROFILL_SRC = """\
module w11_zerofill_only
export "C" fn zfill(idx: U64, salt: U64) -> U64 {
  var buf: [U64; 128] = [0u64; 128]
  buf[idx & 127u64] = salt
  buf[0u64] + buf[idx & 127u64] + buf[127u64]
}
"""


def verify_codegen_invariants(compiler: pathlib.Path, tmp: pathlib.Path) -> None:
    # 1. Minimal add.wasm size <= 85 B (down from 92 B baseline)
    add_swt = tmp / "add.swt"
    add_wasm = tmp / "add.wasm"
    add_swt.write_text(ADD_SRC)
    add_bytes = build_wasm(compiler, add_swt, add_wasm, ["--release"])
    assert len(add_bytes) <= 85, f"add.wasm size regression: {len(add_bytes)} B > 85 B"
    out = run_node_js(
        f'const fs=require("fs");const e=new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync({str(add_wasm)!r}))).exports;console.log(e.add(40n,2n).toString());'
    )
    assert out == "42", f"add(40,2) expected 42, got {out!r}"
    print(f"[PASS] 1. add.wasm = {len(add_bytes)} B (<= 85 B), trap helper inlined")

    # 2. Straight-line multi-arg leaf inlining -> 1 function, 0 calls, 0 unread locals
    leaf_swt = tmp / "leaf.swt"
    leaf_wasm = tmp / "leaf.wasm"
    leaf_swt.write_text(SINGLE_EXPORT_LEAF_SRC)
    leaf_bytes = build_wasm(compiler, leaf_swt, leaf_wasm, ["--release"])
    leaf_bodies = decode_code_bodies(leaf_bytes)
    assert len(leaf_bodies) == 1, f"expected 1 function after straight-line leaf inlining, got {len(leaf_bodies)}"
    _, leaf_insns = leaf_bodies[0]
    assert sum(1 for op, _ in leaf_insns if op == 0x10) == 0, "expected 0 calls in inlined straight-line leaf"
    print(f"[PASS] 2. Multi-arg straight-line leaf inlined: n_funcs=1, calls=0 ({len(leaf_bytes)} B)")

    # 3. Inline memory.fill for [0u64; 128] -> 1 function, 0 calls, uses 0xfc 0x0b
    zf_swt = tmp / "zf.swt"
    zf_wasm = tmp / "zf.wasm"
    zf_swt.write_text(SINGLE_ZEROFILL_SRC)
    zf_bytes = build_wasm(compiler, zf_swt, zf_wasm, ["--release"])
    zf_bodies = decode_code_bodies(zf_bytes)
    assert len(zf_bodies) == 1, f"expected 1 function (no rt_bzero helper), got {len(zf_bodies)}"
    _, zf_insns = zf_bodies[0]
    assert any(op == 0xFC and arg == 11 for op, arg in zf_insns), "expected memory.fill (0xfc 0x0b) for zero-init array"
    assert sum(1 for op, _ in zf_insns if op == 0x10) == 0, "expected 0 helper calls in zfill"
    print(f"[PASS] 3. Array zero-fill uses inline memory.fill: n_funcs=1, calls=0 ({len(zf_bytes)} B)")

    # 4. Full kernel module: check bytecode invariants, zero unread locals, zero `else 0 end; if`,
    #    exact native x86-64 vs WASM32 parity, and 100% negative trap preservation under --release & --no-opt
    kern_swt = tmp / "kern.swt"
    kern_rel = tmp / "kern_rel.wasm"
    kern_noopt = tmp / "kern_noopt.wasm"
    kern_swt.write_text(KERNEL_SRC)
    rel_bytes = build_wasm(compiler, kern_swt, kern_rel, ["--release"])
    build_wasm(compiler, kern_swt, kern_noopt, ["--no-opt"])

    bodies = decode_code_bodies(rel_bytes)
    # No calls to any trap-only helper; zero unread locals; zero `else; i32.const 0; end; if` patterns
    total_calls = 0
    total_unread = 0
    total_else0_if = 0
    for locs, insns in bodies:
        total_calls += sum(1 for op, _ in insns if op == 0x10)
        reads = {arg for op, arg in insns if op == 0x20}
        writes = {arg for op, arg in insns if op in (0x21, 0x22)}
        total_unread += len(writes - reads)
        for j in range(len(insns) - 3):
            if (
                insns[j][0] == 0x05
                and insns[j + 1] == (0x41, 0)
                and insns[j + 2][0] == 0x0B
                and insns[j + 3][0] == 0x04
            ):
                total_else0_if += 1
    assert total_calls == 0, f"expected 0 calls in kernel module (all traps & leaves inlined), got {total_calls}"
    assert total_unread == 0, f"expected 0 unread locals after compaction, got {total_unread}"
    assert total_else0_if == 0, f"expected 0 short-circuit `else 0 end; if` patterns, got {total_else0_if}"

    # Native x86-64 oracle parity
    par_swt = tmp / "parity.swt"
    par_bin = tmp / "parity_bin"
    par_swt.write_text(PARITY_MAIN_SRC)
    build_native(compiler, par_swt, par_bin, ["--release"])
    native_out = subprocess.check_output([str(par_bin)], text=True).strip()

    for label, wpath in (("--release", kern_rel), ("--no-opt", kern_noopt)):
        js = f"""
const fs = require("fs");
const e = new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync({str(wpath)!r}))).exports;
const vals = [
  e.test_leaf_inline(17n, 29n, 43n),
  e.test_const_select(0n),
  e.test_const_select(9n),
  e.test_void_and_shortcircuit(100n, 2n),
  e.test_void_and_shortcircuit(3n, 4n),
  e.test_loop_br_if(50n),
  e.test_loop_defer_continue(10n),
  e.test_vrf_compound_and_if_join(0n, 6n),
  e.test_vrf_compound_and_if_join(1n, 6n),
  e.test_zero_fill(73n, 987654321n),
].map(v => BigInt.asUintN(64, v).toString());
console.log(vals.join(" "));
const traps = [
  ["add_u64", () => e.trap_add_u64(0xfffffffffffffffcn)],
  ["sub_u64", () => e.trap_sub_u64(4n)],
  ["add_i64", () => e.trap_add_i64(0x7ffffffffffffffcn)],
  ["sub_i64", () => e.trap_sub_i64(-0x7ffffffffffffffdn)],
  ["mul_u64", () => e.trap_mul_u64(0x2aaaaaaaaaaaaaabn)],
  ["shl_u64", () => e.trap_shl_u64(1n, 64n)],
  ["oob_compound", () => e.trap_oob_compound(7n)],
];
for (const [name, fn] of traps) {{
  let trapped = false;
  try {{ fn(); }} catch (err) {{ trapped = true; }}
  if (!trapped) {{ console.error("DID NOT TRAP: " + name); process.exit(2); }}
}}
"""
        wasm_out = run_node_js(js)
        assert wasm_out == native_out, f"WASM {label} != native x86-64:\n  wasm:   {wasm_out}\n  native: {native_out}"
    print(
        f"[PASS] 4. Kernel invariants (calls=0, unread=0, else0_if=0), x86-64==WASM32 parity (--release & --no-opt), and 7/7 traps preserved"
    )


def run_ab_bench(compiler: pathlib.Path, baseline: pathlib.Path, tmp: pathlib.Path) -> None:
    sys.path.insert(0, str(ROOT / "tests"))
    import test_wasm_l4_speed_size as l4

    add_swt = tmp / "b_add.swt"
    add_swt.write_text(ADD_SRC)
    chess_swt = tmp / "b_chess.swt"
    chess_swt.write_text(l4.CHESS_SWT_SRC)

    results = []
    for label, comp in (("baseline", baseline), ("wave11", compiler)):
        add_w = tmp / f"add_{label}.wasm"
        chess_w = tmp / f"chess_{label}.wasm"
        ab = build_wasm(comp, add_swt, add_w, ["--release"])
        cb = build_wasm(comp, chess_swt, chess_w, ["--release"])
        js = f"""
const fs = require("fs");
const {{ performance }} = require("perf_hooks");
const e = new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync({str(chess_w)!r}))).exports;
for (let i = 0; i < 3; i++) {{ e.perft_startpos(5n); e.perft_kiwipete(4n); }}
const sp = [], kw = [];
for (let i = 0; i < 7; i++) {{
  let t0 = performance.now(); const a = e.perft_startpos(5n); sp.push(performance.now() - t0);
  if (a !== 4865609n) throw new Error("bad sp5");
  t0 = performance.now(); const b = e.perft_kiwipete(4n); kw.push(performance.now() - t0);
  if (b !== 4085603n) throw new Error("bad kw4");
}}
sp.sort((x,y)=>x-y); kw.sort((x,y)=>x-y);
console.log(sp[3].toFixed(2) + " " + kw[3].toFixed(2));
"""
        sp_ms, kw_ms = map(float, run_node_js(js).split())
        results.append((label, len(ab), len(cb), sp_ms, kw_ms))

    b_lbl, b_add, b_ch, b_sp, b_kw = results[0]
    w_lbl, w_add, w_ch, w_sp, w_kw = results[1]
    print("\n=== Wave 11 WASM32 A/B Benchmark ===")
    print(f"  add.wasm   : {b_add} B -> {w_add} B ({(w_add - b_add) / b_add * 100:+.1f}%)")
    print(f"  chess.wasm : {b_ch} B -> {w_ch} B ({(w_ch - b_ch) / b_ch * 100:+.1f}%)")
    print(f"  chess sp5  : {b_sp:.2f} ms -> {w_sp:.2f} ms ({b_sp / w_sp:.2f}x)")
    print(f"  chess kw4  : {b_kw:.2f} ms -> {w_kw:.2f} ms ({b_kw / w_kw:.2f}x)")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", type=pathlib.Path, default=DEFAULT_COMPILER)
    ap.add_argument("--baseline", type=pathlib.Path, default=None)
    ap.add_argument("--bench", action="store_true")
    args = ap.parse_args()

    with tempfile.TemporaryDirectory(prefix="sweat_wave11_") as td:
        tmp = pathlib.Path(td)
        verify_codegen_invariants(args.compiler, tmp)
        if args.bench and args.baseline is not None:
            run_ab_bench(args.compiler, args.baseline, tmp)
    print("ALL wave11_wasm_opt tests PASSED!")


if __name__ == "__main__":
    main()
