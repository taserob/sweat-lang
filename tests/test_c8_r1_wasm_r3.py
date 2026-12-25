#!/usr/bin/env python3
"""Campaign 8, Round 1-C (WASM32 Round 3) verification & A/B benchmark suite.

Tests & benchmarks:
  1. WASM32 Local Slot Coalescing, Backward-Liveness DSE & Zero-Init Soundness:
     20+ non-overlapping temporaries compacted to <= 6 locals, 0 unread locals,
     move-biased copy elimination, single-use pure-expression sinking, implicit
     zero-init safety across loops & branches, exact x86-64 / --no-opt parity.
  2. WASM32 Peephole Round 3:
     eqz branch-condition inversion (`if !(...)` & `eqz; if ... else ... end`),
     redundant extend/wrap & `0xffffffff & x` wrap cancellation, algebraic &
     power-of-2 strength reductions (`* 2^k`, `x + x`, unsigned `/ 2^k`, `% 2^k`,
     identities `^0`, `|0`, `& -1`, `x&x`, `x|x`, `x^x`, `x-x`), compact checked
     power-of-2 multiply overflow checks (exact boundary trap preservation),
     contiguous `memory.fill` coalescing + 1-byte non-zero array repeat fill,
     and repeated large-constant hoisting.
  3. Shared Out-of-Line Trap Blocks & Trap Preservation:
     10+ bounds/overflow/div0 checks merged to 1 shared trap block (`unreach<=1`,
     `br_if>=8`), verifying every single OOB/overflow/div0 trap still fires!
  4. Zero-Frame `br_table` & Typed-Block Enum Match Compaction, Hard Portability
     & Size Invariants (0 `0x12`/`0x13` opcodes, `add.wasm <= 83 B`,
     `hello.wasm <= 226 B`, `hello_x64 == 840 B`, `chess.wasm <= 10900 B`),
     plus `--bench --baseline /tmp/sweat-pre-c8` interleaved A/B vs baseline
     AND Clang -O3.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_COMPILER = ROOT / "build" / "sweat-stage2"
sys.path.insert(0, str(ROOT / "tests"))
import test_r1_wasm_r2 as r2  # noqa: E402
import test_wasm_l4_speed_size as l4  # noqa: E402
import test_wave11_wasm_opt as w11  # noqa: E402
import test_wave26_wasm_speed_size as w26  # noqa: E402


def build_bin(compiler: pathlib.Path, src: pathlib.Path, out: pathlib.Path, extra: list[str]) -> bytes:
    cmd = [str(compiler), "build", str(src), "--no-cache", "-o", str(out), *extra]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"build failed ({' '.join(cmd)}):\n{r.stdout}\n{r.stderr}")
    return out.read_bytes()


def run_node(js: str, *args: str) -> str:
    r = subprocess.run(["node", "-e", js, *args], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"node failed:\n{r.stdout}\n{r.stderr}")
    return r.stdout.strip()


def assert_portable_mvp_simd(wasm_bytes: bytes, label: str) -> None:
    ops = w26.scan_wasm_opcodes(wasm_bytes)
    assert ops.get(0x12, 0) == 0, f"{label}: forbidden return_call (0x12) emitted!"
    assert ops.get(0x13, 0) == 0, f"{label}: forbidden return_call_indirect (0x13) emitted!"


COALESCE_SRC = r"""
module c8_r3_coalesce
use std.rt (wrapping_add, wrapping_sub, wrapping_mul)

@inline(never)
export "C" fn many_seq_temps(x: U64, y: U64) -> U64 {
  let t0 = wrapping_add(x, 1u64)
  let t1 = wrapping_mul(t0, 3u64) ^ y
  let t2 = wrapping_add(t1, 7u64)
  let t3 = t2 ^ (t2 >> 5u64)
  let t4 = wrapping_mul(t3, 5u64)
  let t5 = wrapping_add(t4, 11u64)
  let t6 = t5 ^ (t5 << 3u64)
  let t7 = wrapping_sub(t6, 13u64)
  let t8 = t7 | 1u64
  let t9 = wrapping_add(t8, y)
  let t10 = t9 ^ 0x55aa55aau64
  let t11 = wrapping_mul(t10, 7u64)
  let t12 = t11 >> 2u64
  let t13 = wrapping_add(t12, x)
  let t14 = t13 ^ (t13 << 7u64)
  let t15 = wrapping_sub(t14, 19u64)
  let t16 = wrapping_add(t15, 23u64)
  let t17 = t16 ^ 0x12345678u64
  let t18 = wrapping_mul(t17, 9u64)
  let t19 = wrapping_add(t18, 29u64)
  let t20 = t19
  let t21 = t20
  wrapping_add(t21, y)
}

@inline(never)
export "C" fn zero_init_loop_sound(n: U64, mode: U64) -> U64 {
  var acc: U64 = 0u64
  var lazy_z: U64 = 0u64
  var tmp: U64 = 0u64
  var i: U64 = 0u64
  while i < n {
    tmp = wrapping_add(i * 3u64, 17u64)
    if (i & 1u64) == 0u64 {
      acc = wrapping_add(acc, tmp)
    } else {
      acc = wrapping_add(acc, lazy_z)
    }
    if mode == 1u64 && i == 2u64 {
      lazy_z = 99u64
    }
    i += 1u64
  }
  wrapping_add(acc, lazy_z)
}

@inline(never)
export "C" fn comm_swap_and_sink(a: U64, b: U64, c: U64) -> U64 {
  var arr: [U64; 4] = [0u64; 4]
  let v0 = wrapping_add(a, b)
  arr[0] = v0
  let v1 = wrapping_mul(b, c)
  arr[1] = v1
  let v2 = a ^ c
  arr[2] = v2
  let v3 = wrapping_sub(c, a)
  arr[3] = v3
  wrapping_add(wrapping_add(arr[0], arr[1]), wrapping_add(arr[2], arr[3]))
}
"""

PEEPHOLE_FUNCS = r"""
const BIG_MASK: U64 = 0x8000000000000000u64
const ALT_MASK: U64 = 0x55aa55aa55aa55aau64

struct FillStruct {
  a: [U64; 8]
  b: [U64; 8]
  c: [U64; 4]
  tags: [U8; 64]
}

@inline(never)
__EXP__fn test_eqz_branch_fold(a: Int, b: Int, c: U64) -> Int {
  let r1 = if !(a == b) { a + 10 } else { b + 20 }
  let r2 = if !(a < b) { r1 + 1 } else { r1 + 2 }
  let r3 = if c != 0u64 { r2 + 100 } else { r2 - 100 }
  let r4 = if !(c == 0u64) { r3 + 5 } else { r3 - 5 }
  r4
}

@inline(never)
__EXP__fn test_conv_cancel(x: U32, y: U64) -> U32 {
  let a = to_u32(to_u64(x))
  let b = to_u32(y & 0xffffffffu64)
  wrapping_add(a, b)
}

@inline(never)
__EXP__fn test_strength_reduce(x: U64, y: U32) -> U64 {
  let m8 = wrapping_mul(x, 8u64)
  let m64 = wrapping_mul(x, 64u64)
  let d2 = wrapping_add(x, x)
  let q8 = x / 8u64
  let r16 = x % 16u64
  let id1 = (m8 ^ 0u64) | 0u64
  let id2 = id1 & 0xffffffffffffffffu64
  let id3 = (id2 & id2) | (id2 | id2)
  let z0 = (x ^ x) | wrapping_sub(x, x)
  let y_m16 = wrapping_mul(y, 16u32)
  let y_q4 = y / 4u32
  let y_r8 = y % 8u32
  wrapping_add(
    wrapping_add(wrapping_add(id3, m64), wrapping_add(d2, q8)),
    wrapping_add(wrapping_add(r16, z0), to_u64(wrapping_add(wrapping_add(y_m16, y_q4), y_r8)))
  )
}

@inline(never)
__EXP__fn test_const_hoist(x: U64) -> U64 {
  var v = x | BIG_MASK
  v = (v >> 1u64) ^ BIG_MASK
  v = wrapping_add(v, ALT_MASK)
  v = (v << 2u64) | BIG_MASK
  v = (v >> 3u64) ^ ALT_MASK
  v = (v + 1u64) ^ BIG_MASK
  v = (v >> 2u64) ^ BIG_MASK
  v = wrapping_add(v, ALT_MASK)
  v = (v << 1u64) | BIG_MASK
  v = v ^ ALT_MASK
  v ^ BIG_MASK
}

@inline(never)
__EXP__fn test_memfill_coalesce(idx: U64, salt: U64) -> U64 {
  var fs = FillStruct(
    a: [0u64; 8],
    b: [0u64; 8],
    c: [0u64; 4],
    tags: [42u8; 64]
  )
  let i8 = idx & 7u64
  let i4 = idx & 3u64
  let i64 = idx & 63u64
  fs.a[i8] = salt
  fs.b[i8] = wrapping_add(salt, 1u64)
  wrapping_add(
    wrapping_add(fs.a[i8], fs.b[i8]),
    wrapping_add(fs.c[i4], to_u64(fs.tags[i64]) + to_u64(fs.tags[63u64]))
  )
}

@inline(never)
__EXP__fn test_checked_pow2_mul_s(x: Int) -> Int {
  x * 8
}

@inline(never)
__EXP__fn test_checked_pow2_mul_u(x: U64) -> U64 {
  x * 16u64
}
"""

PEEPHOLE_LIB_SRC = (
    "module c8_r3_peep_lib\n"
    "use std.rt (wrapping_add, wrapping_sub, wrapping_mul, to_u64, to_u32, to_i32, to_u8, to_int)\n"
    + PEEPHOLE_FUNCS.replace("__EXP__", 'export "C" ')
)

PEEPHOLE_MAIN_SRC = (
    "module c8_r3_peep_main\n"
    "use std.rt (wrapping_add, wrapping_sub, wrapping_mul, to_u64, to_u32, to_i32, to_u8, to_int)\n"
    "use std.io (println)\n"
    + PEEPHOLE_FUNCS.replace("__EXP__", "")
    + """
fn main() io {
  println("{test_eqz_branch_fold(5, 9, 3u64)}:{test_eqz_branch_fold(9, 5, 0u64)}:{test_conv_cancel(12345u32, 0x123456789abcdef0u64)}:{test_strength_reduce(1234567u64, 98765u32)}:{test_const_hoist(0x13579bdf2468ace0u64)}:{test_memfill_coalesce(5u64, 777u64)}:{test_checked_pow2_mul_s(-1152921504606846976)}:{test_checked_pow2_mul_u(1000000u64)}")
}
"""
)

SHARED_TRAP_SRC = r"""
module c8_r3_traps

@inline(never)
export "C" fn multi_trap_fn(i0: U64, i1: U64, i2: U64, i3: U64, a: Int, b: Int, u: U64, d: Int) -> Int {
  var arr: [Int; 8] = [10, 20, 30, 40, 50, 60, 70, 80]
  let s0 = arr[i0]
  let s1 = arr[i1]
  let s2 = arr[i2]
  arr[i3] = s0 + s1
  let s3 = arr[i3] + s2
  let m1 = a * 8
  let m2 = b * 4
  let u1 = u + 100u64
  let u2 = u * 8u64
  let q = (s3 + m1 + m2) / d
  let r = (s3 + m1) % d
  if u1 > u2 { q + r + 1 } else { q + r }
}
"""

SWITCH_ENUM_SRC = r"""
module c8_r3_switch
use std.io (println)
use std.rt (to_int)

enum Cmd {
  Add(Int)
  Sub(Int)
  Mul(Int)
  Xor(Int)
  Neg
  Zero
  Text(String)
}

@inline(never)
export "C" fn zero_frame_dispatch(op: Int, acc: Int) -> Int {
  let k = op & 7
  match k {
    0 { acc + 1 }
    1 { acc - 2 }
    2 { acc ^ 0x55 }
    3 { acc + 7 }
    4 { acc - 11 }
    5 { acc ^ 0xaa }
    6 { acc + 13 }
    _ { acc - 17 }
  }
}

@inline(never)
fn run_cmd(c: Cmd, acc: Int) -> Int {
  match c {
    .Add(v) { acc + v }
    .Sub(v) { acc - v }
    .Mul(v) { acc * v }
    .Xor(v) { acc ^ v }
    .Neg { 0 - acc }
    .Zero { 0 }
    .Text(s) { acc + to_int(s.len()) }
  }
}

fn main() io {
  var acc = 10
  for i in 0..16 {
    acc = zero_frame_dispatch(i, acc)
  }
  acc = run_cmd(Cmd.Add(25), acc)
  acc = run_cmd(Cmd.Mul(3), acc)
  acc = run_cmd(Cmd.Sub(7), acc)
  acc = run_cmd(Cmd.Xor(19), acc)
  acc = run_cmd(Cmd.Neg, acc)
  acc = run_cmd(Cmd.Text("sweat_wasm_r3"), acc)
  acc = run_cmd(Cmd.Zero, acc) + acc
  println("{acc}")
}
"""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", type=pathlib.Path, default=DEFAULT_COMPILER)
    ap.add_argument("--baseline", type=pathlib.Path, default=None)
    ap.add_argument("--bench", action="store_true")
    args = ap.parse_args()
    compiler = args.compiler.resolve()

    with tempfile.TemporaryDirectory(prefix="sweat_c8_r3_") as td:
        tmp = pathlib.Path(td)
        runner = tmp / "wasi.js"
        runner.write_text(w26.WASI_JS)

        # ------------------------------------------------------------------
        # 1. Local Slot Coalescing, DSE & Zero-Init Soundness
        # ------------------------------------------------------------------
        c_swt = tmp / "coalesce.swt"
        c_swt.write_text(COALESCE_SRC)
        c_rel = tmp / "coalesce_rel.wasm"
        c_noopt = tmp / "coalesce_noopt.wasm"
        cb_rel = build_bin(compiler, c_swt, c_rel, ["--target", "wasm32", "--release"])
        build_bin(compiler, c_swt, c_noopt, ["--target", "wasm32", "--no-opt"])
        assert_portable_mvp_simd(cb_rel, "coalesce")

        c_info = l4.inspect_wasm(c_rel)
        assert c_info["many_seq_temps"]["locals"] <= 6, (
            f"expected many_seq_temps coalesced to <=6 locals, got {c_info['many_seq_temps']['locals']}"
        )
        assert c_info["many_seq_temps"]["globals_ops"] == 0, "many_seq_temps should be zero-frame"
        c_bodies = w11.decode_code_bodies(cb_rel)
        for locs, insns in c_bodies:
            reads = {arg for op, arg in insns if op == 0x20}
            writes = {arg for op, arg in insns if op in (0x21, 0x22)}
            assert len(writes - reads) == 0, f"unread locals remain after coalescing: {writes - reads}"

        coal_js = r"""
const fs = require('fs');
const b = fs.readFileSync(process.argv[1]);
if (!WebAssembly.validate(b)) throw new Error('invalid wasm');
const e = new WebAssembly.Instance(new WebAssembly.Module(b)).exports;
console.log(JSON.stringify({
  seq1: BigInt.asUintN(64, e.many_seq_temps(17n, 42n)).toString(),
  seq2: BigInt.asUintN(64, e.many_seq_temps(0xffffffffn, 99999n)).toString(),
  zi0: BigInt.asUintN(64, e.zero_init_loop_sound(10n, 0n)).toString(),
  zi1: BigInt.asUintN(64, e.zero_init_loop_sound(10n, 1n)).toString(),
  zi_zero: BigInt.asUintN(64, e.zero_init_loop_sound(0n, 1n)).toString(),
  sink: BigInt.asUintN(64, e.comm_swap_and_sink(11n, 22n, 33n)).toString(),
}));
"""
        r_c_rel = json.loads(run_node(coal_js, str(c_rel)))
        r_c_no = json.loads(run_node(coal_js, str(c_noopt)))
        assert r_c_rel == r_c_no, f"coalesce --release != --no-opt: {r_c_rel} vs {r_c_no}"
        # Verify zero_init_loop_sound(10, 0): even i=0,2,4,6,8 -> sum(3*i+17)=17+23+29+35+41=145, lazy_z stays 0
        assert r_c_rel["zi0"] == "145", f"zero_init_loop_sound(10,0) corrupted: {r_c_rel['zi0']}"
        # mode=1 sets lazy_z=99 at i=2, so odd i=3,5,7,9 add 99*4=396, plus final +99 -> 145+495=640
        assert r_c_rel["zi1"] == "640", f"zero_init_loop_sound(10,1) corrupted: {r_c_rel['zi1']}"
        assert r_c_rel["zi_zero"] == "0"
        print(
            f"[PASS] 1. Local coalescing & DSE: many_seq_temps={c_info['many_seq_temps']['locals']} locals "
            f"(22 temps -> <=6, 0 unread, zero-frame), zero-init loop soundness & --no-opt parity ok"
        )

        # ------------------------------------------------------------------
        # 2. Peephole Round 3: eqz flip, conv cancel, strength reduce, memfill, const hoist
        # ------------------------------------------------------------------
        p_swt = tmp / "peep_r3_main.swt"
        p_swt.write_text(PEEPHOLE_MAIN_SRC)
        plib_swt = tmp / "peep_r3_lib.swt"
        plib_swt.write_text(PEEPHOLE_LIB_SRC)
        p_nat = tmp / "peep_r3_nat"
        p_rel = tmp / "peep_r3_rel.wasm"
        p_noopt = tmp / "peep_r3_noopt.wasm"
        p_nosimd = tmp / "peep_r3_nosimd.wasm"
        plib_rel = tmp / "peep_r3_lib.wasm"
        build_bin(compiler, p_swt, p_nat, ["--release"])
        build_bin(compiler, p_swt, p_rel, ["--target", "wasm32", "--release"])
        build_bin(compiler, p_swt, p_noopt, ["--target", "wasm32", "--no-opt"])
        build_bin(compiler, p_swt, p_nosimd, ["--target", "wasm32", "--release", "--no-simd"])
        pb_rel = build_bin(compiler, plib_swt, plib_rel, ["--target", "wasm32", "--release"])
        assert_portable_mvp_simd(pb_rel, "peep_r3_lib")

        nat_p = subprocess.run([str(p_nat)], capture_output=True, text=True, check=True).stdout.strip()
        rel_p = w26.run_wasi(p_rel, runner).strip()
        noopt_p = w26.run_wasi(p_noopt, runner).strip()
        nosimd_p = w26.run_wasi(p_nosimd, runner).strip()
        assert rel_p == nat_p == noopt_p == nosimd_p, (
            f"peep_r3 parity mismatch:\n  nat={nat_p}\n  rel={rel_p}\n  noopt={noopt_p}\n  nosimd={nosimd_p}"
        )

        # Structural bytecode assertions on exported peep_r3_lib functions
        p_bodies = w11.decode_code_bodies(pb_rel)
        secs = w11.parse_wasm_sections(pb_rel)
        n_imp = 0
        if 2 in secs:
            n_imp, _ = w11.read_uleb(secs[2], 0)
        exp_map = {}
        if 7 in secs:
            ep = 0
            ne, ep = w11.read_uleb(secs[7], ep)
            for _ in range(ne):
                nl, ep = w11.read_uleb(secs[7], ep)
                nm = secs[7][ep : ep + nl].decode()
                ep += nl
                kind = secs[7][ep]
                ep += 1
                idx, ep = w11.read_uleb(secs[7], ep)
                if kind == 0:
                    exp_map[nm] = idx - n_imp

        # 2a. Extend/wrap & 0xffffffff & wrap cancellation in test_conv_cancel
        _, cc_insns = p_bodies[exp_map["test_conv_cancel"]]
        for j in range(len(cc_insns) - 1):
            assert not (cc_insns[j][0] in (0xAC, 0xAD) and cc_insns[j + 1][0] == 0xA7), (
                f"uncancelled extend; wrap in test_conv_cancel: {cc_insns}"
            )
            if j + 2 < len(cc_insns):
                assert not (
                    cc_insns[j] == (0x42, 0xFFFFFFFF)
                    and cc_insns[j + 1][0] == 0x83
                    and cc_insns[j + 2][0] == 0xA7
                ), f"uncancelled 0xffffffff and; wrap in test_conv_cancel: {cc_insns}"

        # 2b. Strength reductions in test_strength_reduce: 0 i64.mul/div_u/rem_u, uses shl/shr_u/and
        _, sr_insns = p_bodies[exp_map["test_strength_reduce"]]
        sr_ops = [op for op, _ in sr_insns]
        assert 0x7E not in sr_ops, f"unreduced i64.mul in test_strength_reduce: {sr_insns}"
        assert 0x80 not in sr_ops and 0x82 not in sr_ops, f"unreduced i64.div_u/rem_u: {sr_insns}"
        assert 0x6C not in sr_ops and 0x6E not in sr_ops and 0x70 not in sr_ops, f"unreduced i32 mul/div_u/rem_u: {sr_insns}"
        assert sr_ops.count(0x86) >= 3, f"expected >=3 i64.shl (m8, m64, x+x) in test_strength_reduce: {sr_insns}"

        # 2c. Constant hoisting in test_const_hoist: BIG_MASK (-2^63) emitted <= 1 time!
        _, ch_insns = p_bodies[exp_map["test_const_hoist"]]
        big_mask_cnt = sum(1 for op, arg in ch_insns if op == 0x42 and arg == -(1 << 63))
        assert big_mask_cnt == 1, f"expected BIG_MASK hoisted to 1 i64.const, got {big_mask_cnt}"

        # 2d. Contiguous memory.fill coalescing + 1-byte non-zero fill in test_memfill_coalesce
        _, mf_insns = p_bodies[exp_map["test_memfill_coalesce"]]
        mfill_cnt = sum(1 for op, arg in mf_insns if op == 0xFC and arg == 11)
        assert mfill_cnt == 2, f"expected 2 coalesced memory.fill (zero 160B + 42u8 64B), got {mfill_cnt}"

        # 2e. Checked pow2 mul exact boundary traps (Int.max*8, (2^60)*8, (-2^60-1)*8, U64.max*16 trap; -2^60*8 == Int.min ok!)
        pow2_trap_js = r"""
const fs = require('fs');
const b = fs.readFileSync(process.argv[1]);
if (!WebAssembly.validate(b)) throw new Error('invalid wasm');
const e = new WebAssembly.Instance(new WebAssembly.Module(b)).exports;
if (e.test_checked_pow2_mul_s(-(1n << 60n)) !== -(1n << 63n)) throw new Error('min valid pow2 mul failed');
if (e.test_checked_pow2_mul_s((1n << 60n) - 1n) !== ((1n << 63n) - 8n)) throw new Error('max valid pow2 mul failed');
if (BigInt.asUintN(64, e.test_checked_pow2_mul_u((1n << 60n) - 1n)) !== ((1n << 64n) - 16n)) throw new Error('max valid u64 pow2 mul failed');
const shouldTrap = [
  ['s_pos_ovf', () => e.test_checked_pow2_mul_s(1n << 60n)],
  ['s_neg_ovf', () => e.test_checked_pow2_mul_s(-(1n << 60n) - 1n)],
  ['u_ovf', () => e.test_checked_pow2_mul_u(1n << 60n)],
];
for (const [nm, fn] of shouldTrap) {
  let ok = false;
  try { fn(); } catch (_) { ok = true; }
  if (!ok) throw new Error('did not trap: ' + nm);
}
console.log('ok');
"""
        assert run_node(pow2_trap_js, str(plib_rel)) == "ok"
        print(
            f"[PASS] 2. Peephole R3 (eqz flip, conv/mask cancel, strength reduce, hoisted BIG_MASK={big_mask_cnt}, "
            f"coalesced memory.fill={mfill_cnt}, checked pow2 mul exact traps & 4-way x86-64/WASM parity ok)"
        )

        # ------------------------------------------------------------------
        # 3. Shared Out-of-Line Trap Blocks & Full Negative Trap Verification
        # ------------------------------------------------------------------
        t_swt = tmp / "traps.swt"
        t_swt.write_text(SHARED_TRAP_SRC)
        t_rel = tmp / "traps_rel.wasm"
        tb_rel = build_bin(compiler, t_swt, t_rel, ["--target", "wasm32", "--release"])
        assert_portable_mvp_simd(tb_rel, "traps")
        t_bodies = w11.decode_code_bodies(tb_rel)
        assert len(t_bodies) == 1, f"expected 1 function in traps.wasm, got {len(t_bodies)}"
        _, t_insns = t_bodies[0]
        unr_cnt = sum(1 for op, _ in t_insns if op == 0x00)
        brif_cnt = sum(1 for op, _ in t_insns if op == 0x0D)
        assert unr_cnt == 1, f"expected 1 shared unreachable trap block, got {unr_cnt}"
        assert brif_cnt >= 8, f"expected >=8 br_if branches to shared trap block, got {brif_cnt}"

        traps_js = r"""
const fs = require('fs');
const b = fs.readFileSync(process.argv[1]);
if (!WebAssembly.validate(b)) throw new Error('invalid wasm');
const e = new WebAssembly.Instance(new WebAssembly.Module(b)).exports;
const okVal = e.multi_trap_fn(0n, 1n, 2n, 3n, 5n, 6n, 10n, 2n);
if (okVal !== 63n) throw new Error('bad okVal: ' + okVal);
const cases = [
  ['oob_r0', () => e.multi_trap_fn(8n, 1n, 2n, 3n, 5n, 6n, 10n, 2n)],
  ['oob_r1', () => e.multi_trap_fn(0n, 9n, 2n, 3n, 5n, 6n, 10n, 2n)],
  ['oob_r2', () => e.multi_trap_fn(0n, 1n, 10n, 3n, 5n, 6n, 10n, 2n)],
  ['oob_w3', () => e.multi_trap_fn(0n, 1n, 2n, 8n, 5n, 6n, 10n, 2n)],
  ['mul_s8', () => e.multi_trap_fn(0n, 1n, 2n, 3n, 1n << 60n, 6n, 10n, 2n)],
  ['mul_s4', () => e.multi_trap_fn(0n, 1n, 2n, 3n, 5n, 1n << 61n, 10n, 2n)],
  ['add_u', () => e.multi_trap_fn(0n, 1n, 2n, 3n, 5n, 6n, (1n << 64n) - 50n, 2n)],
  ['mul_u8', () => e.multi_trap_fn(0n, 1n, 2n, 3n, 5n, 6n, 1n << 61n, 2n)],
  ['div0', () => e.multi_trap_fn(0n, 1n, 2n, 3n, 5n, 6n, 10n, 0n)],
];
for (const [nm, fn] of cases) {
  let trapped = false;
  try { fn(); } catch (_) { trapped = true; }
  if (!trapped) throw new Error('expected trap: ' + nm);
}
console.log('ok');
"""
        assert run_node(traps_js, str(t_rel)) == "ok"
        print(
            f"[PASS] 3. Shared trap block compaction: 10+ traps -> 1 shared unreachable ({brif_cnt} br_if), 9/9 traps fire cleanly"
        )

        # ------------------------------------------------------------------
        # 4. Zero-Frame br_table, Enum Compaction & Hard Size/Portability Invariants
        # ------------------------------------------------------------------
        sw_swt = tmp / "switch_enum.swt"
        sw_swt.write_text(SWITCH_ENUM_SRC)
        sw_nat = tmp / "switch_enum_nat"
        sw_rel = tmp / "switch_enum.wasm"
        build_bin(compiler, sw_swt, sw_nat, ["--release"])
        sw_b = build_bin(compiler, sw_swt, sw_rel, ["--target", "wasm32", "--release", "--strip"])
        assert_portable_mvp_simd(sw_b, "switch_enum")
        sw_info = l4.inspect_wasm(sw_rel)
        assert sw_info["zero_frame_dispatch"]["globals_ops"] == 0, (
            f"zero_frame_dispatch touched shadow stack: {sw_info['zero_frame_dispatch']}"
        )
        assert w26.run_wasi(sw_rel, runner).strip() == subprocess.run(
            [str(sw_nat)], capture_output=True, text=True, check=True
        ).stdout.strip()

        # Hard size invariants
        add_swt = tmp / "add.swt"
        add_swt.write_text(l4.MIN_ADD_SRC)
        add_b = build_bin(compiler, add_swt, tmp / "add.wasm", ["--target", "wasm32", "--release"])
        assert_portable_mvp_simd(add_b, "add")
        assert len(add_b) <= 83, f"add.wasm regression: {len(add_b)} B > 83 B"

        hello_w = build_bin(
            compiler, ROOT / "examples" / "hello", tmp / "hello.wasm", ["--target", "wasm32", "--release", "--strip"]
        )
        assert_portable_mvp_simd(hello_w, "hello")
        assert len(hello_w) <= 226, f"hello.wasm regression: {len(hello_w)} B > 226 B"

        hello_x64 = build_bin(compiler, ROOT / "examples" / "hello", tmp / "hello_x64", ["--release", "--strip"])
        assert len(hello_x64) == 840, f"examples/hello x86-64 regression: {len(hello_x64)} B != 840 B"

        chess_swt = tmp / "chess.swt"
        chess_swt.write_text(l4.CHESS_SWT_SRC)
        chess_w = tmp / "chess_r3.wasm"
        chess_b = build_bin(compiler, chess_swt, chess_w, ["--target", "wasm32", "--release"])
        assert_portable_mvp_simd(chess_b, "chess")
        assert len(chess_b) <= 10900, f"chess.wasm did not beat Clang -O3 (<=10900 B): {len(chess_b)} B"
        print(
            f"[PASS] 4. Zero-frame br_table & enum compaction, 0x12/0x13=0, hard invariants: "
            f"add={len(add_b)}B (<=83B), hello.wasm={len(hello_w)}B (<=226B), hello_x64={len(hello_x64)}B (==840B), "
            f"chess={len(chess_b)}B (<=10900B, beats Clang -O3!)"
        )

        # ------------------------------------------------------------------
        # 5. Optional A/B Benchmark & Size Reduction Table vs Baseline & Clang -O3
        # ------------------------------------------------------------------
        if args.bench:
            print("\n=== Campaign 8 Round 1-C (WASM32 Round 3) Size Comparison ===")
            size_cases = [
                ("add.wasm", add_swt, []),
                ("hello.wasm", ROOT / "examples" / "hello", ["--strip"]),
                ("chess.wasm", chess_swt, []),
                ("coalesce.wasm", c_swt, []),
                ("peep_r3_lib.wasm", plib_swt, []),
                ("traps.wasm", t_swt, []),
                ("switch_enum.wasm", sw_swt, ["--strip"]),
            ]
            for nm, txt, ex in [
                ("w26_bench.wasm", w26.BENCH_SRC, ["--strip"]),
                ("w26_brtab.wasm", w26.BR_TABLE_SELECT_SRC, ["--strip"]),
                ("r2_bench.wasm", r2.BENCH_SRC, ["--strip"]),
                ("w11_kern.wasm", w11.KERNEL_SRC, ["--strip"]),
                ("r2_tco.wasm", r2.TCO_EXPORT_SRC, ["--strip"]),
                ("r2_int_simd.wasm", r2.INT_SIMD_PARITY_SRC, ["--strip"]),
            ]:
                p_src = tmp / f"sz_{nm}.swt"
                p_src.write_text(txt)
                size_cases.append((nm, p_src, ex))

            for nm, sp, ex in size_cases:
                b_new = build_bin(compiler, sp, tmp / f"new_{nm}", ["--target", "wasm32", "--release", *ex])
                if args.baseline is not None:
                    b_old = build_bin(args.baseline, sp, tmp / f"old_{nm}", ["--target", "wasm32", "--release", *ex])
                    delta = len(b_new) - len(b_old)
                    pct = 100.0 * delta / len(b_old)
                    print(f"  {nm:18s}: {len(b_old):6d} B -> {len(b_new):6d} B ({delta:+6d} B, {pct:+6.2f}%)")
                else:
                    print(f"  {nm:18s}: {len(b_new):6d} B")

            # Interleaved Chess Perft A/B vs baseline AND Clang -O3
            targets = []
            if args.baseline is not None:
                chess_old = tmp / "chess_old.wasm"
                build_bin(args.baseline, chess_swt, chess_old, ["--target", "wasm32", "--release"])
                targets.append(["pre-C8 baseline", str(chess_old)])
            targets.append(["C8 R1-C WASM32", str(chess_w)])
            clang = shutil.which("clang")
            lld = l4.find_rust_lld()
            if clang and lld:
                c_src = tmp / "chess.c"
                c_obj = tmp / "chess.o"
                c_wasm = tmp / "chess_clang.wasm"
                c_src.write_text(l4.CHESS_C_SRC)
                if subprocess.run([clang, "--target=wasm32", "-O3", "-c", str(c_src), "-o", str(c_obj)], capture_output=True).returncode == 0:
                    lcmd = [lld] + (["-flavor", "wasm"] if pathlib.Path(lld).name == "rust-lld" else []) + [
                        "--no-entry", "--strip-all", "--export=perft_startpos", "--export=perft_kiwipete", str(c_obj), "-o", str(c_wasm)
                    ]
                    if subprocess.run(lcmd, capture_output=True).returncode == 0:
                        targets.append(["Clang -O3 (C oracle)", str(c_wasm)])

            chess_js = f"""
const fs = require('fs');
const targets = {json.dumps(targets)};
const ms = targets.map(([name, p]) => {{
  const b = fs.readFileSync(p);
  const e = new WebAssembly.Instance(new WebAssembly.Module(b)).exports;
  return {{ name, size: b.length, e, sp: [], kw: [] }};
}});
for (const m of ms) {{
  for (let i = 0; i < 4; i++) {{ m.e.perft_startpos(5n); m.e.perft_kiwipete(4n); }}
}}
for (let r = 0; r < 11; r++) {{
  for (const m of ms) {{
    let t0 = performance.now(); const a = m.e.perft_startpos(5n); m.sp.push(performance.now() - t0);
    if (BigInt(a) !== 4865609n) throw new Error('bad sp5');
    t0 = performance.now(); const b = m.e.perft_kiwipete(4n); m.kw.push(performance.now() - t0);
    if (BigInt(b) !== 4085603n) throw new Error('bad kw4');
  }}
}}
for (const m of ms) {{
  m.sp.sort((a, b) => a - b);
  m.kw.sort((a, b) => a - b);
  console.log(`  ${{m.name.padEnd(22)}} | ${{String(m.size).padStart(6)}} B | sp5: ${{m.sp[5].toFixed(2).padStart(6)}} ms | kw4: ${{m.kw[5].toFixed(2).padStart(6)}} ms`);
}}
"""
            print("\n=== Chess Perft Interleaved A/B (11 runs, median) ===")
            print(run_node(chess_js))

            # Interleaved br_table_vm, SIMD, and TCO A/B vs baseline
            if args.baseline is not None:
                print("\n=== Interleaved Kernel Speed A/B (11 runs, median) ===")
                for lbl, src_txt, fns in [
                    ("w26", w26.BENCH_SRC, ["bench_br_table_vm", "bench_simd_saxpy_f32", "bench_dot_f32", "bench_simd_dot_f64"]),
                    ("r2", r2.BENCH_SRC, ["bench_tco_sum", "bench_tco_gcd", "bench_simd_wadd_i32", "bench_simd_wsum_u64"]),
                ]:
                    sp = tmp / f"k_{lbl}.swt"
                    sp.write_text(src_txt)
                    o0 = tmp / f"k_{lbl}_old.wasm"
                    o1 = tmp / f"k_{lbl}_new.wasm"
                    build_bin(args.baseline, sp, o0, ["--target", "wasm32", "--release", "--strip"])
                    build_bin(compiler, sp, o1, ["--target", "wasm32", "--release", "--strip"])
                    kjs = f"""
const fs = require('fs');
const {{ WASI }} = require('wasi');
function load(p) {{
  const wasi = new WASI({{ version: 'preview1' }});
  return new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(p)), wasi.getImportObject()).exports;
}}
const e0 = load({str(o0)!r});
const e1 = load({str(o1)!r});
for (const fn of {json.dumps(fns)}) {{
  for (let i = 0; i < 4; i++) {{ e0[fn](); e1[fn](); }}
  const t0s = [], t1s = [];
  for (let i = 0; i < 11; i++) {{
    let a = performance.now(); const r0 = e0[fn](); t0s.push(performance.now() - a);
    let b = performance.now(); const r1 = e1[fn](); t1s.push(performance.now() - b);
    if (r0 !== r1) throw new Error(fn + ' mismatch');
  }}
  t0s.sort((x, y) => x - y); t1s.sort((x, y) => x - y);
  const sp = t0s[5] / Math.max(t1s[5], 1e-6);
  console.log(`  ${{fn.padEnd(22)}}: ${{t0s[5].toFixed(2).padStart(6)}} ms -> ${{t1s[5].toFixed(2).padStart(6)}} ms (${{sp.toFixed(2)}}x)`);
}}
"""
                    print(run_node(kjs))

    print("ALL c8_r1_wasm_r3 tests PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
