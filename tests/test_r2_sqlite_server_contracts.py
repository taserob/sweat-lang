#!/usr/bin/env python3
"""Round 2-C: Static Contract Verifier (Rattle 6/6 + soundness + 5 speed tests),
SQLite & HTTP Server A/B Benchmark Suite.

Verifies:
  1. All 6 rattle.fast/Benchmarks planted-bug scenarios via
     `sweat check --verify-contracts --json`:
       - Correct implementation: refuted == 0, proved >= 1, and compiled
         `--release --strip` binary elides runtime E2009 contract panic.
       - Buggy implementation: refuted >= 1, E1910 diagnostic, concrete counterexample.
  2. General static verifier properties & soundness:
       - Flow-sensitive local `var` tracking (+=, -=, if/else join)
       - Sound loop invalidation (mutated-in-loop `var` stays residual: never
         falsely proved and never falsely refuted)
       - Context-sensitive call-site `requires` proving & E1910 blame=caller refutation
       - Callee `ensures` constant bound propagation into caller intervals
  3. All 5 rattle.fast/Benchmarks speed workloads compiled with `--release --strip`
     under `@forbid(unsafe)` with statically verified contracts, exact output parity
     vs Python hashlib/hmac/SSE reference, 0 PT_INTERP / 0 RWX / NX stack, and 0 leaks:
       - SHA-256 64 B
       - SHA-256 1 MiB
       - AWS SigV4 signing
       - 10k short SSE messages
       - 500 x 4 KB SSE messages
  4. Optional `--bench` (and `--baseline /tmp/sweat-pre-c7`) A/B benchmarks for
     `std.sqlite` (bulk insert, indexed point lookups, PK lookups, range scan) and
     `std.server` / `std.http` (HttpRouter dispatch, HTTP response formatting, and
     end-to-end loopback HTTP/1.1 keep-alive parse + route + format throughput)
     with exact checksum parity and 0 heap leaks.
"""

import argparse
import hashlib
import hmac
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_COMPILER = ROOT / "build" / "sweat-stage2"


def parse_elf64_security(path: Path) -> tuple[int, int, bool]:
    data = path.read_bytes()
    assert data[:4] == b"\x7fELF" and data[4] == 2, f"{path} is not ELF64"
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    pt_interp = 0
    rwx = 0
    nx_stack = False
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags = struct.unpack_from("<II", data, off)
        if p_type == 3:
            pt_interp += 1
        if (p_flags & 7) == 7:
            rwx += 1
        if p_type == 0x6474E551:
            nx_stack = (p_flags & 1) == 0
    return pt_interp, rwx, nx_stack


def run_check_contracts(
    compiler: Path, td: Path, name: str, source: str, direct: bool = False
) -> tuple[int, dict, str]:
    src = td / f"{name}.swt"
    src.write_text(source, encoding="utf-8")
    flag = "--verify-contracts=direct" if direct else "--verify-contracts"
    proc = subprocess.run(
        [str(compiler), "check", str(src), flag, "--json"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    report = {}
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line.startswith("{"):
            report = json.loads(line)
            break
    assert report, f"{name}: missing JSON contract report\nstdout={proc.stdout}\nstderr={proc.stderr}"
    return proc.returncode, report, proc.stderr


def build_sweat(compiler: Path, src: Path, out: Path, extra: list[str]) -> None:
    cmd = [str(compiler), "build", str(src), "--no-cache", "-o", str(out), *extra]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    if proc.returncode != 0:
        raise AssertionError(f"build failed: {' '.join(cmd)}\n{proc.stdout}\n{proc.stderr}")


def run_bin(cmd: list[str], timeout: int = 120) -> str:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise AssertionError(f"run failed ({proc.returncode}): {' '.join(cmd)}\n{proc.stdout}\n{proc.stderr}")
    return proc.stdout


def assert_elided_e2009(compiler: Path, td: Path, name: str, source: str, call_stmt: str) -> None:
    """Compile a minimal program invoking the verified fn on runtime argv length
    with --release --strip so the function is emitted, and verify no E2009
    runtime contract panic remains in the stripped binary."""
    lines = source.splitlines()
    imports = "use std.env (args)\nuse std.io (println)\nuse std.rt (to_u8, to_u32, to_int)"
    wrapper = lines[0] + "\n" + imports + "\n" + "\n".join(lines[1:]) + f"""
pub fn main() io -> Unit {{
  let argc = args().len()
  {call_stmt}
}}
"""
    src = td / f"{name}_elide.swt"
    out = td / f"{name}_elide.bin"
    src.write_text(wrapper, encoding="utf-8")
    build_sweat(compiler, src, out, ["--release", "--strip"])
    raw = out.read_bytes()
    assert b"E2009" not in raw, f"{name}: expected runtime E2009 contract check to be elided"


# ---------------------------------------------------------------------------
# 1. All 6 rattle.fast/Benchmarks planted-bug contract scenarios
# ---------------------------------------------------------------------------
RATTLE_SCENARIOS = [
    (
        "rattle_bug1_hex_nibble",
        'let x = to_u8(argc & 15usize)\n  let r = hex_nibble(x)\n  println("{r}")',
        """module r1_ok
@inline(never)
pub fn hex_nibble(n: U8) -> U8 {
  requires n < 16u8
  ensures (result >= 48u8 && result <= 57u8) || (result >= 97u8 && result <= 102u8)
  if n < 10u8 { 48u8 + n } else { 87u8 + n }
}
""",
        [
            (
                "upper_55",
                """module r1_bad
pub fn hex_nibble(n: U8) -> U8 {
  requires n < 16u8
  ensures (result >= 48u8 && result <= 57u8) || (result >= 97u8 && result <= 102u8)
  if n < 10u8 { 48u8 + n } else { 55u8 + n }
}
""",
            ),
        ],
    ),
    (
        "rattle_bug2_sse_gap",
        'let r = sse_next_gap(argc)\n  println("{r}")',
        """module r2_ok
@inline(never)
pub fn sse_next_gap(out_len: USize) -> Bool {
  ensures (out_len == 0usize && !result) || (out_len > 0usize && result)
  var gap = false
  if out_len > 0usize { gap = true }
  gap
}
""",
        [
            (
                "always_true",
                """module r2_bad
pub fn sse_next_gap(out_len: USize) -> Bool {
  ensures (out_len == 0usize && !result) || (out_len > 0usize && result)
  var gap = false
  gap = true
  gap
}
""",
            ),
        ],
    ),
    (
        "rattle_bug3_sha256_padding",
        'let n = argc & 65535usize\n  let r = sha256_pad_zeros(n)\n  println("{r}")',
        """module r3_ok
@inline(never)
pub fn sha256_pad_zeros(msg_len: USize) -> USize {
  requires msg_len <= 1000000000000usize
  ensures result < 64usize
  ensures (msg_len + 1usize + result + 8usize) % 64usize == 0usize
  (119usize - (msg_len % 64usize)) % 64usize
}
""",
        [
            (
                "off_by_one_120",
                """module r3_bad1
pub fn sha256_pad_zeros(msg_len: USize) -> USize {
  requires msg_len <= 1000000000000usize
  ensures result < 64usize
  ensures (msg_len + 1usize + result + 8usize) % 64usize == 0usize
  (120usize - (msg_len % 64usize)) % 64usize
}
""",
            ),
            (
                "signed_55_negative",
                """module r3_bad2
pub fn sha256_pad_zeros(msg_len: Int) -> Int {
  requires msg_len >= 0
  ensures result >= 0 && result < 64
  (55 - (msg_len % 64)) % 64
}
""",
            ),
        ],
    ),
    (
        "rattle_bug4_sha256_rotr32",
        'let r = big_sigma0_basis(1u32 << 13u32)\n  println("{r}")',
        """module r4_ok
fn rotr32(x: U32, k: U32) -> U32 {
  (x >> k) | (x << (32u32 - k))
}
@inline(never)
pub fn big_sigma0_basis(x: U32) -> U32 {
  requires x == (1u32 << 13u32)
  ensures (result & 1u32) == 1u32
  rotr32(x, 2u32) ^ rotr32(x, 13u32) ^ rotr32(x, 22u32)
}
""",
        [
            (
                "rot14_instead_of_13",
                """module r4_bad
fn rotr32(x: U32, k: U32) -> U32 {
  (x >> k) | (x << (32u32 - k))
}
pub fn big_sigma0_basis(x: U32) -> U32 {
  requires x == (1u32 << 13u32)
  ensures (result & 1u32) == 1u32
  rotr32(x, 2u32) ^ rotr32(x, 14u32) ^ rotr32(x, 22u32)
}
""",
            ),
        ],
    ),
    (
        "rattle_bug5_sse_colon_offset",
        'let c = argc & 1023usize\n  let r = sse_val_start(c, argc > 1usize)\n  println("{r}")',
        """module r5_ok
@inline(never)
pub fn sse_val_start(colon: USize, has_space: Bool) -> USize {
  requires colon < 1000000usize
  ensures (has_space && result == colon + 2usize) || (!has_space && result == colon + 1usize)
  var v = colon + 1usize
  if has_space { v = colon + 2usize }
  v
}
""",
        [
            (
                "always_plus_1",
                """module r5_bad1
pub fn sse_val_start(colon: USize, has_space: Bool) -> USize {
  requires colon < 1000000usize
  ensures (has_space && result == colon + 2usize) || (!has_space && result == colon + 1usize)
  colon + 1usize
}
""",
            ),
            (
                "always_plus_2",
                """module r5_bad2
pub fn sse_val_start(colon: USize, has_space: Bool) -> USize {
  requires colon < 1000000usize
  ensures (has_space && result == colon + 2usize) || (!has_space && result == colon + 1usize)
  colon + 2usize
}
""",
            ),
        ],
    ),
    (
        "rattle_bug6_sse_cr_crlf",
        'let r = sse_next_after_cr(to_u8(argc & 255usize))\n  println("{r}")',
        """module r6_ok
@inline(never)
pub fn sse_next_after_cr(b: U8) -> Bool {
  ensures (b == 13u8 && result) || (b != 13u8 && !result)
  var after_cr = false
  if b == 13u8 { after_cr = true }
  after_cr
}
""",
        [
            (
                "stuck_false",
                """module r6_bad
pub fn sse_next_after_cr(b: U8) -> Bool {
  ensures (b == 13u8 && result) || (b != 13u8 && !result)
  var after_cr = false
  after_cr
}
""",
            ),
        ],
    ),
]


def test_rattle_6_contracts(compiler: Path, td: Path) -> int:
    passed = 0
    print("\n=== 1. Rattle 6/6 Planted-Bug Static Contract Verification ===")
    for name, call_expr, ok_src, bad_list in RATTLE_SCENARIOS:
        rc_ok, rep_ok, err_ok = run_check_contracts(compiler, td, f"{name}_ok", ok_src)
        assert rc_ok == 0, f"{name} valid failed rc={rc_ok}: {err_ok}"
        assert rep_ok["refuted"] == 0 and rep_ok["proved"] >= 1, f"{name} valid report: {rep_ok}"
        assert_elided_e2009(compiler, td, f"{name}_ok", ok_src, call_expr)

        bad_summaries = []
        for btag, bad_src in bad_list:
            rc_bad, rep_bad, err_bad = run_check_contracts(compiler, td, f"{name}_bad_{btag}", bad_src)
            assert rc_bad != 0, f"{name}/{btag} buggy should fail check, got rc=0 report={rep_bad}"
            assert rep_bad["refuted"] >= 1, f"{name}/{btag} expected refuted>=1: {rep_bad}"
            assert "E1910" in err_bad, f"{name}/{btag} expected E1910 in stderr:\n{err_bad}"
            ref_items = [it for it in rep_bad.get("clauses", []) if it.get("status") == "refuted"]
            assert ref_items and ref_items[0].get("counterexample"), f"{name}/{btag} missing counterexample: {rep_bad}"
            bad_summaries.append(f"{btag}->E1910({ref_items[0]['counterexample']})")

        print(
            f"  [PASS] {name}: ok(proved={rep_ok['proved']}, refuted=0, E2009 elided) | "
            + ", ".join(bad_summaries)
        )
        passed += 1
    return passed


# ---------------------------------------------------------------------------
# 2. General Verifier Upgrades & Soundness Tests
# ---------------------------------------------------------------------------
def test_verifier_soundness_and_context(compiler: Path, td: Path) -> int:
    passed = 0
    print("\n=== 2. Flow-Sensitive Var, Loop Soundness, Context Call-Sites & Callee Ensures ===")

    # 2a. Flow-sensitive var (+=, -=, if/else join)
    flow_ok = """module flow_ok
pub fn adjust(x: Int, boost: Bool) -> Int {
  requires x >= 10 && x <= 20
  ensures result >= 15 && result <= 30
  var v = x
  v += 5
  if boost {
    v += 5
  }
  v
}
"""
    rc, rep, err = run_check_contracts(compiler, td, "flow_ok", flow_ok)
    assert rc == 0 and rep["proved"] >= 1 and rep["refuted"] == 0, (rc, rep, err)
    assert_elided_e2009(compiler, td, "flow_ok", flow_ok, 'let r = adjust(10 + to_int(argc & 7usize), argc > 1usize)\n  println("{r}")')
    print(f"  [PASS] flow-sensitive var (+=, if/else join): proved={rep['proved']}, refuted=0, E2009 elided")
    passed += 1

    flow_bad = """module flow_bad
pub fn adjust(x: Int, boost: Bool) -> Int {
  requires x >= 10 && x <= 20
  ensures result >= 15 && result <= 30
  var v = x
  v += 5
  if boost {
    v -= 10
  }
  v
}
"""
    rc, rep, err = run_check_contracts(compiler, td, "flow_bad", flow_bad)
    assert rc != 0 and rep["refuted"] >= 1 and "E1910" in err, (rc, rep, err)
    print(f"  [PASS] flow-sensitive var refutation (-= violates lower bound): refuted={rep['refuted']} E1910")
    passed += 1

    # 2b. Loop soundness: mutated-in-loop var MUST stay residual (never false prove, never false refute!)
    loop_valid = """module loop_valid
pub fn sum_to(n: Int) -> Int {
  requires n >= 0 && n <= 10
  ensures result >= 0
  var acc = 0
  var i = 0
  while i < n {
    acc += i
    i += 1
  }
  acc
}
"""
    rc, rep, err = run_check_contracts(compiler, td, "loop_valid", loop_valid)
    assert rc == 0 and rep["refuted"] == 0, f"loop_valid falsely refuted: {rep}\n{err}"

    loop_buggy = """module loop_buggy
pub fn dec_in_loop(n: Int) -> Int {
  requires n >= 1 && n <= 10
  ensures result >= 0
  var acc = 0
  var i = 0
  while i < n {
    acc -= 1
    i += 1
  }
  acc
}
"""
    rc2, rep2, err2 = run_check_contracts(compiler, td, "loop_buggy", loop_buggy)
    assert rep2["proved"] == 0, f"UNSOUND: loop_buggy was falsely proved! {rep2}"
    print(
        f"  [PASS] loop soundness: valid(refuted=0, residual={rep['residual']}) | "
        f"buggy(proved=0, residual={rep2['residual']})"
    )
    passed += 1

    # 2c. Context-sensitive call-site requires proving & refuting (blame=caller)
    call_ok = """module call_ok
fn hex_nibble(n: U8) -> U8 {
  requires n < 16u8
  ensures (result >= 48u8 && result <= 57u8) || (result >= 97u8 && result <= 102u8)
  if n < 10u8 { 48u8 + n } else { 87u8 + n }
}
pub fn safe_caller(x: U8) -> U8 {
  if x < 16u8 {
    return hex_nibble(x)
  }
  48u8
}
"""
    rc, rep, err = run_check_contracts(compiler, td, "call_ok", call_ok, direct=True)
    assert rc == 0 and rep["refuted"] == 0, (rc, rep, err)
    cs_proved = [it for it in rep.get("clauses", []) if it.get("site") == "call" and it.get("status") == "proved"]
    assert len(cs_proved) >= 1, f"expected call_requires proved: {rep}"

    call_bad = """module call_bad
fn hex_nibble(n: U8) -> U8 {
  requires n < 16u8
  ensures (result >= 48u8 && result <= 57u8) || (result >= 97u8 && result <= 102u8)
  if n < 10u8 { 48u8 + n } else { 87u8 + n }
}
pub fn bad_caller(x: U8) -> U8 {
  if x >= 16u8 {
    return hex_nibble(x)
  }
  48u8
}
"""
    rc2, rep2, err2 = run_check_contracts(compiler, td, "call_bad", call_bad)
    assert rc2 != 0 and rep2["refuted"] >= 1 and "E1910" in err2 and "blame=caller" in err2, (rc2, rep2, err2)
    cs_ref = [
        it for it in rep2.get("clauses", [])
        if it.get("site") == "call" and it.get("status") == "refuted" and it.get("counterexample")
    ]
    assert len(cs_ref) >= 1, f"expected call_requires refuted with counterexample: {rep2}"
    print(
        f"  [PASS] context-sensitive call-site requires: guarded(proved={len(cs_proved)}) | "
        f"violated(refuted={len(cs_ref)}, blame=caller, E1910, {cs_ref[0]['counterexample']})"
    )
    passed += 1

    # 2d. Callee ensures bound propagation into caller intervals
    prop_src = """module prop_ok
fn sha256_pad_zeros(msg_len: USize) -> USize {
  requires msg_len <= 1000000000000usize
  ensures result < 64usize
  ensures (msg_len + 1usize + result + 8usize) % 64usize == 0usize
  (119usize - (msg_len % 64usize)) % 64usize
}
pub fn pad_plus_header(msg_len: USize) -> USize {
  requires msg_len <= 1000000000000usize
  ensures result >= 9usize && result <= 72usize
  let z = sha256_pad_zeros(msg_len)
  z + 9usize
}
"""
    rc, rep, err = run_check_contracts(compiler, td, "prop_ok", prop_src)
    assert rc == 0 and rep["refuted"] == 0 and rep["proved"] >= 3, (rc, rep, err)
    assert_elided_e2009(compiler, td, "prop_ok", prop_src, 'let r = pad_plus_header(argc & 65535usize)\n  println("{r}")')
    print(f"  [PASS] callee ensures propagation: proved={rep['proved']}, refuted=0, E2009 elided")
    passed += 1

    return passed


# ---------------------------------------------------------------------------
# 3. 5 rattle.fast/Benchmarks Speed Tests (@forbid(unsafe), verified contracts)
# ---------------------------------------------------------------------------
RATTLE_SPEED_SRC = r'''@forbid(unsafe)
module rattle_speed

use std.io (println)
use std.time (monotonic_ns)
use std.rt (wrapping_add, wrapping_mul, to_u8, to_u32, to_u64, to_usize, to_int, heap_live_count)

@inline(always)
fn hex_nibble(n: U8) -> U8 {
  requires n < 16u8
  ensures (result >= 48u8 && result <= 57u8) || (result >= 97u8 && result <= 102u8)
  if n < 10u8 { 48u8 + n } else { 87u8 + n }
}

@inline(always)
fn sha256_pad_zeros(msg_len: USize) -> USize {
  ensures result < 64usize
  ensures ((msg_len % 64usize) + 1usize + result + 8usize) % 64usize == 0usize
  (119usize - (msg_len % 64usize)) % 64usize
}

@inline(always)
fn rotr32(x: U32, k: U32) -> U32 {
  (x >> k) | (x << (32u32 - k))
}

@inline(always)
fn sse_next_gap(out_len: USize) -> Bool {
  ensures (out_len == 0usize && !result) || (out_len > 0usize && result)
  var gap = false
  if out_len > 0usize { gap = true }
  gap
}

@inline(always)
fn sse_val_start(colon: USize, has_space: Bool) -> USize {
  requires colon < 100000000usize
  ensures (has_space && result == colon + 2usize) || (!has_space && result == colon + 1usize)
  var v = colon + 1usize
  if has_space { v = colon + 2usize }
  v
}

@inline(always)
fn sse_next_after_cr(b: U8) -> Bool {
  ensures (b == 13u8 && result) || (b != 13u8 && !result)
  var after_cr = false
  if b == 13u8 { after_cr = true }
  after_cr
}

fn sha256_compress(inout h: [U32; 8], ref blk: [U8; 64], ref ktbl: [U32; 64]) -> Unit {
  var w: [U32; 64] = [0u32; 64]
  var i: USize = 0usize
  while i < 16usize {
    let j = i * 4usize
    w[i] = (to_u32(blk[j]) << 24u32) | (to_u32(blk[j + 1usize]) << 16u32) | (to_u32(blk[j + 2usize]) << 8u32) | to_u32(blk[j + 3usize])
    i += 1usize
  }
  while i < 64usize {
    let s0 = rotr32(w[i - 15usize], 7u32) ^ rotr32(w[i - 15usize], 18u32) ^ (w[i - 15usize] >> 3u32)
    let s1 = rotr32(w[i - 2usize], 17u32) ^ rotr32(w[i - 2usize], 19u32) ^ (w[i - 2usize] >> 10u32)
    w[i] = wrapping_add(wrapping_add(w[i - 16usize], s0), wrapping_add(w[i - 7usize], s1))
    i += 1usize
  }
  var a = h[0usize]
  var b = h[1usize]
  var c = h[2usize]
  var d = h[3usize]
  var e = h[4usize]
  var f = h[5usize]
  var g = h[6usize]
  var hh = h[7usize]
  var r: USize = 0usize
  while r < 64usize {
    let S1 = rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)
    let ch = (e & f) ^ ((e ^ 0xffffffffu32) & g)
    let t1 = wrapping_add(wrapping_add(wrapping_add(hh, S1), ch), wrapping_add(ktbl[r], w[r]))
    let S0 = rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32)
    let maj = (a & b) ^ (a & c) ^ (b & c)
    let t2 = wrapping_add(S0, maj)
    hh = g
    g = f
    f = e
    e = wrapping_add(d, t1)
    d = c
    c = b
    b = a
    a = wrapping_add(t1, t2)
    r += 1usize
  }
  h[0usize] = wrapping_add(h[0usize], a)
  h[1usize] = wrapping_add(h[1usize], b)
  h[2usize] = wrapping_add(h[2usize], c)
  h[3usize] = wrapping_add(h[3usize], d)
  h[4usize] = wrapping_add(h[4usize], e)
  h[5usize] = wrapping_add(h[5usize], f)
  h[6usize] = wrapping_add(h[6usize], g)
  h[7usize] = wrapping_add(h[7usize], hh)
}

fn sha256_k() -> [U32; 64] {
  [
    0x428a2f98u32, 0x71374491u32, 0xb5c0fbcfu32, 0xe9b5dba5u32,
    0x3956c25bu32, 0x59f111f1u32, 0x923f82a4u32, 0xab1c5ed5u32,
    0xd807aa98u32, 0x12835b01u32, 0x243185beu32, 0x550c7dc3u32,
    0x72be5d74u32, 0x80deb1feu32, 0x9bdc06a7u32, 0xc19bf174u32,
    0xe49b69c1u32, 0xefbe4786u32, 0x0fc19dc6u32, 0x240ca1ccu32,
    0x2de92c6fu32, 0x4a7484aau32, 0x5cb0a9dcu32, 0x76f988dau32,
    0x983e5152u32, 0xa831c66du32, 0xb00327c8u32, 0xbf597fc7u32,
    0xc6e00bf3u32, 0xd5a79147u32, 0x06ca6351u32, 0x14292967u32,
    0x27b70a85u32, 0x2e1b2138u32, 0x4d2c6dfcu32, 0x53380d13u32,
    0x650a7354u32, 0x766a0abbu32, 0x81c2c92eu32, 0x92722c85u32,
    0xa2bfe8a1u32, 0xa81a664bu32, 0xc24b8b70u32, 0xc76c51a3u32,
    0xd192e819u32, 0xd6990624u32, 0xf40e3585u32, 0x106aa070u32,
    0x19a4c116u32, 0x1e376c08u32, 0x2748774cu32, 0x34b0bcb5u32,
    0x391c0cb3u32, 0x4ed8aa4au32, 0x5b9cca4fu32, 0x682e6ff3u32,
    0x748f82eeu32, 0x78a5636fu32, 0x84c87814u32, 0x8cc70208u32,
    0x90befffau32, 0xa4506cebu32, 0xbef9a3f7u32, 0xc67178f2u32
  ]
}

fn sha256_compress_slice(inout h: [U32; 8], ref data: Bytes, off: USize, ref ktbl: [U32; 64]) -> Unit {
  var w: [U32; 64] = [0u32; 64]
  var i: USize = 0usize
  while i < 16usize {
    let j = off + i * 4usize
    w[i] = (to_u32(data[j]) << 24u32) | (to_u32(data[j + 1usize]) << 16u32) | (to_u32(data[j + 2usize]) << 8u32) | to_u32(data[j + 3usize])
    i += 1usize
  }
  while i < 64usize {
    let s0 = rotr32(w[i - 15usize], 7u32) ^ rotr32(w[i - 15usize], 18u32) ^ (w[i - 15usize] >> 3u32)
    let s1 = rotr32(w[i - 2usize], 17u32) ^ rotr32(w[i - 2usize], 19u32) ^ (w[i - 2usize] >> 10u32)
    w[i] = wrapping_add(wrapping_add(w[i - 16usize], s0), wrapping_add(w[i - 7usize], s1))
    i += 1usize
  }
  var a = h[0usize]
  var b = h[1usize]
  var c = h[2usize]
  var d = h[3usize]
  var e = h[4usize]
  var f = h[5usize]
  var g = h[6usize]
  var hh = h[7usize]
  var r: USize = 0usize
  while r < 64usize {
    let S1 = rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32)
    let ch = (e & f) ^ ((e ^ 0xffffffffu32) & g)
    let t1 = wrapping_add(wrapping_add(wrapping_add(hh, S1), ch), wrapping_add(ktbl[r], w[r]))
    let S0 = rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32)
    let maj = (a & b) ^ (a & c) ^ (b & c)
    let t2 = wrapping_add(S0, maj)
    hh = g
    g = f
    f = e
    e = wrapping_add(d, t1)
    d = c
    c = b
    b = a
    a = wrapping_add(t1, t2)
    r += 1usize
  }
  h[0usize] = wrapping_add(h[0usize], a)
  h[1usize] = wrapping_add(h[1usize], b)
  h[2usize] = wrapping_add(h[2usize], c)
  h[3usize] = wrapping_add(h[3usize], d)
  h[4usize] = wrapping_add(h[4usize], e)
  h[5usize] = wrapping_add(h[5usize], f)
  h[6usize] = wrapping_add(h[6usize], g)
  h[7usize] = wrapping_add(h[7usize], hh)
}

fn sha256_bytes(ref data: Bytes, ref ktbl: [U32; 64]) -> [U8; 32] {
  var h: [U32; 8] = [
    0x6a09e667u32, 0xbb67ae85u32, 0x3c6ef372u32, 0xa54ff53au32,
    0x510e527fu32, 0x9b05688cu32, 0x1f83d9abu32, 0x5be0cd19u32
  ]
  let n = data.len()
  var off: USize = 0usize
  while off + 64usize <= n {
    sha256_compress_slice(inout h, data, off, ktbl)
    off += 64usize
  }
  var blk: [U8; 64] = [0u8; 64]
  let rem = n - off
  var j: USize = 0usize
  while j < rem {
    blk[j] = data[off + j]
    j += 1usize
  }
  blk[rem] = 0x80u8
  var pos = rem + 1usize
  let zpad = sha256_pad_zeros(n)
  var zrem = zpad
  while pos < 64usize && zrem > 0usize {
    blk[pos] = 0u8
    pos += 1usize
    zrem -= 1usize
  }
  if pos == 64usize {
    sha256_compress(inout h, blk, ktbl)
    pos = 0usize
    while zrem > 0usize {
      blk[pos] = 0u8
      pos += 1usize
      zrem -= 1usize
    }
  }
  let bit_len = to_u64(n) * 8u64
  blk[56usize] = to_u8((bit_len >> 56u64) & 255u64)
  blk[57usize] = to_u8((bit_len >> 48u64) & 255u64)
  blk[58usize] = to_u8((bit_len >> 40u64) & 255u64)
  blk[59usize] = to_u8((bit_len >> 32u64) & 255u64)
  blk[60usize] = to_u8((bit_len >> 24u64) & 255u64)
  blk[61usize] = to_u8((bit_len >> 16u64) & 255u64)
  blk[62usize] = to_u8((bit_len >> 8u64) & 255u64)
  blk[63usize] = to_u8(bit_len & 255u64)
  sha256_compress(inout h, blk, ktbl)
  var out: [U8; 32] = [0u8; 32]
  var wi: USize = 0usize
  while wi < 8usize {
    let w = h[wi]
    out[wi * 4usize] = to_u8((w >> 24u32) & 255u32)
    out[wi * 4usize + 1usize] = to_u8((w >> 16u32) & 255u32)
    out[wi * 4usize + 2usize] = to_u8((w >> 8u32) & 255u32)
    out[wi * 4usize + 3usize] = to_u8(w & 255u32)
    wi += 1usize
  }
  out
}

fn hex_encode_32(ref dig: [U8; 32]) -> String {
  var out = Bytes.with_capacity(64usize)
  var i: USize = 0usize
  while i < 32usize {
    let b = dig[i]
    (inout out).push(hex_nibble(b >> 4u8))
    (inout out).push(hex_nibble(b & 15u8))
    i += 1usize
  }
  String.from_bytes(out)
}

fn hmac_sha256(ref key: Bytes, ref msg: Bytes, ref ktbl: [U32; 64]) -> [U8; 32] {
  var kblk = Bytes.filled(64usize, 0u8)
  if key.len() > 64usize {
    let kh = sha256_bytes(key, ktbl)
    var i: USize = 0usize
    while i < 32usize { kblk[i] = kh[i]; i += 1usize }
  } else {
    var i: USize = 0usize
    while i < key.len() { kblk[i] = key[i]; i += 1usize }
  }
  var ipad = Bytes.with_capacity(64usize + msg.len())
  var i: USize = 0usize
  while i < 64usize { (inout ipad).push(kblk[i] ^ 0x36u8); i += 1usize }
  (inout ipad).extend(msg)
  let inner = sha256_bytes(ipad, ktbl)

  var opad = Bytes.with_capacity(96usize)
  i = 0usize
  while i < 64usize { (inout opad).push(kblk[i] ^ 0x5cu8); i += 1usize }
  i = 0usize
  while i < 32usize { (inout opad).push(inner[i]); i += 1usize }
  sha256_bytes(opad, ktbl)
}

fn hmac_sha256_arr(ref key: [U8; 32], ref msg: Bytes, ref ktbl: [U32; 64]) -> [U8; 32] {
  var kb = Bytes.with_capacity(32usize)
  var i: USize = 0usize
  while i < 32usize { (inout kb).push(key[i]); i += 1usize }
  hmac_sha256(kb, msg, ktbl)
}

fn aws_sigv4_sign(
  ref secret_key: Bytes,
  ref date: Bytes,
  ref region: Bytes,
  ref service: Bytes,
  ref aws4_req: Bytes,
  ref canonical_req: Bytes,
  ref amz_date: String,
  ref scope: String,
  ref ktbl: [U32; 64]
) -> String {
  let payload_hash = hex_encode_32(sha256_bytes(canonical_req, ktbl))
  let sts = Bytes.from_string("AWS4-HMAC-SHA256\n" + amz_date + "\n" + scope + "\n" + payload_hash)
  let k_date = hmac_sha256(secret_key, date, ktbl)
  let k_region = hmac_sha256_arr(k_date, region, ktbl)
  let k_service = hmac_sha256_arr(k_region, service, ktbl)
  let k_signing = hmac_sha256_arr(k_service, aws4_req, ktbl)
  let sig = hmac_sha256_arr(k_signing, sts, ktbl)
  hex_encode_32(sig)
}

fn parse_sse_stream(ref stream: Bytes) -> (Int, U64) {
  let n = stream.len()
  var events = 0
  var hash: U64 = 14695981039346656037u64
  var pos: USize = 0usize
  var after_cr = false
  var data_len: USize = 0usize
  var gap = false
  while pos < n {
    let b0 = stream[pos]
    if after_cr && b0 == 10u8 {
      after_cr = false
      pos += 1usize
      continue
    }
    var le = pos
    while le < n && stream[le] != 10u8 && stream[le] != 13u8 {
      le += 1usize
    }
    if le == pos {
      if data_len > 0usize {
        events += 1
        hash = wrapping_mul(hash ^ to_u64(data_len), 1099511628211u64)
        data_len = 0usize
      }
      gap = false
    } else if stream[pos] != 58u8 {
      var colon = pos
      while colon < le && stream[colon] != 58u8 {
        colon += 1usize
      }
      if colon - pos == 4usize && stream[pos] == 100u8 && stream[pos + 1usize] == 97u8 && stream[pos + 2usize] == 116u8 && stream[pos + 3usize] == 97u8 {
        if colon < le && colon < 100000000usize {
          let has_sp = (colon + 1usize < le) && (stream[colon + 1usize] == 32u8)
          let vs = sse_val_start(colon, has_sp)
          if gap {
            hash = wrapping_mul(hash ^ 10u64, 1099511628211u64)
            data_len += 1usize
          }
          var i = vs
          while i < le {
            hash = wrapping_mul(hash ^ to_u64(stream[i]), 1099511628211u64)
            i += 1usize
          }
          data_len += le - vs
          gap = sse_next_gap(data_len)
        }
      }
    }
    if le < n {
      after_cr = sse_next_after_cr(stream[le])
      pos = le + 1usize
    } else {
      after_cr = false
      pos = n
    }
  }
  if data_len > 0usize {
    events += 1
    hash = wrapping_mul(hash ^ to_u64(data_len), 1099511628211u64)
  }
  (events, hash)
}

fn run_all() io -> Unit {
  let ktbl = sha256_k()

  // 1. SHA-256 64 B (50,000 iters)
  var msg64 = Bytes.with_capacity(64usize)
  var i: USize = 0usize
  while i < 64usize { (inout msg64).push(to_u8((i * 7usize + 3usize) & 255usize)); i += 1usize }
  let d64_hex = hex_encode_32(sha256_bytes(msg64, ktbl))
  let t0 = monotonic_ns()
  var acc64: U32 = 0u32
  var rep = 0
  while rep < 50000 {
    let dig = sha256_bytes(msg64, ktbl)
    acc64 = wrapping_add(acc64, to_u32(dig[0usize]))
    rep += 1
  }
  let dt64 = (monotonic_ns() - t0) / 1000u64
  println("SPEED|sha256_64b_x50k|{dt64}|{d64_hex}|{acc64}")

  // 2. SHA-256 1 MiB (16 iters)
  let sz1m: USize = 1048576usize
  var msg1m = Bytes.with_capacity(sz1m)
  i = 0usize
  while i < sz1m { (inout msg1m).push(to_u8((i * 13usize + 5usize) & 255usize)); i += 1usize }
  let d1m_hex = hex_encode_32(sha256_bytes(msg1m, ktbl))
  let t1 = monotonic_ns()
  var acc1m: U32 = 0u32
  rep = 0
  while rep < 16 {
    let dig = sha256_bytes(msg1m, ktbl)
    acc1m = wrapping_add(acc1m, to_u32(dig[0usize]))
    rep += 1
  }
  let dt1m = (monotonic_ns() - t1) / 1000u64
  println("SPEED|sha256_1mib_x16|{dt1m}|{d1m_hex}|{acc1m}")

  // 3. AWS SigV4 signing (5,000 iters)
  let secret = Bytes.from_string("AWS4wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY")
  let date = Bytes.from_string("20150830")
  let region = Bytes.from_string("us-east-1")
  let service = Bytes.from_string("iam")
  let aws4_req = Bytes.from_string("aws4_request")
  let empty_hash = hex_encode_32(sha256_bytes(Bytes.empty(), ktbl))
  let canon = Bytes.from_string(
    "GET\n/\nAction=ListUsers&Version=2010-05-08\ncontent-type:application/x-www-form-urlencoded; charset=utf-8\nhost:iam.amazonaws.com\nx-amz-date:20150830T123600Z\n\ncontent-type;host;x-amz-date\n" + empty_hash
  )
  let amz_date = "20150830T123600Z"
  let scope = "20150830/us-east-1/iam/aws4_request"
  let sig_hex = aws_sigv4_sign(secret, date, region, service, aws4_req, canon, amz_date, scope, ktbl)
  let t2 = monotonic_ns()
  var sig_acc: USize = 0usize
  rep = 0
  while rep < 5000 {
    let s = aws_sigv4_sign(secret, date, region, service, aws4_req, canon, amz_date, scope, ktbl)
    sig_acc += s.len()
    rep += 1
  }
  let dt_sig = (monotonic_ns() - t2) / 1000u64
  println("SPEED|aws_sigv4_x5k|{dt_sig}|{sig_hex}|{sig_acc}")

  // 4. 10k short SSE messages (20 iters)
  var sse_short = Bytes.with_capacity(420000usize)
  rep = 0
  while rep < 10000 {
    if (rep & 1) == 0 {
      (inout sse_short).extend("event: delta\r\ndata: {\"tok\":42}\r\n\r\n")
    } else {
      (inout sse_short).extend("data: line1\ndata:line2\n\n")
    }
    rep += 1
  }
  let t3 = monotonic_ns()
  var s4_ev = 0
  var s4_h: U64 = 0u64
  rep = 0
  while rep < 20 {
    let (ev, h) = parse_sse_stream(sse_short)
    s4_ev = ev
    s4_h = h
    rep += 1
  }
  let dt_s4 = (monotonic_ns() - t3) / 1000u64
  println("SPEED|sse_10k_short_x20|{dt_s4}|{s4_ev}|{s4_h}")

  // 5. 500 x 4 KB SSE messages (20 iters)
  var line4k = Bytes.with_capacity(4120usize)
  (inout line4k).extend("data: ")
  i = 0usize
  while i < 4096usize {
    (inout line4k).push(to_u8(97usize + (i % 26usize)))
    i += 1usize
  }
  (inout line4k).extend("\r\n\r\n")
  var sse_4k = Bytes.with_capacity(500usize * line4k.len())
  rep = 0
  while rep < 500 {
    (inout sse_4k).extend(line4k)
    rep += 1
  }
  let t4 = monotonic_ns()
  var s5_ev = 0
  var s5_h: U64 = 0u64
  rep = 0
  while rep < 20 {
    let (ev, h) = parse_sse_stream(sse_4k)
    s5_ev = ev
    s5_h = h
    rep += 1
  }
  let dt_s5 = (monotonic_ns() - t4) / 1000u64
  println("SPEED|sse_500x4k_x20|{dt_s5}|{s5_ev}|{s5_h}")
}

pub fn main() io -> Unit {
  let base_live = heap_live_count()
  run_all()
  let delta = heap_live_count() - base_live
  println("RATTLE_SPEED_OK|live_delta={delta}")
}
'''


def py_sse_ref(stream: bytes) -> tuple[int, int]:
    mask = (1 << 64) - 1
    events = 0
    h = 14695981039346656037
    n = len(stream)
    pos = 0
    after_cr = False
    data_len = 0
    gap = False
    while pos < n:
        if after_cr and stream[pos] == 10:
            after_cr = False
            pos += 1
            continue
        le = pos
        while le < n and stream[le] not in (10, 13):
            le += 1
        if le == pos:
            if data_len > 0:
                events += 1
                h = ((h ^ data_len) * 1099511628211) & mask
                data_len = 0
            gap = False
        elif stream[pos] != 58:
            colon = pos
            while colon < le and stream[colon] != 58:
                colon += 1
            if stream[pos:colon] == b"data" and colon < le:
                vs = colon + 2 if (colon + 1 < le and stream[colon + 1] == 32) else colon + 1
                if gap:
                    h = ((h ^ 10) * 1099511628211) & mask
                    data_len += 1
                for b in stream[vs:le]:
                    h = ((h ^ b) * 1099511628211) & mask
                data_len += le - vs
                gap = data_len > 0
        if le < n:
            after_cr = stream[le] == 13
            pos = le + 1
        else:
            after_cr = False
            pos = n
    if data_len > 0:
        events += 1
        h = ((h ^ data_len) * 1099511628211) & mask
    return events, h


def test_rattle_5_speed(compiler: Path, td: Path) -> tuple[int, dict[str, str]]:
    print("\n=== 3. Rattle 5 Speed Benchmarks (@forbid(unsafe), --release --strip) ===")
    rc, rep, err = run_check_contracts(compiler, td, "rattle_speed", RATTLE_SPEED_SRC)
    assert rc == 0 and rep["refuted"] == 0 and rep["proved"] >= 6, (rc, rep, err)

    src = td / "rattle_speed.swt"
    exe = td / "rattle_speed.bin"
    build_sweat(compiler, src, exe, ["--release", "--strip"])
    pt_i, rwx, nx = parse_elf64_security(exe)
    assert pt_i == 0 and rwx == 0 and nx, f"ELF security failed: {(pt_i, rwx, nx)}"
    raw_bin = exe.read_bytes()
    assert b"E2009" not in raw_bin, "expected all verified contracts in rattle_speed to elide E2009"

    out = run_bin([str(exe)], timeout=120)
    assert "RATTLE_SPEED_OK|live_delta=0" in out, out

    # Reference outputs in Python
    exp64 = hashlib.sha256(bytes((i * 7 + 3) & 255 for i in range(64))).hexdigest()
    exp1m = hashlib.sha256(bytes((i * 13 + 5) & 255 for i in range(1048576))).hexdigest()
    empty_h = hashlib.sha256(b"").hexdigest()
    canon = (
        "GET\n/\nAction=ListUsers&Version=2010-05-08\n"
        "content-type:application/x-www-form-urlencoded; charset=utf-8\n"
        "host:iam.amazonaws.com\nx-amz-date:20150830T123600Z\n\n"
        f"content-type;host;x-amz-date\n{empty_h}"
    ).encode()
    sts = (
        "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/iam/aws4_request\n"
        + hashlib.sha256(canon).hexdigest()
    ).encode()
    k_date = hmac.new(b"AWS4wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", b"20150830", hashlib.sha256).digest()
    k_reg = hmac.new(k_date, b"us-east-1", hashlib.sha256).digest()
    k_svc = hmac.new(k_reg, b"iam", hashlib.sha256).digest()
    k_sig = hmac.new(k_svc, b"aws4_request", hashlib.sha256).digest()
    exp_sig = hmac.new(k_sig, sts, hashlib.sha256).hexdigest()

    short_stream = b"".join(
        b'event: delta\r\ndata: {"tok":42}\r\n\r\n' if (i & 1) == 0 else b"data: line1\ndata:line2\n\n"
        for i in range(10000)
    )
    exp_s4_ev, exp_s4_h = py_sse_ref(short_stream)
    line4k = b"data: " + bytes(97 + (i % 26) for i in range(4096)) + b"\r\n\r\n"
    exp_s5_ev, exp_s5_h = py_sse_ref(line4k * 500)

    timings: dict[str, str] = {}
    for line in out.splitlines():
        if not line.startswith("SPEED|"):
            continue
        _, key, us_s, val, extra = line.split("|")
        us = int(us_s)
        if key == "sha256_64b_x50k":
            assert val == exp64, (val, exp64)
            per_ns = us * 1000.0 / 50000.0
            timings[key] = f"{us:,} us total ({per_ns:.1f} ns/op)"
        elif key == "sha256_1mib_x16":
            assert val == exp1m, (val, exp1m)
            ms_each = us / 16000.0
            mb_s = 16.0 / (us / 1e6)
            timings[key] = f"{us:,} us total ({ms_each:.2f} ms/MiB, {mb_s:.1f} MiB/s)"
        elif key == "aws_sigv4_x5k":
            assert val == exp_sig, (val, exp_sig)
            per_us = us / 5000.0
            timings[key] = f"{us:,} us total ({per_us:.2f} us/sign)"
        elif key == "sse_10k_short_x20":
            assert int(val) == exp_s4_ev and int(extra) == exp_s4_h, (val, extra, exp_s4_ev, exp_s4_h)
            per_ms = us / 20000.0
            timings[key] = f"{us:,} us total ({per_ms:.2f} ms / 10k msgs)"
        elif key == "sse_500x4k_x20":
            assert int(val) == exp_s5_ev and int(extra) == exp_s5_h, (val, extra, exp_s5_ev, exp_s5_h)
            per_ms = us / 20000.0
            timings[key] = f"{us:,} us total ({per_ms:.2f} ms / 500x4KB)"
        print(f"  [PASS] {key:<22} -> {timings[key]} (exact vector parity)")

    assert len(timings) == 5, f"expected 5 speed results, got {timings}"
    print(
        f"  [PASS] @forbid(unsafe) rattle_speed: proved={rep['proved']}, refuted=0, "
        f"E2009 elided, 0 PT_INTERP/0 RWX/NX, 0 heap leaks"
    )
    return 6, timings


# ---------------------------------------------------------------------------
# 4. SQLite & HTTP Server A/B Benchmark Suite
# ---------------------------------------------------------------------------
AB_BENCH_SRC = r'''@forbid(unsafe)
module r2c_ab_bench

use std.io (println)
use std.time (monotonic_ns)
use std.rt (to_int, to_usize, heap_live_count)
use std.sqlite (Db, Value)
use std.http (
  HttpRequest, HttpResponse, HttpRouter, HttpServer, HttpServerConfig,
  http_response_json, http_response_text, format_http_response_ka,
  format_http_response_ka_method, request_path_only
)
use std.net (TcpStream)
use std.thread (Thread, AtomicInt)

fn bench_sqlite() io -> Unit {
  let db = Db.open_memory() else { println("SQLITE_ERR"); return }
  db.exec("CREATE TABLE items (id INTEGER PRIMARY KEY, k INTEGER, grp INTEGER, val INTEGER)") else { return }
  db.exec("CREATE INDEX idx_items_k ON items(k)") else { return }

  let ins = db.prepare("INSERT INTO items VALUES (?, ?, ?, ?)") else { return }
  let t0 = monotonic_ns()
  db.begin() else { return }
  var i = 1
  while i <= 50000 {
    ins.bind_int(1, i)
    ins.bind_int(2, (i * 7919) % 50000)
    ins.bind_int(3, i % 64)
    ins.bind_int(4, i * 3)
    ins.run() else { return }
    ins.reset()
    i += 1
  }
  db.commit() else { return }
  let d_ins = (monotonic_ns() - t0) / 1000u64
  println("BENCH|sqlite_bulk_insert_50k|{d_ins}|50000")

  let pks = db.prepare("SELECT val FROM items WHERE id = ?") else { return }
  let t1 = monotonic_ns()
  var s_pk = 0
  i = 1
  while i <= 50000 {
    pks.bind_int(1, i)
    while (pks.next() else { false }) { s_pk += pks.int(0) }
    pks.reset()
    i += 1
  }
  let d_pk = (monotonic_ns() - t1) / 1000u64
  println("BENCH|sqlite_pk_lookup_50k|{d_pk}|{s_pk}")

  let iks = db.prepare("SELECT val FROM items WHERE k = ?") else { return }
  let t2 = monotonic_ns()
  var s_ik = 0
  i = 0
  while i < 50000 {
    iks.bind_int(1, i)
    while (iks.next() else { false }) { s_ik += iks.int(0) }
    iks.reset()
    i += 1
  }
  let d_ik = (monotonic_ns() - t2) / 1000u64
  println("BENCH|sqlite_idx_lookup_50k|{d_ik}|{s_ik}")

  let t3 = monotonic_ns()
  let rr = db.query("SELECT COUNT(*), SUM(val) FROM items WHERE k BETWEEN 10000 AND 30000", List.empty()) else { return }
  let d_rng = (monotonic_ns() - t3) / 1000u64
  let chk_rng = rr[0usize].int(0) + rr[0usize].int(1)
  println("BENCH|sqlite_range_scan_20k|{d_rng}|{chk_rng}")

  db.close()
}

fn h_ok(req: HttpRequest) -> HttpResponse {
  http_response_json(200, "{\"ok\":true,\"path\":\"" + req.path + "\"}")
}
fn h_ping(_req: HttpRequest) -> HttpResponse {
  http_response_text(200, "pong")
}
fn h_post(req: HttpRequest) -> HttpResponse {
  http_response_json(201, "{\"len\":" + String.from_int(to_int(req.body.len())) + "}")
}

fn build_router() -> HttpRouter {
  var r = HttpRouter.new()
  (inout r).get("/health", h_ping)
  (inout r).get("/api/v1/users", h_ok)
  (inout r).get("/api/v1/orders", h_ok)
  (inout r).get("/api/v1/items", h_ok)
  (inout r).get("/api/v1/metrics", h_ok)
  (inout r).get("/api/v1/status", h_ok)
  (inout r).get("/api/v1/config", h_ok)
  (inout r).get("/api/v1/search", h_ok)
  (inout r).get("/api/v1/events", h_ok)
  (inout r).get("/api/v1/sessions", h_ok)
  (inout r).get("/api/v1/tokens", h_ok)
  (inout r).get("/api/v1/profile", h_ok)
  (inout r).post("/api/v1/submit", h_post)
  (inout r).post("/api/v1/upload", h_post)
  (inout r).post("/api/v1/batch", h_post)
  (inout r).get("/ping", h_ping)
  r
}

fn bench_server() io -> Unit {
  let router = build_router()

  // 1. HttpRouter.dispatch (100k exact route dispatches + 404/405 + query strip)
  let empty_h: Map[String, String] = Map.empty()
  let reqs: List[HttpRequest] = List.from([
    HttpRequest(method: "GET", path: "/ping?t=1", headers: empty_h, body: ""),
    HttpRequest(method: "GET", path: "/api/v1/profile?fields=id,name", headers: empty_h, body: ""),
    HttpRequest(method: "POST", path: "/api/v1/batch", headers: empty_h, body: "payload"),
    HttpRequest(method: "DELETE", path: "/api/v1/users", headers: empty_h, body: ""),
    HttpRequest(method: "GET", path: "/missing/route", headers: empty_h, body: "")
  ])
  let t0 = monotonic_ns()
  var r_chk = 0
  var i = 0
  while i < 100000 {
    let resp = router.dispatch(reqs[to_usize(i % 5)])
    r_chk += resp.status + to_int(resp.body.len())
    i += 1
  }
  let d_route = (monotonic_ns() - t0) / 1000u64
  println("BENCH|server_router_100k|{d_route}|{r_chk}")

  // 2. format_http_response_ka (100k keep-alive response serializations)
  let r200 = http_response_json(200, "{\"status\":\"ok\",\"count\":42,\"items\":[1,2,3,4]}")
  let r404 = http_response_text(404, "Not Found")
  var hdr3: Map[String, String] = Map.empty()
  (inout hdr3).set("Content-Type", "application/json")
  (inout hdr3).set("X-Request-Id", "req-000123456789")
  (inout hdr3).set("Cache-Control", "no-store")
  let rcustom = HttpResponse(status: 200, status_text: "OK", headers: hdr3, body: "{\"ok\":1}")
  let t1 = monotonic_ns()
  var f_chk = 0
  i = 0
  while i < 100000 {
    let w1 = format_http_response_ka(r200, true)
    let w2 = format_http_response_ka_method(r404, true, false)
    let w3 = format_http_response_ka(rcustom, true)
    f_chk += to_int(w1.len() + w2.len() + w3.len())
    i += 1
  }
  let d_fmt = (monotonic_ns() - t1) / 1000u64
  println("BENCH|server_format_300k|{d_fmt}|{f_chk}")

  // 3. End-to-end loopback HTTP/1.1 keep-alive parse + route + format (2,000 requests)
  let srv = HttpServer.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) else { println("SRV_ERR"); return }
  let port = srv.local_port()
  let stop = AtomicInt.new(0)
  var cfg = HttpServerConfig.new()
  cfg.workers = 1usize
  cfg.max_keepalive_requests = 4096usize
  let srv_stop = stop
  let srv_router = router
  let th = Thread.start_io(fn() -> Int {
    let _ = srv.serve_concurrent(cfg, srv_stop, fn(req: HttpRequest) -> HttpResponse {
      srv_router.dispatch(req)
    })
    0
  })

  let cli = TcpStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, port) else {
    stop.store(1)
    let _ = th.join()
    srv.close()
    return
  }
  let wire_req = "GET /api/v1/profile?mode=fast HTTP/1.1\r\nHost: localhost\r\nUser-Agent: sweat-bench/1.0\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: keep-alive\r\nX-Trace-Id: abcdef0123456789\r\n\r\n"
  // Warm up 1 request to ensure accept loop is live
  let _ = cli.write_all(wire_req)
  let warm = cli.read_chunk(4096usize) else { "" }

  let t2 = monotonic_ns()
  var e2e_bytes = 0
  let batch_n = 2000
  i = 0
  while i < batch_n {
    cli.write_all(wire_req) else { break }
    let chunk = cli.read_chunk(4096usize) else { break }
    e2e_bytes += to_int(chunk.len())
    i += 1
  }
  let d_e2e = (monotonic_ns() - t2) / 1000u64
  cli.close()
  stop.store(1)
  // Poke listener once so accept wakes up promptly
  match TcpStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, port) {
    .ok(c2) { c2.close() }
    .err(_) {}
  }
  let _ = th.join()
  srv.close()
  let e2e_chk = e2e_bytes + to_int(warm.len())
  println("BENCH|server_e2e_ka_2k|{d_e2e}|{e2e_chk}")
}

pub fn main() io -> Unit {
  let base_live = heap_live_count()
  bench_sqlite()
  bench_server()
  let delta = heap_live_count() - base_live
  println("AB_BENCH_OK|live_delta={delta}")
}
'''


def parse_bench(out: str) -> dict[str, tuple[int, int]]:
    res: dict[str, tuple[int, int]] = {}
    for line in out.splitlines():
        parts = line.strip().split("|")
        if len(parts) == 4 and parts[0] == "BENCH":
            res[parts[1]] = (int(parts[2]), int(parts[3]))
    return res


def run_ab_median(exe: Path, runs: int = 3) -> dict[str, tuple[int, int]]:
    samples: dict[str, list[int]] = {}
    chks: dict[str, int] = {}
    for _ in range(runs):
        out = run_bin([str(exe)], timeout=180)
        assert "AB_BENCH_OK|live_delta=0" in out, f"leak or error in {exe}:\n{out}"
        parsed = parse_bench(out)
        for k, (us, chk) in parsed.items():
            samples.setdefault(k, []).append(us)
            if k in chks:
                assert chks[k] == chk, f"checksum mismatch on {k}: {chks[k]} vs {chk}"
            chks[k] = chk
    return {k: (sorted(vs)[len(vs) // 2], chks[k]) for k, vs in samples.items()}


def test_ab_benchmarks(compiler: Path, baseline: Path | None, td: Path) -> int:
    print("\n=== 4. SQLite & HTTP Server A/B Benchmarks (median of 3 runs, 0 leaks) ===")
    src = td / "r2c_ab_bench.swt"
    src.write_text(AB_BENCH_SRC, encoding="utf-8")
    new_bin = td / "ab_new"
    build_sweat(compiler, src, new_bin, ["--release"])
    pt_i, rwx, nx = parse_elf64_security(new_bin)
    assert pt_i == 0 and rwx == 0 and nx
    new_res = run_ab_median(new_bin, runs=3)

    if baseline is not None:
        assert baseline.exists(), f"baseline compiler not found: {baseline}"
        base_bin = td / "ab_base"
        build_sweat(baseline, src, base_bin, ["--release"])
        base_res = run_ab_median(base_bin, runs=3)

        print(f"{'Benchmark':<28} | {'Baseline (us)':>14} | {'New (us)':>14} | {'Speedup':>9}")
        print("-" * 74)
        for name, (new_us, new_chk) in new_res.items():
            base_us, base_chk = base_res[name]
            assert base_chk == new_chk, f"A/B checksum mismatch on {name}: {base_chk} vs {new_chk}"
            sp = base_us / max(1, new_us)
            print(f"{name:<28} | {base_us:14,d} | {new_us:14,d} | {sp:8.2f}x")
    else:
        print(f"{'Benchmark':<28} | {'Time (us)':>14} | {'Checksum':>16}")
        print("-" * 64)
        for name, (new_us, new_chk) in new_res.items():
            print(f"{name:<28} | {new_us:14,d} | {new_chk:16d}")
    print("  [PASS] SQLite & HTTP Server benchmarks: exact parity + 0 heap leaks")
    return 1


def main() -> int:
    ap = argparse.ArgumentParser(description="Round 2-C Static Contract Verifier, SQLite & Server Suite")
    ap.add_argument("--compiler", type=Path, default=DEFAULT_COMPILER)
    ap.add_argument("--bench", action="store_true", help="Run SQLite & Server benchmarks")
    ap.add_argument("--baseline", type=Path, default=None, help="Baseline compiler for A/B comparison")
    args = ap.parse_args()

    compiler = args.compiler.resolve()
    assert compiler.exists(), f"compiler not found: {compiler}"

    total_passed = 0
    with tempfile.TemporaryDirectory(prefix="sweat_r2c_") as td_s:
        td = Path(td_s)
        total_passed += test_rattle_6_contracts(compiler, td)
        total_passed += test_verifier_soundness_and_context(compiler, td)
        p3, _ = test_rattle_5_speed(compiler, td)
        total_passed += p3
        if args.bench or args.baseline is not None:
            total_passed += test_ab_benchmarks(compiler, args.baseline.resolve() if args.baseline else None, td)

    print(f"\n=== ROUND 2-C SUITE COMPLETE: {total_passed} checks passed, 0 failed ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
