#!/usr/bin/env python3
"""Campaign 9, Track C-1: AArch64 & WASM32 Next-Level Speed & Code Density
Verification & A/B Benchmark Suite.

Verifies:
  1. Hard size & security invariants:
     - examples/hello --release --strip: exact 792 B (AArch64), exact 840 B (x86-64),
       <= 226 B (WASM32), 0 PT_INTERP, 0 RWX, NX PT_GNU_STACK.
     - add.wasm <= 79 B, chess.wasm < 10,000 B (beating Clang -O3 10,927 B),
       0 return_call (0x12) / return_call_indirect (0x13) opcodes.
  2. Byte-Set SIMD Exactness & Codegen Proof (AArch64 NEON `tbl` & WASM32 `i8x16.swizzle`):
     - Exhaustive parity across all 256 byte values (0x00..0xFF) and lengths 0..137.
     - count (normal ASCII, ASCII-complement, step_k > 1, `c in [...]`, `match`),
       any (early return & flag+break), and all (`while i < n`) over String,
       StringView, List[U8]/Bytes, and [U8; N].
     - Bit-exact parity across x86-64 --release, AArch64 (--release, --release --no-simd,
       --no-opt) under QEMU, and WASM32 (--release, --release --no-simd, --no-opt) under Node.
     - Objdump/bytecode verification: `tbl` + `uaddlv` on AArch64 (0 under --no-simd),
       `i8x16.swizzle` (0xfd 0x0e) on WASM32 (0 under --no-simd).
  3. AArch64 Stack-Slot Ordering, Branchless Bit-Test Membership, Immediate `for ... by K`
     Step, Signed `% const` Slow-Path Hoisting, and Sound Overflow-Check Elision:
     - Objdump proofs + bit-exact runtime parity across all edge cases (Int.min, Int.max,
       U64.max, negative dividends, negative ranges, all 256 bytes).
  4. Zero-Unsoundness Trap Preservation (BOTH AArch64 & WASM32):
     - Unsigned underflow `to_u64(0u8) - 1u64`, narrow `200u8 + 100u8`, accumulator overflow
       inside SIMD byte-set loop (with exact SWLN line on AArch64!), non-positive step
       (`by 0`, `by -3`), `Int.min / -1`, `x / 0`, and OOB `byte_at` all still trap.
  5. Before vs After `/tmp/sweat-pre-c9` A/B Benchmarks:
     - WASM32: chess.wasm size + sp5/kw4 speed, add.wasm, hello.wasm, byte-set SIMD speedups.
     - AArch64: stripped sizes (hello, sgrep, tase-httpd, compiler) & QEMU speedups on
       NEON `tbl` byte-set and hoisted `% const` / immediate-step loops.
"""
import argparse
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_COMPILER = os.path.join(ROOT, "build", "sweat-stage2")
DEFAULT_BASELINE = "/tmp/sweat-pre-c9"

sys.path.insert(0, os.path.join(ROOT, "tests"))
import test_wasm_l4_speed_size as l4
from test_wave11_wasm_opt import parse_wasm_sections, read_uleb

passed = 0
failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}" + (f" ({detail})" if detail else ""))
    else:
        failed += 1
        print(f"  [FAIL] {name}" + (f" ({detail})" if detail else ""))


def run_cmd(cmd, timeout=180):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def find_qemu_a64():
    return shutil.which("qemu-aarch64") or shutil.which("qemu-aarch64-static")


def find_objdump():
    return shutil.which("llvm-objdump") or shutil.which("aarch64-linux-gnu-objdump")


def run_wasi(wasm_path, args=None, timeout=60):
    argv_js = ["prog"] + (args or [])
    js = f"""
const fs = require("fs");
const {{ WASI }} = require("wasi");
const wasi = new WASI({{ version: "preview1", args: {argv_js!r} }});
const mod = new WebAssembly.Module(fs.readFileSync({wasm_path!r}));
const inst = new WebAssembly.Instance(mod, wasi.getImportObject());
wasi.start(inst);
"""
    return run_cmd(["node", "-e", js], timeout=timeout)


def check_wasm_portable(raw, label):
    secs = dict(parse_wasm_sections(raw))
    csec = secs.get(10, b"")
    cnt, pos = read_uleb(csec, 0)
    bad = 0
    for _ in range(cnt):
        bsz, pos = read_uleb(csec, pos)
        body = csec[pos:pos + bsz]
        pos += bsz
        # Decode local decls first, then check no 0x12/0x13 outside immediates isn't trivial,
        # so rely on l4's strict verifier or opcode walk from test_c8_r1_wasm_r3.
    from test_c8_r1_wasm_r3 import assert_portable_mvp_simd
    try:
        assert_portable_mvp_simd(raw, label)
        check(f"{label}: portable MVP+SIMD128 (0 return_call 0x12/0x13)", True)
    except AssertionError as e:
        check(f"{label}: portable MVP+SIMD128 (0 return_call 0x12/0x13)", False, str(e))


def check_elf_security(path, label):
    r = run_cmd(["readelf", "-lW", path])
    out = r.stdout
    ok = (
        r.returncode == 0
        and "INTERP" not in out
        and not any("RWE" in ln for ln in out.splitlines() if "LOAD" in ln)
        and any("GNU_STACK" in ln and "RW " in ln and "RWE" not in ln for ln in out.splitlines())
    )
    check(f"{label}: 0 PT_INTERP, 0 RWX, NX PT_GNU_STACK", ok)


def disasm_fn(objdump, bin_path, substr):
    r = run_cmd([objdump, "-d", "--no-show-raw-insn", bin_path])
    if r.returncode != 0:
        r = run_cmd([objdump, "-d", bin_path])
    assert r.returncode == 0, r.stderr
    lines = r.stdout.splitlines()
    collecting = False
    out = []
    for line in lines:
        if re.match(r"^[0-9a-f]+\s+<.*>:$", line):
            collecting = substr in line
        if collecting:
            out.append(line)
    return "\n".join(out)


def count_wasm_swizzle(wasm_bytes):
    """Count exact `i8x16.swizzle` (0xfd 0x0e) occurrences in code section bodies."""
    secs = dict(parse_wasm_sections(wasm_bytes))
    csec = secs.get(10, b"")
    if not csec:
        return 0
    cnt, pos = read_uleb(csec, 0)
    total = 0
    for _ in range(cnt):
        bsz, pos = read_uleb(csec, pos)
        body = csec[pos:pos + bsz]
        pos += bsz
        total += body.count(b"\xfd\x0e")
    return total


# =============================================================================
# 1. Exhaustive Byte-Set SIMD Parity Suite (0x00..0xFF, lengths 0..137)
# =============================================================================
BYTESET_PARITY_SRC = r"""module byteset_parity
use std.io (println)
use std.rt (to_int, to_u8, to_usize)

@inline(never)
fn count_vowels_for(ref s: String) -> Int {
  var c = 0
  for i in 0usize..s.len() {
    let b = s.byte_at(i)
    if b == 97u8 || b == 101u8 || b == 105u8 || b == 111u8 || b == 117u8 ||
       b == 65u8 || b == 69u8 || b == 73u8 || b == 79u8 || b == 85u8 {
      c += 1
    }
  }
  c
}

@inline(never)
fn count_non_ws_complement(ref s: String) -> Int {
  var c = 0
  for i in 0usize..s.len() {
    let b = s.byte_at(i)
    if b != 9u8 && b != 10u8 && b != 13u8 && b != 32u8 {
      c += 1
    }
  }
  c
}

@inline(never)
fn count_in_set_weighted(ref b: List[U8]) -> Int {
  var c = 0
  for x in b {
    if x in [9u8, 10u8, 13u8, 32u8, 44u8, 59u8] {
      c += 3
    }
  }
  c
}

@inline(never)
fn count_match_digits_arr(ref a: [U8; 137]) -> Int {
  var c = 0
  for x in a {
    if (match x {
      48u8 | 49u8 | 50u8 | 51u8 | 52u8 | 53u8 | 54u8 | 55u8 | 56u8 | 57u8 { true }
      _ { false }
    }) {
      c += 1
    }
  }
  c
}

@inline(never)
fn count_view_alpha(ref sv: StringView) -> Int {
  var c = 0
  for i in 0..to_int(sv.len()) {
    let b = sv.index(i)
    if (b >= 97 && b <= 122) || (b >= 65 && b <= 90) {
      c += 1
    }
  }
  c
}

@inline(never)
fn any_ctrl_bytes(ref b: List[U8]) -> Bool {
  for x in b {
    if x == 0u8 || x == 10u8 || x == 13u8 || x == 9u8 { return true }
  }
  false
}

@inline(never)
fn any_high_or_bang(ref b: List[U8]) -> Bool {
  var found = false
  for i in 0usize..b.len() {
    let c = b[i]
    if c >= 128u8 || c == 33u8 {
      found = true
      break
    }
  }
  found
}

@inline(never)
fn all_ident_while(ref s: String) -> Bool {
  var i: USize = 0usize
  let n = s.len()
  while i < n {
    let ch = s.byte_at(i)
    if !(ch >= 97u8 && ch <= 122u8) && !(ch >= 65u8 && ch <= 90u8) && !(ch >= 48u8 && ch <= 57u8) && ch != 95u8 {
      return false
    }
    i += 1usize
  }
  true
}

fn main() io -> Unit {
  // 1. Test ALL 256 byte values (0x00..0xFF) in List[U8]
  var all256: List[U8] = []
  for i in 0..256 {
    all256.push(to_u8(i))
  }
  let w256 = count_in_set_weighted(all256)
  let ac256 = any_ctrl_bytes(all256)
  let ah256 = any_high_or_bang(all256)
  println("all256:{w256}:{ac256}:{ah256}")

  // 2. Test EVERY length 0..137 on String, StringView, and List[U8]
  let pat = "aAbB09_ \t\n\r,;xyzAEIOUaeiou!0123456789_HelloWorld_QuickBrownFox_0123456789_aAbB09_ \t\n\r,;xyzAEIOUaeiou!0123456789_HelloWorld_QuickBrownFox_0123456789_"
  let id_pat = "AlphaBetaGamma0123456789_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789_AlphaBetaGamma0123456789_abcdefghijklmnopqrstuvwxyz0123456789"
  var sum_v = 0
  var sum_nws = 0
  var sum_w = 0
  var sum_va = 0
  var sum_ac = 0
  var sum_ah = 0
  var sum_id = 0
  for len in 0..138 {
    let s = pat.slice(0usize, to_usize(len))
    sum_v = ((sum_v * 31) & 0x7fffffff) + count_vowels_for(s)
    sum_nws = ((sum_nws * 31) & 0x7fffffff) + count_non_ws_complement(s)
    let sv = s.view(0usize, s.len())
    sum_va = ((sum_va * 31) & 0x7fffffff) + count_view_alpha(sv)
    var bl: List[U8] = []
    for k in 0..len {
      bl.push(to_u8((k * 17 + len * 7) & 255))
    }
    sum_w = ((sum_w * 31) & 0x7fffffff) + count_in_set_weighted(bl)
    if any_ctrl_bytes(bl) { sum_ac += len + 1 }
    if any_high_or_bang(bl) { sum_ah += len + 1 }
    let sid = id_pat.slice(0usize, to_usize(len))
    if all_ident_while(sid) { sum_id += len + 1 }
  }
  println("lens:{sum_v}:{sum_nws}:{sum_w}:{sum_va}:{sum_ac}:{sum_ah}:{sum_id}")

  // 3. Single-position trigger test across every offset 0..64 (catching every lane 0..15)
  var pos_hash = 0
  for pos in 0..65 {
    var bl: List[U8] = []
    for k in 0..65 {
      bl.push(if k == pos { 10u8 } else { 65u8 })
    }
    if any_ctrl_bytes(bl) { pos_hash += pos + 1 }
    // Also test non-ASCII byte (0x80..0xFF) at every lane 0..64
    var bl2: List[U8] = []
    for k in 0..65 {
      bl2.push(if k == pos { to_u8(128 + (pos & 127)) } else { 65u8 })
    }
    if any_high_or_bang(bl2) { pos_hash += (pos + 1) * 3 }
    if any_ctrl_bytes(bl2) { pos_hash += 999999 }
  }
  // 4. Non-zero start StringView slice + fixed [U8; 137] array
  let sv_mid = pat.view(7usize, 97usize)
  let va_mid = count_view_alpha(sv_mid)
  var arr: [U8; 137] = [0u8; 137]
  for k in 0..137 {
    arr[k] = to_u8((k * 13 + 35) & 255)
  }
  let ad = count_match_digits_arr(arr)
  // 5. All-ident miss at every lane 0..40
  var id_miss = 0
  for pos in 0..41 {
    let prefix = id_pat.slice(0usize, to_usize(pos))
    let suffix = id_pat.slice(to_usize(pos + 1), 41usize)
    let bad = prefix + "!" + suffix
    if !all_ident_while(bad) { id_miss += pos + 1 }
  }
  println("pos:{pos_hash}:{va_mid}:{ad}:{id_miss}")
}
"""


# =============================================================================
# 2. AArch64 Density & Speed Feature Parity + Objdump Proofs
# =============================================================================
A64_FEATURES_SRC = r"""module a64_features
use std.io (println)
use std.rt (to_int, to_u8, to_u64, to_usize, ctz)

// Stack-slot ordering: large 1024 B array declared FIRST, scalars AFTER.
@inline(never)
fn test_slot_order(n: Int) -> Int {
  var big: [U8; 1024] = [0u8; 1024]
  var a = n + 1
  var b = n + 2
  var c = n + 3
  var d = n + 4
  var e = n + 5
  var f = n + 6
  big[0] = to_u8(a & 255)
  big[512] = to_u8(b & 255)
  big[1023] = to_u8(c & 255)
  a + b + c + d + e + f + to_int(big[0]) + to_int(big[512]) + to_int(big[1023])
}

// Compact branchless bit-test membership (OR, negated AND, `in [...]`)
@inline(never)
fn test_bittest_or(x: U8) -> Bool {
  x == 9u8 || x == 10u8 || x == 13u8 || x == 32u8
}

@inline(never)
fn test_bittest_and_ne(x: U8) -> Int {
  if x != 9u8 && x != 10u8 && x != 13u8 && x != 32u8 {
    return 1
  }
  0
}

@inline(never)
fn test_bittest_in(x: U8) -> Int {
  if x in [44u8, 58u8, 59u8, 61u8] {
    return 7
  }
  0
}

// Immediate constant `for ... by K` step (small, large, inclusive, signed, unsigned, max-boundary)
@inline(never)
fn test_step_loops(n: Int, dyn_step: Int) -> Int {
  var s = 0
  for i in 0..n by 3 {
    s += i
  }
  for i in 0..=n by 7 {
    s += i
  }
  for i in -20..=20 by 7 {
    s += i * 2
  }
  for i in 0..20000 by 5000 {
    s += i
  }
  for _ in 0..n by dyn_step {
    s += 1
  }
  // Boundary near Int.max (must NOT overflow!)
  let hi = 9223372036854775807
  let lo = hi - 10
  for i in lo..=hi by 4 {
    s += (i - lo)
  }
  // Boundary near U64.max (must NOT overflow!)
  let uhi = 18446744073709551615u64
  let ulo = uhi - 10u64
  var us: U64 = 0u64
  for u in ulo..=uhi by 4u64 {
    us += (u - ulo)
  }
  s + to_int(us)
}

// Sound overflow-check elision on U8 +/- const in 64-bit & bounded `count += 1`
@inline(never)
fn test_sound_elide(ref b: List[U8]) -> Int {
  var cnt = 0
  var acc = 0
  for i in 0usize..b.len() {
    let v = b[i]
    acc = acc + (to_int(v) - 48) + (to_int(v) + 1)
    if v >= 48u8 && v <= 57u8 {
      cnt += 1
    }
  }
  var uacc: U64 = 0u64
  for i in 0usize..b.len() {
    uacc = uacc + (to_u64(b[i]) + 1u64)
  }
  cnt * 1000 + acc + to_int(uacc & 0xffffu64) + (to_int(ctz(0x100u64)) + 1)
}

// Compact signed `% const` slow-path hoisting (fast [0, 2d) + slow negative & >= 2d & Int.min)
@inline(never)
fn test_signed_rem_loop(n: Int) -> Int {
  var x = 1
  for _ in 0..n {
    x = (x + 37) % 1009
  }
  var y = 3
  for _ in 0..1000 {
    y = (y + 12345) % 1000003
  }
  var neg_acc = 0
  for i in -50..50 {
    neg_acc += (i * 100) % 7
    neg_acc += (i * 500) % 1009
  }
  // Test Int.min % const (must hit exact slow path with zero overflow!)
  var imin = -9223372036854775807 - 1
  var m7 = 0
  var m1009 = 0
  for _ in 0..2 {
    m7 = imin % 7
    m1009 = imin % 1009
  }
  // Compound %= in loop
  var cr = 5000
  for _ in 0..10 {
    cr += 1337
    cr %= 1009
  }
  x + y + neg_acc + m7 + m1009 + cr
}

fn main() io -> Unit {
  println("slot={test_slot_order(10)}")
  var bt1 = 0
  var bt2 = 0
  var bt3 = 0
  for i in 0..256 {
    let b = to_u8(i)
    if test_bittest_or(b) { bt1 += i + 1 }
    bt2 += test_bittest_and_ne(b) * (i + 1)
    bt3 += test_bittest_in(b) * (i + 1)
  }
  println("bt={bt1}:{bt2}:{bt3}")
  println("step={test_step_loops(55, 4)}")
  var buf: List[U8] = []
  for i in 0..100 {
    buf.push(to_u8(32 + (i % 80)))
  }
  println("elide={test_sound_elide(buf)}")
  println("rem={test_signed_rem_loop(5000)}")
}
"""


# =============================================================================
# 3. Negative Soundness Trap Preservation Suite (BOTH AArch64 & WASM32)
# =============================================================================
TRAP_CASES = [
    (
        "u8_sub_underflow",
        "overflow",
        r"""module trap_u8_sub
use std.rt (to_u64)
@inline(never)
fn f(b: U8) -> U64 {
  to_u64(b) - 1u64
}
fn main() -> Unit {
  let _ = f(0u8)
}
""",
    ),
    (
        "u8_add_overflow",
        "overflow",
        r"""module trap_u8_add
@inline(never)
fn f(a: U8, b: U8) -> U8 {
  a + b
}
fn main() -> Unit {
  let _ = f(200u8, 100u8)
}
""",
    ),
    (
        "byteset_acc_overflow",
        "overflow",
        r"""module trap_bs_acc
use std.io (println)
@inline(never)
fn f(ref s: String) -> Int {
  var c = 9223372036854775805
  for i in 0usize..s.len() {
    let b = s.byte_at(i)
    if b == 97u8 || b == 101u8 || b == 105u8 || b == 111u8 || b == 117u8 {
      c += 1
    }
  }
  c
}
fn main() io -> Unit {
  let r = f("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
  println("{r}")
}
""",
    ),
    (
        "step_zero",
        "panic",
        r"""module trap_step0
@inline(never)
fn f(n: Int, step: Int) -> Int {
  var s = 0
  for i in 0..n by step {
    s += i
  }
  s
}
fn main() -> Unit {
  let _ = f(10, 0)
}
""",
    ),
    (
        "step_neg",
        "panic",
        r"""module trap_step_neg
@inline(never)
fn f(n: Int, step: Int) -> Int {
  var s = 0
  for i in 0..n by step {
    s += i
  }
  s
}
fn main() -> Unit {
  let _ = f(10, -3)
}
""",
    ),
    (
        "div_min_neg1",
        "overflow",
        r"""module trap_div_ovf
@inline(never)
fn f(a: Int, b: Int) -> Int {
  a / b
}
fn main() -> Unit {
  let imin = -9223372036854775807 - 1
  let _ = f(imin, -1)
}
""",
    ),
    (
        "byteset_oob_hi",
        "out of bounds",
        r"""module trap_bs_oob
@inline(never)
fn f(ref s: String, hi: USize) -> Int {
  var c = 0
  for i in 0usize..hi {
    let b = s.byte_at(i)
    if b == 97u8 || b == 101u8 { c += 1 }
  }
  c
}
fn main() -> Unit {
  let _ = f("aaaaaaaaaaaaaaaaaaaa", 25usize)
}
""",
    ),
]


# =============================================================================
# 4. Benchmarks (WASM32 byte-set + AArch64 NEON tbl & modular/step loops)
# =============================================================================
BENCH_BYTESET_SRC = r"""module bench_byteset
use std.io (println)

@inline(never)
fn bench_vowels(ref s: String) -> Int {
  var c = 0
  for i in 0usize..s.len() {
    let b = s.byte_at(i)
    if b == 97u8 || b == 101u8 || b == 105u8 || b == 111u8 || b == 117u8 ||
       b == 65u8 || b == 69u8 || b == 73u8 || b == 79u8 || b == 85u8 {
      c += 1
    }
  }
  c
}

@inline(never)
fn bench_any_ctrl(ref b: List[U8]) -> Bool {
  for x in b {
    if x == 0u8 || x == 10u8 || x == 13u8 || x == 9u8 { return true }
  }
  false
}

@inline(never)
fn bench_all_ident(ref s: String) -> Bool {
  var i: USize = 0usize
  let n = s.len()
  while i < n {
    let ch = s.byte_at(i)
    if !(ch >= 97u8 && ch <= 122u8) && !(ch >= 65u8 && ch <= 90u8) && !(ch >= 48u8 && ch <= 57u8) && ch != 95u8 {
      return false
    }
    i += 1usize
  }
  true
}

fn main() io -> Unit {
  var s = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789__"
  for _ in 0..10 {
    s = s + s
  }
  var buf: List[U8] = []
  for i in 0usize..s.len() {
    buf.push(s.byte_at(i))
  }
  var acc = 0
  for _ in 0..200 {
    acc += bench_vowels(s)
    if bench_any_ctrl(buf) { acc += 1 }
    if bench_all_ident(s) { acc += 1 }
  }
  println("{acc}")
}
"""

BENCH_MOD_STEP_SRC = r"""module bench_mod_step
use std.io (println)

@inline(never)
fn bench_mod_const(n: Int) -> Int {
  var x = 1
  for _ in 0..n {
    x = (x + 37) % 1009
  }
  x
}

@inline(never)
fn bench_step_cnt(n: Int) -> Int {
  var c = 0
  for i in 0..n by 3 {
    if (i & 1) == 0 { c += 1 }
  }
  c
}

@inline(never)
fn bench_mod_dyn(n: Int, init: Int, step: Int) -> Int {
  var x = init
  for _ in 0..n {
    x = (x + step) % 1009
  }
  x
}

fn main() io -> Unit {
  let a = bench_mod_const(30000000)
  let b = bench_step_cnt(30000000)
  let c = bench_mod_dyn(5000000, 1, 37)
  println("{a}:{b}:{c}")
}
"""

ADD_WASM_SRC = """@export
fn add(a: I32, b: I32) -> I32 {
  a + b
}
"""


def time_cmd_median(cmd, runs=5):
    times = []
    out = ""
    for _ in range(runs):
        t0 = time.perf_counter()
        r = run_cmd(cmd)
        dt = (time.perf_counter() - t0) * 1000.0
        assert r.returncode == 0, f"cmd failed: {cmd}\n{r.stderr}"
        out = r.stdout.strip()
        times.append(dt)
    return statistics.median(times), out


def time_wasi_median(wasm_path, runs=5):
    js = f"""
const fs = require("fs");
const {{ performance }} = require("perf_hooks");
const {{ WASI }} = require("wasi");
const bytes = fs.readFileSync({wasm_path!r});
const mod = new WebAssembly.Module(bytes);
const times = [];
for (let r = 0; r < {runs + 2}; r++) {{
  const wasi = new WASI({{ version: "preview1" }});
  const t0 = performance.now();
  const inst = new WebAssembly.Instance(mod, wasi.getImportObject());
  wasi.start(inst);
  const dt = performance.now() - t0;
  if (r >= 2) times.push(dt);
}}
times.sort((a, b) => a - b);
console.error("MEDIAN_MS=" + times[Math.floor(times.length / 2)].toFixed(2));
"""
    r = run_cmd(["node", "-e", js])
    assert r.returncode == 0, r.stderr
    m = re.search(r"MEDIAN_MS=([0-9.]+)", r.stderr)
    assert m, r.stderr
    return float(m.group(1)), r.stdout.splitlines()[0].strip() if r.stdout.strip() else ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=DEFAULT_COMPILER)
    ap.add_argument("--baseline", default=DEFAULT_BASELINE)
    args = ap.parse_args()

    qemu = find_qemu_a64()
    objdump = find_objdump()
    assert qemu, "qemu-aarch64 / qemu-aarch64-static not found"
    assert objdump, "llvm-objdump not found"

    print(f"=== Campaign 9 Track C-1: AArch64 & WASM32 Boost Suite ({args.compiler}) ===")

    with tempfile.TemporaryDirectory(prefix="sweat_c9_c1_") as td:
        # ------------------------------------------------------------------
        # 1. Hard Size & Security Invariants
        # ------------------------------------------------------------------
        print("\n=== 1. Hard Size & Security Invariants ===")
        hello_dir = os.path.join(ROOT, "examples", "hello")
        h_a64 = os.path.join(td, "hello_a64")
        h_x64 = os.path.join(td, "hello_x64")
        h_wasm = os.path.join(td, "hello.wasm")
        add_swt = os.path.join(td, "add.swt")
        add_wasm = os.path.join(td, "add.wasm")
        with open(add_swt, "w") as f:
            f.write(l4.MIN_ADD_SRC)

        r1 = run_cmd([args.compiler, "build", "--no-cache", hello_dir, "--target", "aarch64-linux", "--release", "--strip", "-o", h_a64])
        r2 = run_cmd([args.compiler, "build", "--no-cache", hello_dir, "--release", "--strip", "-o", h_x64])
        r3 = run_cmd([args.compiler, "build", "--no-cache", hello_dir, "--target", "wasm32", "--release", "-o", h_wasm])
        r4 = run_cmd([args.compiler, "build", "--no-cache", add_swt, "--target", "wasm32", "--release", "-o", add_wasm])
        check("examples/hello AArch64 exact 792 B", r1.returncode == 0 and os.path.getsize(h_a64) == 792, f"{os.path.getsize(h_a64) if r1.returncode==0 else -1} B")
        check("examples/hello x86-64 exact 840 B", r2.returncode == 0 and os.path.getsize(h_x64) == 840, f"{os.path.getsize(h_x64) if r2.returncode==0 else -1} B")
        check("examples/hello WASM32 <= 226 B", r3.returncode == 0 and os.path.getsize(h_wasm) <= 226, f"{os.path.getsize(h_wasm) if r3.returncode==0 else -1} B")
        check("add.wasm <= 79 B", r4.returncode == 0 and os.path.getsize(add_wasm) <= 79, f"{os.path.getsize(add_wasm) if r4.returncode==0 else -1} B")
        check_elf_security(h_a64, "hello_a64")
        check_elf_security(h_x64, "hello_x64")
        check_wasm_portable(open(h_wasm, "rb").read(), "hello.wasm")
        check_wasm_portable(open(add_wasm, "rb").read(), "add.wasm")

        # ------------------------------------------------------------------
        # 2. Byte-Set SIMD Exhaustive Parity (0x00..0xFF, lengths 0..137)
        # ------------------------------------------------------------------
        print("\n=== 2. Byte-Set SIMD Exactness (AArch64 NEON `tbl` & WASM32 `i8x16.swizzle`) ===")
        bs_swt = os.path.join(td, "byteset_parity.swt")
        with open(bs_swt, "w") as f:
            f.write(BYTESET_PARITY_SRC)

        bs_x64 = os.path.join(td, "bs_x64")
        assert run_cmd([args.compiler, "build", "--no-cache", bs_swt, "--release", "-o", bs_x64]).returncode == 0
        ref_out = run_cmd([bs_x64]).stdout
        check("x86-64 reference output produced", len(ref_out.splitlines()) == 3, ref_out.strip().replace("\n", " | "))

        a64_cfgs = [
            ("a64_rel", ["--target", "aarch64-linux", "--release"]),
            ("a64_nosimd", ["--target", "aarch64-linux", "--release", "--no-simd"]),
            ("a64_noopt", ["--target", "aarch64-linux", "--no-opt"]),
        ]
        a64_bins = {}
        for cname, fl in a64_cfgs:
            bp = os.path.join(td, f"bs_{cname}")
            rb = run_cmd([args.compiler, "build", "--no-cache", bs_swt, *fl, "-o", bp])
            check(f"byteset [{cname}] builds", rb.returncode == 0, rb.stderr[:160])
            if rb.returncode == 0:
                a64_bins[cname] = bp
                rr = run_cmd([qemu, bp])
                check(f"byteset [{cname}] bit-exact parity vs x86-64", rr.returncode == 0 and rr.stdout == ref_out,
                      f"rc={rr.returncode}")

        if "a64_rel" in a64_bins and "a64_nosimd" in a64_bins:
            asm_rel = run_cmd([objdump, "-d", "--no-show-raw-insn", a64_bins["a64_rel"]]).stdout
            asm_ns = run_cmd([objdump, "-d", "--no-show-raw-insn", a64_bins["a64_nosimd"]]).stdout
            n_tbl_rel = len(re.findall(r"\btbl\b", asm_rel))
            n_uaddlv_rel = len(re.findall(r"\buaddlv\b", asm_rel))
            n_tbl_ns = len(re.findall(r"\btbl\b", asm_ns))
            check("AArch64 --release emits NEON `tbl` + `uaddlv`", n_tbl_rel >= 12 and n_uaddlv_rel >= 4,
                  f"tbl={n_tbl_rel}, uaddlv={n_uaddlv_rel}")
            check("AArch64 --release --no-simd emits 0 `tbl`", n_tbl_ns == 0, f"tbl={n_tbl_ns}")

        wasm_cfgs = [
            ("wasm_rel", ["--target", "wasm32", "--release"]),
            ("wasm_nosimd", ["--target", "wasm32", "--release", "--no-simd"]),
            ("wasm_noopt", ["--target", "wasm32", "--no-opt"]),
        ]
        wasm_bins = {}
        for cname, fl in wasm_cfgs:
            wp = os.path.join(td, f"bs_{cname}.wasm")
            rb = run_cmd([args.compiler, "build", "--no-cache", bs_swt, *fl, "-o", wp])
            check(f"byteset [{cname}] builds", rb.returncode == 0, rb.stderr[:160])
            if rb.returncode == 0:
                wasm_bins[cname] = open(wp, "rb").read()
                rr = run_wasi(wp)
                check(f"byteset [{cname}] bit-exact parity vs x86-64", rr.returncode == 0 and rr.stdout == ref_out,
                      f"rc={rr.returncode}")
                check_wasm_portable(wasm_bins[cname], f"byteset_{cname}")

        if "wasm_rel" in wasm_bins and "wasm_nosimd" in wasm_bins:
            n_swz_rel = count_wasm_swizzle(wasm_bins["wasm_rel"])
            n_swz_ns = count_wasm_swizzle(wasm_bins["wasm_nosimd"])
            check("WASM32 --release emits `i8x16.swizzle` (0xfd 0x0e)", n_swz_rel >= 12, f"swizzle={n_swz_rel}")
            check("WASM32 --release --no-simd emits 0 `i8x16.swizzle`", n_swz_ns == 0, f"swizzle={n_swz_ns}")

        # ------------------------------------------------------------------
        # 3. AArch64 Density & Speed Feature Parity + Objdump Proofs
        # ------------------------------------------------------------------
        print("\n=== 3. AArch64 Stack-Slot Ordering, Bit-Test, Immediate Step, Elision & Hoisted `% const` ===")
        f_swt = os.path.join(td, "a64_features.swt")
        with open(f_swt, "w") as f:
            f.write(A64_FEATURES_SRC)

        f_x64 = os.path.join(td, "f_x64")
        f_a64 = os.path.join(td, "f_a64")
        f_a64_no = os.path.join(td, "f_a64_no")
        f_wasm = os.path.join(td, "f_wasm.wasm")
        f_wasm_no = os.path.join(td, "f_wasm_no.wasm")
        assert run_cmd([args.compiler, "build", "--no-cache", f_swt, "--release", "-o", f_x64]).returncode == 0
        assert run_cmd([args.compiler, "build", "--no-cache", f_swt, "--target", "aarch64-linux", "--release", "-o", f_a64]).returncode == 0
        assert run_cmd([args.compiler, "build", "--no-cache", f_swt, "--target", "aarch64-linux", "--no-opt", "-o", f_a64_no]).returncode == 0
        assert run_cmd([args.compiler, "build", "--no-cache", f_swt, "--target", "wasm32", "--release", "-o", f_wasm]).returncode == 0
        assert run_cmd([args.compiler, "build", "--no-cache", f_swt, "--target", "wasm32", "--no-opt", "-o", f_wasm_no]).returncode == 0

        f_ref = run_cmd([f_x64]).stdout
        f_a64_out = run_cmd([qemu, f_a64]).stdout
        f_a64_no_out = run_cmd([qemu, f_a64_no]).stdout
        f_w_out = run_wasi(f_wasm).stdout
        f_w_no_out = run_wasi(f_wasm_no).stdout
        check("a64_features: AArch64 --release == x86-64 --release", f_a64_out == f_ref, f_ref.strip().replace("\n", " | "))
        check("a64_features: AArch64 --release == AArch64 --no-opt", f_a64_out == f_a64_no_out)
        check("a64_features: WASM32 --release == x86-64 --release", f_w_out == f_ref)
        check("a64_features: WASM32 --release == WASM32 --no-opt", f_w_out == f_w_no_out)

        # Objdump checks on AArch64
        asm_slot = disasm_fn(objdump, f_a64, "test_slot_order")
        n_stur_slot = len(re.findall(r"\bstur\s+x\d+,\s*\[x29,\s*#-0x", asm_slot))
        n_ldur_slot = len(re.findall(r"\bldur\s+x\d+,\s*\[x29,\s*#-0x", asm_slot))
        check("objdump test_slot_order: scalars placed in [-256,-1] single-insn ldur/stur despite 1024B array",
              n_stur_slot >= 6 and n_ldur_slot >= 6, f"stur={n_stur_slot}, ldur={n_ldur_slot}")

        asm_bt_or = disasm_fn(objdump, f_a64, "test_bittest_or")
        asm_bt_ne = disasm_fn(objdump, f_a64, "test_bittest_and_ne")
        asm_bt_in = disasm_fn(objdump, f_a64, "test_bittest_in")
        has_lsr_or = re.search(r"\blsr\s+x9,\s*x9,\s*x", asm_bt_or) is not None
        has_lsr_ne = re.search(r"\blsr\s+x9,\s*x9,\s*x", asm_bt_ne) is not None and "tst" in asm_bt_ne
        has_lsr_in = re.search(r"\blsr\s+x9,\s*x9,\s*x", asm_bt_in) is not None and "tst" in asm_bt_in
        check("objdump bit-test OR/AND_NE/`in [...]`: branchless `lsr`+`tst` emitted for all 3 forms",
              has_lsr_or and has_lsr_ne and has_lsr_in)

        asm_step = disasm_fn(objdump, f_a64, "test_step_loops")
        has_imm_step = (re.search(r"\badd\s+x\d+,\s*x\d+,\s*#0x3\b", asm_step) is not None and
                        re.search(r"\badd\s+x\d+,\s*x\d+,\s*#0x7\b", asm_step) is not None)
        check("objdump test_step_loops: immediate constant `by 3`/`by 7` step uses `add #imm`", has_imm_step)

        asm_elide = disasm_fn(objdump, f_a64, "test_sound_elide")
        has_unchecked_add = re.search(r"\badd\s+x\d+,\s*x\d+,\s*#0x1\b", asm_elide) is not None
        has_unchecked_sub48 = re.search(r"\bsub\s+x\d+,\s*x\d+,\s*#0x30\b", asm_elide) is not None
        check("objdump test_sound_elide: sound `U8 - 48` & bounded `cnt += 1` elide overflow checks",
              has_unchecked_add and has_unchecked_sub48)

        asm_rem = disasm_fn(objdump, f_a64, "test_signed_rem_loop")
        has_fast_2d = re.search(r"\bcmp\s+x\d+,\s*#0x7e2\b", asm_rem) is not None  # 2 * 1009 = 2018 = 0x7e2
        has_fast_sub = re.search(r"\bsubs\s+x9,\s*x\d+,\s*#0x3f1\b", asm_rem) is not None  # 1009 = 0x3f1
        has_fast_csel = "csel" in asm_rem
        check("objdump test_signed_rem_loop: inline [0,2*1009) fast path (`cmp #0x7e2; subs #0x3f1; csel`) + hoisted slow path",
              has_fast_2d and has_fast_sub and has_fast_csel)

        # ------------------------------------------------------------------
        # 4. Zero-Unsoundness Trap Preservation (AArch64 & WASM32)
        # ------------------------------------------------------------------
        print("\n=== 4. Zero-Unsoundness Trap Preservation (AArch64 & WASM32) ===")
        for tname, expect_reason, tsrc in TRAP_CASES:
            tp = os.path.join(td, f"{tname}.swt")
            with open(tp, "w") as f:
                f.write(tsrc)
            # Check exact SWLN line for byteset_acc_overflow
            want_line = None
            if tname == "byteset_acc_overflow":
                want_line = next(i + 1 for i, ln in enumerate(tsrc.splitlines()) if "c += 1" in ln)
            for tag, fl in [("a64_rel", ["--target", "aarch64-linux", "--release"]),
                            ("a64_strip", ["--target", "aarch64-linux", "--release", "--strip"]),
                            ("a64_noopt", ["--target", "aarch64-linux", "--no-opt"])]:
                bp = os.path.join(td, f"{tname}_{tag}")
                rb = run_cmd([args.compiler, "build", "--no-cache", tp, *fl, "-o", bp])
                assert rb.returncode == 0, rb.stderr
                rr = run_cmd([qemu, bp])
                comb = (rr.stdout + rr.stderr).lower()
                ok = rr.returncode != 0 and expect_reason in comb
                if want_line is not None:
                    ok = ok and (f":{want_line}" in (rr.stdout + rr.stderr))
                check(f"trap {tname} [{tag}] fires ({expect_reason})" + (f" at :{want_line}" if want_line else ""),
                      ok, comb.strip().replace("\n", " | ")[:140])
            for tag, fl in [("wasm_rel", ["--target", "wasm32", "--release"]),
                            ("wasm_noopt", ["--target", "wasm32", "--no-opt"])]:
                wp = os.path.join(td, f"{tname}_{tag}.wasm")
                rb = run_cmd([args.compiler, "build", "--no-cache", tp, *fl, "-o", wp])
                assert rb.returncode == 0, rb.stderr
                rr = run_wasi(wp)
                check(f"trap {tname} [{tag}] traps cleanly", rr.returncode != 0, f"rc={rr.returncode}")

        # ------------------------------------------------------------------
        # 5. Before vs After Baseline Benchmarks
        # ------------------------------------------------------------------
        print(f"\n=== 5. Before vs After Benchmarks (baseline={args.baseline}) ===")
        has_base = os.path.exists(args.baseline)
        if not has_base:
            print(f"  [SKIP] baseline {args.baseline} not found")
        else:
            # 5a. WASM32 sizes & Chess Perft A/B
            chess_swt = os.path.join(td, "chess.swt")
            with open(chess_swt, "w") as f:
                f.write(l4.CHESS_SWT_SRC)
            cw_old = os.path.join(td, "chess_old.wasm")
            cw_new = os.path.join(td, "chess_new.wasm")
            assert run_cmd([args.baseline, "build", "--no-cache", chess_swt, "--target", "wasm32", "--release", "-o", cw_old]).returncode == 0
            assert run_cmd([args.compiler, "build", "--no-cache", chess_swt, "--target", "wasm32", "--release", "-o", cw_new]).returncode == 0
            cs_old, cs_new = os.path.getsize(cw_old), os.path.getsize(cw_new)
            check_wasm_portable(open(cw_new, "rb").read(), "chess.wasm")
            check("chess.wasm < 10,000 B & strictly smaller than pre-C9 baseline",
                  cs_new < 10000 and cs_new < cs_old,
                  f"{cs_old} B -> {cs_new} B ({cs_new - cs_old:+d} B, {100.0*(cs_new-cs_old)/cs_old:+.2f}%)")

            hw_old = os.path.join(td, "hello_old.wasm")
            aw_old = os.path.join(td, "add_old.wasm")
            assert run_cmd([args.baseline, "build", "--no-cache", hello_dir, "--target", "wasm32", "--release", "-o", hw_old]).returncode == 0
            assert run_cmd([args.baseline, "build", "--no-cache", add_swt, "--target", "wasm32", "--release", "-o", aw_old]).returncode == 0
            print(f"  WASM32 Sizes:")
            print(f"    add.wasm   : {os.path.getsize(aw_old):6d} B -> {os.path.getsize(add_wasm):6d} B ({os.path.getsize(add_wasm)-os.path.getsize(aw_old):+d} B)")
            print(f"    hello.wasm : {os.path.getsize(hw_old):6d} B -> {os.path.getsize(h_wasm):6d} B ({os.path.getsize(h_wasm)-os.path.getsize(hw_old):+d} B)")
            print(f"    chess.wasm : {cs_old:6d} B -> {cs_new:6d} B ({cs_new-cs_old:+d} B, {100.0*(cs_new-cs_old)/cs_old:+.2f}%)")

            # Interleaved Chess Perft (9 runs, median)
            chess_js = f"""
const fs = require("fs");
const {{ performance }} = require("perf_hooks");
const files = [["pre-C9", {cw_old!r}], ["C9-C1", {cw_new!r}]];
const mods = files.map(([nm, p]) => {{
  const b = fs.readFileSync(p);
  const inst = new WebAssembly.Instance(new WebAssembly.Module(b));
  return {{ nm, sz: b.length, e: inst.exports, sp: [], kw: [] }};
}});
for (const m of mods) {{
  if (BigInt(m.e.perft_startpos(5n)) !== 4865609n) throw new Error("sp5 mismatch " + m.nm);
  if (BigInt(m.e.perft_kiwipete(4n)) !== 4085603n) throw new Error("kw4 mismatch " + m.nm);
}}
for (let r = 0; r < 11; r++) {{
  for (const m of mods) {{
    let t0 = performance.now(); m.e.perft_startpos(5n); let d1 = performance.now() - t0;
    let t1 = performance.now(); m.e.perft_kiwipete(4n); let d2 = performance.now() - t1;
    if (r >= 2) {{ m.sp.push(d1); m.kw.push(d2); }}
  }}
}}
const med = a => {{ a.sort((x,y)=>x-y); return a[Math.floor(a.length/2)]; }};
for (const m of mods) {{
  console.log(`    ${{m.nm.padEnd(8)}} | ${{String(m.sz).padStart(6)}} B | sp5: ${{med(m.sp).toFixed(2).padStart(6)}} ms | kw4: ${{med(m.kw).toFixed(2).padStart(6)}} ms`);
}}
"""
            cr = run_cmd(["node", "-e", chess_js])
            check("chess.wasm perft_startpos(5)==4865609 & perft_kiwipete(4)==4085603", cr.returncode == 0, cr.stderr[:120])
            if cr.returncode == 0:
                print("  WASM32 Chess Perft (interleaved, median of 9):")
                print(cr.stdout.rstrip())

            # 5b. WASM32 Byte-Set SIMD Benchmark
            bbs_swt = os.path.join(td, "bench_byteset.swt")
            with open(bbs_swt, "w") as f:
                f.write(BENCH_BYTESET_SRC)
            bw_old = os.path.join(td, "bbs_old.wasm")
            bw_new = os.path.join(td, "bbs_new.wasm")
            assert run_cmd([args.baseline, "build", "--no-cache", bbs_swt, "--target", "wasm32", "--release", "-o", bw_old]).returncode == 0
            assert run_cmd([args.compiler, "build", "--no-cache", bbs_swt, "--target", "wasm32", "--release", "-o", bw_new]).returncode == 0
            tw_old, ow_old = time_wasi_median(bw_old, runs=5)
            tw_new, ow_new = time_wasi_median(bw_new, runs=5)
            w_spd = tw_old / tw_new if tw_new > 0 else 0.0
            check("WASM32 byte-set SIMD benchmark parity & >= 3.0x speedup",
                  ow_old == ow_new and w_spd >= 3.0,
                  f"{tw_old:.2f} ms -> {tw_new:.2f} ms ({w_spd:.2f}x, out={ow_new})")

            # 5c. AArch64 --release --strip Binary Sizes
            print("  AArch64 --release --strip Binary Sizes:")
            for label, src in [
                ("examples/hello", hello_dir),
                ("apps/sgrep", os.path.join(ROOT, "apps", "sgrep")),
                ("examples/tase-httpd", os.path.join(ROOT, "examples", "tase-httpd")),
                ("compiler", os.path.join(ROOT, "compiler")),
            ]:
                bo = os.path.join(td, f"a64_{label.replace('/', '_')}_old")
                bn = os.path.join(td, f"a64_{label.replace('/', '_')}_new")
                assert run_cmd([args.baseline, "build", "--no-cache", src, "--target", "aarch64-linux", "--release", "--strip", "-o", bo]).returncode == 0
                assert run_cmd([args.compiler, "build", "--no-cache", src, "--target", "aarch64-linux", "--release", "--strip", "-o", bn]).returncode == 0
                so, sn = os.path.getsize(bo), os.path.getsize(bn)
                d = sn - so
                pct = 100.0 * d / so
                print(f"    {label:22s}: {so:10,d} B -> {sn:10,d} B ({d:+10,d} B, {pct:+.2f}%)")
                if label == "examples/hello":
                    check("AArch64 hello exact 792 B", sn == 792, f"{sn} B")
                else:
                    check(f"AArch64 {label} strictly smaller", sn < so, f"{d:+,d} B ({pct:+.2f}%)")

            # 5d. AArch64 QEMU Byte-Set NEON `tbl` & Modular/Step Loop Benchmarks
            print("  AArch64 QEMU Timing Benchmarks (median of 5):")
            ba_old = os.path.join(td, "bbs_a64_old")
            ba_new = os.path.join(td, "bbs_a64_new")
            assert run_cmd([args.baseline, "build", "--no-cache", bbs_swt, "--target", "aarch64-linux", "--release", "-o", ba_old]).returncode == 0
            assert run_cmd([args.compiler, "build", "--no-cache", bbs_swt, "--target", "aarch64-linux", "--release", "-o", ba_new]).returncode == 0
            ta_old, oa_old = time_cmd_median([qemu, ba_old], runs=5)
            ta_new, oa_new = time_cmd_median([qemu, ba_new], runs=5)
            a_spd = ta_old / ta_new if ta_new > 0 else 0.0
            print(f"    a64_byteset_neon_tbl  : {ta_old:7.1f} ms -> {ta_new:7.1f} ms ({a_spd:.2f}x)")
            check("AArch64 NEON `tbl` byte-set parity & >= 2.0x speedup under QEMU",
                  oa_old == oa_new and oa_new == ow_new and a_spd >= 2.0,
                  f"{ta_old:.1f} ms -> {ta_new:.1f} ms ({a_spd:.2f}x)")

            ms_swt = os.path.join(td, "bench_mod_step.swt")
            with open(ms_swt, "w") as f:
                f.write(BENCH_MOD_STEP_SRC)
            ma_old = os.path.join(td, "ms_a64_old")
            ma_new = os.path.join(td, "ms_a64_new")
            assert run_cmd([args.baseline, "build", "--no-cache", ms_swt, "--target", "aarch64-linux", "--release", "-o", ma_old]).returncode == 0
            assert run_cmd([args.compiler, "build", "--no-cache", ms_swt, "--target", "aarch64-linux", "--release", "-o", ma_new]).returncode == 0
            # Interleaved A/B timing to minimize CPU frequency scaling noise
            t_old_list, t_new_list = [], []
            om_old = om_new = ""
            for _ in range(5):
                t0 = time.perf_counter()
                r0 = run_cmd([qemu, ma_old])
                t_old_list.append((time.perf_counter() - t0) * 1000.0)
                assert r0.returncode == 0
                om_old = r0.stdout.strip()
                t1 = time.perf_counter()
                r1 = run_cmd([qemu, ma_new])
                t_new_list.append((time.perf_counter() - t1) * 1000.0)
                assert r1.returncode == 0
                om_new = r1.stdout.strip()
            tm_old, tm_new = statistics.median(t_old_list), statistics.median(t_new_list)
            m_spd = tm_old / tm_new if tm_new > 0 else 0.0
            print(f"    a64_mod_and_step_loop : {tm_old:7.1f} ms -> {tm_new:7.1f} ms ({m_spd:.2f}x)")
            check("AArch64 hoisted `% const` + immediate step parity & speedup",
                  om_old == om_new and m_spd >= 1.15,
                  f"{tm_old:.1f} ms -> {tm_new:.1f} ms ({m_spd:.2f}x, out={om_new})")

    print(f"\nCampaign 9 Track C-1 summary: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
