#!/usr/bin/env python3
"""Focused regression tests for Track 3 optimizations:
1. while-loop positive divisor & bounded counter proofs + zero-idiv modular shortcut
2. Dominated fixed-array index & bounds-check CSE + direct imm32 64-bit array stores
3. Stepped scans with a register-held byte pointer and checked odd tails

Tests exact differential parity across:
  - --no-opt
  - --release --strip
  - -g
  - --target aarch64-linux --release --strip (via qemu-aarch64-static / qemu-aarch64)
Plus x86-64 disassembly assertions and comprehensive negative trap tests.
"""
import argparse
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
QEMU = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")


POSITIVE_SRC = r'''
module while_mod_cse_pos
use std.env (arg_view, ArgView)
use std.io (println)

// --- 1. while-loop modular shortcut & counter proofs ---

@inline(never)
fn josephus(n: Int) -> Int {
  var v = 0
  var i = 2
  while i <= n {
    v = (v + 7) % i
    i += 1
  }
  v
}

@inline(never)
fn ring_strict(n: Int) -> Int {
  var v = 0
  var i = 2
  while i < n {
    v = (v + 7) % i
    i += 1
  }
  v
}

@inline(never)
fn while_strict_near_max(start: Int, n: Int) -> Int {
  var v = 0
  var i = start
  while i < n {
    v = (v + 7) % i
    i += 1
  }
  v
}

@inline(never)
fn while_bounded_const(n0: Int) -> Int {
  var v = 0
  var i = 2
  let lim = n0 > 1000 ? 1000 : n0
  while i <= 1000 && i <= lim {
    v = (v + 7) % i
    i += 1
  }
  v
}

@inline(never)
fn while_neg_dividend(v0: Int, n: Int) -> Int {
  var v = v0
  var i = 2
  while i <= n {
    v = (v + 7) % i
    i += 1
  }
  v
}

@inline(never)
fn while_neg_const_dividend(n: Int) -> Int {
  var v = -100
  var i = 2
  while i <= n {
    v = (v + 7) % i
    i += 1
  }
  v
}

// --- 2. Dominated fixed-array index CSE + immediate stores ---

@inline(never)
fn unique_bytes(s: ArgView) -> Int {
  var v = 0
  var table[257]
  for x in s {
    if table[x - 48] == 0 {
      v += 1
      table[x - 48] = 1
    }
  }
  v
}

@inline(never)
fn cse_nested_and_else(s: ArgView) -> Int {
  var table: [Int; 257] = [0; 257]
  var acc = 0
  for x in s {
    if table[x - 48] == 0 {
      table[x - 48] = 1
      if table[x - 48] == 1 {
        table[x - 48] = 2
        acc += table[x - 48]
      }
    } else {
      table[x - 48] += 3
      acc += table[x - 48]
    }
  }
  acc
}

@inline(never)
fn cse_hist_and_pairs(s: ArgView) -> Int {
  var table[257]
  var pairs = 0
  var peak = 0
  for x in s {
    pairs += table[x - 48]
    table[x - 48] += 1
    let c = table[x - 48]
    if c > peak { peak = c }
  }
  pairs * 1000 + peak
}

@inline(never)
fn cse_direct_and_plus(n: Int) -> Int {
  var table[64]
  var acc = 0
  for i in 0..n {
    if table[i] == 0 {
      table[i] = -7
    }
    acc += table[i]
    if table[i + 5] == 0 {
      table[i + 5] = 42
    }
    acc += table[i + 5]
  }
  acc
}

@inline(never)
fn store_imm32_values(idx: Int) -> Int {
  var table[16]
  table[idx] = 0
  let a = table[idx]
  table[idx] = 1
  let b = table[idx]
  table[idx] = -1
  let c = table[idx]
  table[idx] = 2147483647
  let d = table[idx]
  table[idx] = -2147483648
  let e = table[idx]
  a + b + c + (d - 2147483640) + (e + 2147483640)
}

@inline(never)
fn store_imm64_large(idx: Int) -> Int {
  var table[16]
  table[idx] = 2147483648
  let a = table[idx]
  table[idx] = -2147483649
  let b = table[idx]
  table[idx] = Int.max
  let c = table[idx]
  table[idx] = Int.min
  let d = table[idx]
  // a + b == -1, c + d == -1 => total -2
  (a + b) + (c + d)
}

@inline(never)
fn bump_inout(inout x: Int) {
  x += 1
}

@inline(never)
fn cse_invalidation_safe(x0: Int, flag: Bool) -> Int {
  var table[257]
  table[10] = 11
  table[11] = 22
  table[12] = 33
  table[13] = 44
  var x = x0
  var acc = table[x - 48]
  x += 1
  acc += table[x - 48]
  if flag { x += 1 }
  acc += table[x - 48]
  bump_inout(inout x)
  acc += table[x - 48]
  acc
}

// --- 3. Stepped-scan step == 2 with inner loop (components) ---

@inline(never)
fn components(s: ArgView) -> Int {
  var v = 10
  var table[257]
  for i in 0..10 {
    table[i] = i
  }
  for i in 0..#s by 2 {
    let a = table[s[i] - 48]
    let b = table[s[i + 1] - 48]
    if a != b {
      v -= 1
      for j in 0..10 {
        if table[j] == b {
          table[j] = a
        }
      }
    }
  }
  v
}

fn main() io {
  let s_digits = arg_view(1usize).unwrap()
  let s_edges1 = arg_view(2usize).unwrap()
  let s_edges2 = arg_view(3usize).unwrap()
  let s_empty = arg_view(4usize).unwrap()
  let s_pair = arg_view(5usize).unwrap()

  println("j={josephus(-5)} {josephus(0)} {josephus(1)} {josephus(2)} {josephus(3)} {josephus(7)} {josephus(10)} {josephus(100)} {josephus(10000)}")
  println("rs={ring_strict(-5)} {ring_strict(0)} {ring_strict(2)} {ring_strict(3)} {ring_strict(10)} {ring_strict(1000)}")
  println("sm={while_strict_near_max(Int.max - 3, Int.max)} {while_bounded_const(100)} {while_bounded_const(1000)}")
  println("neg={while_neg_dividend(-50, 20)} {while_neg_dividend(-1000, 100)} {while_neg_dividend(0, 20)} {while_neg_const_dividend(25)}")
  println("uniq={unique_bytes(s_empty)} {unique_bytes(s_digits)} {cse_nested_and_else(s_digits)} {cse_hist_and_pairs(s_digits)} {cse_direct_and_plus(20)}")
  println("imm={store_imm32_values(3)} {store_imm64_large(5)} {cse_invalidation_safe(58, true)} {cse_invalidation_safe(58, false)}")
  println("comp={components(s_empty)} {components(s_pair)} {components(s_edges1)} {components(s_edges2)}")
}
'''

POS_ARGS = [
    "0123456789012233445599",  # s_digits
    "011223344556677889",      # s_edges1 (connected chain -> 1 component)
    "0123450213467878",        # s_edges2 (repeated/merges)
    "",                        # s_empty
    "09",                      # s_pair
]


TRAP_CASES = [
    # 1. while-loop i == 0 divisor trap (initial 0)
    ("while_div0_init", """
module t
@inline(never) fn f(n: Int) -> Int {
  var v = 0
  var i = 0
  while i <= n {
    v = (v + 7) % i
    i += 1
  }
  v
}
fn main() { let _ = f(5) }
""", [], "division by zero", ""),

    # 2. while-loop i reassigned to 0 inside loop
    ("while_div0_reassign", """
module t
@inline(never) fn f(n: Int) -> Int {
  var v = 0
  var i = 2
  while i <= n {
    if i == 4 { i = 0 }
    v = (v + 7) % i
    i += 1
  }
  v
}
fn main() { let _ = f(6) }
""", [], "division by zero", ""),

    # 3. while i <= n with n == Int.max MUST trap integer overflow on i += 1!
    ("while_le_intmax_ovf", """
module t
@inline(never) fn f(start: Int, n: Int) -> Int {
  var v = 0
  var i = start
  while i <= n {
    v = (v + 7) % i
    i += 1
  }
  v
}
fn main() { let _ = f(Int.max - 2, Int.max) }
""", [], "integer overflow", ""),

    # 4. while i <= n with large v0 near Int.max MUST trap on v + 7!
    ("while_v_plus7_ovf", """
module t
@inline(never) fn f(v0: Int, n: Int) -> Int {
  var v = v0
  var i = 2
  while i <= n {
    v = (v + 7) % i
    i += 1
  }
  v
}
fn main() { let _ = f(Int.max - 2, 10) }
""", [], "integer overflow", ""),

    # 5. CSE first-read negative index trap (x = 47 => x - 48 == -1)
    ("cse_first_neg", """
module t
@inline(never) fn f(x: Int) -> Int {
  var table[257]
  if table[x - 48] == 0 {
    table[x - 48] = 1
    return 1
  }
  0
}
fn main() { let _ = f(47) }
""", [], "out of bounds", ""),

    # 6. CSE first-read OOB high index trap (x = 305 => x - 48 == 257)
    ("cse_first_high", """
module t
@inline(never) fn f(x: Int) -> Int {
  var table[257]
  if table[x - 48] == 0 {
    table[x - 48] = 1
    return 1
  }
  0
}
fn main() { let _ = f(305) }
""", [], "out of bounds", ""),

    # 7. CSE first-read Int.min subtraction overflow trap
    ("cse_first_intmin", """
module t
@inline(never) fn f(x: Int) -> Int {
  var table[257]
  if table[x - 48] == 0 {
    table[x - 48] = 1
    return 1
  }
  0
}
fn main() { let _ = f(Int.min) }
""", [], "integer overflow", ""),

    # 8. CSE mutation invalidation: x += 1 between reads MUST re-check & trap!
    ("cse_mut_inc_oob", """
module t
@inline(never) fn f(x0: Int) -> Int {
  var table[257]
  var x = x0
  let a = table[x - 48]
  x += 1
  let b = table[x - 48]
  a + b
}
fn main() { let _ = f(304) }
""", [], "out of bounds", ""),

    # 9. CSE mutation inside `if` branch invalidates dominated check AFTER `if`!
    ("cse_if_branch_mut_oob", """
module t
@inline(never) fn f(x0: Int, flag: Bool) -> Int {
  var table[257]
  var x = x0
  let a = table[x - 48]
  if flag {
    x += 1
  }
  let b = table[x - 48]
  a + b
}
fn main() { let _ = f(304, true) }
""", [], "out of bounds", ""),

    # 10. CSE branchless-style `if flag { x += 1 }` with store after
    ("cse_branchless_mut_store_oob", """
module t
@inline(never) fn f(x0: Int, flag: Bool) -> Int {
  var table[257]
  var x = x0
  if table[x - 48] == 0 {
    if flag { x += 1 }
    table[x - 48] = 1
  }
  table[256]
}
fn main() { let _ = f(304, true) }
""", [], "out of bounds", ""),

    # 11. CSE call invalidation (`@inline(never)` inout call mutates x)
    ("cse_call_inout_oob", """
module t
@inline(never) fn bump(inout x: Int) { x += 1 }
@inline(never) fn f(x0: Int) -> Int {
  var table[257]
  var x = x0
  let a = table[x - 48]
  bump(inout x)
  table[x - 48] = 1
  a + table[0]
}
fn main() { let _ = f(304) }
""", [], "out of bounds", ""),

    # 12. CSE call invalidation (normal/inlined inout call mutates x)
    ("cse_inlined_call_inout_oob", """
module t
fn bump(inout x: Int) { x += 1 }
@inline(never) fn f(x0: Int) -> Int {
  var table[257]
  var x = x0
  let a = table[x - 48]
  bump(inout x)
  let b = table[x - 48]
  a + b
}
fn main() { let _ = f(304) }
""", [], "out of bounds", ""),

    # 13. CSE loop backedge invalidation (x mutated inside loop body)
    ("cse_while_backedge_oob", """
module t
@inline(never) fn f(x0: Int) -> Int {
  var table[257]
  var x = x0
  var acc = table[x - 48]
  var k = 0
  while k < 2 {
    acc += table[x - 48]
    x += 1
    k += 1
  }
  acc
}
fn main() { let _ = f(304) }
""", [], "out of bounds", ""),

    # 14. CSE short-circuit `&&` MUST NOT leak rhs check into `else`!
    ("cse_shortcircuit_and_else_oob", """
module t
@inline(never) fn f(x: Int, flag: Bool) -> Int {
  var table[257]
  if flag && table[x - 48] == 0 {
    return 1
  } else {
    table[x - 48] = 2
    return 2
  }
}
fn main() { let _ = f(400, false) }
""", [], "out of bounds", ""),

    # 15. CSE short-circuit `||` MUST NOT leak rhs check into `then`!
    ("cse_shortcircuit_or_then_oob", """
module t
@inline(never) fn f(x: Int, flag: Bool) -> Int {
  var table[257]
  if flag || table[x - 48] == 0 {
    table[x - 48] = 1
    return 1
  }
  0
}
fn main() { let _ = f(400, true) }
""", [], "out of bounds", ""),

    # 16. components-like step==2 odd length 1 -> OOB trap
    ("comp_odd_1", """
module t
use std.env (arg_view, ArgView)
@inline(never) fn components(s: ArgView) -> Int {
  var v = 10
  var table[257]
  for i in 0..10 { table[i] = i }
  for i in 0..#s by 2 {
    let a = table[s[i] - 48]
    let b = table[s[i + 1] - 48]
    if a != b {
      v -= 1
      for j in 0..10 { if table[j] == b { table[j] = a } }
    }
  }
  v
}
fn main() io { let _ = components(arg_view(1usize).unwrap()) }
""", ["0"], "out of bounds", ""),

    # 17. components-like step==2 odd length 3 -> OOB trap
    ("comp_odd_3", """
module t
use std.env (arg_view, ArgView)
@inline(never) fn components(s: ArgView) -> Int {
  var v = 10
  var table[257]
  for i in 0..10 { table[i] = i }
  for i in 0..#s by 2 {
    let a = table[s[i] - 48]
    let b = table[s[i + 1] - 48]
    if a != b {
      v -= 1
      for j in 0..10 { if table[j] == b { table[j] = a } }
    }
  }
  v
}
fn main() io { let _ = components(arg_view(1usize).unwrap()) }
""", ["012"], "out of bounds", ""),

    # 18. components-like step==2 odd length 5 with observable side effects before trap!
    ("comp_odd_5_side_effects", """
module t
use std.env (arg_view, ArgView)
use std.io (println)
@inline(never) fn components_log(s: ArgView) io -> Int {
  var v = 10
  var table[257]
  for i in 0..10 { table[i] = i }
  for i in 0..#s by 2 {
    let a = table[s[i] - 48]
    println("{i}:{a}:{v}")
    let b = table[s[i + 1] - 48]
    if a != b {
      v -= 1
      for j in 0..10 { if table[j] == b { table[j] = a } }
    }
  }
  v
}
fn main() io { let _ = components_log(arg_view(1usize).unwrap()) }
""", ["01123"], "out of bounds", "0:0:10\n2:0:9\n4:3:8\n"),

    # 19. components-like step==2 non-digit byte causes table OOB on even length
    ("comp_nondigit_even", """
module t
use std.env (arg_view, ArgView)
@inline(never) fn components(s: ArgView) -> Int {
  var v = 10
  var table[257]
  for i in 0..10 { table[i] = i }
  for i in 0..#s by 2 {
    let a = table[s[i] - 48]
    let b = table[s[i + 1] - 48]
    if a != b {
      v -= 1
      for j in 0..10 { if table[j] == b { table[j] = a } }
    }
  }
  v
}
fn main() io { let _ = components(arg_view(1usize).unwrap()) }
""", ["010 "], "out of bounds", ""),
]


def asm_fn(compiler, src, fn_name):
    return subprocess.check_output(
        [str(compiler), "asm", str(src), "--release", "--strip", "--fn", fn_name],
        text=True, timeout=60,
    )


def count_mnem(asm_text, mnem):
    return len(re.findall(rf"\t{mnem}\b", asm_text))


def run_positive(compiler, work):
    src = work / "pos.swt"
    src.write_text(POSITIVE_SRC)
    outputs = {}
    modes = [
        ("noopt", ["--no-opt"]),
        ("release", ["--release", "--strip"]),
        ("dbg", ["-g"]),
    ]
    for label, flags in modes:
        exe = work / f"pos-{label}"
        subprocess.check_call(
            [str(compiler), "build", str(src), "--no-cache", *flags, "-o", str(exe)]
        )
        outputs[label] = subprocess.check_output([str(exe), *POS_ARGS], text=True, timeout=30)
    assert outputs["noopt"] == outputs["release"] == outputs["dbg"], outputs

    if QEMU:
        a64_exe = work / "pos-a64"
        subprocess.check_call(
            [str(compiler), "build", str(src), "--no-cache", "--release", "--strip",
             "--target", "aarch64-linux", "-o", str(a64_exe)]
        )
        a64_out = subprocess.check_output([QEMU, str(a64_exe), *POS_ARGS], text=True, timeout=30)
        assert a64_out == outputs["noopt"], (a64_out, outputs["noopt"])

    # --- Disassembly assertions ---

    # 1. josephus: zero-idiv subtract fast path (`sub rax, rX; cmp rax, rX; jb`),
    #    no `jl` slow branch inside the loop body (dividend proven >= 0), `jo` preserved on `while i <= n`!
    a_jos = asm_fn(compiler, src, "josephus")
    assert re.search(r"\tsub\s+rax,(r\w+)\n[^\n]+\tcmp\s+rax,\1\n[^\n]+\tjb\b", a_jos), a_jos
    jos_loop = re.split(r"\tjmp\s+", a_jos, maxsplit=1)[1]
    assert count_mnem(jos_loop, "jl") == 0, a_jos
    assert count_mnem(a_jos, "jo") >= 2, a_jos  # v+7 and i+=1 must stay checked!

    # 2. ring_strict: subtract shortcut + `jo` elided on `i += 1`!
    a_rs = asm_fn(compiler, src, "ring_strict")
    assert re.search(r"\tsub\s+rax,(r\w+)\n[^\n]+\tcmp\s+rax,\1\n[^\n]+\tjb\b", a_rs), a_rs
    assert not re.search(r"\tinc\s+\S+\n\s+[0-9a-f]+:\s+[0-9a-f ]+\tjo\b", a_rs), a_rs

    # 2b. while_strict_near_max: unconstrained `start` MUST keep guarded div (`je`),
    #     while `while i < n` STILL elides `jo` on `i += 1`!
    a_sm = asm_fn(compiler, src, "while_strict_near_max")
    assert count_mnem(a_sm, "je") >= 1, a_sm
    assert not re.search(r"\tinc\s+\S+\n\s+[0-9a-f]+:\s+[0-9a-f ]+\tjo\b", a_sm), a_sm

    # 3. while_bounded_const: `while i <= 1000` elides `jo` on `i += 1`
    a_bnd = asm_fn(compiler, src, "while_bounded_const")
    assert not re.search(r"\tinc\s+\S+\n\s+[0-9a-f]+:\s+[0-9a-f ]+\tjo\b", a_bnd), a_bnd

    # 4. Negative dividends need a signed branch to IDIV. The out-of-line
    #    path tests the saved sum directly; the inline one compares with d.
    for fn in ("while_neg_dividend", "while_neg_const_dividend"):
        a = asm_fn(compiler, src, fn)
        assert count_mnem(a, "jl") or re.search(r"\ttest\s+(\w+),\1\n[^\n]+\tjs\b", a), (fn, a)
        assert count_mnem(a, "idiv") >= 1, (fn, a)

    # 5–6. A byte minus 48 is at most 207. Its single lower-bound
    # check (SUB borrow) must dominate every access on both branches.
    for fn in ("unique_bytes", "cse_nested_and_else", "cse_hist_and_pairs"):
        a = asm_fn(compiler, src, fn)
        assert len(re.findall(r"\tsub\s+eax,0x30\n[^\n]*\tjb\b", a)) == 1, (fn, a)
        assert not re.search(r"\tcmp\s+\w+,0x101\b", a), (fn, a)
        if fn == "unique_bytes":
            assert re.search(r"\tmov\s+(?:BYTE|QWORD) PTR \[[^\]]+\],0x1\b", a), a

    # 7. store_imm32_values uses direct `mov QWORD PTR [...], imm32`,
    #    store_imm64_large NEVER uses sign-extending `mov QWORD PTR [...], imm32`
    #    (uses zero-extending `mov eax, 0x80000000` + 3 `movabs`!), and BOTH keep 1 bounds check!
    a_i32 = asm_fn(compiler, src, "store_imm32_values")
    assert len(re.findall(r"\tcmp\s+\w+,0x10\b", a_i32)) == 1, a_i32
    assert len(re.findall(r"\tmov\s+QWORD PTR \[[^\]]+\],0x", a_i32)) >= 4, a_i32
    a_i64 = asm_fn(compiler, src, "store_imm64_large")
    assert len(re.findall(r"\tcmp\s+\w+,0x10\b", a_i64)) == 1, a_i64
    assert not re.search(r"\tmov\s+QWORD PTR \[[^\]]+\],0x", a_i64), a_i64
    assert count_mnem(a_i64, "movabs") >= 3, a_i64

    # 8. The scan can keep the view in RDI:RSI, or hoist the base into R11.
    #    An unsplit loop must guard the second byte before the access.
    a_comp = asm_fn(compiler, src, "components")
    assert re.search(r"BYTE PTR \[(r11|rdi)\+\w+\*1\]", a_comp), a_comp
    assert "+0x1]" in a_comp, a_comp
    if "0xfffffffffffffffe" not in a_comp:
        assert re.search(r"\tlea\s+(\w+),\[[^]]+\+0x1\]\n[^\n]*\tcmp\s+\1,rsi\n"
                         r"[^\n]*\tjae\b[^\n]*\n[^\n]*BYTE PTR \[rdi\+\1\*1\]", a_comp), a_comp

    print(f"PASS positive parity (noopt/release/dbg{'/aarch64' if QEMU else ''}) and x86-64 disassembly assertions")


def run_traps(compiler, work):
    modes = [
        ("noopt", ["--no-opt"], False),
        ("release", ["--release", "--strip"], False),
        ("dbg", ["-g"], False),
    ]
    if QEMU:
        modes.append(("aarch64", ["--target", "aarch64-linux", "--release", "--strip"], True))

    for name, src_text, argv, reason, want_out in TRAP_CASES:
        src = work / f"{name}.swt"
        src.write_text(src_text)
        for label, flags, use_qemu in modes:
            exe = work / f"{name}-{label}"
            subprocess.check_call(
                [str(compiler), "build", str(src), "--no-cache", *flags, "-o", str(exe)]
            )
            cmd = [QEMU, str(exe), *argv] if use_qemu else [str(exe), *argv]
            p = subprocess.run(cmd, text=True, capture_output=True, timeout=15)
            assert p.returncode == 101, (name, label, p.returncode, p.stdout, p.stderr)
            assert p.stdout == want_out, (name, label, p.stdout, want_out)
            assert reason in p.stderr, (name, label, p.stderr)
    print(f"PASS all {len(TRAP_CASES)} negative trap cases across {len(modes)} modes ({', '.join(m[0] for m in modes)})")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    args = ap.parse_args()
    compiler = args.compiler.resolve()
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        run_positive(compiler, work)
        run_traps(compiler, work)


if __name__ == "__main__":
    main()
