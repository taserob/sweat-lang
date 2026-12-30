#!/usr/bin/env python3
"""Focused regression tests for value-range check elision & strided/bounded loops.

Covers:
1. residue_max default zero-init (`var x`, `var tbl[N]`) and ternary `if`.
2. RangeScan dead-code fix for byte indexing (`Bytes`/`[U8; N]`), ternary `if`,
   and constant-positive-stepped ranges (`by 2`, `by 3`, inclusive `..=`).
3. No-overflow proofs for `count`/`+= 1` accumulators in counted loops (`0..#s`,
   `1..#s`, `0..n`, `1..=n`, `0..#s - 1`), and negative checks that `0..=n`
   (`lo == 0`), `acc += 2`, and nested loops retain `jo`.
4. No-overflow proofs for `i + 1` in exclusive counted loops (including
   arbitrary signed bounds `a..b` and stepped `0..#s by 2`), and negative
   traps for inclusive `i + 1`, exclusive `i + 2`, and `Int.min - 1`.
5. No-overflow proof for `#s - k` and `opt_string_scan` bounds elision on
   `for i in 0..#s - 1` (including empty string `""` and early `return -1`).
6. Constant-stepped loop optimization (`for i in 0..#s by 2`): endpoint
   register promotion, `R11` base hoisting, bottom-tested loop, pair-bounds
   fast loop + checked odd tail, `break`/`continue` in fast loop & odd tail,
   and exact OOB traps on odd lengths (including side-effect ordering).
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
module range_loops_pos
use std.env (arg_view, ArgView)
use std.io (println)
use std.rt (to_int)

@inline(never)
fn res_zero_scalar(s: ArgView) -> Int {
  var v
  for b in s {
    v = (v + b) % 255
  }
  v
}

@inline(never)
fn res_zero_array(n: Int) -> Int {
  var tbl[16]
  tbl[0] = 1
  for i in 1..=n {
    tbl[i] = (tbl[i] + tbl[i - 1]) % 997
  }
  tbl[n]
}

@inline(never)
fn res_ternary(s: ArgView) -> Int {
  var v
  for b in s {
    v = (v + (b > 50 ? 3 : 1)) % 255
  }
  v
}

@inline(never)
fn bytes_index_sub(ref bs: List[U8]) -> Int {
  var sum = 0
  for i in 0usize..8usize {
    sum += to_int(bs[i]) - 48
  }
  sum
}

@inline(never)
fn count_words(s: ArgView) -> Int {
  var v = 0
  for i in 0..#s {
    if s[i] != 32 && (i == 0 || s[i - 1] == 32) { v += 1 }
  }
  v
}

@inline(never)
fn count_capitals(s: ArgView) -> Int {
  var v = 0
  for i in 1..#s {
    if s[i - 1] >= 97 && s[i] <= 90 { v += 1 }
  }
  v
}

@inline(never)
fn count_param_excl(n: Int) -> Int {
  var v = 0
  for i in 0..n {
    if (i & 1) == 0 { v += 1 }
  }
  v
}

@inline(never)
fn count_param_incl1(n: Int) -> Int {
  var v = 0
  for i in 1..=n {
    if (i & 1) == 1 { v += 1 }
  }
  v
}

@inline(never)
fn jumps_shortened(s: ArgView) -> Int {
  var v = 0
  var edge = 0
  var reach = 0
  for i in 0..(#s - 1) {
    let next = i + s[i] - 48
    if next > reach { reach = next }
    if i == edge {
      if reach == edge { return -1 }
      v += 1
      edge = reach
    }
  }
  v
}

@inline(never)
fn excl_plus1(a: Int, b: Int) -> Int {
  var last = 0
  for i in a..b {
    last = i + 1
  }
  last
}

@inline(never)
fn nested_inversions(s: ArgView) -> Int {
  var v = 0
  for i in 0..#s {
    for j in (i + 1)..#s {
      if s[i] > s[j] { v += 1 }
    }
  }
  v
}

@inline(never)
fn step2_dot(s: ArgView) -> Int {
  var v = 0
  for i in 0..#s by 2 {
    v += (s[i] - 48) * (s[i + 1] - 48)
  }
  v
}

@inline(never)
fn step2_squared(s: ArgView) -> Int {
  var v = 0
  for i in 0..#s by 2 {
    let d = s[i] - s[i + 1]
    v += d * d
  }
  v
}

@inline(never)
fn step2_reach(s: ArgView) -> Int {
  var table[257]
  table[0] = 1
  for _k in 0..9 {
    for i in 0..#s by 2 {
      if table[s[i] - 48] == 1 { table[s[i + 1] - 48] = 1 }
    }
  }
  table[9]
}

@inline(never)
fn step2_break_continue(s: ArgView) -> Int {
  var v = 0
  for i in 0..#s by 2 {
    if s[i] == 120 { break }
    if s[i] == 115 { continue }
    v += s[i] + s[i + 1]
  }
  v
}

@inline(never)
fn step2_cond_odd(s: ArgView) -> Int {
  var v = 0
  for i in 0..#s by 2 {
    if s[i] == 49 {
      v += s[i + 1] - 48
    }
  }
  v
}

@inline(never)
fn step3_near_max(lo: Int, hi: Int) -> Int {
  var cnt = 0
  for _i in lo..hi by 3 { cnt += 1 }
  for _j in lo..=hi by 3 { cnt += 1 }
  cnt
}

@inline(never)
fn step3_count_zero(hi: Int) -> Int {
  var cnt = 0
  for _i in 0..hi by 3 { cnt += 1 }
  cnt
}

// Negative disassembly checks: these MUST keep `jo`!
@inline(never)
fn neg_incl0_count(n: Int) -> Int {
  var v = 0
  for _i in 0..=n { v += 1 }
  v
}

@inline(never)
fn neg_step2_inc(n: Int) -> Int {
  var v = 0
  for _i in 0..n { v += 2 }
  v
}

@inline(never)
fn neg_incl_plus1(a: Int, b: Int) -> Int {
  var last = 0
  for i in a..=b { last = i + 1 }
  last
}

@inline(never)
fn neg_nested_count(n: Int) -> Int {
  var v = 0
  for _i in 0..n {
    for _j in 0..n { v += 1 }
  }
  v
}

fn main() io {
  let s_even = arg_view(1usize).unwrap()
  let s_words = arg_view(2usize).unwrap()
  let s_caps = arg_view(3usize).unwrap()
  let s_empty = arg_view(4usize).unwrap()
  let s_one = arg_view(5usize).unwrap()
  let s_bc = arg_view(6usize).unwrap()
  let s_odd_ok = arg_view(7usize).unwrap()
  var bs: List[U8] = [48u8, 49u8, 50u8, 51u8, 52u8, 53u8, 54u8, 55u8]
  println("res={res_zero_scalar(s_even)} {res_zero_array(10)} {res_ternary(s_even)}")
  println("bytes={bytes_index_sub(bs)}")
  println("cnt={count_words(s_words)} {count_capitals(s_caps)} {count_param_excl(11)} {count_param_incl1(11)}")
  println("jmp={jumps_shortened(s_empty)} {jumps_shortened(s_one)} {jumps_shortened(s_even)}")
  println("plus1={excl_plus1(Int.min, Int.min + 3)} {excl_plus1(Int.max - 2, Int.max)} {nested_inversions(s_even)}")
  println("step2={step2_dot(s_even)} {step2_squared(s_even)} {step2_reach(s_even)} {step2_dot(s_empty)} {step2_squared(s_empty)}")
  println("bc={step2_break_continue(s_bc)} {step2_cond_odd(s_odd_ok)} {step2_cond_odd(s_one)}")
  println("max={step3_near_max(Int.max - 5, Int.max)} {step3_count_zero(10)}")
  println("neg={neg_incl0_count(5)} {neg_step2_inc(5)} {neg_incl_plus1(0, 5)} {neg_nested_count(4)}")
}
'''

POS_ARGS = [
    "011223344556677889",  # s_even (18 bytes, even, reaches 9)
    "  hello   world foo ", # s_words (3 words)
    "aAbBcC zzZ",          # s_caps (4)
    "",                    # s_empty
    "0",                   # s_one (len=1, '0' != '1')
    "abssxcd",             # s_bc (odd len=7, breaks at index 4 'x', skips index 2 's' via continue!)
    "15190",               # s_odd_ok (odd len=5, last byte '0' != '1', skips s[i+1] cleanly!)
]


def asm_fn(compiler, src, fn_name):
    out = subprocess.check_output(
        [str(compiler), "asm", str(src), "--release", "--strip", "--fn", fn_name],
        text=True, timeout=60,
    )
    return out


def count_mnem(asm_text, mnem):
    return len(re.findall(rf"\t{mnem}\b", asm_text))


def run_positive(compiler, work):
    src = work / "pos.swt"
    src.write_text(POSITIVE_SRC)
    outputs = {}
    modes = [("noopt", ["--no-opt"]), ("release", ["--release", "--strip"]),
             ("scalar", ["--release", "--strip", "--no-simd"]), ("dbg", ["-g"])]
    for label, flags in modes:
        exe = work / f"pos-{label}"
        subprocess.check_call([str(compiler), "build", str(src), "--no-cache", *flags, "-o", str(exe)])
        outputs[label] = subprocess.check_output([str(exe), *POS_ARGS], text=True, timeout=30)
    assert outputs["noopt"] == outputs["release"] == outputs["scalar"] == outputs["dbg"], outputs
    if QEMU:
        a64_exe = work / "pos-a64"
        subprocess.check_call(
            [str(compiler), "build", str(src), "--no-cache", "--release", "--strip",
             "--target", "aarch64-linux", "-o", str(a64_exe)]
        )
        a64_out = subprocess.check_output([QEMU, str(a64_exe), *POS_ARGS], text=True, timeout=30)
        assert a64_out == outputs["noopt"], (a64_out, outputs["noopt"])

    # Verify x86-64 disassembly proofs!
    for fn in ("res_zero_scalar", "res_zero_array", "res_ternary"):
        a = asm_fn(compiler, src, fn)
        assert ("cmovb" in a or "cmovae" in a) and "idiv" not in a and "\tmul\t" not in a, (fn, a)

    # Zero-jo functions
    for fn in ("bytes_index_sub", "count_words", "count_capitals",
               "count_param_excl", "count_param_incl1", "excl_plus1"):
        a = asm_fn(compiler, src, fn)
        assert count_mnem(a, "jo") == 0, (fn, a)

    # step3_near_max: bottom-tested stepped loops (no unconditional `jmp`)
    a_s3 = asm_fn(compiler, src, "step3_near_max")
    assert count_mnem(a_s3, "jmp") == 0, a_s3

    # step3_count_zero: `cnt += 1` has no `jo` (only `add ..., 0x3; jo done` remains)
    a_s3z = asm_fn(compiler, src, "step3_count_zero")
    assert not re.search(r"\tinc\s+\S+\n\s+[0-9a-f]+:\s+[0-9a-f ]+\tjo\b", a_s3z), a_s3z
    assert count_mnem(a_s3z, "jmp") == 0, a_s3z

    # jumps_shortened: no bounds check (`jae`), no `jo` on `dec rax` or `inc`
    a_jmp = asm_fn(compiler, src, "jumps_shortened")
    assert count_mnem(a_jmp, "jae") == 0, a_jmp
    assert not re.search(r"\tdec\s+\S+\n\s+[0-9a-f]+:\s+[0-9a-f ]+\tjo\b", a_jmp), a_jmp
    assert not re.search(r"\tinc\s+\S+\n\s+[0-9a-f]+:\s+[0-9a-f ]+\tjo\b", a_jmp), a_jmp

    # nested_inversions: `i + 1` has no `jo`, nested `v += 1` keeps `jo`
    a_inv = asm_fn(compiler, src, "nested_inversions")
    assert not re.search(r"\tinc\s+rax\n\s+[0-9a-f]+:\s+[0-9a-f ]+\tjo\b", a_inv), a_inv
    assert count_mnem(a_inv, "jo") >= 1, a_inv

    # The dot product now consumes whole 16-byte vectors before its checked
    # scalar tail. Verify the original pair loop separately with SIMD off.
    dot = asm_fn(compiler, src, "step2_dot")
    assert count_mnem(dot, "pmaddwd") == 1 and count_mnem(dot, "movdqu") == 1, dot
    assert re.search(r"\tpmaddwd\b.*?\tjae\b.*?\tmovzx\b.*?\timul\b.*?\tjo\b", dot, re.S), dot
    scalar = subprocess.check_output(["objdump", "-d", "-Mintel", work / "pos-scalar"], text=True)
    for fn in ("step2_dot", "step2_squared"):
        a = next(block for block in scalar.split("\n\n") if f"{fn}_" in block.partition("\n")[0])
        assert "pmaddwd" not in a and count_mnem(a, "jae") == 1, (fn, a)
        assert "+0x1]" in a, (fn, a)
        assert "0xfffffffffffffffe" in a, (fn, a)
        assert not re.search(r"\tinc\s+\S+\n\s+[0-9a-f]+:\s+[0-9a-f ]+\tjo\b", a), (fn, a)
        assert not re.search(r"\tadd\s+r9,0x2\n\s+[0-9a-f]+:\s+[0-9a-f ]+\tjo\b", a), (fn, a)

    # Wave 27 keeps one copy of a conditional table update. Only the
    # true branch may read i+1, so that access must still have its own
    # guard as well as both checked table indices and a safe +2 step.
    a = asm_fn(compiler, src, "step2_reach")
    assert "0xfffffffffffffffe" not in a and len(re.findall(r"\tmovzx\s+\w+,BYTE PTR \[rdi\+", a)) == 2, a
    # Each byte is at most 255, so subtracting 48 can fail only by
    # borrowing. The separate i+1 byte guard still needs a full comparison.
    assert count_mnem(a, "jae") == 1 and count_mnem(a, "jb") == 2, a
    assert len(re.findall(r"\tsub\s+eax,0x30\n[^\n]*\tjb\b", a)) == 2, a
    assert re.search(r"\tjne\b.*?\tlea\s+\w+,\[\w+\+0x1\].*?\tcmp\s+\w+,rsi\b.*?\tjae\b.*?\tmovzx\b", a, re.S), a
    assert re.search(r"\tadd\s+\w+,0x2\n\s+[0-9a-f]+:\s+[0-9a-f ]+\tjo\b", a), a

    # Negative disassembly checks: unsound elisions MUST keep `jo`!
    for fn in ("neg_incl0_count", "neg_step2_inc", "neg_incl_plus1", "neg_nested_count"):
        a = asm_fn(compiler, src, fn)
        assert count_mnem(a, "jo") >= 1, (fn, a)

    print("PASS positive proofs, x86-64 disassembly, and cross-mode/AArch64 parity")


TRAP_CASES = [
    # Odd-length s[i+1] OOB traps (len=1, len=3, len=5)
    ("odd_dot_1", """
module t
use std.env (arg_view, ArgView)
@inline(never) fn f(s: ArgView) -> Int {
  var v = 0
  for i in 0..#s by 2 { v += (s[i] - 48) * (s[i + 1] - 48) }
  v
}
fn main() io { let _ = f(arg_view(1usize).unwrap()) }
""", ["9"], "out of bounds", ""),

    ("odd_dot_3", """
module t
use std.env (arg_view, ArgView)
@inline(never) fn f(s: ArgView) -> Int {
  var v = 0
  for i in 0..#s by 2 { v += (s[i] - 48) * (s[i + 1] - 48) }
  v
}
fn main() io { let _ = f(arg_view(1usize).unwrap()) }
""", ["123"], "out of bounds", ""),

    ("odd_squared_5", """
module t
use std.env (arg_view, ArgView)
@inline(never) fn f(s: ArgView) -> Int {
  var v = 0
  for i in 0..#s by 2 {
    let d = s[i] - s[i + 1]
    v += d * d
  }
  v
}
fn main() io { let _ = f(arg_view(1usize).unwrap()) }
""", ["12345"], "out of bounds", ""),

    ("odd_reach_cond_true", """
module t
use std.env (arg_view, ArgView)
@inline(never) fn f(s: ArgView) -> Int {
  var table[257]
  table[0] = 1
  for _k in 0..9 {
    for i in 0..#s by 2 {
      if table[s[i] - 48] == 1 { table[s[i + 1] - 48] = 1 }
    }
  }
  table[9]
}
fn main() io { let _ = f(arg_view(1usize).unwrap()) }
""", ["011"], "out of bounds", ""),

    # Side-effect order on odd-length trap: fast loop prints 0, tail prints 2, then traps OOB
    ("odd_side_effect_order", """
module t
use std.env (arg_view, ArgView)
use std.io (println)
@inline(never) fn f(s: ArgView) io -> Int {
  var v = 0
  for i in 0..#s by 2 {
    println("{i}")
    v += s[i] + s[i + 1]
  }
  v
}
fn main() io { let _ = f(arg_view(1usize).unwrap()) }
""", ["abc"], "out of bounds", "0\n2\n"),

    # Int.max overflow traps (MUST still trap!)
    ("ovf_incl_plus1", """
module t
@inline(never) fn f(a: Int, b: Int) -> Int {
  var x = 0
  for i in a..=b { x = i + 1 }
  x
}
fn main() { let _ = f(Int.max - 2, Int.max) }
""", [], "integer overflow", ""),

    ("ovf_excl_plus2", """
module t
@inline(never) fn f(a: Int, b: Int) -> Int {
  var x = 0
  for i in a..b { x = i + 2 }
  x
}
fn main() { let _ = f(Int.max - 2, Int.max) }
""", [], "integer overflow", ""),

    ("ovf_min_minus1", """
module t
@inline(never) fn f(a: Int, b: Int) -> Int {
  var x = 0
  for i in a..b { x = i - 1 }
  x
}
fn main() { let _ = f(Int.min, Int.min + 2) }
""", [], "integer overflow", ""),

    ("ovf_acc_nonzero_init", """
module t
@inline(never) fn f(n: Int) -> Int {
  var v = Int.max - 1
  for _i in 0..n { v += 1 }
  v
}
fn main() { let _ = f(3) }
""", [], "integer overflow", ""),

    ("ovf_nested_acc", """
module t
@inline(never) fn f(n: Int) -> Int {
  var v = Int.max - 1
  for _i in 0..n {
    for _j in 0..n { v += 1 }
  }
  v
}
fn main() { let _ = f(2) }
""", [], "integer overflow", ""),

    ("ovf_step2_dot_acc", """
module t
use std.env (arg_view, ArgView)
@inline(never) fn f(s: ArgView) -> Int {
  var v = Int.max - 1
  for i in 0..#s by 2 { v += (s[i] - 48) * (s[i + 1] - 48) }
  v
}
fn main() io { let _ = f(arg_view(1usize).unwrap()) }
""", ["99"], "integer overflow", ""),

    ("ovf_shortened_oob_plus2", """
module t
use std.env (arg_view, ArgView)
@inline(never) fn f(s: ArgView) -> Int {
  var v = 0
  for i in 0..(#s - 1) { v += s[i + 2] }
  v
}
fn main() io { let _ = f(arg_view(1usize).unwrap()) }
""", ["abc"], "out of bounds", ""),

    ("ovf_len_sub_underflow", """
module t
use std.env (arg_view, ArgView)
@inline(never) fn f(s: ArgView) -> Int {
  let x = (#s - 1) - Int.max
  x - 1
}
fn main() io { let _ = f(arg_view(1usize).unwrap()) }
""", [""], "integer overflow", ""),
]


def run_traps(compiler, work):
    for name, src_text, argv, reason, want_out in TRAP_CASES:
        src = work / f"{name}.swt"
        src.write_text(src_text)
        for label, flags in (("noopt", ["--no-opt"]), ("release", ["--release", "--strip"])):
            exe = work / f"{name}-{label}"
            subprocess.check_call([str(compiler), "build", str(src), "--no-cache", *flags, "-o", str(exe)])
            p = subprocess.run([str(exe), *argv], text=True, capture_output=True, timeout=10)
            assert p.returncode == 101, (name, label, p.returncode, p.stdout, p.stderr)
            assert p.stdout == want_out, (name, label, p.stdout, want_out)
            assert f"panic: {reason}" in p.stderr or reason in p.stderr, (name, label, p.stderr)
    print(f"PASS all {len(TRAP_CASES)} negative overflow/OOB trap tests across --no-opt and --release --strip")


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
