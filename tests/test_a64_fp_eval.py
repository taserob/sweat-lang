#!/usr/bin/env python3
"""AArch64 native scalar FP evaluation verification and differential tests.

Checks that F64/F32 expressions evaluate in the FP register file without
changing IEEE-754 results, evaluation order, NaN/signed-zero behavior, call
clobbers, or ABI returns.  Compares x86-64 release, AArch64 release,
--no-opt, --no-simd, and --verify-codegen outputs, and optionally diffs
against a baseline compiler (--baseline PATH) including disassembly metrics.
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_COMPILER = ROOT / "build" / "sweat-stage2"

FP_SRC = r'''module main
@forbid(unsafe)
use std.io (println)
use std.math
use std.rt (f32_bits, f32_from_bits, f64_bits, f64_from_bits, f64_to_int, to_f32, to_f64, to_u64)

var g: F64 = 1.5
var gf: F32 = 2.5f32

struct Pair {
  x: F64
  y: F32
  z: F64
}

@inline(never)
fn bump64() -> F64 {
  g += 10.0
  g
}

@inline(never)
fn bump32() -> F32 {
  gf += 10.0f32
  gf
}

@inline(never)
fn callee(x: F64) -> F64 {
  x * 1.5 - 2.25
}

@inline(never)
fn kernel(a: F64, b: F64, c: F64) -> F64 {
  let t = a * b + c
  let u = t - a / c
  u * (t + a) - b / (c - 1.0)
}

@inline(never)
fn near_pull(xi: F64, xj: F64) -> F64 {
  let dx = xi - xj
  let near = dx * dx + 1.25
  let pull = 0.01 / (near * math.sqrt(near))
  pull
}

@inline(never)
fn order64() -> F64 {
  g - bump64()
}

@inline(never)
fn order64b() -> F64 {
  bump64() - g
}

@inline(never)
fn order32() -> F32 {
  gf - bump32()
}

@inline(never)
fn alias_local(x: F64, y: F64) -> F64 {
  var a = x
  var b = y
  a = b * a + a / b
  b = a - b * b
  a = b * a - a / b
  a + b
}

@inline(never)
fn live_across_calls(a: F64, b: F64, c: F64) -> F64 {
  let x = a * b + c
  let y = b * c - a
  let z = c * a + b
  let r1 = callee(x)
  let r2 = callee(y)
  let r3 = callee(z)
  r1 * y + r2 * z - r3 * x
}

@inline(never)
fn arr_ops(a: F64, b: F64) -> F64 {
  var xs = [a, b, a + b, a * b, a - b, b / a]
  xs[1] = xs[0] * xs[2] + xs[3]
  xs[2] += xs[1] / xs[4]
  xs[3] *= xs[2] - xs[0]
  xs[4] -= xs[3] * xs[1]
  xs[5] = math.sqrt(math.abs(xs[4])) + xs[1]
  var sum = 0.0
  for i in 0usize..6 {
    sum += xs[i] * to_f64(i + 1)
  }
  sum
}

@inline(never)
fn struct_ops(a: F64, b: F32) -> Pair {
  var p = Pair(x: a, y: b, z: a * 2.0)
  p.x += p.z * a
  p.y *= b + 1.0f32
  p.z = p.x - to_f64(p.y)
  p
}

@inline(never)
fn sroa_ops(a: F64, b: F64) -> F64 {
  var p = Pair(x: a, y: to_f32(b), z: b)
  p.x = p.x * p.z + p.x / p.z
  p.z -= p.x
  p.x + p.z
}

@inline(never)
fn f32_ops(a: F32, b: F32) -> F32 {
  var x = a * b + 1.5f32
  let y = x / (b - 0.25f32)
  x += y
  x *= 2.0f32
  x -= a
  var arr = [a, b, x, y]
  arr[2] = arr[0] * arr[1] + arr[3]
  arr[3] += arr[2] / arr[0]
  var acc = 0.0f32
  for i in 0usize..4 {
    acc += arr[i]
  }
  acc
}

@inline(never)
fn f32_cmp(a: F32, b: F32) -> Int {
  var r = 0
  if a < b { r += 1 }
  if a <= b { r += 2 }
  if a > b { r += 4 }
  if a >= b { r += 8 }
  if a == b { r += 16 }
  if a != b { r += 32 }
  r
}

@inline(never)
fn f64_cmp(a: F64, b: F64) -> Int {
  var r = 0
  if a < b { r += 1 }
  if a <= b { r += 2 }
  if a > b { r += 4 }
  if a >= b { r += 8 }
  if a == b { r += 16 }
  if a != b { r += 32 }
  r
}

@inline(never)
fn minmax_f64(a: F64, b: F64, c: F64) -> F64 {
  var r = a
  r min= b
  r max= c
  var arr = [a, b, c]
  arr[1] min= arr[0]
  arr[2] max= arr[1]
  var p = Pair(x: a, y: 0.0f32, z: c)
  p.x min= b
  p.z max= b
  r + arr[1] + arr[2] + p.x + p.z
}

@inline(never)
fn minmax_f32(a: F32, b: F32, c: F32) -> F32 {
  var r = a
  r min= b
  r max= c
  var arr = [a, b, c]
  arr[1] min= arr[0]
  arr[2] max= arr[1]
  r + arr[1] + arr[2]
}

@inline(never)
fn max64(a: F64, b: F64) -> U64 {
  var x = a
  x max= b
  f64_bits(x)
}

@inline(never)
fn max32_index(a: F32, b: F32) -> U32 {
  var xs = [a, b]
  xs[0] max= xs[1]
  f32_bits(xs[0])
}

@inline(never)
fn math_ops(x: F64) -> F64 {
  let a = math.floor(x) + math.ceil(x) - math.trunc(x)
  let b = math.sqrt(math.abs(x)) + math.abs(x)
  math.fma(a, b, x)
}

@inline(never)
fn math_ops_f32(x: F32) -> F32 {
  let a = math.floor_f32(x) + math.ceil_f32(x) - math.trunc_f32(x)
  let b = math.sqrt_f32(math.abs_f32(x)) + math.abs_f32(x)
  math.fma_f32(a, b, x)
}

@inline(never)
fn ret_with_drop(a: F64) -> F64 {
  var xs = List.filled(8, a)
  xs[1] = a * 2.0
  return xs[0] + xs[1] * xs[2]
}

@inline(never)
fn list_f64_for_iter(a: F64, b: F64) -> (U64, Int) {
  var xs = List.filled(6, 0.0)
  xs[0] = a
  xs[1] = b
  xs[2] = a * 2.5 - 1.25
  xs[3] = b * 3.0 + a
  xs[4] = -7.75
  xs[5] = 42.625
  var acc = 0.0
  var isum = 0
  for v in xs {
    acc = acc * 1.5 + v
    isum = isum * 31 + f64_to_int(v)
  }
  (f64_bits(acc), isum)
}

@inline(never)
fn list_f32_for_iter(a: F32, b: F32) -> U32 {
  var xs = List.filled(5, 0.0f32)
  xs[0] = a
  xs[1] = b
  xs[2] = a + b
  xs[3] = a * b - 1.5f32
  xs[4] = -3.25f32
  var acc = 0.0f32
  for v in xs {
    acc = acc * 1.25f32 + v
  }
  f32_bits(acc)
}

@inline(never)
fn list_f64_matmul_style(n: USize) -> U64 {
  var a = List.filled(n * n, 0.0)
  var b = List.filled(n * n, 0.0)
  for r in 0usize..n {
    for c in 0usize..n {
      a[r * n + c] = to_f64((r * 7 + c * 3 + 1) % 13) * 0.5
      b[r * n + c] = to_f64((r * 5 + c * 11 + 2) % 17) * 0.25
    }
  }
  var cmat = List.filled(n * n, 0.0)
  for r in 0usize..n {
    for c in 0usize..n {
      var s = 0.0
      for k in 0usize..n {
        s += a[r * n + k] * b[k * n + c]
      }
      cmat[r * n + c] = s
    }
  }
  var fold = 0.0
  var ifold = 0
  for v in cmat {
    fold += v * 0.125
    ifold = (ifold * 31 + f64_to_int(v)) & 0xffffffff
  }
  f64_bits(fold) ^ to_u64(ifold)
}

@inline(never)
fn nbits64(x: F64) -> U64 {
  if x != x { 0x7ff8000000000000u64 } else { f64_bits(x) }
}

@inline(never)
fn nbits32(x: F32) -> U32 {
  if x != x { 0x7fc00000u32 } else { f32_bits(x) }
}

fn main() io {
  let q = f64_from_bits(0x7ff8000000001234u64)
  let qn = f64_from_bits(0xfff8000000004321u64)
  let inf = f64_from_bits(0x7ff0000000000000u64)
  let nz = f64_from_bits(0x8000000000000000u64)
  let q32 = f32_from_bits(0x7fc01234u32)
  let nz32 = f32_from_bits(0x80000000u32)
  println("k {nbits64(kernel(1.5, -2.25, 3.0))} {nbits64(kernel(q, 2.0, 3.0))} {nbits64(kernel(1.0, 0.0, -0.0))} {nbits64(kernel(inf, 2.0, 3.0))}")
  println("np {nbits64(near_pull(3.0, 1.0))} {nbits64(near_pull(-2.5, 4.75))} {nbits64(near_pull(q, 1.0))}")
  g = 1.5
  println("ord {nbits64(order64())} {g}")
  g = 1.5
  println("ord2 {nbits64(order64b())} {g}")
  gf = 2.5f32
  println("ord32 {nbits32(order32())} {nbits32(gf)}")
  println("alias {nbits64(alias_local(1.5, -2.25))} {nbits64(alias_local(q, 2.0))}")
  println("live {nbits64(live_across_calls(1.5, -2.25, 3.0))} {nbits64(live_across_calls(q, 2.0, 3.0))}")
  println("arr {nbits64(arr_ops(1.5, -2.25))} {nbits64(arr_ops(0.0, -0.0))} {nbits64(arr_ops(q, 2.0))}")
  let p = struct_ops(1.5, -2.25f32)
  println("st {nbits64(p.x)} {nbits32(p.y)} {nbits64(p.z)}")
  println("sroa {nbits64(sroa_ops(1.5, -2.25))} {nbits64(sroa_ops(q, 2.0))}")
  println("f32 {nbits32(f32_ops(1.5f32, -2.25f32))} {nbits32(f32_ops(0.0f32, -0.0f32))} {nbits32(f32_ops(q32, 2.0f32))}")
  println("cmp {f64_cmp(1.5, -2.25)} {f64_cmp(1.5, 1.5)} {f64_cmp(q, 1.5)} {f64_cmp(1.5, q)} {f64_cmp(q, qn)}")
  println("cmp32 {f32_cmp(1.5f32, -2.25f32)} {f32_cmp(1.5f32, 1.5f32)} {f32_cmp(q32, 1.5f32)} {f32_cmp(1.5f32, q32)}")
  println("mm {nbits64(minmax_f64(1.5, -2.25, 3.0))} {nbits64(minmax_f64(nz, 0.0, -0.0))} {nbits64(minmax_f64(q, 5.0, -5.0))} {nbits64(minmax_f64(5.0, q, -5.0))}")
  println("mm32 {nbits32(minmax_f32(1.5f32, -2.25f32, 3.0f32))} {nbits32(minmax_f32(nz32, 0.0f32, -0.0f32))}")
  println("max64 {max64(q, 1.0)} {max64(1.0, q)} {max64(nz, 0.0)} {max64(0.0, nz)} {max64(-1.0, 1.0)}")
  println("max32 {max32_index(q32, 1.0f32)} {max32_index(1.0f32, q32)} {max32_index(nz32, 0.0f32)} {max32_index(0.0f32, nz32)} {max32_index(-1.0f32, 1.0f32)}")
  println("max_mix {f32_bits(minmax_f32(q32, 5.0f32, -5.0f32))}")
  println("math {nbits64(math_ops(1.5))} {nbits64(math_ops(-2.25))} {nbits64(math_ops(nz))} {nbits64(math_ops(q))}")
  println("math32 {nbits32(math_ops_f32(1.5f32))} {nbits32(math_ops_f32(-2.25f32))} {nbits32(math_ops_f32(nz32))} {nbits32(math_ops_f32(q32))}")
  println("drop {nbits64(ret_with_drop(1.5))} {nbits64(ret_with_drop(-2.25))}")
  let (lf_bits, lf_int) = list_f64_for_iter(3.75, -9.5)
  println("lfor {lf_bits} {lf_int} {list_f32_for_iter(1.5f32, -2.25f32)} {list_f64_matmul_style(5usize)}")
  println("raw {f64_bits(kernel(q, 2.0, 3.0))} {f64_bits(kernel(inf, 2.0, 3.0))} {f64_bits(arr_ops(q, 2.0))}")
}
'''

passed = 0
failed = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}" + (f" ({detail})" if detail else ""))
    else:
        failed += 1
        print(f"  [FAIL] {name}" + (f" ({detail})" if detail else ""))


def run_cmd(cmd: list[str], timeout: int = 180) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=ROOT)


def build_and_run(compiler: Path, work: Path, tag: str, flags: list[str],
                  qemu: str | None, extra: list[str] | None = None) -> tuple[bool, str, Path]:
    src = work / "fp_eval.swt"
    src.write_text(FP_SRC)
    exe = work / f"fp_eval_{tag}"
    cmd = [str(compiler), "build", str(src), "--no-cache", "--human", "-o", str(exe)]
    cmd += extra or []
    cmd += flags
    b = run_cmd(cmd)
    if b.returncode != 0:
        check(f"{tag}: build", False, (b.stderr or b.stdout).strip()[:300])
        return False, "", exe
    runner = [qemu, str(exe)] if qemu else [str(exe)]
    r = run_cmd(runner)
    if r.returncode != 0:
        check(f"{tag}: run", False, f"rc={r.returncode} {(r.stderr or r.stdout).strip()[:240]}")
        return False, "", exe
    return True, r.stdout, exe


def disasm(objdump: str, exe: Path) -> str:
    r = run_cmd([objdump, "-d", str(exe)])
    if r.returncode != 0:
        return ""
    return r.stdout


def extract_fn(asm: str, needle: str) -> str:
    out: list[str] = []
    inside = False
    for line in asm.splitlines():
        if line.endswith(">:") and "<" in line:
            if inside:
                break
            inside = needle in line
        if inside:
            out.append(line)
    return "\n".join(out)


def count_insns(asm: str) -> int:
    return sum(1 for l in asm.splitlines() if re.match(r"\s*[0-9a-f]+:", l))


def count_fmov(asm: str) -> int:
    return len(re.findall(r"\bfmov\b", asm))


def count_cross_fmov(asm: str) -> int:
    return len(re.findall(r"\bfmov\s+(?:x\d+,\s*d\d+|d\d+,\s*x\d+)", asm))


def count_fma(asm: str) -> int:
    return len(re.findall(r"\b(?:fmadd|fmsub|fnmadd|fnmsub)\b", asm))


def portable(out: str) -> str:
    # Raw NaN payload propagation differs between x86-64 SSE and AArch64;
    # those lines are compared against the baseline AArch64 compiler instead.
    return "\n".join(line for line in out.splitlines() if not line.startswith("raw "))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(DEFAULT_COMPILER))
    ap.add_argument("--baseline", default=None)
    args = ap.parse_args()
    compiler = Path(args.compiler).resolve()
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    objdump = shutil.which("llvm-objdump")
    if qemu is None or objdump is None:
        print("qemu-aarch64-static and llvm-objdump are required", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory(prefix="sweat_a64_fp_") as td:
        work = Path(td)
        results: dict[str, str] = {}
        exes: dict[str, Path] = {}
        configs = [
            ("x64_rel", ["--release"], None, []),
            ("a64_rel", ["--release"], qemu, ["--target", "aarch64-linux"]),
            ("a64_noopt", ["--no-opt"], qemu, ["--target", "aarch64-linux"]),
            ("a64_nosimd", ["--release", "--no-simd"], qemu, ["--target", "aarch64-linux"]),
            ("a64_verify", ["--release", "--verify-codegen"], qemu, ["--target", "aarch64-linux"]),
        ]
        ok_all = True
        for tag, flags, runner, extra in configs:
            ok, out, exe = build_and_run(compiler, work, tag, flags, runner, extra)
            ok_all = ok_all and ok
            if ok:
                results[tag] = out
                exes[tag] = exe
                check(f"{tag}: output non-empty", len(out.splitlines()) >= 10, f"{len(out.splitlines())} lines")

        if not ok_all or "x64_rel" not in results or "a64_rel" not in results:
            print("AArch64 FP evaluation test could not complete builds/runs", file=sys.stderr)
            return 1

        ref = results["a64_rel"]
        x64_portable = portable(results["x64_rel"])
        check("a64_rel: portable output matches x86-64 release",
              portable(ref) == x64_portable)
        # FCMP sets V on unordered operands. Using signed LT for max=
        # selected the right operand even if it was NaN. Check both orders
        # and exact signed-zero/NaN bits against constants, independently
        # of either backend or the old compiler.
        expected = {
            "max64": [0x7ff8000000001234, 0x3ff0000000000000, 1 << 63, 0, 0x3ff0000000000000],
            "max32": [0x7fc01234, 0x3f800000, 1 << 31, 0, 0x3f800000],
            "max_mix": [0x7fc01234],
        }
        for name, bits in expected.items():
            check(f"{name}: ordered selection, unordered and tied operands preserve lhs",
                  name + " " + " ".join(map(str, bits)) in ref.splitlines())
        for tag in ("a64_noopt", "a64_nosimd", "a64_verify"):
            check(f"{tag}: matches a64 release bit-for-bit", results.get(tag) == ref)

        # IEEE/ordering/edge coverage markers from the test program.
        check("covers NaN, signed zero, infinities, F32, min/max, drops, List[F64] for-iter",
              all(k in ref for k in ("k ", "np ", "ord ", "cmp ", "mm ", "f32 ", "math ", "drop ", "lfor ", "raw ")))

        # Disassembly: strict IEEE (no implicit FMA) and native FP domain.
        a64_asm = disasm(objdump, exes["a64_rel"])
        check("a64 max64: direct FP selection", "fcsel" in extract_fn(a64_asm, "max64"))
        for fn in ("kernel", "near_pull", "arr_ops", "minmax_f64", "live_across_calls",
                   "list_f64_for_iter", "list_f32_for_iter", "list_f64_matmul_style"):
            body = extract_fn(a64_asm, fn)
            check(f"a64 {fn}: function found", bool(body))
            check(f"a64 {fn}: no implicit FMA", count_fma(body) == 0)
        for fn, max_cross in (("kernel", 8), ("near_pull", 8), ("arr_ops", 16), ("live_across_calls", 12)):
            body = extract_fn(a64_asm, fn)
            n = count_cross_fmov(body)
            check(f"a64 {fn}: cross-domain fmov bounded", n <= max_cross, f"cross={n} <= {max_cross}")

        if args.baseline:
            base = Path(args.baseline).resolve()
            ok, out, exe = build_and_run(base, work, "baseline_a64_rel", ["--release"], qemu,
                                         ["--target", "aarch64-linux"])
            check("baseline_a64_rel: build/run", ok)
            if ok:
                # The old backend is not an oracle for the unordered max=
                # cases above. All other lines must still match exactly.
                def unaffected(text):
                    return [line for line in text.splitlines() if line.split()[0] not in expected]

                check("baseline_a64_rel: bit-exact parity outside unordered max=",
                      unaffected(out) == unaffected(ref))
                base_asm = disasm(objdump, exe)
                check("disasm: total cross-domain fmov reduced",
                      count_cross_fmov(a64_asm) < count_cross_fmov(base_asm),
                      f"new={count_cross_fmov(a64_asm)} base={count_cross_fmov(base_asm)}")
                check("disasm: total fmov reduced",
                      count_fmov(a64_asm) < count_fmov(base_asm),
                      f"new={count_fmov(a64_asm)} base={count_fmov(base_asm)}")
                for fn in ("kernel", "near_pull", "arr_ops", "minmax_f64", "live_across_calls"):
                    nb = extract_fn(base_asm, fn)
                    nn = extract_fn(a64_asm, fn)
                    check(f"disasm {fn}: fewer cross-domain fmov",
                          count_cross_fmov(nn) < count_cross_fmov(nb),
                          f"new={count_cross_fmov(nn)} base={count_cross_fmov(nb)}")
                    check(f"disasm {fn}: not larger",
                          count_insns(nn) <= count_insns(nb),
                          f"new={count_insns(nn)} base={count_insns(nb)}")

    print(f"AArch64 FP evaluation summary: {passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
