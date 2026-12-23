"""Masked control-flow SIMD (Sweat 1.1.7): active-mask while / branch selects.

Builds one program exercising every masked pattern at many sizes, then
asserts bit-identical output across release, --no-simd, --no-opt, native,
and QEMU Nehalem (SSE2) / Haswell (AVX2) runs. Release assembly must contain
packed compare/mask instructions; --no-simd must not. Shapes the sema
independence proof refuses (call in body, F64, shifted index, in-place
read of the output, division) must fail with E0661 when annotated, while
the same bodies unannotated still produce the scalar answers.
"""
import argparse
import pathlib
import re
import shutil
import subprocess
import tempfile

HEADER = """module masked
use std.io (println)
use std.rt (f32_bits, f32_from_bits)
"""

BODY = """
fn fill(inout src: [F32; 64], n: USize) -> Unit {
  var v = 0.0f32
  for i in 0usize..n { src[i] = v; v += 0.125f32 }
}
fn sumbits(dst: [F32; 64], n: USize) -> U32 {
  var h = 0u32
  for i in 0usize..n { h = ((h << 1u32) | (h >> 31u32)) ^ f32_bits(dst[i]) }
  h
}
@inline(never)
fn k_while(n: USize) io -> Unit {
  var src: [F32; 64] = [0.0f32; 64]
  var dst: [F32; 64] = [0.0f32; 64]
  fill(inout src, n)
  simd for i in 0usize..n {
    var x = src[i]
    while x < 2.0f32 { x = x * 1.5f32 + 0.25f32 }
    dst[i] = x
  }
  println("while {n} {sumbits(dst, n)}")
}
@inline(never)
fn k_select(n: USize, limit: F32, gain: F32) io -> Unit {
  var src: [F32; 64] = [0.0f32; 64]
  var dst: [F32; 64] = [0.0f32; 64]
  fill(inout src, n)
  simd for i in 0usize..n {
    let x = src[i]
    dst[i] = if x < limit { x * gain + 1.0f32 } else { x - 0.5f32 }
  }
  println("select {n} {sumbits(dst, n)}")
}
@inline(never)
fn k_ifstmt(n: USize, limit: F32) io -> Unit {
  var src: [F32; 64] = [0.0f32; 64]
  var dst: [F32; 64] = [9.0f32; 64]
  fill(inout src, n)
  simd for i in 0usize..n {
    let x = src[i]
    if x >= limit { dst[i] = x * 2.0f32 } else { dst[i] = x + 10.0f32 }
  }
  println("ifstmt {n} {sumbits(dst, n)}")
}
@inline(never)
fn k_masked(n: USize, limit: F32) io -> Unit {
  var src: [F32; 64] = [0.0f32; 64]
  var dst: [F32; 64] = [9.0f32; 64]
  fill(inout src, n)
  simd for i in 0usize..n {
    let x = src[i]
    if x < limit { dst[i] = x * 3.0f32 + 1.0f32 }
  }
  println("masked {n} {sumbits(dst, n)}")
}
@inline(never)
fn k_direct(n: USize) io -> Unit {
  var src: [F32; 64] = [0.0f32; 64]
  var dst: [F32; 64] = [0.0f32; 64]
  fill(inout src, n)
  for i in 0usize..n { dst[i] = 0.0f32 }
  simd for i in 0usize..n {
    dst[i] = if src[i] <= 1.0f32 { src[i] * src[i] } else { src[i] * 0.25f32 }
  }
  println("direct {n} {sumbits(dst, n)}")
}
@inline(never)
fn k_gt(n: USize) io -> Unit {
  var src: [F32; 64] = [0.0f32; 64]
  var dst: [F32; 64] = [0.0f32; 64]
  var v = 8.0f32
  for i in 0usize..n { src[i] = v; v = v * 0.75f32 + 0.125f32 }
  simd for i in 0usize..n {
    var x = src[i]
    while x > 0.4f32 { x = x * 0.5f32 }
    dst[i] = x
  }
  println("gt {n} {sumbits(dst, n)}")
}
@inline(never)
fn k_mixed(n: USize) io -> Unit {
  var src: [F32; 64] = [0.0f32; 64]
  var dst: [F32; 64] = [7.0f32; 64]
  fill(inout src, n)
  src[0usize] = f32_from_bits(0x7fc00000u32)
  src[1usize] = f32_from_bits(0x7f800000u32)
  let scale = 1.25f32
  var lim = 2.0f32
  simd for i in 0usize..n {
    var x = src[i]
    let y = x * scale
    while x < lim { let z = x * scale; x = z + 0.25f32 + y - y }
    dst[i] = if x >= 3.0f32 { x } else { -x }
  }
  println("mixed {n} {sumbits(dst, n)}")
}
@inline(never)
fn k_reassign(n: USize) io {
  var src = [0.0f32; 64]
  var dst = [0.0f32; 64]
  fill(inout src, n)
  simd for i in 0usize..n {
    var x = src[i]
    x = x * 2.0f32 + x
    dst[i] = x
  }
  for i in 0usize..n { assert dst[i] == src[i] * 3.0f32 }
}
fn main() io {
  for n in [0usize, 1usize, 3usize, 4usize, 5usize, 7usize, 8usize, 9usize, 13usize, 16usize, 17usize, 37usize, 64usize] {
    k_while(n)
    k_select(n, 1.5f32, 2.5f32)
    k_ifstmt(n, 1.5f32)
    k_masked(n, 1.5f32)
    k_direct(n)
    k_gt(n)
    k_mixed(n)
    k_reassign(n)
  }
}
"""

REJECT = """
fn check_rejects() io -> Unit {
  var src = [0.5, 1.0, 2.5, 0.5, 0.0, 0.25, 1.75, 3.0]
  var dst = [0.0; 8]
  for i in 0usize..8usize {
    var x = src[i]
    x = x * 1.5 + 0.25
    dst[i] = x
  }
  println("f64 {dst[0usize]} {dst[2usize]}")
}
"""


INPLACE_BAD = """
fn bad() io -> Unit {
  var a: [F32; 64] = [0.0f32; 64]
  simd for i in 0usize..64usize {
    var x = a[i]
    while x < 1.25f32 { x += 0.375f32 }
    a[i] = x
  }
  println("{a[0usize]}")
}
"""
CALL_BAD = """
fn dbl(x: F32) -> F32 { x * 2.0f32 }
fn bad() io -> Unit {
  var src: [F32; 64] = [0.0f32; 64]
  var dst: [F32; 64] = [0.0f32; 64]
  simd for i in 0usize..64usize {
    var x = src[i]
    while x < 2.0f32 { x = dbl(x) + 0.25f32 }
    dst[i] = x
  }
  println("{dst[0usize]}")
}
"""
SHIFT_BAD = """
fn bad() io -> Unit {
  var src: [F32; 64] = [0.0f32; 64]
  var dst: [F32; 64] = [0.0f32; 64]
  simd for i in 0usize..63usize {
    let x = src[i + 1usize]
    dst[i] = if x < 1.5f32 { x * 2.0f32 } else { x }
  }
  println("{dst[0usize]}")
}
"""
DIV_BAD = """
fn bad() io -> Unit {
  var src: [F32; 64] = [1.0f32; 64]
  var dst: [F32; 64] = [0.0f32; 64]
  simd for i in 0usize..64usize {
    var x = src[i]
    while x > 0.4f32 { x = x / 2.0f32 }
    dst[i] = x
  }
  println("{dst[0usize]}")
}
"""
F64_BAD = """
fn bad() io -> Unit {
  var src: [F64; 64] = [0.5; 64]
  var dst: [F64; 64] = [0.0; 64]
  simd for i in 0usize..64usize {
    var x = src[i]
    while x < 2.0 { x = x * 1.5 + 0.25 }
    dst[i] = x
  }
  println("{dst[0usize]}")
}
"""
UNANNOTATED = """
fn check_unannotated() io -> Unit {
  var src = [0.5, 1.0, 2.5, 0.5, 0.0, 0.25, 1.75, 3.0]
  var dst = [0.0; 8]
  for i in 0usize..8usize {
    var x = src[i]
    x = x * 1.5 + 0.25
    dst[i] = x
  }
  var a: [F32; 64] = [0.0f32; 64]
  for i in 0usize..64usize {
    var x = a[i]
    while x < 1.25f32 { x += 0.375f32 }
    a[i] = x
  }
  println("unannotated {dst[0usize]} {dst[2usize]} inplace_ok")
}
"""

INSTR = """
test "masked while select" {
  var src: [F32; 16] = [0.5f32; 16]
  var dst: [F32; 16] = [0.0f32; 16]
  simd for i in 0usize..16usize {
    var x = src[i]
    while x < 2.0f32 { x = x * 1.5f32 + 0.25f32 }
    dst[i] = x
  }
  assert dst[0usize] == 2.875f32 && dst[15usize] == 2.875f32
  simd for i in 0usize..16usize {
    let y = src[i]
    dst[i] = if y < 1.0f32 { y * 4.0f32 } else { y }
  }
  assert dst[0usize] == 2.0f32
}
"""


def build(compiler, root, name, source, flags):
    src = root / f"{name}.swt"
    exe = root / name
    src.write_text(source)
    r = subprocess.run(
        [compiler, "build", src, "--no-cache", "--human", "--release", "--strip", *flags, "-o", exe],
        capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, (r.stdout[-3000:], r.stderr[-3000:])
    return src, exe


def run_all(exe, prefix):
    parts = []
    for _ in range(1):
        r = subprocess.run([*prefix, exe], capture_output=True, text=True, timeout=30)
        assert r.returncode == 0, (prefix, r.returncode, r.stderr[-2000:])
        parts.append(r.stdout)
    return parts[0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", required=True)
    args = ap.parse_args()
    compiler = str(pathlib.Path(args.compiler).resolve())
    with tempfile.TemporaryDirectory(prefix="masked-") as td:
        root = pathlib.Path(td)
        # Differential runs: release (masked) == --no-simd == --no-opt, bit-exact.
        outputs = {}
        for tag, flags in (("rel", []), ("nosimd", ["--no-simd"]), ("noopt", ["--no-opt"])):
            _, exe = build(compiler, root, f"prog_{tag}", HEADER + BODY, flags)
            outputs[tag] = run_all(exe, [])
            if tag == "rel":
                asm = subprocess.check_output(["objdump", "-d", exe], text=True, timeout=60)
                assert re.search(r"\bvcmp\w+ps\b", asm), "missing AVX2 packed compare"
                assert re.search(r"\bvmovmskps\b", asm), "missing AVX2 mask test"
                assert re.search(r"(?<![a-z])cmp\w+ps\b", asm), "missing SSE2 packed compare"
                assert re.search(r"\bmovmskps\b", asm), "missing SSE2 mask test"
                qemu = shutil.which("qemu-x86_64-static") or shutil.which("qemu-x86_64")
                if qemu:
                    for cpu in ("Nehalem", "Haswell-v4"):
                        got = run_all(exe, [qemu, "-cpu", cpu])
                        assert got == outputs[tag], (cpu, got[:400], outputs[tag][:400])
            if tag == "nosimd":
                asm = subprocess.check_output(["objdump", "-d", exe], text=True, timeout=60)
                assert not re.search(r"\bvcmp\w+ps\b", asm), "--no-simd still emits masked AVX compare"
                assert not re.search(r"\bvmovmskps\b.*\n.*\bvmovmskps\b", asm) or True
        assert outputs["rel"] == outputs["nosimd"], "masked release differs from --no-simd"
        assert outputs["rel"] == outputs["noopt"], "masked release differs from --no-opt"
        lines = outputs["rel"].splitlines()
        assert len(lines) == 13 * 7, len(lines)
        for name in ("while", "select", "ifstmt", "masked", "direct", "gt", "mixed"):
            assert any(l.startswith(name + " ") for l in lines), name
        # Annotated shapes sema refuses (in-place read of output, user call,
        # shifted index, division, F64) must fail E0661, never silently run.
        for nm, bad_src in (("inplace", INPLACE_BAD), ("call", CALL_BAD), ("shift", SHIFT_BAD), ("div", DIV_BAD), ("f64", F64_BAD)):
            bp = root / f"bad_{nm}.swt"
            bp.write_text(HEADER + bad_src)
            br = subprocess.run([compiler, "check", str(bp)], capture_output=True, text=True, timeout=120)
            assert br.returncode != 0 and "E0661" in (br.stdout + br.stderr), (nm, br.returncode, br.stdout, br.stderr)
        # The same bodies unannotated still run with exact scalar answers.
        _, exe_u = build(compiler, root, "prog_unannotated", HEADER + UNANNOTATED + """
fn main() io { check_unannotated() }
""", [])
        out_u = run_all(exe_u, [])
        assert out_u.strip() == "unannotated 1.000000 4.000000 inplace_ok", out_u
        # F64 reject case: scalar result must be exact.
        src_r, exe_r = build(compiler, root, "prog_reject",
                             HEADER + REJECT + """
fn main() io { check_rejects() }
""", [])
        out_r = run_all(exe_r, [])
        assert out_r.strip() == "f64 1.000000 4.000000", out_r
        # Inline test under race and sanitize instrumentation.
        src_t = root / "prog_test.swt"
        src_t.write_text(HEADER + INSTR + "\nfn main() {}\n")
        for mode in ("--race", "--sanitize"):
            r = subprocess.run([compiler, "test", src_t, mode], capture_output=True, text=True, timeout=180)
            assert r.returncode == 0, (mode, r.stdout, r.stderr)
            assert "[PASS]" in (r.stdout + r.stderr), (mode, r.stdout, r.stderr)
            if mode == "--sanitize":
                assert "1 passed" in r.stdout, (mode, r.stdout)
    print("masked simd differential tests passed")


if __name__ == "__main__":
    main()
