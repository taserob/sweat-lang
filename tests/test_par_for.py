"""Check real multicore `par for` / `par simd for` lowering (Sweat 1.1.7).

Every annotated loop here must first pass the sema independence proof
(`sweatc.loop_indep`, E0661 otherwise): distinct F32 fixed-array input
and output, exact-index accesses, no calls, no division, no in-place
read of the output, no F64. The generated program compares every
`par`/`par simd` result against the ordinary scalar loop in the same
binary, bit for bit (F32 bits), across sizes below and above the
dispatch threshold (8192), including branch-select, if-statement,
single-branch (masked store), invariant and NaN/Inf forms. The same
program built with --no-opt, --no-simd, --race and --sanitize must
agree exactly. Refused annotated shapes (in-place, user call, F64,
division, offset index, oversized literal bound) must fail with E0661;
unannotated equivalents keep plain scalar semantics.

Release assembly must contain packed masked instructions for the
`par simd` kernels and opt-notes must report the dispatch `applied`.
"""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

HEADER = """module parfor
use std.io (println)
use std.audio (f32_to_bits, f32_from_bits)
use std.rt (wrapping_add)
fn seed(i: USize) -> F32 {
  var v = 1.0f32
  var j = 0usize
  while j < i % 89usize { v = v + 1.5f32; j = j + 1usize }
  v
}
fn acc_of(a: [F32; 20005]) -> U32 {
  var s = 0u32
  for i in 0usize..20005 { s = wrapping_add(s, f32_to_bits(a[i])) }
  s
}
"""

BODY = """
@inline(never)
fn check_invariants(a: F32, b: F32, c: F32, d: F32, n: USize) io {
  var src = [1.0f32; 9008]
  var dst = [-1.0f32; 9008]
  for i in 0usize..n { src[i] = seed(i) }
  par simd for i in 0usize..n {
    let x = src[i]
    dst[i] = (x * d + c) * b - a
  }
  for i in 0usize..n {
    let expected = (src[i] * d + c) * b - a
    assert f32_to_bits(dst[i]) == f32_to_bits(expected)
  }
  for i in n..9008usize { assert dst[i] == -1.0f32 }
}
fn main() io {
  check_invariants(11.0f32, 3.0f32, 2.5f32, 0.75f32, 9001usize)
  let lim = 77.0f32
  var big = [0.0f32; 20005]
  var big2 = [0.0f32; 20005]
  for i in 0usize..20005 { big[i] = seed(i) }
  for n in [0usize, 1usize, 3usize, 17usize, 100usize, 8191usize, 8192usize, 8193usize, 9000usize, 16383usize, 16384usize, 20005usize] {
    for i in 0usize..20005 { big2[i] = 0.0f32 }
    par simd for i in 0usize..n {
      var x = big[i]
      let y = x * 2.0f32
      while x < lim { x = x * 1.25f32 + y }
      big2[i] = x
    }
    var bad = 0
    for i in 0usize..n {
      var x = big[i]
      let y = x * 2.0f32
      while x < lim { x = x * 1.25f32 + y }
      if f32_to_bits(big2[i]) != f32_to_bits(x) { bad = bad + 1 }
    }
    println("while n={n} bad={bad}")
  }
  par simd for i in 0usize..9000 {
    let x = big[i]
    big2[i] = if x < 40.0f32 { x * 0.5f32 } else { x + 9.0f32 }
  }
  var bad4 = 0
  for i in 0usize..9000 {
    let x = big[i]
    let want = if x < 40.0f32 { x * 0.5f32 } else { x + 9.0f32 }
    if f32_to_bits(big2[i]) != f32_to_bits(want) { bad4 = bad4 + 1 }
  }
  println("ifexpr bad={bad4}")
  par for i in 0usize..9000 {
    let x = big[i]
    if x < 40.0f32 { big2[i] = x * 0.5f32 } else { big2[i] = x + 9.0f32 }
  }
  var bad5 = 0
  for i in 0usize..9000 {
    let x = big[i]
    let want = if x < 40.0f32 { x * 0.5f32 } else { x + 9.0f32 }
    if f32_to_bits(big2[i]) != f32_to_bits(want) { bad5 = bad5 + 1 }
  }
  println("parscalar bad={bad5}")
  par simd for i in 0usize..9000 {
    let x = big[i]
    if x < 40.0f32 { big2[i] = x }
  }
  var bad6 = 0
  for i in 0usize..9000 {
    let x = big[i]
    let want = if x < 40.0f32 { x } else { x + 9.0f32 }
    if f32_to_bits(big2[i]) != f32_to_bits(want) { bad6 = bad6 + 1 }
  }
  println("singlebranch bad={bad6}")
  big[0usize] = f32_from_bits(0x7fc00000u32)
  big[1usize] = f32_from_bits(0x7f800000u32)
  big[2usize] = f32_from_bits(0xff800000u32)
  par simd for i in 0usize..9000 {
    let x = big[i]
    big2[i] = if x < lim { x * 2.0f32 } else { x - 1.0f32 }
  }
  var bad7 = 0
  for i in 0usize..9000 {
    let x = big[i]
    let want = if x < lim { x * 2.0f32 } else { x - 1.0f32 }
    if f32_to_bits(big2[i]) != f32_to_bits(want) { bad7 = bad7 + 1 }
  }
  println("naninf bad={bad7}")
  // A scalar worker and the scalar tail of the last packed chunk
  // must ignore stale high lanes when testing loop termination.
  for i in 0usize..9001 { big[i] = 1.0f32 }
  par for i in 0usize..9001 {
    var x = big[i]
    while x < 3.0f32 { x = x + 1.0f32 }
    big2[i] = x
  }
  for i in 0usize..9001 { assert big2[i] == 3.0f32 }
  par simd for i in 0usize..9001 {
    var x = big[i]
    while x < 5.0f32 { x = x + 1.0f32 }
    big2[i] = x
  }
  for i in 0usize..9001 { assert big2[i] == 5.0f32 }
  for i in 0usize..9000 { big2[i] = seed(i) }
  println("plaincall acc={acc_of(big2)}")
}
"""

EXPECTED = [
    "while n=0 bad=0",
    "while n=1 bad=0",
    "while n=3 bad=0",
    "while n=17 bad=0",
    "while n=100 bad=0",
    "while n=8191 bad=0",
    "while n=8192 bad=0",
    "while n=8193 bad=0",
    "while n=9000 bad=0",
    "while n=16383 bad=0",
    "while n=16384 bad=0",
    "while n=20005 bad=0",
    "ifexpr bad=0",
    "parscalar bad=0",
    "singlebranch bad=0",
    "naninf bad=0",
]

NEGATIVE_PROGRAMS = {
    "inplace": """
fn main() io {
  var a: [F32; 9000] = [1.0f32; 9000]
  par simd for i in 0usize..9000 {
    var x = a[i]
    while x < 77.0f32 { x = x * 1.25f32 + 3.0f32 }
    a[i] = x
  }
  println("{a[0usize]}")
}
""",
    "call": """
fn seed2(i: USize) -> F32 { 1.0f32 }
fn main() io {
  var src: [F32; 9000] = [1.0f32; 9000]
  var dst: [F32; 9000] = [0.0f32; 9000]
  par for i in 0usize..9000 {
    dst[i] = seed2(i)
  }
  println("{dst[0usize]}")
}
""",
    "f64": """
fn main() io {
  var src: [F64; 9000] = [1.0; 9000]
  var dst: [F64; 9000] = [0.0; 9000]
  par simd for i in 0usize..9000 {
    var x = src[i]
    while x < 77.0 { x = x * 1.25 + 3.0 }
    dst[i] = x
  }
  println("{dst[0usize]}")
}
""",
    "div": """
fn main() io {
  var src: [F32; 9000] = [8.0f32; 9000]
  var dst: [F32; 9000] = [0.0f32; 9000]
  par simd for i in 0usize..9000 {
    var x = src[i]
    while x > 0.4f32 { x = x / 2.0f32 }
    dst[i] = x
  }
  println("{dst[0usize]}")
}
""",
    "offset": """
fn main() io {
  var src: [F32; 9000] = [1.0f32; 9000]
  var dst: [F32; 9000] = [0.0f32; 9000]
  par for i in 0usize..8999usize {
    dst[i] = src[i + 1usize]
  }
  println("{dst[0usize]}")
}
""",
    "bigbound": """
fn main() io {
  var src: [F32; 16] = [1.0f32; 16]
  var dst: [F32; 16] = [0.0f32; 16]
  par simd for i in 0usize..9000usize {
    dst[i] = src[i]
  }
  println("{dst[0usize]}")
}
""",
}


def run(cmd, timeout=300):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def exercise_dispatch(exe, expected, work):
    """Verify worker creation and recovery with the same per-element checks."""
    cpus = sorted(os.sched_getaffinity(0))
    if len(cpus) < 2 or not shutil.which("strace"):
        raise RuntimeError("--exercise-dispatch requires strace and at least two CPUs")
    trace = work / "workers.trace"
    def check(label, affinity, inject=()):
        result = run(["taskset", "-c", affinity, "strace", "-f", "-e", "trace=clone",
                      "-o", str(trace), *inject, exe], timeout=60)
        assert result.returncode == 0 and result.stdout == expected, (label, result)
        text = trace.read_text()
        created = len(re.findall(r"(?:clone\(|clone resumed>).*?=\s*[1-9]\d*\s*$", text, re.M))
        failed = text.count("EAGAIN (")
        print(f"{label}: {created} workers started, {failed} launch failures, output matched")
        return created, failed

    pair = f"{cpus[0]},{cpus[1]}"
    workers, failures = check("two CPUs", pair)
    assert workers >= 6 and failures == 0
    assert check("one CPU", str(cpus[0])) == (0, 0)
    assert check("first launch fails", pair, ["--inject=clone:error=EAGAIN:when=1"]) == (workers - 1, 1)
    assert check("all launches fail", pair, ["--inject=clone:error=EAGAIN"]) == (0, workers)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="build/sweat-stage2")
    ap.add_argument("--bench", action="store_true", help="also require a wall-clock win on a heavy kernel")
    ap.add_argument("--exercise-dispatch", action="store_true", help="trace worker starts and force launch failures on Linux")
    args = ap.parse_args()
    compiler = str(Path(args.compiler).resolve())
    with tempfile.TemporaryDirectory(prefix="parfor") as td:
        src = Path(td) / "parfor.swt"
        src.write_text(HEADER + BODY)
        # Refused annotated shapes fail E0661 in sema (never silently scalar).
        for nm, body in NEGATIVE_PROGRAMS.items():
            bad_src = Path(td) / f"bad_{nm}.swt"
            bad_src.write_text(HEADER + body)
            r = run([compiler, "check", str(bad_src)])
            if r.returncode == 0 or "E0661" not in (r.stdout + r.stderr):
                print(f"FAIL: annotated {nm} loop not refused with E0661 (rc={r.returncode})")
                print((r.stdout + r.stderr)[-1500:])
                return 1
        rel = str(Path(td) / "par_rel")
        built = run([compiler, "build", str(src), "--release", "--strip", "--no-cache", "--opt-notes", "-o", rel])
        if built.returncode != 0:
            print(built.stdout[-2000:], built.stderr[-2000:])
            return 1
        notes = built.stdout + built.stderr
        if "parallel_simd_for" not in notes or "parallel_for" not in notes:
            print("FAIL: opt-notes do not report applied par dispatch")
            print(notes[-3000:])
            return 1
        if "E0661" in notes:
            print("FAIL: positive program rejected by sema")
            print(notes[-3000:])
            return 1
        out = run([rel], timeout=30)
        assert out.returncode == 0, out.stderr
        lines = out.stdout.strip().splitlines()
        for want in EXPECTED:
            if want not in lines:
                print(f"FAIL: missing/wrong line {want!r} in release output {lines!r}")
                return 1
        if not any(line.startswith("plaincall acc=") for line in lines):
            print(f"FAIL: unannotated call-loop checksum missing in {lines!r}")
            return 1
        if args.exercise_dispatch:
            exercise_dispatch(rel, out.stdout, Path(td))
        # Every mode must agree exactly with the release output.
        for tag, flags in (("noopt", ["--no-opt"]), ("nosimd", ["--no-simd", "--release", "--strip"])):
            exe = str(Path(td) / f"par_{tag}")
            b = run([compiler, "build", str(src), *flags, "--no-cache", "-o", exe])
            if b.returncode != 0:
                print(f"FAIL: {tag} build failed")
                print((b.stdout + b.stderr)[-2000:])
                return 1
            o = run([exe], timeout=30)
            assert o.returncode == 0, o.stderr
            if o.stdout != out.stdout:
                print(f"FAIL: {tag} output differs from release output")
                print("release:", out.stdout)
                print(tag + ":", o.stdout)
                return 1
        # Race/sanitize modes never dispatch (scalar loop); a test-block
        # suite exercising par/par-simd loops must pass cleanly there.
        suite = Path(td) / "par_race_test.swt"
        suite.write_text(HEADER + '''
test "par modes under instrumentation" {
  var src = [1.0f32; 9000]
  var dst = [0.0f32; 9000]
  for i in 0usize..9000 { src[i] = seed(i) }
  par simd for i in 0usize..9000 {
    var x = src[i]
    while x < 77.0f32 { x = x * 1.25f32 + 3.0f32 }
    dst[i] = x
  }
  par for i in 0usize..9000 {
    let x = src[i]
    dst[i] = if x < 40.0f32 { x * 0.5f32 } else { x + 9.0f32 }
  }
  for i in 0usize..9000 {
    let x = src[i]
    let want = if x < 40.0f32 { x * 0.5f32 } else { x + 9.0f32 }
    assert f32_to_bits(dst[i]) == f32_to_bits(want)
  }
}
fn main() io {}
''')
        for flag in ("--race", "--sanitize"):
            r = run([compiler, "test", str(suite), flag, "--human"])
            if r.returncode != 0 or "[PASS]" not in (r.stdout + r.stderr):
                print(f"FAIL: {flag} test suite failed")
                print((r.stdout + r.stderr)[-2500:])
                return 1
        # Packed masked instructions must be present in the release binary.
        if shutil.which("objdump"):
            dis = run(["objdump", "-d", rel]).stdout
            if not re.search(r"cmp(?:eq|lt|le|gt|ge|ne|ord|unord)?ps", dis):
                print("FAIL: release binary lacks packed compare (cmpps family)")
                return 1
            if "movmskps" not in dis:
                print("FAIL: release binary lacks packed movmskps")
                return 1
        if args.bench:
            bench_src = Path(td) / "parbench.swt"
            bench_src.write_text(HEADER + """
fn main() io {
  var src = [1.0f32; 262144]
  var dst = [0.0f32; 262144]
  for rep in 0usize..200usize {
    par simd for i in 0usize..262144 {
      var x = src[i]
      while x < 1000000000000.0f32 { x = x * 1.5f32 + x * 0.25f32 }
      dst[i] = x
    }
  }
  println("d={f32_to_bits(dst[12345])}")
}
""")
            scalar_src = Path(td) / "parbench_scalar.swt"
            scalar_src.write_text(HEADER + """
fn main() io {
  var src = [1.0f32; 262144]
  var dst = [0.0f32; 262144]
  for rep in 0usize..200usize {
    for i in 0usize..262144 {
      var x = src[i]
      while x < 1000000000000.0f32 { x = x * 1.5f32 + x * 0.25f32 }
      dst[i] = x
    }
  }
  println("d={f32_to_bits(dst[12345])}")
}
""")
            import time as _time
            outputs = set()
            def timed(s, name):
                exe = str(Path(td) / name)
                r = run([compiler, "build", str(s), "--release", "--strip", "--no-cache", "-o", exe])
                if r.returncode != 0:
                    print(r.stdout[-2000:]); sys.exit(1)
                vals = []
                for _ in range(3):
                    t = _time.perf_counter()
                    result = run([exe])
                    vals.append(_time.perf_counter() - t)
                    assert result.returncode == 0 and result.stdout.startswith("d="), result
                    outputs.add(result.stdout)
                return sorted(vals)[1]
            par_t = timed(bench_src, "bench_par")
            sca_t = timed(scalar_src, "bench_scalar")
            assert len(outputs) == 1, outputs
            print(f"bench par={par_t:.3f}s scalar={sca_t:.3f}s")
            if not par_t < sca_t * 0.75:
                print("FAIL: par bench not below 75% of scalar")
                return 1
    print("par-for checks passed: exact results, dispatch notes, packed instructions, E0661 refusals, mode agreement")
    return 0


if __name__ == "__main__":
    sys.exit(main())
