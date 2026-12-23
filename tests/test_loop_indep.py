"""Typed independence checks for annotated `simd for` / `par for` loops.

Sweat 1.1.7: sema proves annotated `NK_EX_FOR` loops (4u32 `simd`,
8u32 `par`, 12u32 both) independent before the shared masked/parallel
lowering may consume them. Proved loops execute with ordinary scalar
semantics in every mode (packed/threaded only where the lowering's
narrower pattern also matches); a loop outside the subset is rejected
with `E0661` and never silently downgraded. 14 positives and 39
negatives from the independence workstream are kept verbatim.

Run with a compiler whose parser sets the annotation bits:

    python3 tests/test_loop_indep.py --compiler build/sweat-stage2
"""

import argparse
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

HDR = "use std.io (println)\nuse std.rt (wrapping_add, wrapping_mul, to_u64, to_usize, to_int, to_f32)\n"

PRE = """  let inp: [I64; 4] = [1i64, 2i64, 3i64, 4i64]
  let inp2: [I64; 4] = [10i64, 20i64, 30i64, 40i64]
  var out: [I64; 4] = [0i64; 4]
  var out2: [I64; 4] = [0i64; 4]
"""

POST = '  println("{out[0]} {out[1]} {out[2]} {out[3]}")\n'

FPRE = """  let src: [F32; 4] = [0.5f32, 9.5f32, 10.0f32, -3.0f32]
  var dst: [F32; 4] = [0.0f32; 4]
"""

FPOST = """  assert dst[0] == 10.5f32
  assert dst[1] == 10.5f32
  assert dst[2] == 10.0f32
  assert dst[3] == 10.0f32
  println("ok")
"""

FPRE2 = """  let src: [F32; 4] = [0.5f32, 2.0f32, 1.5f32, 4.0f32]
  var dst: [F32; 4] = [0.0f32; 4]
"""

FPOST2 = """  assert dst[0] == 3.5f32
  assert dst[1] == 4.0f32
  assert dst[2] == 4.5f32
  assert dst[3] == 8.0f32
  println("ok")
"""


def wrap(body, fn="main() io", extra=""):
    return f"module case\n\n{HDR}{extra}\nfn {fn} {{\n{body}\n}}\n"


POSITIVES = [
    ("simd-basic", wrap(PRE + """  simd for i in 0usize..4usize {
    let v = wrapping_add(inp[i], 1i64)
    out[i] = v
  }
""" + POST), "2 3 4 5"),
    ("par-simd-while-if", wrap(PRE + """  par simd for i in 0usize..4usize {
    var acc = inp[i]
    var k = 0usize
    while k < 3usize {
      acc = wrapping_add(acc, inp2[i])
      k = wrapping_add(k, 1usize)
    }
    if acc > 100i64 {
      out[i] = acc
    } else {
      out[i] = wrapping_add(acc, 2i64)
    }
  }
""" + POST), "33 64 95 124"),
    ("par-var-hi", wrap(PRE + """  let n = 4usize
  par for i in 0usize..n {
    out[i] = wrapping_mul(inp[i], inp2[i])
  }
""" + POST), "10 40 90 160"),
    ("conversions", wrap(PRE + """  simd for i in 0usize..4usize {
    out[i] = wrapping_add(inp[i], to_usize(to_u64(i)) == 0usize ? 0i64 : 0i64)
  }
""" + POST), "1 2 3 4"),
    ("ref-param-input", wrap("""  let inp: [I64; 4] = [1i64, 2i64, 3i64, 4i64]
  println("{kern(ref inp)}")
""", extra="""fn kern(ref inp: [I64; 4]) -> I64 {
  var out: [I64; 4] = [0i64; 4]
  simd for i in 0usize..4usize {
    out[i] = wrapping_add(inp[i], 5i64)
  }
  wrapping_add(wrapping_add(out[0], out[1]), wrapping_add(out[2], out[3]))
}
"""), "30"),
    # An unannotated loop keeps ordinary semantics (checked add, nonlocal
    # accumulation) and is untouched by the independence proof.
    ("plain-for-unchanged", wrap(PRE + """  var acc = 0i64
  for i in 0usize..4usize {
    acc = acc + inp[i]
    out[i] = inp[i] + 1i64
  }
  println("{acc}")
""" + POST), "10\n2 3 4 5"),
    ("f32-simd-while", wrap(FPRE + """  simd for i in 0usize..4usize {
    var x = src[i]
    while x < 10.0f32 {
      x = x + 1.0f32
    }
    dst[i] = x
  }
""" + FPOST), "ok"),
    ("f32-par-while", wrap(FPRE + """  par for i in 0usize..4usize {
    var x = src[i]
    while x < 10.0f32 {
      x = x + 1.0f32
    }
    dst[i] = x
  }
""" + FPOST), "ok"),
    ("f32-parsimd-while", wrap(FPRE + """  par simd for i in 0usize..4usize {
    var x = src[i]
    while x < 10.0f32 {
      x = x + 1.0f32
    }
    dst[i] = x
  }
""" + FPOST), "ok"),
    ("f32-simd-if", wrap(FPRE2 + """  simd for i in 0usize..4usize {
    let x = src[i]
    dst[i] = if x < 2.0f32 { x + 3.0f32 } else { x * 2.0f32 }
  }
""" + FPOST2), "ok"),
    ("f32-par-if", wrap(FPRE2 + """  par for i in 0usize..4usize {
    let x = src[i]
    dst[i] = if x < 2.0f32 { x + 3.0f32 } else { x * 2.0f32 }
  }
""" + FPOST2), "ok"),
    ("f32-parsimd-if", wrap(FPRE2 + """  par simd for i in 0usize..4usize {
    let x = src[i]
    dst[i] = if x < 2.0f32 { x + 3.0f32 } else { x * 2.0f32 }
  }
""" + FPOST2), "ok"),
    ("f32-arith-compound-neg", wrap("""  let src: [F32; 4] = [1.0f32, 2.0f32, 3.0f32, 4.0f32]
  var dst: [F32; 4] = [0.0f32; 4]
  simd for i in 0usize..4usize {
    var x = src[i]
    x += 1.0f32
    x -= 0.5f32
    x *= 2.0f32
    let y = -x
    if y < 0.0f32 {
      dst[i] = y
    } else {
      dst[i] = x
    }
  }
  assert dst[0] == -3.0f32
  assert dst[1] == -5.0f32
  assert dst[2] == -7.0f32
  assert dst[3] == -9.0f32
  println("ok")
"""), "ok"),
    ("f32-masked-store", wrap("""  let src: [F32; 4] = [0.5f32, 2.0f32, 1.5f32, 4.0f32]
  var dst: [F32; 4] = [0.0f32; 4]
  par simd for i in 0usize..4usize {
    if src[i] > 1.5f32 {
      dst[i] = src[i]
    }
  }
  assert dst[0] == 0.0f32
  assert dst[1] == 2.0f32
  assert dst[2] == 0.0f32
  assert dst[3] == 4.0f32
  println("ok")
"""), "ok"),
]

NEGATIVES = [
    ("nonlocal-accum", wrap(PRE + """  var acc = 0i64
  simd for i in 0usize..4usize {
    acc = wrapping_add(acc, inp[i])
  }
""" + POST)),
    ("two-outputs", wrap(PRE + """  simd for i in 0usize..4usize {
    out[i] = inp[i]
    out2[i] = inp2[i]
  }
""" + POST)),
    ("read-output", wrap(PRE + """  simd for i in 0usize..4usize {
    out[i] = wrapping_add(out[i], inp[i])
  }
""" + POST)),
    ("offset-index", wrap(PRE + """  simd for i in 0usize..4usize {
    out[i] = inp[wrapping_add(i, 1usize)]
  }
""" + POST)),
    ("div", wrap(PRE + """  simd for i in 0usize..4usize {
    out[i] = inp[i] / 2i64
  }
""" + POST)),
    ("checked-add", wrap(PRE + """  simd for i in 0usize..4usize {
    out[i] = inp[i] + 1i64
  }
""" + POST)),
    ("user-call", wrap(PRE + """  simd for i in 0usize..4usize {
    out[i] = helper(inp[i])
  }
""" + POST, extra="fn helper(x: I64) -> I64 { x }\n")),
    ("effect-call", wrap(PRE + """  simd for i in 0usize..4usize {
    println("x")
    out[i] = inp[i]
  }
""" + POST)),
    ("break", wrap(PRE + """  simd for i in 0usize..4usize {
    if i == 2usize { break }
    out[i] = inp[i]
  }
""" + POST)),
    ("assert", wrap(PRE + """  simd for i in 0usize..4usize {
    assert inp[i] > 0i64
    out[i] = inp[i]
  }
""" + POST)),
    ("return-in-body", wrap(PRE + """  simd for i in 0usize..4usize {
    out[i] = inp[i]
    return
  }
""" + POST)),
    ("par-no-io", wrap(PRE + """  par for i in 0usize..4usize {
    out[i] = inp[i]
  }
""" + POST, fn="main()")),
    ("signed-range", wrap(PRE + """  simd for i in 0..4 {
    out[i] = inp[i]
  }
""" + POST)),
    ("lo-nonzero", wrap(PRE + """  simd for i in 1usize..4usize {
    out[i] = inp[i]
  }
""" + POST)),
    ("inclusive", wrap(PRE + """  simd for i in 0usize..=3usize {
    out[i] = inp[i]
  }
""" + POST)),
    ("step", wrap(PRE + """  simd for i in 0usize..4usize by 1usize {
    out[i] = inp[i]
  }
""" + POST)),
    ("indexed-pattern", wrap(PRE + """  simd for i, x in inp {
    out[i] = x
  }
""" + POST)),
    ("count-form", wrap(PRE + """  simd for i in 4usize {
    out[i] = inp[i]
  }
""" + POST)),
    ("list-input", wrap("""  var xs: List[I64] = List.from([1i64, 2i64])
  var out: [I64; 4] = [0i64; 4]
  simd for i in 0usize..2usize {
    out[i] = xs[i]
  }
""" + POST)),
    ("hi-too-big", wrap(PRE + """  simd for i in 0usize..9usize {
    out[i] = inp[i]
  }
""" + POST)),
    ("shift-var", wrap(PRE + """  let s = 1u32
  simd for i in 0usize..4usize {
    out[i] = inp[i] << s
  }
""" + POST)),
    ("closure-escape", wrap(PRE + """  simd for i in 0usize..4usize {
    let f = fn() -> I64 { inp[i] }
    out[i] = f()
  }
""" + POST)),
    ("shadow-index", wrap(PRE + """  simd for i in 0usize..4usize {
    var i = 0usize
    out[i] = inp[i]
  }
""" + POST)),
    ("shadow-output", wrap(PRE + """  simd for i in 0usize..4usize {
    var out = 0i64
    out = inp[i]
  }
""" + POST)),
    ("nested-for", wrap(PRE + """  simd for i in 0usize..4usize {
    for j in 0usize..2usize {
      out[i] = wrapping_add(inp[i], 1i64)
    }
  }
""" + POST)),
    ("while-output", wrap(PRE + """  simd for i in 0usize..4usize {
    var k = 0usize
    while k < 1usize {
      out[i] = inp[i]
      k = wrapping_add(k, 1usize)
    }
  }
""" + POST)),
    ("double-write-same-path", wrap(PRE + """  simd for i in 0usize..4usize {
    out[i] = inp[i]
    out[i] = inp2[i]
  }
""" + POST)),
    ("compound-assign-out", wrap(PRE + """  simd for i in 0usize..4usize {
    out[i] += inp[i]
  }
""" + POST)),
    ("float-body", wrap(PRE + """  var fout: [F64; 4] = [0f64; 4]
  simd for i in 0usize..4usize {
    fout[i] = 1.5f64
  }
""" + POST)),
    ("neg", wrap(PRE + """  simd for i in 0usize..4usize {
    out[i] = -inp[i]
  }
""" + POST)),
    ("f32-div", wrap(FPRE + """  simd for i in 0usize..4usize {
    dst[i] = src[i] / 2.0f32
  }
""" + FPOST)),
    ("f32-mixed-arith", wrap(FPRE + """  simd for i in 0usize..4usize {
    dst[i] = src[i] + 1i64
  }
""" + FPOST)),
    ("f32-to-int-conversion", wrap(FPRE + """  var out: [I64; 4] = [0i64; 4]
  simd for i in 0usize..4usize {
    out[i] = to_int(src[i])
  }
""" + POST)),
    ("int-to-f32-conversion", wrap(PRE + """  var dst: [F32; 4] = [0.0f32; 4]
  simd for i in 0usize..4usize {
    dst[i] = to_f32(inp[i])
  }
""" + POST)),
    ("f64-arith", wrap("""  let src: [F64; 4] = [0.5f64, 1.5f64, 2.5f64, 3.5f64]
  var dst: [F64; 4] = [0.0f64; 4]
  simd for i in 0usize..4usize {
    dst[i] = src[i] + 1.0f64
  }
""" + FPOST)),
    ("f32-mixed-store", wrap(FPRE + """  var out: [I64; 4] = [0i64; 4]
  simd for i in 0usize..4usize {
    out[i] = src[i]
  }
""" + POST)),
    ("f32-mixed-index", wrap(FPRE + """  simd for i in 0usize..4usize {
    var k = 0usize
    dst[i] = src[k]
  }
""" + FPOST)),
    ("f32-closure-escape", wrap(FPRE + """  simd for i in 0usize..4usize {
    let f = fn() -> F32 { src[i] }
    dst[i] = f()
  }
""" + FPOST)),
    ("int-compound-local", wrap(PRE + """  simd for i in 0usize..4usize {
    var acc = inp[i]
    acc += 1i64
    out[i] = acc
  }
""" + POST)),
]


def run(cmd, timeout=180):
    return subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)


def positives(compiler, path):
    for name, source, expected in POSITIVES:
        suite = path / f"{name}.swt"
        suite.write_text(source)
        exe = path / name
        proc = run([str(compiler), "build", str(suite), "--no-cache", "--human",
                    "-o", str(exe)])
        assert proc.returncode == 0, (name, proc.stdout, proc.stderr)
        out = run([str(exe)], timeout=30)
        assert out.returncode == 0 and out.stdout.strip() == expected, (
            name, out.stdout, out.stderr)
        print(f"ok {name}: {expected!r}")


def negatives(compiler, path):
    for name, source in NEGATIVES:
        suite = path / f"{name}.swt"
        suite.write_text(source)
        proc = run([str(compiler), "check", str(suite), "--human"], timeout=120)
        text = proc.stdout + proc.stderr
        assert proc.returncode != 0 and "E0661" in text, (name, proc.returncode, text)
        print(f"rejected {name}: E0661")


def explain(compiler):
    proc = run([str(compiler), "explain", "E0661", "--json"], timeout=60)
    assert proc.returncode == 0 and "E0661" in proc.stdout, (proc.stdout, proc.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = parser.parse_args()
    compiler = Path(args.compiler)
    assert compiler.exists(), compiler
    explain(compiler)
    with tempfile.TemporaryDirectory(prefix="loop_indep_") as td:
        path = Path(td)
        positives(compiler, path)
        negatives(compiler, path)
    print("loop independence: all checks passed")


if __name__ == "__main__":
    main()
