#!/usr/bin/env python3
"""Wasm32 constant-operand arithmetic: trap-preserved fast paths.

Covers const-mul boundary checks (mul by 0/1 never traps, overflow
still traps), const-shift guard elision (counts >= width still trap),
and pow2 div/rem on negative dividends, plus compound forms. Wasm
rt_panic is a kindless trap; the runner maps it to the native panic
exit code 101.
"""
import argparse
import subprocess
import tempfile
from pathlib import Path

WASI = """
const fs = require('fs');
const { WASI } = require('wasi');
const buf = fs.readFileSync(process.argv[1]);
if (!WebAssembly.validate(buf)) { console.error('validate'); process.exit(2); }
const wasi = new WASI({ version: 'preview1', returnOnExit: true });
const mod = new WebAssembly.Module(buf);
const inst = new WebAssembly.Instance(mod, wasi.getImportObject());
try { process.exitCode = wasi.start(inst); }
catch (e) { process.exitCode = 101; }
"""

POSITIVE_SRC = r"""
module constops_pos
use std.io (println)
fn main() io {
  let vals = [-100, -17, -9, -8, -7, -1, 0, 1, 7, 8, 9, 17, 100]
  for x in vals {
    var y = x
    y /= 8
    var z = x
    z %= 8
    println("{x} {x / 8} {x % 8} {y} {z} {x * 8} {x * 0} {x * 1}")
  }
  let a = -9223372036854775807
  let na = -a
  println("{a * -1} {a * 1} {na}")
  var c1 = 6
  c1 *= 8
  var c2 = -9
  c2 /= 8
  var c3 = -9
  c3 %= 8
  println("{c1} {c2} {c3}")
  let u = 123456789u64
  println("{u / 8u64} {u % 8u64} {u * 8u64} {u * 0u64} {u * 1u64}")
  let v = 3u64
  let big = 1u64 << 63u64
  let shr = 256u64 >> 2u64
  println("{big} {v << 7u64} {shr} {v >> 0u64}")
  let d1 = -17 / 3
  let d2 = -17 % 3
  let d3 = 17 / -3
  let d4 = 17 % -3
  println("{d1} {d2} {d3} {d4}")
}
"""

TRAP_CASES = [
    ("mul_max8", "let x = Int.max\n  println(\"{x * 8}\")"),
    ("mul_min_neg1", "let x = Int.min\n  println(\"{x * -1}\")"),
    ("mul_min2", "let x = Int.min\n  println(\"{x * 2}\")"),
    ("mul_compound", "var x = Int.max\n  x *= 8\n  println(\"{x}\")"),
    ("mul_umax2", "let x = 18446744073709551615u64\n  println(\"{x * 2u64}\")"),
    ("shl64", "let v = 1u64\n  println(\"{v << 64u64}\")"),
    ("shr64", "let v = 256u64\n  println(\"{v >> 64u64}\")"),
    ("shl_const64", "FULL:module constops_trap\nuse std.io (println)\nconst C: U64 = 64u64\nfn main() io {\n  let v = 1u64\n  println(\"{v << C}\")\n}\n"),
    ("div_zero", "let x = 5\n  println(\"{x / 0}\")"),
    ("rem_zero", "let x = 5\n  println(\"{x % 0}\")"),
    ("div_min_neg1", "let x = Int.min\n  println(\"{x / -1}\")"),
]


def trunc_div(a, b):
    q = abs(a) // abs(b)
    return -q if (a < 0) != (b < 0) else q


def expected_positive():
    rows = []
    for x in [-100, -17, -9, -8, -7, -1, 0, 1, 7, 8, 9, 17, 100]:
        rows.append(f"{x} {trunc_div(x, 8)} {x - trunc_div(x, 8) * 8} "
                    f"{trunc_div(x, 8)} {x - trunc_div(x, 8) * 8} {x * 8} 0 {x}")
    a = -9223372036854775807
    rows.append(f"{-a} {a} {-a}")
    rows.append("48 -1 -1")
    u = 123456789
    rows.append(f"{u // 8} {u % 8} {u * 8} 0 {u}")
    rows.append(f"{1 << 63} {3 << 7} {256 >> 2} 3")
    rows.append(f"{trunc_div(-17, 3)} {-17 - trunc_div(-17, 3) * 3} "
                f"{trunc_div(17, -3)} {17 - trunc_div(17, -3) * -3}")
    return "\n".join(rows) + "\n"


def run_case(compiler, work, name, source, extra=""):
    src = work / f"{name}.swt"
    src.write_text(source)
    exe = work / f"{name}.wasm"
    b = subprocess.run(
        [str(compiler), "build", str(src), "--release", "--target", "wasm32",
         "--no-cache", "-o", str(exe)],
        capture_output=True, text=True, timeout=120)
    assert b.returncode == 0, (name, b.stderr)
    return subprocess.run(
        ["node", "--no-warnings", "-e", WASI, str(exe)],
        capture_output=True, text=True, timeout=60)


def main(cc):
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        r = run_case(cc, work, "pos", POSITIVE_SRC)
        assert r.returncode == 0, (r.returncode, r.stdout, r.stderr)
        assert r.stdout == expected_positive(), (r.stdout, expected_positive())
        print("positive const-ops: exact output ok")
        for name, body in TRAP_CASES:
            if body.startswith("FULL:"):
                src = body[5:]
            else:
                src = ("module constops_trap\nuse std.io (println)\n"
                       "fn main() io {\n  " + body + "\n}\n")
            r = run_case(cc, work, name, src)
            assert r.returncode == 101, (name, r.returncode, r.stdout, r.stderr)
            assert r.stdout.strip() == "", (name, r.stdout)
            print(f"{name}: trap exit 101 ok")
    print("ALL wasm_const_ops tests PASSED!")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default="build/sweat-stage2")
    main(parser.parse_args().compiler.resolve())
