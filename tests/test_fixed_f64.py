"""Check bounded x86-64 floating point loops, ordered accesses and scalar fallbacks."""
import argparse
import math
from pathlib import Path
import random
import re
import shutil
import struct
import subprocess
import tempfile

HEADER = """@forbid(unsafe)
module fixed
use std.rt (f64_bits, f64_from_bits, to_u64)
use std.io (println)
use std.math
"""

PAIRS = """
fn kernel(n: Int, step: F64) io {
  var a = [0.75, 1.25, 1.5, 3.0, 0.0, 0.0, 0.0, 0.0]
  var b = [2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0]
  for _ in -1..n {
    for i in 0usize..3usize {
      let x = a[i]
      var acc = a[4usize + i]
      for j in (i + 1usize)..4usize {
        let d = x - a[j]
        let q = step / std.math.sqrt(1.0 + d * d)
        acc -= d * q
        a[j + 4usize] += d * q
      }
      a[4usize + i] = acc
    }
    for i in 0usize..2usize {
      let k = i * 2usize
      a[k] += a[k + 4usize] * step
      a[k + 1usize] += a[k + 5usize] * step
      b[k] *= a[k]
      b[k + 1usize] *= a[k + 1usize]
    }
  }
  for i in 0usize..8usize { println("{f64_bits(a[i])} {f64_bits(b[i])}") }
  println("{f64_bits(step)}")
}

fn main() io {
  for n in -3..19 { kernel(n, 0.007) }
}
"""

FALLBACK = """
fn sqrt(x: F64) -> F64 { x + x }

fn main() io {
  var a = [2.0, 3.0, 4.0, 5.0]
  for _ in 1usize..3usize {
    for i in 0usize..4usize { a[i] = 1.0 / sqrt(a[i]) }
  }
  for i in 0usize..4usize { println("{f64_bits(a[i])}") }
}
"""

SPECIAL = """
fn main() io {
  let p = f64_from_bits(0x7ff8000000001234u64)
  let q = f64_from_bits(0x7ff8000000005678u64)
  var a = [0.0, -0.0, p, q, -1.0, 2.0]
  for _ in 1usize..2usize {
    for i in 0usize..3usize {
      let j = i * 2usize
      a[j] = 1.0 / std.math.sqrt(a[j])
      a[j + 1usize] = 1.0 / std.math.sqrt(a[j + 1usize])
    }
  }
  for i in 0usize..6usize { println("{f64_bits(a[i])}") }
}
"""

PRESSURE = """
fn main() io {
  var a = [1.25, 1.5, 1.75, 2.0, 2.25, 2.5, 2.75, 3.0]
  var b = [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
  for _ in 0usize..7usize {
    for i in 0usize..8usize {
      b[i] += 1.0 / std.math.sqrt(a[i])
      b[i] *= 2.0 / std.math.sqrt(a[i] + 1.0)
      b[i] -= 3.0 / std.math.sqrt(a[i] + 2.0)
    }
    for i in 0usize..8usize { a[i] += b[i] * b[i] }
  }
  for i in 0usize..8usize { println("{f64_bits(a[i])} {f64_bits(b[i])}") }
}
"""

TRAP = """
fn main() io {
  var a = [1.0, 2.0]
  for _ in 0..2 {
    for i in 0usize..3usize { a[i] *= 2.0 }
  }
  println("{f64_bits(a[1usize])}")
}
"""


def bits(value):
    return struct.unpack("=Q", struct.pack("=d", value))[0]


def reference():
    step = 0.007
    for n in range(-3, 19):
        a = [0.75, 1.25, 1.5, 3.0, 0.0, 0.0, 0.0, 0.0]
        b = [float(i) for i in range(2, 10)]
        for _ in range(-1, n):
            for i in range(3):
                for j in range(i + 1, 4):
                    d = a[i] - a[j]
                    q = step / math.sqrt(1.0 + d * d)
                    a[4 + i] -= d * q
                    a[4 + j] += d * q
            for k in range(4):
                a[k] += a[k + 4] * step
                b[k] *= a[k]
        for x, y in zip(a, b):
            yield f"{bits(x)} {bits(y)}"
        yield str(bits(step))


def overlapping():
    """Generate both independent pairs and read-after-write hazards."""
    rng = random.Random(512)
    for case in range(40):
        yield f"""
fn test{case}() io {{
  var a = [1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0]
  for _ in 0..4 {{
    for i in 0usize..3usize {{
      let k = i * 2usize
      let f = 1.0 / std.math.sqrt(2.0 + a[k] * a[k])
"""
        for _ in range(5):
            d, s = rng.randrange(3), rng.randrange(3)
            op = rng.choice(["=", "-=", "+=", "*="])
            for j in [0, 1]:
                yield f"      a[k + {d+j}usize] {op} a[k + {s+j}usize] * f\n"
        yield """
    }
  }
  for i in 0usize..8usize { println("{f64_bits(a[i])}") }
}
"""
    yield "fn main() io {\n" + "".join(f"  test{i}()\n" for i in range(40)) + "}\n"


TRIPLES = """
fn run(n: Int, scale: F64) io {
  var a = [0.75; 29]
  for i in 0usize..29usize {
    a[i] = f64_from_bits(0x3fe0000000000000u64 + to_u64(i) * 0x0001000000000000u64)
  }
  a[0usize] = -0.0
  a[28usize] = f64_from_bits(0x7ff8000000000007u64)
  for _ in 0..n {
    for i in 0usize..8usize {
      let k = i * 3usize + 1usize
      let x = a[k]
      let y = a[k + 1usize]
      let z = a[k + 2usize]
      let f = scale / std.math.sqrt(x * x + (y * y + z * z))
      a[k] -= x * f
      a[k + 1usize] -= y * f
      a[k + 2usize] -= z * f
    }
  }
  for i in 0usize..29usize { println("{f64_bits(a[i])}") }
}

fn main() io {
  for n in -1..11 { run(n, 0.03) }
}
"""


ROWS = """
struct Point {
  x: F64
  y: F64
  z: F64

  fn project(ref q: Point) -> F64 { self.x * q.x + self.y * q.y + self.z * q.z }
  fn square -> F64 { self.x * self.x + self.y * self.y + self.z * self.z }
}

fn total(ref pts: List[Point], ref q: Point, lo: USize, hi: USize) -> F64 {
  var acc = -0.0
  for i in lo..hi { acc += pts[i].project(q) + pts[i].square() }
  acc
}

fn main() io {
  var pts = List[Point]()
  let values = [1.0, -1.0, -0.0, 0.25, 1.0e-200, f64_from_bits(1u64),
                f64_from_bits(0x7ff0000000000000u64), f64_from_bits(0x7ff8000000000007u64)]
  for i in 0usize..8usize { pts.push(Point(x: values[i], y: values[i % 2usize], z: 1.0)) }
  let q = Point(x: 1.0e20, y: -1.0e20, z: 1.0)
  for lo in 0usize..9usize {
    for hi in 0usize..9usize { println("{f64_bits(total(pts, q, lo, hi))}") }
  }
}
"""


def check(compiler, root, source, packed=None, trap=None, wide=None, ops=("sqrtpd", "divpd")):
    src, exe = root / "main.swt", root / "fixed"
    src.write_text(HEADER + source)
    outputs = []
    for extra in [[], ["--no-simd"]]:
        subprocess.run([compiler, "build", src, "--no-cache", "--release", "--strip", "--human",
                        *extra, "-o", exe], check=True, timeout=45)
        asm = subprocess.check_output(["objdump", "-d", exe], text=True, timeout=20)
        if packed is not None:
            for op in ops:
                present = bool(re.search(rf"\b{op}\b", asm))
                assert present == (packed and not extra), (op, extra, present)
        if wide is not None:
            for opcode in ("vsqrtpd", "vdivpd"):
                assert bool(re.search(rf"\b{opcode}\s+.*%ymm", asm)) == (wide and not extra)
        run = subprocess.run([exe], capture_output=True, text=True, timeout=10)
        if trap:
            assert run.returncode == 101 and trap in run.stderr.lower(), (extra, run)
        else:
            assert run.returncode == 0 and run.stdout, (extra, run)
        outputs.append(run.stdout.splitlines())
        if (wide or packed) and not extra and not trap:
            qemu = shutil.which("qemu-x86_64") or shutil.which("qemu-x86_64-static")
            if qemu:
                for cpu in ("Haswell", "Nehalem"):
                    emulated = subprocess.run([qemu, "-cpu", cpu, exe], capture_output=True,
                                              text=True, check=True, timeout=10)
                    assert emulated.stdout == run.stdout, cpu
    assert len(outputs[0]) == len(outputs[1])
    for i, (a, b) in enumerate(zip(*outputs)):
        assert a == b, (i, a, b)
    return outputs[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default="build/sweat-stage2")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Python assertions required")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        assert check(args.compiler, root, PAIRS, True) == list(reference())
        ops = ("movhpd", "mulpd", "addpd")
        rows = check(args.compiler, root, ROWS, True, ops=ops)
        assert rows[2] == str(bits(8.0))
        assert check(args.compiler, root, ROWS.replace(".square()", ".square"), True, ops=ops) == rows
        regrouped = ROWS.replace("self.y * q.y + self.z * q.z", "(self.y * q.y + self.z * q.z)")
        assert check(args.compiler, root, regrouped, False, ops=ops)[2] == str(bits(6.0))
        check(args.compiler, root, ROWS.replace("hi in 0usize..9usize", "hi in 9usize..10usize"),
              True, "bounds", ops=ops)
        check(args.compiler, root, TRIPLES, wide=True)
        check(args.compiler, root, TRIPLES.replace("a[k + 2usize] -= z", "a[k + 1usize] -= z"), wide=False)
        check(args.compiler, root, SPECIAL, True)
        check(args.compiler, root, PRESSURE, True)
        check(args.compiler, root, FALLBACK, False)
        check(args.compiler, root, "".join(overlapping()))
        check(args.compiler, root, TRAP, False, "bounds")
        check(args.compiler, root, TRAP.replace("a[i] *=", "a[i - 1usize] *="), False, "overflow")
    print("Fixed F64 loops passed bitwise equality, ordered writes, custom calls and checked traps")


if __name__ == "__main__":
    main()
