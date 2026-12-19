"""Match x86-64 SIMD predicate batches, tails and scalar fallbacks against Python."""
import argparse
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

HEADER = """@forbid(unsafe)
module predicates
use std.io (println)
use std.rt (to_f64)
"""

SOURCE = HEADER + """
fn high(x: F64, limit: F64) -> Int {
  var state = x
  for _ in 0..5 {
    let next = 1.0 - state * 0.5
    state = next
    if state > limit { return 1 }
  }
  0
}

fn count(n: Int, cutoff: F64) -> Int {
  var hits = 4
  for i in 0..n {
    let sample = to_f64(i) / 8.0
    hits += high(sample, cutoff)
  }
  hits
}

fn low(x: F64) -> Int {
  var state = x
  for _ in 0..3 {
    state = state - 1.0
    if state <= 11.0 { return 0 }
  }
  1
}

fn pack(n: Int) -> Int {
  var bits = 3
  for i in 0..n {
    bits = (bits << 1) | low(to_f64(i))
  }
  bits
}

fn grouped(n: Int) -> (Int, Int) {
  var bits = 2
  var total = 9
  for i in 0..n {
    let q = to_f64(i) / 4.0
    bits = (bits << 1) + high(q, 1.25)
    if i % 16 == 15 {
      total += bits
      bits = 0
    }
  }
  (total, bits)
}

fn ordered(x: F64) -> Int {
  var y = x
  for _ in 0..4 {
    y = y / y
    if y >= 1.0 { return 1 }
  }
  0
}

fn nonzero(n: Int) -> Int {
  var hits = 0
  for i in 0..n {
    hits += ordered(to_f64(i) - 4.0)
  }
  hits
}

fn main() io {
  for n in -2..138 {
    let a = count(n, 0.75)
    let b = pack(n)
    let (c, d) = grouped(n)
    let e = nonzero(n)
    println("{a} {b} {c} {d} {e}")
  }
}
"""

TRAP = HEADER + """
fn yes(x: F64) -> Int {
  var t = x
  for _ in 0..3 {
    t = t + 1.0
    if t < 100.0 { return 1 }
  }
  0
}
fn main() io {
  var hits = Int.max - 10
  for i in 0..19 {
    hits += yes(to_f64(i))
  }
  println("{hits}")
}
"""


def high(value, limit):
    for _ in range(5):
        value = 1 - value * 0.5
        if value > limit:
            return 1
    return 0


def expected(n):
    hits = sum(high(i / 8, 0.75) for i in range(n)) + 4
    word, bits, total = 3, 2, 9
    for i in range(n):
        word = (word << 1) | int(i > 14)
        bits = (bits << 1) + high(i / 4, 1.25)
        if i % 16 == 15:
            total += bits
            bits = 0
    signed = (word + 2**63) % 2**64 - 2**63
    nonzero = max(0, n) - int(n > 4)
    return f"{hits} {signed} {total} {bits} {nonzero}"


def run(compiler, root, source, flags, vectors, expected_lines, trap=None):
    src, exe = root / "main.swt", root / "predicates"
    src.write_text(source)
    subprocess.run([compiler, "build", src, "--no-cache", "--release", "--strip", "--human",
                    *flags, "-o", exe], check=True, timeout=30)
    asm = subprocess.check_output(["objdump", "-d", exe], text=True, timeout=20)
    for op in ("vmovmskpd", "kmovw"):
        assert len(re.findall(rf"\b{op}\b", asm)) == vectors, (op, flags, vectors)
    commands = [[exe]]
    qemu = shutil.which("qemu-x86_64-static") or shutil.which("qemu-x86_64")
    if qemu and vectors:
        commands += [[qemu, "-cpu", cpu, exe] for cpu in ("Haswell-v4", "Nehalem")]
    for command in commands:
        result = subprocess.run(command, timeout=30, capture_output=True, text=True)
        if trap:
            assert result.returncode == 101 and trap in result.stderr, (command, result)
        else:
            assert result.returncode == 0, (command, result)
            got = result.stdout.splitlines()
            assert len(got) == len(expected_lines), (command, len(got))
            for n, (actual, want) in enumerate(zip(got, expected_lines), -2):
                assert actual == want, (command, n, actual, want)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default="build/sweat-stage2")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Python assertions required")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        lines = [expected(n) for n in range(-2, 138)]
        run(args.compiler, root, SOURCE, [], 4, lines)
        run(args.compiler, root, SOURCE, ["--no-simd"], 0, lines)
        run(args.compiler, root, TRAP, [], 1, [], "overflow")
        contract = TRAP.replace("  var t", "  requires x < 4.0\n  var t")
        run(args.compiler, root, contract, [], 0, [], "precondition violated [E2008] blame=caller")
    print("SIMD classifier loops passed ordered comparisons, tails, bit packing, overflow and contracts")


if __name__ == "__main__":
    main()
