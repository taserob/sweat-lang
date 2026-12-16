"""Check generated branch, loop and copy-on-write programs against a Python model."""
import argparse
import operator
from pathlib import Path
import random
import shlex
import subprocess
import tempfile

from test_backends import QEMU, run_wasm_wasi
from test_checked_math import EDGES, MIN, signed

BATCH = 256
OPS = {
    "wrapping_add(x, y)": operator.add,
    "wrapping_sub(x, y)": operator.sub,
    "wrapping_mul(x, y)": operator.mul,
    "x ^ y": operator.xor,
    "x & y": operator.and_,
    "x | y": operator.or_,
}
TESTS = {"<": operator.lt, ">=": operator.ge, "<=": operator.le, ">": operator.gt}


def literal(n):
    return "Int.min" if n == MIN else str(n)


def generate(seed, index):
    # A case's contents must not depend on batch size or earlier cases.
    rng = random.Random(f"{seed}:{index}")
    a, b = (rng.choice(EDGES) if rng.randrange(2) else signed(rng.getrandbits(64)) for _ in range(2))
    rounds = rng.randrange(2, 10)
    yes, no = rng.sample(list(OPS), 2)
    compare = rng.choice(list(TESTS))
    divisor = rng.choice([2, 3, 7, 13, 256, 65537, 2147483647, rng.randrange(2, 1 << 62)])
    op = rng.choice(["/", "%"])
    if rng.randrange(2):
        divisor = -divisor
    mask = signed(rng.getrandbits(64))

    # Use arbitrary-precision math, reduce at wrapping operations, and truncate
    # toward zero without Python's floating-point division or floor rounding.
    x, y = a, b
    for i in range(rounds):
        operation = OPS[yes if TESTS[compare](x, y) else no]
        z = signed(operation(x, y)) ^ mask
        quotient = abs(z) // abs(divisor)
        if (z < 0) != (divisor < 0):
            quotient = -quotient
        x, y = (quotient if op == "/" else z - quotient * divisor), x ^ y ^ i
    expected = f"{x} {y}"

    # Alternate scalars and a mutable list. The second assignment needs the
    # pre-mutation value of both slots even after the first slot was updated.
    if index % 2:
        start = "var p = List[Int]()\n  p.push(a)\n  p.push(b)"
        read = "let old = p\n    let x = old[0usize]\n    let y = old[1usize]"
        assign = f"p[0usize] = z {op} ({divisor})\n    p[1usize] = old[0usize] ^ old[1usize] ^ i"
        result = "(p[0usize], p[1usize])"
    else:
        start = "var x = a\n  var y = b"
        read = "let old = x"
        assign = f"x = z {op} ({divisor})\n    y = old ^ y ^ i"
        result = "(x, y)"
    code = f"""fn case_{index}(a: Int, b: Int) -> (Int, Int) {{
  {start}
  for i in 0..{rounds} {{
    {read}
    let next = if x {compare} y {{ {yes} }} else {{ {no} }}
    let z = next ^ ({literal(mask)})
    {assign}
  }}
  {result}
}}
"""
    call = f"  show(case_{index}({literal(a)}, {literal(b)}))"
    return code, call, expected


def source(cases):
    funcs, calls, _ = zip(*cases)
    return """@forbid(unsafe)
module differential
use std.io (println)
use std.rt (wrapping_add, wrapping_sub, wrapping_mul)
fn show(pair: (Int, Int)) io {
  let (x, y) = pair
  println("{x} {y}")
}
""" + "".join(funcs) + "fn main() io {\n" + "\n".join(calls) + "\n}\n"


def run_batch(args, root, start, count):
    cases = [generate(args.seed, i) for i in range(start, start + count)]
    src = root / "differential.swt"
    src.write_text(source(cases))
    replay = (f"python3 tests/test_differential.py --compiler {shlex.quote(args.compiler)} "
              f"--seed {args.seed} --start {start} --cases {count}")
    for target in ("x86_64", "aarch64", "wasm32"):
        exe = root / f"{target}-{start}"
        try:
            build = subprocess.run([args.compiler, "build", src, "--no-cache", "--release",
                                    "--strip", "--human", "--target", target, "-o", exe],
                                   capture_output=True, text=True, timeout=45)
            if build.returncode:
                raise SystemExit(f"{target} build failed ({build.returncode})\n{replay}\n{build.stderr[:1500]}")
            if target == "wasm32":
                proc = run_wasm_wasi(str(exe))
            else:
                command = [QEMU, exe] if target == "aarch64" else [exe]
                proc = subprocess.run(command, capture_output=True, text=True, timeout=20)
        except (subprocess.TimeoutExpired, OSError) as exc:
            raise SystemExit(f"{target} unavailable or timed out\n{replay}\n{exc}") from exc
        rows = proc.stdout.splitlines()
        for j, case in enumerate(cases):
            actual = rows[j] if j < len(rows) else "<missing>"
            if actual != case[2]:
                raise SystemExit(f"{target} case {start + j} failed with exit {proc.returncode}\n"
                                 f"{replay}\nexpected {case[2]}, got {actual[:100]}\n"
                                 f"{proc.stderr[:700]}\n{source([case])}")
        if proc.returncode or len(rows) != count:
            raise SystemExit(f"{target} exit {proc.returncode}, {len(rows)} lines, expected {count}\n"
                             f"{replay}\n{proc.stderr[:700]}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default="build/sweat-stage2")
    parser.add_argument("--seed", type=int, default=237)
    parser.add_argument("--start", type=int, default=0)
    parser.add_argument("--cases", type=int, default=2048)
    args = parser.parse_args()
    if args.start < 0 or args.cases < 1:
        parser.error("--start must be nonnegative and --cases must be positive")
    with tempfile.TemporaryDirectory() as tmp:
        for offset in range(0, args.cases, BATCH):
            run_batch(args, Path(tmp), args.start + offset, min(BATCH, args.cases - offset))
    print(f"Passed {args.cases} generated cases on x86_64, aarch64 and wasm32 "
          f"(seed {args.seed}, start {args.start})")


if __name__ == "__main__":
    main()
