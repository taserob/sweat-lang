"""Optional Z3 proofs for the signed 64-bit guards in std.math."""

import argparse
from pathlib import Path
import re
import subprocess
import tempfile

import z3 as z

from test_checked_math import constant_divisors

SOURCE = Path(__file__).resolve().parents[1] / "compiler/src/stdlib_extra.swt"
BITS = 64
LIMIT = 1 << (BITS - 1)


def guard_source():
    # Tie the proof to the reviewed expressions. A changed algorithm needs
    # a review of its model even if the behavioral test suite stays green.
    source = SOURCE.read_text()
    bodies = re.findall(r"pub fn checked_(\w+)\([^\n]*\) -> Option\[Int\] \{(.*?)\n\}", source, re.S)
    return {name: " ".join(re.sub(r"//[^\n]*", "", body).split()) for name, body in bodies}


def prove(name, claim):
    solver = z.Solver()
    solver.set(timeout=15000)
    solver.add(z.Not(claim))
    result = solver.check()
    if result != z.unsat:
        detail = solver.model() if result == z.sat else solver.reason_unknown()
        raise AssertionError(f"{name}: {result} {detail}")
    print(f"proved  {name}")


def signed(value):
    return z.And(value >= -LIMIT, value < LIMIT)


def prove_division(compiler):
    # Decode the x86-64 multiply/shift sequence that the compiler actually
    # emitted. Reject any other instruction sequence before using the model.
    prefix = bytes.fromhex("4889c1 48ba")  # save dividend, movabs rdx, multiplier
    product = bytes.fromhex("48f7ea 4801ca 4889c8 48c1fa")  # imul, add, mov, sar
    adjust = bytes.fromhex("48c1e83f 4801d0")  # unsigned sign bit, add
    sequence = re.compile(re.escape(prefix) + b"(.{8})" + re.escape(product) +
                          b"(.)" + re.escape(adjust), re.DOTALL)
    x = z.Int("dividend")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "divide.swt"
        program = Path(tmp) / "divide"
        for divisor in constant_divisors():
            path.write_text("use std.io (println)\nuse std.env (args)\nuse std.rt (to_int)\n"
                            "fn main() io {\n  let x = to_int(args().len())\n"
                            f'  println("{{x / {divisor}}} {{x % {divisor}}}")\n}}\n')
            subprocess.run([compiler, "build", path, "--target", "x86_64-linux",
                            "--no-cache", "--release", "-o", program], check=True)
            payload = program.read_bytes()
            matches = list(sequence.finditer(payload))
            if len(matches) != 2 or matches[0].groups() != matches[1].groups():
                raise AssertionError(f"unexpected quotient code for {divisor}")
            # The remainder uses the same quotient then multiplies by -d
            # with a sign-extended immediate and adds the saved dividend.
            imm = 1 if divisor <= 128 else 4
            suffix = (bytes.fromhex("486bc0" if imm == 1 else "4869c0") +
                      (-divisor).to_bytes(imm, "little", signed=True) + bytes.fromhex("4801c8"))
            if not payload.startswith(suffix, matches[1].end()):
                raise AssertionError(f"unexpected remainder code for {divisor}")
            multiplier = int.from_bytes(matches[0][1], "little", signed=True)
            shift = matches[0][2][0]
            if shift >= 64:
                raise AssertionError(f"invalid reciprocal shift {shift}")
            high = (x * multiplier) / (1 << 64)
            adjusted = high + x
            q = adjusted / (1 << shift) + z.If(x < 0, 1, 0)
            exact = z.If(x < 0, -((-x) / divisor), x / divisor)
            # A signed high half and arithmetic right shift both round down.
            prove(f"signed / and % by {divisor}", z.Implies(signed(x), z.And(
                signed(adjusted), q == exact, signed(q * -divisor), signed(x - q * divisor))))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=SOURCE.parents[2] / "build/sweat-stage2")
    args = parser.parse_args()
    source = guard_source()

    def require(name, body):
        if source.get(name) != " ".join(body.split()):
            raise AssertionError(f"checked_{name} changed. Review the proof against {SOURCE}")

    a, b = z.BitVecs("a b", BITS)
    wide_a, wide_b = z.SignExt(1, a), z.SignExt(1, b)
    require("add", """let sum = wrapping_add(a, b)
        if ((a ^ sum) & (b ^ sum)) < 0 { return Option.none }
        Option.some(sum)""")
    require("sub", """let diff = wrapping_sub(a, b)
        if ((a ^ b) & (a ^ diff)) < 0 { return Option.none }
        Option.some(diff)""")
    # An exact sum or difference of signed 64-bit numbers fits 65 bits.
    add_ok = ((a ^ (a + b)) & (b ^ (a + b))) >= 0
    sub_ok = ((a ^ b) & (a ^ (a - b))) >= 0
    prove("add overflow and result", add_ok == (z.SignExt(1, a + b) == wide_a + wide_b))
    prove("sub overflow and result", sub_ok == (z.SignExt(1, a - b) == wide_a - wide_b))

    require("neg", "if x == Int.min { return Option.none } Option.some(-x)")
    require("abs", """if x == Int.min { return Option.none }
        let mask = x >> 63 Option.some(wrapping_sub(x ^ mask, mask))""")
    mask = a >> 63
    mag = (a ^ mask) - mask
    prove("negation", (a != -LIMIT) == (z.SignExt(1, -a) == -wide_a))
    prove("absolute value", (a != -LIMIT) ==
          (z.SignExt(1, mag) == z.If(a < 0, -wide_a, wide_a)))

    for name, op in (("div", "/"), ("rem", "%")):
        require(name, "if b == 0 || (a == Int.min && b == -1) { return Option.none } "
                f"Option.some(a {op} b)")
    # An overflowing truncating quotient needs |a| >= 2^63 * |b|.
    # The only possible magnitude is 2^63, which fits only with negative sign.
    x, y = z.Ints("x y")
    valid = z.And(signed(x), signed(y))
    overflow = z.And(z.Abs(x) >= LIMIT * z.Abs(y), (x < 0) == (y < 0))
    prove("division and remainder rejection", z.Implies(valid,
          z.Or(y == 0, overflow) == z.Or(y == 0, z.And(x == -LIMIT, y == -1))))

    require("mul", """let product = wrapping_mul(a, b)
        if to_u64(wrapping_add(a, 2147483648) | wrapping_add(b, 2147483648)) <= 0xffffffffu64 {
          return Option.some(product) }
        if b == 0 { return Option.some(0) }
        if b == -1 { if a == Int.min { return Option.none }
        } else if product / b != a { return Option.none }
        Option.some(product)""")
    bias = 1 << 31
    fast = z.ULE((a + bias) | (b + bias), 2 * bias - 1)
    prove("multiplication fast-path guard", fast ==
          z.And(-bias <= a, a < bias, -bias <= b, b < bias))
    small = z.And(-bias <= x, x < bias, -bias <= y, y < bias)
    prove("small products fit", z.Implies(small, signed(x * y)))
    prove("zero and negative one", z.Implies(z.And(valid, z.Or(y == 0, y == -1)),
          signed(x * y) == z.Or(y == 0, x != -LIMIT)))
    # Model the mathematical product p = x*y, its signed residue w, and
    # the difference between them. If trunc(w/y) equals x, then w-p is
    # a remainder with magnitude < |y|. No nonzero wrap can satisfy this.
    p, w, wraps = z.Ints("p w wraps")
    wrapped = z.And(signed(w), signed(y), y != 0, y != -1, p == w + wraps * (1 << BITS))
    prove("multiplication recovery", z.Implies(wrapped,
          (z.Abs(w - p) < z.Abs(y)) == signed(p)))

    prove_division(args.compiler.resolve())


if __name__ == "__main__":
    main()
