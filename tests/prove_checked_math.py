"""Optional Z3 proofs for checked Int operations and native constant division."""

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


def division_sequence(unsigned):
    # Each test function loads its argument from R8 (copied from RDI at
    # entry). Include that load so an unexpected adjustment before the
    # multiplier cannot go unnoticed. A shift by one uses the D1 opcode
    # with no immediate byte; the shift capture is then None and decodes
    # as one. decode_division rejects the unemitted C1 form with imm 1.
    load = re.escape(bytes.fromhex("4c89c0"))
    save = re.escape(bytes.fromhex("4889c1"))
    multiplier = re.escape(bytes.fromhex("48ba")) + b"(.{8})"
    if unsigned:
        halve = re.escape(bytes.fromhex("48d1e8"))
        mul = re.escape(bytes.fromhex("48f7e2"))
        average = re.escape(bytes.fromhex("4889c8 4829d0 48d1e8 4801c2"))
        shift = (b"(?:" + re.escape(bytes.fromhex("48c1ea")) + b"(.)|" +
                 re.escape(bytes.fromhex("48d1ea")) + b")" +
                 re.escape(bytes.fromhex("4889d0")))
        body = (load + b"(" + save + b")?(" + halve + b")?" + multiplier + mul +
                b"(" + average + b")?" + shift)
    else:
        product = (re.escape(bytes.fromhex("48f7ea 4801ca 4889c8")) +
                   b"(?:" + re.escape(bytes.fromhex("48c1fa")) + b"(.)|" +
                   re.escape(bytes.fromhex("48d1fa")) + b")")
        adjust = re.escape(bytes.fromhex("48c1e83f 4801d0"))
        body = load + save + multiplier + product + adjust
    return re.compile(body, re.DOTALL)


def decode_division(payload, sequence, divisor, unsigned):
    matches = list(sequence.finditer(payload))
    if len(matches) != 2:
        raise AssertionError(f"unexpected quotient code for {divisor}, unsigned={unsigned}")
    # Remainder uses the same quotient, multiplies by -d with a
    # sign-extended immediate and adds the saved dividend.
    first, second = matches
    imm = 1 if divisor <= 128 else 4
    suffix = (bytes.fromhex("486bc0" if imm == 1 else "4869c0") +
              (-divisor).to_bytes(imm, "little", signed=True) + bytes.fromhex("4801c8"))
    if not payload.startswith(suffix, second.end()):
        raise AssertionError(f"unexpected remainder code for {divisor}")
    halve = average = False
    if unsigned:
        save, halve, multiplier, average, shift = first.groups()
        if not second[1] or bool(save) != bool(average) or first.groups()[1:] != second.groups()[1:]:
            raise AssertionError(f"unexpected unsigned adjustment for {divisor}")
    else:
        multiplier, shift = first.groups()
        if first.groups() != second.groups():
            raise AssertionError(f"mismatched reciprocal for {divisor}")
    # A missing C1 immediate is the D1 encoding of a shift by one. The
    # C1 encoding with immediate 1 is never emitted, so reject it and
    # keep the pattern pinned to the current encoder.
    shift_value = 1 if shift is None else shift[0]
    if shift is not None and shift[0] == 1:
        raise AssertionError(f"unexpected shift-by-one encoding for {divisor}, unsigned={unsigned}")
    if shift_value >= BITS:
        raise AssertionError(f"invalid reciprocal shift {shift_value}")
    return int.from_bytes(multiplier, "little", signed=not unsigned), shift_value, halve, average


def power_mask(shift):
    mask = (1 << shift) - 1
    if shift <= 7:
        return bytes.fromhex("83e0") + bytes([mask])
    if shift == 8:
        return bytes.fromhex("0fb6c0")
    if shift == 16:
        return bytes.fromhex("0fb7c0")
    if shift < 32:
        return bytes.fromhex("25") + mask.to_bytes(4, "little")
    if shift == 32:
        return bytes.fromhex("89c0")
    return bytes.fromhex("48b9") + mask.to_bytes(8, "little") + bytes.fromhex("4821c8")


def prove_power_division(payload, x, divisor):
    shift = divisor.bit_length() - 1
    load = bytes.fromhex("4c89c0")
    save = bytes.fromhex("488945f8")
    compare = bytes.fromhex("4889c1 488b45f8 4839c8")
    mask = power_mask(shift)
    # CQO fills RDX with sign bits. Selecting k of them gives the bias,
    # d-1 for a negative dividend and zero otherwise.
    bias = bytes.fromhex("4899")
    if shift <= 7:
        bias += bytes.fromhex("83e2") + bytes([divisor - 1])
    else:
        bias += bytes.fromhex("48c1ea") + bytes([BITS - shift])
    bias += bytes.fromhex("4801d0")
    for unsigned in (False, True):
        prefix = load if unsigned else load + bias
        # A shift by one uses the D1 opcode with no immediate byte.
        if shift == 1:
            quotient = bytes.fromhex("48d1e8" if unsigned else "48d1f8")
        else:
            quotient = bytes.fromhex("48c1e8" if unsigned else "48c1f8") + bytes([shift])
        remainder = mask if unsigned else mask + bytes.fromhex("4829d0")
        code = prefix + quotient + save + prefix + remainder + compare
        if payload.count(code) != 1:
            raise AssertionError(f"unexpected shift code for {divisor}, unsigned={unsigned}")

    b = z.If(x < 0, divisor - 1, 0)
    adjusted = x + b
    q = adjusted / divisor
    r = adjusted % divisor - b
    exact = z.If(x < 0, -((-x) / divisor), x / divisor)
    prove(f"signed / and % by {divisor}", z.Implies(signed(x), z.And(
        signed(adjusted), q == exact, signed(r), r == x - q * divisor)))
    # Logical right shift divides a nonnegative word by 2^k, and the
    # zero-extended low k bits are the remainder.
    prove(f"unsigned / and % by {divisor}", z.Implies(z.And(0 <= x, x < 1 << BITS), z.And(
        0 <= x / divisor, x / divisor < 1 << (BITS - shift),
        0 <= x % divisor, x % divisor < divisor, x % divisor == x - (x / divisor) * divisor)))


def prove_division(compiler):
    signed_seq, unsigned_seq = division_sequence(False), division_sequence(True)
    x = z.Int("dividend")
    word = 1 << BITS
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "divide.swt"
        program = Path(tmp) / "divide"
        for divisor in sorted(set(constant_divisors()) | {1 << k for k in range(1, BITS - 1)}):
            path.write_text(f"""use std.env (args)
use std.rt (to_int, to_u64)
@inline(never)
fn s(x: Int) -> Bool {{ x / {divisor} == x % {divisor} }}
@inline(never)
fn u(x: U64) -> Bool {{ x / {divisor}u64 == x % {divisor}u64 }}
fn main() io {{
  let n = args().len()
  assert s(to_int(n)) == u(to_u64(n))
}}
""")
            subprocess.run([compiler, "build", path, "--target", "x86_64-linux",
                            "--no-cache", "--release", "-o", program], check=True)
            payload = program.read_bytes()
            if divisor & (divisor - 1) == 0:
                prove_power_division(payload, x, divisor)
                continue
            multiplier, shift, _, _ = decode_division(payload, signed_seq, divisor, False)
            adjusted = (x * multiplier) / word + x
            q = adjusted / (1 << shift) + z.If(x < 0, 1, 0)
            exact = z.If(x < 0, -((-x) / divisor), x / divisor)
            prove(f"signed / and % by {divisor}", z.Implies(signed(x), z.And(
                signed(adjusted), q == exact, signed(q * -divisor), signed(x - q * divisor))))

            multiplier, shift, halve, average = decode_division(payload, unsigned_seq, divisor, True)
            high = ((x / 2 if halve else x) * multiplier) / word
            adjusted = high + (x - high) / 2 if average else high
            q = adjusted / (1 << shift)
            # IMUL and ADD wrap modulo 2^64 in the remainder sequence.
            prove(f"unsigned / and % by {divisor}", z.Implies(z.And(0 <= x, x < word), z.And(
                0 <= high, high <= x, adjusted <= x, q == x / divisor,
                0 <= x - q * divisor, x - q * divisor < divisor)))


def prove_remainder_tests(compiler):
    """Pin compiled Int equality tests and verify the accepted quotient interval."""
    word = 1 << BITS
    cases = [(d, c) for d in (3, 7, 97, 257, 1000003, 2147483647)
             for c in (1 - d, -1, 0, 1, d - 1)]
    source = ["use std.env (args)", "use std.rt (to_int)"]
    for i, (d, c) in enumerate(cases):
        source += ["@inline(never)", f"fn eq{i}(x: Int) -> Bool {{ x % {d} == {c} }}"]
    source += ["fn main() io {", "  let n = to_int(args().len())"]
    source += [f"  assert eq{i}(n) == (n % {d} == {c})" for i, (d, c) in enumerate(cases)]
    with tempfile.TemporaryDirectory() as tmp:
        path, program = Path(tmp) / "compare.swt", Path(tmp) / "compare"
        path.write_text("\n".join([*source, "}"]) + "\n")
        subprocess.run([compiler, "build", path, "--target", "x86_64-linux",
                        "--no-cache", "--release", "--strip", "-o", program], check=True)
        payload = program.read_bytes()

    def load_rcx(value):
        return bytes.fromhex("48b9") + value.to_bytes(8, "little")

    x, k, wraps = z.Ints("x k wraps")
    for d, c in cases:
        inv = pow(d, -1, word)
        neg = (LIMIT + c) // d if c <= 0 else 0
        pos = (LIMIT - 1 - c) // d if c >= 0 else 0
        code = bytes.fromhex("4c89c0")
        if c:
            short = -128 <= c <= 127
            code += bytes.fromhex("4883e8" if short else "482d")
            code += c.to_bytes(1 if short else 4, "little", signed=True)
        code += load_rcx(inv) + bytes.fromhex("480fafc1")
        if neg:
            code += load_rcx(neg) + bytes.fromhex("4801c8")
        if c >= 0:
            code += load_rcx(neg + pos)
        code += bytes.fromhex("4839c8 0f96c0 0fb6c0")
        if code not in payload:
            raise AssertionError(f"unexpected x86-64 remainder test for {d}, {c}")

        # Since inv*d == 1 modulo word, the biased machine value equals
        # k + neg modulo word precisely when x == k*d + c modulo word.
        # Check both directions without asking the solver to enumerate
        # residues of large products. A hit has k = unsigned_result - neg.
        q = z.If(x < 0, -((-x) / d), x / d)
        hit = z.And(-neg <= k, k <= pos, x == d * k + c + word * wraps)
        prove(f"signed % {d} == {c}", z.Implies(signed(x), z.And(
            z.Implies(x - q * d == c, z.And(0 <= q + neg, q + neg <= pos + neg)),
            z.Implies(hit, z.And(wraps == 0, k == q, x - q * d == c)))))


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
    prove_remainder_tests(args.compiler.resolve())


if __name__ == "__main__":
    main()
