"""Optional Z3 proofs for checked Int operations and native constant division.

Also compiles, byte-decodes and proves checked magnitude, stepped-range
advance (generic remaining-span form and the constant-step overflow form)
and branchless integer-set membership
(register BT + full-offset unsigned range check), including mask rebase.
The AArch64 section likewise byte-decodes the emitted LSRV/AND membership
sequence and all three bounded-remainder forms (one subtraction, rounded
reciprocal, and the unsigned high-half fallback).
"""

import argparse
import itertools
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile

import z3 as z

import test_carry_lanes as lanes
from test_checked_math import constant_divisors, magnitude_forms
from test_strided_ranges import check_desktop_steps

SOURCE = Path(__file__).resolve().parents[1] / "compiler/src/stdlib_extra.swt"
BITS = 64
LIMIT = 1 << (BITS - 1)


def guard_source():
    # Tie the proof to the reviewed expressions. A changed algorithm needs
    # a review of its model even if the behavioral test suite stays green.
    source = SOURCE.read_text()
    bodies = re.findall(r"pub fn checked_(\w+)\([^\n]*\) -> Option\[Int\] \{(.*?)\n\}", source, re.S)
    return {name: " ".join(re.sub(r"//[^\n]*", "", body).split()) for name, body in bodies}


PROVED = 0


def prove(name, claim):
    global PROVED
    solver = z.Solver()
    solver.set(timeout=15000)
    solver.add(z.Not(claim))
    result = solver.check()
    if result != z.unsat:
        detail = solver.model() if result == z.sat else solver.reason_unknown()
        raise AssertionError(f"{name}: {result} {detail}")
    PROVED += 1
    print(f"proved  {name}")


def signed(value):
    return z.And(value >= -LIMIT, value < LIMIT)


def prove_index_difference():
    # A 32-bit SUB sets CF iff the low word borrows and zero-extends its
    # output. Compare against the original signed Int and unsigned bounds.
    x, k, length = z.BitVecs("index_x index_k index_length", 64)
    proven = z.And(k > 0, k <= 0x7fffffff, length > 0, length <= 0x7fffffff,
                   z.ULT(x, length + k))
    lo, imm = z.Extract(31, 0, x), z.Extract(31, 0, k)
    borrow = z.ULT(lo, imm)
    exact = z.SignExt(1, x) - z.SignExt(1, k)
    prove("index difference: signed subtraction", z.Implies(
        proven, exact == z.SignExt(1, x - k)))
    prove("index difference: borrow equals out of bounds", z.Implies(
        proven, borrow == z.UGE(x - k, length)))
    prove("index difference: exact address on success", z.Implies(
        z.And(proven, z.Not(borrow)), z.ZeroExt(32, lo - imm) == x - k))


def prove_register_updates():
    # IMUL sets OF if sign-extending the low word fails to recover the
    # double-width product. Check the whole double-width result domain.
    for width in (32, 64):
        product = z.BitVec(f"full_product_{width}", 2 * width)
        low = z.Extract(width - 1, 0, product)
        limit = 1 << (width - 1)
        retained = z.SignExt(width, low) == product
        prove(f"signed {width}-bit IMUL overflow", retained == z.And(
            product >= -limit, product < limit))
    d, k = z.BitVecs("offset_addend offset_literal", 64)
    positive = z.And(d >= 0, k >= 1, k <= 0x7fffffff)
    exact = z.SignExt(1, d) + z.SignExt(1, k)
    overflow = d + k < 0
    prove("positive divisor: ADD overflow flag", z.Implies(
        positive, overflow == (exact >= LIMIT)))
    prove("positive divisor: no IDIV fault after checked addition", z.Implies(
        z.And(positive, z.Not(overflow)),
        z.And(d + k > 0, z.SignExt(1, d + k) == exact)))


def prove_product_offsets():
    # For either endpoint magnitude E = q*k + r, the available space
    # after a successful checked multiplication is itself congruent to
    # r modulo k. Prove this for every positive k, including k > 2**62.
    x, k, q, r, delta = z.Ints("factor_x factor_k factor_q factor_r offset")
    for label, direction in (("add", 1), ("subtract", -1)):
        # E = Int.max on addition, -Int.min on subtraction.
        space = (q - direction * x) * k + r
        prove(f"checked product {label} endpoint", space == q * k + r - direction * (x * k))
        prove(f"checked product {label} input limit", z.Implies(
            z.And(k >= 2, 0 <= r, r < k), (space >= 0) == (direction * x <= q)))
        prove(f"checked product {label} headroom", z.Implies(
            z.And(k >= 2, 0 <= r, r < k, space >= 0, 0 <= delta, delta <= r),
            space - delta >= 0))
    bound = 3037000499
    prove("checked square magnitude", z.Implies(signed(x*x), z.And(-bound <= x, x <= bound)))
    prove("products of square-bounded operands", z.Implies(
        z.And(-bound <= x, x <= bound, -bound <= k, k <= bound),
        z.And(signed(x*k), signed(x+k), signed(x-k))))


HOISTED_MUL_REGS = (
    # (movabs_opcode, signed_imul_opcode, unsigned_mul_opcode)
    (bytes.fromhex("48bb"), bytes.fromhex("48f7eb"), bytes.fromhex("48f7e3")),  # RBX
    (bytes.fromhex("49bc"), bytes.fromhex("49f7ec"), bytes.fromhex("49f7e4")),  # R12
    (bytes.fromhex("49bd"), bytes.fromhex("49f7ed"), bytes.fromhex("49f7e5")),  # R13
    (bytes.fromhex("49be"), bytes.fromhex("49f7ee"), bytes.fromhex("49f7e6")),  # R14
)


def elf_function_bytes(payload, marker):
    """Return the exact machine-code slice for the unique ELF64 FUNC symbol containing marker."""
    if payload[:4] != b"\x7fELF" or payload[4] != 2 or payload[5] != 1:
        raise AssertionError("expected little-endian ELF64 binary")
    e_shoff = struct.unpack_from("<Q", payload, 40)[0]
    e_shentsize, e_shnum = struct.unpack_from("<HH", payload, 58)
    shdrs = [
        struct.unpack_from("<IIQQQQIIQQ", payload, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    symtabs = [sh for sh in shdrs if sh[1] == 2]  # SHT_SYMTAB
    if not symtabs:
        raise AssertionError("ELF64 binary missing .symtab")
    symtab = symtabs[0]
    strtab = shdrs[symtab[6]]  # sh_link
    str_off, str_size = strtab[4], strtab[5]
    str_data = payload[str_off:str_off + str_size]
    sym_off, sym_size, sym_ent = symtab[4], symtab[5], symtab[9]
    found = []
    for off in range(sym_off, sym_off + sym_size, sym_ent):
        st_name, st_info, _st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", payload, off)
        if (st_info & 0xf) != 2 or st_size == 0 or st_shndx >= len(shdrs):
            continue
        end = str_data.index(0, st_name)
        name = str_data[st_name:end].decode("ascii", errors="replace")
        if marker in name:
            sec = shdrs[st_shndx]
            file_off = sec[4] + (st_value - sec[3])
            found.append((name, payload[file_off:file_off + st_size]))
    if len(found) != 1:
        raise AssertionError(f"expected 1 ELF function matching {marker!r}, found {[n for n, _ in found]}")
    return found[0][1]


def division_sequence(unsigned):
    # Each test function loads its argument from RDI (on first use) or R8
    # (copied from RDI at entry). Include that load so an unexpected adjustment
    # before the multiplier cannot go unnoticed. A shift by one uses the D1
    # opcode with no immediate byte; the shift capture is then None and decodes
    # as one. decode_division rejects the unemitted C1 form with imm 1.
    # The reciprocal multiplier is either loaded inline into RDX (`48 ba <imm64>`)
    # or hoisted into a callee-saved register (RBX/R12/R13/R14) in the loop
    # preheader (`movabs <imm64>, <mreg>` + `imul/mul <mreg>`).
    load = b"(?:" + re.escape(bytes.fromhex("4889f8")) + b"|" + re.escape(bytes.fromhex("4c89c0")) + b")"
    save = (b"(?:" + re.escape(bytes.fromhex("4889c1")) + b"|" +
            re.escape(bytes.fromhex("4889f9")) + b"|" +
            re.escape(bytes.fromhex("4c89c1")) + b")")
    if unsigned:
        halve = re.escape(bytes.fromhex("48d1e8"))
        hoisted_muls = b"|".join(re.escape(u_mul) for _, _, u_mul in HOISTED_MUL_REGS)
        mul_step = (b"(?:" + re.escape(bytes.fromhex("48ba")) + b"(.{8})" +
                    re.escape(bytes.fromhex("48f7e2")) + b"|(" + hoisted_muls + b"))")
        average = re.escape(bytes.fromhex("4889c8 4829d0 48d1e8 4801c2"))
        shift = (b"(?:" + re.escape(bytes.fromhex("48c1ea")) + b"(.)|" +
                 re.escape(bytes.fromhex("48d1ea")) + b")" +
                 b"(?:" + re.escape(bytes.fromhex("4889d0")) + b")?")
        body = (load + b"(" + save + b")?(" + halve + b")?" + mul_step +
                b"(" + average + b")?" + shift)
    else:
        hoisted_muls = b"|".join(re.escape(s_mul) for _, s_mul, _ in HOISTED_MUL_REGS)
        mul_step = (b"(?:" + re.escape(bytes.fromhex("48ba")) + b"(.{8})" +
                    re.escape(bytes.fromhex("48f7ea")) + b"|(" + hoisted_muls + b"))")
        product = (re.escape(bytes.fromhex("4801ca 4889c8")) +
                   b"(?:" + re.escape(bytes.fromhex("48c1fa")) + b"(.)|" +
                   re.escape(bytes.fromhex("48d1fa")) + b")")
        adjust = re.escape(bytes.fromhex("48c1e83f 4801d0"))
        body = load + save + mul_step + product + adjust
    return re.compile(body, re.DOTALL)


def _decode_hoisted_multiplier(fn_bytes, before_pos, mul_opcode, unsigned, divisor):
    movabs_op = None
    for mov_op, s_mul, u_mul in HOISTED_MUL_REGS:
        if (u_mul if unsigned else s_mul) == mul_opcode:
            movabs_op = mov_op
            break
    if movabs_op is None:
        raise AssertionError(f"unknown hoisted mul opcode {mul_opcode.hex()} for {divisor}")
    prefix = fn_bytes[:before_pos]
    hits = [m.start() for m in re.finditer(re.escape(movabs_op), prefix)]
    if len(hits) != 1 or hits[0] + 10 > before_pos:
        raise AssertionError(f"unexpected hoisted movabs for {divisor}, unsigned={unsigned}")
    return prefix[hits[0] + 2:hits[0] + 10]


def decode_division(payload, sequence, divisor, unsigned):
    matches = list(sequence.finditer(payload))
    if len(matches) != 2:
        raise AssertionError(f"unexpected quotient code for {divisor}, unsigned={unsigned}")
    # Remainder uses the same quotient, multiplies by -d with a
    # sign-extended immediate (from RAX or directly from RDX) and adds the
    # saved dividend.
    first, second = matches
    imm = 1 if divisor <= 128 else 4
    imm_bytes = (-divisor).to_bytes(imm, "little", signed=True)
    suffix_rax = bytes.fromhex("486bc0" if imm == 1 else "4869c0") + imm_bytes + bytes.fromhex("4801c8")
    suffix_rdx = bytes.fromhex("486bc2" if imm == 1 else "4869c2") + imm_bytes + bytes.fromhex("4801c8")
    if not (payload.startswith(suffix_rax, second.end()) or (unsigned and payload.startswith(suffix_rdx, second.end()))):
        raise AssertionError(f"unexpected remainder code for {divisor}")
    halve = average = False
    if unsigned:
        save, halve, inline_mult, hoisted_op, average, shift = first.groups()
        if not second[1] or bool(save) != bool(average) or first.groups()[1:] != second.groups()[1:]:
            raise AssertionError(f"unexpected unsigned adjustment for {divisor}")
    else:
        inline_mult, hoisted_op, shift = first.groups()
        if first.groups() != second.groups():
            raise AssertionError(f"mismatched reciprocal for {divisor}")
    if inline_mult is not None:
        multiplier = inline_mult
    else:
        multiplier = _decode_hoisted_multiplier(payload, first.start(), hoisted_op, unsigned, divisor)
    # A missing C1 immediate is the D1 encoding of a shift by one. The
    # C1 encoding with immediate 1 is never emitted, so reject it and
    # keep the pattern pinned to the current encoder.
    shift_value = 1 if shift is None else shift[0]
    if shift is not None and shift[0] == 1:
        raise AssertionError(f"unexpected shift-by-one encoding for {divisor}, unsigned={unsigned}")
    if shift_value >= BITS:
        raise AssertionError(f"invalid reciprocal shift {shift_value}")
    return int.from_bytes(multiplier, "little", signed=not unsigned), shift_value, halve, average


def decode_straight_line_idiv(fn_bytes, divisor, unsigned):
    """Verify straight-line constant division uses exact hardware DIV/IDIV with 2 <= d <= 2^31-1."""
    if not (2 <= divisor <= 0x7fffffff):
        raise AssertionError(f"invalid straight-line idiv divisor {divisor}")
    imm = divisor.to_bytes(4, "little")
    op = bytes.fromhex("b9") + imm + bytes.fromhex("31d2 48f7f1" if unsigned else "4899 48f7f9")
    load1 = bytes.fromhex("4889f8")
    load2 = bytes.fromhex("4c89c0")
    mov_rdx = bytes.fromhex("4889d0")
    if fn_bytes.count(load1 + op) != 1 or fn_bytes.count(load2 + op + mov_rdx) != 1:
        raise AssertionError(f"unexpected straight-line idiv/div code for {divisor}, unsigned={unsigned}")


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
    load1 = bytes.fromhex("4889f8")
    load2 = bytes.fromhex("4c89c0")
    save = bytes.fromhex("4989c2")
    compare = bytes.fromhex("4889c1 4c89d0 4839c8")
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
        prefix1 = load1 if unsigned else load1 + bias
        prefix2 = load2 if unsigned else load2 + bias
        # A shift by one uses the D1 opcode with no immediate byte.
        if shift == 1:
            quotient = bytes.fromhex("48d1e8" if unsigned else "48d1f8")
        else:
            quotient = bytes.fromhex("48c1e8" if unsigned else "48c1f8") + bytes([shift])
        remainder = mask if unsigned else mask + bytes.fromhex("4829d0")
        cmp_opts = [bytes.fromhex("4c39d0"), compare]
        if unsigned and shift <= 32:
            cmp_opts.append(bytes.fromhex("89c1 4c89d0 4839c8"))
        if sum(payload.count(prefix1 + quotient + save + prefix2 + remainder + c) for c in cmp_opts) != 1:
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
            is_pow2 = divisor & (divisor - 1) == 0
            if is_pow2:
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
            else:
                path.write_text(f"""use std.env (args)
use std.rt (to_int, to_u64)
@inline(never)
fn s(x: Int) -> Bool {{ x / {divisor} == x % {divisor} }}
@inline(never)
fn u(x: U64) -> Bool {{ x / {divisor}u64 == x % {divisor}u64 }}
@inline(never)
fn sl(x: Int, n: Int) -> Bool {{
  var ok = false
  for _ in 0..n {{ ok = x / {divisor} == x % {divisor} }}
  ok
}}
@inline(never)
fn ul(x: U64, n: Int) -> Bool {{
  var ok = false
  for _ in 0..n {{ ok = x / {divisor}u64 == x % {divisor}u64 }}
  ok
}}
fn main() io {{
  let n = args().len()
  assert s(to_int(n)) == u(to_u64(n)) && sl(to_int(n), 1) == ul(to_u64(n), 1)
}}
""")
            subprocess.run([compiler, "build", path, "--target", "x86_64-linux",
                            "--no-cache", "--release", "-o", program], check=True)
            payload = program.read_bytes()
            if is_pow2:
                prove_power_division(payload, x, divisor)
                continue
            decode_straight_line_idiv(elf_function_bytes(payload, "4main1s_"), divisor, False)
            decode_straight_line_idiv(elf_function_bytes(payload, "4main1u_"), divisor, True)

            multiplier, shift, _, _ = decode_division(
                elf_function_bytes(payload, "4main2sl_"), signed_seq, divisor, False)
            adjusted = (x * multiplier) / word + x
            q = adjusted / (1 << shift) + z.If(x < 0, 1, 0)
            exact = z.If(x < 0, -((-x) / divisor), x / divisor)
            prove(f"signed / and % by {divisor}", z.Implies(signed(x), z.And(
                signed(adjusted), q == exact, signed(q * -divisor), signed(x - q * divisor))))

            multiplier, shift, halve, average = decode_division(
                elf_function_bytes(payload, "4main2ul_"), unsigned_seq, divisor, True)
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
        code = bytes.fromhex("4889f8")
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


# ---------------------------------------------------------------------------
# Source-drift guards for the arithmetic lowerings proved below.
#
# Byte decoders check the Linux x86-64, Windows x64 and macOS arm64
# instructions for steps. The remaining backends and comptime use the
# same remaining-span arithmetic.
# The source checks flag changes to those implementations for review;
# they do not prove the machine code emitted by those backends.
# ---------------------------------------------------------------------------

ROOT = SOURCE.parents[2]


def _normalized(path):
    return " ".join(path.read_text().split())


def guard_backends():
    snippets = {
        "opt.swt": [
            "if lit.val > 0x80000000u64 || (!neg && lit.val == 0x80000000u64) { return false }",
            "if set.high - k >= 63 { return false } set.mask = set.mask << to_u64(set.low - k) set.low = k",
            "} else if k > set.high { if k - set.low >= 63 { return false } set.high = k }",
            "set.mask = set.mask | (1u64 << to_u64(k - set.low))",
            "if !collect_set(ast, p, root, inout set, 0u32) || set.terms < 3u32 || set.low == set.high { return Option.none }",
            # Constant-division plan replicated by the AArch64 unsigned
            # remainder decoder below (see _a64_constant_plan).
            "let wide = kind == TK_TY_U64 || kind == TK_TY_USIZE",
            "var q = 0x8000000000000000u64 / d var r = 0x8000000000000000u64 % d",
            "if wide && d - r > (1u64 << to_u64(shift)) { if (d & 1u64) == 0u64 {",
            "halve_input = true shift -= 1u8 } else {",
            "average = true q = (q - 0x8000000000000000u64) << 1u64 if r + r >= d { q += 1u64 }",
            "Option.some(ConstantDivision(divisor: d, multiplier: q + 1u64, kind: kind, shift: shift, unsigned: unsigned, halve_input: halve_input, average: average))",
        ],
        "opt_verify.swt": [
            "seen.mask = seen.mask | (1u64 << to_u64(k - set.low))",
            "(check_set_terms(ast, p, root, set, inout seen, 0u32) && seen.operand == set.operand && seen.terms == set.terms && seen.mask == set.mask && (seen.mask & endpoints) == endpoints)",
            "set.low >= set.high || set.high - set.low >= 63",
        ],
        "codegen.swt": [
            "if low > 0x7fffffffu64 || high > 0x7fffffffu64 { return 16u32 }",
            "if l.flags == BIN_GT || l.flags == BIN_LE { low += 1u64 }",
            "if r.flags == BIN_LT || r.flags == BIN_GE { if high == 0u64 { return 16u32 } high -= 1u64 }",
            "if low > high { return 16u32 }",
            "x64_cmp_ri(inout a, inout cg.x, reg, to_i32(high - low)) if inside && low != 0u64 && reg == RAX { cg.rax_sub_sym = sid cg.rax_sub_imm = low cg.rax_sub_code = cg.x.code.len cg.rax_sub_epoch = cg.x.label_epoch } if inside { CC_BE } else { CC_A }",
            # Integer-set membership (value and branch forms): narrow extension,
            # rebase subtract, full-offset unsigned range check and hardware BT.
            "if ty.size < 8u32 { move_integer_word(inout a, inout cg.x, RAX, RAX, ty.kind) }",
            "if set.low != 0 { x64_sub_ri(inout a, inout cg.x, RAX, to_i32(set.low)) }",
            "x64_mov_ri64(inout a, inout cg.x, RCX, set.mask) x64_bt_rr(inout a, inout cg.x, RCX, RAX) x64_setcc(inout a, inout cg.x, CC_B, RCX)",
            "x64_cmp_ri(inout a, inout cg.x, RAX, to_i32(set.high - set.low + 1)) x64_setcc(inout a, inout cg.x, CC_B, RAX)",
            "x64_movzx_r64_r8(inout a, inout cg.x, RAX, RAX) x64_and_rr(inout a, inout cg.x, RAX, RCX)",
            # Stepped ranges, constant-step tight form (rotated: entry guard + latch compare).
            "fn immediate_range_step(ref ast: Ast, ref p: Program, id: U32) unsafe -> U64 { "
            "if id == 0u32 { return 0u64 } let step = ast_get(ast, id) "
            "if step.kind == NK_EX_INT && meta_get(p, id).flags == 0u32 && "
            "step.val >= 1u64 && step.val <= 1073741824u64 { return step.val } 0u64 }",
            "let step_lit = immediate_range_step(ast, p, rg.c)",
            "if step_lit != 0u64 && !idx_captured && cg.inline_depth == 0u32 && x64_plain_optimized(cg)",
            "let t_exit_cc = if t_inc { if is_signed { CC_G } else { CC_A } } else if is_signed { CC_GE } else { CC_AE }",
            "let t_ovf_cc = if is_signed { CC_O } else { CC_B }",
            "x64_add_ri(inout a, inout cg.x, opt_reg_x64(for_rslot), to_i32(step_lit)) x64_jcc(inout a, inout cg.x, t_ovf_cc, t_done) t_end_hot.compare(inout a, inout cg.x, opt_reg_x64(for_rslot)) x64_jcc(inout a, inout cg.x, t_exit_cc ^ 1u32, t_cond)",
            "x64_add_ri(inout a, inout cg.x, RAX, to_i32(step_lit)) x64_jcc(inout a, inout cg.x, t_ovf_cc, t_done) x64_mov_mr64(inout a, inout cg.x, RBP, cur_slot, RAX) t_end_hot.compare(inout a, inout cg.x, RAX) x64_jcc(inout a, inout cg.x, t_exit_cc ^ 1u32, t_cond)",
            # Stepped ranges, generic remaining-span form.
            "x64_mov_mr64(inout a, inout cg.x, RBP, step_slot, RAX) x64_cmp_ri(inout a, inout cg.x, RAX, 0i32)",
            "emit_jcc_panic_kind(inout a, inout cg, CC_LE, PANIC_GENERIC)",
            "emit_jcc_panic_kind(inout a, inout cg, CC_E, PANIC_GENERIC)",
            "let s_exit_cc = if s_inc { if is_signed { CC_G } else { CC_A } } else if is_signed { CC_GE } else { CC_AE }",
            "if s_inc { endpoint.compare(inout a, inout cg.x, cur_reg) x64_jcc(inout a, inout cg.x, CC_E, s_done) }",
            "endpoint.load(inout a, inout cg.x, scr_diff) x64_sub_rr(inout a, inout cg.x, scr_diff, cur_reg) x64_mov_rm64(inout a, inout cg.x, scr_step, RBP, step_slot) x64_cmp_rr(inout a, inout cg.x, scr_step, scr_diff)",
            "let s_over_cc = if s_inc { CC_A } else { CC_AE }",
            "x64_add_rr(inout a, inout cg.x, cur_reg, scr_step)",
        ],
        "codegen_a64.swt": [
            # Integer-set membership (LSRV/AND or LSRV/TST) and bounded remainder:
            # one subtraction, rounded reciprocal, unsigned fallback, plus
            # the shared unsigned constant-division remainder spelling.
            "if ty.size < 8u32 { a64_extend_word(inout a, inout x, ty.kind) }",
            "if low > 0 && low < 4096 { a64_sub_imm(inout a, inout x, X10, val_reg, to_u32(low)) idx_reg = X10 } else if low < 0 && low > -4096 { a64_add_imm(inout a, inout x, X10, val_reg, to_u32(-low)) idx_reg = X10 } else if low != 0 { a64_mov_imm64(inout a, inout x, X10, to_u64(low)) a64_sub_rr(inout a, inout x, X10, val_reg, X10) idx_reg = X10 }",
            "a64_cmp_imm(inout a, inout x, idx_reg, to_u32(high - low + 1)) a64_cset(inout a, inout x, X11, A64_CC) a64_mov_imm64(inout a, inout x, X9, mask) a64_lsrv(inout a, inout x, X9, X9, idx_reg)",
            "if high < d * 2u64 { if d < 4096u64 { a64_subs_imm(inout a, inout cg.x, X9, src, to_u32(d)) } else { a64_mov_imm64(inout a, inout cg.x, X10, d) a64_subs_rr(inout a, inout cg.x, X9, src, X10) } a64_csel(inout a, inout cg.x, dst, X9, src, A64_CS) } else if high <= 0xffffffffffffffffu64 / d {",
            "a64_mov_imm64(inout a, inout cg.x, X9, 0xffffffffffffffffu64 / d + 1u64) a64_umulh(inout a, inout cg.x, X9, src, X9) a64_mov_imm64(inout a, inout cg.x, X10, d) a64_msub(inout a, inout cg.x, dst, X9, X10, src) } else {",
            "if halve_input { a64_lsr_imm(inout a, inout x, X9, src, 1u32) a64_umulh(inout a, inout x, X10, X9, mr) } else { a64_umulh(inout a, inout x, X10, src, mr) }",
            "if average { a64_sub_rr(inout a, inout x, X11, src, X10) a64_lsr_imm(inout a, inout x, X11, X11, 1u32) a64_add_rr(inout a, inout x, X10, X10, X11) }",
            "a64_lsr_imm(inout a, inout x, quotient, X10, shift)",
            "if dr == 0u32 { a64_mov_imm64(inout a, inout x, X11, d) dr = X11 } a64_msub(inout a, inout x, dst, X10, dr, src)",
            "a64_cmp_imm(inout a, inout cg.x, X9, 0u32) a64_emit_bcond_panic_kind(inout a, inout cg, A64_LE, PANIC_GENERIC)",
            "a64_emit_cbz_panic_kind(inout a, inout cg, X9, PANIC_GENERIC)",
            "let s_exit_cc = if s_inc { if is_signed { A64_GT } else { A64_HI } } else if is_signed { A64_GE } else { A64_CS }",
            "a64_cmp_imm(inout a, inout x, X10, to_u32(step_const)) if s_in_reg { let s_cont_cc = if s_inc { A64_CS } else { A64_HI } a64_add_imm(inout a, inout x, s_idx, s_idx, to_u32(step_const)) a64_bcond(inout a, inout x, s_cont_cc, s_body) }",
            "a64_cmp_rr(inout a, inout x, X11, X10) if s_in_reg { let s_cont_cc2 = if s_inc { A64_LS } else { A64_CC } a64_add_rr(inout a, inout x, s_idx, s_idx, X11) a64_bcond(inout a, inout x, s_cont_cc2, s_body) } else { let s_over_cc = if s_inc { A64_HI } else { A64_CS } a64_bcond(inout a, inout x, s_over_cc, s_done) a64_add_rr(inout a, inout x, s_idx, s_idx, X11)",
        ],
        "codegen_wasm.swt": [
            "let exit_op = if (rg.flags & 1u32) != 0u32 { if is_signed { OP_I64_GT_S } else { OP_I64_GT_U } } else { if is_signed { OP_I64_GE_S } else { OP_I64_GE_U } }",
            "fn w_emit_range_step(inout a: Arena, ref p: Program, inout cg: CgWasm, cur: U32, end: U32, step_slot: U32, ty: U32, inclusive: Bool, brk_depth: U32) unsafe -> Unit",
            "if inclusive { w_emit_load_slot(inout a, p, inout cg, cur, ty) w_emit_load_slot(inout a, p, inout cg, end, ty) c = cg.code wasm_op(inout a, inout c, OP_I64_EQ)",
            "w_emit_load_slot(inout a, p, inout cg, step_slot, ty) w_emit_load_slot(inout a, p, inout cg, end, ty) w_emit_load_slot(inout a, p, inout cg, cur, ty) c = cg.code wasm_op(inout a, inout c, OP_I64_SUB)",
            "if inclusive { wasm_op(inout a, inout c, OP_I64_GT_U) } else { wasm_op(inout a, inout c, OP_I64_GE_U) }",
            "w_emit_load_slot(inout a, p, inout cg, cur, ty) w_emit_load_slot(inout a, p, inout cg, step_slot, ty) c = cg.code wasm_op(inout a, inout c, OP_I64_ADD)",
        ],
        "effects_meta.swt": [
            "let bad_step = if unsigned { step == 0u64 } else { to_int(step) <= 0 }",
            "let span_left = wrapping_sub(lim, cur)",
            "if inc { if step > span_left { break } } else if step >= span_left { break }",
            "cur = wrapping_add(cur, step)",
        ],
    }
    for name, wanted in snippets.items():
        path = ROOT / "compiler/src" / name
        text = _normalized(path)
        for snippet in wanted:
            if " ".join(snippet.split()) not in text:
                raise AssertionError(f"{name}: guarded arithmetic snippet changed: {snippet[:90]}... Review the proof against {path}")


# ---------------------------------------------------------------------------
# Stepped-range advance proofs.
#
# Both emitted forms share the head test (signed GE/G or unsigned AE/A exit)
# after which `cur` is known in-range:
#   generic: diff = end - cur (wrapping, but exact: the head test makes the
#     mathematical remainder lie in [0, 2^64-1]); break when the step does
#     not fit (inclusive: step >_u diff, plus cur == end; exclusive:
#     step >=_u diff); otherwise cur += step.
#   tight (constant step 1..2^30): cur += k; signed overflow (JO) or
#     unsigned carry (JB) exits. A non-overflowing overshoot is harmless:
#     the exact mathematical sum is stored and the head test rejects it.
# The Z3 models quantify over every 64-bit cur/end/step pair satisfying the
# head test and the emitted positivity trap, so the full-width extremes
# (span 2^64-1 for Int.min..Int.max, landing exactly on the bound,
# step == span, step == span +/- 1) are covered rather than sampled.
# Narrow widths ride on the same 64-bit slots holding canonical
# sign/zero-extended values (see the backend comments guarded above);
# they are a subset of the quantified pairs once extended. Body effects
# cannot move cur/end/step mid-iteration: all three are snapshotted
# before the loop, and the induction variable is the only store.
# ---------------------------------------------------------------------------

CC_O, CC_B, CC_AE, CC_E, CC_A, CC_GE, CC_G = 0x70, 0x72, 0x73, 0x74, 0x77, 0x7D, 0x7F


def _exit_cc(signed, inclusive):
    if signed:
        return CC_G if inclusive else CC_GE
    return CC_A if inclusive else CC_AE


def build_payload(compiler, source, target="x86_64-linux"):
    with tempfile.TemporaryDirectory() as tmp:
        path, program = Path(tmp) / "probe.swt", Path(tmp) / "probe"
        path.write_text(source)
        subprocess.run([compiler, "build", path, "--target", target,
                        "--no-cache", "--release", "--strip", "--verify-codegen", "-o", program], check=True)
        return program.read_bytes()


def prove_magnitude(compiler):
    """Decode each independent function from its parameter load up to the
    overflow edge. The behavioral suite checks the cold stub and its span."""
    forms = list(magnitude_forms())
    src = ["module magnitude"]
    for i, body in enumerate(forms):
        src.append(f"@inline(never) fn mag{i}(x: Int) -> Int {{ {body} }}")
    src.append("fn main() {")
    src += [f"  assert mag{i}(-3) == 3" for i in range(len(forms))]
    src.append("}")
    source = "\n".join(src) + "\n"

    # mov r8,rdi; mov rax,rdi; mov rcx,rdi; neg rax; cmovs rax,rcx.
    # Both encodings of JO must skip RET and land on a call to the
    # frameless overflow entry. This small probe uses one text mapping.
    x64 = build_payload(compiler, source)
    head = bytes.fromhex("4989f8 4889f8 4889f9 48f7d8 480f48c1")
    matches = list(re.finditer(re.escape(head), x64))
    assert len(matches) == len(forms), len(matches)
    for m in matches:
        branch = m.end()
        if x64[branch] == 0x70:
            disp, end = branch + 1, branch + 2
        else:
            assert x64[branch:branch+2] == b"\x0f\x80"
            disp, end = branch + 2, branch + 6
        trap = end + int.from_bytes(x64[disp:end], "little", signed=True)
        assert x64[end:trap] == b"\xc3" and x64[trap] == 0xe8, hex(branch)
        entry = trap + 5 + int.from_bytes(x64[trap+1:trap+5], "little", signed=True)
        assert x64[entry:entry+6] == bytes.fromhex("58 55 4889e5 50"), hex(entry)

    # At leaf entry the caller PC is on the stack. Compare the decoded
    # POP RAX; PUSH RBP; MOV RBP,RSP; PUSH RAX to an ordinary frame plus
    # CALL. All older stack words must also be unchanged.
    sp, bp, pc = z.BitVecs("leaf_sp leaf_bp leaf_trap_pc", 64)
    words = z.Array("leaf_stack", z.BitVecSort(64), z.BitVecSort(64))
    ordinary = z.Store(z.Store(words, sp - 8, bp), sp - 16, pc)
    on_trap = z.Store(words, sp - 8, pc)
    saved = on_trap[sp - 8]
    frame = sp - 8
    rebuilt = z.Store(z.Store(on_trap, frame, bp), frame - 8, saved)
    prove("checked leaf: trap PC and frame chain after delayed prologue",
          z.And(rebuilt == ordinary, rebuilt[frame - 8] == pc,
                rebuilt[frame] == bp, rebuilt[frame + 8] == words[sp]))

    # mov x12,x0; subs x9,xzr,x0; csel x0,x9,x0,gt.
    # B.VS must skip the fall-through epilogue and land on BL.
    arm = build_payload(compiler, source, target="aarch64-linux")
    head = bytes.fromhex("ec0300aa e90300eb 20c1809a")
    matches = list(re.finditer(re.escape(head), arm))
    assert len(matches) == len(forms), len(matches)
    for m in matches:
        branch = m.end()
        word = _a64_word(arm, branch)
        assert branch % 4 == 0 and word & 0xff00001f == 0x54000006, hex(word)
        offset = (word >> 5) & 0x7ffff
        assert 0 < offset < 0x40000
        trap = branch + offset * 4
        assert _a64_word(arm, trap - 4) == 0xd65f03c0
        assert _a64_word(arm, trap) & 0xfc000000 == 0x94000000

    # NEG/SUBS are 0 - x. Signed subtraction overflows if the input
    # signs differ and the output sign differs from the minuend's sign.
    # CMOVS/CSEL preserve the subtraction flags read by JO/B.VS.
    x = z.BitVec("magnitude_x", BITS)
    diff = -x
    negative, zero = diff < 0, diff == 0
    overflow = z.And(x < 0, negative)
    wide = z.SignExt(1, x)
    want = z.If(wide < 0, -wide, wide)
    prove("magnitude overflow edge", overflow == (want >= LIMIT))
    cmovs = z.If(negative, x, diff)
    gt = z.And(z.Not(zero), negative == overflow)
    csel = z.If(gt, diff, x)
    for target, result in (("x86-64 NEG/CMOVS", cmovs), ("AArch64 SUBS/CSEL", csel)):
        prove(f"{target} checked magnitude", z.Implies(z.Not(overflow), z.SignExt(1, result) == want))
    _run_a64_payload(arm)


def _rr(rex, modrm):
    """Decode (reg, rm) of a mod=3 REX.W instruction, or None."""
    if not rex & 0x08 or modrm >> 6 != 3:
        return None
    reg = ((modrm >> 3) & 7) | (8 if rex & 0x04 else 0)
    rm = (modrm & 7) | (8 if rex & 0x01 else 0)
    return reg, rm


def _head_matches(payload, cur):
    """All (end_reg, jcc8) of `cmp cur, end_reg; Jcc` sequences."""
    rx = re.compile(rb"([\x48-\x4f])\x39([\x00-\xff])([\x70-\x7f])[\x00-\xff]")
    out = []
    for m in rx.finditer(payload):
        fields = _rr(m.group(1)[0], m.group(2)[0])
        if fields is not None and fields[1] == cur:
            out.append((fields[0], m.group(3)[0]))
    return out


def decode_generic_step(payload, signed, inclusive):
    """Find mov/sub/cmp/add advance with coherent registers; return (cur, end)."""
    R, M, ANY = rb"([\x48-\x4f])", rb"([\x00-\xff])", rb"[\x00-\xff]"
    pat = (rb"(?:(?P<je_rex>" + R + rb")\x39(?P<je_mod>" + M + rb")\x74(?P<je_disp>" + ANY + rb"))?"
           rb"(?P<mov_rex>" + R + rb")\x89(?P<mov_mod>" + M + rb")"
           rb"(?P<sub_rex>" + R + rb")\x29(?P<sub_mod>" + M + rb")"
           rb"(?P<ld_rex>" + R + rb")\x8b(?P<ld_mod>" + M + rb")" + ANY +
           rb"(?P<cmp_rex>" + R + rb")\x39(?P<cmp_mod>" + M + rb")"
           rb"(?P<over>[\x73\x77])(?P<over_disp>" + ANY + rb")"
           rb"(?P<add_rex>" + R + rb")\x01(?P<add_mod>" + M + rb")"
           rb"\xeb" + ANY)
    expected_over = CC_A if inclusive else CC_AE
    found = []
    for m in re.compile(pat).finditer(payload):
        def dec(group_rex, group_mod):
            return _rr(m.group(group_rex)[0], m.group(group_mod)[0])
        add = dec("add_rex", "add_mod")
        cmpf = dec("cmp_rex", "cmp_mod")
        mov = dec("mov_rex", "mov_mod")
        sub = dec("sub_rex", "sub_mod")
        if None in (add, cmpf, mov, sub):
            continue
        step, cur = add
        diff, cmp_rm = cmpf
        end, mov_rm = mov
        sub_reg, sub_rm = sub
        if cmp_rm != step or mov_rm != diff or sub_reg != cur or sub_rm != diff:
            continue
        # mov step_reg, [rbp+disp8]: mod=01, rm=101 (RBP, no REX.B).
        ld_mod, ld_rex = m.group("ld_mod")[0], m.group("ld_rex")[0]
        if ld_mod >> 6 != 1 or ld_mod & 7 != 5 or ld_rex & 0x01:
            continue
        if ((ld_mod >> 3) & 7) | (8 if ld_rex & 0x04 else 0) != step:
            continue
        if m.group("over")[0] != expected_over or m.group("over_disp")[0] != 5:
            continue
        if inclusive:
            if m.group("je_rex") is None or dec("je_rex", "je_mod") != (end, cur):
                continue
            if m.group("je_disp")[0] != 20:  # lands just past the jmp back
                continue
        elif m.group("je_rex") is not None:
            continue
        if cur == end or diff == cur or step == cur or step == diff:
            continue
        found.append((cur, end))
    label = f"generic stepped advance signed={signed} inclusive={inclusive}"
    if len(found) != 1:
        raise AssertionError(f"unexpected emitted {label}: {len(found)} coherent sequences")
    cur, end = found[0]
    ccs = [cc for reg, cc in _head_matches(payload, cur) if reg == end]
    want = [_exit_cc(signed, inclusive)] + ([CC_E] if inclusive else [])
    if ccs != want:
        raise AssertionError(f"unexpected head conditions for {label}: {[hex(c) for c in ccs]}")
    return cur, end


def decode_tight_step(payload, signed, inclusive, expected_step):
    """Find rotated add-imm/overflow-exit/latch-compare sequence; return cur register."""
    pat = (rb"(?:(?P<rex8>[\x48-\x4f])\x83(?P<mod8>[\x00-\xff])(?P<imm8>[\x00-\xff])"
           rb"|(?P<rex32>[\x48-\x4f])\x81(?P<mod32>[\x00-\xff])(?P<imm32>[\x00-\xff]{4})"
           rb"|(?P<rexacc>\x48)\x05(?P<immacc>[\x00-\xff]{4}))"
           rb"(?P<ovf>[\x70\x72])(?P<ovfd>[\x00-\xff])"
           rb"(?P<cmp_rex>[\x48-\x4f])\x39(?P<cmp_mod>[\x00-\xff])"
           rb"(?P<back_cc>[\x70-\x7f])(?P<back_disp>[\x00-\xff])")
    expected_ovf = CC_O if signed else CC_B
    exit_cc = _exit_cc(signed, inclusive)
    back_cc = exit_cc ^ 1
    found = []
    for m in re.compile(pat, re.DOTALL).finditer(payload):
        if m.group("imm8") is not None:
            rex, mod = m.group("rex8")[0], m.group("mod8")[0]
            fields = _rr(rex, mod)
            if fields is None or (mod >> 3) & 7 != 0 or rex & 0x04:
                continue
            cur = fields[1]
            value = int.from_bytes(m.group("imm8"), "little", signed=True)
        elif m.group("imm32") is not None:
            rex, mod = m.group("rex32")[0], m.group("mod32")[0]
            fields = _rr(rex, mod)
            if fields is None or (mod >> 3) & 7 != 0 or rex & 0x04:
                continue
            cur = fields[1]
            value = int.from_bytes(m.group("imm32"), "little", signed=True)
        else:
            cur = 0  # RAX accumulator form: 48 05 id
            value = int.from_bytes(m.group("immacc"), "little", signed=True)
        cmp_fields = _rr(m.group("cmp_rex")[0], m.group("cmp_mod")[0])
        if cmp_fields is None or cmp_fields[1] != cur:
            continue
        end = cmp_fields[0]
        if (value != expected_step or m.group("ovf")[0] != expected_ovf
                or m.group("ovfd")[0] != 5 or m.group("back_cc")[0] != back_cc):
            continue
        back_disp = int.from_bytes(m.group("back_disp"), "little", signed=True)
        if back_disp >= 0:
            continue
        found.append((cur, end, m.end() + back_disp, m.end()))
    label = f"tight stepped advance signed={signed} inclusive={inclusive} step={expected_step}"
    if len(found) != 1:
        raise AssertionError(f"unexpected emitted {label}: {len(found)} coherent sequences")
    cur, end, body_start, done_pos = found[0]
    heads = _head_matches(payload[max(0, body_start - 5):done_pos], cur)
    ends = {reg for reg, _ in heads}
    if ends != {end} or [cc for _, cc in heads] != [exit_cc, back_cc]:
        raise AssertionError(f"unexpected head/latch conditions for {label}: {heads}")
    entry_rx = re.compile(rb"([\x48-\x4f])\x39([\x00-\xff])([\x70-\x7f])([\x00-\xff])")
    entry_hits = []
    for em in entry_rx.finditer(payload):
        fields = _rr(em.group(1)[0], em.group(2)[0])
        if fields == (end, cur) and em.group(3)[0] == exit_cc:
            disp = int.from_bytes(em.group(4), "little", signed=True)
            entry_hits.append((em.end(), em.end() + disp))
    if entry_hits != [(body_start, done_pos)]:
        raise AssertionError(f"unexpected entry/latch CFG targets for {label}: got={entry_hits} want=[({body_start}, {done_pos})]")
    return cur


def stepped_program(signed, inclusive, tight_step):
    ty = "Int" if signed else "U64"
    zero = "0" if signed else "0u64"
    rng = "lo..=hi" if inclusive else "lo..hi"
    lit = lambda v: str(v) if signed else f"{v}u64"
    if tight_step is None:
        params, step_expr, call = f"lo: {ty}, hi: {ty}, step: {ty}", "step", f"{lit(0)}, {lit(10)}, {lit(3)}"
    else:
        params, step_expr, call = f"lo: {ty}, hi: {ty}", lit(tight_step), f"{lit(0)}, {lit(10)}"
    combine = "prev * 1000003 + n" if signed else "to_int(prev) * 1000003 + n"
    return f"""use std.env (args)
use std.rt (to_int)
@inline(never)
fn f({params}) -> Int {{
  var n = 0
  var prev{" = 0" if signed else ": U64 = 0u64"}
  for i in {rng} by {step_expr} {{ n += 1; prev = i }}
  {combine}
}}
fn main() io {{
  let n = to_int(args().len())
  assert f({call}) == n
}}
"""


def prove_stepped_model(signed, inclusive, tight_step):
    cur, end, step = z.BitVecs("cur end step", BITS)
    if tight_step is not None:
        step = z.BitVecVal(tight_step, BITS)
    ext = (lambda v: z.SignExt(1, v)) if signed else (lambda v: z.ZeroExt(1, v))
    if signed:
        head = cur <= end if inclusive else cur < end
        pos = step > 0
    else:
        head = z.ULE(cur, end) if inclusive else z.ULT(cur, end)
        pos = step != 0
    span = end - cur
    nxt = cur + step
    end_w, sum_w, next_w = ext(end), ext(cur) + ext(step), ext(nxt)
    span_w = end_w - ext(cur)
    if signed:
        beyond = sum_w > end_w if inclusive else sum_w >= end_w
        inrange = next_w <= end_w if inclusive else next_w < end_w
        progress = cur < nxt
    else:
        beyond = z.UGT(sum_w, end_w) if inclusive else z.UGE(sum_w, end_w)
        inrange = z.ULE(next_w, end_w) if inclusive else z.ULT(next_w, end_w)
        progress = z.ULT(cur, nxt)
    measure = z.ULT(z.ZeroExt(1, end - nxt), z.ZeroExt(1, span))
    kind = "constant-step overflow" if tight_step is not None else "generic span"
    if tight_step is not None:
        # Signed JO and unsigned JB both fire exactly when the 65-bit sum
        # leaves the 64-bit word; the wrapped sum is then discarded.
        ovf = next_w != sum_w if signed else z.ULT(nxt, cur)
        claims = [
            z.Implies(z.Not(ovf), next_w == sum_w),
            z.Implies(ovf, beyond),
            z.Implies(z.And(z.Not(ovf), cur == end), beyond if inclusive else z.BoolVal(True)),
            z.Implies(z.And(z.Not(ovf), inrange), z.And(progress, measure)),
        ]
        if not inclusive:
            claims.pop(2)
    else:
        taken = z.And(cur != end, z.ULE(step, span)) if inclusive else z.ULT(step, span)
        claims = [
            z.Implies(taken, next_w == sum_w),
            z.Implies(taken, inrange),
            z.Implies(z.Not(taken), z.Or(cur == end, beyond) if inclusive else beyond),
            z.Implies(taken, z.And(progress, measure)),
        ]
    prove(f"stepped {'signed' if signed else 'unsigned'} "
          f"{'inclusive' if inclusive else 'exclusive'} {kind} advance "
          f"(all 64-bit cur/end/step, span to 2^64-1)",
          z.Implies(z.And(head, pos), z.And(z.ZeroExt(1, span) == span_w, *claims)))


def prove_stepped_loops(compiler):
    for signed in (True, False):
        for inclusive in (False, True):
            payload = build_payload(compiler, stepped_program(signed, inclusive, None))
            decode_generic_step(payload, signed, inclusive)
            prove_stepped_model(signed, inclusive, None)
    for signed, inclusive, step in ((True, False, 3), (True, True, 1000),
                                      (False, False, 7), (False, True, 1073741824)):
        payload = build_payload(compiler, stepped_program(signed, inclusive, step))
        decode_tight_step(payload, signed, inclusive, step)
        prove_stepped_model(signed, inclusive, step)


# ---------------------------------------------------------------------------
# Branchless integer-set membership proofs.
#
# emit_int_set computes, in registers:
#   RAX = sext/zext(x) - low (wrapping 64-bit), RCX = mask
#   BT RCX, RAX        ; CF = mask_bit[RAX & 63]   (hardware aliasing!)
#   setb CL            ; CL = CF, upper RCX bytes unchanged
#   cmp RAX, bound     ; bound = high-low+1 <= 63
#   setb AL; movzx EAX, AL; and RAX, RCX
# The final AND is nonzero iff the full unsigned offset is below bound
# AND the aliased BT bit is set. Since bound <= 63, a passing offset is
# < 63, so its low six bits are the offset itself; every aliased offset
# >= bound (including offsets that wrapped below zero, e.g. x = Int.min
# with low > Int.min) is rejected by the unsigned compare alone. The
# per-set proofs model the actual byte-register semantics (SETB writes
# only CL/AL, MOVZX zeroes RAX above AL) over all 2^64 operand patterns,
# then equate the nonzero result with membership in the decoded set.
# opt_int_set/verify_int_set bound the span to at most 62 and each
# endpoint literal to the signed-immediate range; both are pinned by
# decode checks (sub immediate form) and source guards above.
# ---------------------------------------------------------------------------

INTSET_PREFIX = {  # move_integer_word extensions emitted before the subtract
    "i8": bytes.fromhex("480fbec0"), "u8": bytes.fromhex("0fb6c0"),
    "i16": bytes.fromhex("480fbfc0"), "u16": bytes.fromhex("0fb7c0"),
    "i32": bytes.fromhex("4863c0"), "u32": bytes.fromhex("89c0"), "char": bytes.fromhex("89c0"),
}
INTSET_TYPE = {"i64": "Int", "u64": "U64", "i8": "I8", "u8": "U8", "i16": "I16",
               "u16": "U16", "i32": "I32", "u32": "U32", "char": "Char"}
INTSET_WIDTH = {"i8": (8, True), "u8": (8, False), "i16": (16, True), "u16": (16, False),
                "i32": (32, True), "u32": (32, False), "char": (32, False)}


def intset_literal(kind, value):
    if kind == "char":
        return f"'{chr(value)}'"
    if kind in ("i64", "u64"):
        return str(value)
    return f"{value}{kind}"


def intset_cases():
    # (label, kind, members, source order) -- order varies to exercise rebase.
    raw = [
        ("i64 basic", "i64", [97, 101, 105, 111, 117], [97, 101, 105, 111, 117]),
        ("i64 rebasing order", "i64", [97, 101, 105], [105, 97, 101]),
        ("i64 negative imm8", "i64", [-5, 3, 7], [-5, 3, 7]),
        ("i64 span 62 movabs", "i64", [10, 30, 72], [10, 30, 72]),
        ("i64 low zero (no sub)", "i64", [0, 2, 7], [0, 2, 7]),
        ("i64 large positive imm32", "i64", [1000000, 1000010, 1000062], [1000000, 1000010, 1000062]),
        ("i64 large negative imm32", "i64", [-1000000, -999990, -999938], [-1000000, -999990, -999938]),
        ("u64 basic", "u64", [69, 70, 72], [69, 70, 72]),
        ("i8 narrow", "i8", [-5, 3, 7], [-5, 3, 7]),
        ("u8 narrow", "u8", [97, 101, 105], [97, 101, 105]),
        ("i16 span 62 narrow", "i16", [100, 120, 162], [100, 120, 162]),
        ("u16 narrow", "u16", [97, 101, 105], [97, 101, 105]),
        ("i32 narrow", "i32", [-5, 3, 7], [-5, 3, 7]),
        ("u32 narrow", "u32", [97, 101, 105], [97, 101, 105]),
        ("char", "char", [97, 101, 105, 111, 117], [97, 101, 105, 111, 117]),
        ("i64 full-range low -2^31 span 62", "i64", [-2147483648, -2147483626, -2147483586],
         [-2147483648, -2147483626, -2147483586]),
        ("i64 full-range high 2^31-1 span 62", "i64", [2147483585, 2147483615, 2147483647],
         [2147483585, 2147483615, 2147483647]),
        ("i32 full-range low -2^31 span 62", "i32", [-2147483648, -2147483626, -2147483586],
         [-2147483648, -2147483626, -2147483586]),
    ]
    cases = []
    for label, kind, members, order in raw:
        low, high = min(members), max(members)
        mask = sum(1 << (m - low) for m in members)
        cases.append({
            "label": label, "kind": kind, "members": members, "order": order,
            "low": low, "bound": high - low + 1, "mask": mask,
            "prefix": INTSET_PREFIX.get(kind),
        })
    return cases


def intset_program(cases):
    lines = ["use std.env (args)", "use std.rt (to_int)"]
    calls = []
    for i, case in enumerate(cases):
        tests = " || ".join(f"x == {intset_literal(case['kind'], m)}" for m in case["order"])
        var = "c" if case["kind"] == "char" else "x"
        if var == "c":
            tests = tests.replace("x ==", "c ==")
        lines += ["@inline(never)",
                  f"fn set{i}({var}: {INTSET_TYPE[case['kind']]}) -> Int {{ if {tests} {{ return 1 }} 0 }}"]
        calls.append(f"set{i}({intset_literal(case['kind'], case['members'][0])})")
    lines += ["fn main() io {", "  let n = to_int(args().len())",
              f"  assert {' + '.join(calls)} + n >= 0", "}"]
    return "\n".join(lines) + "\n"


# Narrow extension prefixes before the rebase subtract in branch-context
# `emit_int_set_jcc`: signed narrows emit explicit movsx; unsigned narrows
# (u8/u16/u32/char) zero-extend at parameter entry (`movzx r8d,dil/di` or
# `mov r8d,edi`) and copy via `mov eax,r8d` (44 89 c0), which zero-extends
# into 64-bit RAX.
INTSET_PATTERN = re.compile(
    rb"(?:(?P<p_i8>\x48\x0f\xbe\xc0)|(?P<p_u8>\x44\x0f\xb6\xc7\x44\x89\xc0)"
    rb"|(?P<p_i16>\x48\x0f\xbf\xc0)|(?P<p_u16>\x44\x0f\xb7\xc7\x44\x89\xc0)"
    rb"|(?P<p_i32>\x48\x63\xc0)|(?P<p_w32>\x41\x89\xf8\x44\x89\xc0))?"
    rb"(?:\x48\x83\xe8(?P<low8>.)|\x48\x2d(?P<low32>.{4}))?"
    rb"\x48\x83\xf8(?P<bound>.)\x73."
    rb"(?:\xb9(?P<mask32>.{4})|\x48\xb9(?P<mask64>.{8}))"
    rb"\x48\x0f\xa3\xc1\x73.", re.DOTALL)
INTSET_PREFIX_GROUPS = {"p_i8": INTSET_PREFIX["i8"], "p_u8": INTSET_PREFIX["u8"],
                        "p_i16": INTSET_PREFIX["i16"], "p_u16": INTSET_PREFIX["u16"],
                        "p_i32": INTSET_PREFIX["i32"], "p_w32": INTSET_PREFIX["u32"]}


def decode_intset(payload, case):
    found = 0
    for m in INTSET_PATTERN.finditer(payload):
        prefix = None
        for group, blob in INTSET_PREFIX_GROUPS.items():
            if m.group(group) is not None:
                prefix = blob
        if m.group("low8") is not None:
            low = int.from_bytes(m.group("low8"), "little", signed=True)
            low_form = "imm8"
        elif m.group("low32") is not None:
            low = int.from_bytes(m.group("low32"), "little", signed=True)
            low_form = "imm32"
        else:
            low, low_form = 0, "none"
        if m.group("mask32") is not None:
            mask = int.from_bytes(m.group("mask32"), "little")
            mask_form = "imm32"
        else:
            mask = int.from_bytes(m.group("mask64"), "little")
            mask_form = "imm64"
        bound = m.group("bound")[0]
        want_low_form = "none" if case["low"] == 0 else ("imm8" if -128 <= case["low"] <= 127 else "imm32")
        want_mask_form = "imm32" if case["mask"] <= 0xFFFFFFFF else "imm64"
        if (prefix, low, mask, bound, low_form, mask_form) == (
                case["prefix"], case["low"], case["mask"], case["bound"], want_low_form, want_mask_form):
            found += 1
    if found != 1:
        raise AssertionError(f"unexpected emitted int-set sequence for {case['label']}: {found} matches")


def _intset_result(x64, low, bound, mask):
    """Register-faithful result of sub/BT/SETB/CMP/SETB/MOVZX/AND."""
    offset = x64 - z.BitVecVal(low & ((1 << BITS) - 1), BITS)
    mask64 = z.BitVecVal(mask, BITS)
    bt_bit = z.LShR(mask64, offset & 63) & 1
    rcx = (mask64 & ~z.BitVecVal(0xFF, BITS)) | bt_bit
    in_range = z.If(z.ULT(offset, bound), z.BitVecVal(1, BITS), z.BitVecVal(0, BITS))
    return in_range & rcx


def prove_int_sets(compiler):
    cases = intset_cases()
    payload = build_payload(compiler, intset_program(cases))
    for case in cases:
        decode_intset(payload, case)

    x, mask, low, bound = z.BitVecs("x mask low bound", BITS)
    offset = x - low
    aliased = z.And(z.ULT(offset, bound), (z.LShR(mask, offset & 63) & 1) == 1)
    full = z.And(z.ULT(offset, bound), (z.LShR(mask, offset) & 1) == 1)
    prove("int-set BT aliasing masked by full-offset unsigned compare (all x/mask/low, bound<=63)",
          z.Implies(z.And(z.ULE(bound, 63), bound >= 1), z.And(
              aliased == full,
              z.Implies(z.UGE(offset, 63), z.Not(aliased)),
              z.Implies(z.ULT(offset, bound), offset & 63 == offset))))

    for case in cases:
        members64 = [z.BitVecVal(m & ((1 << BITS) - 1), BITS) for m in case["members"]]
        xx = z.BitVec("xx", BITS)
        prove(f"int-set {case['label']}: low={case['low']} bound={case['bound']} "
              f"mask={case['mask']:#x} (all 2^64 operand patterns)",
              _intset_result(xx, case["low"], case["bound"], case["mask"]) ==
              z.If(z.Or([xx == m for m in members64]), z.BitVecVal(1, BITS), z.BitVecVal(0, BITS)))
        if case["kind"] in INTSET_WIDTH:
            width, signed = INTSET_WIDTH[case["kind"]]
            xw = z.BitVec("xw", width)
            ext = z.SignExt(BITS - width, xw) if signed else z.ZeroExt(BITS - width, xw)
            wmask = (1 << width) - 1
            prove(f"int-set {case['label']} narrow extension ({width}-bit{' signed' if signed else ' unsigned'})",
                  _intset_result(ext, case["low"], case["bound"], case["mask"]) ==
                  z.If(z.Or([xw == z.BitVecVal(m & wmask, width) for m in case["members"]]),
                       z.BitVecVal(1, BITS), z.BitVecVal(0, BITS)))


# ---------------------------------------------------------------------------
# Mask rebase proofs.
#
# collect_set builds (low, high, mask) online; inserting a new minimum k
# shifts the mask left by (low - k) and rebases low. The replica below
# mirrors the guarded opt.swt lines operation for operation (64-bit
# wrapping shifts included); exhaustive permutation checks show every
# accepted insertion order yields the canonical mask and that rejection
# happens exactly when the span reaches 63. The Z3 lemma proves the
# single rebase step for symbolic masks/shifts: bits move up by d, the
# low d bits are cleared, and setting bit j touches only bit j.
# ---------------------------------------------------------------------------

def _rebase_builder(order):
    low = high = mask = None
    count = 0
    for k in order:
        if count == 0:
            low = high = k
            mask = 0
        elif k < low:
            if high - k >= 63:
                return None
            mask = (mask << (low - k)) & ((1 << BITS) - 1)  # compiler: U64 shift
            low = k
        elif k > high:
            if k - low >= 63:
                return None
            high = k
        mask |= 1 << (k - low)
        count += 1
    return low, high, mask, count


def _canonical(members):
    low, high = min(members), max(members)
    if high - low >= 63:
        return None
    return low, high, sum(1 << (m - low) for m in set(members)), len(members)


def prove_rebase():
    checked = 0
    universe = [-63, -32, -31, -10, -1, 0, 1, 2, 3, 7, 10, 20, 30, 31, 45, 62]
    for size in (3, 4):
        for members in itertools.combinations(universe, size):
            want = _canonical(members)
            for order in itertools.permutations(members):
                got = _rebase_builder(order)
                assert got == want, (order, got, want)
                checked += 1
    for members in ([-31, 0, 31], [-32, 0, 31], [-1000000, -999990, -999938],
                    [1000000, 1000010, 1000062], [97, 101, 105, 111, 117]):
        want = _canonical(members)
        for order in itertools.permutations(members):
            got = _rebase_builder(order)
            assert got == want, (order, got, want)
            checked += 1
    for members in ([97, 97, 101, 105], [97, 101, 101, 105, 105]):
        want_mask = _canonical(sorted(set(members)))
        for order in set(itertools.permutations(members)):
            got = _rebase_builder(order)
            assert got is not None and got[:3] == want_mask[:3] and got[3] == len(members), (order, got)
            checked += 1
    print(f"rebase insertion orders checked: {checked}")

    mask, d, i, j = z.BitVecs("mask d i j", BITS)
    shifted = mask << d
    setting = mask | (z.BitVecVal(1, BITS) << j)
    prove("int-set rebase shift/set-bit step (symbolic mask and shift d in 1..62)",
          z.Implies(z.And(d >= 1, z.ULE(d, 62), z.ULE(i, 62), z.ULE(i + d, 62), z.ULE(j, 62)),
                    z.And(z.LShR(shifted, i + d) & 1 == z.LShR(mask, i) & 1,
                          z.Implies(z.ULT(j, d), z.LShR(shifted, j) & 1 == 0),
                          z.LShR(setting, j) & 1 == 1,
                          z.Implies(i != j, z.LShR(setting, i) & 1 == z.LShR(mask, i) & 1))))


# ---------------------------------------------------------------------------
# AArch64 membership and bounded-remainder proofs.
#
# Decoders pin the exact emitted aarch64-linux sequences (registers
# x0/x9/x10/x11 forms in codegen_a64.swt, guarded above):
#   membership: [extend x0] sub/add/mov+sub x0,#low  cmp x0,#bound
#               cset x10,lo  mov x9,#mask  lsr x9,x9,x0  and x0,x9,x10
#   form A (high < 2d):        mov x10,#d; subs x9,x0,x10; csel x0,x9,x0,hs
#   form B (high <= max/d):    mov x9,#max/d+1; umulh x9,x0,x9
#                              mov x10,#d; msub x0,x9,x10,x0
#   form C fallback (else):    unsigned a64_emit_constant_div remainder
#                              (mov x10,#mult; [halve/average]; umulh;
#                               lsr #shift; mov x11,#d; msub x0,q,x11,x0)
# Exact-multiset decode assertions (no substring-only acceptance) tie each
# lemma to bytes from the compiler under test. Reused fixtures: membership
# uses intset_cases()/intset_program() (incl. the rebasing-order case and
# Char); the bounded probe is shaped to hit forms A/B/C plus direct U64
# remainder sites for the halve/average spellings.
#
# Proof assumptions, stated per lemma. Planner facts stay upstream
# (guarded source + qemu execution): span <= 62 (hence bound <= 63) for
# membership, and 0 <= dividend <= high from opt_bounded_remainder /
# residue_max for forms A/B/C. UMULH is modelled by its ISA definition
# (high half (x*mult)/2^64 at integer level, as in the x86-64 section);
# MSUB then needs no wrap because q*d <= x. The fallback's dividend bound
# is load-bearing: the signed-origin plan used unsigned is false for
# some full-range dividends, so form C is proved only under the explicit
# probe bound below. Average/halve are unreachable in the bounded
# fallback itself (its plan comes from signed Int, wide=false in
# opt_constant_division); they are proved at direct U64 remainder sites
# emitted by the same a64_emit_constant_div unsigned sequence.
# ---------------------------------------------------------------------------

A64_MASK64 = (1 << BITS) - 1

# Parameter-entry extension words into X12 (sxtb/uxtb/sxth/uxth/sxtw, and
# mov w12,w0 zero-extension shared by U32 and Char).
A64_EXTEND_WORDS = {0x93401C0C: "i8", 0x53001C0C: "u8", 0x93403C0C: "i16",
                    0x53003C0C: "u16", 0x93407C0C: "i32", 0x2A0003EC: "u32"}


def _a64_word(payload, off):
    if off < 0 or off + 4 > len(payload):
        return None
    return int.from_bytes(payload[off:off + 4], "little")


def _a64_mov_wide(w):
    """(opc, hw, imm16, rd, sf) for MOVZ/MOVN/MOVK, else None."""
    if (w & 0xFF800000) not in (0xD2800000, 0x92800000, 0xF2800000,
                                0x52800000, 0x12800000, 0x72800000):
        return None
    if not w >> 31 and w & (1 << 22):  # no 32/48-bit shifts in W-register form
        return None
    return (w >> 29) & 3, (w >> 21) & 3, (w >> 5) & 0xFFFF, w & 31, (w >> 31) & 1


def _a64_orr_bitmask(w, rd):
    """Decode `ORR Xd, XZR, #imm` (single-instruction logical bitmask immediate)."""
    if w is None or (w & 0xFF8003E0) != 0xB20003E0 or (w & 31) != rd:
        return None
    n, immr, imms = (w >> 22) & 1, (w >> 16) & 0x3F, (w >> 10) & 0x3F
    if n:
        esize, s = 64, imms
    else:
        for size in (32, 16, 8, 4, 2):
            if (imms & size) == 0:
                esize, s = size, imms & (size - 1)
                break
        else:
            return None
    ones = s + 1
    if ones >= esize:
        return None
    elem = (1 << ones) - 1
    r = immr & (esize - 1)
    rot = ((elem >> r) | (elem << (esize - r))) & ((1 << esize) - 1)
    val = 0
    for shift in range(0, 64, esize):
        val |= rot << shift
    return val & A64_MASK64


def _a64_parse_imm64(payload, off, rd):
    """Reconstruct a64_mov_imm64(rd, val) at off; return (val, next) or None."""
    w = _a64_word(payload, off)
    if w is None:
        return None
    bm = _a64_orr_bitmask(w, rd)
    if bm is not None:
        return bm, off + 4
    first = _a64_mov_wide(w)
    if first is None or first[3] != rd or first[0] == 3:  # first lane MOVZ/MOVN
        return None
    opc, hw, imm, _, sf = first
    if opc == 0:  # MOVN: lane is ~imm16, other lanes all-ones (64-bit) or 0 (32-bit)
        lane, val = (~imm) & 0xFFFF, A64_MASK64 if sf else 0xFFFFFFFF
    else:
        lane, val = imm, 0
    val = (val & ~(0xFFFF << (16 * hw))) | (lane << (16 * hw))
    off += 4
    last_hw = hw
    while True:
        w = _a64_word(payload, off)
        if w is None:
            return None
        nxt = _a64_mov_wide(w)
        if nxt is None or nxt[0] != 3 or nxt[3] != rd or nxt[1] <= last_hw:
            break
        _, hw, imm, _, sf = nxt
        val = (val & ~(0xFFFF << (16 * hw))) | (imm << (16 * hw))
        if not sf:
            val &= 0xFFFFFFFF
        last_hw = hw
        off += 4
    return val & A64_MASK64, off


def _a64_imm12(w, base):
    """(imm12, rn, rd) for ADD/SUB/SUBS immediate (shift 0), else None."""
    if w is None or (w & 0xFFC00000) != base:
        return None
    return (w >> 10) & 0xFFF, (w >> 5) & 31, w & 31


def _a64_shifted_rr(w, base):
    """(rm, rn, rd) for a 64-bit shifted-register op (shift amount 0)."""
    if w is None or (w & 0xFFE0FC00) != base:
        return None
    return (w >> 16) & 31, (w >> 5) & 31, w & 31


def _a64_lsr_imm(w):
    """(amount, rn, rd) for LSR xRd, xRn, #amount (UBFM, imms=63), else None."""
    if w is None or (w & 0xFFC00000) != 0xD3400000:
        return None
    if (w >> 10) & 0x3F != 63:
        return None
    return (w >> 16) & 0x3F, (w >> 5) & 31, w & 31


def _a64_parse_intset_at(payload, off):
    """Parse a64_try_branch_int_set sequence (val in X12, idx in X10 or X12,
    bound flag in X11, mask in X9, terminated by TST X9, X11; B.EQ)."""
    p = off
    extend = A64_EXTEND_WORDS.get(_a64_word(payload, p))
    if extend is not None:
        p += 4
    w = _a64_word(payload, p)
    low, idx_reg = 0, 10
    sub, add = _a64_imm12(w, 0xD1000000), _a64_imm12(w, 0x91000000)
    cmp0 = _a64_imm12(w, 0xF1000000)
    if sub is not None and sub[1:] == (12, 10) and sub[0] != 0:
        low, p = sub[0], p + 4
    elif add is not None and add[1:] == (12, 10) and add[0] != 0:
        low, p = -add[0], p + 4
    elif cmp0 is not None and cmp0[1:] == (12, 31):
        idx_reg = 12  # low == 0: cmp directly on X12
    else:
        imm = _a64_parse_imm64(payload, p, 10)
        if imm is None:
            return None
        val, p = imm
        low = val - (1 << BITS) if val >= (1 << (BITS - 1)) else val
        if _a64_shifted_rr(_a64_word(payload, p), 0xCB000000) != (10, 12, 10):
            return None
        if -4096 < low < 4096:
            return None  # emitter uses the imm12 form in this range; pin it
        p += 4
    cmp_ = _a64_imm12(_a64_word(payload, p), 0xF1000000)
    if cmp_ is None or cmp_[1:] != (idx_reg, 31) or not 2 <= cmp_[0] <= 63:
        return None
    bound, p = cmp_[0], p + 4
    w = _a64_word(payload, p)
    if w is None or (w & 0xFFFF0FE0) != 0x9A9F07E0 or (w & 31) != 11:
        return None
    if (((w >> 12) & 15) ^ 1) != 3:  # cset x11, lo (inverted condition field)
        return None
    imm = _a64_parse_imm64(payload, p + 4, 9)
    if imm is None:
        return None
    mask, p = imm
    if _a64_shifted_rr(_a64_word(payload, p), 0x9AC02400) != (idx_reg, 9, 9):
        return None  # lsrv x9, x9, idx_reg
    if _a64_shifted_rr(_a64_word(payload, p + 4), 0xEA000000) != (11, 9, 31):
        return None  # tst x9, x11
    return extend, low, bound, mask, p + 8


def _a64_scan_intsets(payload):
    # Left-to-right with consumption: a suffix starting mid-sequence (e.g.
    # at the offset insn of a narrow case, skipping its extension) would
    # otherwise decode as a spurious 64-bit sequence.
    found, off = [], 0
    while off < len(payload) - 3:
        hit = _a64_parse_intset_at(payload, off)
        if hit is not None:
            found.append(hit[:4])
            off = hit[4]
        else:
            off += 4
    return found


def _a64_intset_result(x64, low, bound, mask):
    """Register-faithful x0 after offset/cmp/cset/mov/LSRV/AND.

    LSRV shifts by the low six bits of x0 (ARM manual), so the mask aliases
    every 64 offsets, exactly like x86 BT; the AND with the 0/1 unsigned
    span result rejects every alias with offset >= bound."""
    offset = x64 - z.BitVecVal(low & A64_MASK64, BITS)
    in_range = z.If(z.ULT(offset, bound), z.BitVecVal(1, BITS), z.BitVecVal(0, BITS))
    return z.LShR(z.BitVecVal(mask, BITS), offset & 63) & in_range


def _run_a64_payload(payload):
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    if not qemu:
        print("qemu-aarch64 not found; AArch64 execution skipped")
        return
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "probe"
        exe.write_bytes(payload)
        exe.chmod(0o755)
        subprocess.run([qemu, exe], check=True, capture_output=True)
    print("executed AArch64 probe under qemu (rc=0)")


def prove_a64_int_sets(compiler):
    cases = intset_cases()
    payload = build_payload(compiler, intset_program(cases), target="aarch64-linux")
    expected = []
    for case in cases:
        kind = case["kind"]
        extend = "u32" if kind in ("u32", "char") else kind if kind in A64_EXTEND_WORDS.values() else None
        expected.append((extend, case["low"], case["bound"], case["mask"]))
    got = _a64_scan_intsets(payload)
    if sorted(got, key=repr) != sorted(expected, key=repr):
        raise AssertionError("A64 int-set decode mismatch.\n"
                             f" got={sorted(got, key=repr)}\nwant={sorted(expected, key=repr)}")
    print(f"decoded {len(got)} A64 int-set sequences ({len(cases)} cases incl. rebasing order)")

    x, mask, low, bound = z.BitVecs("x mask low bound", BITS)
    offset = x - low
    in_range = z.If(z.ULT(offset, bound), z.BitVecVal(1, BITS), z.BitVecVal(0, BITS))
    aliased = z.LShR(mask, offset & 63) & in_range
    full = z.LShR(mask, offset) & in_range
    prove("A64 int-set LSRV aliasing masked by unsigned span test (all x/mask/low, 1<=bound<=63)",
          z.Implies(z.And(z.UGE(bound, 1), z.ULE(bound, 63)), aliased == full))

    for case in cases:
        members64 = [z.BitVecVal(m & A64_MASK64, BITS) for m in case["members"]]
        xx = z.BitVec("xx", BITS)
        prove(f"A64 int-set {case['label']}: low={case['low']} bound={case['bound']} "
              f"mask={case['mask']:#x} (all 2^64 operand patterns)",
              _a64_intset_result(xx, case["low"], case["bound"], case["mask"]) ==
              z.If(z.Or([xx == m for m in members64]), z.BitVecVal(1, BITS), z.BitVecVal(0, BITS)))
        if case["kind"] in INTSET_WIDTH:
            width, signed = INTSET_WIDTH[case["kind"]]
            xw = z.BitVec("xw", width)
            ext = z.SignExt(BITS - width, xw) if signed else z.ZeroExt(BITS - width, xw)
            wmask = (1 << width) - 1
            prove(f"A64 int-set {case['label']} narrow extension ({width}-bit{' signed' if signed else ' unsigned'})",
                  _a64_intset_result(ext, case["low"], case["bound"], case["mask"]) ==
                  z.If(z.Or([xw == z.BitVecVal(m & wmask, width) for m in case["members"]]),
                       z.BitVecVal(1, BITS), z.BitVecVal(0, BITS)))
    _run_a64_payload(payload)


A64_BOUNDED_SOURCE = """module bounded
use std.env (ArgView, arg_view, args)
use std.io (println)
use std.rt (to_u64)
@inline(never)
fn accumulate(v: ArgView) -> Int {
  var a = 254
  for b in v { a = (a + b) % 255 }
  a
}
@inline(never)
fn indexed_product(v: ArgView, n: Int) -> Int {
  var a = 254
  for i in n { a = (a * 1000 + v[i]) % 255 }
  a
}
@inline(never)
fn recurrence(n: Int) -> Int {
  var a = 2147483646
  var b = (a + 2147483647) % 2147483647
  for _ in 0..n {
    let t = (a + b) % 2147483647
    a = b
    b = t
  }
  b
}
@inline(never)
fn byte_product(v: ArgView) -> Int {
  var a = 2
  for x in v { a = a * x % 257 }
  a
}
@inline(never)
fn powers(n: Int) -> Int {
  var i = n
  var b = 37
  var v = 1000002
  while i > 0 {
    if i % 2 == 1 { v = v * b % 1000003 }
    b = b * b % 1000003
    i /= 2
  }
  v
}
@inline(never)
fn product_residue() -> Int {
  var a = 100000006
  var b = (a * 99999989) % 100000007
  b
}
@inline(never)
fn u_plain(x: U64) -> U64 { x % 3u64 }
@inline(never)
fn u_avg(x: U64) -> U64 { x % 7u64 }
@inline(never)
fn u_halve(x: U64) -> U64 { x % 14u64 }
fn main() io {
  let n = to_u64(args().len())
  assert product_residue() == 18
  assert u_plain(0xffffffffffffffffu64) == 0u64
  assert u_avg(0xffffffffffffffffu64) == 1u64
  assert u_halve(0xffffffffffffffffu64) == 1u64
  println("{recurrence(3)} {powers(10)} {product_residue()} {u_plain(n)} {u_avg(n)} {u_halve(n)}")
  let v = arg_view(1usize) else { return }
  println("{accumulate(v)} {indexed_product(v, 3)} {byte_product(v)}")
}
"""

# Fallback probe: residue_max tracks a <= d-1 and the literal factor, so
# the planner high for (a * 99999989) % d is at most (d-1)^2 (the weaker
# bound used as the lemma assumption) -- past both the one-subtraction
# gate (high < 2d) and the rounded-reciprocal gate (high <= max/d).
A64_FALLBACK_D = 100000007
A64_FALLBACK_HIGH = (A64_FALLBACK_D - 1) ** 2


def _a64_constant_plan(d, wide):
    """Independent replication of opt_constant_division (opt.swt, guarded
    above) for non-power-of-two d; returns (multiplier, shift, halve, average)."""
    if d < 2 or d & (d - 1) == 0:
        raise AssertionError(f"plan replication expects a non-power-of-two divisor, got {d}")
    q, r = (1 << 63) // d, (1 << 63) % d
    bits, shifts = d, 0
    while bits:
        q = (q << 1) & A64_MASK64
        r += r
        if r >= d:
            q += 1
            r -= d
        bits >>= 1
        shifts += 1
    shift = shifts - 1
    halve = average = False
    if wide and d - r > (1 << shift):
        if d & 1 == 0:
            halve, shift = True, shift - 1
        else:
            average = True
            q = ((q - (1 << 63)) << 1) & A64_MASK64
            if r + r >= d:
                q += 1
    return (q + 1) & A64_MASK64, shift, halve, average


def _a64_parse_bounded_at(payload, off):
    """Forms A/B of a64_bounded_remainder_src_dst: ("A", d, None, next) or
    ("B", d, recip, next), else None. Supports both immediate subs (d < 4096)
    and register subs, as well as direct GPR src/dst operands."""
    # Form A (imm12): subs x9, src, #d; csel dst, x9, src, hs
    subi = _a64_imm12(_a64_word(payload, off), 0xF1000000)
    if subi is not None and subi[2] == 9 and subi[0] != 0:
        d, src = subi[0], subi[1]
        w = _a64_word(payload, off + 4)
        if (w is not None and (w & 0xFFE00C00) == 0x9A800000
                and ((w >> 16) & 31, (w >> 12) & 15, (w >> 5) & 31) == (src, 2, 9)):
            return "A", d, None, off + 8
    # Form A (reg): mov x10, #d; subs x9, src, x10; csel dst, x9, src, hs
    imm = _a64_parse_imm64(payload, off, 10)
    if imm is not None:
        d, p = imm
        subr = _a64_shifted_rr(_a64_word(payload, p), 0xEB000000)
        if subr is not None and subr[0] == 10 and subr[2] == 9:
            src = subr[1]
            w = _a64_word(payload, p + 4)
            if (w is not None and (w & 0xFFE00C00) == 0x9A800000
                    and ((w >> 16) & 31, (w >> 12) & 15, (w >> 5) & 31) == (src, 2, 9)):
                return "A", d, None, p + 8
    # Form B: mov x9, #recip; umulh x9, src, x9; mov x10, #d; msub dst, x9, x10, src
    imm = _a64_parse_imm64(payload, off, 9)
    if imm is not None:
        recip, p = imm
        um = _a64_shifted_rr(_a64_word(payload, p), 0x9BC07C00)
        if um is not None and um[0] == 9 and um[2] == 9:
            src = um[1]
            imm2 = _a64_parse_imm64(payload, p + 4, 10)
            if imm2 is not None:
                d, p2 = imm2
                w = _a64_word(payload, p2)
                if w is not None and (w & 0xFFE08000) == 0x9B008000:
                    rm, ra, rn = (w >> 16) & 31, (w >> 10) & 31, (w >> 5) & 31
                    if (rm, ra, rn) == (10, src, 9):
                        return "B", d, recip, p2 + 4
    return None


def _a64_parse_unsigned_rem_at(payload, off):
    """Unsigned constant-division remainder (form C fallback and direct
    U64 sites): (d, multiplier, shift, halve, average) or None."""
    imm = _a64_parse_imm64(payload, off, 10)
    if imm is None:
        return None
    mult, p = imm
    halve = False
    if _a64_lsr_imm(_a64_word(payload, p)) == (1, 0, 9):
        halve = True
        p += 4
        if _a64_shifted_rr(_a64_word(payload, p), 0x9BC07C00) != (10, 9, 10):
            return None
    elif _a64_shifted_rr(_a64_word(payload, p), 0x9BC07C00) != (10, 0, 10):
        return None
    p += 4
    average = False
    if _a64_shifted_rr(_a64_word(payload, p), 0xCB000000) == (10, 0, 11):
        if (_a64_lsr_imm(_a64_word(payload, p + 4)) != (1, 11, 11)
                or _a64_shifted_rr(_a64_word(payload, p + 8), 0x8B000000) != (11, 10, 10)):
            return None
        average, p = True, p + 12
    lsr = _a64_lsr_imm(_a64_word(payload, p))
    if lsr is None or lsr[1:] != (10, 10):
        return None
    shift, p = lsr[0], p + 4
    imm2 = _a64_parse_imm64(payload, p, 11)
    if imm2 is None:
        return None
    d, p2 = imm2
    w = _a64_word(payload, p2)
    if w is None or (w & 0xFFE08000) != 0x9B008000:
        return None
    if ((w >> 16) & 31, (w >> 10) & 31, (w >> 5) & 31, w & 31) != (11, 0, 10, 0):
        return None
    return d, mult, shift, halve, average


def _a64_scan(parser, payload):
    found = []
    for off in range(0, len(payload) - 3, 4):
        hit = parser(payload, off)
        if hit is not None:
            found.append(hit)
    return found


def prove_a64_bounded_remainders(compiler):
    payload = build_payload(compiler, A64_BOUNDED_SOURCE, target="aarch64-linux")
    word = 1 << BITS

    got_ab = sorted(hit[:3] for hit in _a64_scan(_a64_parse_bounded_at, payload))
    expected_ab = sorted([("A", 255, None), ("A", 2147483647, None), ("A", 2147483647, None),
                          ("B", 255, A64_MASK64 // 255 + 1), ("B", 257, A64_MASK64 // 257 + 1),
                          ("B", 1000003, A64_MASK64 // 1000003 + 1), ("B", 1000003, A64_MASK64 // 1000003 + 1)])
    if got_ab != expected_ab:
        raise AssertionError(f"A64 bounded-remainder A/B decode mismatch: got={got_ab}")
    print(f"decoded {len(got_ab)} A64 bounded-remainder sites "
          f"({sum(1 for f, _, _ in got_ab if f == 'A')} one-subtraction, "
          f"{sum(1 for f, _, _ in got_ab if f == 'B')} rounded-reciprocal)")

    # Form A, bit-vector faithful (subs + csel hs), per decoded divisor.
    for d in sorted({d for f, d, _ in got_ab if f == "A"}):
        xb = z.BitVec("xb", BITS)
        dv = z.BitVecVal(d, BITS)
        r = z.If(z.UGE(xb, dv), xb - dv, xb)
        prove(f"A64 bounded % {d} one-subtraction (0<=x<={2 * d - 1})",
              z.Implies(z.ULE(xb, 2 * d - 1),
                        z.And(r == z.URem(xb, dv), z.ULT(r, dv))))

    # Form B, generic integer lemma over the decoded reciprocal shape
    # recip*d = 2^64 + s, 0 < s < d (s > 0: d not a power of two), then
    # the same at each decoded concrete divisor under its gate bound.
    xv, q, rem, dv, s, recip = z.Ints("xv q rem dv s recip")
    prove("A64 bounded rounded-reciprocal remainder, generic divisor (integer, x*d<2^64)",
          z.Implies(z.And(1 < dv, 0 < s, s < dv, recip * dv == word + s,
                          0 <= xv, xv * dv < word, xv == q * dv + rem, 0 <= rem, rem < dv),
                    z.And((xv * recip) / word == q, xv - ((xv * recip) / word) * dv == rem)))
    for d in sorted({d for f, d, _ in got_ab if f == "B"}):
        xv, q, rem = z.Ints(f"xv{d} q{d} rem{d}")
        recip = A64_MASK64 // d + 1
        prove(f"A64 bounded rounded-reciprocal remainder d={d} (integer, 0<=x<=(2^64-1)/d)",
              z.Implies(z.And(0 <= xv, xv <= A64_MASK64 // d, xv == q * d + rem, 0 <= rem, rem < d),
                        z.And((xv * recip) / word == q, xv - ((xv * recip) / word) * d == rem)))

    # Form C: decoded (d, multiplier, shift, halve, average) must match an
    # independent replication of opt_constant_division -- wide plans for
    # the direct U64 sites (plain/average/halve), the signed-origin plan
    # (wide=false, hence never halve/average) for the bounded fallback.
    assert A64_FALLBACK_HIGH > A64_MASK64 // A64_FALLBACK_D and A64_FALLBACK_HIGH >= 2 * A64_FALLBACK_D
    expected_c = [(d,) + _a64_constant_plan(d, True) for d in (3, 7, 14)]
    expected_c.append((A64_FALLBACK_D,) + _a64_constant_plan(A64_FALLBACK_D, False))
    got_c = sorted(_a64_scan(_a64_parse_unsigned_rem_at, payload))
    if got_c != sorted(expected_c):
        raise AssertionError(f"A64 unsigned constant-remainder decode mismatch: got={got_c} want={sorted(expected_c)}")
    print(f"decoded {len(got_c)} A64 unsigned constant-remainder sites "
          "(bounded fallback d=100000007 plus direct U64 plain/average/halve)")

    # Integer model of the emitted sequence (UMULH = high half; average =
    # high + (x-high)/2 with high <= x, so no wrap; MSUB = x - q*d).
    x = z.Int("dividend")
    for d, mult, shift, halve, average in got_c:
        high = ((x / 2 if halve else x) * mult) / word
        adjusted = high + (x - high) / 2 if average else high
        qq = adjusted / (1 << shift)
        body = z.And(0 <= high, high <= x, adjusted <= x, qq == x / d,
                     0 <= x - qq * d, x - qq * d < d)
        if d == A64_FALLBACK_D:
            assert not halve and not average
            prove(f"A64 bounded fallback unsigned remainder d={d} (integer, 0<=x<={A64_FALLBACK_HIGH})",
                  z.Implies(z.And(0 <= x, x <= A64_FALLBACK_HIGH), body))
        else:
            variant = "halve" if halve else "average" if average else "plain"
            prove(f"A64 unsigned remainder d={d} {variant} (integer, 0<=x<2^64)",
                  z.Implies(z.And(0 <= x, x < word), body))
    _run_a64_payload(payload)


def prove_split_modulus():
    # An unsigned JB, then a signed JL, partition a signed word by a
    # strictly positive divisor. Subtract only on the nonnegative path;
    # an out-of-range remainder there still goes through IDIV.
    x, d = z.BitVecs("split_value split_divisor", BITS)
    small = z.ULT(x, d)
    negative = z.And(z.Not(small), x < d)
    prove("positive compound remainder: first comparison",
          z.Implies(d > 0, z.And(small == z.And(0 <= x, x < d), negative == (x < 0))))
    subtract = z.And(d > 0, z.Not(small), z.Not(negative))
    difference = z.SignExt(1, x) - z.SignExt(1, d)
    prove("positive compound remainder: exact subtraction and second comparison",
          z.Implies(subtract, z.And(difference >= 0, z.SignExt(1, x - d) == difference,
                                    z.ULT(x - d, d) == (difference < z.SignExt(1, d)))))
    # If the ordinary unsigned quotient of the difference is q with
    # remainder r, the original nonnegative dividend has quotient q+1.
    v, m, q, r = z.Ints("split_v split_m split_q split_r")
    prove("positive compound remainder: same signed residue after subtraction",
          z.Implies(z.And(signed(v), m > 0, q >= 0, 0 <= r, r < m, v-m == q*m+r),
                    z.And(v == (q+1)*m+r, signed(q+1), v >= m)))


def prove_parallel_chunks():
    # emit_partition computes width = floor(N/W) & ~7. Adjacent chunks
    # meet at k*width; the last one ends at N and includes any tail.
    n = z.Int("parallel_count")
    for workers in range(2, 17):
        width = (n / workers) / 8 * 8
        last = (workers - 1) * width
        valid = z.And(n >= 8192 * workers, n < 2**31)
        prove(f"{workers} parallel chunks cover the range with a single tail",
              z.Implies(valid, z.And(
                  width >= 8192, width % 8 == 0, last < n, last * 4 < 2**33,
                  n - last >= width, n - last < width + workers * 8,
                  z.Sum(*([width] * (workers - 1)), n - last) == n)))


def prove_product_search():
    # The same quotient test as prove_remainder_tests, applied to a
    # nonnegative product. Only commit four misses; replay hits and
    # out-of-range operands with the scalar loop (including overflow).
    i, k = z.Ints("product_index product_factor")
    valid = z.And(i >= 0, i < 2**31, k >= 0, k < 2**31)
    prove("product search: checked product and step in every lane",
          z.Implies(valid, z.And(signed(i + 4), signed(i * k), signed((i + 3) * k))))
    ix, factor, c, mul = z.BitVecs("index factor target multiplier", 64)
    guard = z.LShR(ix | factor, 31) == 0
    prove("product search: full-width guard",
          guard == z.And(z.ULT(ix, 2**31), z.ULT(factor, 2**31)))
    low = z.Extract(31, 0, ix)
    advanced = low + 4
    prove("product search: zero-extended increment and signed overflow branch",
          z.Implies(guard, z.And(z.ZeroExt(32, advanced) == ix + 4,
                                 (advanced >= 0) == z.ULT(ix + 4, 2**31))))
    # Distributivity in the wrapping machine word; no assumptions on
    # the multiplier or the low word of the product minus the target.
    t = (ix * factor - c) * mul
    for lane in range(1, 5):
        t += factor * mul
        expected = ((ix + lane) * factor - c) * mul
        prove(f"product search: advance {lane}", z.simplify(t == expected, som=True))


def prove_modular_products():
    a, b, c, d, bound = z.Ints("prod_a prod_b prod_c prod_d prod_limit")
    valid = z.And(2 <= d, d < 2**30, 0 <= a, a < d, 0 <= b, b < d, 0 <= c, c < d)
    prove("modular product: pairwise and fused merges", z.Implies(valid, z.And(
          0 <= a*b, a*b < 2**60, z.Implies(d <= 2**21, signed(a*b*c)))))
    i, end, q = z.Ints("prod_index prod_end prod_q")
    allowed = z.And(1 <= bound, bound < 2**21, (d-1)*bound**3 < LIMIT)
    prove("modular product: every triple and scalar step fits",
          z.Implies(z.And(valid, allowed, 0 <= i, i+2 <= bound),
                    z.And(signed(i*(i+1)), signed(i*(i+1)*(i+2)),
                          signed(a*i*(i+1)*(i+2)), signed(a*(i+2)))))
    # Reducing any group before multiplying by the other groups changes
    # the result by an exact multiple of d, regardless of the group order.
    prove("modular product: merge preserves congruence",
          z.simplify((a + q*d)*b*c == a*b*c + (q*b*c)*d, som=True))
    for groups in (2, 3):
        width = 3*groups
        prove(f"modular product: {groups} triples, inclusive and exclusive guards",
              z.Implies(z.And(1 <= bound, bound < 2**21, 0 <= i, i <= bound + 1,
                              0 <= end, end <= bound), z.And(
                  signed(i + width), (i + width - 1 <= end) == (i + width <= end + 1),
                  z.Implies(i + width - 1 <= end, i + width <= bound + 1))))


def prove_modular_pairs():
    # M(p,q) = [p q; q p+q]. M(1,1) advances the pair twice.
    # These are polynomial identities, so they hold modulo every d too.
    a, b, p, q, d = z.Ints("pair_a pair_b pair_p pair_q pair_d")

    def apply(p, q, a, b):
        return p * a + q * b, q * a + (p + q) * b

    for label, expected, actual in (
        ("pair", (a + b, b + (a + b)), apply(1, 1, a, b)),
        ("advance", apply(1, 1, *apply(p, q, a, b)), apply(p + q, p + 2 * q, a, b)),
        ("square", apply(p, q, *apply(p, q, a, b)), apply(p * p + q * q, (2 * p + q) * q, a, b)),
    ):
        prove(f"modular pair: {label}", z.simplify(z.And(
            expected[0] == actual[0], expected[1] == actual[1]), som=True))
    valid = z.And(2 <= d, d < 2**30, 0 <= a, a < d, 0 <= b, b < d)
    coeff = z.And(0 <= p, 0 <= q, p + q < 2**31)
    lo, hi = apply(p, q, a, b)
    prove("modular pair: immediates after reduction and checked add",
          z.Implies(valid, z.And(a + b < 2**31, a + b < 2 * d)))
    prove("modular pair: products and sums before reduction",
          z.Implies(z.And(valid, coeff), z.And(0 <= lo, lo < 2**62, 0 <= hi, hi < 2**62)))
    prove("modular pair: squaring cannot overflow",
          z.Implies(coeff, z.And(p * p + q * q < 2**63, (2 * p + q) * q < 2**63)))
    first, end = z.BitVecs("pair_first pair_end", 64)
    steps = end - first
    prove("modular pair: entered range has exact unsigned count",
          z.Implies(first < end, z.ZeroExt(1, steps) == z.SignExt(1, end) - z.SignExt(1, first)))
    pairs = z.LShR(steps, 1)
    odd = steps & 1
    prove("modular pair: half-entry countdown cannot wrap",
          z.And(2 * pairs + odd == steps, z.UGE(pairs + odd, pairs),
                z.Implies(odd == 1, pairs + 1 != 0)))


def prove_stride_residues():
    # The last writer of j-lag belongs to the same chain. Each destination
    # has exactly one residue class and a unique positive step in it.
    j, bound = z.Ints("stride_j stride_bound")
    for distance in (*range(1, 6), 7, 9):
        r, step = j % distance, j / distance
        prove(f"stride {distance}: seed, predecessor and next index",
              z.Implies(z.And(distance <= j, j < bound, bound < 2**32),
                        z.And(0 <= r, r < distance, r + distance <= j, step >= 1,
                              r + step * distance == j, (j - distance) % distance == r,
                              r + (step - 1) * distance == j - distance, signed(j + distance))))
    # test_checked_math checks both two-element loads/stores, the runtime
    # lag guards, and the four-element step in the emitted SSE2 loop.
    lag, end, offset, size = z.Ints("lag end offset size")
    vector = z.Or(lag >= 10, z.And(lag >= 6, lag % 2 == 0))
    chains = z.Or(*(lag == d for d in (*range(1, 6), 7, 9)))
    prove("stride dispatch: independent block or proven chain", z.And(
        z.Implies(vector, lag >= 4), chains == z.And(lag > 0, z.Not(vector))))
    for inclusive in (0, 1):
        bound = end + inclusive
        starts = (end - lag) - (3 - inclusive)
        guarded = z.And(4 <= lag, lag <= end, bound <= size, size < 1 << 32,
                        offset >= 0, offset % 4 == 0, offset < starts)
        prove(f"stride {inclusive}: full block and independent delayed reads",
              z.Implies(guarded, z.And(offset + 3 < lag + offset, lag + offset + 3 < bound,
                                       bound <= size, offset + 4 < 1 << 32)))
        prove(f"stride {inclusive}: tail length at first failed backedge",
              z.Implies(z.And(guarded, offset + 4 >= starts),
                        z.And(lag + offset + 4 <= bound, bound < lag + offset + 8)))
    a, b, d = z.BitVecs("stride_a stride_b stride_d", 64)
    total = a + b
    valid = z.And(a >= 0, b >= 0, 2 <= d, d < 1 << 30, total >= 0, total < 2 * d)
    # A valid sum below 2*d needs at most one subtraction. Each lane
    # operates on the low 32 bits of the input, then zero-extends.
    low = z.Extract(31, 0, a) + z.Extract(31, 0, b)
    divisor = z.Extract(31, 0, d)
    expected = z.If(total < d, total, total - d)
    result = low - z.If(divisor > low, z.BitVecVal(0, 32), divisor)
    high = z.Extract(63, 32, a) + z.Extract(63, 32, b)
    prove("stride high halves stay zero", z.Implies(valid, z.And(
        high == 0, divisor > high, high & (divisor - 1) == 0)))
    carry = z.If(z.ULT(low, divisor), low, low - divisor)
    prove("stride carried subtraction", z.Implies(valid, z.ZeroExt(32, carry) == expected))
    prove("stride signed compare and subtract", z.Implies(valid, z.ZeroExt(32, result) == expected))
    prove("stride power-of-two mask", z.Implies(z.And(valid, d & (d - 1) == 0),
          z.ZeroExt(32, low & (divisor - 1)) == expected))


def prove_decimal_packing():
    """Each step splits base-10000, base-100 or base-10 components."""
    cg_text = SOURCE.with_name("codegen.swt").read_text()
    native = cg_text.split("fn emit_decimal_wide(", 1)[1].split("\n}", 1)[0]
    tiny_line = cg_text.split("fn emit_stack_write_int_line(", 1)[1].split("\n}", 1)[0]
    scalar = SOURCE.with_name("stdlib_src.swt").read_text().split("fn fmt_decimal_wide(", 1)[1].split("\n}", 1)[0]
    for token in ("100000000i32", "109951163i32", "5243i32", "103i32", "6553599i32",
                  "2559i32", "0x0000007f0000007fu64", "0x000f000f000f000fu64",
                  "x64_bts64_ri(inout a, inout x, RDX, 60u8)", "0x3030303030303030u64"):
        if token not in native:
            raise AssertionError(f"review packed decimal model: missing {token}")
    for token in ("100i32", "103i32", "2559i32", "0x0a3030i32", "0x0a30i32",
                  "10i32", "x64_count_carry(inout a, inout cg.x, RAX, false, false)"):
        if token not in tiny_line:
            raise AssertionError(f"review inline tiny-line decimal model: missing {token}")
    for token in ("100000000u64", "109951163u64", "5243u64", "205u64"):
        if token not in scalar:
            raise AssertionError(f"review portable decimal model: missing {token}")
    n = z.Int("decimal_component")
    for d, m, shift, width in ((10000, 109951163, 40, 64), (100, 5243, 19, 32),
                               (10, 103, 10, 16), (10, 205, 11, 16)):
        valid = z.And(0 <= n, n < d * d)
        q = n * m / (1 << shift)
        r = n - d * q
        # Each product stays in its own lane. After the shift no bit of
        # the following lane reaches the masked quotient.
        prove(f"decimal: exact /{d} by {m} with no cross-lane carries",
              z.Implies(valid, z.And(n * m < 1 << width, q == n / d, 0 <= r, r < d,
                                    0 <= q, q < d, q < 1 << (width - shift))))
        half = 1 << (width // 2)
        packed = n * half - q * (d * half - 1)
        prove(f"decimal: pack /{d} by {m} without borrowing",
              z.Implies(valid, z.And(0 <= packed, packed < 1 << width, n * half < 1 << width,
                                    packed % half == n / d, packed / half == n % d)))
    # Inline 0..99 line store: CMOVB and SBB share the unsigned `n < 10` carry.
    q = n * 103 / 1024
    pair_lf = 0x0a3030 + 256 * n - q * 2559
    one_lf = 0x0a30 + n
    carry = n < 10
    tiny = z.If(carry, one_lf, pair_lf)
    prove("decimal: tiny ASCII line bytes and length agree",
          z.Implies(z.And(0 <= n, n < 100),
                    z.And(0 <= pair_lf, pair_lf < (1 << 24),
                          3 - z.If(carry, 1, 0) == z.If(n < 10, 2, 3),
                          tiny % 256 == 48 + z.If(n < 10, n, n / 10),
                          (tiny / 256) % 256 == z.If(n < 10, 10, 48 + n % 10),
                          tiny / 65536 == z.If(n < 10, 0, 10))))
    digits = z.BitVec("decimal_bytes", 64)
    marker = digits | (1 << 60)
    ascii_zero = 0x3030303030303030
    prove("decimal: BSF marker is absorbed by ASCII conversion",
          marker | ascii_zero == digits | ascii_zero)
    index = z.BitVecVal(0, 64)
    for bit in reversed(range(64)):
        index = z.If(z.Extract(bit, bit, marker) == 1, z.BitVecVal(bit, 64), index)
    leading = z.IntVal(7)
    for pos in reversed(range(7)):
        leading = z.If(z.Extract(8 * pos + 7, 8 * pos, digits) != 0, pos, leading)
    prove("decimal: BSF skips exactly the leading zero bytes and retains units",
          z.And(marker != 0, index & 56 == z.Int2BV(8 * leading, 64)))
    digit = z.BitVec("decimal_digit", 8)
    prove("decimal: ASCII digits", z.Implies(z.ULE(digit, 9), digit | 48 == digit + 48))
    sign, lf, room = z.Ints("decimal_sign decimal_lf decimal_room")
    end = sign + 8 - leading
    prove("decimal: sign, wide store, and optional LF fit the reservation",
          z.Implies(z.And(0 <= lf, lf <= 1, 0 <= sign, sign <= 1, room >= 21),
                    z.And(end > sign, sign + 8 <= room, end + lf <= room, end + lf <= 10)))


def prove_ordered_bytes():
    i, j, n, di, dj = z.Ints("cursor_left cursor_right view_length step_left step_right")
    # Per cursor, each path performs at most one unit step after its last
    # byte read. Either step can also be skipped by control flow.
    valid = z.And(0 <= n, n < LIMIT, signed(i), signed(j),
                  0 <= di, di <= 1, 0 <= dj, dj <= 1)
    for direction in ("inward", "outward"):
        if direction == "inward":
            invariant, guard = z.And(0 <= i, j < n), i <= j
            left, right = i + di, j - dj
            next_invariant = z.And(left >= 0, right < n)
        else:
            invariant, guard = i <= j, z.And(i >= 0, j < n)
            left, right = i - di, j + dj
            next_invariant = left <= right
        entered = z.And(valid, invariant, guard)
        prove(f"{direction} guarded cursor loads",
              z.Implies(entered, z.And(0 <= i, i < n, 0 <= j, j < n)))
        prove(f"{direction} checked cursor steps",
              z.Implies(entered, z.And(signed(left), signed(right), next_invariant)))
    # Quotients round toward zero. Each numerator lies in its quotient's
    # signed remainder interval, including negative and zero numerators.
    a, b, d, lo, hi = z.Ints("numerator_a numerator_b divisor left_quot right_quot")
    def truncates(x, q):
        r = x - q * d
        return z.If(x >= 0, z.And(q >= 0, 0 <= r, r < d),
                    z.And(q <= 0, -d < r, r <= 0))
    prove("ordered origins after truncating division",
          z.Implies(z.And(a <= b, d > 0, truncates(a, lo), truncates(b, hi)), lo <= hi))


def prove_byte_scans():
    n, seed, hits = z.BitVecs("scan_n scan_seed scan_hits", 64)
    prove("prefix count: unsigned length and seeds",
          (z.LShR(n | seed | hits, 32) == 0) ==
          z.And(z.ULT(n, 2**32), z.ULT(seed, 2**32), z.ULT(hits, 2**32)))
    prove("prefix count: carry after comparing against one", z.ULT(seed, 1) == (seed == 0))
    length, start, after, k = z.Ints("scan_length scan_start scan_after scan_k")
    entered = z.And(0 <= start, 0 <= after, start < length - after, length < 2**32)
    groups = (length - after - start) / 4
    prove("prefix count: four byte loads and exact tail",
          z.Implies(z.And(entered, 0 <= k, k < groups),
                    z.And(start + 4*k + 3 < length - after, start + 4*groups <= length - after,
                          length - after - (start + 4*groups) < 4)))
    total, count, byte, bias = z.Ints("scan_total scan_count scan_byte scan_bias")
    # Induct over the number of visited positions, including a negative
    # running sum after the unsigned guard on the initial state.
    def bounded(t, c, i):
        return z.And(-i*2**25 <= t, t < 2**32 + i*2**25, 0 <= c, c < 2**32 + i)

    term = byte + bias
    step = z.And(0 <= k, k < 2**32, 0 <= byte, byte <= 255, -2**24 < bias, bias < 2**24,
                 bounded(total, count, k))
    prove("prefix count: all intermediate signed additions",
          z.Implies(step, z.And(signed(term), signed(total + term), signed(count + 1),
                                bounded(total + term, count, k + 1),
                                bounded(total + term, count + 1, k + 1))))

    # A deferred reduction changes the accumulator by an exact multiple
    # of d. The compiler grows the bound from d-1 through at most 8 bytes.
    a, b, d, m, peak, q = z.Ints("fold_a fold_b fold_d fold_m fold_peak fold_q")
    prove("byte fold: preserve congruence for the next byte", z.simplify(
          (a + q*d)*m + b == a*m + b + (q*m)*d, som=True))
    word = 2**64
    limit = z.And(2 <= d, d < 2**30, 0 < m, m < 2**30, 0 <= b, b <= 255, 0 <= a, a <= peak,
                  (peak*m + 255)*d < word)
    prove("byte fold: checked product, sum and next bound",
          z.Implies(limit, z.And(signed(a*m), signed(a*m + b), a*m + b <= peak*m + 255,
                                 signed(peak*m + 255))))
    # For M = ceil(2^64/d), 0 <= M*d-2^64 < d. The residual product
    # lies in [0,d*2^64), so floor(x*M/2^64) is the exact quotient q.
    x, r, magic, error = z.Ints("fold_x fold_r fold_magic fold_error")
    prove("byte fold: reciprocal residual identity", z.simplify(
          (x*magic - q*word)*d == (x - q*d)*word + x*(magic*d - word), som=True))
    prove("byte fold: reciprocal is exact in the admitted range",
          z.Implies(z.And(d >= 2, 0 <= x, x*d < word, 0 <= error, error < d, 0 <= r, r < d),
                    z.And(0 <= r*word + x*error, r*word + x*error < d*word)))
    for batch in (2, 4, 8):
        # i is the index immediately after a byte; the boundary test
        # is applied only if the exclusive end has not yet been reached.
        prove(f"byte fold: {batch}-byte batch boundary",
              (n & (batch - 1) == 0) == (z.URem(n, batch) == 0))


def prove_byte_prefixes():
    # The entry branch is signed. The clamp must be unsigned because
    # idx + batch can pass Int.max. Once clamped, all increments fit Int.
    batch = 65536
    idx, end = z.BitVecs("prefix_idx prefix_end", 64)
    limit = z.If(z.UGT(end, idx + batch), idx + batch, end)
    span = limit - idx
    prove("coupled sums: nonempty unsigned clamp and SHR group test",
          z.Implies(z.And(0 <= idx, idx < end),
                    z.And(idx < limit, limit <= end, z.ULE(span, batch),
                          z.Or(limit == end, span == batch),
                          (z.LShR(span, 3) == 0) == z.ULT(span, 8))))
    n, k = z.Ints("prefix_n prefix_k")
    groups = n / 8
    prove("coupled sums: full loads and scalar tail stay in the chunk",
          z.Implies(z.And(0 < n, n <= batch),
                    z.And(0 <= groups, groups <= batch//8, 0 <= n - 8*groups, n - 8*groups < 8,
                          z.Implies(z.And(0 <= k, k < groups), z.And(0 <= 8*k, 8*k + 7 < n)),
                          z.Implies(groups == 0, n > 0))))

    p, q, b, d, u, v, r, s = z.Ints("prefix_p prefix_q prefix_b prefix_d prefix_u prefix_v prefix_r prefix_s")
    # p and q are the source accumulators; u*d and v*d are the excess of
    # the deferred ones. The second update consumes the NEW first value.
    a = (p+b) - r*d
    c = (q+a) - s*d
    raw_p = (p + u*d) + b
    raw_q = (q + v*d) + raw_p
    prove("coupled sums: ordered reduction preserves both congruences",
          z.simplify(z.And(raw_p == a + (u+r)*d, raw_q == c + (v+u+r+s)*d), som=True))
    seed = 2**21
    high = seed - 1 + batch*255
    top = seed - 1 + batch*high
    # Each scalar source update is bounded too, since both operands are
    # nonnegative and reducing them cannot make either operand larger.
    prove("coupled sums: checked intermediate bounds and chunk induction",
          z.Implies(z.And(0 <= k, k < batch, 0 <= b, b <= 255,
                          0 <= p, p < seed + k*255, 0 <= q, q < seed + k*high),
                    z.And(0 <= p+b, p+b < seed + (k+1)*255, p+b <= high, signed(p+b),
                          0 <= q+p+b, q+p+b < seed + (k+1)*high, q+p+b <= top, signed(q+p+b))))
    prove("coupled sums: reciprocal domain for both sums and next seeds",
          z.Implies(z.And(2 <= d, d < 2**20, 0 <= u, u <= top, 0 <= v, v < d),
                    z.And(u*d < 2**64, signed(u), v < seed)))
    # The exact-quotient lemma in prove_byte_scans applies to each sum.
    # Reconstruct M from floor((2^64 - 1) / d) and its remainder.
    prove("coupled sums: multiplier rounds up including powers of two",
          z.Implies(z.And(2 <= d, d < 2**20, 0 <= r, r < d, u*d + r == 2**64-1),
                    z.And((u+1)*d >= 2**64, (u+1)*d < 2**64 + d)))

    data = z.IntVector("prefix_byte", 8)
    valid = z.And(*(z.And(0 <= x, x <= 255) for x in data))
    weights = (8, 7, 6, 5, 4, 3, 2, 1)
    pairs = [data[i]*weights[i] + data[i+1]*weights[i+1] for i in range(0, 8, 2)]
    updated = [p + sum(data[:i+1]) for i in range(8)]
    prove("coupled sums: PSADBW and ordered PMADDWD group identity",
          z.And(updated[-1] == p + sum(data), sum(updated) == 8*p + sum(pairs)))
    prove("coupled sums: byte unpack and pairwise multiply-add bounds",
          z.Implies(valid, z.And(0 <= sum(data), sum(data) <= 8*255,
                                 *(z.And(0 <= x, x <= 15*255) for x in pairs))))
    lanes = z.IntVector("prefix_lane", 4)
    partial = z.And(*(z.And(0 <= x, x <= k*15*255) for x in lanes))
    prove("coupled sums: packed lane and old-prefix induction",
          z.Implies(z.And(valid, partial, 0 <= k, k < batch//8,
                          0 <= p, p < seed + 8*k*255, 0 <= q, q <= k*high),
                    z.And(p+sum(data) < seed + 8*(k+1)*255,
                          q+p <= (k+1)*high, (q+p)*8 <= batch*high,
                          *(x+y <= (k+1)*15*255 for x, y in zip(lanes, pairs)))))
    half = [x + lanes[i ^ 2] for i, x in enumerate(lanes)]
    full = [x + half[i ^ 1] for i, x in enumerate(half)]
    prove("coupled sums: exact PSHUFD 0x4e/0xb1 horizontal reduction",
          z.Implies(z.And(partial, 0 <= k, k <= batch//8),
                    z.And(*(x < 2**31 for x in half),
                          *(z.And(0 <= x, x < 2**31, x == sum(lanes)) for x in full))))


def prove_byte_products():
    # SUB; JLE compares signed endpoints before SHR discards the overflow
    # flag. In particular, a negative end minus a positive start can wrap.
    end, idx, seed = z.BitVecs("product_end product_index product_seed", 64)
    span = end - idx
    overflow = (end ^ idx) & (end ^ span) < 0
    skip = z.Or(span == 0, (span < 0) != overflow)
    prove("byte product: signed span entry", skip == (end <= idx))
    prove("byte product: positive spans fit before logical shift",
          z.Implies(z.And(idx >= 0, z.Not(skip)), span > 0))
    for width, shift in ((8, 3), (16, 4)):
        groups = z.LShR(span, shift)
        cap = z.If(z.UGT(groups, 512), z.BitVecVal(512, 32), z.Extract(31, 0, groups))
        prove(f"byte product: {width}-byte group count after 32-bit CMOVA",
              z.And(z.ZeroExt(32, cap) == z.If(z.UGT(groups, 512), 512, groups),
                    (groups == 0) == z.ULT(span, width)))
        i, j, hi, length, lead, trail, off = z.Ints("prod_i prod_j prod_hi prod_len prod_lead prod_trail prod_off")
        count = (hi - i) / width
        batch = z.If(count > 512, 512, count)
        valid = z.And(0 <= lead, lead <= i, 0 <= trail, i < hi, hi <= length - trail,
                      length < LIMIT, 0 <= j, j < batch)
        origin = i + width*j
        guard = z.And(-lead <= off, off <= trail) if width == 8 else off == 0
        prove(f"byte product: {width}-byte indexed load and induction update",
              z.Implies(z.And(valid, guard),
                        z.And(origin + off >= 0, origin + off + width <= length, origin + width <= hi,
                              signed(origin + off + width - 1), signed(origin + width))))
        new = i + width*batch
        prove(f"byte product: {width}-byte block progress and exact scalar tail",
              z.Implies(z.And(i >= 0, hi - i >= width, hi < LIMIT),
                        z.And(i < new, new <= hi, z.Or(batch == 512, hi - new < width))))

    # Every accepted source subtree has depth <= 8 and leaves <= 32767.
    # A level either combines two children or doubles just one of them.
    x, y, bound = z.Ints("prod_x prod_y prod_bound")
    prove("byte product: checked source expression intermediates",
          z.Implies(z.And(0 <= bound, bound <= 32767 * 128, z.Abs(x) <= bound, z.Abs(y) <= bound),
                    z.And(*(z.And(z.Abs(v) <= 2*bound, signed(v)) for v in (x+y, x-y, x*2)))))
    lo, hi = z.BitVecs("prod_low_byte prod_high_byte", 8)
    pair = z.Concat(hi, lo)
    prove("byte product: unsigned expansion and low/high extraction",
          z.And(pair & 255 == z.ZeroExt(8, lo), z.LShR(pair, 8) == z.ZeroExt(8, hi)))
    a, b, c, bias, other = z.Ints("prod_a prod_b prod_c prod_bias prod_other")
    byte = z.And(0 <= a, a <= 255, 0 <= b, b <= 255, 0 <= c, c <= 255)
    w = z.IntVector("prod_weight", 3)
    weights = z.And(*(z.Abs(k) <= 2 for k in w))
    lower = bias + sum(z.If(k < 0, k*255, 0) for k in w)
    upper = bias + sum(z.If(k > 0, k*255, 0) for k in w)
    sums = (a*w[0], a*w[0]+b*w[1], a*w[0]+b*w[1]+c*w[2])
    prove("byte product: word arithmetic and endpoint certificate",
          z.Implies(z.And(byte, weights, -512 <= lower, upper <= 512),
                    z.And(*(z.Abs(s) <= 1530 for s in sums), z.Abs(sums[-1]+bias) <= 512)))
    prove("byte product: reversing a pair also reverses its biases", z.simplify(
          z.And((b-a+bias)**2 == (a-b-bias)**2, (b+bias)*(a+other) == (a+other)*(b+bias)), som=True))
    term = 512**2
    prove("byte product: signed word multiplication",
          z.Implies(z.And(z.Abs(x) <= 512, z.Abs(y) <= 512), z.Abs(x*y) <= term))
    k, total, part = z.Ints("prod_k prod_total prod_part")
    prove("byte product: PMADDWD and PADDD lane induction",
          z.Implies(z.And(0 <= k, k < 512, z.Abs(total) <= 2*k*term, z.Abs(x) <= term, z.Abs(y) <= term),
                    z.And(z.Abs(x+y) <= 2*term, z.Abs(total+x+y) <= 2*(k+1)*term,
                          z.Abs(total+x+y) <= 2**28)))
    lanes = z.IntVector("prod_lane", 4)
    # PSHUFD 0x4e exchanges halves; 0xb1 exchanges adjacent dwords.
    half = [v + lanes[i ^ 2] for i, v in enumerate(lanes)]
    full = [v + half[i ^ 1] for i, v in enumerate(half)]
    prove("byte product: exact 32-bit horizontal sums",
          z.Implies(z.And(*(z.Abs(v) <= 2**28 for v in lanes)),
                    z.And(*(z.Abs(v) <= 2**29 for v in half),
                          *(z.And(v == sum(lanes), z.Abs(v) <= 2**30) for v in full))))
    prove("byte product: seed doubling overflow guard",
          ((seed + seed < 0) == (seed < 0)) == z.And(seed >= -(2**62), seed < 2**62))
    prove("byte product: every checked accumulator prefix including mixed signs",
          z.Implies(z.And(-(2**62) <= x, x < 2**62, 0 <= k, k < 4096,
                          z.Abs(part) <= k*term, z.Abs(y) <= term),
                    z.And(z.Abs(part+y) <= (k+1)*term, signed(x+part+y))))


def prove_masked_edges():
    # NEG edx; AND edx, 15 selects a 16-byte window in 16 ones and
    # 16 zeros. The first MOVDQU precedes the pointer adjustment.
    n, j, lane, length, end = z.Ints("scan_length block lane receiver_length scan_end")
    valid = z.And(0 < n, n <= length, 16 <= length, length < 2**63)
    overlap = (-n) % 16
    head = 16 - overlap
    prove("masked head: first load, weights, and active prefix",
          z.Implies(z.And(valid, 0 <= lane, lane < 16),
                    z.And(lane < length, 0 <= overlap + lane, overlap + lane < 31,
                          (overlap + lane < 16) == (lane < head))))
    # JA after SUB 16 enters block j >= 1 exactly when 16*j < n.
    start = 16 * j - overlap
    full = z.And(valid, j >= 1, 16 * j < n)
    prove("masked head: first full block starts after the prefix",
          z.Implies(z.And(full, j == 1), start == head))
    prove("masked head: every full block fits and directly follows its predecessor",
          z.Implies(full, z.And(start >= 1, start + 16 <= n,
                                start == 16 * (j - 1) - overlap + 16)))
    prove("masked head: last block ends at the exclusive bound",
          z.Implies(z.And(valid, j >= 0, 16 * j < n, n <= 16 * (j + 1)), start + 16 == n))
    size = z.BitVec("scan_size", 64)
    prove("masked head: truncating negation retains low bits",
          z.ZeroExt(32, -z.Extract(31, 0, size) & 15) == (-size & 15))
    # The suffix loads the last 16 bytes before end and complements the
    # weights. Full blocks begin at the original start of the interval.
    tail = (n - 1) % 16 + 1
    pos = end - 16 + lane
    valid_tail = z.And(valid, n <= end, 16 <= end, end <= length)
    prove("masked tail: in-bounds data and weight loads, exact active suffix",
          z.Implies(z.And(valid_tail, 0 <= lane, lane < 16),
                    z.And(0 <= pos, pos < length, 0 <= tail + lane, tail + lane < 32,
                          (tail + lane >= 16) == (pos >= end - tail))))
    prove("masked tail: remaining full blocks end immediately before the suffix",
          z.Implies(z.And(valid_tail, 0 <= j, 16*j < n, n <= 16*(j+1)),
                    z.And(end - n >= 0, end - n + 16*j == end - tail)))
    # An equality search cannot miss a vector containing the pivot. On a
    # miss, clamping to the last full vector strictly advances the index.
    idx, pivot = z.Ints("self_index self_pivot")
    new = z.If(idx + 16 > length - 16, length - 16, idx + 16)
    miss = z.And(0 <= idx, idx + 16 <= pivot, pivot < length, length < 2**63)
    prove("self-match: next vector progresses, covers all untested lanes and fits",
          z.Implies(miss, z.And(idx < new, new <= idx + 16, new + 16 <= length,
                                 z.Implies(new == length - 16, pivot < new + 16))))


def prove_packed_tables():
    value, index, length = z.BitVecs("cell_value cell_index cell_length", 64)
    prove("two-byte cells: unsigned store and load preserve the Int", z.Implies(
        z.And(value >= 0, value <= 65535), z.ZeroExt(48, z.Extract(15, 0, value)) == value))
    valid = z.And(16 <= length, length <= 65536)
    prove("two-byte cells: unsigned bounds reject every negative and oversized index", z.Implies(
        valid, z.ULT(index, length) == z.And(0 <= index, index < length)))
    prove("two-byte cells: checked and displaced predecessor addresses agree", z.Implies(
        z.And(valid, 1 <= index, index <= length),
        z.And(z.ULT(index - 1, length), (index - 1) * 2 == index * 2 - 2,
              z.ULT(index * 2 - 1, length * 2))))
    size = (length * 2 + 7) & ~7
    prove("two-byte cells: STOSQ count covers exactly the rounded slot", z.Implies(
        valid, z.And(2*length <= size, size < 2*length + 8, size <= 131072,
                     z.LShR(size, 3)*8 == size)))

    n, i, j, cap = z.Ints("row_bytes row_outer row_column row_capacity")
    h, w = n / 2, n - n / 2
    # A completed identity fill has stored 0..w, even when n == 0.
    prove("two-byte cells: nonempty fill and covered prefix", z.Implies(
        z.And(0 <= n, n < LIMIT, 16 <= cap, cap <= 65536),
        z.And(0 <= h, h <= w, w + 1 < LIMIT, (w >= cap) == (w + 1 > cap),
              z.Implies(z.And(w < cap, 1 <= j, j <= w),
                        z.And(0 <= j - 1, j - 1 < w, j < cap)))))
    entered = z.And(0 <= n, n < LIMIT, 1 <= i, i <= h, 1 <= j, j <= w,
                    w < cap, cap <= 65536)
    prove("minimum row: full block stays in both partitions and in the table", z.Implies(
        z.And(entered, j <= w - 7),
        z.And(0 <= i - 1, i - 1 < h, h <= h + j - 1, h + j + 7 <= n,
              2*j + 15 < cap*2, j + 8 <= w + 1, j + 8 < LIMIT)))
    prove("minimum row: exact block count and scalar remainder", z.Implies(
        entered, z.And(1 + (w / 8)*8 <= w + 1, 1 + (w / 8)*8 > w - 7,
                       0 <= w - (w / 8)*8, w - (w / 8)*8 < 8)))

    def smaller(a, b):
        return z.If(a < b, a, b)

    # PCMPEQW adds -1 for equality. With k=0..7, shift the base by
    # -(16384+k) and the cost of traversing one cell becomes zero.
    diagonal, old, left, k = z.Ints("row_diag row_old row_left row_k")
    equal = z.Bool("row_equal")
    bounded = z.And(0 <= diagonal, diagonal < 16384, 0 <= old, old < 16384,
                    0 <= left, left < 16384, 0 <= k, k < 8)
    cost = diagonal - z.If(equal, 1, 0)
    biased = smaller(cost, old) - 16384 - k
    cell = smaller(left + 1, smaller(old + 1, diagonal + z.If(equal, 0, 1)))
    prove("minimum row: signed-word bias and zero-fill identity", z.Implies(
        bounded, z.And(-1 <= cost, cost <= 16383, -32768 <= biased, biased < 0,
                       smaller(biased, 0) == biased, 0 <= cell, cell <= 16384,
                       smaller(biased, left - 16384 - k) + 16385 + k == cell)))

    # Model all three PSLLDQ / PMINSW stages, using independent cells.
    # Each lane must agree with the scalar recurrence including left carry.
    cells = [z.Int(f"row_old_{i}") for i in range(8)]
    same = [z.Bool(f"row_match_{i}") for i in range(8)]
    diag = [diagonal, *cells[:-1]]
    window = [smaller(x, d - z.If(eq, 1, 0)) - 16384 - i
              for i, (x, d, eq) in enumerate(zip(cells, diag, same))]
    for step in (1, 2, 4):
        window = [smaller(x, window[i-step] if i >= step else 0) for i, x in enumerate(window)]
    prefix = [smaller(x, left - 16384) for x in window]
    actual = [x + 16385 + i for i, x in enumerate(prefix)]
    ranges = z.And(*(z.And(0 <= x, x <= 16383) for x in [left, diagonal, *cells]))
    previous = left
    for i, (x, d, eq) in enumerate(zip(cells, diag, same)):
        previous = smaller(previous + 1, smaller(x + 1, d + z.If(eq, 0, 1)))
        prove(f"minimum row: scalar equivalence at lane {i}", z.Implies(
            ranges, z.And(actual[i] == previous, -32768 <= prefix[i], prefix[i] < 0,
                          0 <= actual[i], actual[i] <= 16384)))
    prove("minimum row: last word advances biased carry exactly", z.Implies(
        ranges, z.And(prefix[7] + 8 == actual[7] - 16384,
                      -16384 <= prefix[7] + 8, prefix[7] + 8 <= 0)))
    block = z.BitVec("row_block", 128)
    initial = z.BitVec("row_initial_diagonal", 32)
    moved = (block << 16) | z.ZeroExt(96, initial)
    prove("minimum row: MOVD seed, predecessor shift and next diagonal", z.Implies(
        z.ULE(initial, 16383),
        z.And(z.Extract(15, 0, moved) == z.Extract(15, 0, initial),
              z.Extract(127, 16, moved) == z.Extract(111, 0, block),
              z.Extract(31, 0, z.LShR(block, 112)) == z.ZeroExt(16, z.Extract(127, 112, block)))))


def prove_masked_max():
    index, end, table, length = z.Ints("index end table length")
    valid = z.And(0 <= index, index < end, end <= table, table <= 65536, end <= length)
    prove("masked maximum: every byte and every table entry is in range",
          z.Implies(z.And(valid, index < end - 7),
                    z.And(index + 7 < length, (index + 7) * 8 + 7 < table * 8,
                          index + 8 <= end, index + 8 < LIMIT)))
    # After at least one full vector, the last step can land exactly on end.
    after = z.And(0 <= index, end - 7 <= index, index <= end, end <= table,
                  table <= 65536, end <= length)
    half = index <= (end - 7) + 3
    prove("masked maximum: half block's two table loads and four-byte read fit",
          z.Implies(z.And(after, half), z.And(index + 3 < length,
                    (index + 3) * 8 + 7 < table * 8, index + 4 <= end, index + 4 < LIMIT)))
    tail = end - z.If(half, index + 4, index)
    prove("masked maximum: scalar remainder after the half block",
          z.Implies(after, z.And(0 <= tail, tail < 4)))
    seed, value = z.BitVecs("seed value", 64)
    x, pivot = z.BitVecs("x pivot", 8)
    previous = z.BitVec("previous", 16)
    valid = z.And(value >= 0, value <= 32766, previous >= 0)
    # PACKSSDW twice: a nonnegative bounded qword has a zero high
    # dword and a low dword whose signed word conversion is exact.
    low = z.Extract(15, 0, value)
    prove("masked maximum: both signed packs are exact", z.Implies(valid, z.And(
        z.Extract(63, 32, value) == 0, z.SignExt(48, low) == value, low + 1 > 0)))
    for less, increment in itertools.product((False, True), repeat=2):
        a, b = (pivot, x) if less else (x, pivot)
        mask = z.If(z.ZeroExt(8, a) > z.ZeroExt(8, b), z.BitVecVal(-1, 16), z.BitVecVal(0, 16))
        candidate = (low & mask) - mask
        merged = z.If(candidate > previous, candidate, previous)

        def decode(encoded):
            choice = z.ZeroExt(48, encoded) - int(not increment)
            return z.If(z.And(encoded != 0, choice > seed), choice, seed)

        current = decode(previous)
        expected = z.If(z.And(z.UGT(a, b), value >= current), value + int(increment), current)
        prove(f"masked maximum: comparison {less}, increment {increment}",
              z.Implies(valid, z.And(candidate >= 0, decode(merged) == expected)))
    words = [z.BitVec(f"lane_{i}", 16) for i in range(8)]
    packed = z.BitVec("half_block_before_shift", 128)
    shifted = packed << 64
    prove("masked maximum: PSLLDQ discards all four padding results",
          z.And(z.Extract(127, 64, shifted) == z.Extract(63, 0, packed),
                z.Extract(63, 0, shifted) == 0))
    row = words
    for step in (4, 2, 1):
        # PSHUFD 0x4e and 0xb1 exchange halves and adjacent dwords;
        # PSHUFLW 0xb1 exchanges adjacent words in the low half only.
        row = [row[i] if step == 1 and i >= 4 else
               z.If(row[i] > row[i ^ step], row[i], row[i ^ step]) for i in range(8)]
    prove("masked maximum: low lane is the maximum of all eight",
          z.And(*(row[0] >= x for x in words), z.Or(*(row[0] == x for x in words))))


def prove_carry_lanes(compiler):
    # Both lanes start at the original carry. At an arbitrary iteration,
    # the sequential carry equals their mathematical min/max. Prove the
    # invariant and the trap decision for either parity. Check the actual
    # emitted CMOV condition: signed and unsigned order differ above 2^63.
    with tempfile.TemporaryDirectory(prefix="sweat-proof-lanes-") as td:
        src, exe = Path(td) / "lanes.swt", Path(td) / "lanes"
        src.write_text(lanes.generate()[0])
        lanes.build(compiler, src, exe, "--release", "--strip", "--target", "x86_64-linux")
        conditions = lanes.merge_conditions(exe)
        lanes.check_masks(exe, True)
    left, right, value = z.BitVecs("left right value", BITS)
    predicate = z.Bool("predicate")
    for name, ty, maximum, adjusted in lanes.shapes():
        signed_word = ty == "Int"
        extreme = (LIMIT - 1 if maximum else -LIMIT) if signed_word else (2 * LIMIT - 1 if maximum else 0)
        compare = (lambda x, y: x >= y) if maximum else (lambda x, y: x <= y)
        if not signed_word:
            compare = z.UGE if maximum else z.ULE

        def step(carry):
            take = z.And(predicate, compare(value, carry))
            trap = z.And(take, adjusted, value == extreme)
            delta = (1 if maximum else -1) if adjusted else 0
            return trap, z.If(take, value + delta, carry)

        before = z.If(compare(left, right), left, right)
        bad, expected = step(before)
        for parity, current in enumerate((left, right)):
            trapped, new = step(current)
            x, y = (left, new) if parity else (new, right)
            choose_y = {"a": z.UGT(x, y), "b": z.ULT(x, y), "g": x > y, "l": x < y}[conditions[name]]
            prove(f"{name} lane {parity}: same trap and merged value", z.And(
                trapped == bad, z.Implies(z.Not(bad), z.If(choose_y, y, x) == expected)))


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

    lo, hi = z.BitVecs("lo hi", BITS)
    for lower, upper in itertools.product((0, 1), repeat=2):
        low = lo + lower
        high = hi - upper
        valid_interval = z.And(lo >= 0, hi >= 0, lo <= 0x7fffffff, hi <= 0x7fffffff, low <= high)
        inside = z.And(a > lo if lower else a >= lo, a < hi if upper else a <= hi)
        prove(f"signed interval unsigned offset (open lower={lower}, upper={upper})",
              z.Implies(valid_interval, z.ULE(a - low, high - low) == inside))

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

    prove_index_difference()
    prove_register_updates()
    prove_product_offsets()
    prove_division(args.compiler.resolve())
    prove_remainder_tests(args.compiler.resolve())

    guard_backends()
    prove_magnitude(args.compiler.resolve())
    prove_modular_products()
    prove_modular_pairs()
    prove_stride_residues()
    prove_split_modulus()
    prove_parallel_chunks()
    prove_product_search()
    prove_decimal_packing()
    prove_ordered_bytes()
    prove_byte_scans()
    prove_byte_prefixes()
    prove_byte_products()
    prove_masked_edges()
    prove_packed_tables()
    prove_masked_max()
    prove_carry_lanes(args.compiler.resolve())
    prove_stepped_loops(args.compiler.resolve())
    check_desktop_steps(args.compiler.resolve())
    prove_int_sets(args.compiler.resolve())
    prove_rebase()
    prove_a64_int_sets(args.compiler.resolve())
    prove_a64_bounded_remainders(args.compiler.resolve())
    print(f"total Z3 proofs: {PROVED}")


if __name__ == "__main__":
    main()
