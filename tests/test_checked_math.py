"""Checked Int operations and constant division against Python and optional optimized Rust."""
import argparse
import json
from pathlib import Path
import platform
import re
import shutil
import statistics
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests/fixtures"
MIN = -(1 << 63)
MAX = (1 << 63) - 1
EDGES = [MIN, MIN + 1, MIN + 2, -(1 << 62), -(1 << 32), -3037000500, -3037000499,
         -2147483649, -2147483648, -2147483647, -3, -2, -1, 0, 1, 2, 3, 2147483647,
         2147483648, 3037000499, 3037000500, 4294967295, 4294967296, 1 << 62,
         MAX - 2, MAX - 1, MAX]

RUST = """
use std::time::Instant;
fn main() {
    let mut seed = 0x41cebeefu64;
    let mut checksum = 0i64;
    let start = Instant::now();
    for i in 0..2000000i64 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let a = seed as i64;
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let mut b = seed as i64;
        if i & 1 == 0 { b %= 31; }
        let add = a.checked_add(b).unwrap_or(11);
        let sub = a.checked_sub(b).unwrap_or(13);
        let mul = a.checked_mul(b).unwrap_or(17);
        let div = a.checked_div(b).unwrap_or(19);
        let rem = a.checked_rem(b).unwrap_or(23);
        let neg = a.checked_neg().unwrap_or(29);
        let mag = a.checked_abs().unwrap_or(31);
        checksum = checksum.wrapping_add(add ^ sub ^ mul ^ div ^ rem ^ neg ^ mag);
    }
    println!("{} {}", start.elapsed().as_nanos(), checksum);
}
"""

WASI = """
const {WASI} = require('node:wasi');
const mod = new WebAssembly.Module(require('node:fs').readFileSync(process.argv[1]));
const wasi = new WASI({version: 'preview1', returnOnExit: true});
process.exitCode = wasi.start(new WebAssembly.Instance(mod, wasi.getImportObject()));
"""


def run(*args):
    return subprocess.check_output(args, text=True, timeout=90).strip()


def build(compiler, src, exe, *flags):
    run(compiler, "build", FIX / src, "--human", "--no-cache", "-o", exe, *flags)


def signed(x):
    return ((x - MIN) % (1 << 64)) + MIN


def remainder(value, modulus):
    return value % (abs(modulus) if value >= 0 else -abs(modulus))


def pairs():
    for x in EDGES:
        for y in EDGES:
            yield x, y
    seed = 0x41CEBEEF
    for _ in range(2048):
        x = signed(seed * 6364136223846793005 + 1442695040888963407)
        seed = signed(x * 6364136223846793005 + 1442695040888963407)
        yield x, seed
        yield x, remainder(seed, 31)
        yield remainder(x, 1 << 31), remainder(seed, 1 << 31)


def expected(x, y):
    quot = rem = None
    if y and (x, y) != (MIN, -1):
        quot = abs(x) // abs(y)
        if (x < 0) != (y < 0):
            quot = -quot
        rem = x - quot * y
    values = (x, y, x + y, x - y, x * y, quot, rem, -x, abs(x))
    return " ".join(str(n) if n is not None and MIN <= n <= MAX else "_" for n in values)


def release_targets():
    qemu = shutil.which("qemu-aarch64") or shutil.which("qemu-aarch64-static")
    node = shutil.which("node")
    yield "release", ["--release"], []
    yield "arm64", ["--release", "--target", "aarch64-linux"], [qemu]
    yield "wasm32", ["--release", "--target", "wasm32"], [node, "--no-warnings", "-e", WASI]


def regression(compiler, work):
    rows = [expected(a, b) for a, b in pairs()]
    for name, flags, runner in [("debug", ["--no-opt"], []), *release_targets()]:
        exe = work / name
        build(compiler, "checked_math.swt", exe, *flags)
        if runner and not runner[0]:
            print(f"{name} compiled, no runner available")
            continue
        got = run(*runner, exe).splitlines()
        assert len(got) == len(rows), (name, len(got), len(rows))
        for result, want in zip(got, rows):
            assert result == want, (name, result, want)
        print(f"{name} passed {len(rows)} pairs × 7 checked operations, no heap allocations")


def product_offsets(compiler, work):
    """A checked product can guarantee space for a subsequent constant."""
    from test_stack_depth import x64_instructions

    src = work / "offsets.swt"
    exe = work / "offsets"
    definitions = ["module offsets", "use std.rt (wrapping_mul)", "const SCALE: Int = 10",
                   "@inline(never) fn operand(x: Int) -> Int { x }"]
    first_function = len(definitions) + 1
    forms = (
        # factor, signed offset, source, number of x64 overflow branches
        (3, 1, "3 * x + 1", 1),
        (4, 2, "2 + x * 4", 1),
        (10, 7, "SCALE * x + 7", 1),
        (10, 8, "10 * x + 8", 2),
        (3, -2, "x * 3 - 2", 1),
        (3, -3, "3 * x - 3", 2),
        (4, -1, "x * 4 - 1", 2),
        (7, 1, "1 + 7 * x", 2),
        (MAX, -1, f"{MAX} * x - 1", 1),
        (3, 1, "wrapping_mul(3, x) + 1", 1),
        # Wasm's staged, direct-local and compound products all need
        # ceil(Int.min / k). For k=3, -3074457345618258603 must trap.
        (3, 0, "operand(x) * 3", 1),
        (3, 0, "x *= 3; x", 1),
        (MAX, 0, f"x * {MAX}", 1),
    )
    good, bad = [], []
    for i, (k, delta, expr, _) in enumerate(forms):
        definitions.append(f"@inline(never) fn offset{i}(x: Int) -> Int {{ {expr} }}")
        lo, hi = -((-MIN) // k), MAX // k
        for x in sorted({MIN, lo - 1, lo, lo + 1, -1, 0, 1, hi - 1, hi, hi + 1, MAX}):
            product = signed(k * x) if expr.startswith("wrapping_mul") else k * x
            value = product + delta
            call = f"offset{i}({x})"
            if MIN <= product <= MAX and MIN <= value <= MAX:
                good.append(f"  assert {call} == {value}")
            else:
                bad.append((i, call))
    code = [*definitions, "fn main() {", *good, "}"]
    src.write_text("\n".join(code) + "\n")
    for target, flags, runner in release_targets():
        build(compiler, src, exe, *flags, "--strip", "--verify-codegen")
        if not runner or runner[0]:
            assert not run(*runner, exe)
        if target == "release" and platform.machine() == "x86_64":
            for i, (_, _, expr, checks) in enumerate(forms):
                name = f"offset{i}"
                ops = x64_instructions(exe, f"{len(name)}{name}")
                if ops is not None:
                    assert sum(op[0] == "jo" for op in ops) == checks, (expr, ops)

    code = [definitions[0], "use std.env (arg_view)", *definitions[1:], "fn main() io {",
        "  let mode = arg_view(1usize).unwrap().parse_int().unwrap()"]
    code += [f"  if mode == {j} {{ let _ = {call} }}" for j, (_, call) in enumerate(bad)]
    src.write_text("\n".join(code + ["}"]) + "\n")
    for target, flags, runner in [("debug", ["--no-opt"], []), *release_targets()]:
        if runner and not runner[0]:
            continue
        if target != "wasm32":
            build(compiler, src, exe, *flags, "--strip", "--verify-codegen")
        for j, (i, call) in enumerate(bad):
            if target == "wasm32":
                # Native ArgView is unavailable in WASI. Keep the same
                # functions and select a single trap in each entry point.
                wasm = work / "offset_trap.swt"
                wasm.write_text("\n".join([*definitions, f"fn main() {{ let _ = {call} }}\n"]))
                build(compiler, wasm, exe, *flags, "--strip", "--verify-codegen")
                p = subprocess.run([*runner, exe], text=True, capture_output=True, timeout=10)
                assert p.returncode != 0 and not p.stdout and "unreachable" in p.stderr, (target, call, p)
                continue
            p = subprocess.run([*runner, exe, str(j)], text=True, capture_output=True, timeout=10)
            assert p.returncode == 101 and not p.stdout, (target, call, p)
            assert p.stderr.startswith(f"panic: integer overflow at {src}:{first_function+1+i} in offset{i}\n"), (target, call, p)
    print(f"Checked {len(good)} product offsets and {len(bad)} overflow cases")


def register_products(compiler, work):
    """A checked *= reads its old value after the RHS, including across calls."""
    from test_stack_depth import x64_instructions
    src = work / "register_products.swt"
    exe = work / "register_products"
    defs = """module register_products
use std.rt (wrapping_mul)
@inline(never) fn factor(x: Int) -> Int { x - 1 }
@inline(never) fn mul_word(x: Int, y: Int) -> Int { x *= y; x }
@inline(never) fn mul_half(x: I32, y: I32) -> I32 { x *= y; x }
@inline(never) fn mul_size(x: ISize, y: ISize) -> ISize { x *= y; x }
@inline(never) fn mul_small(x: I16, y: I16) -> I16 { x *= y; x }
@inline(never) fn mul_unsigned(x: U64, y: U64) -> U64 { x *= y; x }
@inline(never) fn mul_self(x: Int) -> Int { x *= x; x }
@inline(never) fn mul_call(x: Int, y: Int) -> Int { x *= factor(y); x }
@inline(never) fn replace(inout x: Int) -> Int { x = 11; 3 }
@inline(never) fn mul_ref(x: Int) -> Int { x *= replace(inout x); x }
@inline(never) fn mul_changed(x: Int) -> Int { x *= if x < 0 { x = 7; -3 } else { x }; x }
@inline(never) fn mul_loop(x: Int) -> Int { for i in 1..=4 { x *= i }; x }
@inline(always) fn mul_inline(x: Int, y: Int) -> Int { x *= y; x }
"""
    src.write_text(defs + """fn main() {
  assert mul_word(Int.min, 1) == Int.min && mul_word(Int.max, -1) == -Int.max
  assert mul_half(-1073741824i32, 2i32) == -2147483648i32
  assert mul_half(-46340i32, -46340i32) == 2147395600i32
  assert mul_size(215isize, -97isize) == -20855isize
  assert mul_small(-128i16, 256i16) == -32768i16
  assert mul_unsigned(9223372036854775807u64, 2u64) == 18446744073709551614u64
  assert mul_self(-3037000499) == 9223372030926249001
  assert mul_call(12, -6) == -84 && mul_ref(Int.max) == 33
  assert mul_changed(Int.min) == -21 && mul_changed(9) == 81
  assert mul_loop(-3) == -72 && mul_inline(-11, 13) == -143
  assert wrapping_mul(Int.min, -1) == Int.min
}
""")
    for target, flags, runner in [("debug", ["--no-opt"], []), *release_targets()]:
        build(compiler, src, exe, *flags, "--strip", "--verify-codegen")
        if not runner or runner[0]:
            assert not run(*runner, exe)
        if target == "release" and platform.machine() == "x86_64" and shutil.which("objdump"):
            for name in ("mul_word", "mul_half", "mul_size", "mul_self", "mul_call"):
                ops = x64_instructions(exe, name)
                k = next(i for i, op in enumerate(ops) if op[0] == "imul")
                dst = ops[k][1].split(",")[-1]
                assert dst not in ("%rax", "%eax") and ops[k + 1][0] == "jo", (name, ops)
                if name == "mul_half":
                    assert ops[k + 2][0] == "movslq", ops

    traps = [
        ("mul_word", "Int.min, -1"), ("mul_word", "Int.max, 2"),
        ("mul_half", "-2147483648i32, -1i32"), ("mul_half", "-46341i32, -46341i32"),
        ("mul_size", "-9223372036854775808isize, -1isize"), ("mul_small", "200i16, 200i16"),
        ("mul_unsigned", "9223372036854775808u64, 2u64"), ("mul_self", "-3037000500"),
        ("mul_call", "Int.max, 3"), ("mul_call", "Int.max, Int.min"),
    ]
    code = defs.replace("use std.rt", "use std.env (arg_view)\nuse std.rt")
    code += "fn main() io {\n  let mode = arg_view(1usize).unwrap().parse_int().unwrap()\n"
    for i, (name, args) in enumerate(traps):
        code += f"  if mode == {i} {{ let _ = {name}({args}) }}\n"
    src.write_text(code + "}\n")
    for target, flags, runner in [("debug", ["--no-opt"], []), *release_targets()]:
        if target == "wasm32" or (runner and not runner[0]):
            continue
        build(compiler, src, exe, *flags, "--strip", "--verify-codegen")
        for i, (name, args) in enumerate(traps):
            first = "factor" if name == "mul_call" and args.endswith("Int.min") else name
            line = next(j for j, s in enumerate(code.splitlines(), 1) if f"fn {first}(" in s)
            got = subprocess.run([*runner, exe, str(i)], capture_output=True, text=True, timeout=5)
            assert got.returncode == 101 and not got.stdout, (target, name, got)
            assert got.stderr.startswith(f"panic: integer overflow at {src}:{line} in {first}\n"
                                         f"  #0 {first} ({src}:{line})\n"), (target, name, got)
            if first != name:
                assert f"  #1 {name} (" in got.stderr, got
    print("Checked signed register products, RHS evaluation order and narrow/unsigned fallbacks")


def magnitude_forms():
    """All ordered comparisons with zero, including swapped operands."""
    for op in ("<", "<=", ">", ">="):
        for swapped in (False, True):
            test = f"0 {op} x" if swapped else f"x {op} 0"
            for neg in ("-x", "0 - x"):
                yes, no = (neg, "x") if op.startswith("<") != swapped else ("x", neg)
                yield f"if {test} {{ {yes} }} else {{ {no} }}"


def magnitudes(compiler, work):
    """Same binding in all three places, exact overflow site, staged arguments."""
    src = work / "magnitude.swt"
    exe = work / "magnitude"
    forms = {f"mag{i}": body for i, body in enumerate(magnitude_forms())}
    code = ["module magnitude", "use std.env (ArgView, arg_view)", "use std.math (checked_abs)"]
    code += [f"@inline(never) fn {name}(x: Int) -> Int {{ {body} }}" for name, body in forms.items()]
    code.append("""@inline(always)
fn inner(x: Int) -> Int {
  if x < 0 {
    0 - x
  } else { x }
}
@inline(always) fn outer(x: Int) -> Int { inner(x) }
@inline(never) fn wrong(x: Int, y: Int) -> Int { if x < 0 { -y } else { x } }
@inline(never) fn inverted(x: Int) -> Int { if x > 0 { -x } else { x } }
@inline(never) fn shifted(x: Int) -> Int { if x < 1 { -x } else { x } }
@inline(never) fn borrowed(ref x: Int) -> Int { if x < 0 { -x } else { x } }
@inline(never) fn shared(inout x: Int) -> Int { if x < 0 { -x } else { x } }
@inline(never) fn update(x: Int) -> Int { x -= 2; x < 0 ? -x : x }
@inline(never) fn once(inout x: Int) -> Int { x++; -7 }
@inline(never) fn bias(s: ArgView) -> Int {
  var v
  for i in s.size { v += mag0(s[i] - 97) }
  v
}
@inline(never) fn shorten(inout s: ArgView) -> Int {
  s = s.subslice(0usize, 1usize)
  97
}
@inline(never) fn changed(s: ArgView) -> Int {
  var v
  for i in s.size { v += (s[i] - shorten(inout s)).abs() }
  v
}
fn power(x: Int) -> Int {
  x * x
}
fn check_power(x: Int) -> Int {
  requires x != 3
  x * x
}
fn shifted_power(x: Int) -> Int { x * (x - 1) }
@inline(never) fn shorter(s: ArgView) -> Int {
  var v
  for i in s.size { v += power(s[i] - shorten(inout s)) }
  v
}
fn main() io {
  let arg = arg_view(1usize) else { return }
  let s = arg_view(2usize) else { return }
  let mode = arg.parse_int().unwrap_or(-1)
  if mode == 1 { let _ = outer(Int.min) }
  if mode == 2 { let _ = mag0(Int.min) }
  if mode == 3 { let _ = outer(s[-1]) }
  if mode == 4 { let _ = changed(s) }
  if mode == 5 { let _ = Int.min.abs() }
  if mode == 6 { let _ = (-3037000500).square() }
  if mode == 7 { let _ = (3037000500).square() }
  if mode == 8 { let _ = Int.min.square() }
  if mode == 9 { let _ = power(-3037000500) }
  if mode == 10 { let _ = shorter(s) }
  if mode == 11 { let _ = check_power(3) }
  if mode == 12 { let _ = power(s[-1]) }
  if mode == 13 { let _ = (Int.max - 1).square() }
  var n = 0
  assert outer(once(inout n)) == 7 && n == 1
  assert once(inout n).square() == 49 && n == 2
  assert power(once(inout n)) == 49 && n == 3
  assert shifted_power(-4) == 20 && check_power(-3) == 9
  assert (s[0] - 98).square() + power(97 - s[3]) == 10
  var x = -8
  assert wrong(x, 5) == -5 && inverted(x) == -8 && shifted(2) == 2
  assert borrowed(ref x) == 8 && shared(inout x) == 8 && x == -8
  assert update(-1) == 3 && bias(s) == 6
  for v in [Int.min + 1, -12, -1, 0, 1, 12, Int.max] {
    let want = checked_abs(v).unwrap_or(-1)""")
    code += [f"    assert {name}(v) == want" for name in forms]
    code.append("  }\n}")
    text = "\n".join(code) + "\n"
    src.write_text(text)
    for target, flags, runner in release_targets():
        if target == "wasm32":  # ArgView is a native argument view.
            continue
        traces = {}
        modes = [(["--no-opt", "--strip"], False), (["-g"], False), ([], True), (["--strip"], True)]
        for mode, enabled in modes:
            b = subprocess.run([compiler, "build", src, "--no-cache", *flags, *mode, "--verify-codegen",
                                "--opt-notes", "--json", "-o", exe], text=True, capture_output=True, timeout=60)
            assert b.returncode == 0, (target, mode, b.stderr)
            notes = [json.loads(s) for s in b.stderr.splitlines() if '"checked-magnitude"' in s]
            names = {r["fn"] for r in notes}
            if enabled:
                assert set(forms) | {"inner", "update", "abs"} == names, (target, mode, notes)
                for r in notes:
                    if r["fn"] == "abs":
                        continue
                    line = text.splitlines()[r["evidence"]["negation_line"] - 1]
                    assert (line.strip() == "0 - x" if r["fn"] == "inner"
                            else f'fn {r["fn"]}(' in line), (r, line)
            else:
                assert not notes, (target, mode, notes)
            if runner and not runner[0]:
                continue
            for i, frames in enumerate([(), ("inner", "outer", "main"), ("mag0", "main"),
                                        ("byte_at", "index", "main"), ("byte_at", "index", "changed", "main"),
                                        ("abs", "main"), ("square", "main"), ("square", "main"),
                                        ("square", "main"), ("power", "main"),
                                        ("byte_at", "index", "shorter", "main"), ("check_power", "main"),
                                        ("byte_at", "index", "main"), ("square", "main")]):
                p = subprocess.run([*runner, exe, str(i), "abcd"], capture_output=True, text=True, timeout=10)
                assert not p.stdout and p.returncode == (101 if frames else 0), (target, mode, i, p)
                if not frames:
                    assert not p.stderr, p
                else:
                    reason = "ArgView.byte_at out of bounds" if i in (3, 4, 10, 12) else "integer overflow"
                    if i == 11:
                        assert "precondition" in p.stderr, p
                    else:
                        assert p.stderr.startswith(f"panic: {reason} at "), p
                    assert tuple(s.split()[1] for s in p.stderr.splitlines()[1:]) == frames, p
                assert traces.setdefault(i, p.stderr) == p.stderr, (target, mode, traces[i], p.stderr)
        print(f"{target} checked {len(forms)} magnitude forms in {len(modes)} modes, {len(traces)} runtime cases each")

    for value in ("-3037000500", "3037000500", "Int.min"):
        src.write_text("module magnitude\nfn main() {\n"
                       f"  let _ = comptime {{ ({value}).square() }}\n}}\n")
        p = subprocess.run([compiler, "check", src, "--no-cache", "--human"], capture_output=True,
                           text=True, timeout=30)
        assert p.returncode and "E1302" in p.stderr and "multiplication overflow" in p.stderr, p

    src.write_text("""module magnitude
@inline(never)
fn mag(x: Int) -> Int { if x < 0 { -x } else { x } }
test "both arms" {
  assert mag(-7) == 7 && mag(0) == 0 && mag(7) == 7
}
""")
    for instrument in ("--race", "--sanitize", "--coverage"):
        p = subprocess.run([compiler, "test", src, "--no-cache", "--release", "--strip",
                            instrument, "--opt-notes", "--json"], cwd=work, capture_output=True,
                           text=True, timeout=60)
        assert p.returncode == 0 and '"checked-magnitude"' not in p.stderr, p
        result = json.loads(p.stdout)
        assert result["ok"] and result["passed"] == 1, result
        if instrument == "--coverage":
            assert result["coverage"]["branches_hit"] >= 2, result


def constant_divisors():
    # Check exact powers at the shift limits as well as nearby divisors.
    return sorted({3, 7, 10, 14, 25, 31, 100, 127, 1000, 1000000007, 2147483647}
                  | {1 << k for k in (1, 2, 7, 8, 16, 30, 31, 32, 33, 62)}
                  | {2**k + offset for k in range(2, 31) for offset in (-1, 1)})


def division_cases():
    # Include exact multiples and their neighbors on either side of the
    # sign bit and near the largest representable dividend.
    divisors = [1, *constant_divisors()]
    signed = EDGES + [x for d in divisors for x in (d, -d, MAX // d * d, -(MAX // d * d))]
    yield "Int", "", divisors, list(dict.fromkeys(signed))
    # Narrow signed values must be sign-extended before the high multiply.
    # Include signed minima as divisors, which need the checked fallback.
    for name, width in (("I8", 8), ("I16", 16), ("I32", 32), ("ISize", 64)):
        sign = 1 << (width - 1)
        ds = sorted({1, 2, 3, 7, 10, 14, 25, sign // 2, sign - 1, -sign}
                    | {d for d in (4, 128, 256, 65536) if d < sign})
        inputs = {-sign, sign - 1, 0}
        for d in ds:
            for edge in (-d, d):
                inputs.update(n for n in (edge - 1, edge, edge + 1) if -sign <= n < sign)
        yield name, name.lower(), ds, sorted(inputs)
    for name, width in (("U64", 64), ("USize", 64), ("U32", 32), ("U16", 16), ("U8", 8)):
        limit = 1 << width
        cases = divisors if name == "U64" else [1, 3, 7, 10, 14, 25, 100, 127, 255]
        cases = [*cases, limit // 2]
        if width >= 32:
            cases.extend([2147483649, limit - 1])  # exercise the generic fallback too
        values = {0, 1, limit - 1, limit // 2, limit // 2 - 1}
        for d in cases:
            for edge in (d, (limit - 1) // d * d, (limit // 2) // d * d):
                values.update(x for x in (edge - 1, edge, edge + 1) if 0 <= x < limit)
        yield name, name.lower(), cases, sorted(values)


def constant_division(compiler, work):
    source = work / "constants.swt"
    lines, calls, expected_rows = ["use std.io (println)"], [], []
    for name, suffix, divisors, values in division_cases():
        lines.extend(["@inline(never)", f"fn check_{name}(a: {name}) io {{"])
        for i, d in enumerate(divisors):
            decl = "var " if not i else ""
            lines.extend([f"  {decl}q = a", f"  {decl}r = a",
                          f"  q /= {d}{suffix}", f"  r %= {d}{suffix}",
                          f'  println("{{a / {d}{suffix}}} {{a % {d}{suffix}}} {{q}} {{r}}")'])
            if abs(d) & (abs(d) - 1) == 0:
                # Both flag consumers must agree with the actual remainder,
                # including negative inputs and masks wider than 32 bits.
                lines.extend([f"  let divides{i} = a % {d}{suffix} == 0{suffix}",
                              f"  assert divides{i} == (r == 0{suffix})",
                              f"  if a % {d}{suffix} != 0{suffix} {{ assert r != 0{suffix} }}",
                              f"  else {{ assert r == 0{suffix} }}"])
        lines.append("}")
        for x in values:
            argument = "Int.min" if x == MIN and name == "Int" else f"{x}{suffix}"
            calls.append(f"  check_{name}({argument})")
            for d in divisors:
                r = remainder(x, d)
                pair = f"{(x-r)//d} {r}"
                expected_rows.append((name, x, d, f"{pair} {pair}"))
    source.write_text("\n".join([*lines, "fn main() io {", *calls, "}"]) + "\n")
    for target, flags, runner in release_targets():
        exe = work / f"constants-{target}"
        build(compiler, source, exe, *flags)
        if runner and not runner[0]:
            print(f"{target} compiled, no runner available")
            continue
        rows = run(*runner, exe).splitlines()
        assert len(rows) == len(expected_rows)
        for got, (name, x, d, want) in zip(rows, expected_rows):
            assert got == want, (target, name, x, d, got, want)
        print(f"{target} passed {len(rows)} ordinary and compound quotient and remainder pairs")


def remainder_comparisons(compiler, work):
    """Check both flag consumers at and just outside the signed quotient limits."""
    source = work / "comparisons.swt"
    lines = ["module comparisons", "use std.io (println)", """
@inline(never)
fn visit(inout calls: Int, x: Int) -> Int { calls++; x }
@inline(never)
fn effects(x: Int) -> Int {
  var calls = 0
  let same = visit(inout calls, x) % 97 == -5
  if visit(inout calls, x) % 97 != -5 { assert !same } else { assert same }
  calls
}
"""]
    cases = [(d, c) for d in (3, 7, 97, 65537, 2147483647)
             for c in (1 - d, -1, 0, 1, d - 1)]
    # Include out-of-range remainders, even, negative and wide divisors.
    cases += [(97, -97), (97, 97), (10, 7), (-7, -1), (2147483649, 1)]
    values = set(EDGES)
    for i, (d, c) in enumerate(cases):
        lines.extend(["@inline(never)", f"fn eq{i}(x: Int) -> Bool {{ x % {d} == {c} }}",
                      "@inline(never)", f"fn ne{i}(x: Int) -> Int {{",
                      f"  if x % {d} != {c} {{ return 1 }}", "  0", "}"])
        for x in (c, c - d, c + d, MAX - (MAX - c) % abs(d), MIN + (c - MIN) % abs(d)):
            values.update(signed(x + delta) for delta in (-1, 0, 1))
            # Congruence modulo 2^64 must not admit a quotient just outside
            # the signed range or with a sign inconsistent with c.
            values.update((signed(x - d), signed(x + d)))
    values = sorted(values)
    lines.extend(["fn main() io {", "  let values = [" + ", ".join(map(str, values)) + "]",
                  "  for x in values {", "    assert effects(x) == 2"])
    for i in range(len(cases)):
        lines.append(f'    println("{{eq{i}(x)}} {{ne{i}(x)}}")')
    source.write_text("\n".join([*lines, "  }", "}"]) + "\n")
    want = [(x, d, c, "true 0" if remainder(x, d) == c else "false 1")
            for x in values for d, c in cases]
    for target, flags, runner in [("debug", ["--no-opt"], []), *release_targets()]:
        exe = work / f"comparisons-{target}"
        build(compiler, source, exe, *flags, "--strip")
        if runner and not runner[0]:
            continue
        rows = run(*runner, exe).splitlines()
        assert len(rows) == len(want), (target, len(rows), len(want))
        for row, (x, d, c, expected_row) in zip(rows, want):
            assert row == expected_row, (target, x, d, c, row, expected_row)
        if target == "release" and shutil.which("objdump"):
            from test_stack_depth import x64_instructions
            for prefix in ("eq", "ne"):
                for i in (0, 2, 4, 20, 22, 24):
                    ops = x64_instructions(exe, f"{prefix}{i}")
                    assert ["imul", "%rcx,%rax"] in ops, (prefix, cases[i], ops)
                    assert not any(op[0] in ("idiv", "div", "sar") for op in ops), ops
        print(f"{target} passed {len(rows)} signed remainder comparison pairs")


def signed_intervals(compiler, work):
    """Closed/open bounds, unsigned offset wrap, spills and short-circuit effects."""
    source = work / "intervals.swt"
    code = ["module intervals", "use std.io (println)", "const LIMIT: Int = 2147483647"]
    values = sorted(set(EDGES + [4, 6, 7, 8, 9, 10, 11, 2147483646]))
    cases = []
    for lo, hi in [(0, 10), (3, 10), (7, 7), (10, 3), (0, 0), (3, 2147483647), (3, MAX)]:
        for a, b in [(">=", "<="), (">", "<="), (">=", "<"), (">", "<")]:
            lower = lo + (a == ">")
            upper = hi - (b == "<")
            name = str(len(cases))
            cases.append((lower, upper))
            limit = "LIMIT" if hi == 2147483647 else str(hi)
            outside = f"x {'<' if a == '>=' else '<='} {lo} || x {'>' if b == '<=' else '>='} {limit}"
            code.extend([f"@inline(never) fn contains{name}(x: Int) -> Bool {{ x {a} {lo} && x {b} {limit} }}",
                         f"@inline(never) fn outside{name}(x: Int) -> Int {{ if {outside} {{ return 1 }} 0 }}"])
    code.append("""@inline(never) fn spill(a: Int, b: Int, c: Int, d: Int, e: Int, f: Int, g: Int, h: Int, x: Int) -> Bool {
  x >= 3 && x <= LIMIT
}
@inline(never) fn distinct(x: Int, y: Int) -> Bool { x >= 3 && y < 10 }
@inline(never) fn touch(inout hits: Int) -> Int { hits++; 4 }
fn main() io {
  let values = [VALUES]
  for x in values {
    var hits
    let inside = x >= 3 && touch(inout hits) < 10
    let away = x < 3 || touch(inout hits) >= 10
    println("{spill(1,2,3,4,5,6,7,8,x)} {distinct(x, 8)} {inside} {away} {hits}")
""".replace("VALUES", ", ".join(map(str, values))))
    for i in range(len(cases)):
        code.append(f'    println("{{contains{i}(x)}} {{outside{i}(x)}}")')
    source.write_text("\n".join([*code, "  }", "}", ""]))
    want = []
    for x in values:
        want.append(f"{3 <= x <= 2147483647} {x >= 3} {x >= 3} {x < 3} {2 * (x >= 3)}".lower())
        for lo, hi in cases:
            want.append("true 0" if lo <= x <= hi else "false 1")
    for target, flags, runner in [("debug", ["--no-opt"], []), *release_targets()]:
        exe = work / f"intervals-{target}"
        build(compiler, source, exe, *flags, "--strip", "--verify-codegen")
        if runner and not runner[0]:
            continue
        assert run(*runner, exe).splitlines() == want, target
        if target == "release" and platform.machine() == "x86_64" and shutil.which("objdump"):
            from test_stack_depth import x64_instructions
            for name in ("contains4", "contains7", "outside5", "outside6", "contains20", "spill"):
                ops = x64_instructions(exe, name)
                assert sum(op[0] == "cmp" for op in ops) == 1, (name, ops)
                assert any(op[0] in ("setbe", "ja", "jbe") for op in ops), (name, ops)
        print(f"{target} passed {len(want)} signed interval checks")


def additive_remainders(compiler, work):
    """Exercise both sides of the one-subtraction shortcut and its fallback."""
    source = work / "sums.swt"
    lines, calls, expected_rows = ["use std.io (println)"], [], []
    for name, suffix, _, values in division_cases():
        low, high = min(values), max(values)
        divisors = [d for d in (7, 10, 1073741823, 1073741825) if d <= high]
        # Keep a and b separate even in a stripped, optimizing build.
        lines.extend(["@inline(never)", f"fn test_{name}(a: {name}, b: {name}) io {{"])
        for i, d in enumerate(divisors):
            lines.extend([f"  let sum{i} = (a + b) % {d}{suffix}",
                          f"  let diff{i} = (a - b) % {d}{suffix}",
                          f'  println("{{sum{i}}} {{diff{i}}}")'])
        lines.append("}")
        edges = {low, high, 0, 1, -1}
        for d in divisors:
            edges.update(n + delta for n in (-d, d, 2*d) for delta in (-1, 0, 1))
        for a in sorted(edges):
            for b in (0, 1):
                if low <= a - b and a + b <= high:
                    arg = "Int.min" if name == "Int" and a == MIN else f"{a}{suffix}"
                    calls.append(f"  test_{name}({arg}, {b}{suffix})")
                    for d in divisors:
                        expected_rows.append((name, a, b, d, f"{remainder(a+b, d)} {remainder(a-b, d)}"))
    source.write_text("\n".join([*lines, "fn main() io {", *calls, "}"]) + "\n")
    for target, flags, runner in release_targets():
        exe = work / f"sums-{target}"
        build(compiler, source, exe, *flags, "--strip")
        if runner and not runner[0]:
            continue
        rows = run(*runner, exe).splitlines()
        assert len(rows) == len(expected_rows)
        for got, (name, a, b, d, want) in zip(rows, expected_rows):
            assert got == want, (target, name, a, b, d, got, want)
        print(f"{target} passed {len(rows)} additive remainder pairs")


def bounded_remainders(compiler, work):
    """The one-subtraction proof must hold for every write, including backedges."""
    source = work / "bounded.swt"
    source.write_text("""module bounded
use std.env (ArgView, arg_view)
use std.io (println)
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
fn rows(n: Int) -> Int {
  var a = [0; 33]
  a[0] = 995
  a[1usize] = 996
  for i in 2..=n { a[i] = (a[i - 1] + a[i - 2]) % 997 }
  a[n]
}
@inline(never)
fn accumulate(v: ArgView) -> Int {
  var a = 254
  for b in v { a = (a + b) % 255 }
  a
}
@inline(never)
fn indexed(v: ArgView) -> Int {
  var a = 254
  var b = 0
  for i in v.size {
    a = (a + v[i]) % 255
    b = (b + a) % 255
  }
  b
}
@inline(never)
fn indexed_product(v: ArgView, n: Int) -> Int {
  var a = 254
  for i in n { a = (a * 1000 + v[i]) % 255 }
  a
}
@inline(never)
fn signed_seed(v: ArgView, seed: Int) -> Int {
  var a = seed % 255
  for i in v.size { a = (a + v[i]) % 255 }
  a
}
fn reset(inout a: Int) -> Int { a = -700; 0 }
@inline(never)
fn index_write(v: ArgView) -> Int {
  var a = 254
  for _ in 2 { a = (v[reset(inout a)] + a) % 255 }
  a
}
@inline(never)
fn byte_product(v: ArgView) -> Int {
  var a = 2
  for x in v { a = a * x % 257 }
  a
}
fn change(inout a: Int) { a = -58 }
@inline(never)
fn escaped(n: Int) -> Int {
  var a = 1
  var r = 0
  for _ in 0..n { r = (a + 5) % 17; change(inout a) }
  r
}
@inline(never)
fn rewritten(n: Int) -> Int {
  var t = [0; 2]
  var v = 0
  for _ in 0..n { v = (t[0] + 7) % 17; t[0] = 100 }
  v
}
@inline(never)
fn wider(n: Int) -> Int {
  var a = 2147483648
  for _ in 0..n { a = (a + 2147483648) % 2147483649 }
  a
}
@cfg(not(target_arch = "wasm32"))
fn bytes_case() io {
  let v = arg_view(1usize) else { return }
  if arg_view(2usize).is_some() {
    println("{indexed_product(v, v.size + 1)}")
    return
  }
  println("{accumulate(v)} {indexed(v)} {index_write(v)} {byte_product(v)}")
  println("{indexed_product(v, v.size)}")
  let tail = v.subslice(v.len() - 1usize, v.len())
  for seed in [-1000, -255, -253, -2, -1, 0, 254, 255, 1000] {
    println("{signed_seed(tail, seed)}")
  }
}
@cfg(target_arch = "wasm32")
fn bytes_case() io {}
fn main() io {
  for i in 0..33 {
    println("{recurrence(i)} {rows(i)} {escaped(i)} {rewritten(i)} {wider(i)}")
  }
  bytes_case()
}
""")
    rows = []
    a = b = 2147483646
    x, y, w = 995, 996, 2147483648
    for i in range(33):
        escaped = 0 if not i else remainder(1 + 5 if i == 1 else -58 + 5, 17)
        rewritten = 0 if not i else (7 if i == 1 else 107) % 17
        rows.append(f"{b} {x} {escaped} {rewritten} {w}")
        a, b = b, (a + b) % 2147483647
        x, y = y, (x + y) % 997
        w = (w + 2147483648) % 2147483649
    data = bytes(range(255, 0, -1)) + b"\x01"
    a, b, product, indexed = 254, 0, 2, 254
    for byte in data:
        a = (a + byte) % 255
        b = (b + a) % 255
        product = product * byte % 257
        indexed = (indexed * 1000 + byte) % 255
    for target, flags, runner in [("debug", ["--no-opt"], []), ("scalar", ["--release", "--no-simd"], []),
                                  *release_targets()]:
        exe = work / f"bounded-{target}"
        build(compiler, source, exe, *flags, "--strip")
        if runner and not runner[0]:
            continue
        # Wasm lacks native argv. Pass raw bytes on both native targets to include
        # byte 255 and the largest possible dividend, 2*d - 1.
        args = [] if target == "wasm32" else [data]
        want = rows.copy()
        if args:
            want.extend([f"{a} {b} {remainder(data[0] - 700, 255)} {product}", str(indexed)])
            for seed in (-1000, -255, -253, -2, -1, 0, 254, 255, 1000):
                want.append(str(remainder(remainder(seed, 255) + data[-1], 255)))
            trap = subprocess.run([*runner, exe, data, "past-end"], capture_output=True, timeout=10)
            line = next(i for i, s in enumerate(source.read_text().splitlines(), 1) if "1000 + v[i]" in s)
            assert trap.returncode == 101 and trap.stdout.decode().splitlines() == rows, trap
            assert trap.stderr.startswith(b"panic: ArgView.byte_at out of bounds at "), trap
            assert f"indexed_product ({source}:{line})".encode() in trap.stderr, trap
        got = run(*runner, exe, *args).splitlines()
        assert got == want, (target, got, want)
        if target in ("release", "scalar") and shutil.which("objdump"):
            from test_stack_depth import x64_instructions
            for name in ("byte_product", "indexed_product"):
                ops = x64_instructions(exe, f"{len(name)}{name}")
                assert any(op[0] == "mul" for op in ops) and not any(op[0] == "jo" for op in ops), ops
            for name in ("recurrence", "rows", "accumulate", "indexed", "signed_seed",
                         "index_write", "escaped", "rewritten", "wider"):
                ops = x64_instructions(exe, f"{len(name)}{name}")
                if name == "indexed" and target == "release":
                    # The coupled prefix loop reduces both sums once per
                    # batch, after the vector groups and exact byte tail.
                    kinds = [op[0] for op in ops]
                    assert kinds.count("psadbw") == kinds.count("pmaddwd") == 1, ops
                    assert kinds.count("mul") == 2 and "jo" not in kinds, ops
                    continue
                bounded = name in ("recurrence", "rows", "accumulate", "indexed")
                has_bounded_cmov = (["cmovb", "%ecx,%eax"] in ops) or (["cmovae", "%rcx,%rax"] in ops)
                assert has_bounded_cmov == bounded, (name, ops)
                if bounded:
                    assert not any(op[0] in ("mul", "imul", "div", "idiv") for op in ops), (name, ops)
                if name == "indexed":
                    # Even with the byte base hoisted, the sums are <= 509
                    # and <= 508. Both reductions need only one subtraction.
                    assert ops.count(["sub", "$0xff,%eax"]) + ops.count(["lea", "-0xff(%rax),%rcx"]) == 2, ops
                    assert ops.count(["cmovb", "%ecx,%eax"]) + ops.count(["cmovae", "%rcx,%rax"]) == 2, ops
                if name in ("recurrence", "accumulate", "indexed"):
                    assert not any(op[0] == "jo" for op in ops), (name, ops)
        print(f"{target} passed bounded remainder recurrences and fallback writes")


def residue_invariants(compiler, work):
    """Every write must preserve the bound, including writes after the last use."""
    src = work / "invariants.swt"
    functions, calls = [], []

    def case(name, body):
        functions.append(f"@inline(never)\nfn {name}(n: Int) -> Int {{\n{body}\n}}")
        calls.append(f"{{{name}(n)}}")

    # Distinguish a nonnegative induction variable from a signed or stepped one.
    for name, span in (("units", "0..n"), ("inclusive", "0..=n"),
                       ("negative", "-5..n"), ("strided", "0..n by 2")):
        case(name, f"""  var v = 1
  for i in {span} {{
    let b = i % 251
    v = (v * 31 + b) % 1000003
  }}
  v""")

    # x starts with the *bound* 2d-2, even though its initial value is 3.
    # A proof that forgets about x on a bad write can reuse stale evidence for
    # saved on the next iteration. A new x in an inner scope is independent.
    updates = {
        "joined": "if i > 2 { x = a + b } else { x = b + a }",
        "negated": "if !(i <= 2) { x = a + b } else { x = b + a }",
        "negated_bad": "if !(i != 2) { x = -1000004 }",
        "at_bound": "x = 2000004",
        "past_bound": "x = 2000005",
        "broken": "x = 999999999",
        "conditional": "if i == 2 { x = 999999999 }",
        "compound": "x += 0; x %= 3",
        "grows": "x += 1000003",
        "shadow": "if i == 2 { let x = 999999999; b = x % 17 }",
    }
    for name, update in updates.items():
        index = "i" if "i " in update else "_"
        case(name, f"""  var a = 1
  var b = 2
  var x = a + b
  var saved = 0
  for {index} in n {{
    saved = x
    {update}
    a = saved % 1000003
    b = (b + a) % 1000003
  }}
  a * 1000003 + b""")

    # With 11 preceding locals the last slot is available, with 12 it isn't.
    # Work exhaustion after the site must also discard any earlier results.
    for name, slots, padding in (("fits", 11, ""), ("full", 12, ""),
                                 ("budget", 0, "  x += 0\n" * 150),
                                 ("deep", 0, ("  x += 0" + " + 0" * 100 + "\n") * 2)):
        pre = "".join(f"  let _pad{k} = {k}\n" for k in range(slots))
        case(name, pre + "  var x = 996\n  for _ in n { x = (x + 7) % 997 }\n" + padding + "  x")
    src.write_text("module invariants\nuse std.io (println)\n" + "\n".join(functions)
                   + '\nfn main() io {\n  for n in [-1, 0, 1, 2, 3, 4, 16, 251, 513] {\n'
                   + '    println("' + " ".join(calls) + '")\n  }\n}\n')

    def carry(name, n):
        a, b, x = 1, 2, 3
        for i in range(n):
            saved = x
            if name in ("joined", "negated"):
                x = a + b
            elif name == "negated_bad" and i == 2:
                x = -1000004
            elif name in ("at_bound", "past_bound"):
                x = 2000004 + (name == "past_bound")
            elif name == "broken" or (name == "conditional" and i == 2):
                x = 999999999
            elif name == "compound":
                x %= 3
            elif name == "grows":
                x += 1000003
            elif name == "shadow" and i == 2:
                b = 999999999 % 17
            a = remainder(saved, 1000003)
            b = remainder(b + a, 1000003)
        return a * 1000003 + b

    want = []
    for n in (-1, 0, 1, 2, 3, 4, 16, 251, 513):
        row = []
        for indices in (range(n), range(n + 1), range(-5, n), range(0, n, 2)):
            v = 1
            for i in indices:
                v = remainder(v * 31 + remainder(i, 251), 1000003)
            row.append(v)
        row.extend(carry(name, n) for name in updates)
        row.extend([(996 + max(n, 0) * 7) % 997] * 4)
        want.append(" ".join(map(str, row)))
    targets = [("debug", ["--no-opt"], []), ("dwarf", ["--release", "-g"], []), *release_targets()]
    for target, flags, runner in targets:
        exe = work / f"invariants-{target}"
        build(compiler, src, exe, *flags, *([] if target == "dwarf" else ["--strip"]))
        if target in ("release", "arm64") and shutil.which("llvm-objdump"):
            # Inspect the executable we run. `asm` can use a debug build,
            # which deliberately keeps different checks. A 64-bit cmovb
            # also occurs in generic remainder lowering.
            asm = run("llvm-objdump", "-d", "--no-show-raw-insn", exe)
            code = dict(re.findall(r"^[a-f0-9]+ <_SW10invariants\d+(\D\w+)_\w+>:\n(.*?)(?=\n\n|\Z)",
                                   asm, re.M | re.S))
            select = "cmovbl" if target == "release" else "csel"
            product = r"\bmulq\s+\S+\n.*\bimulq\b" if target == "release" else r"\bumulh\b"
            for name in (*updates, "fits", "full", "budget", "deep"):
                # On AArch64, generic signed `% const` uses a guarded `b.hs slow; subs; csel`
                # fast path (1 b.hs per csel), whereas a proven bounded one-subtraction emits
                # an unconditional `subs; csel` with no `b.hs` guard (so csel count > b.hs count).
                bounded_sub = ("cmovbl" in code[name] or "cmovaeq" in code[name]) if target == "release" else (
                    code[name].count("csel") > code[name].count("\tb.hs\t")
                )
                # On x86-64 release, `cg_bounded_rem_2d` (Wave 7) also proves `full`
                # even when `opt_bounded_remainder`'s 12-slot table is full.
                expected_bounded = (
                    ("joined", "negated", "at_bound", "compound", "shadow", "fits", "full")
                    if target == "release" else
                    ("joined", "negated", "at_bound", "compound", "shadow", "fits")
                )
                assert bounded_sub == (name in expected_bounded), \
                    (target, name, code[name])
            for name in ("units", "inclusive", "negative", "strided"):
                assert bool(re.search(product, code[name])) == (name in ("units", "inclusive")), \
                    (target, name, code[name])
        if not runner or runner[0]:
            got = run(*runner, exe).splitlines()
            assert got == want, (target, got, want)
            print(f"{target} passed {len(calls)} residue invariants, backedges and proof limits")


def product_remainders(compiler, work):
    """Check bounded products, the reciprocal cutoff and unbounded backedges."""
    source = work / "products.swt"
    program = """module products
use std.io (println)
const MOD: Int = 1000000 + 3
const SMALL: Int = 97
const FIRST: Int = 2
@inline(never)
fn powers(n: Int) -> Int {
  var i = n
  var b = 37
  var v = 1000002
  while i > 0 {
    if i % 2 == 1 { v = v * b % MOD }
    b = b * b % 1000003
    i /= 2
  }
  v
}
@inline(never)
fn series(n: Int) -> Int {
  var a = [0; 33]
  a[0] = 65536
  for i in 1..=n { a[i] = (a[i - 1] * 31 + 255) % 65537 }
  a[n]
}
@inline(never)
fn crossed(seed: Int) -> Int {
  var a = 5
  var v = 0
  for i in 0..2 {
    v = a * a % 17
    if i == 0 { a = seed } else { a = 3 }
  }
  v
}
fn change(inout x: Int, y: Int) { x = y }
@inline(never)
fn escaped(seed: Int) -> Int {
  var a = 5
  var v = 0
  for _ in 2 { v = a * 37 % 17; change(inout a, seed) }
  v
}
@inline(never)
fn unknown(seed: Int) -> Int {
  var a = seed
  for _ in 3 { a = (a * 7 + 1) % 17 }
  a
}
@inline(never)
fn growing(n: Int) -> Int {
  var a = 13
  var i = FIRST
  while i <= n {
    a = a * i % SMALL
    i++
  }
  a
}
@inline(never)
fn reversed(n: Int) -> Int {
  var a = 13
  var i = 0
  while i < n {
    i = i + 1
    a = i * a % 97
  }
  a
}
@inline(never)
fn reset(n: Int) -> Int {
  var a = 13
  var i = 2
  for k in n {
    a = a * i % 97
    if k == 0 { i = -5 } else { i++ }
  }
  a
}
"""
    expressions, want = [], []
    for d in (3, 7, 10, 255, 65537, 1000003, 2147483647):
        # Hit the exact last eligible dividend and its successor. For each
        # multiplier, test both sides of the derived upper-bound check too.
        limit = ((1 << 64) - 1) // d
        for op, k in (("+", limit - d + 1), ("*", limit // (d - 1))):
            for extra in (0, 1):
                name = f"edge{len(expressions)}"
                program += (f"@inline(never)\nfn {name}() -> Int {{\n"
                            f"  var x = {d - 1}\n  x = (x {op} {k + extra}) % {d}\n  x\n}}\n")
                expressions.append(f'  println("{{{name}()}}")')
                n = d - 1 + k + extra if op == "+" else (d - 1) * (k + extra)
                want.append(str(n % d))
    source.write_text(program + "fn main() io {\n" + "\n".join(expressions) + """
  for i in 0..33 {
    let seed = 100000000 * (i - 16)
    println("{powers(i)} {series(i)} {crossed(seed)} {escaped(seed)} {unknown(seed)}")
    println("{growing(i)} {reversed(i)} {reset(i)}")
  }
}
""")
    v = 65536
    product, reset, counter = 13, 13, 2
    for i in range(33):
        seed = 100000000 * (i - 16)
        x = seed
        for _ in range(3):
            x = remainder(x * 7 + 1, 17)
        want.append(f"{1000002 * pow(37, i, 1000003) % 1000003} {v} "
                    f"{seed * seed % 17} {remainder(seed * 37, 17)} {x}")
        if i:
            product = product * i % 97
            reset = remainder(reset * counter, 97)
            counter = -5 if i == 1 else counter + 1
        want.append(f"{product} {product} {reset}")
        v = (v * 31 + 255) % 65537
    for target, flags, runner in [("debug", ["--no-opt"], []), *release_targets()]:
        exe = work / f"products-{target}"
        build(compiler, source, exe, *flags, "--strip")
        if runner and not runner[0]:
            continue
        got = run(*runner, exe).splitlines()
        assert got == want, (target, got, want)
        if target == "release" and shutil.which("objdump"):
            from test_stack_depth import x64_instructions
            for name, count in (("powers", 2), ("crossed", 0), ("escaped", 0),
                                ("unknown", 0), ("reversed", 1), ("reset", 0)):
                ops = x64_instructions(exe, name)
                assert sum(op[0] == "mul" for op in ops) == count, (name, ops)
                if name == "powers":
                    assert not any(op[0] == "jo" for op in ops), ops
                elif count:
                    product_op = next(j for j, op in enumerate(ops) if op[0] == "imul")
                    assert ops[product_op + 1][0] == "jo", ops
            # Two independent products of three factors, then their merge.
            # The ordinary scalar tail must retain its checked `imul; jo`.
            gops = x64_instructions(exe, "growing")
            gmuls = [j for j, op in enumerate(gops) if op[0] == "mul"]
            assert len(gmuls) >= 3, gops
            assert sum(op == ["imul", "%r10,%rax"] for op in gops) == 2, gops
            assert any(gops[j][0] == "imul" and j + 1 < len(gops) and gops[j + 1][0] == "jo"
                       for j in range(len(gops))), gops
            # series() keeps a single compact loop (skip_outer_dup avoids
            # duplicating small <=1024 fixed-array outer loops) with one
            # unsigned reciprocal mul (% 65537), one imul $31, and the
            # a[i - 1] bounds check eliminated (only one $0x21 bounds cmp
            # inside the loop plus the final a[n] read).
            ops = x64_instructions(exe, "series")
            muls = [i for i, op in enumerate(ops) if op[0] == "mul"]
            assert len(muls) == 1, ops
            assert ops.count(["imul", "$0x1f,%rax,%rax"]) == 1, ops
            assert sum(op[0] == "cmp" and len(op) > 1 and op[1].startswith("$0x21,")
                       for op in ops[:muls[0]]) <= 1, ops
            for i in range(len(expressions)):
                ops = x64_instructions(exe, f"edge{i}")
                # The short reciprocal needs no final shift. Above the
                # cutoff use the full reciprocal (or compact unsigned div outside loops) after a checked dividend.
                if i % 2 == 0:
                    mul = next(j for j, op in enumerate(ops) if op[0] == "mul")
                    assert ops[mul + 1][0] == "imul", (i, ops)
                else:
                    div_i = next(j for j, op in enumerate(ops) if op[0] in ("mul", "div"))
                    if ops[div_i][0] == "mul":
                        assert ops[div_i + 1][0] == "shr", (i, ops)
                    assert any(op[0] == "jo" for op in ops[:div_i]), (i, ops)
        print(f"{target} passed product remainders and reciprocal boundaries")


def batched_products(compiler, work):
    """Exercise both guards, all nine tails, both merges and the visible final index."""
    src = work / "batched.swt"
    # Returning both words keeps the kernel a leaf. Formatting inside it
    # would spill the mutable parameters and only exercise the scalar loop.
    program = ["module batched", "use std.io (println)", """fn show(pair: (Int, Int)) io {
  let (v, i) = pair
  println("{v} {i}")
}"""]
    calls, want = [], []
    for modulus in (2, 7, 256, 65537, 1000003, 1 << 21, (1 << 21) + 1, (1 << 30) - 1, 1 << 30):
        program.append(f"const D{modulus}: Int = {modulus}")
        # Derive the exact last allowed factor independently.
        limit = int((MAX / (modulus - 1)) ** (1 / 3))
        while (limit + 1) ** 3 * (modulus - 1) <= MAX:
            limit += 1
        assert limit ** 3 * (modulus - 1) <= MAX < (limit + 1) ** 3 * (modulus - 1)
        for inclusive in (True, False):
            name = f"product{modulus}_{int(inclusive)}"
            cmp = "<=" if inclusive else "<"
            product = "v * i" if inclusive else "i * v"
            divisor = f"D{modulus}" if inclusive else modulus
            program.append(f"""@inline(never)
fn {name}(v: Int, i: Int, n: Int) -> (Int, Int) {{
  while i {cmp} n {{
    v = {product} % {divisor}
    i++
  }}
  (v, i)
}}""")
            cases = [(modulus - 1, start, start + size - 1)
                     for start in (0, 1, 12, limit - 26) for size in range(30)]
            cases.extend([(-3, 2, 22), (modulus, 3, 26), (modulus + 1, 2, 18),
                          (1, -11, -1), (5, -4, 12), (1, MAX, 1), (0, MAX - 9, MAX - 1)])
            for seed, start, end in cases:
                n = end + int(not inclusive)
                calls.append(f"  show({name}({seed}, {start}, {n}))")
                v = seed
                for i in range(start, end + 1):
                    assert MIN <= v * i <= MAX
                    v = remainder(v * i, modulus)
                want.append(f"{v} {max(start, end + 1)}")
    src.write_text("\n".join([*program, "fn main() io {", *calls, "}", ""]))
    for target, flags in (("debug", ["--no-opt"]), ("release", ["--release", "--verify-codegen"])):
        exe = work / f"batched-{target}"
        build(compiler, src, exe, *flags, "--strip")
        got = run(exe).splitlines()
        assert got == want, (target, len(got), next(((calls[i], a, b) for i, (a, b)
                                                    in enumerate(zip(got, want)) if a != b), None))
        if target == "release" and platform.machine() == "x86_64" and shutil.which("objdump"):
            asm = run("objdump", "-d", exe)
            code = dict(re.findall(r"^[a-f0-9]+ <_SW7batched\d+(product\d+_\d)_\w+>:\n(.*?)(?=\n\n|\Z)",
                                   asm, re.M | re.S))
            for modulus in (7, 1000003, (1 << 21) + 1, 1 << 30):
                for inclusive in (0, 1):
                    body = code[f"product{modulus}_{inclusive}"]
                    # Dual 4-step chains (or 3-factor chains when limit fits) merged via %r10.
                    steps = re.findall(r"\badd\s+\$0x[34],%r8\b", body)
                    merges = re.findall(r"\bimul\s+%r10,%rax", body)
                    if modulus < 1 << 30:
                        assert len(steps) >= 2 and len(merges) >= 2, body
                    else:
                        assert len(steps) == 0 and len(merges) == 0, body
        print(f"{target} passed {len(calls)} batched product boundaries")

    # A failed preheader must reach the original trapping multiplication or increment.
    for seed, start, end, line in [(MAX, 2, 9, 5), (MIN, -1, 10, 5), (0, MAX, MAX, 6)]:
        src.write_text(f"""module batched
@inline(never)
fn product(v: Int, i: Int, n: Int) -> Int {{
  while i <= n {{
    v = v * i % 97
    i++
  }}
  v
}}
fn main() {{ let _ = product({seed}, {start}, {end}) }}
""")
        exe = work / "batched-trap"
        build(compiler, src, exe, "--release", "--strip")
        p = subprocess.run([exe], text=True, capture_output=True, timeout=5)
        assert p.returncode == 101 and f"integer overflow at {src}:{line} in product" in p.stderr, p


def batched_pairs(compiler, work):
    """Compare both carried words with single checked steps, including signed endpoints."""
    src = work / "pair_steps.swt"
    program = ["module pair_steps", "use std.io (println)"]
    calls, want = [], []
    moduli = (2, 7, 14, 256, 65537, 1000003, (1 << 30) - 1, 1 << 30)
    for index, modulus in enumerate(moduli * 3):
        name = f"pair{index}"
        left, right = modulus - 1, max(1, modulus - 3)
        addition = "a+b" if index % 2 else "b+a"
        divisor, seed = modulus, left
        if index >= len(moduli) * 2:
            divisor, seed = f"D{index}", f"SEED{index}"
            program.extend([f"const {divisor}: Int = {modulus}", f"const {seed}: Int = {divisor} - 1"])
        step = (f"let t = ({addition}) % {modulus}\n    a = b\n    b = t"
                if index < len(moduli) else f"a, b = b, ({addition}) % {divisor}")
        program.append(f"""@inline(never)
fn {name}(lo: Int, hi: Int) -> Int {{
  var a = {seed}
  var b = {right}
  for _i in lo..hi {{
    {step}
  }}
  a * 1073741824 + b
}}""")
        cases = [(0, n) for n in range(-1, 136)]
        cases += [(base, base + n) for n in (1, 43, 44, 45, 88, 89, 351, 352, 353, 395, 396, 397,
                                             513, 703, 704, 705)
                  for base in (MIN, -19, MAX - n)]
        cases += [(MAX, MIN), (MIN, MIN), (MAX, MAX), (1, 50001)]
        for lo, hi in cases:
            a, b = left, right
            for _ in range(lo, hi):
                a, b = b, (a + b) % modulus
            calls.append(f'  println("{{{name}({lo}, {hi})}}")')
            want.append(str(a * (1 << 30) + b))
    src.write_text("\n".join([*program, "fn main() io {", *calls, "}", ""]))
    for target, flags in (("debug", ["--no-opt"]), ("release", ["--release", "--verify-codegen"])):
        exe = work / f"pairs-{target}"
        build(compiler, src, exe, *flags, "--strip")
        got = run(exe).splitlines()
        assert got == want, (target, len(got), next(((calls[i], a, b) for i, (a, b)
                                                    in enumerate(zip(got, want)) if a != b), None))
        if target == "release" and platform.machine() == "x86_64" and shutil.which("objdump"):
            asm = run("objdump", "-d", exe)
            code = dict(re.findall(r"^[a-f0-9]+ <_SW10pair_steps[56](pair\d+)_\w+>:\n(.*?)(?=\n\n|\Z)",
                                   asm, re.M | re.S))
            for index, modulus in enumerate(moduli * 3):
                body = code[f"pair{index}"]
                for batch in (44, 352):
                    assert (f"${batch:#x},%" in body) == (modulus < 1 << 30), body
                # Both products branch to the same pair of reciprocal reductions.
                if modulus == 1000003:
                    assert len(re.findall(r"\bmulq?\s+%", body)) == 2, body
        print(f"{target} passed {len(calls)} modular pair ranges")

    # An extra assignment can make the very first sum overflow. Never
    # replace the checked operation or move the trap past the next step.
    src.write_text(f"""module pair_trap
@inline(never)
fn steps(n: Int) -> Int {{
  var a = 1
  var b = 2
  if n > 0 {{ a = {MAX} }}
  for _i in 0..n {{
    let t = (a+b) % 17
    a = b
    b = t
  }}
  b
}}
fn main() {{ let _ = steps(100) }}
""")
    exe = work / "pair-trap"
    build(compiler, src, exe, "--release", "--strip")
    p = subprocess.run([exe], text=True, capture_output=True, timeout=5)
    assert p.returncode == 101 and f"integer overflow at {src}:8 in steps" in p.stderr, p
    src.write_text(src.read_text().replace("let t = (a+b) % 17\n    a = b\n    b = t",
                                           "a, b = b, (a+b) % 17"))
    build(compiler, src, exe, "--release", "--strip")
    p = subprocess.run([exe], text=True, capture_output=True, timeout=5)
    assert p.returncode == 101 and f"integer overflow at {src}:8 in steps" in p.stderr, p

    # Similar-looking extra bindings are not necessarily snapshots of b.
    src.write_text("""module near_pair
use std.io (println)
@inline(never)
fn steps(n: Int) -> Int {
  var a = 3
  var b = 5
  for _i in 0..n {
    a, b = a, (a+b) % 17
  }
  a * 100 + b
}
@inline(never)
fn shift(n: Int) -> Int {
  var a = 3
  var b = 5
  for _i in 0..n {
    a, b = b+1, (a+b) % 17
  }
  a * 100 + b
}
fn main() io { println("{steps(127)} {shift(127)}") }
""")
    a, b = 3, 5
    for _ in range(127):
        a, b = b + 1, (a + b) % 17
    build(compiler, src, exe, "--release", "--strip")
    assert run(exe).strip() == f"{300 + (5 + 127 * 3) % 17} {100 * a + b}"

    # Signed ranges can cross zero. An inclusive loop or one with a
    # non-unit step must keep its own trip count, including at Int.max.
    src.write_text("""module carried
@inline(never)
fn sequence(lo: Int, hi: Int) -> Int {
  var a = 0
  var b = 1
  for _i in lo..hi { a, b = b, (a + b) % 997 }
  a * 1000 + b
}
@inline(never)
fn inclusive(lo: Int, hi: Int) -> Int {
  var a = 13
  var b = 0
  for _i in lo..=hi { a, b = b, (a + b) % 997 }
  a * 1000 + b
}
@inline(never)
fn stepped(lo: Int, hi: Int) -> Int {
  var a = 31
  var b = 37
  for _i in lo..hi by 3 { a, b = b, (a + b) % 997 }
  a * 1000 + b
}
""")
    checks = []
    for lo, hi in ((-207, 145), (-207, 146), (MAX-351, MAX), (MIN, MIN+44), (MAX, MAX), (0, -1)):
        for name, a, b, span in (("sequence", 0, 1, range(lo, hi)), ("inclusive", 13, 0, range(lo, hi+1)),
                                 ("stepped", 31, 37, range(lo, hi, 3))):
            for _ in span:
                a, b = b, (a + b) % 997
            checks.append(f"  assert {name}({lo}, {hi}) == {a * 1000 + b}")
    body = src.read_text() + 'test "carried residues" {\n' + "\n".join(checks) + "\n}\n"
    src.write_text(body)
    for instrument in ([], ["-g"], ["--race"], ["--sanitize"], ["--coverage"]):
        p = subprocess.run([compiler, "test", src, "--no-cache", "--release", "--json", *instrument],
                           cwd=work, capture_output=True, text=True, timeout=60)
        assert p.returncode == 0 and json.loads(p.stdout)["passed"] == 1, (instrument, p)
        if "--coverage" in instrument:
            coverage = json.loads(p.stdout)["coverage"]
            assert coverage["functions_hit"] == 3 and coverage["lines_hit"] == coverage["lines_total"], p


def strided_residues(compiler, work):
    """Check full rows across the chain/SIMD cutoffs and every scalar tail."""
    src = work / "lags.swt"
    program = ["module lags", "use std.io (println)"]
    calls, want = [], []
    for index, d in enumerate((2, 17, 256, 1000003, (1 << 30) - 1, 1 << 30, 13, 31, 256, 1000003)):
        name = f"row{index}"
        inclusive = index % 2
        separator = "..=" if inclusive else ".."
        start = "2" if index == 6 else "lag"
        seed = -1 if index == 7 else d - 1
        divisor = d
        if index % 2:
            divisor = f"D{index}"
            program.append(f"const {divisor}: Int = {d}")
        add = "table[j] + table[j-lag]" if index % 3 else "table[j-lag] + table[j]"
        # Constant and named moduli, with both exclusive and inclusive bounds.
        # The saved subscript of a chained update is the immutable induction
        # variable, so the optimizer can use the original strided loop proof.
        update = (f"table[j] += table[j-lag] %= {divisor}" if index >= 8
                  else f"table[j] = ({add}) % {divisor}")
        program.append(f"""@inline(never)
fn {name}(low: Int, n: Int, pos: Int) -> Int {{
  var table[73]
  table[0] = {seed}
  table[1] = {d-1}
  table[3] = {d-1}
  table[4] = {d-1}
  table[9] = {d-1}
  for lag in low..=low {{
    for j in {start}{separator}n {{
      {update}
    }}
  }}
  table[pos]
}}""")
        for lag in (*range(15), 18, 69, 70, 71, 72):
            if index == 6 and lag > 2:
                continue
            for end in sorted({MIN + inclusive, -1, 0, *range(lag, min(lag + 10, 74)), 16, 17, 72, 73}):
                start_index = 2 if index == 6 else lag
                table = [0] * 73
                table[0] = seed
                for i in (1, 3, 4, 9):
                    table[i] = d - 1
                for j in range(start_index, end):
                    table[j] = remainder(table[j] + table[j - lag], d)
                calls.append(f'  for i in 0..73 {{ println("{{{name}({lag}, {end-inclusive}, i)}}") }}')
                want.extend(map(str, table))
    src.write_text("\n".join([*program, "fn main() io {", *calls, "}", ""]))
    for target, flags in (("debug", ["--no-opt"]), ("scalar", ["--release", "--no-simd"]),
                          ("release", ["--release", "--verify-codegen"])):
        exe = work / f"lags-{target}"
        build(compiler, src, exe, *flags, "--strip")
        got = run(exe).splitlines()
        assert got == want, (target, len(got), next(((calls[i//73], i % 73, a, b) for i, (a, b)
                                                    in enumerate(zip(got, want)) if a != b), None))
        if target != "debug" and platform.machine() == "x86_64" and shutil.which("objdump"):
            asm = run("objdump", "-d", exe)
            code = dict(re.findall(r"^[a-f0-9]+ <_SW4lags4(row\d)_\w+>:\n(.*?)(?=\n\n|\Z)",
                                   asm, re.M | re.S))
            for index in range(10):
                body = code[f"row{index}"]
                vector = target == "release" and (index < 5 or index >= 8)
                assert ("pcmpgtd" in body) == (vector and index not in (0, 2, 8)), body
                assert bool(re.search(r"\bpand\s+%xmm2,%xmm0", body)) == (vector and index in (0, 2, 8)), body
                assert bool(re.search(r"\blea\s+\(%r\w+,%r10,1\),%rdx", body)) == vector, body
                if vector:
                    assert re.search(r"\bcmp\s+\$0xa,%r\w+\n[^\n]*\bjge\b", body), body
                    assert re.search(r"\bcmp\s+\$0x6,%r\w+\n[^\n]*\bjl\b", body), body
                    assert re.search(r"\btest\s+\$0x1,%\w+\n[^\n]*\bje\b", body), body
                    assert re.search(r"\badd\s+\(%r\w+,%rdx,8\),%rax", body), body
                    assert re.search(r"\bmov\s+%rax,\(%r\w+,%rdx,8\)", body), body
                    assert not re.search(r"\b(shufps|punpckldq|punpckhdq)\b", body), body
                    assert len(re.findall(r"\bpaddd\s+%xmm1,%xmm0", body)) == 2, body
                    assert len(re.findall(r"movdqu\s+(?:%xmm\d,)?(?:0x10)?\(%r\w+,%rcx,8\)", body)) == 6, body
                    assert re.search(r"\badd\s+\$0x4,%ecx\b", body), body
        print(f"{target} passed {len(want)} strided residue values")
    # Failed array guards must reach the first trapping source operation.
    functions = "\n".join(program)
    # One extra write, even conditional, invalidates the whole-array proof.
    # A mismatched lag can underflow the delayed index in the first iteration.
    for function, lag, end, failure in (("row2", -1, 2, "index out of bounds"),
                                        ("row2", MIN, MIN + 1, "index out of bounds"),
                                        ("row2", 2, 74, "index out of bounds"),
                                        ("row2", 3, MAX, "index out of bounds"),
                                        ("row3", 4, 73, "index out of bounds"),
                                        ("row4", 8, MAX, "index out of bounds"),
                                        ("row3", 11, 73, "index out of bounds"),
                                        ("row4", 12, 74, "index out of bounds"),
                                        ("row6", 3, 17, "index out of bounds"),
                                        ("row6", MIN, 17, "integer overflow"),
                                        ("row8", -1, 17, "index out of bounds"),
                                        ("row9", 4, 73, "index out of bounds"),
                                        ("row8", 4, 17, "integer overflow"),
                                        ("row2", 4, 17, "integer overflow")):
        text = functions
        if function in ("row2", "row8") and failure == "integer overflow":
            text = text.replace("table[9] = 255", f"if n > 5 {{ table[0] = {MAX} }}")
        update = text.index("table[j] ", text.index(f"fn {function}"))
        line = text.count("\n", 0, update) + 1
        reason = f"panic: {failure} at {src}:{line} in {function}\n"
        src.write_text(f"{text}\nfn main() {{ let _ = {function}({lag}, {end}, 0) }}\n")
        for target, flags in (("debug", ["--no-opt"]), ("release", ["--release"])):
            exe = work / f"lags-fail-{target}"
            build(compiler, src, exe, *flags, "--strip")
            p = subprocess.run([exe], text=True, capture_output=True, timeout=5)
            assert p.returncode == 101 and p.stderr.startswith(reason) and not p.stdout, p


def prefix_initializers(compiler, work):
    """A seeded prefix may read only cells written by earlier iterations."""
    src = work / "prefixes.swt"
    programs = {
        "seeded": "row[i] = row[i - 1] + 1",
        "guarded": """var x = row[i - 1] + 2
    if i >= 3 { x min= row[i - 3] + 1 }
    row[i] = x""",
        "current": "row[i] = row[i] + i",
        "future": "row[i] = row[i + 1] + i",
        "zero_lag": "row[i] = row[i - 0] + i",
        "conditional": "if i != 2 { row[i] = i }",
        "skipped": "if i == 2 { continue }\n    row[i] = i",
        "early": "if i == 2 { break }\n    row[i] = i",
        "fallback": "let x = pick(i) else { continue }\n    row[i] = x",
        "changed": "n += 1\n    row[i] = i",
        "nested_step": """var x = 0
    for j in 0..3 by row[i] + 1 { x += j }
    row[i] = x""",
        "borrowed": "row[i] = read(ref row, n) + i",
        "compound": "row[i] += i",
        "different": "row[i] = i",
        "strided": "row[i] = i",
    }
    text = """module prefixes
use std.io (println)
@inline(never)
fn read(ref row: [Int; 64], n: Int) -> Int { row[n] }
fn pick(i: Int) -> Option[Int] {
  if i == 2 { return Option.none }
  Option.some(i)
}
"""
    for name, body in programs.items():
        step = " by 2" if name == "strided" else ""
        result = "n + 1" if name == "different" else "n"
        text += f"""@inline(never)
fn {name}(n: Int) -> Int {{
  var row = [0; 64]
  for i in 1..=n{step} {{
    {body}
  }}
  row[{result}]
}}
"""
    visits = [31, 0, 1, 2, 3, 7, 24, 30, 5]
    calls = " ".join(f"{{{name}(n)}}" for name in programs)
    src.write_text(text + f'fn main() io {{\n  for n in {visits} {{ println("{calls}") }}\n}}\n')
    expected = []
    for n in visits:
        kept = 0 if n == 2 else n
        values = (n, n // 3 + 2 * (n % 3), n, n, n, kept, kept, n if n < 2 else 0,
                  kept, 0, 3 if n else 0, n, n, 0, n if n % 2 else 0)
        expected.append(" ".join(map(str, values)))
    for target, flags in (("debug", ["--no-opt", "--strip"]), ("dwarf", ["--release", "-g"]),
                          ("release", ["--release", "--strip", "--verify-codegen"])):
        exe = work / f"prefixes-{target}"
        build(compiler, src, exe, *flags)
        got = run(exe).splitlines()
        assert got == expected, (target, got, expected)
        if platform.machine() == "x86_64" and shutil.which("objdump"):
            from test_stack_depth import x64_instructions
            for name in programs:
                ops = x64_instructions(exe, f"{len(name)}{name}")
                full = any(op[:2] == ["rep", "stos"] for op in ops)
                assert full == (target != "release" or name not in ("seeded", "guarded")), (name, ops)
        print(f"{target} passed {len(programs)} prefix initialization and fallback cases")
    for n, rhs, reason in ((-1, "row[i - 1] + 1", "index out of bounds"),
                           (64, "row[i - 1] + 1", "index out of bounds"),
                           (MAX, "row[i - 1] + 1", "index out of bounds"),
                           (1, "row[i - 2] + 1", "index out of bounds"),
                           (2, "row[i - 1] + Int.max", "integer overflow")):
        test = text.split("@inline(never)\nfn guarded")[0].replace("row[i - 1] + 1", rhs)
        site = "  row[n]" if n < 0 else "    row[i] = "
        line = test.count("\n", 0, test.index(site)) + 1
        src.write_text(test + f"fn main() {{ let _ = seeded({n}) }}\n")
        for mode in ("--no-opt", "--release"):
            exe = work / "prefix-trap"
            build(compiler, src, exe, mode, "--strip")
            p = subprocess.run([exe], text=True, capture_output=True, timeout=5)
            assert p.returncode == 101 and not p.stdout, p
            assert p.stderr.startswith(f"panic: {reason} at {src}:{line} in seeded\n"), p

    # A multishot handler snapshots the stack at each perform. The array
    # must be fully initialized before calling into the handler.
    src.write_text("""module snapshots
effect Ask { fn ask(i: Int) -> Int }
fn helper(i: Int) Ask -> Int { perform Ask.ask(i) }
@inline(never)
fn snapshot_row(n: Int) Ask -> Int {
  var row = [0; 64]
  for i in 1..=n { row[i] = row[i - 1] + helper(i) }
  row[n]
}
fn main() {
  let r = handle { snapshot_row(3) } with Ask multishot {
    fn ask(i, resume) { resume(1) + resume(2) }
  }
  assert r == 36
}
""")
    exe = work / "snapshot"
    build(compiler, src, exe, "--release", "--strip")
    assert run(exe) == ""
    if platform.machine() == "x86_64" and shutil.which("objdump"):
        from test_stack_depth import x64_instructions
        ops = x64_instructions(exe, "snapshot_row")
        assert any(op[:2] == ["rep", "stos"] for op in ops), ops


def redundant_fills(compiler, work):
    """Omit redundant zero stores only after a full, still-valid initializer."""
    src = work / "fills.swt"
    text = """module fills
use std.env (arg_view)
use std.io (println)
@inline(never)
fn dirty(inout row: [Int; 64]) { row[3] = 9 }
"""
    variants = {
        "inclusive": ("0", "row[0] = 5", "1..=n", "0"),
        "exclusive": ("0", "row[0] = 5", "1..n", "0"),
        "boundary": ("0", "row[0] = 5", "64..=n", "0"),
        "oversized": ("0", "row[0] = 5", "70..=n", "0"),
        "stepped": ("0", "row[0] = 5", "1..=n by 2", "0"),
        "prior": ("0", "row[3] = 9", "1..=n", "0"),
        "nested": ("0", "if n > 0 { row[3] = 9 }", "1..=n", "0"),
        "alias": ("0", "dirty(inout row)", "1..=n", "0"),
        "rhs": ("0", "row[0] = if n > 0 { row[3] = 9; 5 } else { 5 }", "1..=n", "0"),
        "initial": ("7", "row[0] = 7", "1..=n", "0"),
        "other": ("0", "row[0] = 0", "1..=n", "i"),
    }
    for name, (seed, prior, span, value) in variants.items():
        text += f"""@inline(never)
fn {name}(n: Int) -> Int {{
  var row = [{seed}; 64]
  {prior}
  for i in {span} {{
    row[i] = {value}
  }}
  row[0] + row[3]
}}
"""
    # The prefix initializer may choose to zero *only* row[0] here.
    text += """@inline(never)
fn prefix(n: Int) -> Int {
  var row = [0; 64]
  for i in 1..=n { row[i] = 0 }
  row[n]
}
fn main() io {
  let x = arg_view(1usize) else { return }
  let n = x.parse_int().unwrap_or(0)
  let key = arg_view(2usize) else { return }
  let mode = key.parse_int().unwrap_or(0)
"""
    for number, name in enumerate([*variants, "prefix"]):
        text += f'  if mode == {number} {{ println("{{{name}(n)}}") }}\n'
    src.write_text(text + "}\n")
    for flags in (["--no-opt"], ["--release", "-g"], ["--release", "--strip", "--verify-codegen"]):
        exe = work / "fills"
        build(compiler, src, exe, *flags)
        for n in (MIN, -1, 0, 1, 2, 3, 63):
            untouched = 9 if n < 3 else 0
            conditional = untouched if n > 0 else 0
            expected = [5] * 5 + [untouched, conditional, untouched, 5 + conditional,
                                  14 if n < 3 else 7, 0 if n < 3 else 3]
            for mode, want in enumerate(expected):
                assert run(exe, str(n), str(mode)) == str(want), (flags, n, mode)
        for n in (1, 63, 7, 0):
            assert run(exe, str(n), str(len(variants))) == "0"
        for mode, limit in enumerate((64, 65, 64, 70, 65)):
            name = list(variants)[mode]
            assert run(exe, str(limit - 1), str(mode)) == "5"
            line = text.count("\n", 0, text.index("row[i] =", text.index(f"fn {name}("))) + 1
            for n in (limit, MAX):
                p = subprocess.run([exe, str(n), str(mode)], text=True, capture_output=True, timeout=5)
                assert p.returncode == 101 and not p.stdout, p
                assert p.stderr.startswith(f"panic: index out of bounds at {src}:{line} in {name}\n"), p
        if platform.machine() == "x86_64" and shutil.which("objdump"):
            from test_stack_depth import x64_instructions
            for name, branch in (("inclusive", "jge"), ("exclusive", "jg")):
                ops = x64_instructions(exe, f"{len(name)}{name}")
                has_rep = any(op[:2] == ["rep", "stos"] for op in ops)
                has_sse_zero = any(op[0] == "movups" and "%xmm0," in op[1] for op in ops)
                assert has_rep or has_sse_zero, ops
                branches = [op[0] for op in ops if op[0].startswith("j")]
                expected_branches = ["jne", branch] if (has_sse_zero and not has_rep) else [branch]
                assert (branches == expected_branches) == ("--strip" in flags), (name, flags, ops)
        print(f"{' '.join(flags)} passed zero-fill guards, mutations and exact trap locations")


def stepped_table_traps(compiler, work):
    """A stepped counter can overflow before the first failing table store."""
    src = work / "stepped_table.swt"
    text = """module stepped_table
use std.env (arg_view)
use std.io (println)
@inline(never)
fn squared(n: Int, step: Int) -> Int {
  var row = [0; 32]
  for i in 0..n by step {
    let square = i * i
    row[i] = square
  }
  row[30]
}
@inline(never)
fn doubled(n: Int, step: Int) -> Int {
  var row = [0; 32]
  for i in 0..=n by step {
    let twice = i + i
    row[i] = twice
  }
  row[30]
}
fn main() io {
  let n = (arg_view(1usize) else { return }).parse_int().unwrap_or(0)
  let step = (arg_view(2usize) else { return }).parse_int().unwrap_or(1)
  if (arg_view(3usize) else { return }).size == 1 {
    println("{squared(n, step)}")
  } else {
    println("{doubled(n, step)}")
  }
}
"""
    src.write_text(text)
    for flags in (["--no-opt"], ["--release", "-g"], ["--release", "--strip", "--verify-codegen"]):
        exe = work / "stepped_table"
        build(compiler, src, exe, *flags)
        for mode, fn, rhs, last_good, value in (("s", "squared", "i * i", 3037000499, 900),
                                                ("dd", "doubled", "i + i", MAX // 2, 60)):
            for step in (1, 2, 3, 4, 6, 30, 32, MAX):
                assert run(exe, "31", str(step), mode) == str(0 if 30 % step else value)
            for step in (1, 3, 31, 32, 33, last_good, last_good + 1, MAX - 1):
                overflow = step > last_good
                marker = rhs if overflow else "row[i] ="
                reason = "integer overflow" if overflow else "index out of bounds"
                line = text.count("\n", 0, text.index(marker, text.index(f"fn {fn}("))) + 1
                p = subprocess.run([exe, str(MAX), str(step), mode], text=True, capture_output=True, timeout=5)
                assert p.returncode == 101 and not p.stdout, (flags, step, p)
                assert p.stderr.startswith(f"panic: {reason} at {src}:{line} in {fn}\n"), (flags, step, p)
    print("stepped table loops preserve the first arithmetic or bounds failure")


def carried_rows(compiler, work):
    """Carry one cell across iterations, preserving the order of checked stores."""
    src = work / "carried.swt"
    text = """module carried
use std.env (arg_view)
use std.io (println)
@inline(never)
fn plain(n: Int) -> Int {
  var a = [0; 16]
  a[0] = 3
  var total = 0
  for i in 1..=n {
    total += a[i-1]
    a[i] = i
  }
  total
}
@inline(never)
fn coins(n: Int) -> Int {
  var table[257]
  for i in 1..=n {
    var v = table[i-1] + 1
    if i >= 4 { v min= table[i-4] + 1 }
    if i >= 7 { v min= table[i-7] + 1 }
    table[i] = v
  }
  table[n]
}
@inline(never)
fn skipped(n: Int) -> Int {
  var a = [0; 8]
  a[0] = 5
  var total = 0
  for i in 1..=n {
    total += a[i-1]
    if i == 2 { continue }
    a[i] = i
  }
  total
}
@inline(never)
fn inline_rhs(n: Int, one: Int) -> Int {
  var a = [0; 4]
  a[0] = 9223372036854775804
  for i in 1..=n {
    a[i] = a[i-1] + one
  }
  a[n]
}
@inline(never)
fn separate_rhs(n: Int, one: Int) -> Int {
  var a = [0; 4]
  a[0] = 9223372036854775804
  for i in 1..=n {
    let next = a[i-1] + one
    a[i] = next
  }
  a[n]
}
fn main() io {
  let n = (arg_view(1usize) else { return }).parse_int().unwrap_or(0)
  let k = (arg_view(2usize) else { return }).parse_int().unwrap_or(0)
  let v = match k {
    0 { plain(n) }
    1 { coins(n) }
    2 { skipped(n) }
    3 { inline_rhs(n, 1) }
    _ { separate_rhs(n, 1) }
  }
  println("{v}")
}
"""
    src.write_text(text)

    def coin_rows(n):
        table = [0] * 257
        for i in range(1, n + 1):
            v = table[i - 1] + 1
            if i >= 4:
                v = min(v, table[i - 4] + 1)
            if i >= 7:
                v = min(v, table[i - 7] + 1)
            table[i] = v
        return table[n]
    # At i=4 the destination is invalid and the addition overflows. Only
    # the separately initialized local evaluates the addition first.
    traps = [
        (16, "plain", "a[i] = i", "index out of bounds"),
        (257, "coins", "table[i] = v", "index out of bounds"),
        (8, "skipped", "a[i] = i", "index out of bounds"),
        (4, "inline_rhs", "a[i] = a[i-1]", "index out of bounds"),
        (4, "separate_rhs", "let next =", "integer overflow"),
    ]
    for flags in (["--no-opt"], ["--release", "-g"], ["--release", "--strip", "--verify-codegen"]):
        exe = work / "carried"
        build(compiler, src, exe, *flags)
        for n in (MIN, -1, 0, 1, 2, 3, 4, 15):
            assert run(exe, str(n), "0") == str(3 + sum(range(1, n)) if n > 0 else 0)
        for n in (0, 1, 2, 3, 4, 6, 7, 8, 15, 256):
            assert run(exe, str(n), "1") == str(coin_rows(n))
        for n, want in ((0, 0), (1, 5), (2, 6), (3, 6), (4, 9), (7, 24)):
            assert run(exe, str(n), "2") == str(want)
        for mode in ("3", "4"):
            assert run(exe, "3", mode) == str(MAX)
        for mode, (limit, name, marker, reason) in enumerate(traps):
            line = text.count("\n", 0, text.index(marker, text.index(f"fn {name}("))) + 1
            for n in (limit, MAX):
                p = subprocess.run([exe, str(n), str(mode)], text=True, capture_output=True, timeout=5)
                assert p.returncode == 101 and not p.stdout, (flags, n, mode, p)
                assert p.stderr.startswith(f"panic: {reason} at {src}:{line} in {name}\n"), p
        if "--strip" in flags and platform.machine() == "x86_64" and shutil.which("objdump"):
            from test_stack_depth import x64_instructions
            for name in ("plain", "coins", "inline_rhs", "separate_rhs"):
                ops = x64_instructions(exe, f"{len(name)}{name}")
                assert any(op[0] == "mov" and "(%rbp),%rdi" in op[1] for op in ops), (name, ops)
    print("inclusive previous-element carries preserve values and exact trap sites")


def partitioned_bytes(compiler, work):
    """The outer byte is in the left half even when the inner base is biased."""
    src = work / "partitioned.swt"
    source = """module partitioned
use std.env (arg_view, ArgView)
use std.io (println)
"""
    # A single addressable inner read may use the biased base. Additional
    # reads, a different receiver or a computed index require the normal path.
    variants = {
        "constant": ("let _z = s[half+j-1]", "s[i-1] == 97"),
        "reverse": ("let _z = s[half+j-1]", "97 == s[i-1]"),
        "direct": ("", "s[i-1] != s[half+j-1]"),
        "swapped": ("", "s[half+j-1] != s[i-1]"),
        "separate": ("let z = s[half+j-1]", "s[i-1] != z"),
        "extra": ("let _z = s[half+j-1]", "s[i-1] != s[(half+j-1) % #s]"),
        "mixed": ("let _z = s[half+j-1]", "s[i-1] != other[j-1]"),
    }
    for name, (read, test) in variants.items():
        param = ", other: ArgView" if name == "mixed" else ""
        before = f"{read}\n      " if read else ""
        source += f"""@inline(never)
fn {name}(s: ArgView{param}) -> Int {{
  var table[257]
  var v = 0
  let half = #s / 2
  let width = #s - half
  for j in 0..=width {{ table[j] = j }}
  for i in 1..=half {{
    var diag = table[0]
    table[0] = i
    for j in 1..=width {{
      let old = table[j]
      v = diag
      {before}if {test} {{ v++ }}
      v min= old + 1
      v min= table[j-1] + 1
      table[j] = v
      diag = old
    }}
  }}
  table[0] + table[1]*100 + table[2]*10000
}}
"""
    source += """fn main() io {
  let s = arg_view(1usize) else { return }
  let other = arg_view(2usize) else { return }
"""
    for name in variants:
        args = "s, other" if name == "mixed" else "s"
        source += f'  println("{{{name}({args})}}")\n'
    src.write_text(source + "}\n")

    def expected(name, value, other):
        data = value.encode()
        table = [0] * 257
        n = len(data)
        half, width = n // 2, n - n // 2
        right = other.encode() if name == "mixed" else data[half:]
        for j in range(width + 1):
            table[j] = j
        for i in range(1, half + 1):
            diag = table[0]
            table[0] = i
            for j in range(1, width + 1):
                old = table[j]
                diff = (data[i - 1] == 97 if name in ("constant", "reverse")
                        else data[i - 1] != right[j - 1])
                table[j] = min(diag + diff, old + 1, table[j - 1] + 1)
                diag = old
        return str(table[0] + table[1] * 100 + table[2] * 10000)

    inputs = ["", "a", "b", "ab", "ba", "aba", "aab", "baa", "abba", "abababa",
              "baaaaaa", "zzzzzzzz", "aéβ", "ba" * 256]
    for flags in (["--no-opt"], ["--release", "-g"], ["--release", "--strip", "--verify-codegen"]):
        exe = work / "partitioned"
        build(compiler, src, exe, *flags)
        for value in inputs:
            other = "ab" * (len(value.encode()) + 1)
            want = [expected(name, value, other) for name in variants]
            got = run(exe, value, other).splitlines()
            assert got == want, (flags, value, got, want)
        for value, name, marker in (("abab", "mixed", "other[j-1]"),
                                    ("z" * 513, "constant", "table[j] = j")):
            line = source.count("\n", 0, source.index(marker, source.index(f"fn {name}("))) + 1
            p = subprocess.run([exe, value, ""], text=True, capture_output=True, timeout=5)
            assert p.returncode == 101, (flags, name, p)
            if name == "mixed":
                assert p.stderr.startswith("panic: ArgView.byte_at out of bounds at <std>/env.swt:"), p
                assert f"mixed ({src}:{line})\n" in p.stderr, p
            else:
                assert p.stderr.startswith(f"panic: index out of bounds at {src}:{line} in {name}\n"), p
    print("partition-biased hoisted comparisons match the reference")


def positive_divisors(compiler, work):
    """Checked increments and positive range origins exclude both IDIV traps."""
    source = work / "positive.swt"
    source.write_text("""module positive
use std.io (println)
@inline(never)
fn advancing(n: Int, count: Int) -> Int {
  var d = 1
  var v = n
  while d <= count {
    v = n / d + n % d
    d = d + 1
  }
  v
}
@inline(never)
fn compound(n: Int, count: Int) -> Int {
  var d = 2
  var v = n
  while d <= count {
    v /= d
    d++
  }
  v %= d
  v
}
@inline(never)
fn ranged(n: Int, count: Int) -> Int {
  var v = n
  for d in 1..=count { v = n / d }
  v
}
@inline(never)
fn offsets(n: Int, count: Int) -> Int {
  var v = n
  for i in 0..count {
    v /= i + 2
    v %= 7 + i
  }
  v
}
@inline(never)
fn guarded(n: Int, d: Int) -> Int {
  if d >= 0 { return n / (2 + d) + n % (d + 2) }
  0
}
@inline(never)
fn same(d: Int) -> Int {
  if d >= 0 { d %= d + 1 }
  d
}
@inline(never)
fn rolling(v: Int, step: Int, count: Int) -> Int {
  var d = 2
  while d <= count {
    v = (v + step) % d
    d++
  }
  v
}
@inline(never)
fn endpoint(n: Int, v: Int, step: Int) -> Int {
  for i in 0..n {
    if i == 0 { return (v + step) % n }
  }
  77
}
@inline(never)
fn restored(n: Int, x: Int) -> Int {
  var result = 0
  for k in 2 {
    for i in 0..n { result += (i + k) % n }
    result += (x + k) % n
  }
  result
}
@inline(never)
fn changed(n: Int, d: Int) -> Int {
  var i = 1
  var v = 0
  while v < 2 {
    if v == 1 { i = d }
    v++
  }
  n / i
}
fn main() io {
  for n in [Int.min, -101, -1, 0, 1, 101, Int.max] {
    for i in 1..=17 {
      let step = if n > 0 { -9 } else { 7 }
      println("{advancing(n, i)} {compound(n, i)} {ranged(n, i)} {changed(n, -i - 1)} {rolling(n, step, i)}")
      println("{offsets(n, i)} {guarded(n, i - 1)} {same(i)}")
    }
    for d in [-3, 0, 1, 2, 3, 7, 50, 51, 100, 101, 102, 4611686018427387904, Int.max] {
      let step = if n > 0 { -1 } else { 1 }
      println("{endpoint(d, n, 0)} {endpoint(d, n, step)}")
    }
  }
  println("{restored(-3, -7)}")
}
""")
    def quot(x, y):
        return (x - remainder(x, y)) // y

    want = []
    for n in (MIN, -101, -1, 0, 1, 101, MAX):
        v = rolling = offset = n
        for i in range(1, 18):
            v = quot(v, i)
            q = quot(n, i)
            if i >= 2:
                rolling = remainder(rolling + (-9 if n > 0 else 7), i)
            want.append(f"{q + remainder(n, i)} {remainder(v, i + 1)} {q} {quot(n, -i - 1)} {rolling}")
            offset = remainder(quot(offset, i + 1), i + 6)
            want.append(f"{offset} {quot(n, i + 1) + remainder(n, i + 1)} {i}")
        for d in (-3, 0, 1, 2, 3, 7, 50, 51, 100, 101, 102, 1 << 62, MAX):
            # Check both sides of d and 2*d without ever forming 2*d in Sweat.
            step = -1 if n > 0 else 1
            want.append(f"{remainder(n, d)} {remainder(n + step, d)}" if d > 0 else "77 77")
    want.append(str(remainder(-7, -3) + remainder(-6, -3)))
    for target, flags, runner in [("debug", ["--no-opt"], []), *release_targets()]:
        exe = work / f"positive-{target}"
        build(compiler, source, exe, *flags, "--strip")
        if runner and not runner[0]:
            continue
        got = run(*runner, exe).splitlines()
        assert got == want, (target, got, want)
        if target == "release" and shutil.which("objdump"):
            from test_stack_depth import x64_instructions
            for name in ("advancing", "compound", "ranged", "changed", "rolling", "endpoint", "restored",
                         "offsets", "guarded", "same"):
                ops = x64_instructions(exe, name)
                assert any(op[0] == "idiv" for op in ops), (name, ops)
                assert any(op[0] == "neg" for op in ops) == (name in ("changed", "restored")), (name, ops)
                if name in ("offsets", "guarded", "same"):
                    assert any(op[0] == "jo" for op in ops), (name, ops)
                if name == "rolling":
                    names = [op[0] for op in ops]
                    start = names.index("jo") + 1
                    assert names[start:start+7] == ["mov", "sub", "cmovb", "cmp", "jae", "test", "js"], ops
                    assert start < names.index("idiv"), ops
                if name == "endpoint":
                    names = [op[0] for op in ops]
                    start = names.index("jo") + 1
                    assert names[start:start+7] == ["mov", "sub", "cmovb", "cmp", "jae", "test", "js"], ops
        print(f"{target} passed {len(want)} positive and reassigned divisor cases")


def joined_dividends(compiler, work):
    """Join value-producing arms, including their writes, before using a sign fact."""
    source = work / "joined.swt"
    source.write_text("""module joined
use std.io (println)
const DIVISOR: Int = 7
const OFFSET: Int = 12
@inline(never)
fn positive(x: Int) -> Int {
  var v = if x < 0 { OFFSET } else if x == 0 { 17 } else { x }
  v /= DIVISOR
  v
}
@inline(never)
fn mixed(x: Int) -> Int {
  var v = if x < 0 { x } else if x == 0 { 17 } else { x }
  v /= DIVISOR
  v
}
@inline(never)
fn conjunction(x: Int) -> Int {
  if x >= 0 && x < 30 && (if x == 19 { x = -13; 2 } else { 1 }) > 0 {
    x /= DIVISOR
    return x
  }
  0
}
@inline(never)
fn disjunction(x: Int) -> Int {
  if x < 0 || (if x == 19 { x = -13; 2 } else { 1 }) < 0 { return 0 }
  x % DIVISOR
}
@inline(never)
fn branch(x: Int, d: Int) -> Int {
  if d < 1 { return 0 }
  let v = if x < 0 { d - 1 } else { let twice = 2 * d; twice - 1 }
  v % d
}
@inline(never)
fn signed_branch(x: Int, d: Int) -> Int {
  if d < 1 { return 0 }
  let v = if x < 0 { x } else if x == 0 { d } else { d - 1 }
  v % d
}
@inline(never)
fn changed(x: Int) -> Int {
  var v = OFFSET
  v += if x < 0 { v = x; 0 } else { 1 }
  v %= DIVISOR
  v
}
@inline(never)
fn stepped(x: Int) -> Int {
  var v = OFFSET
  for _ in 0..1 by (if x < 0 { v = x; 2 } else { 1 }) { }
  v /= DIVISOR
  v
}
@inline(never)
fn replace(inout v: Int, x: Int) -> Int { v = x; DIVISOR }
@inline(never)
fn aliased(x: Int) -> Int {
  var v = OFFSET
  v %= replace(inout v, x)
  v
}
fn main() io {
  for x in [Int.min, -19, -7, -1, 0, 1, 7, 19, Int.max] {
    println("{positive(x)} {mixed(x)} {changed(x)} {stepped(x)} {aliased(x)}")
    println("{conjunction(x)} {disjunction(x)}")
    for d in [-1, 0, 1, 2, 7, 19, 4611686018427387903] {
      println("{branch(x, d)} {signed_branch(x, d)}")
    }
  }
}
""")
    want = []
    for x in (MIN, -19, -7, -1, 0, 1, 7, 19, MAX):
        q = (x - remainder(x, 7)) // 7
        pos = 12 if x < 0 else x or 17
        want.append(f"{pos // 7} {q if x else 2} {remainder(x if x < 0 else 13, 7)} "
                    f"{q if x < 0 else 1} {remainder(x, 7)}")
        guarded = -13 if x == 19 else max(0, x)
        want.append(f"{(guarded - remainder(guarded, 7)) // 7 if x < 30 else 0} {remainder(guarded, 7)}")
        for d in (-1, 0, 1, 2, 7, 19, (1 << 62) - 1):
            if d < 1:
                want.append("0 0")
            else:
                want.append(f"{d - 1} {remainder(x, d) if x <= 0 else d - 1}")
    for target, flags, runner in [("debug", ["--no-opt"], []), *release_targets()]:
        exe = work / f"joined-{target}"
        build(compiler, source, exe, *flags, "--strip")
        if runner and not runner[0]:
            continue
        got = run(*runner, exe).splitlines()
        assert got == want, (target, got, want)
        if target == "release" and shutil.which("objdump"):
            from test_stack_depth import x64_instructions
            for name in ("positive", "mixed", "branch", "signed_branch"):
                ops = [op[0] for op in x64_instructions(exe, name)]
                if name == "positive":
                    assert ("mul" in ops or "div" in ops) and "idiv" not in ops and "sar" not in ops, (name, ops)
                elif name == "mixed":
                    assert ("imul" in ops and "sar" in ops) or "idiv" in ops, (name, ops)
                elif name == "branch":
                    assert "cmovb" in ops and "idiv" not in ops and "jo" in ops, (name, ops)
                else:
                    assert "idiv" in ops, (name, ops)
        print(f"{target} passed {len(want)} joined signed ranges and compound updates")


def mutated_range_traps(compiler, work):
    """Each write revokes an earlier bound, including in loop tests and short-circuit operands."""
    source = work / "revoked.swt"
    preamble = """module revoked
struct Res { n: Int }
impl Drop for Res { fn drop(inout self) {} }
@inline(never)
fn check(x: Int) -> Int {
  var out = 0
"""
    loop = """if x >= 0 && x <= 100 {
    var k = 0
    while k < 2 {
      out = x * -1
      MUTATION
      k++
    }
  }"""
    cases = [loop.replace("MUTATION", stmt) for stmt in (
        "with Res(n: 1) as _ { x = Int.min }",
        "with Res(n: if k == 0 { x = Int.min; 1 } else { 0 }) as _ {}",
        'let _ = "{if k == 0 { x = Int.min; 1 } else { 0 }}"',
        "for _ in 0..1 by (if k == 0 { x = Int.min; 1 } else { 2 }) {}",
    )]
    cases.extend((
        "if x >= 0 { while x * -1 == 0 && (if out == 0 { x = Int.min; 1 } else { 0 }) > 0 { out++ } }",
        "while x >= 0 && (if x == 0 { x = Int.min; 1 } else { 0 }) > 0 { out = x * -1 }",
        "if x >= 0 && (if x == 0 { x = Int.min; 2 } else { 1 }) > 0 { out = x * -1 } else { out = 3 }",
        "if x < 0 || (if x == 0 { x = Int.min; 2 } else { 1 }) < 0 { return 0 }; out = x * -1",
        "if x >= 0 { let _ = x == 0 && (if x == 0 { x = Int.min; 1 } else { 0 }) > 0; out = x * -1 }",
        "if x >= 0 { if (if x == 0 { x = Int.min; 1 } else { 0 }) > 0 && out == 0 { out++ }; out = x * -1 }",
        "if x < 0 { return 1 } else { x = Int.min }; out = x * -1",
        "if x >= 0 { x = Int.min } else { return 1 }; out = x * -1",
        # Exhaust the Wasm range stack within a sibling branch. Its slots
        # must never replace facts saved for the alternative.
        "var y = Int.min\n  if x > 0 {\n" + "    y = 1\n" * 520 + "    out = y\n  } else { out = y * -1 }",
    ))
    targets = [("debug", ["--no-opt"], []), *release_targets()]
    targets.append(("wasm-debug", ["--no-opt", "--target", "wasm32"], targets[-1][2]))
    for name, flags, runner in targets:
        if runner and not runner[0]:
            continue
        exe = work / f"revoked-{name}"
        for i, body in enumerate(cases):
            source.write_text(preamble + f"  {body}\n  out\n}}\nfn main() {{ let _ = check(0) }}\n")
            build(compiler, source, exe, *flags, "--strip")
            result = subprocess.run([*runner, exe], text=True, capture_output=True, timeout=10)
            if name.startswith("wasm"):
                assert result.returncode != 0 and "unreachable" in result.stderr, (name, i, result)
            else:
                assert result.returncode == 101 and "panic: integer overflow" in result.stderr, (name, i, result)
        print(f"{name} passed {len(cases)} revoked range traps")


def constant_splits(compiler, work):
    """One division for a saved remainder followed by an in-place quotient."""
    source = work / "split.swt"
    divisors = (2, 3, 4, 7, 10, 128, 256, 65536, 1 << 30, (1 << 31) - 1)
    values = sorted(set(EDGES + [
        s * (d + k) for d in divisors for k in (-1, 0, 1) for s in (-1, 1)
    ]))
    code = ["module split", "use std.io (println)", "const BASE: Int = 10"]
    for d in divisors:
        kind = "var" if d == 3 else "let"
        literal = "BASE" if d == 10 else d
        code.append(f"@inline(never) fn split{d}(x: Int) -> (Int, Int) {{ "
                    f"{kind} r = x % {literal}; x /= {d}; (x, r) }}")
    code.append("""@inline(never) fn wrong_base(x: Int) -> (Int, Int) {
  let r = x % 10
  x /= 7
  (x, r)
}
@inline(never) fn wrong_value(x: Int, y: Int) -> (Int, Int) {
  let r = x % 10
  y /= 10
  (y, r)
}
@inline(never) fn count_bits(n: Int) -> Int { sum bits b=n:b }
@inline(never) fn saved_bit(x: Int) -> (Int, Int) {
  var v
  while x > 0 { let bit = x % 2; x /= 2; v += bit }
  (x, v)
}
@inline(never) fn saved_other(x: Int) -> Int {
  var v
  while x > 0 { let bit = x % 2; x /= 4; v += bit }
  v
}
@inline(never) fn saved_sum(x: Int) -> Int {
  var v
  while x > 0 { let bit = x % 2; x /= 2; v += 1 - bit }
  v
}
fn main() io {
  let values = [VALUES]
  for n in values {
    let (post, counted) = saved_bit(n)
    println("{count_bits(n)} {post} {counted} {saved_other(n)} {saved_sum(n)}")
""".replace("VALUES", ", ".join(map(str, values))))
    for i, call in enumerate([*(f"split{d}(n)" for d in divisors), "wrong_base(n)", "wrong_value(n, -31)"]):
        code.append(f'    let (q{i}, r{i}) = {call}\n    println("{{q{i}}} {{r{i}}}")')
    source.write_text("\n".join([*code, "  }", "}", ""]))
    want = []
    for n in values:
        u = max(0, n)
        c = u.bit_count()
        alternate = (u & 0x5555555555555555).bit_count()
        want.append(f"{c} {min(n, 0)} {c} {alternate} {u.bit_length() - c}")
        for d in divisors:
            r = remainder(n, d)
            want.append(f"{(n-r)//d} {r}")
        want.append(f"{(n-remainder(n, 7))//7} {remainder(n, 10)}")
        want.append(f"-3 {remainder(n, 10)}")
    for target, flags, runner in [("debug", ["--no-opt"], []), *release_targets()]:
        exe = work / f"split-{target}"
        build(compiler, source, exe, *flags, "--strip", "--verify-codegen")
        if runner and not runner[0]:
            continue
        assert run(*runner, exe).splitlines() == want, target
        if target == "release" and platform.machine() == "x86_64" and shutil.which("objdump"):
            from test_stack_depth import x64_instructions
            for name in ("saved_bit", "count_bits"):
                ops = x64_instructions(exe, name)
                assert any(op[0] == "and" for op in ops) and not any(
                    op[0] in ("shr", "sar", "popcnt") for op in ops), (name, ops)
            for d in (3, 7, 10):
                ops = x64_instructions(exe, f"split{d}")
                assert sum(op[0] == "idiv" or (op[0] == "imul" and "," not in op[1]) for op in ops) == 1, (d, ops)
        print(f"{target} passed {len(want)} constant splits and saved-bit checks")


def division_pairs(compiler, work):
    """Reuse IDIV across direct stores, register snapshots and the taken loop edge."""
    source = work / "pairs.swt"
    values = [MIN, MIN + 1, -121, -12, -1, 0, 1, 12, 121, MAX - 1, MAX]
    source.write_text("""module pairs
use std.io (println)
use std.rt (heap_live_count)
@inline(never)
fn quot_rem(a: Int, b: Int) -> (Int, Int) {
  let q = a / b
  let r = a % b
  (q, r)
}
@inline(never)
fn reverse_pair(a: Int, b: Int) -> (Int, Int) {
  var r = a % b
  a = a / b
  (a, r)
}
@inline(never)
fn updated(a: Int, b: Int) -> (Int, Int) {
  var q = 0
  var r = 0
  q += a / b
  r -= a % b
  (q, r)
}
@inline(never)
fn changed_operand(a: Int, b: Int) -> (Int, Int) {
  a = a / b
  let r = a % b
  (a, r)
}
@inline(never)
fn parallel_pair(a: Int, b: Int) -> (Int, Int, Int) {
  var q = 0
  while b != 0 {
    q += a / b
    a, b = b, a % b
    break
  }
  (q, a, b)
}
@inline(never)
fn copied_result(a: Int, b: Int) -> (Int, Int, Int) {
  let r = a % b
  let old = r
  a = a / b
  (r, old, a)
}
@inline(never)
fn overwritten(a: Int, b: Int) -> (Int, Int) {
  let q = a / b
  a = b
  let r = a % b
  (q, r)
}
@inline(never)
fn changed_divisor(a: Int, b: Int, c: Int) -> (Int, Int) {
  let q = a / b
  b = c
  let r = a % b
  (q, r)
}
@inline(never)
fn saved_divisor(p0: Int, p1: Int, p2: Int, p3: Int, p4: Int, p5: Int, p6: Int,
                 p7: Int, a: Int, b: Int) -> (Int, Int, Int) {
  let q = a / b
  let old = b
  b = a % b
  assert p0 + p1 + p2 + p3 + p4 + p5 + p6 + p7 == 36
  (q, old, b)
}
@inline(never)
fn replace(inout a: Int, b: Int) -> Int {
  let old = a
  a = b
  old
}
@inline(never)
fn called(a: Int, b: Int) -> (Int, Int, Int) {
  let q = a / b
  let old = replace(inout a, b)
  let r = a % b
  (q, old, r)
}
@inline(never)
fn many_args(p0: Int, p1: Int, p2: Int, p3: Int, p4: Int, p5: Int, p6: Int,
             p7: Int, a: Int, b: Int) -> (Int, Int) {
  let q = a / b
  let r = a % b
  assert p0 + p1 + p2 + p3 + p4 + p5 + p6 + p7 == 36
  (q, r)
}
@inline(never)
fn factors(a: Int, b: Int) -> (Int, Int) {
  var count = 0
  while 0 == a % b {
    a /= b
    let copy = String.from_int(a)
    count++
    if count == 1 { continue }
    assert copy.len() > 0usize
    if count == 4 { break }
  }
  (a, count)
}
fn main() io {
  let values = [VALUES]
  for a in values {
    for b in values {
      if b == 0 || (a == Int.min && b == -1) { continue }
      let (q, r) = quot_rem(a, b)
      let (x, y) = reverse_pair(a, b)
      let (u, v) = updated(a, b)
      let (s, t) = changed_operand(a, b)
      let (j, k) = many_args(1, 2, 3, 4, 5, 6, 7, 8, a, b)
      let (z, n) = factors(a, b)
      assert parallel_pair(a, b) == (q, b, r)
      assert copied_result(a, b) == (r, r, q)
      assert overwritten(a, b) == (q, 0)
      assert changed_divisor(a, b, 7) == (q, a % 7)
      assert saved_divisor(1, 2, 3, 4, 5, 6, 7, 8, a, b) == (q, b, r)
      assert called(a, b) == (q, a, 0)
      println("{q} {r} {x} {y} {u} {v} {s} {t} {j} {k} {z} {n}")
    }
  }
  assert heap_live_count() == 0
}
""".replace("VALUES", ", ".join(map(str, values))))
    want = []
    for a in values:
        for b in values:
            if b == 0 or (a, b) == (MIN, -1):
                continue
            r = remainder(a, b)
            q = (a - r) // b
            z, n = a, 0
            while n < 4 and z % b == 0:
                z //= b
                n += 1
            want.append(f"{q} {r} {q} {r} {q} {-r} {q} {remainder(q, b)} {q} {r} {z} {n}")
    for target, flags, runner in [("debug", ["--no-opt"], []), *release_targets()]:
        exe = work / f"pairs-{target}"
        build(compiler, source, exe, *flags, "--strip")
        if runner and not runner[0]:
            continue
        assert run(*runner, exe).splitlines() == want, target
        if target == "release" and shutil.which("objdump"):
            from test_stack_depth import x64_instructions
            separate = ("changed_operand", "overwritten", "changed_divisor", "called")
            for name in ("quot_rem", "reverse_pair", "updated", "many_args", "factors",
                         "parallel_pair", "copied_result", "saved_divisor", *separate):
                ops = x64_instructions(exe, name)
                assert sum(op[0] == "idiv" for op in ops) == (2 if name in separate else 1), (name, ops)
        print(f"{target} passed {len(want)} signed division and remainder pairs")

    # No later divide or arithmetic update may take the first trap's place.
    for i, (body, args, line, reason) in enumerate((
            ("let q = a / b\n  let r = a % b\n  q + r", "5, 0", 4, "division by zero"),
            ("let r = a % b\n  let q = a / b\n  q + r", "Int.min, -1", 4, "integer overflow"),
            ("var x = Int.max\n  x += a / b\n  let r = a % b\n  x + r", "5, 2", 5, "integer overflow"),
            ("var x = Int.min\n  let q = a / b\n  x -= a % b\n  q + x", "5, 2", 6, "integer overflow"),
            ("let r = a % b\n  let old = b\n  let q = a / b\n  r + old + q", "Int.min, -1", 4, "integer overflow"),
            ("let q = a / b\n  let old = b\n  let r = a % b\n  q + old + r", "5, 0", 4, "division by zero"),
            ("var x = Int.max\n  x += a / b\n  a, b = b, a % b\n  x + a + b", "5, 2", 5, "integer overflow"),
            ("var x = Int.min\n  let q = a / b\n  let old = a\n  x -= a % b\n  q + x + old",
             "5, 2", 7, "integer overflow"),
            ("let q = a / b\n  let x = a + 1\n  let r = a % b\n  q + x + r", "Int.max, 2", 5, "integer overflow"),
            ("while a % b == 0 {\n    a /= b\n    b = 0\n  }\n  a", "8, 2", 4, "division by zero"),
            ("while a % b == 0 {\n    a /= b\n  }\n  a", "Int.min, -1", 4, "integer overflow"),
            ("if (a * b) % 97 == 1 { return 1 }\n  0", "Int.max, 2", 4, "integer overflow"),
            ("let bad = (a * b) % 97 != -1\n  if bad { 1 } else { 0 }", "Int.min, -1", 4, "integer overflow"),
            ("var x = 2\n  var i = 4611686018427387903\n  while i <= a {\n"
             "    i++\n    x = x * i % 97\n  }\n  x + b", "Int.max, 0", 8, "integer overflow"),
            ("var x = 2\n  x = ((x * 4611686018427387904) * 0) % 17\n  x + a + b",
              "0, 0", 5, "integer overflow"),
            ("var v = b\n  for bits bit = a {\n    v += bit\n  }\n  v",
             "6, Int.max - 1", 6, "integer overflow"),
            # The step expression runs before the bit count. Its store
            # invalidates the original upper bound on the accumulator.
            ("var v = 0\n  for _j in 0..1 by (if a > 0 { v = Int.max; 1 } else { 1 }) { }\n"
             "  while a > 0 { v += a % 2; a /= 2 }\n  v", "9, 0", 6, "integer overflow"),
            ("var v = 0\n  for _j in 1 by (if a > 0 { v = Int.max; 1 } else { 1 }) { }\n"
             "  while a > 0 { let bit = a % 2; a /= 2; v += bit }\n  v", "9, 0", 6, "integer overflow"),
            ("let q = a / b\n  b = 0\n  let r = a % b\n  q + r", "5, 2", 6, "division by zero"),
            ("let t = a % 10\n  a /= b\n  t + a", "345, 0", 5, "division by zero"),
            ("var v = 0\n  for i in 3037000499..a { v = (i * i + v) % 1000003 }\n  v + b",
             "3037000501, 0", 5, "integer overflow"),
            ("var v = 2\n  for i in a { v = (v * 31 + i % 0) % 1000003 }\n  v + b",
             "1, 0", 5, "division by zero"),
    )):
        source.write_text("module pairs\n@inline(never)\nfn check(a: Int, b: Int) -> Int {\n  "
                          + body + f"\n}}\nfn main() {{ let _ = check({args}) }}\n")
        call_line = len(source.read_text().splitlines())
        for mode in ("--no-opt", "--release"):
            build(compiler, source, exe, mode, "--strip")
            p = subprocess.run([exe], text=True, capture_output=True, timeout=5)
            assert (p.returncode, p.stdout, p.stderr) == (101, "",
                f"panic: {reason} at {source}:{line} in check\n"
                f"  #0 check ({source}:{line})\n  #1 main ({source}:{call_line})\n"), (mode, i, p)


def endpoint_traps(compiler, work):
    """A lower bound is valid only inside an entered loop with a stable endpoint."""
    source = work / "endpoint_traps.swt"
    preamble = """module endpoint_traps
const MOD: Int = 97
const ZERO: Int = 0
const NEG: Int = -1
@inline(never)
fn clear(inout x: Int) { x = 0 }
@inline(never)
fn check(n: Int, x: Int) -> Int {
  var v = 0
"""
    for i, (n, x, body, reason) in enumerate((
            (0, 7, "for i in 0..=n { v += (x + i) % n }", "division by zero"),
            (0, 7, "for i in -1..n { v += (x + i) % n }", "division by zero"),
            (-1, MIN, "for _i in -2..n { v += (x + 0) % n }", "integer overflow"),
            (2, MIN, "for i in 0..n { n = -1; v += (x + i) % n }", "integer overflow"),
            (2, 7, "for i in 0..n { clear(inout n); v += (x + i) / n }", "division by zero"),
            (2, 7, "if n > 0 && (if x == 7 { n = 0; 2 } else { 1 }) > 0 { v = x / n }",
             "division by zero"),
            (2, MIN, "if n < 1 || (if x < 0 { n = -1; 2 } else { 1 }) < 0 { return 0 }; v = x % n",
             "integer overflow"),
            (-1, MIN, "if n != 0 { v = x / n }", "integer overflow"),
            (-1, MIN, "if !(0 == n) && x % n == 0 { v++ }", "integer overflow"),
            (0, MAX, "v = 3 * (x / n) + 1", "division by zero"),
            (1, 7, "if !(n == 0) && (if x == 7 { n = 0; 2 } else { 1 }) > 0 { v = x / n }",
             "division by zero"),
            (1, 7, "if n != 0 { clear(inout n); v = x / n }", "division by zero"),
            (0, 7, "for k in 2 { for i in 0..n { v += (i + k) % n }; v += (x + k) % n }", "division by zero"),
            (2, MAX, "for i in 1..n { v += (x + i) % n }", "integer overflow"),
            (0, MAX, "for _i in 0..=n { v += (x + 1) % n }", "integer overflow"),
            (MAX, 0, "for i in 9223372036854775806..n { v += (i + 2) % n }", "integer overflow"),
            (0, -17, "var j; j = x; if j < n && (j + 2) % n == 0 { v++ }", "division by zero"),
            (7, -17, "var j = 1; for i in n { v += (x + i) % j; j = 0 }", "division by zero"),
            (12, 7, "var i = 1; while i < n { x = x * i % ZERO; i++ }; v = x", "division by zero"),
            (12, MIN, "var i = 1; while i < n { x = x * i % NEG; i++ }; v = x", "integer overflow"),
            (12, MAX, "var i = 2; while i < n { x = x * i % MOD; i++ }; v = x", "integer overflow"),
            (12, 7, "var MOD = 97; for i in n { v = (v + i) % MOD; MOD = 0 }", "division by zero"),
            (MAX, 7, "if n >= 0 { x /= n + 2 }; v = x", "integer overflow"),
            (MAX, 7, "if n >= 0 { v = x % (2 + n) }", "integer overflow"),
            (MAX, 0, "if n >= 0 { v = (7 / x) / (n + 1) }", "division by zero"),
            (MAX, 2, "for i in 9223372036854775806..n { x %= i + 2 }; v = x", "integer overflow"),
            (-2, 7, "x /= n + 2; v = x", "division by zero"),
            (-3, MIN, "x %= 2 + n; v = x", "integer overflow"),
            (2, 7, "if n >= 0 { v = (if x > 0 { n = -2; x } else { 0 }) / (n + 2) }", "division by zero"),
            (2, MIN, "if n >= 0 { n = -3; x /= n + 2 }; v = x", "integer overflow"),
            (1, 7, "var d = 0; while n > 0 { d = -2; break }; x /= d + 2; v = x", "division by zero"),
    )):
        source.write_text(preamble + f"  {body}\n  v\n}}\nfn main() {{ let _ = check({n}, {x}) }}\n")
        for target, flags in (("debug", ["--no-opt"]), ("release", ["--release", "--strip"])):
            exe = work / f"endpoint-{target}"
            build(compiler, source, exe, *flags)
            p = subprocess.run([exe], text=True, capture_output=True, timeout=5)
            line = preamble.count("\n") + 1
            assert (p.returncode, p.stdout, p.stderr) == (101, "",
                f"panic: {reason} at {source}:{line} in check\n"
                f"  #0 check ({source}:{line})\n  #1 main ({source}:{line + 3})\n"), (target, i, p)


def division_traps(compiler, work):
    source = work / "trap.swt"
    for target, flags, runner in release_targets():
        if runner and not runner[0]:
            continue
        exe = work / f"trap-{target}"
        cases = [(f"var n = {lhs}; n {op} {rhs}; let _ = n", reason)
                 for lhs, rhs, reason in (("7u64", "0u64", "division by zero"),
                                          ("-128i8", "-1i8", "integer overflow"),
                                          ("Int.min", "-1", "integer overflow"))
                 for op in ("/=", "%=")]
        cases.extend((f"let n = {n}; let _ = (n {op} {delta}) % {d}", "integer overflow")
                     for n, op, delta, d in (("Int.max", "+", "1", "7"),
                                             ("Int.min", "-", "1", "10"),
                                             ("255u8", "+", "1u8", "7u8"),
                                             ("0u64", "-", "1u64", "7u64")))
        cases.extend((f"let n = Int.max; if (n + 1) {op} == 0 {{ return }}", "integer overflow")
                     for op in ("% 2", "& 255"))
        cases.append(("var n = 0; for _ in 0..2 { n = (n + 1) % 7; n = Int.max }; let _ = n",
                      "integer overflow"))
        cases.extend((body, "integer overflow") for body in (
            "var a = 2; var i = 100; while i < 102 { a = (a + 1) % 7; if i == 100 { a = Int.max }; i++ }",
            "var a = 2; a = a * 9223372036854775807 % 17",
            "var a = 2; a = (a * 4611686018427387904 + 0) % 17",
            "var a = 2; for i in 2 { a = a * 7 % 17; if i == 0 { a = Int.max } }",
            "var a = [0; 2]; var n = Int.max; a[0] = a[n + 1] * a[2] % 17",
        ))
        cases.append(("var a = [0; 2]; var n = Int.max; a[0] = a[2] * a[n + 1] % 17",
                      "index out of bounds"))
        cases.append(("var d = 2; var v = Int.max; while d < 5 { v = (v + 1) % d; d++ }",
                      "integer overflow"))
        cases.append(("var d = 2; var v = 0; while v < 2 { v = (v + 1) % d; d = 0 }",
                      "division by zero"))
        cases.append(("var t = [0; 2]; for i in 0..3 { t[0] = (t[0] + t[i]) % 7 }",
                      "index out of bounds"))
        cases.append(("var t = [0; 2]; var n = Int.max; t[0] = (t[0] + t[n + 1]) % 7",
                      "integer overflow"))
        for op in ("/=", "%="):
            cases.append((f"var n = 7; n {op} (if n > 0 {{ n = Int.min; -1 }} else {{ 1 }})",
                          "integer overflow"))
            cases.append((f"var n = 7; var d = if n > 0 {{ 0 }} else {{ 3 }}; n {op} d",
                          "division by zero"))
            for rhs, reason in ((0, "division by zero"), (-1, "integer overflow")):
                cases.append((f"var d = 1; var k = 0; while k < 2 {{ var n = Int.min; "
                              f"n {op} d; d = {rhs}; k++ }}", reason))
            cases.append((f"var d = 9223372036854775807; var n = 5; n {op} d; d++",
                          "integer overflow"))
        for body, reason in cases:
            source.write_text(f"fn main() {{ {body} }}\n")
            build(compiler, source, exe, *flags)
            result = subprocess.run([*runner, exe], text=True, capture_output=True, timeout=10)
            expected = "unreachable" if target == "wasm32" else f"panic: {reason}"
            assert result.returncode != 0 and expected in result.stderr, (target, body, result.stderr)


def benchmark(compiler, work):
    source = work / "reference.rs"
    source.write_text(RUST)
    print(run("rustc", "--version"))
    rust, sweat = work / "rust", work / "sweat"
    run("rustc", "-O", "-C", "strip=symbols", source, "-o", rust)
    build(compiler, "checked_math_bench.swt", sweat, "--release", "--strip")
    native = work / "rust-native"
    run("rustc", "-O", "-Ctarget-cpu=native", "-Cstrip=symbols", source, "-o", native)
    order = [sweat, rust, native]
    results = {exe: [] for exe in order}
    for i in range(22):
        order = order[1:] + order[:1]
        for exe in order:
            ns, checksum = map(int, run(exe).split())
            assert ns > 0 and checksum == 7273608827842315011, (exe, ns, checksum)
            if i:
                results[exe].append(ns)
    for exe, samples in results.items():
        print(f"{exe.name} {statistics.median(samples)/2000000:.3f} ns/pair, "
              f"{exe.stat().st_size:,} executable bytes, raw ns {samples}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--bench", action="store_true", help="compare against rustc -O")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Python assertions required")
    with tempfile.TemporaryDirectory() as tmp:
        regression(args.compiler.resolve(), Path(tmp))
        product_offsets(args.compiler.resolve(), Path(tmp))
        register_products(args.compiler.resolve(), Path(tmp))
        magnitudes(args.compiler.resolve(), Path(tmp))
        constant_division(args.compiler.resolve(), Path(tmp))
        remainder_comparisons(args.compiler.resolve(), Path(tmp))
        signed_intervals(args.compiler.resolve(), Path(tmp))
        additive_remainders(args.compiler.resolve(), Path(tmp))
        bounded_remainders(args.compiler.resolve(), Path(tmp))
        residue_invariants(args.compiler.resolve(), Path(tmp))
        product_remainders(args.compiler.resolve(), Path(tmp))
        batched_products(args.compiler.resolve(), Path(tmp))
        batched_pairs(args.compiler.resolve(), Path(tmp))
        strided_residues(args.compiler.resolve(), Path(tmp))
        prefix_initializers(args.compiler.resolve(), Path(tmp))
        redundant_fills(args.compiler.resolve(), Path(tmp))
        stepped_table_traps(args.compiler.resolve(), Path(tmp))
        carried_rows(args.compiler.resolve(), Path(tmp))
        partitioned_bytes(args.compiler.resolve(), Path(tmp))
        positive_divisors(args.compiler.resolve(), Path(tmp))
        joined_dividends(args.compiler.resolve(), Path(tmp))
        mutated_range_traps(args.compiler.resolve(), Path(tmp))
        constant_splits(args.compiler.resolve(), Path(tmp))
        division_pairs(args.compiler.resolve(), Path(tmp))
        endpoint_traps(args.compiler.resolve(), Path(tmp))
        division_traps(args.compiler.resolve(), Path(tmp))
        if args.bench:
            benchmark(args.compiler.resolve(), Path(tmp))
