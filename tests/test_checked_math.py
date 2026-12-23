"""Checked Int operations and constant division against Python and optional optimized Rust."""
import argparse
import json
from pathlib import Path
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
fn main() io {
  let arg = arg_view(1usize) else { return }
  let s = arg_view(2usize) else { return }
  let mode = arg.parse_int().unwrap_or(-1)
  if mode == 1 { let _ = outer(Int.min) }
  if mode == 2 { let _ = mag0(Int.min) }
  if mode == 3 { let _ = outer(s[-1]) }
  if mode == 4 { let _ = changed(s) }
  if mode == 5 { let _ = Int.min.abs() }
  var n = 0
  assert outer(once(inout n)) == 7 && n == 1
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
        modes = [(["--no-opt", "--strip"], False), ([], False), (["--strip"], True)]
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
                                        ("abs", "main")]):
                p = subprocess.run([*runner, exe, str(i), "abcd"], capture_output=True, text=True, timeout=10)
                assert not p.stdout and p.returncode == (101 if frames else 0), (target, mode, i, p)
                if not frames:
                    assert not p.stderr, p
                else:
                    reason = "ArgView.byte_at out of bounds" if i in (3, 4) else "integer overflow"
                    assert p.stderr.startswith(f"panic: {reason} at "), p
                    assert tuple(s.split()[1] for s in p.stderr.splitlines()[1:]) == frames, p
                assert traces.setdefault(i, p.stderr) == p.stderr, (target, mode, traces[i], p.stderr)
        print(f"{target} checked {len(forms)} magnitude forms in {len(modes)} modes, {len(traces)} runtime cases each")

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
    for target, flags, runner in [("debug", ["--no-opt"], []), *release_targets()]:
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
        if target == "release" and shutil.which("objdump"):
            from test_stack_depth import x64_instructions
            for name in ("byte_product", "indexed_product"):
                ops = x64_instructions(exe, f"{len(name)}{name}")
                assert any(op[0] == "mul" for op in ops) and not any(op[0] == "jo" for op in ops), ops
            for name in ("recurrence", "rows", "accumulate", "indexed", "signed_seed",
                         "index_write", "escaped", "rewritten", "wider"):
                ops = x64_instructions(exe, f"{len(name)}{name}")
                bounded = name in ("recurrence", "rows", "accumulate", "indexed")
                assert (["cmovb", "%ecx,%eax"] in ops) == bounded, (name, ops)
                if bounded:
                    assert not any(op[0] in ("mul", "imul", "div", "idiv") for op in ops), (name, ops)
                if name == "indexed":
                    # Even with the byte base hoisted, the sums are <= 509
                    # and <= 508. Both reductions need only one subtraction.
                    assert ops.count(["sub", "$0xff,%eax"]) == 2, ops
                    assert ops.count(["cmovb", "%ecx,%eax"]) == 2, ops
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
            if name == "joined":
                x = a + b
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
            a = saved % 1000003
            b = (b + a) % 1000003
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
                assert (select in code[name]) == (name in ("joined", "at_bound", "compound", "shadow", "fits")), \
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
  var i = 2
  while i <= n {
    a = a * i % 97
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
            # growing() is versioned by opt_mod_prod_batch: under the preheader
            # max_n guard it runs a 2-way paired unsigned-magic fast loop (no jo
            # needed), and its scalar tail retains checked `imul; jo` + unsigned mul.
            gops = x64_instructions(exe, "growing")
            gmuls = [j for j, op in enumerate(gops) if op[0] == "mul"]
            assert len(gmuls) >= 1, gops
            assert any(gops[j][0] == "imul" and j + 1 < len(gops) and gops[j + 1][0] == "jo"
                       for j in range(len(gops))), gops
            # series() is versioned by the inclusive-for hoisted path
            # (opt_analyze_inclusive_for_loop, codegen Pass 3): under the
            # entry guard n <=u 32 (the array has 33 elements) it runs a
            # bounds-check-free fast copy of the body, and the guard's jb
            # otherwise branches to a slow copy replaying the original
            # checked loop verbatim. Each copy holds exactly one unsigned
            # reciprocal mul (% 65537) and one imul $31, and the copies are
            # mutually exclusive (each loops only to itself), so two static
            # muls still execute one per iteration -- this is loop
            # versioning, not a missed strength reduction. Pin that shape:
            # no $0x21 bounds cmp before the first mul (fast copy), both
            # bounds cmps between the muls (slow copy only).
            ops = x64_instructions(exe, "series")
            muls = [i for i, op in enumerate(ops) if op[0] == "mul"]
            assert len(muls) == 2, ops
            assert ["mov", "$0x20,%ecx"] in ops[:muls[0]] and \
                any(op[0] == "jb" for op in ops[:muls[0]]), ops
            assert not any(op[0] == "cmp" and len(op) > 1 and op[1].startswith("$0x21,")
                           for op in ops[:muls[0]]), ops
            assert sum(op[0] == "cmp" and len(op) > 1 and op[1].startswith("$0x21,")
                       for op in ops[muls[0]:muls[1]]) == 2, ops
            assert ops[:muls[0]].count(["imul", "$0x1f,%rax,%rax"]) == 1, ops
            assert ops[muls[0]:muls[1]].count(["imul", "$0x1f,%rax,%rax"]) == 1, ops
            for i in range(len(expressions)):
                ops = x64_instructions(exe, f"edge{i}")
                # The short reciprocal needs no final shift. Above the
                # cutoff use the full reciprocal after a checked dividend.
                mul = next(j for j, op in enumerate(ops) if op[0] == "mul")
                assert ops[mul + 1][0] == ("shr" if i % 2 else "imul"), (i, ops)
                if i % 2:
                    assert any(op[0] == "jo" for op in ops[:mul]), (i, ops)
        print(f"{target} passed product remainders and reciprocal boundaries")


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
        v = rolling = n
        for i in range(1, 18):
            v = quot(v, i)
            q = quot(n, i)
            if i >= 2:
                rolling = remainder(rolling + (-9 if n > 0 else 7), i)
            want.append(f"{q + remainder(n, i)} {remainder(v, i + 1)} {q} {quot(n, -i - 1)} {rolling}")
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
            for name in ("advancing", "compound", "ranged", "changed", "rolling", "endpoint", "restored"):
                ops = x64_instructions(exe, name)
                assert any(op[0] == "idiv" for op in ops), (name, ops)
                assert any(op[0] == "neg" for op in ops) == (name in ("changed", "restored")), (name, ops)
                if name == "rolling":
                    names = [op[0] for op in ops]
                    assert names.index("jo") < names.index("jb") < names.index("idiv"), ops
                if name == "endpoint":
                    names = [op[0] for op in ops]
                    start = names.index("jo") + 1
                    assert names[start:start+6] == ["cmp", "jb", "jl", "sub", "cmp", "jb"], ops
        print(f"{target} passed {len(want)} positive and reassigned divisor cases")


def division_pairs(compiler, work):
    """Both IDIV results survive stores, updates, and only the taken loop edge."""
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
            for name in ("quot_rem", "reverse_pair", "updated", "many_args", "factors", "changed_operand"):
                ops = x64_instructions(exe, name)
                assert sum(op[0] == "idiv" for op in ops) == (2 if name == "changed_operand" else 1), (name, ops)
        print(f"{target} passed {len(want)} signed division and remainder pairs")

    # No later divide or arithmetic update may take the first trap's place.
    for i, (body, args, line, reason) in enumerate((
            ("let q = a / b\n  let r = a % b\n  q + r", "5, 0", 4, "division by zero"),
            ("let r = a % b\n  let q = a / b\n  q + r", "Int.min, -1", 4, "integer overflow"),
            ("var x = Int.max\n  x += a / b\n  let r = a % b\n  x + r", "5, 2", 5, "integer overflow"),
            ("var x = Int.min\n  let q = a / b\n  x -= a % b\n  q + x", "5, 2", 6, "integer overflow"),
            ("while a % b == 0 {\n    a /= b\n    b = 0\n  }\n  a", "8, 2", 4, "division by zero"),
            ("while a % b == 0 {\n    a /= b\n  }\n  a", "Int.min, -1", 4, "integer overflow"),
            ("if (a * b) % 97 == 1 { return 1 }\n  0", "Int.max, 2", 4, "integer overflow"),
            ("let bad = (a * b) % 97 != -1\n  if bad { 1 } else { 0 }", "Int.min, -1", 4, "integer overflow"),
            ("var x = 2\n  var i = 4611686018427387903\n  while i <= a {\n"
             "    i++\n    x = x * i % 97\n  }\n  x + b", "Int.max, 0", 8, "integer overflow"),
            ("var x = 2\n  x = ((x * 4611686018427387904) * 0) % 17\n  x + a + b",
              "0, 0", 5, "integer overflow"),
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
            (0, 7, "for k in 2 { for i in 0..n { v += (i + k) % n }; v += (x + k) % n }", "division by zero"),
            (2, MAX, "for i in 1..n { v += (x + i) % n }", "integer overflow"),
            (0, MAX, "for _i in 0..=n { v += (x + 1) % n }", "integer overflow"),
            (MAX, 0, "for i in 9223372036854775806..n { v += (i + 2) % n }", "integer overflow"),
            (0, -17, "var j; j = x; if j < n && (j + 2) % n == 0 { v++ }", "division by zero"),
            (7, -17, "var j = 1; for i in n { v += (x + i) % j; j = 0 }", "division by zero"),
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
        magnitudes(args.compiler.resolve(), Path(tmp))
        constant_division(args.compiler.resolve(), Path(tmp))
        remainder_comparisons(args.compiler.resolve(), Path(tmp))
        additive_remainders(args.compiler.resolve(), Path(tmp))
        bounded_remainders(args.compiler.resolve(), Path(tmp))
        residue_invariants(args.compiler.resolve(), Path(tmp))
        product_remainders(args.compiler.resolve(), Path(tmp))
        positive_divisors(args.compiler.resolve(), Path(tmp))
        division_pairs(args.compiler.resolve(), Path(tmp))
        endpoint_traps(args.compiler.resolve(), Path(tmp))
        division_traps(args.compiler.resolve(), Path(tmp))
        if args.bench:
            benchmark(args.compiler.resolve(), Path(tmp))
