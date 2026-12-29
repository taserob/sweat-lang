"""Lossless-only `as` casts (`expr as Type`, SPEC section 12.7).

Unlike Rust, Sweat `as` never truncates, wraps, or rounds: a cast is
accepted only when every source value is exactly representable in the
target type (widening integers, exact int-to-float, `F32` to `F64`, or
identity). Lossy pairs are `E0602`; the remedy is a manual range test
plus the truncating `std.rt.to_*` conversions. `300 as U8` keeps the
literal-range `E0601`. Casts cannot appear in patterns or field names
(`E0200`), and a cast in a `with` head must be parenthesized.
"""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile


def run(compiler, *args, timeout=120):
    return subprocess.run([str(compiler), *map(str, args)], capture_output=True,
                          text=True, timeout=timeout)


def check_diags(compiler, path):
    p = run(compiler, "check", path, "--json", "--no-cache")
    diags = []
    for line in (p.stdout + p.stderr).splitlines():
        line = line.strip()
        if line.startswith("{"):
            diags.append(json.loads(line))
    return p.returncode, diags


def run_program(compiler, temp, name, src):
    path = temp / f"{name}.swt"
    path.write_text(src)
    p = run(compiler, "run", path)
    assert p.returncode == 0, (name, p.stdout, p.stderr)
    return p.stdout.strip().splitlines()


def expect_code(compiler, temp, name, src, code, *substrs):
    path = temp / f"{name}.swt"
    path.write_text(src)
    rc, diags = check_diags(compiler, path)
    assert rc != 0, (name, src, diags)
    hits = [d for d in diags if d.get("code") == code]
    assert hits, (name, code, diags)
    msg = hits[0]["message"]
    for s in substrs:
        assert s in msg, (name, s, msg)
    return msg


def test_run_allowed(compiler, temp):
    lines = run_program(compiler, temp, "allowed", (
        "module allowed\n"
        "use std.rt (to_int)\n"
        "fn at(xs: [Int; 3], i: U32) -> Int {\n"
        "  xs[i as USize]\n"
        "}\n"
        "fn main() io {\n"
        "  let a = (-300i32) as Int\n"
        "  let b = (-1i8) as Int\n"
        "  let c = 4294967295u32 as Int\n"
        "  let d = 255u8 as I32\n"
        "  let e = 18446744073709551615u64 as USize\n"
        "  let e2 = e as U64\n"
        "  let f = (1.5f32) as F64\n"
        "  let u = 5u8\n"
        "  let g = -u as Int\n"
        "  let h = -2147483648i32\n"
        "  let i2 = h as Int.abs()\n"
        "  let j = 1 as U8\n"
        "  let k = 1i32 as Int\n"
        "  let v8 = 7i8\n"
        "  let w8 = v8 as I8\n"
        "  let xs = [10, 20, 30]\n"
        "  print(\"{a}\")\n"
        "  print(\"{b}\")\n"
        "  print(\"{c}\")\n"
        "  print(\"{to_int(d)}\")\n"
        "  print(\"{e2}\")\n"
        "  print(\"{f}\")\n"
        "  print(\"{g}\")\n"
        "  print(\"{i2}\")\n"
        "  print(\"{to_int(j)}\")\n"
        "  print(\"{k}\")\n"
        "  print(\"{to_int(w8)}\")\n"
        "  print(\"{at(xs, 1u32)}\")\n"
        "}\n"
    ))
    assert lines == [
        "-300", "-1", "4294967295", "255", "18446744073709551615",
        "1.500000", "-5", "2147483648", "1", "1", "7", "20",
    ], lines


def test_check_rejected(compiler, temp):
    narrow = ("narrowing", "never truncates", "range-test")
    inexact = ("exactly", "range-test")
    cases = [
        ("u64_int", "module p\nfn f(x: U64) -> Int {\n  x as Int\n}\n", narrow),
        ("int_f64", "module p\nfn f(x: Int) -> F64 {\n  x as F64\n}\n", inexact),
        ("i32_f32", "module p\nfn f(x: I32) -> F32 {\n  x as F32\n}\n", inexact),
        ("i32_u32", "module p\nfn f(x: I32) -> U32 {\n  x as U32\n}\n", narrow),
        ("u32_i32", "module p\nfn f(x: U32) -> I32 {\n  x as I32\n}\n", narrow),
        ("int_i32", "module p\nfn f(x: Int) -> I32 {\n  x as I32\n}\n", narrow),
        ("f64_int", "module p\nfn f(x: F64) -> Int {\n  x as Int\n}\n", ("float", "range-test")),
        ("f64_f32", "module p\nfn f(x: F64) -> F32 {\n  x as F32\n}\n", inexact),
        ("string_int", "module p\nfn f(x: String) -> Int {\n  x as Int\n}\n", ("numeric",)),
        ("bool_int", "module p\nfn f(x: Bool) -> Int {\n  x as Int\n}\n", ("numeric",)),
        ("char_int", "module p\nfn f(x: Char) -> Int {\n  x as Int\n}\n", ("numeric",)),
        ("rawptr_int", "module p\nfn f(x: RawPtr) -> Int {\n  x as Int\n}\n", ("numeric",)),
        ("identity_bool", "module p\nconst A: Bool = true as Bool\n", ("numeric",)),
        ("identity_generic",
         "module p\nfn f[T](x: T) -> T { x as T }\nfn main() { let _ = f(\"abc\") }\n",
         ("numeric",)),
        ("identity_list",
         "module p\nfn f(x: List[Int]) -> List[Int] { x as List[Int] }\n",
         ("numeric",)),
        ("enum_int",
         "module p\nenum E {\n  a\n  b\n}\nfn f(x: E) -> Int {\n  x as Int\n}\n",
         ("numeric",)),
        # Generic bodies are checked per instantiation (the language's
        # existing model): `T as Int` at T=U64 is the narrowing reject.
        ("generic_int",
         "module p\nfn f[T](x: T) -> Int {\n  x as Int\n}\nfn main() io {\n  print(\"{f(1u64)}\")\n}\n",
         ("narrowing",)),
    ]
    for name, src, substrs in cases:
        expect_code(compiler, temp, name, src, "E0602", *substrs)
    # A literal that does not fit the target keeps the E0601 range error.
    path = temp / "lit_range.swt"
    path.write_text("module p\nfn f() -> U8 {\n  300 as U8\n}\n")
    rc, diags = check_diags(compiler, path)
    assert rc != 0, diags
    assert any(d.get("code") == "E0601" and "out of range" in d["message"] for d in diags), diags
    assert not any(d.get("code") == "E0602" for d in diags), diags
    # A cast is not a place: `x as I8 = 5` stays E0660.
    expect_code(compiler, temp, "cast_assign",
                "module p\nfn f() -> I8 {\n  var x = 1i8\n  x as I8 = 5i8\n  x\n}\n",
                "E0660")


def test_const_and_comptime(compiler, temp):
    lines = run_program(compiler, temp, "consts", (
        "module consts\n"
        "const A: Int = (41i32) as Int\n"
        "const B: F64 = (3i32) as F64\n"
        "fn f() -> Int {\n"
        "  let v = comptime { 41i32 as Int }\n"
        "  v\n"
        "}\n"
        "fn main() io {\n"
        "  print(\"{A}\")\n"
        "  print(\"{B}\")\n"
        "  print(\"{f()}\")\n"
        "}\n"
    ))
    assert lines == ["41", "3.000000", "41"], lines


def test_legitimate_as_preserved(compiler, temp):
    path = temp / "aliases.swt"
    path.write_text(
        "module p\n"
        "use std.rt (to_int as ti)\n"
        "use std.rt as rt\n"
        "struct Lock { id: Int }\n"
        "fn f(x: U64) -> Int {\n"
        "  with Lock(id: 50) as lk {\n"
        "    ti(x) + rt.to_int(x) + lk.id\n"
        "  }\n"
        "}\n"
    )
    rc, diags = check_diags(compiler, path)
    errors = [d for d in diags if d.get("severity") == "error"]
    assert rc == 0, (rc, diags)
    assert not errors, diags


def test_with_heads(compiler, temp):
    # Parenthesized casts and casts inside call arguments work in a
    # `with` head; a bare cast head is rejected for ambiguity.
    path = temp / "with_casts.swt"
    path.write_text(
        "module p\n"
        "struct Lock { id: Int }\n"
        "fn make_lock(v: Int) -> Lock { Lock(id: v) }\n"
        "fn f(x: I32) -> Int {\n"
        "  with (x as Int) as n {\n"
        "    with make_lock(x as Int) as lk {\n"
        "      n + lk.id\n"
        "    }\n"
        "  }\n"
        "}\n"
    )
    rc, diags = check_diags(compiler, path)
    errors = [d for d in diags if d.get("severity") == "error"]
    assert rc == 0, (rc, diags)
    assert not errors, diags
    expect_code(compiler, temp, "with_bare_cast",
                "module p\nfn f(x: I32) -> Int {\n  with x as Int as n {\n    n\n  }\n}\n",
                "E0200", "parenthes")


def test_pattern_cast_rejected(compiler, temp):
    expect_code(compiler, temp, "pat_cast",
                "module p\nfn f(x: Int) -> Int {\n  match x {\n    1 as Int => 2\n    _ => 3\n  }\n}\n",
                "E0200", "cannot appear here")


def test_conversion_semantics(compiler, temp):
    # The conversions the E0602 remedy points at: unchecked narrowing.
    path = temp / "conv.swt"
    path.write_text(
        "module conv\n"
        "use std.rt (to_int, to_i32, to_u8, to_u16, to_u64, to_usize, to_isize, to_char, f64_to_int)\n"
        "fn main() io {\n"
        "  print(\"{to_int(to_u8(300))} {to_int(to_u8(-1))} {to_int(to_u16(65537))}\")\n"
        "  print(\"{to_i32(4294967297i64)} {to_int(18446744073709551615u64)} {to_u64(-1)}\")\n"
        "  print(\"{to_int(-300i32)} {to_int(-1i8)} {to_int(255u8)} {to_int(true)} {to_int('A')}\")\n"
        "  print(\"{to_int(to_char(-1))} {f64_to_int(1.9)} {f64_to_int(-1.9)}\")\n"
        "}\n"
    )
    p = run(compiler, "run", path)
    assert p.returncode == 0, (p.stdout, p.stderr)
    assert p.stdout.strip().splitlines() == [
        "44 255 1",
        "1 -1 18446744073709551615",
        "-300 -1 255 1 65",
        "65533 1 -1",
    ], p.stdout


def test_checked_narrowing_example(compiler, temp):
    # The documented safe pattern: range-check first, convert inside.
    path = temp / "checked.swt"
    path.write_text(
        "module conv\n"
        "use std.rt (to_u8)\n"
        "fn byte_checked(v: Int) -> Option[U8] {\n"
        "  if v >= 0 && v <= 255 { Option.some(to_u8(v)) } else { Option.none }\n"
        "}\n"
        "fn show(v: Int) -> String {\n"
        "  match byte_checked(v) {\n"
        "    .some(b) { \"some {b}\" }\n"
        "    .none { \"none\" }\n"
        "  }\n"
        "}\n"
        "fn main() io {\n"
        "  print(show(300))\n"
        "  print(show(44))\n"
        "  print(show(-1))\n"
        "}\n"
    )
    p = run(compiler, "run", path)
    assert p.returncode == 0, (p.stdout, p.stderr)
    assert p.stdout.strip().splitlines() == ["none", "some 44", "none"], p.stdout


def test_explain(compiler, temp):
    p = run(compiler, "explain", "E0602", "--json")
    assert p.returncode == 0, (p.stdout, p.stderr)
    assert "never truncates" in p.stdout, p.stdout
    p = run(compiler, "explain", "E0200", "--json")
    assert p.returncode == 0, (p.stdout, p.stderr)
    assert "pattern" in p.stdout, p.stdout


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", required=True)
    args = ap.parse_args()
    compiler = Path(args.compiler)
    groups = [("run-allowed", test_run_allowed),
              ("check-rejected", test_check_rejected),
              ("const-comptime", test_const_and_comptime),
              ("legitimate-as", test_legitimate_as_preserved),
              ("with-heads", test_with_heads),
              ("pattern-cast", test_pattern_cast_rejected),
              ("conversion-semantics", test_conversion_semantics),
              ("checked-narrowing", test_checked_narrowing_example),
              ("explain", test_explain)]
    passed = failed = 0
    with tempfile.TemporaryDirectory() as td:
        temp = Path(td)
        for name, fn in groups:
            try:
                fn(compiler, temp)
                print(f"PASS {name}")
                passed += 1
            except Exception as exc:
                print(f"FAIL {name}: {exc}")
                failed += 1
    print(f"{passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
