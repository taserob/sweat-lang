"""GAP-26: `expr as Type` diagnostics name the supported `std.rt` conversion.

Sweat has no `as` cast operator. An attempted cast used to fail with a
bare delimiter error (`expected newline after expression statement`,
`expected `)` after call arguments`, ...) at the `as` token. It now
keeps that original expectation, spans the whole `as Type` tail, and
appends the conversion that exists (`to_u8(expr)`, ...), a specific
"no `to_i8`/`to_i16`" note for those targets, or a generic
convert-explicitly hint for other names. Non-cast syntax errors,
import aliases, and `with ... as ...` bindings are unchanged. The
conversions themselves are unchecked truncating bit conversions;
the run group pins their narrowing/sign behaviour.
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


def one_cast_diag(compiler, temp, name, src):
    path = temp / f"{name}.swt"
    path.write_text(src)
    rc, diags = check_diags(compiler, path)
    assert rc != 0, (name, src)
    assert len(diags) == 1, (name, diags)
    d = diags[0]
    assert d["code"] == "E0200", (name, d)
    # Span covers `as Type`, starting at the `as` token.
    at = src.index(" as ") + 1
    assert d["primary"]["start"]["byte"] == at, (name, d, at)
    return d["message"]


def test_cast_hints(compiler, temp):
    cases = [
        ("U8", "U8", "to_u8"),
        ("Int", "Int", "to_int"),
        ("I64", "I64", "to_int"),
        ("U64", "U64", "to_u64"),
        ("USize", "USize", "to_usize"),
        ("I32", "I32", "to_i32"),
        ("U16", "U16", "to_u16"),
        ("U32", "U32", "to_u32"),
        ("ISize", "ISize", "to_isize"),
        ("F64", "F64", "to_f64"),
        ("F32", "F32", "to_f32"),
        ("Char", "Char", "to_char"),
        ("lower_u8", "u8", "to_u8"),
    ]
    for name, ty, conv in cases:
        src = f"module p\nfn f(x: Int) -> {ty} {{\n  x as {ty}\n}}\n"
        msg = one_cast_diag(compiler, temp, f"cast_{name}", src)
        assert msg.startswith("expected newline after expression statement; "), (name, msg)
        assert f"`as` is not a cast: use `{conv}(expr)` from `std.rt`" in msg, (name, msg)
        assert f"`use std.rt ({conv})`" in msg, (name, msg)
        assert f"`std.rt.{conv}(expr)`" in msg, (name, msg)


def test_cast_contexts_keep_expectation(compiler, temp):
    # The original expectation is preserved verbatim as the message prefix
    # in every context that funnels through a delimiter expectation.
    contexts = [
        ("let",
         "module p\nfn f(x: Int) -> Int {\n  let y = x as U8\n  y\n}\n",
         "expected newline after `let` statement; `as` is not a cast: use `to_u8(expr)`"),
        ("return",
         "module p\nfn f(x: Int) -> U8 {\n  return x as U8\n}\n",
         "expected newline after `return`; `as` is not a cast: use `to_u8(expr)`"),
        ("assign",
         "module p\nfn f(x: Int) -> U8 {\n  var y = 0u8\n  y = x as U8\n  y\n}\n",
         "expected newline after assignment; `as` is not a cast: use `to_u8(expr)`"),
        ("arg",
         "module p\nfn g(v: U8) -> U8 { v }\nfn f(x: Int) -> U8 {\n  g(x as U8)\n}\n",
         "expected `)` after call arguments; `as` is not a cast: use `to_u8(expr)`"),
        ("index",
         "module p\nfn f(xs: List[Int], x: Int) -> Int {\n  xs[x as USize]\n}\n",
         "expected `]` after index expression; `as` is not a cast: use `to_usize(expr)`"),
        ("ternary",
         "module p\nfn f(x: Int, c: Bool) -> U8 {\n  c ? x as U8 : 0u8\n}\n",
         "expected `:` in conditional expression; `as` is not a cast: use `to_u8(expr)`"),
        ("paren",
         "module p\nfn f(x: Int) -> Int {\n  (x as U8) + 1\n}\n",
         "expected `)` after parenthesized expression; `as` is not a cast: use `to_u8(expr)`"),
    ]
    for name, src, prefix in contexts:
        msg = one_cast_diag(compiler, temp, f"ctx_{name}", src)
        assert msg.startswith(prefix), (name, msg)


def test_no_i8_i16_and_generic(compiler, temp):
    for ty in ("I8", "I16"):
        src = f"module p\nfn f(x: Int) -> {ty} {{\n  x as {ty}\n}}\n"
        msg = one_cast_diag(compiler, temp, f"cast_{ty}", src)
        assert "has no `to_i8`/`to_i16` conversion" in msg, (ty, msg)
        assert "`1i8`, `1i16`" in msg, (ty, msg)
        assert "`to_i8(expr)`" not in msg and "`to_i16(expr)`" not in msg, (ty, msg)
    src = "module p\nfn f(x: Int) -> Bool {\n  x as Bool\n}\n"
    msg = one_cast_diag(compiler, temp, "cast_bool", src)
    assert "`as` is not a cast operator: convert explicitly" in msg, msg
    assert "`to_*`" in msg, msg


def test_default_diagnostic_preserved(compiler, temp):
    # `as` not followed by a type-like name keeps the plain default error.
    path = temp / "as_num.swt"
    path.write_text("module p\nfn f(x: Int) -> Int {\n  x as 3\n}\n")
    rc, diags = check_diags(compiler, path)
    assert rc != 0 and len(diags) == 1, diags
    assert diags[0]["code"] == "E0200", diags
    assert diags[0]["message"] == "expected newline after expression statement", diags
    # An ordinary syntax error is untouched.
    path = temp / "plain.swt"
    path.write_text("module p\nfn f(x: Int -> Int { x }\n")
    rc, diags = check_diags(compiler, path)
    assert rc != 0 and diags, diags
    assert all("is not a cast" not in d["message"] for d in diags), diags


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


def test_conversion_semantics(compiler, temp):
    # The conversions the hint points at: unchecked narrowing/sign rules.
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


def test_explain_mentions_conversions(compiler, temp):
    p = run(compiler, "explain", "E0200", "--json")
    assert p.returncode == 0, (p.stdout, p.stderr)
    assert "as cast" in p.stdout or "`expr as Type`" in p.stdout, p.stdout
    assert "to_*" in p.stdout, p.stdout


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", required=True)
    args = ap.parse_args()
    compiler = Path(args.compiler)
    groups = [("cast-hints", test_cast_hints),
              ("cast-contexts", test_cast_contexts_keep_expectation),
              ("no-i8-i16-generic", test_no_i8_i16_and_generic),
              ("default-preserved", test_default_diagnostic_preserved),
              ("legitimate-as", test_legitimate_as_preserved),
              ("conversion-semantics", test_conversion_semantics),
              ("checked-narrowing", test_checked_narrowing_example),
              ("explain", test_explain_mentions_conversions)]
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
