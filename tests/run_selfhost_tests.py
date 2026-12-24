#!/usr/bin/env python3
"""Comprehensive Phase B self-hosted Sweat compiler test suite.

Tests build/sweat-stage2 across:
  - Stage 0 regression suite (via --stage0)
  - Heap allocator & String operations (+, ==, !=, std.core impl String methods)
  - List[T] & Bytes (push, pop, len, is_empty, get, indexing, for-in, join, b"...")
  - Option[T] & Result[T, E] (constructors, methods, match, if let)
  - fails E, fail expr, ?, From[T] conversion, E0620/E0621/E0623/E0803, main() fails IoError
  - impl blocks (self, ref self, inout self, (inout x).m(), static constructors), trait
  - Generic structs, generic enums, generic functions (explicit & inferred), generic impls
  - Non-escaping closures (expression & block, multi-var capture, higher-order calls)
  - std.io (println/eprintln/print/eprint), std.env, std.fs, std.proc, std.sandbox
  - Tooling: sweat test (pass + fork-isolated fail), sweat fmt / --check, sweat query, sweat mcp
  - Security hardening: static PIE (ET_DYN), PT_GNU_STACK RW (NX), ASLR, stack-clash probe
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWEAT = os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2"))

PASS = 0
FAIL = 0


def ok(name):
    global PASS
    PASS += 1
    print(f"  [PASS] {name}")


def fail(name, detail=""):
    global FAIL
    FAIL += 1
    print(f"  [FAIL] {name}: {detail}")


def check(cond, name, detail=""):
    if cond:
        ok(name)
    else:
        fail(name, detail)


def run_cmd(cmd, stdin_data=None, env=None, cwd=None, timeout=15):
    return subprocess.run(
        cmd,
        input=stdin_data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        cwd=cwd,
        timeout=timeout,
    )


def build_and_run(td, name, src, args=None, env=None, expect_rc=0):
    fpath = os.path.join(td, f"{name}.swt")
    bpath = os.path.join(td, f"{name}.bin")
    with open(fpath, "w") as f:
        f.write(src)
    br = run_cmd([SWEAT, "build", fpath, "-o", bpath, "--human"])
    if br.returncode != 0:
        return None, f"build failed (rc={br.returncode}): {br.stderr.strip()}"
    rr = run_cmd([bpath] + (args or []), env=env)
    if expect_rc is not None and rr.returncode != expect_rc:
        return rr, f"expected rc={expect_rc}, got rc={rr.returncode}; stdout={rr.stdout!r}; stderr={rr.stderr!r}"
    return rr, None


def check_diag(td, name, src, expect_code, extra_flags=None, *, expected_count=None):
    fpath = os.path.join(td, f"{name}.swt")
    with open(fpath, "w") as f:
        f.write(src)
    r = run_cmd([SWEAT, "check", fpath, "--json"] + (extra_flags or []))
    codes = []
    for line in r.stderr.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                codes.append(json.loads(line).get("code", ""))
            except json.JSONDecodeError:
                pass
    check(
        r.returncode != 0 and expect_code in codes and
        (expected_count is None or codes.count(expect_code) == expected_count),
        f"diag {name} -> {expect_code}",
        f"rc={r.returncode}, codes={codes}, stderr={r.stderr.strip()[:250]}",
    )


def test_frontend_growth(td):
    # Keep references to names from both sides of several interner and AST
    # table expansions. The generated declarations also exercise long lists.
    declarations = "".join(f"const K{i}: Int = {i}\n" for i in range(4096))
    source = "module growth\n" + declarations + "fn main() { assert K0 + K2047 + K4095 == 6142 }\n"
    _, err = build_and_run(td, "growth", source)
    check(err is None, "symbol and AST references survive table growth", err)

    # Token lookahead and full-token reads must agree on the end of input.
    path = os.path.join(td, "truncated.swt")
    source = "module truncated\nfn value() ->"
    with open(path, "w") as f:
        f.write(source)
    result = run_cmd([SWEAT, "check", path, "--json"])
    errors = [json.loads(line) for line in result.stderr.splitlines() if line.startswith("{")]
    end = dict(line=2, col=14, byte=len(source))
    check(result.returncode == 1 and errors and errors[0]["code"] == "E0200"
          and errors[0]["primary"]["start"] == errors[0]["primary"]["end"] == end,
          "truncated return type preserves the EOF diagnostic span", result.stderr)


def test_operator_precedence(td):
    # All pairs of ordinary binary operators. Source spans expose the parsed
    # grouping even when different groupings would evaluate to the same value.
    groups = ("|", "^", "&", "<< >>", "+ -", "* / %")
    rank = {op: n for n, group in enumerate(groups) for op in group.split()}
    declarations = []
    expected = []
    for left in rank:
        for right in rank:
            expr = f"a {left} b {right} c"
            declarations.append(f"fn f{len(declarations)}(a: Int, b: Int, c: Int) -> Int {{ {expr} }}")
            expected.extend([f"a {left} b" if rank[left] >= rank[right] else f"b {right} c", expr])
    path = os.path.join(td, "operators.swt")
    source = "\n".join(declarations) + "\n"
    with open(path, "w") as f:
        f.write(source)
    result = run_cmd([SWEAT, "query", "ast", path])
    nodes = json.loads(result.stdout)["nodes"] if result.returncode == 0 else []
    actual = [source[slice(*n["bytes"])] for n in nodes if n["kind"] == "EX_BINARY"]
    check(actual == expected, "all 100 binary operator pairs preserve precedence and left associativity",
          result.stderr or str([(a, b) for a, b in zip(actual, expected) if a != b][:5]))

    _, err = build_and_run(td, "operators_runtime", """
fn index(n: Int) -> Int { n }
fn main() {
  assert 18 / 3 * 2 % 7 == 5 && 1 << 2 + 1 == 8
  assert 16 >> 2 >> 1 == 2 && 1 | 3 ^ 2 & 2 == 1
  assert 2 + 3 * 5 - 8 == 9
  let s = "abcdef"
  assert s[..=index(n: 1 + 1)] == "abc" && s[1 + 1..] == "cdef"
  assert s[1 + 1..2 * 2] == "cd" && s[..] == s
}
""")
    check(err is None, "arithmetic, named arguments and slice endpoints execute correctly", err)
    check_diag(td, "chained_comparison", "fn f() -> Bool { 1 + 1 < 3 < 4 }\n", "E0210")
    check_diag(td, "operator_depth", "fn f() -> Int { 1" + " | 1" * 80 + " }\n", "E0204")


def test_lexer_literals(td):
    # Char tokens carry a scalar, including inside constants and match patterns.
    source = r'''use std.rt (to_u32)
const CJK: Char = '中'
const DISTINCT: Bool = 'é' != 'ê'
fn main() {
  assert DISTINCT && 'é' == '\u{e9}' && CJK == '\u{4e2d}'
  assert to_u32('🚀') == 128640u32 && '\0' == '\u{0}'
  let tag = match '\u{1f680}' { '😀' { 1 } '🚀' { 2 } _ { 0 } }
  assert tag == 2
  assert 0xFFFF_FFFF_FFFF_FFFFu64 == U64.max && 0B1010_0010u8 == 162u8
  assert 0xdfff_u32 == 57343u32 && 1_000_u32 == 1000u32 && 0b1010_u8 == 10u8 && 0x20_usize == 32usize && 42_i64 == 42i64
  assert 1.2_5E+2f64 == 125.0 && 0.5e-1f32 == 0.05f32
  assert 7f32 == 7.0f32 && 9f64 == 9.0
  let offset = comptime { -3isize }
  let count = comptime { 0x20usize }
  assert offset == -3isize && count == 32usize
  assert '<CRLF>' == '\n' && '<CR>' == '\n'
  assert "é<CRLF>中\n🚀<CR>!" == "é\n中\n🚀\n!"
  assert b"\u{e9}\n🚀".as_string() == "é\n🚀"
  assert b##"é"#\n"##.as_string() == "é\"#\\n"
  assert ##"é"#\n"## == r##"é"#\n"##
  let lines = """
    é\n
      中\"
    🚀
    """
  assert lines == "é\n\n  中\"\n🚀"
  assert r##"""a"""#b\n"""## == "a\"\"\"#b\\n"
}
'''.replace("<CRLF>", "\r\n").replace("<CR>", "\r")
    _, err = build_and_run(td, "lexer_literals", source)
    check(err is None, "literal scalars, delimiters, escapes and newline normalization", err)
    for name, literal, diagnostic in [
        ("empty_char", "''", "E0009"),
        ("tab_char", "'\t'", "E0001"),
        ("surrogate_char", r"'\u{d800}'", "E0004"),
        ("unterminated_hash", 'r##"é"#', "E0007"),
        ("missing_hex", "0x", "E0009"),
        ("missing_binary", "0b__u8", "E0009"),
        ("missing_binary_digits", "0b_u8", "E0009"),
        ("leading_underscore_hex", "0x_dfff_u32", "E0009"),
        ("trailing_underscore", "1_", "E0009"),
        ("trailing_underscore_hex", "0xdfff_", "E0009"),
        ("double_underscore_suffix", "0xdfff__u32", "E0009"),
        ("incomplete_suffix_underscore", "0xdfff_u", "E0009"),
        ("extended_suffix_underscore", "0xdfff_u32x", "E0009"),
        ("underscore_float_suffix", "1_f32", "E0009"),
        ("underscore_before_exponent", "1_e5", "E0009"),
        ("underscore_before_dot", "1_.0", "E0009"),
        ("bad_binary", "0b102", "E0009"),
        ("missing_exponent", "1.0e+", "E0009"),
        ("integer_suffix_on_float", "1.3u8", "E0008"),
        ("float_suffix_on_binary", "0b1f64", "E0008"),
        ("unsupported_integer_width", "42i24", "E0008"),
        ("unsupported_float_width", "1.0f16", "E0008"),
        ("extra_suffix_prefix", "2xf32", "E0008"),
        ("literal_overflow", "18446744073709551616u64", "E0601"),
    ]:
        check_diag(td, name, f"fn main() {{ let _ = {literal} }}\n", diagnostic)

    param = """pub param CH: Char = 'a'
pub param COUNT: U64 = 1u64
pub param GAIN: F64 = 0.0
fn main() { assert CH == '🚀' && COUNT == 255u64 && GAIN == -0.25 }
"""
    path = os.path.join(td, "literal_params.swt")
    with open(path, "w") as f:
        f.write(param)
    result = run_cmd([SWEAT, "run", path, "--param", "CH=🚀", "--param", "COUNT=0xF_F",
                      "--param", "GAIN=-25e-2"])
    check(result.returncode == 0, "typed parameter overrides agree with source literals", result.stderr)
    check_diag(td, "many_chars", param, "E1302", ["--param", "CH=éê"])
    check_diag(td, "bad_integer_param", param, "E1302", ["--param", "COUNT=0b102"])
    check_diag(td, "bad_float_param", param, "E1302", ["--param", "GAIN=1.2.3"])
    check_diag(td, "bad_float_suffix", param, "E1302", ["--param", "GAIN=1.2xf64"])
    check_diag(td, "missing_param_exponent", param, "E1302", ["--param", "GAIN=1e-"])
    if os.name == "posix":
        check_diag(td, "bad_utf8_char", param, "E1302", ["--param", b"CH=\xed\xa0\x80"])


def test_scalar_constants(td):
    declarations = ["module scalar_constants"]
    assertions = []
    for width in (8, 16, 32, 64):
        for signed in (False, True):
            suffix = ("i" if signed else "u") + str(width)
            x = -(1 << (width - 2)) if signed else (1 << (width - 1)) + 3
            modulus = 1 << width
            def narrow(value):
                value %= modulus
                return value - modulus if signed and value >= modulus // 2 else value
            quotient = -(abs(x) // 3) if x < 0 else x // 3
            cases = [
                ("+", "3" + suffix, x + 3), ("-", "3" + suffix, x - 3),
                ("*", "1" + suffix, x), ("/", "3" + suffix, quotient),
                ("%", "3" + suffix, x - 3 * quotient),
                ("&", "3" + suffix, x & 3), ("|", "3" + suffix, x | 3),
                ("^", "3" + suffix, x ^ 3), ("<<", "3u8", narrow(x << 3)),
                (">>", "2u32", x >> 2), (">", "1" + suffix, x > 1),
                ("<=", "1" + suffix, x <= 1),
            ]
            for op, rhs, expected in cases:
                boolean = isinstance(expected, bool)
                result_type = "Bool" if boolean else suffix.upper()
                name = f"C{len(assertions)}"
                declarations.append(f"const {name}: {result_type} = {x}{suffix} {op} {rhs}")
                literal = str(expected).lower() if boolean else f"{expected}{suffix}"
                assertions.append(f"  assert {name} == {literal}")
            for bound, value in (("min", -(1 << (width - 1)) if signed else 0),
                                 ("max", (1 << (width - int(signed))) - 1)):
                name = f"{bound.upper()}{suffix}"
                declarations.append(f"const {name}: {suffix.upper()} = {value}{suffix}")
                assertions.append(f"  assert {name} == {suffix.upper()}.{bound}")
                assertions.append(f"  assert {value}{suffix} == {name}")
                assertions.append(f"  let ct{name} = comptime {{ {value}{suffix} }}")
                assertions.append(f"  assert ct{name} == {name}")
    declarations += [
        "const ZERO: Bool = -0.0f32 == 0.0f32",
        "const LESS: Bool = -1.5 < -0.25",
        "const NAN: F64 = 0.0 / 0.0",
        "const UNEQUAL: Bool = NAN != NAN",
        "const NEG_MIN: I8 = -128i8",
        "const SMALL: U8 = comptime { 7 }",
        "const DEAD: Bool = true || (1u8 / 0u8 == 2u8)",
    ]
    assertions += ["  assert ZERO && LESS && UNEQUAL && DEAD", "  assert NEG_MIN == I8.min && SMALL == 7u8"]
    declarations += [
        'const LETTERS: String = "h" + "ello"',
        'const PREVIOUS: String = comptime { LETTERS + "?" }',
        'const ALIAS: String = FOLLOWING + FOLLOWING',
        'const FOLLOWING: String = comptime { LETTERS + "!" }',
        'const NESTED: String = "prefix" + (comptime { "in" + "ner" })',
        'const TEXT_ORDER: Bool = "z" > "abc" && PREVIOUS < "helloZ"',
        "const CT_ORDER: Bool = comptime { \"foo\" >= \"fo\" && 'Ω' > 'a' }",
        "const SCALAR_ORDER: Bool = 'Ω' > 'A'",
        "const FLOAT_LEFT: Bool = 1.0 < 2.0f32",
        "const FLOAT_RIGHT: Bool = 1.0f32 < 2.0",
        "const CT_NARROW: U8 = comptime { 500 - 499 }",
        "const BASE: Int = 3",
        "const INDEX: Int = comptime { BASE - 2 }",
        "const PICK: Int = comptime { NUMS[INDEX] }",
        "const NUMS: [Int; 2] = comptime { [37, 42] }",
    ]
    assertions += [
        '  assert PREVIOUS == "hello?" && ALIAS == "hello!hello!"',
        '  assert NESTED == "prefixinner"',
        '  assert TEXT_ORDER && CT_ORDER && SCALAR_ORDER',
        '  assert FLOAT_LEFT && FLOAT_RIGHT && PICK == 42 && INDEX == 1 && CT_NARROW == 1u8',
    ]
    program = "\n".join(declarations + ["fn main() {"] + assertions + ["}"])
    _, err = build_and_run(td, "scalar_constants", program)
    check(err is None, "typed scalar and aggregate constants match expected values across declaration orders", err)
    for name, decl, diagnostic in [
        ("const_ct_cycle", "B: Bool = comptime { B }", "E0404"),
        ("const_mixed_cycle", "A: Int = 1 + B\nconst B: Int = comptime { A }", "E0404"),
        ("ct_array_operand", "N: Int = 1 + (comptime { [3, 4] })", "E0601"),
        ("ct_string_array_operand", 'T: String = "a" + (comptime { [1, 2] })', "E0601"),
        ("ct_mixed_eq", "B: Bool = comptime { true == 3 }", "E1302"),
        ("ct_mixed_ne", "B: Bool = comptime { 'a' != 97 }", "E1302"),
        ("ct_dead_and", "B: Bool = comptime { false && 1 }", "E0601"),
        ("ct_dead_or", "B: Bool = true || (comptime { 0 })", "E0601"),
        ("ct_dead_if", "N: Int = comptime { if true { 7 } else { false } }", "E0601"),
        ("ct_and_int", "B: Bool = comptime { true && 7 }", "E1302"),
        ("ct_or_int", "B: Bool = comptime { false || 0 }", "E1302"),
        ("narrow_overflow", "N: U8 = 200u8 + 56u8", "E1301"),
        ("signed_overflow", "N: I8 = I8.min / -1i8", "E1301"),
        ("shift_width", "N: U16 = 1u16 << 16u64", "E1301"),
        ("const_literal_width", "N: I16 = 32768i16", "E1301"),
        ("const_types", "B: Bool = 3u16", "E0601"),
        ("const_comptime_type", "B: Bool = comptime { 3u16 }", "E0601"),
        ("const_comptime_range", "N: U8 = comptime { 256 }", "E1301"),
        ("const_mixed_width", "N: U16 = 2u16 + 3u32", "E0601"),
    ]:
        check_diag(td, name, f"module bad\nconst {decl}\nfn main() {{}}\n", diagnostic)
    for name, body, diagnostic in [
        ("local_dead_ct_bool", "let x = comptime { false && 1 }", "E0601"),
        ("typed_literal", "let x = 256u8", "E0601"),
        ("inferred_literal", "let x: U8 = 256", "E0601"),
        ("compared_literal", "var x = 2i8; let y = 128 == x", "E0601"),
        ("negative_literal", "let x = -129i8", "E0601"),
        ("comptime_literal", "let x = comptime { 256u8 }", "E1302"),
    ]:
        check_diag(td, name, f"module bad\nfn main() {{ {body} }}\n", diagnostic)


def diag_codes(r):
    codes = []
    for line in r.stderr.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                codes.append(json.loads(line).get("code", ""))
            except json.JSONDecodeError:
                pass
    return codes


def test_spec_audit(td):
    """Regressions for docs/AUDIT.md findings 1.2-1.5, 2.1 and 3.1."""
    doc_src = """module docpos

/// The colour enum.
pub enum Color {
  /// Red variant doc.
  red
  /// Green variant doc.
  green(x: Int)
}

extern "C" {
  /// Extern write doc.
  pub fn write(fd: I32, buf: RawPtr, count: USize) -> ISize
  /// Extern timespec doc.
  struct Timespec {
    sec: Int
    nsec: Int
  }
}

fn main() -> Unit {
}
"""
    fpath = os.path.join(td, "docpos.swt")
    with open(fpath, "w") as f:
        f.write(doc_src)
    r = run_cmd([SWEAT, "check", fpath, "--json"])
    check(r.returncode == 0, "docs and `pub` on enum variants and extern members parse", r.stderr.strip()[:250])
    outdir = os.path.join(td, "docpos_out")
    r = run_cmd([SWEAT, "doc", fpath, "--out", outdir])
    md = ""
    if os.path.isdir(outdir):
        for name in os.listdir(outdir):
            if name.endswith(".md"):
                with open(os.path.join(outdir, name)) as f:
                    md += f.read()
    check(
        r.returncode == 0 and all(t in md for t in ("Red variant doc.", "Green variant doc.", "## Extern", "Extern write doc.", "Extern timespec doc.")),
        "sweat doc renders enum-variant and extern-member docs",
        r.stderr.strip()[:250] + md[:400],
    )
    r = run_cmd([SWEAT, "fmt", fpath, "--check"])
    check(r.returncode == 0, "sweat fmt --check accepts canonical variant/extern docs", r.stdout + r.stderr)
    messy = doc_src.replace("  /// Red variant doc.", "    /// Red variant doc.").replace("  /// Extern write doc.", "      /// Extern write doc.")
    mpath = os.path.join(td, "docpos_messy.swt")
    with open(mpath, "w") as f:
        f.write(messy)
    run_cmd([SWEAT, "fmt", mpath])
    with open(mpath) as f:
        once = f.read()
    run_cmd([SWEAT, "fmt", mpath])
    with open(mpath) as f:
        twice = f.read()
    check(once == doc_src and once == twice, "sweat fmt round-trips variant/extern doc positions", repr(once[:300]))

    check_diag(td, "orphan_extern_doc", "module od\nextern \"C\" {\n  fn f() -> Int\n  /// orphan\n}\n", "E0203")
    check_diag(td, "orphan_file_doc", "/// orphan\n", "E0203")

    # Extern member visibility across modules.
    pkg = os.path.join(td, "extvis")
    os.makedirs(os.path.join(pkg, "src"), exist_ok=True)
    with open(os.path.join(pkg, "sweat.json"), "w") as f:
        f.write('{\n  "name": "extvis",\n  "version": "0.1.0",\n  "src": "src"\n}\n')
    with open(os.path.join(pkg, "src", "ffi.swt"), "w") as f:
        f.write("""module extvis.ffi

extern "C" {
  pub fn sw_add(a: Int, b: Int) -> Int
  fn sw_hidden(a: Int) -> Int
  pub struct Pair {
    pub a: Int
    pub b: Int
  }
}

export "sw_add" fn sw_add_impl(a: Int, b: Int) -> Int {
  a + b
}

export "sw_hidden" fn sw_hidden_impl(a: Int) -> Int {
  a
}
""")
    main_ok = """module extvis.main

use std.io
use extvis.ffi

fn main() io -> Unit {
  let p = ffi.Pair(a: 2, b: 3)
  let r = unsafe {
    CALL
  }
  if r == 5 {
    io.println("five")
  }
}
"""
    mainp = os.path.join(pkg, "src", "main.swt")
    with open(mainp, "w") as f:
        f.write(main_ok.replace("CALL", "ffi.sw_add(p.a, p.b)"))
    binp = os.path.join(td, "extvis.bin")
    r = run_cmd([SWEAT, "build", pkg, "-o", binp, "--human"])
    rr = run_cmd([binp]) if r.returncode == 0 else None
    check(rr is not None and rr.stdout.strip() == "five", "`pub` extern fn/struct is usable from another module", r.stderr.strip()[:250])
    with open(mainp, "w") as f:
        f.write(main_ok.replace("CALL", "ffi.sw_hidden(p.a)"))
    r = run_cmd([SWEAT, "check", pkg, "--json"])
    check(r.returncode != 0 and "E0412" in diag_codes(r), "private extern fn is not visible from another module (E0412)", r.stderr.strip()[:250])

    # 1.4: `io` / `Self` are never names.
    for name, src in [
        ("kw_variant_io", "module k\nenum E {\n  io\n}\n"),
        ("kw_fn_self", "module k\nfn Self() -> Unit {\n}\n"),
        ("kw_let_self", "module k\nfn f() -> Unit {\n  let Self = 1\n  let _ = Self\n}\n"),
        ("kw_param_io", "module k\nfn f(io: Int) -> Int {\n  io\n}\n"),
        ("kw_field_io", "module k\nstruct S {\n  io: Int\n}\n"),
        ("kw_import_alias", "module k\nuse std.io as Self\n"),
        ("kw_named_arg", "module k\nstruct S {\n  n: Int\n}\nfn f() -> S {\n  S(io: 1)\n}\n"),
    ]:
        check_diag(td, name, src, "E0205")
    rr, err = build_and_run(td, "kw_paths_ok", """module kw_paths_ok

use std.io

struct P {
  n: Int
}

impl P {
  fn make(n: Int) -> Self {
    Self(n: n)
  }
}

fn main() io -> Unit {
  let p = P.make(3)
  if p.n == 3 {
    std.io.println("paths")
  }
}
""")
    check(err is None and rr.stdout.strip() == "paths", "`io`/`Self` still work as path segments and effects", err)

    # 1.5: field access named `result`/`old` inside `ensures`.
    ens = """module ens

struct S {
  result: Int
  old: Int
}

fn make(v: Int) -> S {
  ensures result.result == v && result.old == 0
  S(result: RES, old: 0)
}

fn main() -> Unit {
  let s = make(4)
  assert s.result == 4
}
"""
    rr, err = build_and_run(td, "ens_field_ok", ens.replace("RES", "v"))
    check(err is None, "`ensures result.result` reads the field named `result`", err)
    rr, err = build_and_run(td, "ens_field_bad", ens.replace("RES", "v + 1"), expect_rc=None)
    check(err is None and rr.returncode != 0, "`ensures result.result` failure still panics", err or repr(rr.returncode))

    # 3.1: tuple indices are checked at compile time. Struct patterns still need a hint.
    rr, err = build_and_run(td, "tuple_index_nested", "fn main() { var t = ((1, 2), 3); t.0.1 += t.1; assert t.0.1 == 5 }\n")
    check(err is None, "nested tuple indices in expressions and assignments", err)
    check_diag(td, "tuple_index", "module ti\nfn f() -> Int { (1, 2).0u32 }\n", "E0206")
    check_diag(td, "tuple_index_range", "module ti\nfn f(t: ((Int, Int), Int)) -> Int { t.0.2 }\n", "E0601")
    check_diag(td, "struct_destructure", "module sd\nstruct P {\n  x: Int\n}\nfn f(p: P) -> Int {\n  let P(x: a) = p\n  a\n}\n", "E0206")
    rr, err = build_and_run(td, "tuple_destructure_ok", "module td\nfn main() -> Unit {\n  let t = (1, 2)\n  let (a, b) = t\n  assert a + b == 3\n}\n")
    check(err is None, "tuple destructuring `let (a, b) = t` still works", err)

    # 2.1: an `unsafe` block discharges the effect inside a safe function.
    rr, err = build_and_run(td, "unsafe_block_safe_fn", """module usb

use std.rt

fn peek(p: RawPtr) -> U8 {
  unsafe {
    rt.load_u8(p, 0usize)
  }
}

fn main() -> Unit {
  let _ = peek
}
""")
    check(err is None, "safe fn may encapsulate unsafe ops in an `unsafe` block", err)
    check_diag(td, "unsafe_without_block", "module ub\nuse std.rt\nfn peek(p: RawPtr) -> U8 {\n  rt.load_u8(p, 0usize)\n}\n", "E0801")
    check_diag(td, "extern_without_block", "module eb\nextern \"C\" {\n  fn ext(a: Int) -> Int\n}\nfn f() -> Int {\n  ext(1)\n}\n", "E0801")

    # Structural equality invokes element `eq` methods: their effects are
    # required of the enclosing function even when nested in aggregates.
    eq_io_src = """module eqio
use std.io (println)
struct E { v: Int }
impl Eq for E {
  fn eq(ref self, ref o: E) io -> Bool { println("x"); self.v == o.v }
}
fn check(a: [E; 1], b: [E; 1]) -> Bool { a == b }
fn main() io { println("unreachable") }
"""
    eq_fails_src = """module eqfails
struct E { v: Int }
impl Eq for E {
  fn eq(ref self, ref o: E) fails Int -> Bool { self.v == o.v }
}
fn check(a: (Int, [E; 1]), b: (Int, [E; 1])) -> Bool { a == b }
fn main() { assert check((1, [E(v: 1)]), (1, [E(v: 1)])) }
"""
    eq_async_src = """module eqasync
struct E { v: Int }
impl Eq for E {
  fn eq(ref self, ref o: E) async -> Bool { self.v == o.v }
}
fn check(a: [Option[E]; 1], b: [Option[E]; 1]) -> Bool { a == b }
fn main() { assert check([Option.some(E(v: 1))], [Option.some(E(v: 1))]) }
"""
    check_diag(td, "eq_element_io", eq_io_src, "E0801")
    check_diag(td, "eq_repeated_io", eq_io_src.replace("[E; 1]", "(E, E)"), "E0801", expected_count=1)
    check_diag(td, "eq_element_fails", eq_fails_src, "E0801")
    check_diag(td, "eq_element_async", eq_async_src, "E0801")

    # Trap order: operand traps run no element comparisons, and a trap
    # inside an element `eq` stops all later elements.
    eq_trap_src = """module trap_eq_mid
use std.io (println)
struct E { id: Int, v: Int, zero: Box[Int] }
impl Eq for E {
  fn eq(ref self, ref o: E) io -> Bool {
    println("eq")
    if self.id == 1 { println("eq1") } else if self.id == 2 { println("eq2") } else { println("eq3") }
    var ok = self.v == o.v
    if self.id == 2 {
      let q = 100 / self.zero.get()
      ok = ok && q >= 0
    }
    ok
  }
}
fn main() io {
  let z = Box.new(0)
  let a = [E(id: 1, v: 1, zero: z), E(id: 2, v: 2, zero: z), E(id: 3, v: 3, zero: z)]
  let b = [E(id: 1, v: 1, zero: z), E(id: 2, v: 2, zero: z), E(id: 3, v: 3, zero: z)]
  let r = a == b
  if r { println("true") } else { println("false") }
  println("unreachable")
}
"""
    eq_rhs_trap_src = """module trap_rhs_index
use std.io (println)
struct E { id: Int, v: Int }
impl Eq for E {
  fn eq(ref self, ref o: E) io -> Bool {
    println("eq")
    if self.id == 1 { println("eq1") } else if self.id == 2 { println("eq2") } else { println("eq3") }
    self.v == o.v
  }
}
fn mk(id: Int) io -> E {
  println("mk")
  if id == 1 { println("mk1") } else if id == 2 { println("mk2") } else if id == 3 { println("mk3") } else { println("mk4") }
  E(id: id, v: id)
}
fn main() io {
  let arr = [E(id: 9, v: 9)]
  let a = (mk(1), mk(2))
  let b = (mk(3), arr[9usize])
  let r = a == b
  if r { println("true") } else { println("false") }
  println("unreachable")
}
"""
    rr, err = build_and_run(td, "eq_trap_order", eq_trap_src, expect_rc=101)
    check(err is None and rr is not None and rr.stdout.splitlines() == ["eq", "eq1", "eq", "eq2"] and "division by zero" in rr.stderr,
          "structural eq trap stops later element comparisons", err or (rr.stderr if rr else ""))
    rr, err = build_and_run(td, "eq_rhs_trap_order", eq_rhs_trap_src, expect_rc=101)
    check(err is None and rr is not None and rr.stdout.splitlines() == ["mk", "mk1", "mk", "mk2", "mk", "mk3"] and "index out of bounds" in rr.stderr,
          "structural eq runs no element comparisons after an rhs trap", err or (rr.stderr if rr else ""))


def main():
    global SWEAT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default=SWEAT)
    SWEAT = os.path.abspath(parser.parse_args().compiler)

    if not os.path.exists(SWEAT):
        print(f"ERROR: {SWEAT} not found", file=sys.stderr)
        sys.exit(2)

    with tempfile.TemporaryDirectory(prefix="sweat-phaseb-") as td:
        test_frontend_growth(td)
        test_operator_precedence(td)
        test_lexer_literals(td)
        test_scalar_constants(td)
        test_spec_audit(td)
        for suffix in ("", "()"):
            check_diag(td, "borrowed_resource_receiver" + ("_call" if suffix else "_property"), f"""module main
struct Owner {{ n: Int }}
impl Drop for Owner {{ fn drop(inout self) {{}} }}
impl Owner {{ fn take(self) -> Int {{ self.n }} }}
fn consume(ref value: Owner) -> Int {{ value.take{suffix} }}
fn main() {{}}
""", "E1044")

        # GAP-33/37: Option/Result unwrap/expect/unwrap_or_else projections.
        rr, err = build_and_run(td, "opt_unwrap_panic", """module oup
fn main() {
  let o: Option[Int] = Option.none
  let _ = o.unwrap()
}
""", expect_rc=None)
        check(err is None and rr.returncode != 0 and "called `Option.unwrap()` on a `none` value" in (rr.stdout + rr.stderr),
              "`Option.unwrap()` on none panics with the standard message", err or (rr.stdout + rr.stderr))
        rr, err = build_and_run(td, "res_expect_panic", """module rep
fn main() {
  let r: Result[Int, String] = Result.err("boom")
  let _ = r.expect("custom message")
}
""", expect_rc=None)
        check(err is None and rr.returncode != 0 and "custom message: boom" in (rr.stdout + rr.stderr),
              "`Result.expect(msg)` panics with message and err text", err or (rr.stdout + rr.stderr))
        for name, body in [
            ("opt_unwrap_res", "fn f(o: Option[Owner]) -> Owner { o.unwrap() }"),
            ("opt_expect_res", "fn f(o: Option[Owner]) -> Owner { o.expect(\"m\") }"),
            ("res_unwrap_res", "fn f(r: Result[Owner, String]) -> Owner { r.unwrap() }"),
            ("res_expect_res", "fn f(r: Result[Owner, String]) -> Owner { r.expect(\"m\") }"),
            ("res_uoe_res", "fn f(r: Result[Owner, String]) -> Owner { r.unwrap_or_else(fn(e: String) -> Owner { Owner(id: 0) }) }"),
        ]:
            check_diag(td, name, "struct Owner { id: Int }\nimpl Drop for Owner { fn drop(inout self) {} }\n" + body + "\nfn main() {}\n", "E1044")
        # GAP-41: `default` as an impl method name keeps the select arm meaning.
        rr, err = build_and_run(td, "default_method_select", """module dms
struct Foo { n: Int }
impl Foo {
  pub fn default(ref self) -> Int { self.n }
}
fn run() async {
  let f = Foo(n: 5)
  let x = f.default()
  select {
    default { assert x == 5 }
  }
}
fn main() async { run() }
""")
        check(err is None, "impl `default()` method and select `default` arm coexist", err)
        # GAP-42: `effect` as a contextual name (field, parameter,
        # local, method, access, type parameter) while effect
        # declarations, generic markers, and rows keep keyword meaning.
        rr, err = build_and_run(td, "effect_ctx_names", """module ecn
struct S { effect: Int }
fn id[effect](x: effect) -> effect { x }
impl S {
  pub fn effect(ref self) -> Int { self.effect }
}
fn main() {
  let effect = 3
  let s = S(effect: 4)
  assert effect == 3
  assert s.effect == 4
  assert s.effect() == 4
  assert id(5) == 5
}
""")
        check(err is None, "contextual `effect` names (field/param/local/method/access/type param)", err)
        rr, err = build_and_run(td, "effect_ctx_decl", """module ecd
effect Notice { fn tick() -> Int }
fn apply[effect E](f: fn() E -> Int) E -> Int { f() }
fn seven() -> Int { 7 }
fn main() { assert apply(seven) == 7 }
""")
        check(err is None, "effect declaration and `[effect E]` marker unchanged", err)
        # GAP-42: `?` in a test without a `From` conversion to `String`
        # keeps E0621 (the lint-style note names the test conversion rule).
        check_diag(td, "test_try_no_conv", """module ttnc
struct LowErr { pub code: Int }
fn may() -> Result[Int, LowErr] { Result.err(LowErr(code: 7)) }
test "no conversion" {
  let v = may()?
  assert v == 1
}
""", "E0621")
        # GAP-39: `Result` equality compares tag plus live payload;
        # resource payloads stay excluded with E0601.
        rr, err = build_and_run(td, "result_eq", """module req
fn main() {
  let a: Result[String, String] = Result.ok("x")
  let b: Result[String, String] = Result.ok("x")
  let c: Result[String, String] = Result.err("x")
  let d: Result[String, String] = Result.err("y")
  assert a == b
  assert a != c
  assert c != a
  assert c == Result.err("x")
  assert c != d
}
""")
        check(err is None, "`Result[String, String]` equality compares tag and payload", err)
        check_diag(td, "result_eq_resource", """module reqr
struct Owner { id: Int }
impl Drop for Owner { fn drop(inout self) {} }
fn f(a: Result[Owner, String], b: Result[Owner, String]) -> Bool { a == b }
fn main() {}
""", "E0601")
        # GAP-13: trailing operator continuation binds the next-line
        # operand; unary-minus statements and bare-return newlines are
        # not swallowed (negative controls keep baseline diagnostics).
        rr, err = build_and_run(td, "trailing_and", """module ta
fn main() {
  let x = true &&
    false
  assert x == false
}
""")
        check(err is None, "trailing `&&` continuation parses", err)
        check_diag(td, "return_newline_plus", "fn g() -> Int {\n  return\n    +7\n}\nfn main() {}\n", "E0200")
        check_diag(td, "minus_stmt_separate", "fn main() {\n  var x = 5\n  let _ = x\n  -x\n  assert x == 5\n}\n", "E0650")

        rr, err = build_and_run(td, "alias_order", """module alias_order
type First = Later
type Word = Int
type Later = Word
type Link = Box[Node]
struct Node { next: Option[Link] }
fn convert(n: First) -> Word { n }
fn main() {
  let node = Node(next: Option.none)
  assert node.next.is_none()
  assert convert(17) == 17
}
""")
        check(err is None, "type aliases resolve through chains and recursive boxed structures", err)
        check_diag(td, "alias_cycle", "module ac\ntype A = B\ntype B = A\n", "E0601")
        check_diag(td, "alias_arity", "module aa\ntype Word = Int\nfn f(x: Word[Bool]) {}\n", "E0601")
        check_diag(td, "primitive_arity", "module pa\nfn f(x: Int[Bool]) {}\n", "E0601")

        for name, decl in [
            ("function", "fn f[T, T](x: T) -> T { x }"),
            ("function_effect", "fn f[effect T, T](x: T) -> T { x }"),
            ("effect", "effect Echo[T, T] { fn echo(x: T) -> T }"),
            ("struct", "struct Pair[T, T] { x: T }"),
            ("enum", "enum Choice[T, T] { some(T) }"),
            ("trait", "trait Get[T, T] { fn get(ref self) -> T }"),
            ("impl", "struct Wrap[T] { x: T }\nimpl[T, T] Wrap[T] { fn get(ref self) -> T { self.x } }"),
        ]:
            check_diag(td, "duplicate_generic_" + name, "module dup\n" + decl + "\nfn main() {}\n", "E0408")
        rr, err = build_and_run(td, "generic_name_scope", """module generic_name_scope
@cfg(target_arch = "inactive_test_target")
struct Ignored[T, T] { x: T }
struct Wrap[T] { x: T }
impl[T] Wrap[T] { fn get(ref self) -> T { self.x } }
fn wrap[T](x: T) -> Wrap[T] { Wrap.[T](x: x) }
fn main() { assert wrap(7).get() == 7 }
""")
        check(err is None, "generic names are local to each active declaration", err)

        trait_defs = "module contracts\nstruct Item { n: Int }\nstruct Wrap[T] { x: T }\n"
        for name, decl, code in [
            ("unknown_trait", "impl Absent for Item {}", "E0401"),
            ("type_as_trait", "impl Item for Item {}", "E0401"),
            ("generic_unknown_trait", "impl[T] Missing for Wrap[T] {}", "E0401"),
            ("unknown_receiver", "impl[T] Missing[T] {}", "E0601"),
            ("receiver_arity", "impl[T] Wrap[T,T] {}", "E0601"),
            ("wrong_trait_arity", "trait Tag[T] {}\nimpl Tag[Int,Bool] for Item {}", "E0601"),
            ("unsafe_trait", "unsafe trait Share {}\nimpl Share for Item {}", "E0801"),
            ("missing_method", "trait Count { fn n(ref self) -> Int }\nimpl Count for Item {}", "E0610"),
            ("missing_generic_method", "trait Count { fn n(ref self) -> Int }\nimpl[T] Count for Wrap[T] {}", "E0610"),
            ("missing_assoc", "trait Named { type Item\n}\nimpl Named for Item {}", "E0610"),
            ("empty_assoc", "trait Named { type Item\n}\nimpl Named for Item { type Item\n}", "E0610"),
            ("duplicate_impl", "trait Tag {}\nimpl Tag for Item {}\nimpl Tag for Item {}", "E0642"),
            ("duplicate_trait_member", "trait View { fn n(ref self) -> Int\nfn n(ref self) -> Int }", "E0408"),
            ("duplicate_impl_member", "impl Item { fn a(ref self) {}\nfn a(ref self) {} }", "E0408"),
            ("param_count", "trait Call { fn f(ref self, x: Int) }\nimpl Call for Item { fn f(ref self) {} }", "E0601"),
            ("receiver_mode", "trait Call { fn f(ref self) }\nimpl Call for Item { fn f(inout self) {} }", "E0601"),
            ("param_type", "trait Call { fn f(ref self, x: Bool) }\nimpl Call for Item { fn f(ref self, x: Int) {} }", "E0601"),
            ("return_type", "trait Get { fn get(ref self) -> Bool }\nimpl Get for Item { fn get(ref self) -> Int { 3 } }", "E0601"),
            ("io_contract", "trait Call { fn f(ref self) }\nimpl Call for Item { fn f(ref self) io {} }", "E0801"),
            ("unsafe_contract", "trait Call { fn f(ref self) }\nimpl Call for Item { fn f(ref self) unsafe {} }", "E0801"),
            ("fails_contract", "trait Call { fn f(ref self) fails String }\nimpl Call for Item { fn f(ref self) {} }", "E0601"),
            ("pattern_shape", "trait Tag {}\nimpl[T] Tag for Wrap[List[T]] {}\nfn need[T: Tag](v: T) {}\n"
             "fn exercise() { need(Wrap.[Int](x: 37)) }", "E0610"),
            ("repeated_pattern", "struct Pair[A,B] { a: A, b: B }\ntrait Tag {}\nimpl[T] Tag for Pair[T,T] {}\n"
             "fn need[T: Tag](v: T) {}\nfn exercise() { need(Pair.[Int,Bool](a: 3, b: false)) }", "E0610"),
            ("dynamic_generic_return", "trait Get { fn read(ref self) -> Bool }\n"
             "impl[T] Get for Wrap[T] { fn read(ref self) -> Int { 3 } }\n"
             "fn use_get(g: dyn Get) -> Bool { g.read() }\nfn exercise() { let w = Wrap.[Int](x: 3); let _ = use_get(ref w) }", "E0601"),
        ]:
            check_diag(td, "impl_" + name, trait_defs + decl + "\nfn main() {}\n", code)

        for name, actual, expected in [
            ("drop_failure", "fn(Int) fails Bool -> Int", "fn(Int) -> Int"),
            ("add_failure", "fn(Int) -> Int", "fn(Int) fails Bool -> Int"),
            ("different_failure", "fn(Int) fails Int -> Int", "fn(Int) fails Bool -> Int"),
            ("nested_failure", "List[fn() fails Int -> Bool]", "List[fn() -> Bool]"),
            ("nested_unsafe", "fn(fn() unsafe -> Int) -> Int", "fn(fn() -> Int) -> Int"),
        ]:
            check_diag(td, "callback_" + name, f"module callbacks\nfn convert(f: {actual}) -> {expected} {{ f }}\n", "E0601")

        for name, sig, call, code in [
            ("io", "() io", "job.run()", "E0801"),
            ("async", "() async", "(job.run)()", "E0801"),
            ("unsafe", "() unsafe", "job.run()", "E0801"),
            ("effect", "() Notice", "job.run()", "E0801"),
            ("failure", "() fails Bool", "job.run()", "E0601"),
            ("count", "(Int)", "job.run()", "E0601"),
            ("type", "(Int)", "job.run(true)", "E0601"),
            ("label", "(Int)", "job.run(n: 1)", "E0601"),
            ("inout", "(Int)", "job.run(inout n)", "E0601"),
        ]:
            check_diag(td, "field_callback_" + name, f"""module callbacks
effect Notice {{ fn tick() }}
struct Job {{ run: fn{sig} -> Int }}
fn bad(job: Job, n: Int) -> Int {{ {call} }}
""", code)

        callback_defs = """module effect_calls
fn read_value() io -> Int { 7 }
fn wait_value() async -> Int { 5 }
fn apply[effect E](f: fn() E -> Int) E -> Int { f() }
fn both[effect E](f: fn() E -> Int, g: fn() E -> Int) E -> Int { f() + g() }
struct Run { n: Int }
impl Run {
  pub fn call[effect E](f: fn() E -> Int) E -> Int { f() }
  pub fn wrap[T](x: T) -> T { x }
  pub fn make[T](x: T) -> Self { let _ = x; Run(n: 19) }
}
"""
        for name, decl, code in [
            ("io_indirect", "fn bad(f: fn() io -> Int) -> Int { f() }", "E0801"),
            ("async_indirect", "fn bad(f: fn() async -> Int) io -> Int { f() }", "E0801"),
            ("io_reference", "fn bad() -> fn() -> Int { read_value }", "E0601"),
            ("async_reference", "fn bad() -> fn() -> Int { wait_value }", "E0601"),
            ("io_inside_closure", "fn bad() io -> fn() -> Int { fn() -> Int { read_value() } }", "E0601"),
            ("async_inside_closure", "fn bad() async -> fn() -> Int { fn() -> Int { wait_value() } }", "E0601"),
            ("argument_effect", "fn take(f: fn() -> Int) -> Int { f() }\nfn bad() io -> Int { take(read_value) }", "E0601"),
            ("nested_callback", "fn bad(fs: List[fn() io -> Int]) -> List[fn() -> Int] { fs }", "E0601"),
            ("generic_io", "fn bad() -> Int { apply(read_value) }", "E0801"),
            ("union_missing_io", "fn bad() async -> Int { both(wait_value, read_value) }", "E0801"),
            ("union_missing_async", "fn bad() io -> Int { both(read_value, wait_value) }", "E0801"),
            ("static_generic", "fn bad() -> Int { Run.call(read_value) }", "E0801"),
        ]:
            check_diag(td, "builtin_callback_" + name, callback_defs + decl + "\n", code)

        _, err = build_and_run(td, "builtin_callback_effects", callback_defs + """fn pure() -> Int { 3 }
fn run_pure() -> Int { Run.call(pure) }
fn widen(f: fn() -> Int) -> fn() async io -> Int { f }
fn detached() io -> fn() -> Int {
  let _ = read_value()
  return fn() -> Int { 11 }
}
fn main() async io {
  assert run_pure() == 3
  assert both(read_value, wait_value) == 12
  assert both(wait_value, read_value) == 12
  assert apply(fn() -> Int { read_value() }) == 7
  assert Run.call(wait_value) == 5
  assert Run.wrap.[Bool](true)
  assert Run.make(1).n == 19
  let saved = detached()
  assert saved() == 11
  let allowed = widen(pure)
  assert allowed() == 3
}
""")
        check(err is None, "callback IO and async inference, union, widening and generic static dispatch", err)
        _, err = build_and_run(td, "effect_aliases", """module ea
effect Notice { fn mark() -> Int }
type Action[effect E] = fn(Int) E -> Int
type Relay[A,effect E] = Pair[A,Action[E]]
struct Hook[effect E] { cb: Action[E] }
impl[effect E] Hook[E] { fn run(ref self, n: Int) E -> Int { let cb = self.cb; cb(n) } }
enum Slot[T] { empty
full(T) }
type CallbackSlot[effect E] = Slot[Action[E]]
struct Pair[A,B] { x: A, y: B }
fn call[effect E](f: Action[E], n: Int) E -> Int { f(n) }
fn echo[effect E](f: Action[E], n: Int) E -> Int { call.[E](f,n) }
fn delay(n: Int) async -> Int { n + 2 }
fn val(n: Int) io -> Int { n + 1 }
fn named(n: Int) Notice -> Int { n + perform Notice.mark() }
fn plain(n: Int) -> Int { n }
fn invoke_named(f: Action[Notice]) Notice -> Int { echo(f,22) }
fn main() async io {
  let a: Action[async] = delay
  assert echo(a, 1) == 3
  let h = Hook(cb: a)
  assert h.run(4) == 6
  let t = @type_name(Hook[async])
  assert t == "Hook[async]"
  let s = CallbackSlot.[io].full(val)
  match s { .full(cb) { assert cb(5) == 6 } .empty { assert false } }
  let r = Relay.[Int,io](x: 2, y: val)
  let cb = r.y
  assert echo(cb, 3) == 4
  assert call(plain, 5) == 5
  let n = handle { invoke_named(named) } with Notice { fn mark(resume) { resume(2) } }
  assert n == 24
}
""")
        check(err is None, "effect aliases, generic row forwarding, inferred receivers and constructors", err)
        effect_alias_defs = """module alias_checks
type Action[effect E] = fn() E -> Int
type Pass[effect E] = Action[E]
effect Marker { fn get() -> Int }
"""
        for name, decl, code in [
            ("effect_as_data", "type Bad[effect E] = List[E]", "E0601"),
            ("data_as_effect", "type Bad[T] = fn() T -> Int", "E0601"),
            ("wrong_alias_kind", "type Bad[T] = Action[T]", "E0601"),
            ("unknown_named_effect", "type Bad[T] = fn(T) Missing -> Int", "E0401"),
            ("unknown_argument", "fn use_it(f: Action[Missing]) {}", "E0401"),
            ("wrong_argument", "fn use_it(f: Action[Int]) {}", "E0401"),
            ("forward_data", "fn use_it[Marker](f: Action[Marker]) {}\nfn main() { use_it.[Int](fn() -> Int { 3 }) }", "E0601"),
            ("drop_io", "fn bad(f: Pass[io]) -> Int { f() }", "E0801"),
            ("drop_async", "fn bad(f: Pass[async]) io -> Int { f() }", "E0801"),
            ("drop_user", "fn bad(f: Pass[Marker]) io -> Int { f() }", "E0801"),
            ("async_in_data", "fn bad(x: List[async]) {}", "E0401"),
        ]:
            check_diag(td, "alias_kind_" + name, effect_alias_defs + decl + "\n", code)

        impl_base = """module overlap
trait Tag {}
trait Key[T] {}
trait Mark {}
type Swapped[A,B] = Pair[B,A]
type AsList[T] = List[T]
type Twice[T] = Pair[T,T]
type Callback[T,E] = fn(T) fails E -> Int
type IoCallback[T,E] = fn(T) io fails E -> Int
effect Log { fn log() -> Int }
effect Tick { fn tick() -> Int }
type Logged[T] = fn(T) Log -> Bool
type Layout[T] = Pair[([AsList[T]; 2],Yes),Bool]
type Identity[T] = T
struct Pair[A,B] { a: A, b: B }
struct Wrap[T] { v: T }
struct Yes { n: Int }
impl Mark for Yes {}
"""
        for name, left, right, clash in [
            ("renamed", "impl[T] Tag for Wrap[T] {}", "impl[U] Tag for Wrap[U] {}", True),
            ("alias", "impl[T] Tag for Swapped[T,Int] {}", "impl[U] Tag for Pair[Int,U] {}", True),
            ("alias_disjoint", "impl[T] Tag for Swapped[T,Int] {}", "impl[U] Tag for Pair[Bool,U] {}", False),
            ("transformed", "impl[T] Tag for Layout[T] {}", "impl[U] Tag for Pair[([List[U]; 2],Yes),Bool] {}", True),
            ("transformed_disjoint", "impl[T] Tag for Layout[T] {}", "impl[U] Tag for Pair[([List[U]; 3],Yes),Bool] {}", False),
            ("repeated_alias", "impl[T] Tag for Twice[List[T]] {}", "impl[U] Tag for Pair[U,List[Int]] {}", True),
            ("repeated_alias_disjoint", "impl[T] Tag for Twice[List[T]] {}", "impl[U] Tag for Pair[U,Int] {}", False),
            ("transformed_trait", "impl[T] Key[Layout[T]] for Wrap[T] {}", "impl[U] Key[Pair[([List[U]; 2],Yes),Bool]] for Wrap[U] {}", True),
            ("alias_identity", "impl[T] Tag for Identity[Wrap[T]] {}", "impl[U] Tag for Wrap[U] {}", True),
            ("callback", "impl[T] Tag for Wrap[fn(T) -> Bool] {}", "impl[U] Tag for Wrap[fn(Int) -> U] {}", True),
            ("callback_failure", "impl[T] Tag for Wrap[Callback[T,Bool]] {}", "impl[U] Tag for Wrap[fn(Int) fails U -> Int] {}", True),
            ("callback_arity", "impl[T] Tag for Wrap[fn(T) -> Bool] {}", "impl[U] Tag for Wrap[fn(Int,Int) -> U] {}", False),
            ("callback_return", "impl[T] Tag for Wrap[fn(T) -> Bool] {}", "impl[U] Tag for Wrap[fn(U) -> Int] {}", False),
            ("named_callback", "impl[T] Tag for Wrap[Logged[T]] {}", "impl[U] Tag for Wrap[fn(Int) Log -> U] {}", True),
            ("named_callback_disjoint", "impl[T] Tag for Wrap[Logged[T]] {}", "impl[U] Tag for Wrap[fn(Int) Tick -> U] {}", False),
            ("named_callback_pure", "impl[T] Tag for Wrap[Logged[T]] {}", "impl[U] Tag for Wrap[fn(Int) -> U] {}", False),
            ("named_callback_order", "impl[T] Tag for Wrap[fn(T) Log, Tick -> Bool] {}",
             "impl[U] Tag for Wrap[fn(Int) Tick, Log -> U] {}", True),
            ("callback_io_overlap", "impl[T] Tag for Wrap[IoCallback[T,Bool]] {}", "impl[U] Tag for Wrap[fn(Int) io fails U -> Int] {}", True),
            ("callback_effects_disjoint", "impl[T] Tag for Wrap[IoCallback[T,Bool]] {}", "impl[U] Tag for Wrap[Callback[U,Bool]] {}", False),
            ("callback_async_vs_io", "impl[T] Tag for Wrap[fn(T) async -> T] {}", "impl[U] Tag for Wrap[fn(U) io -> U] {}", False),
            ("callback_unsafe", "impl[T] Tag for Wrap[fn(T) unsafe async io -> Int] {}", "impl[U] Tag for Wrap[fn(Bool) unsafe async io -> U] {}", True),
            ("callback_disjoint_failure", "impl[T] Tag for Wrap[Callback[T,Bool]] {}", "impl[U] Tag for Wrap[Callback[U,Int]] {}", False),
            ("callback_pure_vs_fails", "impl[T] Tag for Wrap[Callback[T,Bool]] {}", "impl[U] Tag for Wrap[fn(U) -> Int] {}", False),
            ("callback_cycle", "impl[T] Tag for Pair[T,fn() -> T] {}", "impl[U] Tag for Pair[U,U] {}", False),
            ("alias_fixed_name_shadow", "impl[Yes] Tag for Layout[Yes] {}", "impl[U] Tag for Pair[([List[U]; 2],Int),Bool] {}", False),
            ("nested_alias", "impl[T] Tag for Wrap[Swapped[T,Int]] {}", "impl[U] Tag for Wrap[Pair[Int,U]] {}", True),
            ("alias_in_trait", "impl[T] Key[Swapped[T,Int]] for Wrap[T] {}", "impl[U] Key[Pair[Int,U]] for Wrap[U] {}", True),
            ("alias_in_tuple_array", "impl[T] Tag for Wrap[([Swapped[T,Int]; 2],Int)] {}",
             "impl[U] Tag for Wrap[([Pair[Int,U]; 2],Int)] {}", True),
            ("nested_alias_disjoint", "impl[T] Tag for Wrap[Swapped[T,Int]] {}", "impl[U] Tag for Wrap[Pair[Bool,U]] {}", False),
            ("cross", "impl[T] Tag for Pair[Int,T] {}", "impl[T] Tag for Pair[T,Bool] {}", True),
            ("nested", "impl[T] Tag for Wrap[List[T]] {}", "impl[A] Tag for Wrap[A] {}", True),
            ("array", "impl[T] Tag for Wrap[[T; 3]] {}", "impl[A] Tag for Wrap[A] {}", True),
            ("array_size", "impl[T] Tag for Wrap[[T; 3]] {}", "impl[A] Tag for Wrap[[A; 4]] {}", False),
            ("array_cycle", "impl[T] Tag for Pair[T,[T; 2]] {}", "impl[U] Tag for Pair[[U; 2],U] {}", False),
            ("tuple", "impl[T] Tag for Wrap[(T,Int)] {}", "impl[A] Tag for Wrap[(Bool,A)] {}", True),
            ("mixed", "impl[T] Tag for Wrap[T] {}", "impl Tag for Wrap[Int] {}", True),
            ("bound", "impl[T: Mark] Tag for Wrap[T] {}", "impl Tag for Wrap[Yes] {}", True),
            ("where", "impl[T] Tag for Pair[T,Int] where T: Mark {}", "impl[U] Tag for Pair[Yes,U] {}", True),
            ("trait_arg", "impl[T] Key[T] for Wrap[T] {}", "impl[U] Key[Int] for Wrap[U] {}", True),
            ("disjoint_args", "impl[T] Key[T] for Wrap[T] {}", "impl[U] Key[List[U]] for Wrap[U] {}", False),
            ("disjoint_bound", "impl[T: Mark] Tag for Wrap[T] {}", "impl Tag for Wrap[Int] {}", False),
            ("repeated", "impl[T] Tag for Pair[T,T] {}", "impl Tag for Pair[Int,Bool] {}", False),
            ("recursive_equation", "impl[T] Tag for Pair[T,List[T]] {}", "impl[U] Tag for Pair[List[U],U] {}", False),
        ]:
            for order, (first, second) in enumerate(((left, right), (right, left))):
                file = os.path.join(td, "overlap_" + name + str(order) + ".swt")
                with open(file, "w") as src:
                    src.write(impl_base + first + "\n" + second + "\nfn main() {}\n")
                out = run_cmd([SWEAT, "check", file, "--json"])
                errors = [json.loads(line) for line in out.stderr.splitlines() if line.startswith("{")]
                line = len(impl_base.splitlines()) + 2
                diagnosed = any(d["code"] == "E0642" and d["primary"]["start"]["line"] == line
                                and any(note["span"]["start"]["line"] == line - 1 for note in d["notes"])
                                for d in errors)
                check((out.returncode == 1 and diagnosed) if clash else out.returncode == 0,
                      f"impl coherence {name} in declaration order {order + 1}", out.stderr)

        nested = "T"
        for _ in range(18):
            nested = f"Twice[{nested}]"
        check_diag(td, "repeated_alias_budget", impl_base + f"impl[T] Tag for {nested} {{}}\n", "E0601")

        rr, err = build_and_run(td, "generic_alias", """module generic_alias
type Flip[A, B] = Pair[B, A]
type Values[T] = List[T]
type Id[T] = T
type Link[T] = Box[Node[T]]
struct Node[T] { value: T, next: Option[Link[T]] }
struct Pair[A, B] { left: A, right: B }
type Forward[A,B] = Flip[A,B]
impl[A,B] Forward[A,B] { fn swapped_first(ref self) -> B { self.left } }
fn first[A, B](ref pair: Flip[A, B]) -> B { pair.left }
fn head[T](ref xs: Values[T]) -> T { xs[0] }
fn main() {
  let pair = Flip.[Int, String](left: "value", right: 37)
  assert first(ref pair) == "value"
  assert pair.swapped_first() == "value"
  var values: Values[Int] = List.empty()
  (inout values).push(37)
  assert head(ref values) == 37
  let bytes: Bytes = b"Z"
  assert head(ref bytes) == 90u8
  let n = Node.[Id[Int]](value: pair.right, next: Option.none)
  assert n.value == 37
}
""")
        check(err is None, "generic aliases preserve identity, inference, constructor order and boxed recursion", err)
        _, err = build_and_run(td, "specialization_identity", """module specialization_identity
struct Wrap[T] { x: T }
type Pair = (Int, Bool)
fn keep[T](w: Wrap[T]) -> Wrap[T] { w }
fn tuple(w: Wrap[(Int, Bool)]) -> Wrap[Pair] { keep.[Pair](w) }
fn array(w: Wrap[[Int; 2]]) -> Wrap[[Int; 2]] { w }
fn callback(w: Wrap[fn() io -> Int]) -> Wrap[fn() io -> Int] { w }
fn nested(w: Option[Wrap[(Int, Bool)]]) -> Option[Wrap[Pair]] { w }
fn value() io -> Int { 19 }
fn main() io {
  let w = tuple(Wrap.[Pair](x: (17, true)))
  let (n, flag) = w.x
  assert n == 17 && flag
  assert array(Wrap.[[Int; 2]](x: [3, 5])).x[1] == 5
  let f = callback(Wrap.[fn() io -> Int](x: value)).x
  assert f() == 19
  assert nested(Option.some(w)).is_some()
}
""")
        check(err is None, "generic specializations preserve tuple, array and callback identity", err)
        _, err = build_and_run(td, "effect_specialization", """module effect_specialization
effect Read[T] { fn read() -> Int }
fn fetch() Read[(Int, Bool)] -> Int { perform Read[(Int, Bool)].read() }
fn main() {
  let n = handle { fetch() } with Read[(Int, Bool)] { fn read(resume) { resume(23) } }
  assert n == 23
}
""")
        check(err is None, "generic effect handlers match structurally equal type arguments", err)
        for name, left, right in [
            ("array_size", "[Int; 2]", "[Int; 3]"),
            ("tuple_order", "(Int, Bool)", "(Bool, Int)"),
            ("callback_io", "fn() io -> Int", "fn() -> Int"),
            ("callback_async", "fn() async -> Int", "fn() io -> Int"),
            ("callback_unsafe", "fn() unsafe -> Int", "fn() -> Int"),
            ("callback_failure", "fn() fails Bool -> Int", "fn() fails Int -> Int"),
            ("named_effect", "fn() Mark -> Int", "fn() -> Int"),
            ("nominal", "Left", "Right"),
        ]:
            check_diag(td, "specialization_" + name,
                       "module distinct_types\nstruct Wrap[T] { x: T }\n"
                       "struct Left { x: Int }\nstruct Right { x: Int }\neffect Mark { fn mark() -> Int }\n"
                       f"fn change(w: Wrap[{left}]) -> Wrap[{right}] {{ w }}\n", "E0601")

        for name, decl, code in [
            ("generic_alias_cycle", "type A[T] = (T, B[List[T]])\ntype B[T] = A[T]", "E0601"),
            ("generic_alias_unknown", "type A[T] = Missing[T]", "E0401"),
            ("generic_alias_missing_arg", "type A[T] = T\nfn f(x: A) {}", "E0601"),
            ("generic_alias_arity", "type A[T] = T\nfn f(x: A[Int, Bool]) {}", "E0601"),
            ("generic_alias_duplicate", "type A[T, T] = T", "E0408"),
            ("generic_alias_bound", "trait Marker {}\ntype A[T: Marker] = Int\nfn f(x: A[Bool]) {}", "E0610"),
            ("generic_alias_bound_body", "trait Marker {}\ntype A[T: Marker] = Int\nfn main() { let _: A[Bool] = 1 }", "E0610"),
        ]:
            check_diag(td, name, "module ga\n" + decl + "\n", code)

        alias_impls = """module alias_impls
trait Mark {}
trait Key[T] {}
trait Enabled {}
struct Item { n: Int }
struct Other { n: Int }
struct Wrap[T] { v: T }
impl Mark for Item {}
impl Key[Bool] for Item {}
type Guard[T: Mark] = Wrap[T]
type Keyed[K,T: Key[K]] = Wrap[T]
type DropArg[A,B] = Wrap[B]
type Limit[T: Mark,X] = DropArg[X,T]
impl[T] Enabled for Limit[T,String] {}
impl[T] Guard[T] { fn value(ref self) -> T { self.v } }
impl[T] Keyed[Bool,T] { fn bool_key(ref self) -> Bool { true } }
impl[T] DropArg[(String,T),T] { fn score(ref self) -> Int { 23 } }
struct Requires[T] where T: Mark { x: T }
impl[T] DropArg[Option[Requires[T]],T] { fn marked(ref self) -> T { self.v } }
type CallbackSlot[effect E] = Wrap[fn() E -> Int]
impl[effect E] CallbackSlot[E] { fn run(ref self) E -> Int { let cb = self.v; cb() } }
fn value_io() io -> Int { 21 }
fn need[T:Enabled](x: T) {}
"""
        _, err = build_and_run(td, "alias_impls", alias_impls + """fn main() io {
  let w = Wrap.[Item](v:Item(n: 19))
  need(w)
  assert w.value().n == 19 && w.score() == 23 && w.bool_key()
  assert w.marked().n == 19
  let slot = CallbackSlot.[io](v: value_io)
  assert slot.run() == 21
}
""")
        check(err is None, "bounded alias methods and erasure through nested receiver aliases", err)
        for name, decl, code in [
            ("trait_bound", "fn bad(w: Wrap[Other]) { need(w) }", "E0610"),
            ("method_bound", "fn bad(w: Wrap[Other]) -> Other { w.value() }", "E0610"),
            ("bound_arg", "impl[T] Keyed[Int,T] { fn int_key(ref self) {} }\nfn bad(w: Wrap[Item]) { w.int_key() }", "E0610"),
            ("erased_unknown", "impl[T] DropArg[Missing,T] {}", "E0401"),
            ("erased_arity", "impl[T] DropArg[Wrap[T,T],T] {}", "E0601"),
            ("erased_open_bound", "fn bad(w: Wrap[Other]) -> Other { w.marked() }", "E0610"),
            ("erased_array_length", "impl[T] DropArg[[T; -1],T] {}", "E1301"),
            ("callback_effect", "fn bad(x: CallbackSlot[io]) -> Int { x.run() }", "E0801"),
            ("retained_kind", "impl[effect E] DropArg[Int,List[E]] {}", "E0601"),
            ("callback_kind", "impl[T] CallbackSlot[T] {}", "E0601"),
            ("erased_unconstrained", "impl[T] DropArg[T,Int] {}", "E0601"),
            ("erased_bound", "struct Checked[T:Mark] { x:T }\nimpl[T] DropArg[Checked[Other],T] {}", "E0610"),
            ("overlap", "impl Enabled for Wrap[Item] {}", "E0642"),
        ]:
            check_diag(td, "alias_impl_" + name, alias_impls + decl + "\n", code)

        rr, err = build_and_run(td, "recursive_layout", """module recursive_layout
struct Outer[T] { value: T, child: Box[Inner[T]] }
struct Inner[T] { parent: Outer[T], flag: U8 }
@repr(packed)
struct Packed[T] { flag: U8, value: T }
struct Counted { bytes: [U8; @size_of(Width)] }
struct Width { value: Int }
type PackedWord[T] = Packed[T]
const PACKED_SIZE: Int = comptime @size_of(PackedWord[Int])
fn main() {
  assert @size_of(Outer[Int]) == 16
  assert @size_of(Inner[Int]) == 24
  assert @size_of(Counted) == 8
  assert PACKED_SIZE == 9
  assert @align_of(PackedWord[Int]) == 1
}
""")
        check(err is None, "finite recursive types, dependent field sizes and packed generic layouts", err)
        for name, decl, code in [
            ("recursive_value", "struct A[T] { x: Option[A[T]] }\nfn f(ref x: A[Int]) {}", "E0601"),
            ("recursive_mutual_value", "struct A[T] { b: B[T] }\nstruct B[T] { a: A[T] }\nfn f(ref x: A[Int]) {}", "E0601"),
            ("recursive_array_size", "struct A { bytes: [U8; @size_of(A)] }", "E0601"),
            ("large_array", "type A = [[U64; 16777216]; 32]", "E0601"),
            ("large_record", "type Block = [[U8; 65536]; 16384]\nstruct Both { left: Block, right: Block }", "E0601"),
            ("large_tuple", "type Block = [[U8; 65536]; 16384]\ntype Both = (Block, Block)", "E0601"),
            ("large_variant", "type Block = [[U8; 65536]; 16384]\nenum Both { pair(Block, Block) }", "E0601"),
            ("large_repeat", "fn main() { let _ = [0u8; 16777217] }", "E1301"),
            ("large_repeat_extent", "fn main() { let _ = [[0u64; 16777216]; 32] }", "E0601"),
        ]:
            check_diag(td, name, "module layout\n" + decl + "\n", code)

        for name, decl, code in [
            ("repeat_box", "fn main() { let _ = [Box.new(3); 2] }", "E1042"),
            ("repeat_tuple", 'fn main() { let _ = [(1, "s"); 2] }', "E1042"),
            ("repeat_generic", 'struct Wrap[T] { x: T }\nfn main() { let _ = [Wrap(x: "s"); 2] }', "E1042"),
            ("global_string", "var NAME: String", "E1042"),
            ("global_owned", "struct Wrap { x: Box[Int] }\nvar VALUE: Wrap", "E1042"),
            ("global_type", "var N: U32 = true", "E0601"),
            ("global_array_size", "var ROW: [U16; 3] = [0u16; 2]", "E0601"),
            ("global_nonconst", "fn f() -> Int { 2 }\nvar N: Int = f()", "E1301"),
        ]:
            check_diag(td, name, "module ownership\n" + decl + "\n", code)

        alias_pkg = os.path.join(td, "alias_modules")
        alias_src = os.path.join(alias_pkg, "src")
        os.makedirs(alias_src)
        with open(os.path.join(alias_pkg, "sweat.json"), "w") as manifest:
            json.dump({"name": "alias_modules", "src": "src"}, manifest)
        with open(os.path.join(alias_src, "types.swt"), "w") as module:
            module.write("""module alias_modules.types
pub type Flipped[A, B] = Pair[B, A]
pub type WithMark[T] = Pair[Marked,Option[T]]
pub fn sample() -> WithMark[Int] { Pair.[Marked,Option[Int]](x: Marked(n: 11), y: Option.some(9)) }
pub struct Pair[A, B] { pub x: A, pub y: B }
pub trait Marker {}
pub struct Marked { pub n: Int }
impl Marker for Marked {}
pub type OnlyMarked[T: Marker] = Pair[T,Int]
pub fn marked_pair() -> OnlyMarked[Marked] { Pair.[Marked,Int](x: Marked(n: 13), y: 17) }
pub type Guarded[T: Marker] = Int
pub fn read(ref x: Guarded[Marked]) -> Int { x }
""")
        with open(os.path.join(alias_src, "main.swt"), "w") as entry:
            entry.write("""module alias_modules.main
use alias_modules.types (Flipped, WithMark, read, sample, OnlyMarked, marked_pair)
trait Marker {}
impl[T] OnlyMarked[T] { fn marked_value(ref self) -> Int { self.y } }
struct Marked { other: Bool }
impl[Marked] WithMark[Marked] { fn value(ref self) -> Option[Marked] { self.y } }
struct Pair[A, B] { v: A, w: B }
impl[A,B] Flipped[A,B] { fn first_value(ref self) -> B { self.x } }
fn left[A, B](ref x: Flipped[A, B]) -> B { x.x }
type Fallible[E] = fn(Int) fails E -> Int
struct Handler[T] { cb: T }
impl[E] Handler[Fallible[E]] { fn run(ref self, n: Int) fails E -> Int { let cb = self.cb; cb(n)? } }
fn checked(n: Int) fails Bool -> Int { if n == 0 { fail true } return n + 1 }
fn apply[E](f: fn(Int) fails E -> Int, n: Int) fails E -> Int { f(n)? }
fn callbacks() fails Bool -> Int {
  let cb: Fallible[Bool] = checked
  let h = Handler.[Fallible[Bool]](cb: cb)
  let recovered = h.cb(0) else { 41 }
  assert recovered == 41
  assert (h.cb)(1)? == 2
  h.run(2)? + apply(cb, 3)?
}
fn main() {
  let pair = Flipped.[Bool, Int](x: 19, y: true)
  assert left(ref pair) == 19
  assert pair.first_value() == 19
  assert marked_pair().marked_value() == 17
  assert read(ref pair.x) == 19
  let total = callbacks() else { 0 }
  assert total == 7
  match sample().value() { .some(n) { assert n == 9 } .none { assert false } }
}
""")
        imported = run_cmd([SWEAT, "run", alias_pkg, "--human"])
        check(imported.returncode == 0, "alias scope, transformed impls, and typed callback failure inference", imported.stderr)

        const_pkg = os.path.join(td, "const_modules")
        const_src = os.path.join(const_pkg, "src")
        os.makedirs(const_src)
        with open(os.path.join(const_pkg, "sweat.json"), "w") as manifest:
            json.dump({"name": "const_modules", "src": "src"}, manifest)
        with open(os.path.join(const_src, "values.swt"), "w") as helper:
            helper.write("""module const_modules.values
pub const LABEL: String = SEED + "val"
const SEED: String = comptime { "ex" + "ample" }
pub const NUMS: [Int; 2] = comptime { [10, 17] }
pub const LETTER: Char = 'q'
""")
        with open(os.path.join(const_src, "main.swt"), "w") as entry:
            entry.write("""module const_modules.main
use const_modules.values
use const_modules.values (LABEL)
const QUALIFIED: String = comptime { values.LABEL + "!" }
const IMPORTED: String = LABEL + "?"
const PICK: Int = comptime { values.NUMS[1] }
const ORDER: Bool = comptime { values.LETTER < 'z' }
fn main() {
  assert QUALIFIED == "exampleval!"
  assert IMPORTED == "exampleval?"
  assert PICK == 17 && ORDER
}
""")
        imported = run_cmd([SWEAT, "run", const_pkg, "--human"])
        check(imported.returncode == 0, "qualified and imported constants resolve in their owning module", imported.stderr)

        large_pkg = os.path.join(td, "many_files")
        source_dir = os.path.join(large_pkg, "src")
        os.makedirs(source_dir)
        with open(os.path.join(large_pkg, "sweat.json"), "w") as manifest:
            json.dump({"name": "many_files", "src": "src"}, manifest)
        for index in range(520):
            with open(os.path.join(source_dir, f"part{index:03}.swt"), "w") as part:
                part.write(f"module many_files.part{index:03}\npub fn value() -> Int {{ {index} }}\n")
        with open(os.path.join(source_dir, "main.swt"), "w") as entry:
            entry.write("module many_files.main\nuse many_files.part519 (value)\n"
                        "fn main() { assert value() == 519 }\n")
        large = run_cmd([SWEAT, "run", large_pkg, "--human"])
        check(large.returncode == 0, "521 source files resolve and execute across file table growth", large.stderr)

        print("=== 1. String, Heap Allocator & std.core Methods ===")
        rr, err = build_and_run(td, "strings", """module strings
use std.io (println)

fn main() io -> Unit {
  let a = "Hello, " + "Sweat!"
  assert a == "Hello, Sweat!"
  assert a != "Hello, Rust!"
  assert a.len() == 13usize
  assert !a.is_empty()
  assert "".is_empty()
  assert a.starts_with("Hello")
  assert a.ends_with("Sweat!")
  assert a.contains("Swe")
  assert !a.contains("XYZ")
  let trimmed = "  \\t hi there \\n ".trim()
  assert trimmed == "hi there"
  assert "AbC-123".to_lower() == "abc-123"
  match a.strip_prefix("Hello, ") {
    .some(rest) {
      assert rest == "Sweat!"
    }
    .none {
      assert false
    }
  }
  match "alpha,beta,gamma".index_of(",") {
    .some(idx) {
      assert idx == 5usize
    }
    .none {
      assert false
    }
  }
  match "alpha,beta,gamma".find(",") {
    .some(idx) {
      assert idx == 5usize
    }
    .none {
      assert false
    }
  }
  assert "alpha".find("z").is_none()
  let parts = "alpha,beta,gamma".split(",")
  assert parts.len() == 3usize
  assert parts[0usize] == "alpha"
  assert parts[1usize] == "beta"
  assert parts[2usize] == "gamma"
  assert parts.join("|") == "alpha|beta|gamma"
  match "-42".parse_int() {
    .some(v) {
      assert v == -42
    }
    .none {
      assert false
    }
  }
  assert String.from_int(-12345) == "-12345"
  assert String.from_u64(9876543210u64) == "9876543210"
  assert String.from_bool(true) == "true"
  assert String.from_byte(65u8) == "A"
  /* Stress slab reuse + large alloc > 2048B */
  var big = ""
  var i = 0
  while i < 300 {
    big = big + "0123456789"
    i += 1
  }
  assert big.len() == 3000usize
  println(a)
}
""")
        check(err is None and rr.stdout.strip() == "Hello, Sweat!", "String concat, eq, std.core methods & heap stress", err or repr(rr.stdout))

        print("\n=== 2. List[T], Bytes, Char, Option[T], Result[T, E] ===")
        rr, err = build_and_run(td, "collections", """module collections
use std.io (println)

fn main() io -> Unit {
  var xs: List[Int] = List.empty()
  assert xs.is_empty()
  var i = 1
  while i <= 20 {
    (inout xs).push(i * 10)
    i += 1
  }
  assert xs.len() == 20usize
  assert xs[0usize] == 10
  assert xs[19usize] == 200
  xs[2usize] = 999
  assert xs[2usize] == 999
  var sum = 0
  for v in xs {
    sum += v
  }
  /* 10+20+999+40+...+200 = 2100 - 30 + 999 = 3069 */
  assert sum == 3069
  match (inout xs).pop() {
    .some(last) {
      assert last == 200
    }
    .none {
      assert false
    }
  }
  assert xs.len() == 19usize
  assert xs.get(99usize).is_none()
  assert xs.get(0usize).unwrap_or(-1) == 10

  /* Bytes literal + push + roundtrip to String */
  var bs: Bytes = b"hi"
  assert bs.len() == 2usize
  (inout bs).push(33u8)
  assert bs.as_string() == "hi!"
  let bs2 = Bytes.from_string("ok")
  assert bs2.len() == 2usize

  /* Char literals & pattern matching */
  let ch: Char = 'Z'
  assert ch == 'Z'
  let kind = match ch {
    'A' {
      1
    }
    'Z' {
      2
    }
    _ {
      0
    }
  }
  assert kind == 2
  match "hello".first() {
    .some(c0) {
      assert c0 == 'h'
    }
    .none {
      assert false
    }
  }
  println("collections ok")
}
""")
        check(err is None and rr.stdout.strip() == "collections ok", "List[T], Bytes, Char, Option, for-in, indexing", err or repr(rr.stdout))

        print("\n=== 3. fails E, fail, ?, From Conversion, main() fails IoError ===")
        rr, err = build_and_run(td, "fails_ok", """module fails_ok
use std.io (println)

struct LowErr {
  pub code: Int
}

struct HighErr {
  pub msg: String
}

impl From[LowErr] for HighErr {
  pub fn from(e: LowErr) -> HighErr {
    HighErr(msg: "low:" + String.from_int(e.code))
  }
}

fn may_fail(x: Int) fails LowErr -> Int {
  if x < 0 {
    fail LowErr(code: x)
  }
  x * 2
}

fn outer(x: Int) fails HighErr -> Int {
  let v = may_fail(x)?
  v + 1
}

fn unit_fails(bad: Bool) fails HighErr -> Unit {
  if bad {
    fail LowErr(code: 99)
  }
}

fn opt_chain(a: Option[Int], b: Option[Int]) -> Option[Int] {
  let x = a?
  let y = b?
  Option.some(x + y)
}

fn main() io -> Unit {
  match outer(5) {
    .ok(v) {
      assert v == 11
    }
    .err(_) {
      assert false
    }
  }
  match outer(-7) {
    .ok(_) {
      assert false
    }
    .err(e) {
      assert e.msg == "low:-7"
    }
  }
  assert unit_fails(false).is_ok()
  assert unit_fails(true).is_err()
  assert opt_chain(Option.some(3), Option.some(4)).unwrap_or(0) == 7
  assert opt_chain(Option.some(3), Option.none).is_none()
  println("fails ok")
}
""")
        check(err is None and rr.stdout.strip() == "fails ok", "fails E, fail, ? on Result/Option, From conversion, Unit fails", err or repr(rr.stdout))

        rr, err = build_and_run(td, "main_fails_err", """module main_fails_err

fn boom() fails IoError -> Int {
  fail IoError(code: 2, message: "disk exploded")
}

fn main() fails IoError -> Unit {
  let _ = boom()?
}
""", expect_rc=1)
        check(err is None and "error: disk exploded" in rr.stderr, "main() fails IoError exits 1 and prints error to stderr", err or repr(rr.stderr))

        check_diag(td, "e0621", """module e0621
fn bad() -> Int {
  let r: Result[Int, String] = Result.ok(1)
  r?
}
""", "E0621")
        check_diag(td, "e0620", """module e0620
fn bad() -> Int {
  let o: Option[Int] = Option.none
  o?
}
""", "E0620")
        check_diag(td, "e0623", """module e0623
fn bad() fails Int -> Int {
  let x = 42
  x?
}
""", "E0623")

        rr, err = build_and_run(td, "result_err_projection", """module result_err_projection
use std.io (println)

fn main() io -> Unit {
  let good: Result[Int, String] = Result.ok(7)
  let bad: Result[Int, String] = Result.err("boom")
  assert good.err().is_none()
  assert bad.err().unwrap_or("x") == "boom"
  assert good.ok().unwrap_or(0) == 7
  let amb: Option[String] = Result.err("zap").err()
  assert amb.unwrap_or("x") == "zap"
  println("err-projection")
}
""")
        check(err is None and rr.stdout.strip() == "err-projection", "Result.err() projection, symmetric to Result.ok()", err or repr(rr.stdout))

        rr, err = build_and_run(td, "f64_i64_checked", """module f64_i64_checked
use std.core (f64_to_i64_checked)
use std.rt (f64_from_bits)
use std.io (println)

fn main() io -> Unit {
  assert f64_to_i64_checked(1.5).unwrap_or(9) == 1
  assert f64_to_i64_checked(0.0 - 1.5).unwrap_or(9) == -1
  assert f64_to_i64_checked(1.0e30).is_none()
  assert f64_to_i64_checked(f64_from_bits(0x7FF0000000000000u64)).is_none()
  assert f64_to_i64_checked(f64_from_bits(0x7FF8000000000000u64)).is_none()
  assert f64_to_i64_checked(0.0 - 9223372036854775808.0).unwrap_or(9) == Int.min
  assert f64_to_i64_checked(9223372036854775808.0).is_none()
  println("f64-checked")
}
""")
        check(err is None and rr.stdout.strip() == "f64-checked", "checked f64->i64 rejects NaN, infinity and out-of-range instead of saturating", err or repr(rr.stdout))

        e0007_path = os.path.join(td, "e0007_nested.swt")
        with open(e0007_path, "w") as f:
            f.write("module e0007_nested\n/* outer comment\n/* inner comment\nfn main() io -> Unit {\n}\n")
        e0007_run = run_cmd([SWEAT, "check", e0007_path, "--json"])
        e0007_codes = []
        e0007_notes = []
        for line in e0007_run.stderr.splitlines():
            line = line.strip()
            if line.startswith("{"):
                try:
                    diag = json.loads(line)
                except json.JSONDecodeError:
                    continue
                e0007_codes.append(diag.get("code", ""))
                for note in diag.get("notes", []):
                    e0007_notes.append(note.get("message", ""))
        check(e0007_run.returncode != 0 and "E0007" in e0007_codes and any("nested block comment opened here" in m for m in e0007_notes), "E0007 names the unclosed nested /* position", f"codes={e0007_codes} notes={e0007_notes} stderr={e0007_run.stderr.strip()[:300]}")

        print("\n=== 4. impl Blocks, Traits, Generics & Monomorphization ===")
        rr, err = build_and_run(td, "impl_generics", """module impl_generics
use std.io (println)

trait Measurable {
  fn measure(ref self) -> Int
}

struct Counter {
  pub value: Int
}

impl Counter {
  pub fn new(start: Int) -> Counter {
    Counter(value: start)
  }

  pub fn get(ref self) -> Int {
    self.value
  }

  pub fn bump(inout self, delta: Int) -> Unit {
    self.value += delta
  }
}

impl Measurable for Counter {
  pub fn measure(ref self) -> Int {
    self.value * 10
  }
}

struct Box[T] {
  pub item: T
}

impl[T] Box[T] {
  pub fn wrap(v: T) -> Box[T] {
    Box(item: v)
  }

  pub fn peek(ref self) -> T {
    self.item
  }
}

enum Either[A, B] {
  left(A)
  right(B)
}

fn id[T](x: T) -> T {
  x
}

fn pick_second[A, B](_a: A, b: B) -> B {
  b
}

fn main() io -> Unit {
  var c = Counter.new(10)
  (inout c).bump(5)
  assert c.get() == 15
  assert c.measure() == 150

  let bi = Box.[Int].wrap(42)
  assert bi.peek() == 42
  let bs = Box.[String].wrap("boxed")
  assert bs.peek() == "boxed"

  assert id(123) == 123
  assert id("hello") == "hello"
  assert id.[Int](77) == 77
  assert pick_second("ignore", 99) == 99

  let e: Either[Int, String] = Either.[Int, String].right("yay")
  match e {
    .left(_) {
      assert false
    }
    .right(s) {
      assert s == "yay"
    }
  }
  println("impl generics ok")
}
""")
        check(err is None and rr.stdout.strip() == "impl generics ok", "impl/trait/inout self/generic struct+enum+fn+impl", err or repr(rr.stdout))

        print("\n=== 5. Non-Escaping Closures & Higher-Order Functions ===")
        rr, err = build_and_run(td, "closures", """module closures
use std.io (println)

fn apply_twice(x: Int, f: fn(Int) -> Int) -> Int {
  f(f(x))
}

fn map_sum(ref xs: List[Int], f: fn(Int) -> Int) -> Int {
  var total = 0
  for v in xs {
    total += f(v)
  }
  total
}

fn main() io -> Unit {
  let k = 5
  let r1 = apply_twice(10, fn(x) x + k)
  assert r1 == 20

  let mult = 3
  let bias = 1
  var xs: List[Int] = List.empty()
  (inout xs).push(1)
  (inout xs).push(2)
  (inout xs).push(4)
  let r2 = map_sum(xs, fn(v) -> Int {
    let scaled = v * mult
    scaled + bias
  })
  /* (3+1) + (6+1) + (12+1) = 24 */
  assert r2 == 24
  println("closures ok")
}
""")
        check(err is None and rr.stdout.strip() == "closures ok", "Non-escaping closures (expr + block + multi-capture)", err or repr(rr.stdout))

        print("\n=== 6. Standard Library: std.io, std.env, std.fs, std.proc, std.sandbox ===")
        sub_dir = os.path.join(td, "fs_sandbox")
        rr, err = build_and_run(td, "stdlib_all", f"""module stdlib_all
use std.io (println, eprintln, print, eprint)
use std.env (args, var_opt, current_exe)
use std.fs (
  mkdir_all, write_string, atomic_write, read_to_string, read_bounded,
  exists, is_file, is_dir, is_symlink, read_dir, file_size, stat_identity, remove_file
)
use std.proc (pid, uid, monotonic_ms, sleep_ms, capture_stdout)
use std.sandbox (no_new_privs, memfd_sealed)

fn main() io fails IoError -> Unit {{
  let argv_l = args()
  assert argv_l.len() == 3usize
  assert argv_l[1usize] == "arg1"
  assert argv_l[2usize] == "arg2"
  match var_opt("SWEAT_TEST_VAR") {{
    .some(v) {{
      assert v == "hello_env"
    }}
    .none {{
      assert false
    }}
  }}
  assert var_opt("SWEAT_NONEXISTENT_XYZ").is_none()
  let exe = current_exe()?
  assert exe.len() > 0usize

  let root = "{sub_dir}"
  let nested = root + "/a/b"
  mkdir_all(nested)?
  assert is_dir(nested)
  let f1 = nested + "/hello.txt"
  write_string(f1, "line1\\nline2")?
  assert exists(f1)
  assert is_file(f1)
  assert !is_symlink(f1)
  let c1 = read_to_string(f1)?
  assert c1 == "line1\\nline2"
  assert file_size(f1)? == 11u64

  let f2 = nested + "/atomic.txt"
  atomic_write(f2, "atomic_payload")?
  assert read_bounded(f2, 1024usize)? == "atomic_payload"
  let sid = stat_identity(f2)?
  assert sid.len() > 4usize
  assert sid.contains(":14:")

  let entries = read_dir(nested)?
  assert entries.len() == 2usize
  remove_file(f1)?
  assert !exists(f1)

  /* std.proc */
  assert pid() > 0
  assert uid() >= 0
  let t0 = monotonic_ms()
  sleep_ms(15u64)
  let t1 = monotonic_ms()
  assert t1 >= t0 + 10u64

  var cargs: List[String] = List.empty()
  (inout cargs).push("proc_ok")
  let out = capture_stdout("/bin/echo", cargs)?
  assert out.trim() == "proc_ok"

  /* std.sandbox */
  no_new_privs()?
  let mfd = memfd_sealed("test_mod", "sealed_data")?
  assert mfd >= 0

  print("std_")
  println("ok")
  eprint("err_")
  eprintln("ok")
}}
""", args=["arg1", "arg2"], env={**os.environ, "SWEAT_TEST_VAR": "hello_env"})
        check(
            err is None and rr.stdout.strip() == "std_ok" and rr.stderr.strip() == "err_ok",
            "std.io + std.env + std.fs + std.proc + std.sandbox",
            err or f"stdout={rr.stdout!r}, stderr={rr.stderr!r}",
        )

        print("\n=== 7. Tooling: sweat test, sweat fmt, sweat query, sweat mcp ===")
        test_file = os.path.join(td, "unit_tests.swt")
        with open(test_file, "w") as f:
            f.write("""module unit_tests

fn add(a: Int, b: Int) -> Int {
  a + b
}

test "addition works" {
  assert add(2, 3) == 5
}

test "strings work" {
  let s = "ab" + "cd"
  assert s == "abcd"
}
""")
        tr = run_cmd([SWEAT, "test", test_file])
        check(
            tr.returncode == 0 and "[PASS] addition works" in tr.stdout and "[PASS] strings work" in tr.stdout,
            "sweat test passing suite",
            f"rc={tr.returncode}, out={tr.stdout!r}, err={tr.stderr!r}",
        )

        test_fail_file = os.path.join(td, "unit_fail.swt")
        with open(test_fail_file, "w") as f:
            f.write("""module unit_fail

test "fails cleanly" {
  assert 1 == 2
}

test "still runs after failure" {
  assert 2 + 2 == 4
}
""")
        tfr = run_cmd([SWEAT, "test", test_fail_file])
        check(
            tfr.returncode == 1 and "[FAIL] fails cleanly" in tfr.stderr and "[PASS] still runs after failure" in tfr.stdout,
            "sweat test fork-isolated failure continues running remaining tests",
            f"rc={tfr.returncode}, out={tfr.stdout!r}, err={tfr.stderr!r}",
        )

        # GAP-42: `?` inside test blocks. A passing `?` (Result and
        # Option) passes; an erring `?` fails the test with the
        # converted error printed panic-style, never a false pass.
        test_try_ok_file = os.path.join(td, "unit_try_ok.swt")
        with open(test_try_ok_file, "w") as f:
            f.write("""module unit_try_ok
fn ok() -> Result[Int, String] { Result.ok(3) }
fn some() -> Option[Int] { Option.some(9) }
test "passing result" {
  let v = ok()?
  assert v == 3
}
test "passing option" {
  let v = some()?
  assert v == 9
}
""")
        ttr = run_cmd([SWEAT, "test", test_try_ok_file])
        check(
            ttr.returncode == 0 and "[PASS] passing result" in ttr.stdout and "[PASS] passing option" in ttr.stdout,
            "sweat test `?` passes on ok/some in test blocks",
            f"rc={ttr.returncode}, out={ttr.stdout!r}, err={ttr.stderr!r}",
        )
        test_try_fail_file = os.path.join(td, "unit_try_fail.swt")
        with open(test_try_fail_file, "w") as f:
            f.write("""module unit_try_fail
fn bad() -> Result[Int, String] { Result.err("boom") }
test "erring result" {
  let v = bad()?
  assert v == 3
}
""")
        ttfr = run_cmd([SWEAT, "test", test_try_fail_file])
        check(
            ttfr.returncode == 1 and "[FAIL] erring result" in ttfr.stderr and "panic: boom" in ttfr.stderr,
            "sweat test erring `?` fails with converted error (no false pass)",
            f"rc={ttfr.returncode}, out={ttfr.stdout!r}, err={ttfr.stderr!r}",
        )
        test_try_none_file = os.path.join(td, "unit_try_none.swt")
        with open(test_try_none_file, "w") as f:
            f.write("""module unit_try_none
fn none() -> Option[Int] { Option.none }
test "none option" {
  let v = none()?
  assert v == 9
}
""")
        ttnr = run_cmd([SWEAT, "test", test_try_none_file])
        check(
            ttnr.returncode == 1 and "[FAIL] none option" in ttnr.stderr and "panic:" in ttnr.stderr and "none" in ttnr.stderr,
            "sweat test `?` on none fails the test",
            f"rc={ttnr.returncode}, out={ttnr.stdout!r}, err={ttnr.stderr!r}",
        )

        # sweat fmt & sweat fmt --check
        fmt_file = os.path.join(td, "ugly.swt")
        with open(fmt_file, "w") as f:
            f.write("module ugly;\n\n\nfn main() io -> Unit{\n\tlet x = 1;  \n  let _ = x;\n}\n\n\n")
        fcr = run_cmd([SWEAT, "fmt", fmt_file, "--check", "--json"])
        check(fcr.returncode == 1 and '"E0700"' in fcr.stderr and '"is_machine_applicable":true' in fcr.stderr, "sweat fmt --check reports E0700 with machine-applicable fix", f"rc={fcr.returncode}, err={fcr.stderr[:250]}")
        fr = run_cmd([SWEAT, "fmt", fmt_file])
        check(fr.returncode == 0, "sweat fmt formats file in-place", fr.stderr)
        with open(fmt_file) as f:
            fmt1 = f.read()
        fcr2 = run_cmd([SWEAT, "fmt", fmt_file, "--check", "--json"])
        check(fcr2.returncode == 0, "sweat fmt is idempotent (--check passes after fmt)", f"formatted:\n{fmt1}\nerr:{fcr2.stderr}")

        # sweat query
        q_file = os.path.join(td, "qsample.swt")
        with open(q_file, "w") as f:
            f.write("""module qsample

struct Box {
  pub x: Int
}

impl Box {
  pub fn get(ref self) -> Int {
    self.x
  }
}

fn helper(x: Int) fails String -> Int {
  if x < 0 {
    fail "neg"
  }
  x
}

fn caller(x: Int) io fails String -> Int {
  let v = helper(x)?
  std.io.println("hi")
  v
}
""")
        for tool, expect_key in [
            ("outline", "modules"),
            ("hash", "hashes"),
            ("effect_set", "functions"),
            ("failure_points", "failure_points"),
            ("callers", "callers"),
            ("callees", "callees"),
            ("impls", "impls"),
        ]:
            qr = run_cmd([SWEAT, "query", tool, q_file])
            try:
                data = json.loads(qr.stdout)
                check(qr.returncode == 0 and expect_key in data, f"sweat query {tool}", qr.stdout[:180])
            except Exception as exc:
                fail(f"sweat query {tool}", f"rc={qr.returncode}, err={exc}, out={qr.stdout[:180]}")

        # Verify CNSA 2.0 SHA-512 hash length (128 hex chars)
        hr = run_cmd([SWEAT, "query", "hash", q_file, "helper"])
        hdata = json.loads(hr.stdout)
        ih = hdata["hashes"][0]["interface_hash"]
        bh = hdata["hashes"][0]["body_hash"]
        check(len(ih) == 128 and len(bh) == 128 and ih != bh, "sweat query hash emits distinct 128-hex SHA-512 interface & body hashes", f"ih={ih}, bh={bh}")

        # sweat mcp (JSON-RPC 2.0 over stdio, confined to workspace root)
        mcp_in = (
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}) + "\n"
            + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
            + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}) + "\n"
            + json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "sweat/outline", "arguments": {"path": q_file}}}) + "\n"
        )
        mr = run_cmd([SWEAT, "mcp"], stdin_data=mcp_in, cwd=td)
        mlines = [json.loads(l) for l in mr.stdout.splitlines() if l.strip()]
        check(
            mr.returncode == 0
            and len(mlines) == 3
            and mlines[0]["id"] == 1
            and mlines[0]["result"]["serverInfo"]["name"] == "sweat"
            and len(mlines[1]["result"]["tools"]) == 10
            and any(t.get("name") == "sweat/inspect" for t in mlines[1]["result"]["tools"])
            and not mlines[2]["result"]["isError"]
            and "qsample" in mlines[2]["result"]["content"][0]["text"]
            and "deprecated" in mr.stderr.lower(),
            "sweat mcp JSON-RPC 2.0 initialize + tools/list + tools/call (with stderr deprecation warning)",
            f"rc={mr.returncode}, out={mr.stdout[:300]}, err={mr.stderr[:200]}",
        )

        print("\n=== 8. Security Hardening: Static PIE, NX Stack, ASLR, Stack-Clash Probe ===")
        sec_src = """module sec_test
use std.io (println)
use std.rt (int_from_ptr, to_u64)

struct Blk64 {
  a: [U64; 8]
}
struct Blk512 {
  a: [Blk64; 8]
}
struct Blk4K {
  a: [Blk512; 8]
}
struct Blk16K {
  a: [Blk4K; 4]
}

fn zero64() -> Blk64 {
  Blk64(a: [0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64])
}
fn zero512() -> Blk512 {
  let z = zero64()
  Blk512(a: [z, z, z, z, z, z, z, z])
}
fn zero4k() -> Blk4K {
  let z = zero512()
  Blk4K(a: [z, z, z, z, z, z, z, z])
}

fn big_stack(v: U64) -> U64 {
  let z = zero4k()
  var buf = Blk16K(a: [z, z, z, z])
  buf.a[3usize].a[7usize].a[7usize].a[7usize] = v + 1u64
  buf.a[3usize].a[7usize].a[7usize].a[7usize]
}

fn main() io -> Unit {
  assert big_stack(41u64) == 42u64
  let addr = unsafe {
    to_u64(int_from_ptr(std.rt.str_ptr("aslr")))
  }
  println(String.from_u64(addr))
}
"""
        sec_f = os.path.join(td, "sec.swt")
        sec_b = os.path.join(td, "sec.bin")
        with open(sec_f, "w") as f:
            f.write(sec_src)
        br = run_cmd([SWEAT, "build", sec_f, "-o", sec_b, "--human"])
        check(br.returncode == 0, "security test binary compiles", br.stderr)
        re = run_cmd(["readelf", "-h", "-l", sec_b])
        check("DYN (Shared object file)" in re.stdout and "INTERP" not in re.stdout, "static PIE (ET_DYN, no PT_INTERP)", re.stdout[:400])
        # Check PT_GNU_STACK has RW (not RWE)
        nx_ok = False
        lines = re.stdout.splitlines()
        for idx, line in enumerate(lines):
            if "GNU_STACK" in line:
                block = line + (" " + lines[idx + 1] if idx + 1 < len(lines) else "")
                if "RW " in block and "RWE" not in block:
                    nx_ok = True
        check(nx_ok, "PT_GNU_STACK is non-executable (RW)", re.stdout)
        # Check ASLR randomization + 64 KiB stack-clash probe runs cleanly
        addrs = set()
        for _ in range(4):
            r = run_cmd([sec_b])
            if r.returncode == 0:
                addrs.add(r.stdout.strip())
        check(len(addrs) >= 2, f"ASLR randomizes PIE load base across runs ({len(addrs)} unique addrs)", str(addrs))

        print("\n=== 9. Deterministic RC/Drop (Zero Leaks), Copy-on-Write, Map[K, V], Slice[T] ===")
        rc_src = """module main
use std.io (println)
use std.rt (heap_live_count, heap_alloc_count, heap_free_count, to_int)

struct BoxedPair {
  name: String
  items: List[String]
}

enum Msg {
  empty
  text(String)
  pair(BoxedPair)
}

fn build_and_drop(iter: Int) -> Int {
  var acc = "seed"
  var i = 0
  while i < 8 {
    acc = acc + "-" + String.from_int(iter + i)
    i += 1
  }
  let parts = acc.split("-")
  let joined = parts.join(":")
  let sub = joined.slice(0usize, 12usize)
  let bp = BoxedPair(name: sub + "!", items: parts)
  let msg = Msg.pair(bp)
  var res = 0
  match msg {
    .empty {
      res = 0
    }
    .text(s) {
      res = to_int(s.len())
    }
    .pair(p) {
      for it in p.items {
        res += to_int(it.len())
      }
      if res > 10 {
        return res
      }
    }
  }
  res
}

fn test_cow_lists() -> Unit {
  var a: List[String] = List.empty()
  (inout a).push("alpha" + "-1")
  (inout a).push("beta" + "-2")
  (inout a).push("gamma" + "-3")
  let b = a
  /* Mutate a via push, index assign, and pop — b must remain 100% isolated */
  (inout a).push("delta" + "-4")
  a[1usize] = "BETA-MOD"
  let popped = (inout a).pop()
  match popped {
    .some(v) {
      assert v == "delta-4"
    }
    .none {
      assert false
    }
  }
  assert a.len() == 3usize
  assert b.len() == 3usize
  assert a[1usize] == "BETA-MOD"
  assert b[0usize] == "alpha-1"
  assert b[1usize] == "beta-2"
  assert b[2usize] == "gamma-3"
  /* Nested List[List[String]] CoW index mutation */
  var m1: List[List[String]] = List.empty()
  (inout m1).push(b)
  let m2 = m1
  m1[0usize][0usize] = "CHANGED"
  assert m1[0usize][0usize] == "CHANGED"
  assert m2[0usize][0usize] == "alpha-1"
  assert b[0usize] == "alpha-1"
}

fn test_map_and_slice() -> Unit {
  var m: Map[String, Int] = Map.empty()
  assert m.is_empty()
  var i = 0
  while i < 64 {
    let k = "key-" + String.from_int(i)
    (inout m).set(k, i * 10)
    i += 1
  }
  assert m.len() == 64usize
  assert m.contains("key-0")
  assert m.contains("key-63")
  assert !m.contains("key-999")
  assert m.get("key-42").unwrap_or(-1) == 420
  /* Overwrite existing key */
  (inout m).set("key-42", 9999)
  assert m.len() == 64usize
  assert m.get("key-42").unwrap_or(-1) == 9999
  /* Remove key & check tombstone reuse */
  let old = (inout m).remove("key-10")
  assert old.unwrap_or(-1) == 100
  assert m.len() == 63usize
  assert !m.contains("key-10")
  (inout m).set("key-10", 777)
  assert m.len() == 64usize
  assert m.get("key-10").unwrap_or(-1) == 777

  /* Map[Int, String] with heap values */
  var im: Map[Int, String] = Map.empty()
  var j = 0
  while j < 40 {
    (inout im).set(j, "val-" + String.from_int(j))
    j += 1
  }
  assert im.get(17).unwrap_or("") == "val-17"
  let before = heap_alloc_count()
  let ks = im.keys()
  let vs = im.values()
  assert heap_alloc_count() == before
  assert ks.len() == 40usize
  assert vs.len() == 40usize
  (inout im).set(17, "new")
  (inout im).set(40, "more")
  assert vs[17usize] == "val-17" && ks.len() == 40usize
  var detached_keys = im.keys()
  var detached_values = im.values()
  detached_keys[17usize] = 999
  detached_values[17usize] = "changed"
  assert im.contains(17) && !im.contains(999)
  assert im.get(17).unwrap_or("") == "new"
  let _ = (inout im).remove(4)
  let live_keys = im.keys()
  let live_values = im.values()
  assert live_keys.len() == 40usize && live_values.len() == 40usize
  assert live_keys[4usize] == 5 && live_values[4usize] == "val-5"
  assert live_keys[39usize] == 40 && live_values[39usize] == "more"

  /* Slice[T] zero-copy view */
  let sl: Slice[String] = Slice.all(vs)
  assert sl.len() == 40usize
  assert !sl.is_empty()
  let sub = sl.subslice(5usize, 10usize)
  assert sub.len() == 5usize
  assert sub.get(0usize).unwrap_or("") == "val-5"
  assert sub.get(4usize).unwrap_or("") == "val-9"
  assert sub.get(5usize).is_none()
  let mat = sub.to_list()
  assert mat.len() == 5usize
  assert mat[2usize] == "val-7"
}

fn main() io -> Unit {
  let base_live = heap_live_count()
  assert base_live == 0u64
  var total = 0
  var k = 0
  while k < 300 {
    total += build_and_drop(k)
    k += 1
  }
  assert total > 0
  assert heap_live_count() == base_live
  test_cow_lists()
  assert heap_live_count() == base_live
  test_map_and_slice()
  assert heap_live_count() == base_live
  assert heap_alloc_count() > 5000u64
  assert heap_alloc_count() == heap_free_count()
  println("rc-cow-map-slice-ok:" + String.from_u64(heap_alloc_count()) + "/" + String.from_u64(heap_free_count()))
}
"""
        rc_rr, rc_err = build_and_run(td, "rc_cow_map", rc_src)
        rc_out = rc_rr.stdout.strip() if rc_rr else ""
        check(rc_err is None and rc_out.startswith("rc-cow-map-slice-ok:"), f"deterministic RC/drop (0 leaks: {rc_out}), CoW, Map[K,V], Slice[T]", rc_err or rc_out)

        print("\n=== 10. F32/F64 SSE2 Floats & Register-Allocating Optimizer ===")
        float_src = """module main
use std.io (println)
use std.rt (to_f32, to_f64, f64_to_int, f64_bits, f64_from_bits, to_u64)

const PI: F64 = 3.141592653589793
const HALF32: F32 = 0.5f32
const NEG_ONE: F64 = -1.0
const SUM: F64 = 1.0 + 2.0
const RATIO: F64 = (SUM * 1.5 - 0.5) / 3.0
const DENORM32: F32 = 1.1754943508222875e-38f32 * 0.5f32
const NEG_INF: F64 = NEG_ONE / 0.0
const NEG_ZERO: F32 = -0.0f32
const ABOVE_HALF: F32 = 1.000000059604644775390625000000001f32

fn mix_abi(a: Int, x: F64, b: Int, y: F32, c: F64, d: F64, e: F64, f: F64, g: F64, h: F64, z: F64) -> F64 {
  to_f64(a + b) + x + to_f64(y) + c + d + e + f + g + h + z
}

fn newton_sqrt(v: F64) -> F64 {
  var g = v * 0.5
  var i = 0
  while i < 20 {
    g = 0.5 * (g + v / g)
    i += 1
  }
  g
}

fn half_of(x: F64) -> F64 {
  x * 0.5
}

/* A call as the RHS of a float binary op: the RHS lives in the scratch XMM
   above the destination, so it must not be clobbered by the LHS restore. */
fn sub_mul_call(v: F64, s: F64) -> F64 {
  v - s * half_of(v - s)
}

fn sub_mul_deep(v: F64, s: F64) -> F64 {
  v - s * half_of(v - s * half_of(v - s))
}

fn hot_compute(n: Int) -> U64 {
  var acc: U64 = 0u64
  var i: Int = 1
  while i <= n {
    let u = to_u64(i)
    let q = u / 8u64
    let r = u % 16u64
    acc = acc + q + r + 0u64
    i += 1
  }
  acc
}

fn main() io -> Unit {
  /* Exact IEEE-754 literals & arithmetic */
  assert SUM == 3.0 && RATIO == 4.0 / 3.0
  assert DENORM32 == 5.877471754111438e-39f32
  assert f64_bits(NEG_INF) == 0xfff0000000000000u64
  assert f64_bits(NEG_ONE) == 0xbff0000000000000u64
  assert f64_bits(to_f64(NEG_ZERO)) == 0x8000000000000000u64
  assert ABOVE_HALF > 1.0f32
  assert f64_bits(4.9406564584124654e-324) == 1u64
  assert f64_bits(1.7976931348623157e308) == 0x7fefffffffffffffu64
  assert f64_bits(1.0e300) == 0x7e37e43c8800759cu64
  assert 1.401298464324817e-45f32 > 0.0f32
  assert f64_bits(0.5) == 0x3fe0000000000000u64
  assert f64_bits(1.0) == 0x3ff0000000000000u64
  assert f64_bits(-1.0) == 0xbff0000000000000u64
  assert PI > 3.14159 && PI < 3.1416
  let s2 = newton_sqrt(2.0)
  assert s2 > 1.414213 && s2 < 1.414214
  /* regression: float binary op whose RHS is a call (dst == scratch XMM1) */
  assert sub_mul_call(7.0, 4.0) == 1.0
  assert sub_mul_deep(7.0, 4.0) == 5.0
  var fv: F64 = 1.5
  fv += 2.25
  fv *= 2.0
  fv -= 0.5
  fv /= 2.0
  assert f64_to_int(fv * 100.0) == 350

  /* F32 arithmetic & conversions */
  var f32a: F32 = HALF32 + 1.25f32
  f32a *= 2.0f32
  assert f32a == 3.5f32
  assert f32a > 3.0f32 && f32a < 4.0f32
  assert to_f32(to_f64(f32a)) == 3.5f32

  /* IEEE-754 NaN semantics (NaN != NaN, unordered comparisons false) */
  let nan = 0.0 / 0.0
  assert !(nan == nan)
  assert nan != nan
  assert !(nan < 1.0)
  assert !(nan <= 1.0)
  assert !(nan > 1.0)
  assert !(nan >= 1.0)

  /* Mixed System V AMD64 ABI (GPRs + 9 XMM/stack floats!) */
  let m = mix_abi(10, 1.5, 20, 0.5f32, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0)
  assert f64_to_int(m) == 60
  assert String.from_f64(-3.125) == "-3.125000"
  assert String.from_f64(nan) == "NaN"
  assert f64_from_bits(f64_bits(PI)) == PI

  /* Tight loop compute (tests register allocator + strength reduction) */
  let h = hot_compute(2000000)
  println("float-opt-ok:" + String.from_u64(h))
}
"""
        fl_f = os.path.join(td, "float_opt.swt")
        fl_opt = os.path.join(td, "float_opt_yes")
        fl_noopt = os.path.join(td, "float_opt_no")
        with open(fl_f, "w") as f:
            f.write(float_src)
        b_opt = run_cmd([SWEAT, "build", fl_f, "-o", fl_opt, "--human"])
        b_noopt = run_cmd([SWEAT, "build", fl_f, "--no-opt", "-o", fl_noopt, "--human"])
        check(b_opt.returncode == 0 and b_noopt.returncode == 0, "F32/F64 + optimizer compiles (opt & --no-opt)", b_opt.stderr + b_noopt.stderr)
        import time
        t0 = time.perf_counter()
        r_opt = run_cmd([fl_opt])
        dt_opt = (time.perf_counter() - t0) * 1000.0
        t1 = time.perf_counter()
        r_noopt = run_cmd([fl_noopt])
        dt_noopt = (time.perf_counter() - t1) * 1000.0
        check(
            r_opt.returncode == 0 and r_noopt.returncode == 0 and r_opt.stdout == r_noopt.stdout and r_opt.stdout.strip().startswith("float-opt-ok:"),
            f"F32/F64 SSE2 + opt==no-opt exact match ({r_opt.stdout.strip()}, opt={dt_opt:.1f}ms vs no-opt={dt_noopt:.1f}ms)",
            f"opt=({r_opt.returncode},{r_opt.stdout!r}) noopt=({r_noopt.returncode},{r_noopt.stdout!r})",
        )

        print("\n=== 11. DWARF v4 Debug Info (readelf / addr2line / gdb) & --strip ===")
        dw_f = os.path.join(td, "dwarf_test.swt")
        dw_b = os.path.join(td, "dwarf_test.bin")
        dw_s = os.path.join(td, "dwarf_test.strip")
        with open(dw_f, "w") as f:
            f.write("""module main
use std.io (println)

fn helper_add(x: Int, y: Int) -> Int {
  let z = x + y
  z * 2
}

fn main() io -> Unit {
  let v = helper_add(10, 11)
  assert v == 42
  println(String.from_int(v))
}
""")
        b_dw = run_cmd([SWEAT, "build", dw_f, "-o", dw_b, "--human"])
        b_st = run_cmd([SWEAT, "build", dw_f, "--strip", "-o", dw_s, "--human"])
        check(b_dw.returncode == 0 and b_st.returncode == 0, "DWARF & --strip binaries compile", b_dw.stderr + b_st.stderr)
        re_dw = run_cmd(["readelf", "--debug-dump=decodedline", dw_b])
        check("dwarf_test.swt" in re_dw.stdout and "10" in re_dw.stdout, "readelf --debug-dump=decodedline decodes .swt line table", re_dw.stdout[:400])
        gdb_r = run_cmd(["gdb", "-batch", "-ex", "info line helper_add", "-ex", "info line main", dw_b])
        check("Line 4 of" in gdb_r.stdout and "Line 9 of" in gdb_r.stdout, "gdb resolves helper_add (line 4) & main (line 9)", gdb_r.stdout)
        re_st = run_cmd(["readelf", "-S", dw_s])
        check(".debug_line" not in re_st.stdout and os.path.getsize(dw_s) < os.path.getsize(dw_b), "--strip omits DWARF sections & reduces binary size", re_st.stdout[:400])

        print("\n=== 12. Native AArch64 Static PIE Backend (--target aarch64-linux) ===")
        a64_f = os.path.join(td, "arm64_app.swt")
        a64_b = os.path.join(td, "arm64_app.elf")
        with open(a64_f, "w") as f:
            f.write("""module main
use std.io (println)

struct Vec2 {
  x: F64
  y: F64
}

fn dot(a: Vec2, b: Vec2) -> F64 {
  a.x * b.x + a.y * b.y
}

fn sum_loop(n: Int) -> Int {
  var s = 0
  var i = 1
  while i <= n {
    s += i
    i += 1
  }
  s
}

fn main() io -> Unit {
  let d = dot(Vec2(x: 3.0, y: 4.0), Vec2(x: 3.0, y: 4.0))
  assert d > 24.0
  assert sum_loop(10) == 55
  println("hello arm64")
}
""")
        ba64 = run_cmd([SWEAT, "build", a64_f, "--target", "aarch64-linux", "-o", a64_b, "--human"])
        check(ba64.returncode == 0, "aarch64-linux cross-compile succeeds", ba64.stderr)
        re64 = run_cmd(["readelf", "-h", "-l", a64_b])
        check("AArch64" in re64.stdout and "DYN (Shared object file)" in re64.stdout and "GNU_STACK" in re64.stdout and "INTERP" not in re64.stdout, "aarch64 static PIE + NX ELF header valid", re64.stdout[:500])
        od64 = run_cmd(["llvm-objdump", "-d", a64_b])
        check(
            od64.returncode == 0
            and "<unknown>" not in od64.stdout
            and "fmul\td0" in od64.stdout
            and "fadd\td0" in od64.stdout
            and "adds\tx0" in od64.stdout
            and "svc\t#0" in od64.stdout,
            "llvm-objdump decodes valid ARM64 instructions (fmul/fadd/adds/svc)",
            od64.stdout[:500],
        )
        a64_neon_f = os.path.join(td, "arm64_neon.swt")
        a64_neon_b = os.path.join(td, "arm64_neon.bin")
        with open(a64_neon_f, "w") as f:
            f.write("""use std.rt (f64_to_int)

fn dot_arr(ref a: [F64; 10], ref b: [F64; 10]) -> F64 {
  var acc = 0.0
  for i in 0usize..10usize {
    acc += a[i] * b[i]
  }
  acc
}

fn saxpy_arr(ref a: [F64; 10], ref b: [F64; 10], inout c: [F64; 10], k: F64) {
  for i in 0usize..10usize {
    c[i] = a[i] * k + b[i]
  }
}

fn main() io {
  let a: [F64; 10] = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0]
  let b: [F64; 10] = [2.0, 2.0, 2.0, 2.0, 2.0, 2.0, 2.0, 2.0, 2.0, 2.0]
  var c: [F64; 10] = [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
  saxpy_arr(a, b, inout c, 3.0)
  let d = dot_arr(a, c)
  assert f64_to_int(d) == 1265
  print("a64-neon-ok")
}
""")
        bn64 = run_cmd([SWEAT, "build", a64_neon_f, "--target", "aarch64-linux", "--no-cache", "-o", a64_neon_b, "--human"])
        odn64 = run_cmd(["llvm-objdump", "-d", a64_neon_b]) if bn64.returncode == 0 else bn64
        a64_neon_fm = os.path.join(td, "arm64_neon_fm.bin")
        bn64_fm = run_cmd([SWEAT, "build", a64_neon_f, "--target", "aarch64-linux", "--fast-math", "--no-cache", "-o", a64_neon_fm, "--human"])
        odn64_fm = run_cmd(["llvm-objdump", "-d", a64_neon_fm]) if bn64_fm.returncode == 0 else bn64_fm
        q_bin = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        q_ok = True
        q_msg = "disasm-only"
        if q_bin and bn64.returncode == 0 and bn64_fm.returncode == 0:
            qr = run_cmd([q_bin, a64_neon_b])
            qr_fm = run_cmd([q_bin, a64_neon_fm])
            q_ok = (
                qr.returncode == 0
                and qr.stdout.strip() == "a64-neon-ok"
                and qr_fm.returncode == 0
                and qr_fm.stdout.strip() == "a64-neon-ok"
            )
            q_msg = qr.stdout.strip() or qr.stderr
        check(
            bn64.returncode == 0
            and odn64.returncode == 0
            and "fmul" in odn64.stdout
            and "fadd" in odn64.stdout
            and "dup" in odn64.stdout
            and "fmla" not in odn64.stdout
            and "faddp" not in odn64.stdout
            and bn64_fm.returncode == 0
            and odn64_fm.returncode == 0
            and "fmla" in odn64_fm.stdout
            and "faddp" in odn64_fm.stdout
            and "dup" in odn64_fm.stdout
            and "d16" in odn64_fm.stdout
            and q_ok,
            f"AArch64 regalloc + NEON strict IEEE-754 (FMUL+FADD) & --fast-math (FMLA/DUP/FADDP) verified ({q_msg})",
            bn64.stderr + odn64.stdout[:200] + odn64_fm.stdout[:200],
        )

        print("\n=== 13. ELF64 .o Emission, C FFI (-lm, -lcrypto), & cdylib (.so) ===")
        # 13a. Sweat cdylib (.so) called from C and Python ctypes
        cdylib_src = """module demo_lib

export "C" fn sweat_add(a: Int, b: Int) -> Int {
  a + b * 2
}

export "C" fn sweat_hypot(x: F64, y: F64) -> F64 {
  var g = (x * x + y * y) * 0.5
  var i = 0
  while i < 20 {
    g = 0.5 * (g + (x * x + y * y) / g)
    i += 1
  }
  g
}
"""
        lib_f = os.path.join(td, "demo_lib.swt")
        lib_o = os.path.join(td, "demo_lib.o")
        lib_so = os.path.join(td, "libdemo_sweat.so")
        with open(lib_f, "w") as f:
            f.write(cdylib_src)
        bo = run_cmd([SWEAT, "build", lib_f, "--emit-obj", "-o", lib_o, "--human"])
        check(bo.returncode == 0, "--emit-obj emits ELF64 .o", bo.stderr)
        reo = run_cmd(["readelf", "-h", "-S", lib_o])
        check("REL (Relocatable file)" in reo.stdout and ".note.GNU-stack" in reo.stdout, "ELF64 .o is ET_REL with .note.GNU-stack", reo.stdout[:500])
        bso = run_cmd([SWEAT, "build", lib_f, "--shared", "-o", lib_so, "--human"])
        check(bso.returncode == 0, "--shared builds cdylib .so", bso.stderr)
        # Call from Python ctypes
        import ctypes
        so = ctypes.CDLL(lib_so)
        so.sweat_add.argtypes = [ctypes.c_int64, ctypes.c_int64]
        so.sweat_add.restype = ctypes.c_int64
        so.sweat_hypot.argtypes = [ctypes.c_double, ctypes.c_double]
        so.sweat_hypot.restype = ctypes.c_double
        py_add = so.sweat_add(10, 16)
        py_hyp = so.sweat_hypot(3.0, 4.0)
        check(py_add == 42 and abs(py_hyp - 5.0) < 1e-9, f"Python ctypes calls Sweat cdylib .so (add={py_add}, hypot={py_hyp:.6f})", f"{py_add}, {py_hyp}")
        # Call from C host linked directly with libdemo_sweat.so
        c_host = os.path.join(td, "host.c")
        c_bin = os.path.join(td, "host_bin")
        with open(c_host, "w") as f:
            f.write("""#include <stdio.h>
#include <stdint.h>
extern int64_t sweat_add(int64_t a, int64_t b);
extern double sweat_hypot(double x, double y);
int main(void) {
  printf("%lld %.4f\\n", (long long)sweat_add(20, 11), sweat_hypot(5.0, 12.0));
  return 0;
}
""")
        cc_r = run_cmd(["cc", c_host, lib_so, f"-Wl,-rpath,{td}", "-o", c_bin])
        cr_r = run_cmd([c_bin]) if cc_r.returncode == 0 else cc_r
        check(cc_r.returncode == 0 and cr_r.returncode == 0 and cr_r.stdout.strip() == "42 13.0000", "C host links & calls Sweat cdylib .so", cc_r.stderr + cr_r.stdout)

        # 13b. Sweat executable calling libm (-lm) and the installed OpenSSL libcrypto (-lcrypto) via extern "C"
        ffi_src = """module main
use std.io (println)
use std.rt (f64_to_int)

extern "C" {
  fn sqrt(x: F64) -> F64
  fn cos(x: F64) -> F64
  fn OpenSSL_version_num() -> U64
}

fn main() io -> Unit {
  let s = unsafe {
    sqrt(25.0)
  }
  let c = unsafe {
    cos(0.0)
  }
  let ver = unsafe {
    OpenSSL_version_num()
  }
  assert f64_to_int(s * 10.0) == 50
  assert f64_to_int(c * 10.0) == 10
  println("ffi-ok:" + String.from_int(f64_to_int(s)) + ":" + String.from_u64(ver))
}
"""
        ffi_f = os.path.join(td, "ffi_test.swt")
        ffi_b = os.path.join(td, "ffi_test.bin")
        with open(ffi_f, "w") as f:
            f.write(ffi_src)
        bffi = run_cmd([SWEAT, "build", ffi_f, "-lm", "-lcrypto", "-o", ffi_b, "--human"])
        rffi = run_cmd([ffi_b]) if bffi.returncode == 0 else bffi
        openssl_version = ctypes.CDLL("libcrypto.so").OpenSSL_version_num
        openssl_version.argtypes = []
        openssl_version.restype = ctypes.c_ulong
        expected = f"ffi-ok:5:{openssl_version()}"
        check(bffi.returncode == 0 and rffi.returncode == 0 and rffi.stdout.strip() == expected,
              "Sweat FFI calls libm and matches the installed libcrypto version",
              bffi.stderr + rffi.stderr + f"expected {expected}, got {rffi.stdout.strip()}")

        print("\n=== 14. CNSA 2.0 Post-Quantum Crypto (std.pqc SHA-512/HMAC/HKDF & Hybrid ML-KEM-1024/ML-DSA-87) ===")
        pqc_src = """module pqc_test
use std.io (println)
use std.pqc (
  SUITE_ID, bytes_to_hex, sha512_hex, hmac_sha512, hkdf_sha512,
  random_bytes, constant_time_eq, zeroize
)

fn main() io fails IoError -> Unit {
  assert SUITE_ID == "tase-pqc-v1:x25519+mlkem1024:ed25519+mldsa87:aes256gcm:sha512"
  /* NIST FIPS 180-4 SHA-512 known-answer tests */
  assert sha512_hex("") == "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
  assert sha512_hex("abc") == "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
  /* Multi-block SHA-512 (> 128 bytes) */
  let long_s = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
  assert sha512_hex(long_s) == "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
  /* HMAC-SHA-512 KAT */
  let k = "key".as_bytes()
  let d = "The quick brown fox jumps over the lazy dog".as_bytes()
  let mac = hmac_sha512(k, d)
  assert bytes_to_hex(mac) == "b42af09057bac1e2d41708e48a902e09b5ff7f12ab428a4fe86653c73dd248fb82f948a549f7b791a5b41915ee4d1ec3935357e4e2317250d0372afa2ebeeb3a"
  /* HKDF-SHA-512 deterministic key derivation */
  let salt = "sweat-salt".as_bytes()
  let ikm = "hybrid-x25519-mlkem1024-ikm".as_bytes()
  let info = SUITE_ID.as_bytes()
  let okm1 = hkdf_sha512(salt, ikm, info, 42usize)
  let okm2 = hkdf_sha512(salt, ikm, info, 42usize)
  assert okm1.len() == 42usize
  assert constant_time_eq(okm1, okm2)
  /* CSPRNG via Linux getrandom(2) + zeroize */
  var r1 = random_bytes(32usize)?
  let r2 = random_bytes(32usize)?
  assert r1.len() == 32usize && r2.len() == 32usize
  assert !constant_time_eq(r1, r2)
  zeroize(inout r1)
  assert r1[0usize] == 0u8 && r1[31usize] == 0u8
  println("std-pqc-ok:" + bytes_to_hex(okm1))
}
"""
        pqc_f = os.path.join(td, "pqc_test.swt")
        pqc_b = os.path.join(td, "pqc_test.bin")
        with open(pqc_f, "w") as f:
            f.write(pqc_src)
        bpqc = run_cmd([SWEAT, "build", pqc_f, "-o", pqc_b, "--human"])
        rpqc = run_cmd([pqc_b]) if bpqc.returncode == 0 else bpqc
        import hashlib, hmac as py_hmac
        # Cross-verify HKDF-SHA-512 OKM against Python hashlib/hmac
        prk_py = py_hmac.new(b"sweat-salt", b"hybrid-x25519-mlkem1024-ikm", hashlib.sha512).digest()
        t1_py = py_hmac.new(prk_py, b"tase-pqc-v1:x25519+mlkem1024:ed25519+mldsa87:aes256gcm:sha512\x01", hashlib.sha512).digest()[:42].hex()
        check(
            bpqc.returncode == 0 and rpqc.returncode == 0 and rpqc.stdout.strip() == f"std-pqc-ok:{t1_py}",
            "std.pqc pure zero-libc SHA-512 / HMAC-SHA-512 / HKDF-SHA-512 / getrandom / zeroize verified against NIST & Python",
            bpqc.stderr + rpqc.stderr + rpqc.stdout,
        )

        # Full CNSA 2.0 hybrid PQC example: X25519+ML-KEM-1024 + Ed25519+ML-DSA-87 + AES-256-GCM
        tpqc_b = os.path.join(td, "tase-pqc")
        btpqc = run_cmd([SWEAT, "build", "examples/tase-pqc", "-lcrypto", "-o", tpqc_b, "--human"])
        rtpqc = run_cmd([tpqc_b]) if btpqc.returncode == 0 else btpqc
        check(
            btpqc.returncode == 0
            and rtpqc.returncode == 0
            and rtpqc.stdout.strip() == "tase-pqc-ok:tase-pqc-v1:x25519+mlkem1024:ed25519+mldsa87:aes256gcm:sha512",
            "examples/tase-pqc CNSA 2.0 hybrid X25519+ML-KEM-1024 / Ed25519+ML-DSA-87 / AES-256-GCM verified",
            btpqc.stderr + rtpqc.stderr + rtpqc.stdout,
        )

        print("\n=== 15. Structured Concurrency (async, scope, spawn, Task, Channel, Mutex, select) ===")
        conc_src = """module conc_test
use std.io (println)
use std.rt (async_yield, heap_live_count, heap_alloc_count, heap_free_count)

fn compute_sum(a: Int, b: Int) async -> Int {
  async_yield()
  a * 10 + b
}

fn make_tag(prefix: String, n: Int) async -> String {
  async_yield()
  prefix + "-" + String.from_int(n)
}

fn producer_int(ch: Channel[Int], start: Int, count: Int) async -> Unit {
  var i = 0
  while i < count {
    let ok = ch.send(start + i)
    assert ok
    i += 1
  }
}

fn producer_str(ch: Channel[String], tag: String, count: Int) async -> Unit {
  var i = 0
  while i < count {
    let ok = ch.send(tag + ":" + String.from_int(i))
    assert ok
    async_yield()
    i += 1
  }
}

fn mutex_worker(m: Mutex[Int], rounds: Int) async -> Unit {
  var i = 0
  while i < rounds {
    m.lock()
    let cur = m.get()
    async_yield()
    m.set(cur + 1)
    m.unlock()
    async_yield()
    i += 1
  }
}

fn run_concurrency_suite() async -> Int {
  /* 1. scope + spawn + Task.join (scalar + RC String + unjoined task drop) */
  var total = 0
  scope {
    let t1 = spawn compute_sum(4, 2)
    let t2 = spawn make_tag("pqc", 87)
    spawn make_tag("unjoined-dropped", 99)
    total += t1.join()
    let s = t2.join()
    assert s == "pqc-87"
  }
  assert total == 42

  /* 2. Bounded Channel[Int] with cap=2 backpressure across 2 producers */
  let ch_i: Channel[Int] = Channel.new(2usize)
  var sum_i = 0
  scope {
    spawn producer_int(ch_i, 1, 10)
    spawn producer_int(ch_i, 101, 10)
    var got = 0
    while got < 20 {
      match ch_i.recv() {
        .some(v) {
          sum_i += v
          got += 1
        }
        .none {
          assert false
        }
      }
    }
  }
  /* 1..10 = 55, 101..110 = 1055 -> 1110 */
  assert sum_i == 1110
  ch_i.close()
  assert ch_i.is_closed()
  assert !ch_i.send(999)
  assert ch_i.try_recv().is_none()

  /* 3. select multiplexing two Channel[String] streams + default arm */
  let ch_a: Channel[String] = Channel.new(1usize)
  let ch_b: Channel[String] = Channel.new(1usize)
  let def_hit = select {
    _ = ch_a.recv() { 1 }
    default { 77 }
  }
  assert def_hit == 77

  var a_cnt = 0
  var b_cnt = 0
  scope {
    spawn producer_str(ch_a, "A", 5)
    spawn producer_str(ch_b, "B", 5)
    var got = 0
    while got < 10 {
      select {
        va = ch_a.recv() {
          match va {
            .some(s) {
              assert s.starts_with("A:")
              a_cnt += 1
              got += 1
            }
            .none {}
          }
        }
        vb = ch_b.recv() {
          match vb {
            .some(s) {
              assert s.starts_with("B:")
              b_cnt += 1
              got += 1
            }
            .none {}
          }
        }
      }
    }
  }
  assert a_cnt == 5 && b_cnt == 5

  /* 4. Unread RC String left in Channel is deterministically dropped */
  let ch_drop: Channel[String] = Channel.new(4usize)
  let _ = ch_drop.send("leftover-" + "heap-string")

  /* 5. Mutex[Int] mutual exclusion across async_yield + Mutex[String] RC drop */
  let mtx = Mutex.new(0)
  let smtx = Mutex.new("init-" + "val")
  scope {
    spawn mutex_worker(mtx, 15)
    spawn mutex_worker(mtx, 15)
    spawn mutex_worker(mtx, 15)
    spawn mutex_worker(mtx, 15)
  }
  assert mtx.get() == 60
  smtx.set("updated-" + "value")
  assert smtx.get() == "updated-value"
  total + sum_i + mtx.get()
}

fn main() async io -> Unit {
  let ans = run_concurrency_suite()
  assert ans == 1212
  let live = heap_live_count()
  let allocs = heap_alloc_count()
  let frees = heap_free_count()
  assert live == 0u64
  assert allocs > 0u64 && allocs == frees
  println("conc-ok:" + String.from_int(ans) + ":" + String.from_u64(live) + ":" + String.from_u64(allocs))
}
"""
        conc_f = os.path.join(td, "conc_test.swt")
        conc_b = os.path.join(td, "conc_test.bin")
        with open(conc_f, "w") as f:
            f.write(conc_src)
        bconc = run_cmd([SWEAT, "build", conc_f, "-o", conc_b, "--human"])
        rconc = run_cmd([conc_b]) if bconc.returncode == 0 else bconc
        check(
            bconc.returncode == 0 and rconc.returncode == 0 and rconc.stdout.strip().startswith("conc-ok:1212:0:"),
            f"structured concurrency (scope/spawn/Task/Channel/Mutex/select) passes with 0 leaks ({rconc.stdout.strip()})",
            bconc.stderr + rconc.stderr + rconc.stdout,
        )

        # Concurrency negative diagnostics: E1201 (spawn outside scope), E1202 (non-async spawn), E0801 (async from pure)
        for cname, ccode, csrc in [
            ("spawn_outside_scope", "E1201", "module m\nfn w() async -> Unit {}\nfn main() async -> Unit {\n  spawn w()\n}\n"),
            ("spawn_non_async", "E1202", "module m\nfn w() -> Unit {}\nfn main() async -> Unit {\n  scope {\n    spawn w()\n  }\n}\n"),
            ("async_from_sync", "E0801", "module m\nfn w() async -> Unit {}\nfn main() -> Unit {\n  w()\n}\n"),
        ]:
            cf = os.path.join(td, f"{cname}.swt")
            with open(cf, "w") as f:
                f.write(csrc)
            cr = run_cmd([SWEAT, "check", cf, "--json"])
            check(cr.returncode != 0 and f'"{ccode}"' in cr.stderr, f"concurrency diag {cname} -> {ccode}", cr.stderr[:250])

        print("\n=== 16. where Bounds, dyn Trait (PIC Vtables), std.time, std.json, std.net ===")
        # 16a. where bounds + dyn Trait dynamic dispatch under static PIE + ASLR
        dyn_src = """module dyn_where_test
use std.io (println)
use std.rt (heap_live_count)

trait Shape {
  fn area(ref self) -> Int
  fn scaled(ref self, factor: Int) -> Int
  fn name(ref self) -> String
}

struct Rect {
  w: Int
  h: Int
}

struct Square {
  side: Int
}

struct NotAShape {
  x: Int
}

impl Shape for Rect {
  fn area(ref self) -> Int {
    self.w * self.h
  }
  fn scaled(ref self, factor: Int) -> Int {
    self.w * self.h * factor
  }
  fn name(ref self) -> String {
    "rect"
  }
}

impl Shape for Square {
  fn area(ref self) -> Int {
    self.side * self.side
  }
  fn scaled(ref self, factor: Int) -> Int {
    self.side * self.side * factor
  }
  fn name(ref self) -> String {
    "square"
  }
}

/* Generic struct & fn with inline and where trait bounds */
struct Holder[T] where T: Shape {
  item: T
}

fn measure_generic[T](ref x: T) -> Int where T: Shape {
  x.area()
}

fn measure_inline[T: Shape](ref x: T, k: Int) -> Int {
  x.scaled(k)
}

fn measure_dyn(s: dyn Shape, k: Int) -> Int {
  s.area() + s.scaled(k)
}

fn run_dyn() -> Int {
  let r = Rect(w: 3, h: 4)
  let q = Square(side: 5)
  let h = Holder.[Rect](item: Rect(w: 2, h: 6))
  assert measure_generic(ref r) == 12
  assert measure_generic(ref q) == 25
  assert measure_inline(ref r, 3) == 36
  assert h.item.area() == 12

  /* dyn Trait fat pointers in vars, params, and List[dyn Shape] */
  let d1: dyn Shape = ref r
  let d2: dyn Shape = ref q
  assert d1.area() == 12
  assert d2.area() == 25
  assert d1.name() == "rect"
  assert d2.name() == "square"
  assert measure_dyn(ref r, 2) == 36
  assert measure_dyn(d2, 2) == 75

  var shapes: List[dyn Shape] = List.empty()
  (inout shapes).push(ref r)
  (inout shapes).push(ref q)
  var sum = 0
  var names = ""
  for s in shapes {
    sum += s.scaled(2)
    names = names + s.name() + ","
  }
  assert sum == 74
  assert names == "rect,square,"
  sum
}

fn main() io -> Unit {
  let ans = run_dyn()
  assert heap_live_count() == 0u64
  println("dyn-where-ok:" + String.from_int(ans))
}
"""
        dyn_f = os.path.join(td, "dyn_where.swt")
        dyn_b = os.path.join(td, "dyn_where.bin")
        with open(dyn_f, "w") as f:
            f.write(dyn_src)
        bdyn = run_cmd([SWEAT, "build", dyn_f, "-o", dyn_b, "--human"])
        rdyn = run_cmd([dyn_b]) if bdyn.returncode == 0 else bdyn
        check(
            bdyn.returncode == 0 and rdyn.returncode == 0 and rdyn.stdout.strip() == "dyn-where-ok:74",
            f"where bounds + dyn Trait PIC vtable dispatch passes with 0 leaks ({rdyn.stdout.strip()})",
            bdyn.stderr + rdyn.stderr + rdyn.stdout,
        )

        # Negative E0610 bound violation checks (where fn, where struct, dyn coercion)
        for bname, bsrc in [
            ("where_fn_fail", "module m\ntrait T1 {\n  fn f(ref self) -> Int\n}\nstruct No {\n  x: Int\n}\nfn g[T](ref x: T) -> Int where T: T1 {\n  0\n}\nfn main() -> Unit {\n  let n = No(x: 1)\n  let _ = g(ref n)\n}\n"),
            ("where_struct_fail", "module m\ntrait T1 {\n  fn f(ref self) -> Int\n}\nstruct No {\n  x: Int\n}\nstruct Box[T] where T: T1 {\n  v: T\n}\nfn main() -> Unit {\n  let _ = Box.[No](v: No(x: 1))\n}\n"),
            ("dyn_coerce_fail", "module m\ntrait T1 {\n  fn f(ref self) -> Int\n}\nstruct No {\n  x: Int\n}\nfn main() -> Unit {\n  let n = No(x: 1)\n  let _: dyn T1 = ref n\n}\n"),
        ]:
            bf = os.path.join(td, f"{bname}.swt")
            with open(bf, "w") as f:
                f.write(bsrc)
            br = run_cmd([SWEAT, "check", bf, "--json"])
            check(br.returncode != 0 and '"E0610"' in br.stderr, f"trait bound diag {bname} -> E0610", br.stderr[:250])

        # 16b. std.time + std.json + std.net (loopback TCP + Unix socket)
        sock_path = os.path.join(td, "sweat_net.sock")
        stdlib2_src = f"""module stdlib2_test
use std.io (println)
use std.time (now_unix_ms, monotonic_ns, sleep_ms)
use std.json (parse)
use std.net (TcpListener, TcpStream, UnixListener, UnixStream)

fn main() io fails IoError -> Unit {{
  /* std.time */
  let now = now_unix_ms()
  assert now > 1700000000000u64
  let t0 = monotonic_ns()
  sleep_ms(12u64)
  let t1 = monotonic_ns()
  assert t1 > t0 && (t1 - t0) >= 8000000u64

  /* std.json */
  let raw = "{{\\"lang\\":\\"sweat\\",\\"ver\\":2,\\"pqc\\":true,\\"algs\\":[\\"ML-KEM-1024\\",\\"ML-DSA-87\\"]}}"
  let doc0 = match parse(raw) {{
    .ok(d) {{ d }}
    .err(_) {{ fail IoError(code: 1, message: "json parse failed") }}
  }}
  var doc = doc0
  match doc.obj_get(doc.root, "lang") {{
    .some(id) {{ assert doc.as_str(id).unwrap_or("") == "sweat" }}
    .none {{ assert false }}
  }}
  match doc.obj_get(doc.root, "ver") {{
    .some(id) {{ assert doc.as_int(id).unwrap_or(0) == 2 }}
    .none {{ assert false }}
  }}
  match doc.obj_get(doc.root, "pqc") {{
    .some(id) {{ assert doc.as_bool(id).unwrap_or(false) }}
    .none {{ assert false }}
  }}
  match doc.obj_get(doc.root, "algs") {{
    .some(aid) {{
      assert doc.arr_len(aid) == 2usize
      match doc.arr_get(aid, 1usize) {{
        .some(e1) {{ assert doc.as_str(e1).unwrap_or("") == "ML-DSA-87" }}
        .none {{ assert false }}
      }}
    }}
    .none {{ assert false }}
  }}
  let v3 = (inout doc).add_int(3)
  (inout doc).obj_set(doc.root, "ver", v3)
  let s_out = doc.serialize()
  assert s_out.contains("\\"ver\\":3")

  /* std.net TCP loopback (ephemeral port 0) */
  let tcp_l = TcpListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32)?
  let port = tcp_l.local_port()
  assert port > 0u32
  let tcp_c = TcpStream.connect_ipv4(127u8, 0u8, 0u8, 1u8, port)?
  let tcp_s = tcp_l.accept()?
  tcp_c.write_all("ping-tcp-pqc")?
  let got_tcp = tcp_s.read_chunk(64usize)?
  assert got_tcp == "ping-tcp-pqc"
  tcp_s.write_all("pong-tcp-pqc")?
  let rep_tcp = tcp_c.read_chunk(64usize)?
  assert rep_tcp == "pong-tcp-pqc"
  tcp_c.close()
  tcp_s.close()
  tcp_l.close()

  /* std.net Unix domain socket */
  let ux_l = UnixListener.bind("{sock_path}")?
  let ux_c = UnixStream.connect("{sock_path}")?
  let ux_s = ux_l.accept()?
  ux_c.write_all("hello-unix")?
  let got_ux = ux_s.read_chunk(64usize)?
  assert got_ux == "hello-unix"
  ux_c.close()
  ux_s.close()
  ux_l.close()

  println("stdlib2-ok:" + String.from_u64(t1 - t0) + ":" + String.from_int(0))
}}
"""
        s2_f = os.path.join(td, "stdlib2_test.swt")
        s2_b = os.path.join(td, "stdlib2_test.bin")
        with open(s2_f, "w") as f:
            f.write(stdlib2_src)
        bs2 = run_cmd([SWEAT, "build", s2_f, "-o", s2_b, "--human"])
        rs2 = run_cmd([s2_b]) if bs2.returncode == 0 else bs2
        check(
            bs2.returncode == 0 and rs2.returncode == 0 and rs2.stdout.strip().startswith("stdlib2-ok:"),
            f"std.time + std.json + std.net (TCP loopback + Unix sockets) verified ({rs2.stdout.strip()})",
            bs2.stderr + rs2.stderr + rs2.stdout,
        )

        print("\n=== 17. Incremental SHA-512 Cache, sweat.lock, Hash-Pinned Imports, & sweat lsp ===")
        # 17a. Multi-file package with sweat lock, hash-pinned import, and incremental SHA-512 build cache
        pkg_dir = os.path.join(td, "lockpkg")
        os.makedirs(os.path.join(pkg_dir, "src"), exist_ok=True)
        with open(os.path.join(pkg_dir, "sweat.json"), "w") as f:
            json.dump({"name": "lockpkg", "version": "1.0.0", "src": "src"}, f)
        helper_src = "module lockpkg.helper\n\npub fn magic() -> Int {\n  777\n}\n"
        helper_path = os.path.join(pkg_dir, "src", "helper.swt")
        with open(helper_path, "w") as f:
            f.write(helper_src)
        import hashlib as py_hl
        helper_sha512 = py_hl.sha512(helper_src.encode("utf-8")).hexdigest()
        main_src = f"""module lockpkg.main
use std.io (println)
use "sha512:{helper_sha512}" as hmod

fn main() io -> Unit {{
  println("pin-ok:" + String.from_int(hmod.magic()))
}}
"""
        with open(os.path.join(pkg_dir, "src", "main.swt"), "w") as f:
            f.write(main_src)

        # sweat lock & sweat lock --check
        lr1 = run_cmd([SWEAT, "lock", pkg_dir])
        lock_file = os.path.join(pkg_dir, "sweat.lock")
        lock_ok = lr1.returncode == 0 and os.path.exists(lock_file)
        if lock_ok:
            ldata = json.load(open(lock_file))
            lock_ok = (
                ldata.get("hash_algorithm") == "sha512"
                and len(ldata.get("root_sha512", "")) == 128
                and any(m["sha512"] == helper_sha512 for m in ldata.get("modules", []))
            )
        check(lock_ok, "sweat lock emits deterministic SHA-512 sweat.lock matching Python hashlib.sha512", lr1.stderr)
        lchk = run_cmd([SWEAT, "lock", pkg_dir, "--check"])
        check(lchk.returncode == 0, "sweat lock --check verifies unmodified package", lchk.stderr)

        # Incremental build cache: first build = miss, second build = cache hit, byte-identical output!
        cache_dir = os.path.join(td, "build_cache")
        out1 = os.path.join(td, "lockpkg_1")
        out2 = os.path.join(td, "lockpkg_2")
        env_trace = os.environ.copy()
        env_trace["SWEAT_CACHE_TRACE"] = "1"
        b1 = subprocess.run([SWEAT, "build", pkg_dir, "--cache-dir", cache_dir, "-o", out1], capture_output=True, text=True, env=env_trace)
        b2 = subprocess.run([SWEAT, "build", pkg_dir, "--cache-dir", cache_dir, "-o", out2], capture_output=True, text=True, env=env_trace)
        r_pin = run_cmd([out2]) if b2.returncode == 0 else b2
        same_bytes = (
            os.path.exists(out1) and os.path.exists(out2)
            and open(out1, "rb").read() == open(out2, "rb").read()
        )
        check(
            b1.returncode == 0 and b2.returncode == 0
            and "sweat: cache hit" not in b1.stderr
            and "sweat: cache hit" in b2.stderr
            and same_bytes
            and r_pin.returncode == 0 and r_pin.stdout.strip() == "pin-ok:777",
            "SHA-512 incremental build cache hits on rebuild & hash-pinned import runs cleanly",
            b1.stderr + b2.stderr + r_pin.stdout,
        )

        # Bad SHA-512 pin -> E0412
        bad_pin_f = os.path.join(td, "bad_pin.swt")
        with open(bad_pin_f, "w") as f:
            f.write('module bad_pin\nuse "sha512:00000000000000000000000000000000" as nope\nfn main() -> Unit {}\n')
        bp_r = run_cmd([SWEAT, "check", bad_pin_f, "--json"])
        check(bp_r.returncode != 0 and '"E0412"' in bp_r.stderr, "mismatched SHA-512 hash-pinned import -> E0412", bp_r.stderr[:250])

        # 17b. LSP 3.17 Server (`sweat lsp`) over stdio Content-Length framing
        def lsp_frame(obj):
            raw = json.dumps(obj).encode("utf-8")
            return f"Content-Length: {len(raw)}\r\n\r\n".encode("utf-8") + raw

        lsp_uri = "file:///tmp/lsp_demo.swt"
        bad_lsp_src = "module lsp_demo\nfn broken() -> Int {\n  \"not_an_int\"\n}\n"
        good_lsp_src = (
            "module lsp_demo\n\n"
            "struct Point {\n"
            "  x: Int\n"
            "  y: Int\n"
            "  fn sum -> Int { self.x + self.y }\n"
            "}\n\n"
            "fn good(x: Int) -> Int{\n"
            "  x + 1\n"
            "}\n\n"
            "fn main() -> Unit {\n"
            "  let pt = Point(x: 1, y: 2)\n"
            "  let r = good(pt.x)\n"
            "  let _ = r\n"
            "}\n"
        )
        lsp_in = (
            lsp_frame({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            + lsp_frame({"jsonrpc": "2.0", "method": "initialized", "params": {}})
            + lsp_frame({"jsonrpc": "2.0", "method": "textDocument/didOpen", "params": {"textDocument": {"uri": lsp_uri, "languageId": "sweat", "version": 1, "text": bad_lsp_src}}})
            + lsp_frame({"jsonrpc": "2.0", "method": "textDocument/didChange", "params": {"textDocument": {"uri": lsp_uri, "version": 2}, "contentChanges": [{"text": good_lsp_src}]}})
            + lsp_frame({"jsonrpc": "2.0", "id": 2, "method": "textDocument/documentSymbol", "params": {"textDocument": {"uri": lsp_uri}}})
            + lsp_frame({"jsonrpc": "2.0", "id": 3, "method": "textDocument/formatting", "params": {"textDocument": {"uri": lsp_uri}}})
            + lsp_frame({"jsonrpc": "2.0", "id": 5, "method": "textDocument/hover", "params": {"textDocument": {"uri": lsp_uri}, "position": {"line": 14, "character": 11}}})
            + lsp_frame({"jsonrpc": "2.0", "id": 6, "method": "textDocument/definition", "params": {"textDocument": {"uri": lsp_uri}, "position": {"line": 14, "character": 11}}})
            + lsp_frame({"jsonrpc": "2.0", "id": 7, "method": "textDocument/completion", "params": {"textDocument": {"uri": lsp_uri}, "position": {"line": 14, "character": 18}}})
            + lsp_frame({"jsonrpc": "2.0", "id": 8, "method": "textDocument/completion", "params": {"textDocument": {"uri": lsp_uri}, "position": {"line": 14, "character": 12}}})
            + lsp_frame({"jsonrpc": "2.0", "id": 9, "method": "textDocument/signatureHelp", "params": {"textDocument": {"uri": lsp_uri}, "position": {"line": 14, "character": 16}}})
            + lsp_frame({"jsonrpc": "2.0", "id": 10, "method": "textDocument/signatureHelp", "params": {"textDocument": {"uri": lsp_uri}, "position": {"line": 13, "character": 23}}})
            + lsp_frame({"jsonrpc": "2.0", "id": 11, "method": "textDocument/signatureHelp", "params": {"textDocument": {"uri": lsp_uri}, "position": {"line": 15, "character": 4}}})
            + lsp_frame({"jsonrpc": "2.0", "method": "textDocument/didChange", "params": {"textDocument": {"uri": lsp_uri, "version": 3}, "contentChanges": [{"text": good_lsp_src.replace("  let _ = r\n", "  let q = good(\n  let _ = r\n")}]}})
            + lsp_frame({"jsonrpc": "2.0", "id": 12, "method": "textDocument/signatureHelp", "params": {"textDocument": {"uri": lsp_uri}, "position": {"line": 15, "character": 15}}})
            + lsp_frame({"jsonrpc": "2.0", "method": "textDocument/didChange", "params": {"textDocument": {"uri": lsp_uri, "version": 4}, "contentChanges": [{"text": "module lsp_demo\n\nfn pick[T](first: T,\n    second: T) -> T {\n  first\n}\n\nfn main() -> Unit {\n  let v = pick(\n}\n"}]}})
            + lsp_frame({"jsonrpc": "2.0", "id": 13, "method": "textDocument/signatureHelp", "params": {"textDocument": {"uri": lsp_uri}, "position": {"line": 8, "character": 15}}})
            + lsp_frame({"jsonrpc": "2.0", "id": 4, "method": "shutdown", "params": None})
            + lsp_frame({"jsonrpc": "2.0", "method": "exit"})
        )
        lsp_r = subprocess.run([SWEAT, "lsp"], input=lsp_in, capture_output=True)
        # Parse all Content-Length framed LSP responses/notifications
        lsp_msgs = []
        buf = lsp_r.stdout
        pos = 0
        while pos < len(buf):
            hdr_end = buf.find(b"\r\n\r\n", pos)
            if hdr_end < 0:
                break
            hdr = buf[pos:hdr_end].decode("ascii", errors="ignore")
            clen = 0
            for hl in hdr.splitlines():
                if hl.lower().startswith("content-length:"):
                    clen = int(hl.split(":", 1)[1].strip())
            body_start = hdr_end + 4
            body = buf[body_start : body_start + clen]
            lsp_msgs.append(json.loads(body.decode("utf-8")))
            pos = body_start + clen
        has_init = any(
            m.get("id") == 1
            and m.get("result", {}).get("serverInfo", {}).get("name") == "sweat-lsp"
            and m.get("result", {}).get("capabilities", {}).get("hoverProvider") is True
            and m.get("result", {}).get("capabilities", {}).get("definitionProvider") is True
            for m in lsp_msgs
        )
        has_err_diag = any(m.get("method") == "textDocument/publishDiagnostics" and len(m.get("params", {}).get("diagnostics", [])) >= 1 for m in lsp_msgs)
        has_clean_diag = any(m.get("method") == "textDocument/publishDiagnostics" and len(m.get("params", {}).get("diagnostics", [])) == 0 for m in lsp_msgs)
        has_sym = any(m.get("id") == 2 and any(s.get("name") == "good" for s in m.get("result", [])) for m in lsp_msgs)
        has_fmt = any(m.get("id") == 3 and len(m.get("result", [])) == 1 and "fn good(x: Int) -> Int" in m["result"][0].get("newText", "") for m in lsp_msgs)
        has_hover = any(m.get("id") == 5 and "fn good(x: Int) -> Int" in m.get("result", {}).get("contents", {}).get("value", "") for m in lsp_msgs)
        has_def = any(m.get("id") == 6 and m.get("result", {}).get("uri") == lsp_uri and m.get("result", {}).get("range", {}).get("start", {}).get("line") == 8 for m in lsp_msgs)
        has_dot_comp = any(m.get("id") == 7 and any(c.get("label") == "x" for c in m.get("result", [])) and any(c.get("label") == "sum" for c in m.get("result", [])) for m in lsp_msgs)
        has_id_comp = any(m.get("id") == 8 and any(c.get("label") == "good" for c in m.get("result", [])) for m in lsp_msgs)
        has_shut = any(m.get("id") == 4 and m.get("result") is None for m in lsp_msgs)

        def sig_of(mid):
            for m in lsp_msgs:
                if m.get("id") == mid:
                    res = m.get("result")
                    if res is None:
                        return None
                    sig = res["signatures"][0]
                    return (sig["label"], res["activeParameter"], [p["label"] for p in sig["parameters"]])
            return "missing"

        has_sig_cap = any(m.get("id") == 1 and "(" in m.get("result", {}).get("capabilities", {}).get("signatureHelpProvider", {}).get("triggerCharacters", []) for m in lsp_msgs)
        sig_results = (sig_of(9), sig_of(10), sig_of(11), sig_of(12), sig_of(13))
        check(
            has_sig_cap
            and sig_results[0] == ("fn good(x: Int) -> Int", 0, ["x: Int"])
            and sig_results[1] == ("Point(x: Int, y: Int)", 1, ["x: Int", "y: Int"])
            and sig_results[2] is None
            and sig_results[3] == ("fn good(x: Int) -> Int", 0, ["x: Int"])
            and sig_results[4] == ("fn pick[T](first: T, second: T) -> T", 0, ["first: T", "second: T"]),
            "sweat lsp textDocument/signatureHelp (calls, struct constructors, outside calls, unclosed and generic calls)",
            f"cap={has_sig_cap}, sigs={sig_results}",
        )
        check(
            lsp_r.returncode == 0 and has_init and has_err_diag and has_clean_diag and has_sym and has_fmt and has_hover and has_def and has_dot_comp and has_id_comp and has_shut,
            "sweat lsp JSON-RPC 3.17 (diagnostics, documentSymbol, formatting, hover, definition, dot/ident completion)",
            f"rc={lsp_r.returncode}, hover={has_hover}, def={has_def}, dot_comp={has_dot_comp}, id_comp={has_id_comp}, msgs={lsp_msgs}",
        )

        print("\n=== 18. Sweat Ergonomic Syntax (inline methods, error, interpolation, else, auto-borrow) ===")
        s2_src = """use std.pqc (sha512)
use std.rt (heap_live_count)

error EmptyInput

trait Summarizer {
  fn label -> String
}

struct Job {
  name: String
  payload: String

  fn label -> String { self.name }

  fn digest fails EmptyInput -> String {
    if self.payload.is_empty { fail EmptyInput }
    "{self.name}:{sha512(self.payload)}"
  }
}

impl Summarizer for Job {
  fn label -> String { self.name }
}

fn describe(item: dyn Summarizer) -> String {
  "job={item.label}"
}

fn worker(ch: Channel[String], job: Job) async {
  let line = job.digest() else "{job.name}:empty"
  ch.send(line)
}

fn run_demo() async io {
  let job = Job(name: "config", payload: "sweat-1.0")
  let empty_job = Job(name: "blank", payload: "")
  print(describe(job))

  var items = List[String]()
  items.push(job.label())
  items.push(empty_job.label)
  assert items.len == 2

  let ch = Channel[String](4)
  scope {
    spawn worker(ch, job)
    spawn worker(ch, empty_job)
    var seen = 0
    while seen < 2 {
      if let result = ch.recv() {
        print(result)
        seen += 1
      }
    }
  }
}

fn main() async io {
  run_demo()
  assert heap_live_count() == 0
}
"""
        s2_f = os.path.join(td, "sweat2_ergonomics.swt")
        s2_b = os.path.join(td, "sweat2_ergonomics.bin")
        with open(s2_f, "w") as f:
            f.write(s2_src)
        b_s2 = run_cmd([SWEAT, "build", s2_f, "--no-cache", "-o", s2_b, "--human"])
        r_s2 = run_cmd([s2_b]) if b_s2.returncode == 0 else b_s2
        exp_hash = hashlib.sha512(b"sweat-1.0").hexdigest()
        s2_lines = r_s2.stdout.strip().splitlines() if r_s2.returncode == 0 else []
        fmt_s2 = run_cmd([SWEAT, "fmt", s2_f, "--check", "--human"])
        check(
            b_s2.returncode == 0
            and r_s2.returncode == 0
            and "job=config" in s2_lines
            and f"config:{exp_hash}" in s2_lines
            and "blank:empty" in s2_lines
            and fmt_s2.returncode == 0,
            "Sweat syntax (optional module, error, inline struct methods, interp, else, Channel[T](4), auto-borrow, 0 leaks, fmt)",
            b_s2.stderr + r_s2.stderr + r_s2.stdout + fmt_s2.stderr,
        )

        print("\n=== 19. Pass 5: Native AVX2+FMA Auto-Vectorization, Strided Hoisting, & 64B String Eq ===")
        simd_src = """use std.rt (to_f64, f64_to_int, heap_live_count)

fn dot_for(ref a: List[F64], ref b: List[F64]) -> F64 {
  var acc = 0.0
  let n = a.len
  for i in 0usize..n {
    acc += a[i] * b[i]
  }
  acc
}

fn sum_while(ref a: List[F64]) -> F64 {
  var acc = 0.0
  var i = 0usize
  let n = a.len
  while i < n {
    acc += a[i]
    i += 1usize
  }
  acc
}

fn saxpy(ref a: List[F64], ref b: List[F64], inout c: List[F64], k: F64) {
  let n = a.len
  for i in 0usize..n {
    c[i] = a[i] * k + b[i]
  }
}

fn saxpy_inplace(inout c: List[F64], ref b: List[F64], k: F64) {
  let n = c.len
  for i in 0usize..n {
    c[i] = c[i] * k + b[i]
  }
}

fn vec_add(ref a: List[F64], ref b: List[F64], inout c: List[F64]) {
  let n = a.len
  for i in 0usize..n {
    c[i] = a[i] + b[i]
  }
}

fn vec_scale(ref a: List[F64], inout c: List[F64], k: F64) {
  let n = a.len
  for i in 0usize..n {
    c[i] = k * a[i]
  }
}

fn prime_sieve(n: Int) -> Int {
  var is_p = List[U8]()
  for _ in 0..n {
    is_p.push(1u8)
  }
  is_p[0] = 0u8
  is_p[1] = 0u8
  var p = 2
  while p * p < n {
    if is_p[p] != 0u8 {
      var j = p * p
      while j < n {
        is_p[j] = 0u8
        j += p
      }
    }
    p += 1
  }
  var cnt = 0
  for i in 2..n {
    if is_p[i] != 0u8 {
      cnt += 1
    }
  }
  cnt
}

fn test_avx_str_eq() -> Int {
  var s1 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  s1 = s1 + s1 + s1 + "tail12345"
  var s2 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  s2 = s2 + s2 + s2 + "tail12345"
  var s3 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  s3 = s3 + s3 + s3 + "tail1234X"
  var s4 = "X123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  s4 = s4 + s4 + s4 + "tail12345"
  var s5 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeX"
  s5 = s5 + s5 + s5 + "tail12345"
  assert s1 == s2
  assert !(s1 == s3)
  assert !(s1 == s4)
  assert !(s1 == s5)
  assert s1 != s3
  1
}

fn run_all() io {
  /* Odd length N = 10007 exercises 16-wide + 8-wide AVX2 loops AND scalar tail! */
  let n = 10007usize
  var a = List[F64]()
  var b = List[F64]()
  var c = List[F64]()
  for i in 0usize..n {
    a.push(to_f64(i % 17usize) * 0.25)
    b.push(to_f64(i % 13usize) * 0.5)
    c.push(0.0)
  }
  let d = dot_for(a, b)
  let s = sum_while(a)
  saxpy(a, b, inout c, 2.5)
  let cs = sum_while(c)
  /* In-place SAXPY: c[i] = c[i] * 0.5 + b[i] */
  saxpy_inplace(inout c, b, 0.5)
  let cs2 = sum_while(c)
  vec_add(a, b, inout c)
  let ca = sum_while(c)
  vec_scale(a, inout c, 3.0)
  let ck = sum_while(c)
  let primes = prime_sieve(100000)
  assert primes == 9592
  assert test_avx_str_eq() == 1
  print("simd-ok:{f64_to_int(d * 100.0)}:{f64_to_int(s * 100.0)}:{f64_to_int(cs * 100.0)}:{f64_to_int(cs2 * 100.0)}:{f64_to_int(ca * 100.0)}:{f64_to_int(ck * 100.0)}:{primes}")
}

fn main() io {
  run_all()
  assert heap_live_count() == 0
}
"""
        simd_f = os.path.join(td, "simd_p5.swt")
        simd_opt = os.path.join(td, "simd_p5_opt")
        simd_fm = os.path.join(td, "simd_p5_fm")
        simd_noopt = os.path.join(td, "simd_p5_noopt")
        with open(simd_f, "w") as f:
            f.write(simd_src)
        b_so = run_cmd([SWEAT, "build", simd_f, "--no-cache", "-o", simd_opt, "--human"])
        b_sfm = run_cmd([SWEAT, "build", simd_f, "--no-cache", "--fast-math", "-o", simd_fm, "--human"])
        b_sn = run_cmd([SWEAT, "build", simd_f, "--no-cache", "--no-opt", "-o", simd_noopt, "--human"])
        r_so = run_cmd([simd_opt]) if b_so.returncode == 0 else b_so
        r_sfm = run_cmd([simd_fm]) if b_sfm.returncode == 0 else b_sfm
        r_sn = run_cmd([simd_noopt]) if b_sn.returncode == 0 else b_sn
        dis_so = run_cmd(["objdump", "-d", simd_opt]) if b_so.returncode == 0 else b_so
        dis_sfm = run_cmd(["objdump", "-d", simd_fm]) if b_sfm.returncode == 0 else b_sfm
        has_avx_insns = (
            dis_so.returncode == 0
            and "vmulpd" in dis_so.stdout
            and "vaddpd" in dis_so.stdout
            and "vfmadd231pd" not in dis_so.stdout
            and "vpcmpeqb" in dis_so.stdout
            and "vpmovmskb" in dis_so.stdout
            and "vzeroupper" in dis_so.stdout
            and dis_sfm.returncode == 0
            and "vfmadd231pd" in dis_sfm.stdout
        )
        check(
            b_so.returncode == 0
            and b_sfm.returncode == 0
            and b_sn.returncode == 0
            and r_so.returncode == 0
            and r_sfm.returncode == 0
            and r_sn.returncode == 0
            and r_so.stdout.strip().startswith("simd-ok:")
            and r_so.stdout.strip() == r_sn.stdout.strip()
            and r_sfm.stdout.strip() == r_sn.stdout.strip()
            and has_avx_insns,
            f"AVX2 strict + --fast-math FMA Dot/Sum/SAXPY/Add/Scale, strided sieve, 64B AVX2 str_eq, 0 leaks ({r_so.stdout.strip()})",
            b_so.stderr + b_sfm.stderr + b_sn.stderr + r_so.stderr + r_sfm.stderr + r_sn.stderr + f"\nopt={r_so.stdout.strip()} fm={r_sfm.stdout.strip()} noopt={r_sn.stdout.strip()} avx={has_avx_insns}",
        )

        print("\n=== 20. Escaping Closures, Multi-Core OS Threads, & epoll Async Net ===")
        # 20a. Escaping closures (returning fn, capturing String/ref String, List[fn], nested)
        rr, err = build_and_run(td, "esc_clos", """module esc_clos
use std.rt (heap_live_count)

fn make_adder(base: Int) -> fn(Int) -> Int {
  fn(x: Int) -> Int { base + x }
}

fn make_greeter(ref prefix: String) -> fn(String) -> String {
  let tag = prefix + ":"
  fn(name: String) -> String { tag + name }
}

fn make_chain(a: Int, b: Int) -> fn(Int) -> Int {
  let f = make_adder(a)
  fn(x: Int) -> Int { f(x) * b }
}

fn run_clos() io {
  let add10 = make_adder(10)
  assert add10(32) == 42
  assert add10(1) == 11

  let p = "hello-" + "sweat"
  let greet = make_greeter(p)
  assert greet("world") == "hello-sweat:world"
  assert greet("2.0") == "hello-sweat:2.0"

  let chain = make_chain(5, 3)
  assert chain(7) == 36

  var fns = List[fn(Int) -> Int]()
  fns.push(make_adder(1))
  fns.push(make_adder(100))
  fns.push(chain)
  assert fns[0](41) == 42
  assert fns[1](23) == 123
  assert fns[2](2) == 21
  print("esc-clos-ok")
}

fn main() io {
  run_clos()
  assert heap_live_count() == 0
}
""")
        check(err is None and rr.stdout.strip() == "esc-clos-ok", "Escaping closures (return fn, capture String/ref String, List[fn], nested, 0 leaks)", err or repr(rr.stdout))

        # 20b. Real multi-core OS threads (clone+futex) + AtomicInt + thread-safe RC/alloc
        rr, err = build_and_run(td, "mt_threads", """module mt_threads
use std.thread (Thread, AtomicInt, cpu_count)
use std.rt (heap_live_count, to_int)

fn run_mt() io {
  let ncpu = cpu_count()
  assert ncpu >= 1usize

  let counter = AtomicInt.new(0)
  let ok_cas = counter.compare_exchange(0, 10)
  assert ok_cas
  assert !counter.compare_exchange(0, 99)
  assert counter.load() == 10
  counter.store(0)

  var threads = List[Thread]()
  for tid in 0..4 {
    let prefix = "t" + String.from_int(tid) + ":"
    let t = Thread.start(fn() -> Int {
      var local_sum = 0
      for i in 0..25000 {
        let _ = counter.fetch_add(1)
        if i % 250 == 0 {
          let s = prefix + String.from_int(i)
          local_sum += to_int(s.len())
        }
      }
      local_sum + tid
    })
    threads.push(t)
  }

  var total_ret = 0
  for i in 0usize..threads.len() {
    total_ret += threads[i].join()
  }
  assert counter.load() == 100000
  assert total_ret > 0
  print("mt-ok:{counter.load()}:{ncpu}")
}

fn main() io {
  run_mt()
  assert heap_live_count() == 0
}
""")
        check(err is None and rr.stdout.strip().startswith("mt-ok:100000:"), f"Multi-core OS threads (clone+futex) + AtomicInt + atomic RC/alloc 0 leaks ({rr.stdout.strip() if rr else ''})", err or repr(rr.stdout))

        # 20c. Non-blocking epoll async TCP server & concurrent clients in a single scope
        rr, err = build_and_run(td, "epoll_net", """module epoll_net
use std.net (TcpListener, TcpStream)
use std.rt (heap_live_count)

fn async_server(listener: TcpListener, done_ch: Channel[Int]) async io {
  var handled = 0
  while handled < 2 {
    let cl = listener.accept_async() else { break }
    let req = cl.read_async(256usize) else ""
    let _ = cl.write_all_async("echo:" + req)
    cl.close()
    handled += 1
  }
  done_ch.send(handled)
}

fn async_client(port: U32, msg: String, out_ch: Channel[String]) async io {
  let s = TcpStream.connect_ipv4_async(127u8, 0u8, 0u8, 1u8, port) else {
    out_ch.send("err")
    return
  }
  let _ = s.write_all_async(msg)
  let rep = s.read_async(256usize) else "err"
  s.close()
  out_ch.send(rep)
}

fn run_epoll() async io fails IoError {
  let ln = TcpListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32)?
  let port = ln.local_port()
  let done_ch = Channel[Int](2)
  let rep_ch = Channel[String](4)
  scope {
    spawn async_server(ln, done_ch)
    spawn async_client(port, "alpha", rep_ch)
    spawn async_client(port, "beta", rep_ch)
  }
  ln.close()
  let h = done_ch.recv() else 0
  let r1 = rep_ch.recv() else ""
  let r2 = rep_ch.recv() else ""
  assert h == 2
  assert (r1 == "echo:alpha" && r2 == "echo:beta") || (r1 == "echo:beta" && r2 == "echo:alpha")
  print("epoll-ok:{h}")
}

fn main() async io {
  let _ = run_epoll()
  assert heap_live_count() == 0
}
""")
        check(err is None and rr.stdout.strip() == "epoll-ok:2", "Non-blocking epoll async TCP server & concurrent clients in scope (0 leaks)", err or repr(rr.stdout))

        print("\n=== 21. Pure Zero-Libc Post-Quantum & Symmetric Crypto (SHA-3, X25519, AES-256-GCM w/ AES-NI, ML-KEM-1024) ===")
        pqc_src = """module pqc_full
use std.pqc (
  bytes_to_hex, bytes_from_hex, constant_time_eq,
  sha3_256_hex, sha3_256_bytes, sha3_512_hex, shake128, shake256,
  x25519_public_key, x25519_shared_secret,
  aes256_gcm_encrypt, aes256_gcm_decrypt,
  mlkem1024_keygen_derand, mlkem1024_encaps_derand, mlkem1024_decaps,
  mlkem1024_keygen, mlkem1024_encaps
)
use std.rt (heap_live_count, to_u8)

fn run_pqc() io fails IoError {
  /* 1. FIPS 202 SHA3-256, SHA3-512, SHAKE-128, SHAKE-256 */
  assert sha3_256_hex("") == "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
  assert sha3_256_hex("abc") == "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
  assert sha3_512_hex("abc") == "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
  let abc_b = "abc".as_bytes()
  assert bytes_to_hex(shake128(abc_b, 32usize)) == "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"
  assert bytes_to_hex(shake256(abc_b, 32usize)) == "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"

  /* 2. RFC 7748 Section 6.1 X25519 official test vectors */
  let a_sk = bytes_from_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
  let b_sk = bytes_from_hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
  let a_pk = x25519_public_key(a_sk)
  let b_pk = x25519_public_key(b_sk)
  assert bytes_to_hex(a_pk) == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
  assert bytes_to_hex(b_pk) == "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
  let ss_a = x25519_shared_secret(a_sk, b_pk)
  let ss_b = x25519_shared_secret(b_sk, a_pk)
  assert bytes_to_hex(ss_a) == "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
  assert constant_time_eq(ss_a, ss_b)

  /* 3. NIST SP 800-38D AES-256-GCM (hardware AES-NI + OpenSSL reference vector + tamper check) */
  let key = bytes_from_hex("030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc")
  let iv = bytes_from_hex("a0a1a2a3a4a5a6a7a8a9aaab")
  let aad = "sweat-pqc-aad".as_bytes()
  let pt = "Zero-libc AES-256-GCM + ML-KEM-1024 ok!!".as_bytes()
  var ct_tag = aes256_gcm_encrypt(key, iv, aad, pt)
  assert bytes_to_hex(ct_tag) == "21e10166c011c6b777a66b157932de752d03782dddc7c94468b43418677b05bdf60e38f9b152f383d1ed1cbb63691a47f5db7124e22d1fb5"
  let dec_opt = aes256_gcm_decrypt(key, iv, aad, ct_tag)
  assert dec_opt.is_some()
  if let dec_pt = dec_opt {
    assert constant_time_eq(dec_pt, pt)
  }
  /* Flip 1 bit in ciphertext -> must fail authentication */
  ct_tag[0] = ct_tag[0] ^ 1u8
  assert aes256_gcm_decrypt(key, iv, aad, ct_tag).is_none()

  /* 4. FIPS 203 Final ML-KEM-1024 bit-for-bit vs OpenSSL 3.6.5 KAT + randomized roundtrip */
  var d_seed = Bytes.empty()
  var z_seed = Bytes.empty()
  var m_seed = Bytes.empty()
  var i: USize = 0usize
  while i < 32usize {
    d_seed.push(to_u8(i))
    z_seed.push(to_u8(32usize + i))
    m_seed.push(0x42u8)
    i += 1usize
  }
  let kp = mlkem1024_keygen_derand(d_seed, z_seed)
  assert kp.ek.len() == 1568usize
  assert kp.dk.len() == 3168usize
  assert bytes_to_hex(sha3_256_bytes(kp.ek)) == "61349e5c131a7e116a0463861d7d18663c5627c38c7147ddaadfd48acd7a4535"
  assert bytes_to_hex(sha3_256_bytes(kp.dk)) == "f0db5d938027fcd9bad87847d52c14cf0c4abcf0703b749793f212111ffb303b"
  let enc = mlkem1024_encaps_derand(kp.ek, m_seed)
  assert enc.ct.len() == 1568usize
  assert enc.ss.len() == 32usize
  assert bytes_to_hex(sha3_256_bytes(enc.ct)) == "332ad96959499e023f53a96dcb106525deb6a3fbcb674324fe432acca9b3d545"
  assert bytes_to_hex(enc.ss) == "dde5bda1124813a06cdcc735df4926b412e014ec3271a3a2fb0340e667183279"
  let dec_ss = mlkem1024_decaps(kp.dk, enc.ct)
  assert constant_time_eq(dec_ss, enc.ss)

  /* Tampered ciphertext -> implicit rejection yields different pseudorandom 32B secret */
  var bad_ct = enc.ct
  bad_ct[7] = bad_ct[7] ^ 0x80u8
  let rej_ss = mlkem1024_decaps(kp.dk, bad_ct)
  assert rej_ss.len() == 32usize
  assert !constant_time_eq(rej_ss, enc.ss)

  /* Randomized end-to-end ML-KEM-1024 via kernel getrandom() */
  let rkp = mlkem1024_keygen()?
  let renc = mlkem1024_encaps(rkp.ek)?
  let rdec = mlkem1024_decaps(rkp.dk, renc.ct)
  assert constant_time_eq(rdec, renc.ss)

  print("pqc-zero-libc-ok")
}

fn main() io {
  let _ = run_pqc()
  assert heap_live_count() == 0
}
"""
        pqc_f = os.path.join(td, "pqc_full.swt")
        pqc_bin = os.path.join(td, "pqc_full")
        with open(pqc_f, "w") as f:
            f.write(pqc_src)
        b_pqc = run_cmd([SWEAT, "build", pqc_f, "--no-cache", "-o", pqc_bin, "--human"])
        r_pqc = run_cmd([pqc_bin]) if b_pqc.returncode == 0 else b_pqc
        dis_pqc = run_cmd(["objdump", "-d", pqc_bin]) if b_pqc.returncode == 0 else b_pqc
        ph_pqc = run_cmd(["readelf", "-l", pqc_bin]) if b_pqc.returncode == 0 else b_pqc
        has_aesni = dis_pqc.returncode == 0 and "aesenc" in dis_pqc.stdout and "aesenclast" in dis_pqc.stdout
        is_static_nolibc = ph_pqc.returncode == 0 and "INTERP" not in ph_pqc.stdout
        check(
            b_pqc.returncode == 0
            and r_pqc.returncode == 0
            and r_pqc.stdout.strip() == "pqc-zero-libc-ok"
            and has_aesni
            and is_static_nolibc,
            "Pure zero-libc SHA3/SHAKE + X25519 + AES-256-GCM (AES-NI) + FIPS 203 ML-KEM-1024 (bit-for-bit OpenSSL 3.6.5 match, 0 leaks)",
            b_pqc.stderr + r_pqc.stderr + f"\nout={r_pqc.stdout.strip()!r} aesni={has_aesni} static={is_static_nolibc}",
        )

        print("\n=== 22. @derive(Eq, Hash, Json, Debug) Compile-Time Codegen ===")
        derive_src = """module derive_test
use std.json (parse)
use std.rt (heap_live_count)

@derive(Eq, Hash, Json, Debug)
struct Point {
  x: Int
  y: Int
}

@derive(Eq, Hash, Json, Debug)
struct User {
  name: String
  score: Int
  active: Bool
  home: Point
}

@derive(Eq, Hash, Json, Debug)
struct Pair[A, B] {
  first: A
  second: B
}

@derive(Eq, Hash, Json, Debug)
struct Vec3 {
  vals: [Int; 3]
  tag: Int
}

@derive(Eq, Hash, Json, Debug)
struct Grid {
  rows: [[Int; 3]; 2]
}

fn run_derive() io {
  let p1 = Point(x: 3, y: 4)
  let p2 = Point(x: 3, y: 4)
  let p3 = Point(x: 5, y: 6)
  assert p1 == p2
  assert p1 != p3
  assert p1.hash() == p2.hash()
  assert p1.hash() != p3.hash()
  assert "{p1}" == "Point(x: 3, y: 4)"
  assert p1.to_json() == "{\\"x\\":3,\\"y\\":4}"

  /* Map keyed by @derive(Eq, Hash) struct! */
  var labels: Map[Point, String] = Map.empty()
  (inout labels).set(p1, "origin-3-4")
  (inout labels).set(p3, "other-5-6")
  assert labels.get(p2).unwrap_or("") == "origin-3-4"
  assert labels.get(p3).unwrap_or("") == "other-5-6"

  /* Nested @derive(Eq, Hash, Json, Debug) struct + JSON roundtrip through std.json.parse */
  let u1 = User(name: "alice\\"1", score: 99, active: true, home: p1)
  let u2 = User(name: "alice\\"1", score: 99, active: true, home: p2)
  assert u1 == u2
  assert u1.hash() == u2.hash()
  let js = u1.to_json()
  assert js == "{\\"name\\":\\"alice\\\\\\"1\\",\\"score\\":99,\\"active\\":true,\\"home\\":{\\"x\\":3,\\"y\\":4}}"
  let parsed = parse(js)
  assert parsed.is_ok()
  let dbg = "{u1}"
  assert dbg == "User(name: alice\\"1, score: 99, active: true, home: Point(x: 3, y: 4))"

  /* Generic @derive struct */
  let g1 = Pair[Int, String](first: 7, second: "ok")
  let g2 = Pair[Int, String](first: 7, second: "ok")
  assert g1 == g2
  assert g1.hash() == g2.hash()
  assert g1.to_json() == "{\\"first\\":7,\\"second\\":\\"ok\\"}"
  assert "{g1}" == "Pair(first: 7, second: ok)"

  /* Fixed-size array fields: last/middle elements participate everywhere. */
  let v1 = Vec3(vals: [1, 2, 3], tag: 7)
  assert v1 == Vec3(vals: [1, 2, 3], tag: 7)
  assert v1 != Vec3(vals: [1, 2, 99], tag: 7)
  assert v1 != Vec3(vals: [1, 99, 3], tag: 7)
  assert v1.hash() == Vec3(vals: [1, 2, 3], tag: 7).hash()
  assert v1.hash() != Vec3(vals: [1, 2, 99], tag: 7).hash()
  assert "{v1}" == "Vec3(vals: [1, 2, 3], tag: 7)"
  assert v1.to_json() == "{\\"vals\\":[1,2,3],\\"tag\\":7}"
  assert parse(v1.to_json()).is_ok()
  var vlabels: Map[Vec3, String] = Map.empty()
  (inout vlabels).set(v1, "vec")
  assert vlabels.get(Vec3(vals: [1, 2, 3], tag: 7)).unwrap_or("") == "vec"
  assert vlabels.get(Vec3(vals: [1, 2, 99], tag: 7)).is_none()
  let gr1 = Grid(rows: [[1, 2, 3], [4, 5, 6]])
  assert gr1 != Grid(rows: [[1, 2, 3], [4, 5, 99]])
  assert gr1.hash() != Grid(rows: [[1, 2, 3], [4, 5, 99]]).hash()
  assert "{gr1}" == "Grid(rows: [[1, 2, 3], [4, 5, 6]])"
  assert gr1.to_json() == "{\\"rows\\":[[1,2,3],[4,5,6]]}"

  print("derive-ok")
}

fn main() io {
  run_derive()
  assert heap_live_count() == 0
}
"""
        drv_f = os.path.join(td, "derive_test.swt")
        drv_bin = os.path.join(td, "derive_test")
        with open(drv_f, "w") as f:
            f.write(derive_src)
        b_drv = run_cmd([SWEAT, "build", drv_f, "--no-cache", "-o", drv_bin, "--human"])
        r_drv = run_cmd([drv_bin]) if b_drv.returncode == 0 else b_drv
        fmt_drv = run_cmd([SWEAT, "fmt", "--check", drv_f])
        check(
            b_drv.returncode == 0
            and r_drv.returncode == 0
            and r_drv.stdout.strip() == "derive-ok"
            and fmt_drv.returncode == 0,
            "@derive(Eq, Hash, Json, Debug) (nested, generic, ==/!=, Map key, JSON parse roundtrip, fmt, 0 leaks)",
            b_drv.stderr + r_drv.stderr + fmt_drv.stderr + f"\nout={r_drv.stdout.strip()!r}",
        )

        print("\n=== 23. Rich Stdlib: Set[T], std.http, std.regex (ReDoS-proof NFA), std.cli, std.log ===")
        rr, err = build_and_run(td, "std_batteries", """module std_batteries
use std.http (HttpServer, HttpRequest, HttpResponse, http_get_ipv4_async, http_post_ipv4_async)
use std.regex (Regex)
use std.cli (CliApp)
use std.log (Logger, LOG_INFO, LOG_DEBUG, LOG_WARN)
use std.json (parse)
use std.rt (heap_live_count)

@derive(Eq, Hash, Json, Debug)
struct Tag {
  k: String
  v: Int
}

fn http_srv_task(srv: HttpServer, done: Channel[Int]) async io {
  var n = 0
  while n < 2 {
    let r = srv.serve_one_async(fn(req: HttpRequest) -> HttpResponse {
      var hdrs: Map[String, String] = Map.empty()
      (inout hdrs).set("Content-Type", "application/json")
      if req.method == "POST" && req.path == "/echo" {
        HttpResponse(status: 200, status_text: "OK", headers: hdrs, body: "echo:" + req.body)
      } else {
        let t = Tag(k: req.path, v: 200)
        HttpResponse(status: 200, status_text: "OK", headers: hdrs, body: t.to_json())
      }
    })
    match r {
      .ok(_) { n += 1 }
      .err(_) { break }
    }
  }
  done.send(n)
}

fn http_get_task(port: U32, out: Channel[String]) async io {
  let resp = http_get_ipv4_async(127u8, 0u8, 0u8, 1u8, port, "localhost", "/ping") else {
    out.send("err")
    return
  }
  if resp.status == 200 {
    out.send(resp.body)
  } else {
    out.send("bad")
  }
}

fn http_post_task(port: U32, out: Channel[String]) async io {
  let resp = http_post_ipv4_async(127u8, 0u8, 0u8, 1u8, port, "localhost", "/echo", "sweat-http") else {
    out.send("err")
    return
  }
  if resp.status == 200 {
    out.send(resp.body)
  } else {
    out.send("bad")
  }
}

fn run_batteries() async io fails IoError {
  /* 1. Set[T] with String and @derive(Eq, Hash) structs */
  var ss: Set[String] = Set.empty()
  assert (inout ss).insert("alpha")
  assert (inout ss).insert("beta")
  assert !(inout ss).insert("alpha")
  assert ss.len() == 2usize
  assert ss.contains("beta")
  assert (inout ss).remove("alpha")
  assert !ss.contains("alpha")
  assert ss.len() == 1usize

  var ts: Set[Tag] = Set.empty()
  assert (inout ts).insert(Tag(k: "a", v: 1))
  assert !(inout ts).insert(Tag(k: "a", v: 1))
  assert (inout ts).insert(Tag(k: "b", v: 2))
  assert ts.len() == 2usize
  assert ts.contains(Tag(k: "b", v: 2))

  /* 2. std.regex linear-time Thompson NFA + catastrophic-backtracking ReDoS test */
  let re_id = Regex.compile("^[a-z_][a-z0-9_]*$")
  assert re_id.is_match("sweat_2026")
  assert !re_id.is_match("2026_bad")

  let re_num = Regex.compile("\\\\d+")
  let m_opt = re_num.find("port=8080/tcp")
  assert m_opt.is_some()
  if let m = m_opt {
    assert m.text == "8080"
    assert m.start == 5usize && m.end == 9usize
  }

  let re_alt = Regex.compile("(foo|bar)+-[^0-9]+")
  assert re_alt.is_full_match("foobarfoo-xyz")
  assert !re_alt.is_full_match("foobar-123")

  /* Classic ReDoS torture test: a?^25 a^25 on a^25 (exponential in backtracking engines, <1ms in Thompson NFA!) */
  var pat = ""
  var txt = ""
  for _ in 0..25 {
    pat = pat + "a?"
    txt = txt + "a"
  }
  for _ in 0..25 {
    pat = pat + "a"
  }
  let re_redos = Regex.compile(pat)
  assert re_redos.is_full_match(txt)
  assert !re_redos.is_full_match(txt + "b")

  /* 3. std.cli */
  var app = CliApp.new("sweat-srv", "Zero-libc HTTP server")
  (inout app).flag("verbose", "v", "Verbose logs")
  (inout app).option("port", "p", "8080", "Listen port")
  (inout app).option("host", "", "127.0.0.1", "Bind host")
  var argv = List[String]()
  argv.push("-v")
  argv.push("-p")
  argv.push("9090")
  argv.push("--host=0.0.0.0")
  argv.push("serve.swt")
  let cm = app.parse(argv)
  assert cm.has_flag("verbose")
  assert cm.get_option("port") == "9090"
  assert cm.get_option("host") == "0.0.0.0"
  assert !cm.help_requested()
  assert cm.positionals().len() == 1usize
  assert cm.positionals()[0] == "serve.swt"
  assert app.help_text().contains("--port <VAL>")

  /* 4. std.log structured JSON logging */
  let logger = Logger.new("api", LOG_INFO)
  var lf: Map[String, String] = Map.empty()
  (inout lf).set("req_id", "r-42")
  assert logger.format(LOG_DEBUG, "filtered", lf) == ""
  let log_line = logger.format(LOG_WARN, "slow \\"query\\"", lf)
  assert log_line.contains("\\"level\\":\\"WARN\\"")
  assert log_line.contains("\\"service\\":\\"api\\"")
  assert parse(log_line).is_ok()

  /* 5. Pure zero-libc std.http async loopback server + GET & POST clients in scope */
  let srv = HttpServer.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32)?
  let port = srv.local_port()
  let done = Channel[Int](2)
  let c1 = Channel[String](2)
  let c2 = Channel[String](2)
  scope {
    spawn http_srv_task(srv, done)
    spawn http_get_task(port, c1)
    spawn http_post_task(port, c2)
  }
  srv.close()
  assert (done.recv() else 0) == 2
  let gbody = c1.recv() else ""
  let pbody = c2.recv() else ""
  assert gbody == "{\\"k\\":\\"/ping\\",\\"v\\":200}"
  assert parse(gbody).is_ok()
  assert pbody == "echo:sweat-http"

  print("batteries-ok")
}

fn main() async io {
  let _ = run_batteries()
  assert heap_live_count() == 0
}
""")
        check(err is None and rr.stdout.strip() == "batteries-ok", "Set[T] + std.http (async server/client) + std.regex (ReDoS-proof NFA) + std.cli + std.log (0 leaks)", err or repr(rr.stdout))

    print(f"\nTOTAL: {PASS} passed, {FAIL} failed")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
