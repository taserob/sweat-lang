#!/usr/bin/env python3
"""No-import dotted qualified names (GAP-26).

Dotted paths naming an already-reachable module resolve without a `use`:
`std.fs.is_dir(...)`, `std.math.PI`, `std.tls.TlsConfig` (type),
same-package and dependency absolute paths (`qlib.api.greet()`), pub
enum/method/value/const items, absolute types (incl. generics,
traits, aliases), and const-declaration initializers.
Visibility must match the `use` route exactly (private/`pub(pkg)` items
stay inaccessible); lexical locals/params named like a module root
(`let std = ...`, a parameter `std`, a closure parameter) shadow both
resolution and the stdlib loader -- a shadowed `std.tls.x` must not load
std.tls at all (arena/timing and cross-target builds pin this).

Deferred (not covered here): `dyn` trait paths, dotted trait bounds,
and numeric `as` cast diagnostics -- see the GAP-26 report; the `use`
route is unchanged for those.

Usage: python3 tests/test_qualified_names.py --compiler <path-to-sweat>
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(cmd, timeout=180):
    return subprocess.run(
        [str(c) for c in cmd], capture_output=True, text=True, timeout=timeout
    )


def diags(compiler, args):
    """Run a check-like command, return (returncode, [diagnostic dicts])."""
    p = run([compiler, *args, "--json"])
    out = []
    for line in (p.stdout + "\n" + p.stderr).splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return p.returncode, [d for d in out if d.get("severity") == "error"], p


def errors_text(compiler, target, *extra):
    _, errs, _ = diags(compiler, ["check", target, *extra])
    return errs


def assert_clean(compiler, target, *extra):
    errs = errors_text(compiler, target, *extra)
    assert not errs, f"{target}: unexpected errors: {errs}"


def build_run(compiler, work, target, expect):
    out = work / "prog.bin"
    p = run([compiler, "build", target, "-o", out, "--human"])
    assert p.returncode == 0, f"build failed for {target}:\n{p.stdout}\n{p.stderr}"
    r = run([out], timeout=30)
    assert r.returncode == 0, f"run failed for {target}: {r.stdout} {r.stderr}"
    assert expect in r.stdout, f"{target}: expected {expect!r} in {r.stdout!r}"


def write_case(work, name, text):
    d = work / name
    d.mkdir(parents=True, exist_ok=True)
    f = d / "main.swt"
    f.write_text(text)
    return f


LIB_API = """module qlib.api
pub const ANSWER: Int = 42
const SECRET: Int = 7
pub enum Mode {
  fast
  slow(Int)
}
enum PrivE {
  a
  b
}
pub struct Widget { pub n: Int }
pub struct Pair[T] { pub v: T }
pub trait Greeter {
  fn greet(ref self) -> Int
}
pub struct Impl1 { pub n: Int }
impl Greeter for Impl1 {
  fn greet(ref self) -> Int { self.n }
}
impl Widget {
  pub fn make(n: Int) -> Widget { Widget(n: n) }
  pub fn double(ref self) -> Int { self.n * 2 }
  fn hidden_make(n: Int) -> Widget { Widget(n: n) }
}
pub fn greet() -> Int { 42 }
fn secret() -> Int { 7 }
pub fn via_secret() -> Int { secret() }
pub(pkg) fn pkg_only() -> Int { 11 }
pub fn make_widget() -> Widget { Widget(n: 5) }
pub fn make_pair() -> Pair[Int] { Pair(v: 3) }
pub fn make_impl() -> Impl1 { Impl1(n: 8) }
struct Secret { pub n: Int }
effect PrivEff {
  fn pe() -> Int
}
pub effect Ask {
  fn ask() -> Int
}
"""


def pkg_user(work, name, main_text):
    lib = work / "qlib"
    (lib / "src").mkdir(parents=True, exist_ok=True)
    (lib / "sweat.json").write_text('{"name":"qlib","version":"0.1.0","src":"src"}\n')
    (lib / "src" / "api.swt").write_text(LIB_API)
    (lib / "src" / "reexp.swt").write_text(
        "module qlib.reexp\nuse qlib.api (greet)\npub fn via() -> Int { greet() }\n"
    )
    (lib / "src" / "sub").mkdir(parents=True, exist_ok=True)
    (lib / "src" / "sub" / "deep.swt").write_text(
        "module qlib.sub.deep\npub fn dfn() -> Int { 42 }\nfn dsecret() -> Int { 7 }\n"
    )
    user = work / name
    (user / "src").mkdir(parents=True, exist_ok=True)
    (user / "sweat.json").write_text(
        '{"name":"quser","version":"0.1.0","src":"src",'
        '"dependencies":{"qlib":{"path":"../qlib"}}}\n'
    )
    (user / "src" / "main.swt").write_text(main_text)
    return user


STD_HEAD = "use std.io (println)\n"

STD_OK = {
    "fs_expr": (
        'fn main() io {\n  println("d={std.fs.is_dir(\\"/tmp\\")}")\n}\n',
        "d=true",
    ),
    "math_const": (
        'fn main() io {\n  println("pi={std.math.PI}")\n}\n',
        "pi=3.14159",
    ),
    "json_cascade": (
        'fn main() io {\n'
        '  let doc = std.json.parse("{}") else { println("fail"); return }\n'
        '  println("parsed")\n}\n',
        "parsed",
    ),
    "tls_type_and_assoc": (
        "fn a(c: std.tls.TlsConfig) -> Int { 1 }\n"
        "fn main() io {\n"
        '  let cfg = std.tls.TlsConfig.new("example.com")\n'
        '  println("ok={a(cfg)}")\n}\n',
        "ok=1",
    ),
    "collections_zip": (
        "fn main() io {\n"
        "  var a: List[Int] = List.empty()\n"
        "  (inout a).push(7)\n"
        "  var b: List[Int] = List.empty()\n"
        "  (inout b).push(8)\n"
        "  var z = std.collections.zip(ref a, ref b)\n"
        "  match z.next() {\n"
        '    .some(p) { println("p={p.0},{p.1}") }\n'
        '    .none { println("none") }\n'
        "  }\n}\n",
        "p=7,8",
    ),
    "fs_type": (
        "fn show(ref d: std.fs.Directory) -> Int { 1 }\n"
        'fn main() io {\n  println("type-ok")\n}\n',
        "type-ok",
    ),
}

SHADOW_OK = {
    "local_std": (
        "struct Box { pub fs: Int }\n"
        "fn main() io {\n"
        "  let std = Box(fs: 77)\n"
        '  println("a={std.fs}")\n}\n',
        "a=77",
    ),
    "param_std": (
        "struct Box { pub fs: Int }\n"
        "fn show(std: Box) -> Int { std.fs }\n"
        "fn main() io {\n"
        '  println("a={show(Box(fs: 9))}")\n}\n',
        "a=9",
    ),
    "closure_std_plus_legit_fs": (
        "struct Box { pub fs: Int, pub is_dir_x: Int }\n"
        "fn main() io {\n"
        "  let f = fn(std: Box) -> Int { std.fs }\n"
        '  println("v={f(Box(fs: 12, is_dir_x: 0))} dir={std.fs.is_dir(\\"/tmp\\")}")\n}\n',
        "v=12 dir=true",
    ),
    "nested_std_tls_field": (
        "struct Inner { pub x: Int }\n"
        "struct Box { pub tls: Inner }\n"
        "fn main() io {\n"
        "  let std = Box(tls: Inner(x: 33))\n"
        '  println("v={std.tls.x}")\n}\n',
        "v=33",
    ),
    "match_std": (
        "enum Maybe {\n  some(Box)\n  none\n}\n"
        "struct Box { pub fs: Int }\n"
        "fn main() io {\n"
        "  let m = Maybe.some(Box(fs: 64))\n"
        "  match m {\n"
        '    .some(std) { println("v={std.fs}") }\n'
        '    .none { println("n") }\n'
        "  }\n}\n",
        "v=64",
    ),
    "sibling_block_legit_after": (
        "struct Box { pub fs: Int }\n"
        "fn main() io {\n"
        "  if true {\n"
        "    let std = Box(fs: 1)\n"
        '    println("inner={std.fs}")\n'
        "  }\n"
        '  println("dir={std.fs.is_dir(\\"/tmp\\")}")\n'
        "}\n",
        "dir=true",
    ),
    "for_std": (
        "struct Box { pub fs: Int }\n"
        "fn main() io {\n"
        "  var acc: Int = 0\n"
        "  for std in [Box(fs: 3), Box(fs: 4)] {\n"
        "    acc = acc + std.fs\n  }\n"
        '  println("a={acc}")\n}\n',
        "a=7",
    ),
    # A match-arm bind governs only its own arm: the sibling arm's
    # qualified `std.fs...` must still load std.fs.
    "match_arm_legit_other_arm": (
        "enum Maybe {\n  some(Box)\n  none\n}\n"
        "struct Box { pub fs: Int }\n"
        "fn main() io {\n"
        "  let m = Maybe.some(Box(fs: 64))\n"
        "  match m {\n"
        '    .some(std) { println("v={std.fs}") }\n'
        '    .none { println("dir={std.fs.is_dir(\\"/tmp\\")}") }\n'
        "  }\n}\n",
        "v=64",
    ),
    # A `for` variable governs only the loop body: a qualified chain
    # after the loop must still load its std module.
    "for_legit_after_loop": (
        "struct Box { pub fs: Int }\n"
        "fn main() io {\n"
        "  var acc: Int = 0\n"
        "  for std in [Box(fs: 3), Box(fs: 4)] {\n"
        "    acc = acc + std.fs\n  }\n"
        '  println("a={acc} dir={std.fs.is_dir(\\"/tmp\\")}")\n}\n',
        "a=7",
    ),
    "iflet_legit_after": (
        "struct Inner { pub x: Int }\n"
        "struct Box { pub tls: Inner }\n"
        "fn main() io {\n"
        "  let o: Option[Box] = Option.some(Box(tls: Inner(x: 6)))\n"
        "  if let std = o {\n"
        '    println("v={std.tls.x}")\n'
        "  }\n"
        '  println("dir={std.fs.is_dir(\\"/tmp\\")}")\n}\n',
        "dir=true",
    ),
}

PKG_OK = {
    "fn_and_const_runtime": (
        "fn main() io {\n"
        '  println("a={qlib.api.greet()} c={qlib.api.ANSWER}")\n}\n',
        "a=42 c=42",
    ),
    "pub_fn_other_arm": (
        "enum Maybe {\n  some(Box)\n  none\n}\n"
        "struct Inner { pub api: Int }\n"
        "struct Box { pub api: Inner }\n"
        "fn main() io {\n"
        "  let m = Maybe.none\n"
        "  match m {\n"
        '    .some(qlib) { println("v={qlib.api.api}") }\n'
        '    .none { println("a={qlib.api.greet()}") }\n'
        "  }\n}\n",
        "a=42",
    ),
    "const_decl": (
        "const MINE: Int = qlib.api.ANSWER\n"
        "fn main() io {\n"
        '  println("mine={MINE}")\n}\n',
        "mine=42",
    ),
    "enum_payload_and_assoc": (
        "fn mode_name(m: qlib.api.Mode) -> String {\n"
        "  match m {\n"
        '    .fast { "fast" }\n'
        '    .slow(n) { "slow" }\n'
        "  }\n}\n"
        "fn main() io {\n"
        "  let m = qlib.api.Mode.slow(9)\n"
        "  let w = qlib.api.Widget.make(21)\n"
        '  println("w={w.n} wd={w.double()} m={mode_name(m)}")\n}\n',
        "w=21 wd=42 m=slow",
    ),
    "types_and_generic_ctor": (
        "fn show(w: qlib.api.Widget, pr: qlib.api.Pair[Int]) -> Int { w.n + pr.v }\n"
        "fn main() io {\n"
        "  let pr = qlib.api.Pair.[Int](v: 3)\n"
        '  println("n={show(qlib.api.make_widget(), pr)}")\n}\n',
        "n=8",
    ),
    "alias_type": (
        "type MyWidget = qlib.api.Widget\n"
        "fn main() io {\n"
        "  let w: MyWidget = qlib.api.make_widget()\n"
        '  println("w={w.n}")\n}\n',
        "w=5",
    ),
    "deep_submodule": (
        "fn main() io {\n"
        '  println("x={qlib.sub.deep.dfn()}")\n}\n',
        "x=42",
    ),
    "effect_path": (
        "fn f() qlib.api.Ask -> Int {\n"
        "  perform qlib.api.Ask.ask()\n}\n"
        "fn main() io {\n"
        '  println("ok")\n}\n',
        "ok",
    ),
}

PKG_PRIVATE = {
    "private_fn": (
        "fn main() io {\n"
        '  println("a={qlib.api.secret()}")\n}\n',
        "E0412",
    ),
    # A `qlib` bound in one match arm is a local there; the sibling
    # arm's absolute path keeps module privacy (E0412, not the local).
    "private_fn_other_arm": (
        "enum Maybe {\n  some(Box)\n  none\n}\n"
        "struct Inner { pub api: Int }\n"
        "struct Box { pub api: Inner }\n"
        "fn main() io {\n"
        "  let m = Maybe.none\n"
        "  match m {\n"
        '    .some(qlib) { println("v={qlib.api.api}") }\n'
        '    .none { println("a={qlib.api.secret()}") }\n'
        "  }\n}\n",
        "E0412",
    ),
    "cross_pkg_pkg_only": (
        "fn main() io {\n"
        '  println("a={qlib.api.pkg_only()}")\n}\n',
        "E0412",
    ),
    "private_assoc_method": (
        "fn main() io {\n"
        '  let w = qlib.api.Widget.hidden_make(3)\n'
        '  println("w={w.n}")\n}\n',
        "E0412",
    ),
    "private_type": (
        "fn show(w: qlib.api.Secret) -> Int { 1 }\n"
        "fn main() io {\n"
        '  println("ok")\n}\n',
        "E0401",
    ),
    "private_const_expr": (
        "fn main() io {\n"
        '  println("x={qlib.api.SECRET}")\n}\n',
        "E0412",
    ),
    "private_const_decl": (
        "const X: Int = qlib.api.SECRET\n"
        "fn main() io {\n"
        '  println("x={X}")\n}\n',
        "E1301",
    ),
    "private_enum_variant": (
        "fn main() io {\n"
        "  let e = qlib.api.PrivE.a\n"
        '  println("x=1")\n}\n',
        "E0412",
    ),
    "private_reexport": (
        "fn main() io {\n"
        '  println("x={qlib.reexp.greet()}")\n}\n',
        "E0412",
    ),
    "private_deep": (
        "fn main() io {\n"
        '  println("x={qlib.sub.deep.dsecret()}")\n}\n',
        "E0412",
    ),
    "private_effect": (
        "fn f() qlib.api.PrivEff -> Int { perform qlib.api.PrivEff.pe() }\n"
        "fn main() io {\n"
        '  println("ok")\n}\n',
        "E0401",
    ),
}


def arena_peak(compiler, target):
    p = run([compiler, "check", target, "--timings"])
    for line in reversed(p.stdout.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                return int(json.loads(line)["arena_peak_bytes"])
            except (KeyError, ValueError, json.JSONDecodeError):
                pass
    raise AssertionError(f"no timings output for {target}: {p.stdout} {p.stderr}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = ap.parse_args()
    compiler = Path(args.compiler)
    assert compiler.exists(), f"compiler not found: {compiler}"

    with tempfile.TemporaryDirectory(prefix="qualified_names_") as td:
        work = Path(td)

        # std.* dotted paths without `use`, exercising loader cascades.
        for name, (body, expect) in STD_OK.items():
            f = write_case(work, f"std_{name}", STD_HEAD + body)
            build_run(compiler, work, f, expect)

        # Bare names still need an import (loader creates no binding).
        f = write_case(
            work,
            "std_bare_negative",
            STD_HEAD
            + 'fn main() io {\n  let b = is_dir("/tmp")\n  println("b={b}")\n}\n',
        )
        errs = errors_text(compiler, f)
        assert any("use std.fs (is_dir)" in e["message"] for e in errs), errs

        # Lexical shadowing: locals/params/closure params named `std`.
        for name, (body, expect) in SHADOW_OK.items():
            f = write_case(work, f"shadow_{name}", STD_HEAD + body)
            build_run(compiler, work, f, expect)

        # A shadowed nested field must not load std.tls at all: arena
        # stays near the no-std baseline (loading tls+pqc+net+... is
        # several times larger), and the program builds for wasm32
        # where actually calling std.tls/std.fs is unsupported.
        f = write_case(work, "shadow_no_load", STD_HEAD + SHADOW_OK["nested_std_tls_field"][0])
        peak = arena_peak(compiler, f)
        assert peak < 6_000_000, f"shadowed std.tls.x loaded stdlib (arena {peak} bytes)"
        out = work / "shadow_wasm.bin"
        p = run([compiler, "build", f, "--target", "wasm32", "-o", out, "--human"])
        assert p.returncode == 0, f"shadow program must build for wasm32:\n{p.stdout}\n{p.stderr}"

        # Pattern binds are still shadowed inside their own scope: a
        # match-arm bind and a `for` variable named `std` must not load
        # std.tls for `std.tls.x` chains in the arm/loop body either.
        f = write_case(
            work,
            "shadow_pat_no_load",
            STD_HEAD
            + "enum Maybe {\n  some(Box)\n  none\n}\n"
            + "struct Inner { pub x: Int }\n"
            + "struct Box { pub tls: Inner }\n"
            + "fn main() io {\n"
            + "  let m = Maybe.some(Box(tls: Inner(x: 9)))\n"
            + "  match m {\n"
            + '    .some(std) { println("v={std.tls.x}") }\n'
            + '    .none { println("n") }\n'
            + "  }\n"
            + "  var acc: Int = 0\n"
            + "  for std in [Box(tls: Inner(x: 5))] {\n"
            + "    acc = acc + std.tls.x\n  }\n"
            + '  println("a={acc}")\n}\n',
        )
        peak = arena_peak(compiler, f)
        assert peak < 6_000_000, f"pattern-shadowed std.tls.x loaded stdlib (arena {peak} bytes)"

        # std.caps must not load std.pqc for a shadowed depth-1 field
        # `std.pqc` (bare `std.<seg>` is a local's field, never a module
        # value): arena stays near caps-only, not caps+pqc. Legit
        # depth>=2 chains and NK_PATH types naming std.pqc alongside
        # std.caps still load it (collect cascade).
        f_base = write_case(
            work,
            "caps_only_baseline",
            STD_HEAD
            + "use std.caps (Random)\n"
            + "fn main() io {\n"
            + '  println("v=5")\n}\n',
        )
        caps_only_peak = arena_peak(compiler, f_base)
        f = write_case(
            work,
            "caps_shadow_pqc_no_load",
            STD_HEAD
            + "use std.caps (Random)\n"
            + "struct Box { pub pqc: Int }\n"
            + "fn main() io {\n"
            + "  let std = Box(pqc: 5)\n"
            + '  println("v={std.pqc}")\n}\n',
        )
        peak = arena_peak(compiler, f)
        assert peak < caps_only_peak + 1_000_000, (
            f"shadowed std.pqc loaded std.pqc via caps (arena {peak} vs caps-only {caps_only_peak} bytes)"
        )
        for name, decl in [
            ("expr", "fn sample() io fails IoError -> Bytes { std.pqc.random_bytes(1usize)? }"),
            ("type", "fn identity(x: std.pqc.Sha512) -> std.pqc.Sha512 { x }"),
        ]:
            f = write_case(
                work,
                f"caps_legit_pqc_{name}",
                STD_HEAD + "use std.caps (Random)\n" + decl + "\nfn main() io { println(\"hi\") }\n",
            )
            assert_clean(compiler, f)
            if name == "expr":
                legit_peak = arena_peak(compiler, f)
                assert peak + 2_000_000 < legit_peak, (
                    f"shadowed std.pqc arena ({peak}) too close to legit std.pqc ({legit_peak})"
                )

        # Many `std` params in sibling callables must not suppress a
        # legit qualified chain in main (owner precompute equivalence),
        # and each param still resolves to its local inside its own fn.
        many = [STD_HEAD + "struct Box { pub tls: Int }\n"]
        for i in range(60):
            many.append(f"fn p{i}(std: Box) -> Int {{ std.tls }}\n")
        many.append("fn main() io {\n  var acc = 0\n")
        for i in range(60):
            many.append('  if std.fs.is_dir("/tmp") { acc = acc + 1 }\n')
        many.append('  println("a={acc} v={p0(Box(tls: 3))}")\n}\n')
        f = write_case(work, "many_std_params_legit", "".join(many))
        build_run(compiler, work, f, "a=60 v=3")

        # Same-package absolute path + local root shadowing it.
        pkg = work / "samepkg"
        (pkg / "src").mkdir(parents=True)
        (pkg / "sweat.json").write_text('{"name":"pp","version":"0.1.0","src":"src"}\n')
        (pkg / "src" / "greetlib.swt").write_text(
            "module pp.greetlib\npub fn greet() -> Int { 42 }\npub(pkg) fn pkg_only() -> Int { 11 }\n"
        )
        (pkg / "src" / "main.swt").write_text(
            STD_HEAD
            + "struct Inner { pub greet: Int }\n"
            + "struct Outer { pub greetlib: Inner }\n"
            + "fn main() io {\n"
            + '  println("a={pp.greetlib.greet()} p={pp.greetlib.pkg_only()}")\n'
            + "  let pp = Outer(greetlib: Inner(greet: 99))\n"
            + '  println("s={pp.greetlib.greet}")\n}\n'
        )
        build_run(compiler, work, pkg, "a=42 p=11")

        # Dependency absolute paths: values, consts, enums, assoc
        # methods, types, aliases.
        for name, (body, expect) in PKG_OK.items():
            user = pkg_user(work, f"user_{name}", "module quser.main\n" + STD_HEAD + body)
            build_run(compiler, work, user, expect)

        # Visibility matches the `use` route. (Private items in type
        # position fail closed as E0401 unresolved type: type-path
        # resolution has no inaccessible channel for E0412.)
        for name, (body, code) in PKG_PRIVATE.items():
            user = pkg_user(work, f"priv_{name}", "module quser.main\n" + STD_HEAD + body)
            errs = errors_text(compiler, user)
            assert any(e["code"] == code for e in errs), (name, errs)

        # `with ... as` keeps its existing meaning (no parser change).
        f = write_case(
            work,
            "with_as_valid",
            STD_HEAD
            + "struct Log { events: List[Int] }\n"
            + "struct Lock { id: Int, log: Box[Log] }\n"
            + "impl Enter for Lock {\n"
            + "  fn enter(inout self) -> Int {\n"
            + "    self.log.events.push(self.id)\n    self.id\n  }\n}\n"
            + "fn main() io {\n"
            + "  let log = Box.new(Log(events: List.empty()))\n"
            + '  with Lock(id: 50, log: log) as lk { println("lk={lk}") }\n}\n',
        )
        build_run(compiler, work, f, "lk=50")

    # A nonexistent variant of a visible enum is a generic error
    # (E0601, as on the `use` route), not a privacy failure (E0412):
    # the intermediate-inaccessible channel is only for items that
    # exist but are not visible here.
    user = pkg_user(
        work,
        "user_bogus_variant",
        "module quser.main\n"
        + STD_HEAD
        + "fn main() io {\n"
        + '  let m = qlib.api.Mode.bogus\n  println("x")\n}\n',
    )
    errs = errors_text(compiler, user)
    assert any(e["code"] == "E0601" for e in errs), errs
    assert not any(e["code"] == "E0412" for e in errs), errs

    print("test_qualified_names: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
