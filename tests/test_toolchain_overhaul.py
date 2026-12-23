#!/usr/bin/env python3
"""Comprehensive regression suite covering the Sweat toolchain overhaul (Phases 1-9)."""

import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SWEAT = ROOT / "build" / "sweat-stage2"
PASSED = 0
FAILED = 0


def check(cond, label, detail=""):
    global PASSED, FAILED
    if cond:
        PASSED += 1
        print(f"  [PASS] {label}")
    else:
        FAILED += 1
        print(f"  [FAIL] {label}" + (f" :: {detail}" if detail else ""))


def run_cmd(cmd, cwd=None, stdin_data=None, timeout=60, env=None):
    return subprocess.run(
        [str(c) for c in cmd],
        cwd=cwd,
        input=stdin_data,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
    )


def test_phase1_cli_fix_explain_sarif(sweat, td):
    print("\n=== Phase 1: CLI, init, run --, explain, fix, SARIF ===")
    ws = td / "init_ws"
    r = run_cmd([sweat, "init", ws, "--workspace"])
    check(r.returncode == 0 and (ws / "sweat.json").is_file(), "sweat init --workspace scaffolds workspace", r.stderr)
    app = td / "run_args_app"
    r = run_cmd([sweat, "init", app, "--name", "echo_args", "--no-lints"])
    check(r.returncode == 0, "sweat init --name --no-lints succeeds", r.stderr)
    (app / "src/main.swt").write_text(
        "module echo_args.main\n"
        "use std.env (args)\n"
        "use std.io (println)\n"
        "fn main() io {\n"
        "  let av = args()\n"
        "  println(av.join(\"|\"))\n"
        "}\n"
    )
    rr = run_cmd([sweat, "run", app, "--", "--hello", "world"])
    check(rr.returncode == 0 and "--hello|world" in rr.stdout, "sweat run -- forwards flags to program", rr.stdout + rr.stderr)

    rexp = run_cmd([sweat, "explain", "--list", "--json"])
    exps = json.loads(rexp.stdout) if rexp.returncode == 0 else []
    codes = {e["code"] for e in exps} if isinstance(exps, list) else set()
    check(rexp.returncode == 0 and {"E0003", "E0804", "L2213", "L2217"}.issubset(codes),
          "sweat explain --list --json lists E0003..L2217", rexp.stderr)

    # Missing, empty and duplicate values have distinct errors.
    for cmd, flags, message in (
        ("check", ["--color"], "requires auto"),
        ("check", ["--color="], "invalid `--color` value"),
        ("test", ["--max-allocs"], "requires a count"),
        ("test", ["--max-allocs=1", "--max-allocs"], "duplicate --max-allocs"),
    ):
        result = run_cmd([sweat, cmd, *flags], cwd=td)
        check(result.returncode == 2 and message in result.stderr, f"{cmd} {flags} diagnoses {message}", result.stderr)

    huge = str(1 << 64)
    for cmd, flag in (("fmt", "--width"), ("bench", "--warmup"), ("bench", "--samples")):
        for flags in ([flag, huge], [f"{flag}={huge}"]):
            result = run_cmd([sweat, cmd, *flags], cwd=td)
            check(result.returncode == 2 and f"`{flag}` must be" in result.stderr,
                  f"{cmd} rejects oversized {flags} without a panic", result.stderr)

    forward = td / "forward.swt"
    forward.write_text(
        'module forward\nfn main() io { print(String.from_int(value!(9))) }\n'
        '@cfg(feature = "fast")\nmacro value(x) { $x + 8 }\n'
        '@cfg(not(feature = "fast"))\nmacro value(x) { $x + 2 }\n'
    )
    for flags, expected in ((["--features", "fast"], "17"), (["--features=slow"], "11")):
        result = run_cmd([sweat, "run", forward, *flags], cwd=td)
        check(result.returncode == 0 and result.stdout.strip() == expected,
              f"{flags} selects the enabled forward macro", result.stderr)

    bad = td / "sarif_bad.swt"
    bad.write_text("module sarif_bad\nfn bad() -> Int { true }\n")
    rs = run_cmd([sweat, "check", bad, "--sarif"])
    sarif_raw = rs.stderr if rs.stderr.strip().startswith("{") else rs.stdout
    sarif = json.loads(sarif_raw) if sarif_raw.strip().startswith("{") else {}
    check(rs.returncode != 0 and sarif.get("version") == "2.1.0" and len(sarif.get("runs", [{}])[0].get("results", [])) >= 1,
          "sweat check --sarif emits valid SARIF 2.1.0", sarif_raw[:200])

    fix_f = td / "fix_e0804.swt"
    fix_f.write_text(
        "module fix_e0804\n"
        "effect Log { fn emit(msg: String) -> Unit }\n"
        "fn helper() async io Log -> Int { 1 }\n"
        "fn f() io async Log -> Int {\n"
        "  helper()\n"
        "}\n"
    )
    rf = run_cmd([sweat, "fix", fix_f, "--dry-run"])
    check(rf.returncode == 0 and "async io Log" in rf.stdout and "unsafe" not in rf.stdout,
          "sweat fix E0804 preserves user effects without adding unsafe", rf.stdout + rf.stderr)


def test_source_repairs(sweat, td):
    print("\n=== Source-preserving diagnostics and automatic repairs ===")

    def diagnostics(path, command="lint"):
        r = run_cmd([sweat, command, path, "--json"])
        return [json.loads(line) for line in (r.stdout + r.stderr).splitlines() if line.startswith("{")]

    def fix(path, *flags, status=0):
        r = run_cmd([sweat, "fix", path, "--json", *flags])
        check(r.returncode == status, f"fix {path.name} {' '.join(flags)} exits {status}", r.stdout + r.stderr)
        return json.loads(r.stdout)

    src = td / "boolean.swt"
    expressions = []
    for literal in ("true", "false"):
        for op in ("==", "!="):
            result = "flag" if (op == "==") == (literal == "true") else "!flag"
            for expr in (f"flag {op} {literal}", f"{literal} {op} flag"):
                expressions.append((expr, result))
    # Run each case for both input values. Only the left side is a lint.
    cases = "".join(f"  assert ({expr}) == ({expect})\n" for expr, expect in expressions)
    original = """module boolean
macro eq(x) { $x == true }
fn tick(inout n: Int) -> Bool { n += 1; n > 0 }
fn probe(flag: Bool) {
""" + cases + """  var count
  var copy = flag
  let _ = "π🍌"
  assert (tick(inout count) != false) && count == 1
  assert (false == (flag && !copy))
  assert !((flag == true) == false) == flag
  assert "🍌".is_empty() == false
  assert (flag /*keep*/ != false) == copy
  assert (false == /*keep*/ flag) != copy
  assert (flag == (true /*keep*/)) == copy
  assert eq!(flag) == copy
  assert flag in [true, false]
}
fn main() { probe(true); probe(false) }
"""
    src.write_text(original)
    before = run_cmd([sweat, "run", src, "--no-cache"])
    plain = fix(src)
    check(before.returncode == 0 and plain["applied"] == [] and src.read_text() == original,
          "style repairs are opt-in", before.stderr)
    records = diagnostics(src)
    edits = [e for d in records if d["code"] == "L2216" for f in d["fixes"] for e in f["edits"]]
    binary = original.encode()
    changes = [(binary[e["start"]["byte"]:e["end"]["byte"]].decode(), e["new_text"]) for e in edits]
    check(all(item in changes for item in expressions) and ('"🍌".is_empty() == false', '!"🍌".is_empty()') in changes,
          "L2216 truth table, reversed operands, and UTF-8 byte spans", repr(changes))
    check(all("keep" not in expr and "eq!" not in expr for expr, _ in changes)
          and not any(d["primary"]["start"]["line"] == original.splitlines().index("  assert flag in [true, false]") + 1
                      for d in records), "L2216 skips comments, macro origins and synthetic containment", repr(changes))
    plan = fix(src, "--lint", "--plan")
    preview = fix(src, "--lint", "--dry-run")
    check(src.read_text() == original and plan["dry_run"] and preview["applied"] == plan["applied"]
          and {e["code"] for e in plan["plan"]} == {"L2214", "L2216"},
          "lint plan and dry run agree without edits", repr(plan))
    applied = fix(src, "--lint", "--apply")
    text = src.read_text()
    check(applied["applied"] == preview["applied"] and applied["remaining_errors"] == 0
          and "let copy = flag" in text and "(tick(inout count)) && count == 1" in text
          and text.count("/*keep*/") == 3 and "eq!(flag)" in text and "flag in [true, false]" in text,
          "lint repairs preserve grouping, comments and spelling", text)
    after = run_cmd([sweat, "run", src, "--no-cache"])
    check(after.returncode == 0 and not fix(src, "--lint")["applied"] and text == src.read_text(),
          "nested comparisons converge and evaluate effects once", after.stderr)

    src.write_text("""module boolean
fn main() {
  var x
  var table[4]
  var bytes[3]: U8
  var a, b[3], c
  var direct = [0; 4]
  assert x == a && table[0] == b[0] && c == direct[0] && bytes[0] == 0u8
}
""")
    decls = [d for d in diagnostics(src) if d["code"] == "L2214"]
    check(len(decls) == 7 and [d["primary"]["start"]["line"] for d in decls if d["fixes"]] == [7],
          "L2214 offers a keyword edit only for an explicit initializer", repr(decls))
    check(fix(src, "--lint")["fixes_applied"] == 1 and "let direct = [0; 4]" in src.read_text()
          and run_cmd([sweat, "run", src]).returncode == 0, "zero and grouped declarations retain valid syntax")

    src.write_text("""enum Choice { a, b(Int, Int), /*keep*/ c,
  d(x: Int, y: Int), // keep
}
fn main() {}
""")
    fixed = fix(src)
    check(fixed["fixes_applied"] == 4 and "a\n b(Int, Int)\n /*keep*/ c\n" in src.read_text()
          and "d(x: Int, y: Int) // keep" in src.read_text() and not diagnostics(src, "check"),
          "enum separators repair in one pass without changing payloads or comments", src.read_text())
    src.write_text("""fn number(n: I32) {}
fn strings(s: List[String]) {}
fn main() {
  let n = 12
  number(n)
  let xs: List[Int] = List.empty()
  strings(xs)
}
""")
    messages = [d["message"] for d in diagnostics(src, "check") if d["code"] == "E0601"]
    check(any("expected `I32`, got `Int`" in m for m in messages) and
          any("expected `List[String]`, got `List[Int]`" in m for m in messages),
          "type mismatches include both concrete types", repr(messages))
    for template, file, decl in (("lib", "lib", "a_b"), ("cli", "main", "a_b.main")):
        path = td / f"fresh_{template}"
        r = run_cmd([sweat, "init", path, "--name", "a-b", "--template", template])
        entry = path / f"src/{file}.swt"
        check(r.returncode == 0 and f"src/{file}.swt: module {decl}" in r.stdout
              and entry.read_text().splitlines()[0] == f"module {decl}",
              f"init describes the {template} source and normalized module", r.stdout + r.stderr)
        entry.write_text("module wrong /*keep*/ . name\nfn main() {}\n")
        mismatch = [d for d in diagnostics(path, "check") if d["code"] == "E0410"]
        check(len(mismatch) == 1 and f"expected `module {decl}`" in mismatch[0]["message"]
              and not mismatch[0]["fixes"], "module mismatch preserves embedded comments", repr(mismatch))
    ws = td / "repair_ws"
    init = run_cmd([sweat, "init", ws, "--workspace", "--name", "demo"])
    member = ws / "crates/demo/src/main.swt"
    check("crates/demo/src/main.swt: module demo.main" in init.stdout, "workspace init reports entry point", init.stdout)
    member.write_text("module wrong\nfn main() { var x = false; assert x == false }\n")
    result = fix(ws, "--workspace", "--lint")
    check([e["code"] for e in result["applied"]] == ["E0410", "L2214", "L2216"] and
          member.read_text() == "module demo.main\nfn main() { let x = false; assert !x }\n",
          "workspace path repair enables subsequent style fixes", repr(result))
    member.write_text("module demo.main\nfn main() {}\n")
    for invalid in ("if", "two-words", "2bad"):
        bad = member.with_name(invalid + ".swt")
        bad.write_text("module nope\n")
        errors = [d for d in diagnostics(ws, "check") if d["code"] == "E0410"]
        check(errors and not any(d["fixes"] for d in errors),
              f"decline non-source module path {invalid!r}", repr(errors))
        bad.unlink()


def test_phase2_subcommands_lints_pkg(sweat, td):
    print("\n=== Phase 2: lint, expand, asm, bloat, completions, doctor, clean, pkg lifecycle ===")
    lint_f = td / "lint_demo.swt"
    lint_f.write_text(
        "module lint_demo\n"
        "use std.math (abs)\n"
        "fn demo(flag: Bool) -> Int {\n"
        "  var x = 10\n"
        "  let b = flag == true\n"
        "  if b { return x }\n"
        "  return 1\n"
        "  let dead = 2\n"
        "  dead\n"
        "}\n"
        "fn main() { let _ = demo(true) }\n"
    )
    rl = run_cmd([sweat, "lint", lint_f, "--json"])
    l_out = rl.stdout + rl.stderr
    check("L2213" in l_out and "L2214" in l_out and "L2215" in l_out and "L2216" in l_out,
          "sweat lint detects L2213 (unused import), L2214 (unused var), L2215 (unreachable), L2216 (redundant bool)",
          l_out[:400])

    derived = td / "derived_bindings.swt"
    derived.write_text("""@derive(Hash, Debug, Json)
struct Empty {}
@derive(Hash)
enum Choice {
  first
  payload(Int)
  last
}
fn main() {
  var item = Choice.last
  let seed = 14695981039346656037u64
  let prime = 1099511628211u64
  assert item.hash() == std.rt.wrapping_mul(seed ^ 2u64, prime)
  assert Choice.first.hash() == std.rt.wrapping_mul(seed, prime)
  let tag = std.rt.wrapping_mul(seed ^ 1u64, prime)
  assert Choice.payload(7).hash() == std.rt.wrapping_mul(tag ^ std.rt.hash_val(7), prime)
  let e = Empty()
  assert e.hash() == seed
  assert e.debug() == "Empty()" && e.to_json() == "{}"
}
""")
    lint = run_cmd([sweat, "lint", derived, "--json"])
    records = [json.loads(line) for line in (lint.stdout + lint.stderr).splitlines() if line.startswith("{")]
    unused = [d for d in records if d["code"] == "L2214"]
    check(lint.returncode == 0 and len(unused) == 1 and unused[0]["primary"]["start"]["line"] == 10
          and any(e["new_text"] == "let" for fix in unused[0]["fixes"] for e in fix["edits"]),
          "L2214 reports only the handwritten var and offers a let fix", repr(records))
    ran = run_cmd([sweat, "run", derived, "--no-cache"])
    check(ran.returncode == 0, "Derived empty values and enum tags preserve their results", ran.stderr)

    for sh in ("bash", "zsh", "fish"):
        rc = run_cmd([sweat, "completions", sh])
        check(rc.returncode == 0 and "sweat" in rc.stdout and len(rc.stdout) > 100,
              f"sweat completions {sh} generates script", rc.stderr)
        asm_case = "from asm'" if sh == "fish" else "asm)"
        check(any(asm_case in line and "strip" in line and "opt-notes" in line
                  for line in rc.stdout.splitlines()), f"sweat completions {sh} lists asm --strip")
        fix_case = "from fix'" if sh == "fish" else "fix)"
        check(any(fix_case in line and "lint" in line and "plan" in line and "include-medium" in line
                  for line in rc.stdout.splitlines()), f"sweat completions {sh} lists fix --lint")

        if sh == "bash" and shutil.which("bash"):
            probe = run_cmd(["bash", "--noprofile", "--norc"], stdin_data=rc.stdout + """
COMP_WORDS=(sweat asm --str)
COMP_CWORD=2
_sweat_completions
echo "${COMPREPLY[@]}"
""")
            check(probe.returncode == 0 and probe.stdout.strip() == "--strip",
                  "Bash completes sweat asm --str", probe.stderr)

    rd = run_cmd([sweat, "doctor", "--json"])
    doc_j = json.loads(rd.stdout) if rd.returncode == 0 else {}
    check(rd.returncode == 0 and "tools" in doc_j and "host" in doc_j, "sweat doctor --json reports host checks", rd.stderr)

    project = td / "cache_depths"
    directory = project / ".sweat" / "cache"
    for depth in range(14):
        directory.mkdir(parents=True)
        (directory / "entry").write_bytes(b"x" * (depth + 1))
        directory = directory / "sub"
    stats = run_cmd([sweat, "doctor", "--json"], cwd=project)
    cached = json.loads(stats.stdout)["project"]
    check(stats.returncode == 0 and (cached["cache_files"], cached["cache_bytes"]) == (13, 91)
          and len(list(project.rglob("entry"))) == 14,
          "doctor counts cache entries through depth 12 without removing files", stats.stderr)

    exp_f = td / "exp_demo.swt"
    exp_f.write_text("@derive(Eq, Debug)\nstruct Pt { x: Int, y: Int }\nfn main() { let p = Pt(x: 1, y: 2); let _ = p.x }\n")
    re_ = run_cmd([sweat, "expand", exp_f])
    check(re_.returncode == 0 and "@expanded derives for Pt" in re_.stdout and "Debug(debug)" in re_.stdout,
          "sweat expand dumps @derive expansions", re_.stdout[:200] + re_.stderr)

    ra = run_cmd([sweat, "asm", exp_f, "--fn", "main"])
    check(ra.returncode == 0 and len(ra.stdout) > 20, "sweat asm disassembles function", ra.stderr)

    rb = run_cmd([sweat, "bloat", exp_f, "--json"])
    bloat_j = json.loads(rb.stdout) if rb.returncode == 0 else {}
    check(rb.returncode == 0 and bloat_j.get("file_bytes", 0) > 0 and bloat_j.get("text_bytes", 0) > 0,
          "sweat bloat --json reports size breakdown", rb.stderr)

    # Package lifecycle: add, tree, remove, clean
    dep = td / "pkg_dep"
    (dep / "src").mkdir(parents=True)
    (dep / "sweat.json").write_text('{"name":"pkg_dep","version":"0.1.0"}\n')
    (dep / "src/lib.swt").write_text("module pkg_dep\npub fn answer() -> Int { 42 }\n")
    app = td / "pkg_app"
    (app / "src").mkdir(parents=True)
    (app / "sweat.json").write_text('{"name":"pkg_app","version":"0.1.0"}\n')
    (app / "src/main.swt").write_text("module pkg_app\nfn main() -> Int { 0 }\n")
    check(run_cmd([sweat, "add", "pkg_dep", "--path", dep], cwd=app).returncode == 0, "sweat add --path succeeds")
    rt = run_cmd([sweat, "tree", app])
    check(rt.returncode == 0 and "pkg_dep" in rt.stdout, "sweat tree shows dependencies", rt.stdout + rt.stderr)
    check(run_cmd([sweat, "remove", "pkg_dep"], cwd=app).returncode == 0, "sweat remove deletes dependency")
    check("pkg_dep" not in (app / "sweat.json").read_text(), "sweat remove updates sweat.json")
    check(run_cmd([sweat, "clean", app, "--dry-run"]).returncode == 0, "sweat clean --dry-run succeeds")


def test_phase5_fmt_doc_doctest_bench(sweat, td):
    print("\n=== Phase 5: fmt --stdin/--diff, doc HTML search, doctests, bench baseline ===")
    rf = run_cmd([sweat, "fmt", "--stdin"], stdin_data="module m\nfn main()->Int{let x=1+2\nx}\n")
    check(rf.returncode == 0 and "fn main() -> Int" in rf.stdout and "1 + 2" in rf.stdout,
          "sweat fmt --stdin formats intra-line spacing", rf.stdout + rf.stderr)

    doc_src = td / "doc_pkg"
    (doc_src / "src").mkdir(parents=True)
    (doc_src / "sweat.json").write_text('{"name":"doc_pkg","version":"0.1.0"}\n')
    (doc_src / "src/lib.swt").write_text(
        "/// Library module docs.\n"
        "module doc_pkg\n\n"
        "/// Add two integers.\n"
        "/// ```sweat\n"
        "/// assert 2 + 3 == 5\n"
        "/// ```\n"
        "pub fn add(a: Int, b: Int) -> Int { a + b }\n"
        "fn secret() -> Int { 0 }\n"
    )
    out_doc = td / "doc_html"
    rdoc = run_cmd([sweat, "doc", doc_src, "--format", "html", "--out", out_doc])
    idx_html = (out_doc / "index.html").read_text() if (out_doc / "index.html").is_file() else ""
    check(rdoc.returncode == 0 and "doc-search" in idx_html and "secret" not in idx_html,
          "sweat doc HTML generates search index & hides private items by default", rdoc.stderr)

    rdt = run_cmd([sweat, "test", doc_src, "--doc"])
    check(rdt.returncode == 0, "sweat test --doc compiles and executes doc examples", rdt.stdout + rdt.stderr)

    bench_f = td / "bench_demo.swt"
    bench_f.write_text("module bench_demo\nfn bench_add() -> Int { var s = 0; for i in 0..100 { s += i }; s }\n")
    bfile = td / "bench_base.json"
    rb1 = run_cmd([sweat, "bench", bench_f, "--save-baseline", bfile, "--json"])
    rb2 = run_cmd([sweat, "bench", bench_f, "--baseline", bfile, "--json"])
    check(rb1.returncode == 0 and bfile.is_file() and rb2.returncode == 0,
          "sweat bench --save-baseline and --baseline diff succeed", rb1.stderr + rb2.stderr)


def test_phase6_7_test_runner_cov_profile(sweat, td):
    print("\n=== Phase 6-7: Test runner flags, JUnit/TAP, @ignore/@should_panic, coverage JSON/HTML ===")
    tdir = td / "runner_pkg"
    (tdir / "src").mkdir(parents=True)
    (tdir / "sweat.json").write_text('{"name":"runner_pkg","version":"0.1.0"}\n')
    (tdir / "src/lib.swt").write_text(
        "module runner_pkg\n"
        "pub fn double(x: Int) -> Int { x * 2 }\n"
        "test \"alpha\" { assert double(3) == 6 }\n"
        "test \"beta\" { assert double(4) == 8 }\n"
        "@ignore\n"
        "test \"skipped_one\" { assert false }\n"
        "@should_panic\n"
        "test \"panics_ok\" { panic(\"boom\") }\n"
    )
    rl = run_cmd([sweat, "test", tdir, "--list"])
    check(rl.returncode == 0 and "alpha" in rl.stdout and "beta" in rl.stdout, "sweat test --list lists tests", rl.stdout)
    # SplitMix64 wraps during the shuffle, immediately for the largest seed.
    for seed, order in [(1, ["skipped_one", "alpha", "panics_ok", "beta"]),
                        (2**64 - 1, ["skipped_one", "beta", "panics_ok", "alpha"])]:
        shuffled = run_cmd([sweat, "test", tdir, "--shuffle-seed", str(seed), "--list"])
        check(shuffled.returncode == 0 and shuffled.stdout.splitlines() == order,
              f"sweat test shuffles deterministically with seed {seed}", shuffled.stdout + shuffled.stderr)
    rj = run_cmd([sweat, "test", tdir, "-j", "2", "--format", "junit"])
    check(rj.returncode == 0 and "<testsuite" in rj.stdout and "<skipped" in rj.stdout,
          "sweat test -j 2 --format junit handles parallel run, @ignore, and @should_panic", rj.stdout + rj.stderr)
    rtap = run_cmd([sweat, "test", tdir, "--format", "tap"])
    check(rtap.returncode == 0 and "TAP version 13" in rtap.stdout, "sweat test --format tap emits TAP 13", rtap.stdout)
    cov_h = td / "cov.html"
    rcov = run_cmd([sweat, "test", tdir, "--coverage", "--coverage-html", cov_h, "--coverage-min", "10", "--json"])
    check(rcov.returncode == 0 and cov_h.is_file() and "<html" in cov_h.read_text().lower() and '"coverage"' in rcov.stdout,
          "sweat test --coverage --coverage-html --coverage-min --json works", rcov.stdout + rcov.stderr)


def test_phase8_bindgen_wlscan_cas_tools(sweat, td):
    print("\n=== Phase 8: bindgen, wl-scan, cas_vcs, standalone tools, sapi, sprof ===")
    inc = td / "inc"
    inc.mkdir()
    (inc / "defs.h").write_text("#define MAGIC_STR \"hello {x}\"\n#define SCALE 2.5f\n")
    hdr = td / "api.h"
    hdr.write_text(
        "#include \"defs.h\"\n"
        "#ifdef ENABLE_PACK\n"
        "#pragma pack(push, 1)\n"
        "struct Packed { unsigned char a; int b; unsigned f1 : 3; int f2 : 5; };\n"
        "#pragma pack(pop)\n"
        "#endif\n"
        "union Val { int i; double d; };\n"
        "int grid(int m[2][3]);\n"
    )
    bg_out = td / "api.swt"
    rbg = run_cmd([sweat, "bindgen", hdr, "-I", inc, "-DENABLE_PACK=1", "-o", bg_out])
    bg_txt = bg_out.read_text() if bg_out.is_file() else ""
    check(rbg.returncode == 0 and "MAGIC_STR" in bg_txt and "@repr(C, packed)" in bg_txt
          and "get_f1" in bg_txt and "as_d" in bg_txt,
          "sweat bindgen handles -I, -D, #pragma pack, bitfields, string/float defines, union accessors",
          rbg.stderr)
    check(run_cmd([sweat, "check", bg_out]).returncode == 0, "sweat bindgen output type-checks cleanly")

    xml = td / "proto.xml"
    xml.write_text(
        '<?xml version="1.0"?>\n'
        '<protocol name="mini">\n'
        '  <interface name="mini_obj" version="2">\n'
        '    <description summary="Mini object">Details here.</description>\n'
        '    <enum name="flags" bitfield="true">\n'
        '      <entry name="read" value="1"/>\n'
        '    </enum>\n'
        '    <request name="set_opt" since="2">\n'
        '      <arg name="label" type="string" allow-null="true"/>\n'
        '    </request>\n'
        '    <request name="destroy" type="destructor"/>\n'
        '    <event name="changed" since="2">\n'
        '      <arg name="code" type="int"/>\n'
        '    </event>\n'
        '  </interface>\n'
        '</protocol>\n'
    )
    wl_out = td / "mini_wl.swt"
    rwl = run_cmd([sweat, "wl-scan", xml, "--both", "-o", wl_out])
    wl_txt = wl_out.read_text() if wl_out.is_file() else ""
    check(rwl.returncode == 0 and "Option[String]" in wl_txt and "decode_req_" in wl_txt
          and "IS_DESTRUCTOR" in wl_txt and "/// Mini object" in wl_txt,
          "sweat wl-scan --both generates allow-null, server decoders, destructor, docs", rwl.stderr)
    check(run_cmd([sweat, "check", wl_out]).returncode == 0, "sweat wl-scan --both output type-checks cleanly")

    # CAS log & merge --write-conflicts
    db = td / "repo.cas"
    src_a = td / "cas_a"
    (src_a / "src").mkdir(parents=True)
    (src_a / "sweat.json").write_text('{"name":"cas_a","version":"0.1.0"}\n')
    (src_a / "src/main.swt").write_text("module main\nfn val() -> Int { 1 }\nfn main() { let _ = val() }\n")
    check(run_cmd([sweat, "cas", "init", "--db", db]).returncode == 0, "sweat cas init succeeds")
    check(run_cmd([sweat, "cas", "ingest", src_a, "--db", db, "--branch", "main"]).returncode == 0, "sweat cas ingest base succeeds")
    check(run_cmd([sweat, "wt", "create", "feat", "--from", "main", "--db", db]).returncode == 0, "sweat wt create succeeds")
    (src_a / "src/main.swt").write_text("module main\nfn val() -> Int { 2 }\nfn main() { let _ = val() }\n")
    check(run_cmd([sweat, "cas", "ingest", src_a, "--db", db, "--branch", "main"]).returncode == 0, "sweat cas ingest ours succeeds")
    (src_a / "src/main.swt").write_text("module main\nfn val() -> Int { 3 }\nfn main() { let _ = val() }\n")
    check(run_cmd([sweat, "cas", "ingest", src_a, "--db", db, "--branch", "feat"]).returncode == 0, "sweat cas ingest theirs succeeds")
    rlog = run_cmd([sweat, "cas", "log", "main", "--db", db, "--json"])
    log_j = json.loads(rlog.stdout) if rlog.returncode == 0 else {}
    check(rlog.returncode == 0 and len(log_j.get("snapshots", log_j.get("commits", []))) >= 2,
          "sweat cas log walks commit history", rlog.stdout + rlog.stderr)
    conf_dir = td / "conflicts"
    rmrg = run_cmd([sweat, "merge", "feat", "--into", "main", "--db", db, "--write-conflicts", "--out", conf_dir])
    merged_src = (conf_dir / "src/main.swt").read_text() if (conf_dir / "src/main.swt").is_file() else ""
    check(rmrg.returncode == 1 and "<<<<<<< ours" in merged_src and ">>>>>>> theirs" in merged_src,
          "sweat merge --write-conflicts emits 3-way conflict markers", rmrg.stdout + rmrg.stderr)


def test_phase9_editors_debuggers(sweat, td):
    print("\n=== Phase 9: VS Code, GDB, LLDB, Tree-sitter ===")
    ext_js = (ROOT / "editors/vscode/out/extension.js").read_text()
    check("'sweat'" in ext_js and "onDidChangeConfiguration" in ext_js and "disposeWatchers" in ext_js,
          "VS Code extension.js binds sweat.trace.server, live config sync, and watcher disposal")
    for rel in ["editors/vscode/schemas/sweat.schema.json", "editors/vscode/snippets/sweat.json",
                "editors/tree-sitter-sweat/package.json"]:
        check(bool(json.loads((ROOT / rel).read_text())), f"{rel} parses as valid JSON")

    spec = importlib.util.spec_from_file_location("sweat_lldb", ROOT / "editors/lldb/sweat_lldb.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    check(hasattr(mod, "SweatEnumSynthProvider") and hasattr(mod, "SweatResultSynthProvider"),
          "editors/lldb/sweat_lldb.py imports cleanly with enum & Result providers")

    if shutil.which("gdb"):
        src = td / "gdb_p9.swt"
        exe = td / "gdb_p9"
        src.write_text(
            "module gdb_p9\n"
            "use std.collections (Deque, BinaryHeap)\n"
            "enum Item { Nil\n Pair(a: Int, b: Int) }\n"
            "fn ok_fn(x: Int) fails String -> Int { if x < 0 { fail \"bad\" }\n x + 1 }\n"
            "fn probe(b: Bytes, r: Result[Int, String], it: Item) -> Int {\n"
            "  let n = b.len()\n"
            "  let _ = r.is_ok()\n"
            "  let add = if n > 0usize { 1 } else { 0 }\n"
            "  match it { .Nil { 0 } .Pair(a: a, b: _) { a + add } }\n"
            "}\n"
            "fn main() {\n"
            "  var b = Bytes.empty()\n"
            "  (inout b).push(0x41u8)\n"
            "  let _ = probe(b, ok_fn(9), Item.Pair(a: 11, b: 22))\n"
            "}\n"
        )
        rb = run_cmd([sweat, "build", src, "-g", "-o", exe, "--human"])
        check(rb.returncode == 0, "GDB regression fixture compiles cleanly", rb.stderr)
        rg = run_cmd([
            "gdb", "-batch",
            "-ex", f"source {ROOT / 'editors/gdb/sweat_printers.py'}",
            "-ex", f"break {src}:7",
            "-ex", "run",
            "-ex", "print b",
            "-ex", "print r",
            "-ex", "print it",
            exe,
        ])
        check(rg.returncode == 0 and "[41 | A]" in rg.stdout and "Result.ok = {ok = 10}" in rg.stdout
              and "Item.Pair = {a = 11, b = 22}" in rg.stdout,
              "GDB pretty-prints Bytes hex+ASCII, Result, and tagged enum fields with exact DWARF offsets",
              rg.stdout + rg.stderr)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", type=Path, default=DEFAULT_SWEAT)
    sweat = ap.parse_args().compiler.resolve()
    with tempfile.TemporaryDirectory(prefix="sweat_overhaul_") as raw:
        td = Path(raw)
        test_phase1_cli_fix_explain_sarif(sweat, td)
        test_source_repairs(sweat, td)
        test_phase2_subcommands_lints_pkg(sweat, td)
        test_phase5_fmt_doc_doctest_bench(sweat, td)
        test_phase6_7_test_runner_cov_profile(sweat, td)
        test_phase8_bindgen_wlscan_cas_tools(sweat, td)
        test_phase9_editors_debuggers(sweat, td)
    print(f"\nTOTAL: {PASSED} passed, {FAILED} failed")
    sys.exit(0 if FAILED == 0 else 1)


if __name__ == "__main__":
    main()
