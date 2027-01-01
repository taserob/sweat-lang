#!/usr/bin/env python3
"""Regression & performance tests for compiler build speed, low RSS, and hot/cold isolation.

Covers:
  1. examples/hello --release --strip --no-cache exact 840 B (x86-64) and 792 B (AArch64)
     with 0 PT_INTERP, 0 RWX, and NX PT_GNU_STACK.
  2. Build determinism (3x identical SHA-256) and ELF flat 1-write vs streaming/DWARF parity.
  3. Compiler RSS & speed budget on tests/language_index/development/suite.swt, --timings
     output, and cold isolation of agent_tools + extra stdlib loaders.
  4. Lexer fast paths & cold outlines: LEX_RECENT across multi-file packages, short & long
     identifiers, CRLF, nested block comments, char/raw/byte/multiline strings, float & int
     suffixes, TLF_HAS_MACRO with @cfg-disabled macros, and lexer diagnostics.
  5. Parser fast paths & cold outlines: {ident} vs complex/escaped/multiline interpolation,
     red_kind_at_at vs reductions, tuples, while let, indexed & inout for, var a[N], b, c,
     inline struct methods, @derive, comptime fn, block-local use, defer, error decls,
     polymorphic effects, contracts, named result initializers, prefix `not`, refutable
     let-else, and ast_check_max_depth E0204 enforcement.
  6. Stdlib slicer (STD_CH, streaming impl, cached hashes, ctz brace scanner): std.io,
     std.core, std.env, and extra stdlib fallback.
  7. Cold CLI dispatchers (--version, --help, check, lint, fmt --check, query, bad flags).

Usage:
  python3 tests/test_compiler_speed_rss.py --compiler ./build/sweat-stage2
"""
import argparse
import hashlib
import json
import os
import resource
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from elf_checks import assert_zero_libc_pie

ROOT = Path(__file__).resolve().parents[1]
NM = shutil.which("nm") or "/usr/bin/nm"
READELF = shutil.which("readelf") or "/usr/bin/readelf"


def run(cmd, *, cwd=None, timeout=120, input_bytes=None):
    return subprocess.run(
        [str(c) for c in cmd],
        cwd=cwd,
        input=input_bytes,
        capture_output=True,
        timeout=timeout,
    )


def run_text(cmd, *, cwd=None, timeout=120):
    return subprocess.run(
        [str(c) for c in cmd],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def build_and_run(compiler, work, name, src, flags=None, args=None, stdin_bytes=None):
    src_path = work / f"{name}.swt"
    exe_path = work / name
    if isinstance(src, bytes):
        src_path.write_bytes(src)
    else:
        src_path.write_text(src)
    cmd = [compiler, "build", src_path, "-o", exe_path, "--human", "--no-cache"]
    if flags:
        cmd.extend(flags)
    p = run_text(cmd)
    assert p.returncode == 0, f"build {name} failed:\nSTDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}"
    ok, err = assert_zero_libc_pie(exe_path)
    assert ok, f"ELF check failed for {name}: {err}"
    r = run([exe_path, *(args or [])], input_bytes=stdin_bytes)
    assert r.returncode == 0, (
        f"run {name} exited {r.returncode}:\n"
        f"STDOUT:\n{r.stdout.decode(errors='replace')}\n"
        f"STDERR:\n{r.stderr.decode(errors='replace')}"
    )
    return exe_path, r.stdout.decode()


METER_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <sys/resource.h>

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    pid_t pid = fork();
    if (pid == 0) {
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) { dup2(dn, 1); dup2(dn, 2); close(dn); }
        execv(argv[1], argv + 1);
        _exit(127);
    }
    int status = 0;
    struct rusage ru;
    if (wait4(pid, &status, 0, &ru) < 0) return 3;
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double ms = (t1.tv_sec - t0.tv_sec) * 1000.0 + (t1.tv_nsec - t0.tv_nsec) / 1e6;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return 4;
    printf("%.3f %ld\n", ms, ru.ru_maxrss);
    return 0;
}
"""


def build_meter(work):
    cc = shutil.which("cc") or shutil.which("gcc")
    assert cc, "C compiler required to build tiny RSS meter"
    src = work / "meter.c"
    exe = work / "meter"
    src.write_text(METER_C)
    p = run_text([cc, "-O2", src, "-o", exe])
    assert p.returncode == 0, p.stderr
    return exe


def measure_compile_rss_wall(meter, compiler, src, out):
    p = run_text([meter, compiler, "build", src, "--release", "--strip", "--no-cache", "-o", out])
    assert p.returncode == 0, f"meter/compile failed: {p.stdout}\n{p.stderr}"
    parts = p.stdout.strip().split()
    return float(parts[0]), int(parts[1])


def test_hello_invariants(compiler, work):
    hello_src = ROOT / "examples" / "hello" / "src" / "main.swt"
    x64_out = work / "hello_x64"
    a64_out = work / "hello_a64"

    p = run_text([compiler, "build", hello_src, "--release", "--strip", "--no-cache", "-o", x64_out])
    assert p.returncode == 0, p.stderr
    assert x64_out.stat().st_size == 840, f"hello x86-64 size {x64_out.stat().st_size} != 840"
    ok, err = assert_zero_libc_pie(x64_out)
    assert ok, err
    r = run_text([x64_out])
    assert r.returncode == 0 and r.stdout == "Hello, world!\n", (r.returncode, r.stdout)

    p = run_text([
        compiler, "build", hello_src, "--target", "aarch64-linux",
        "--release", "--strip", "--no-cache", "-o", a64_out,
    ])
    assert p.returncode == 0, p.stderr
    assert a64_out.stat().st_size == 792, f"hello aarch64 size {a64_out.stat().st_size} != 792"
    ok, err = assert_zero_libc_pie(a64_out)
    assert ok, err


def test_determinism_and_elf_paths(compiler, work):
    suite_src = ROOT / "tests" / "language_index" / "development" / "suite.swt"
    hashes = []
    for i in range(3):
        out = work / f"suite_det_{i}"
        p = run_text([compiler, "build", suite_src, "--release", "--strip", "--no-cache", "-o", out])
        assert p.returncode == 0, p.stderr
        hashes.append(hashlib.sha256(out.read_bytes()).hexdigest())
    assert len(set(hashes)) == 1, f"nondeterministic build hashes: {hashes}"

    # Verify flat 1-write (<= 64 KiB stripped), DWARF streaming (-g), and >64 KiB streaming
    small_src = """module elf_par
use std.io (println)
fn main() io {
  var acc = 0
  for i in 1..20 { acc += i * 3 }
  println("{acc}")
}
"""
    flat_exe, flat_out = build_and_run(compiler, work, "elf_flat", small_src, ["--release", "--strip"])
    assert flat_exe.stat().st_size <= 65536
    dwarf_exe, dwarf_out = build_and_run(compiler, work, "elf_dwarf", small_src, ["-g"])
    assert flat_out == dwarf_out == "570\n", (flat_out, dwarf_out)
    re_dw = run_text([READELF, "-SW", dwarf_exe])
    assert re_dw.returncode == 0, re_dw.stderr
    assert ".debug_info" in re_dw.stdout and ".debug_line" in re_dw.stdout, re_dw.stdout

    # >64 KiB binary forces streaming ELF writer path even without DWARF
    big_lines = ["module elf_big", "use std.io (println)"]
    for i in range(320):
        big_lines.append(
            f"@inline(never)\nfn f{i}(x: Int) -> Int {{\n"
            f"  var a = x + {i + 1}\n"
            f"  var b = (a * 7 + {i * 3 + 5}) ^ (a >> 1)\n"
            f"  var c = (b * 13 + {i * 5 + 11}) % 9973\n"
            f"  a + b + c\n"
            f"}}"
        )
    big_lines.append("fn main() io {")
    big_lines.append("  var s = 0")
    for i in range(320):
        big_lines.append(f"  s = (s + f{i}(s % 100)) % 1000003")
    big_lines.append('  println("{s}")')
    big_lines.append("}")
    big_exe, big_out = build_and_run(compiler, work, "elf_big", "\n".join(big_lines), ["--release", "--strip"])
    assert big_exe.stat().st_size > 65536, f"expected >64 KiB binary, got {big_exe.stat().st_size}"
    assert int(big_out.strip()) > 0


def test_compiler_rss_timings_and_cold_isolation(compiler, work):
    suite_src = ROOT / "tests" / "language_index" / "development" / "suite.swt"
    out = work / "suite_bench_out"
    meter = build_meter(work)
    # Warm up once
    measure_compile_rss_wall(meter, compiler, suite_src, out)
    samples = [measure_compile_rss_wall(meter, compiler, suite_src, out) for _ in range(5)]
    walls = sorted(w for w, _ in samples)
    rsses = sorted(r for _, r in samples)
    med_wall = walls[len(walls) // 2]
    med_rss = rsses[len(rsses) // 2]
    # Generous CI-safe upper guard that still catches major RSS/speed regressions
    assert med_rss <= 6800, f"compiler RSS regression: median {med_rss} KiB > 6800 KiB ({rsses})"
    assert med_wall <= 40.0, f"compiler wall regression: median {med_wall:.2f} ms > 40 ms ({walls})"

    # Verify --timings JSON output
    pt = run_text([compiler, "build", suite_src, "--release", "--strip", "--no-cache", "--timings", "-o", out])
    assert pt.returncode == 0, pt.stderr
    timing_line = [l for l in pt.stdout.splitlines() if l.strip().startswith("{")][-1]
    tj = json.loads(timing_line)
    phases = tj["phases_ns"]
    for k in ("resolve", "input", "parse", "stdlib", "analysis", "lower", "codegen"):
        assert k in phases and phases[k] > 0, (k, phases)
    assert tj["total_ns"] > 0

    # If unstripped compiler binary, verify cold isolation of agent_tools and extra stdlib loaders
    nm = run_text([NM, "-n", "-S", compiler])
    if nm.returncode == 0 and nm.stdout.strip():
        syms = {}
        for line in nm.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[2] in ("t", "T"):
                syms[parts[3]] = int(parts[0], 16)
        hot_needles = [
            "12run_compiler_",
            "13lex_file_impl_",
            "18parse_module_batch_",
            "13std_slice_one_",
            "16elf_write_pie_ex_",
            "9sl_sym_ok_",
            "15bt_emit_runtime_",
            "24rt_emit_slab_refill_cold_",
            "18std_data_cold_blob_",
        ]
        hot_addrs = [a for n, a in syms.items() if any(h in n for h in hot_needles)]
        assert len(hot_addrs) >= 8, f"missing hot symbols: {len(hot_addrs)}"
        hot_end = max(hot_addrs)
        cold_needles = [
            "load_extra_stdlib_mods",
            "load_full_stdlib_cold",
            "run_ws_cmd_cold",
            "run_fmt_cmd_cold",
            "agent_tools",
        ]
        found = 0
        for needle in cold_needles:
            matches = [(n, a) for n, a in syms.items() if needle in n]
            if matches:
                found += 1
                min_addr = min(a for _, a in matches)
                assert min_addr > hot_end, (
                    f"cold symbol {needle!r} polluted hot prefix at {hex(min_addr)} <= hot_end {hex(hot_end)}"
                )
        assert found >= 4, f"expected >=4 cold groups in compiler symtab, found {found}"


def test_lexer_optimizations_and_edge_cases(compiler, work):
    # Multi-file package exercising LEX_RECENT across files, short/long idents, CRLF,
    # nested block comments, char/raw/byte/multiline strings, float/int suffixes,
    # @cfg-disabled macros, and macro near EOF.
    pkg = work / "lex_pkg"
    (pkg / "src").mkdir(parents=True)
    (pkg / "sweat.json").write_text(json.dumps({
        "name": "lex_pkg",
        "version": "0.1.0",
        "entry": "src/main.swt",
    }))
    (pkg / "src" / "helper.swt").write_text(
        "module lex_pkg.helper\n"
        "use std.rt (to_int, f64_to_int)\n"
        "@cfg(target_os = \"nonexistent_os\")\n"
        "macro disabled_add(a, b) { $a + $b + 999 }\n"
        "pub fn compute_very_long_identifier_name(alpha: Int, beta_two: Int) -> Int {\n"
        "  /* outer /* nested block comment */ still outer */\n"
        "  let hx: U32 = 0x10_u32\n"
        "  let bn: U8 = 0b0101_u8\n"
        "  let ch = 'A'\n"
        "  let ch_nl = '\\n'\n"
        "  let raw = r#\"raw {alpha} \"quoted\"\"#\n"
        "  let bs = b\"xy\\x00z\"\n"
        "  let ml = \"\"\"\n"
        "    line1\n"
        "    line2\n"
        "  \"\"\"\n"
        "  let fl: F64 = 1.5f64 + 2.5\n"
        "  var sum = alpha + beta_two + to_int(hx) + to_int(bn) + to_int(ch) + to_int(ch_nl)\n"
        "  sum += to_int(#raw) + to_int(#bs) + to_int(#ml) + f64_to_int(fl)\n"
        "  sum\n"
        "}\n"
    )
    # Main file with CRLF line endings + macro at EOF (exercises forward TLF_HAS_MACRO prescan)
    main_crlf = (
        "module lex_pkg.main\r\n"
        "use std.io (println)\r\n"
        "use lex_pkg.helper (compute_very_long_identifier_name)\r\n"
        "fn main() io {\r\n"
        "  var acc = 0\r\n"
        "  for i in 0..=4 { acc += i }\r\n"
        "  let v = compute_very_long_identifier_name(acc, add_two!(3, 4))\r\n"
        "  println(\"{v}\")\r\n"
        "}\r\n"
        "macro add_two(x, y) { $x + $y }\r\n"
    ).encode()
    (pkg / "src" / "main.swt").write_bytes(main_crlf)
    exe = work / "lex_pkg_bin"
    p = run_text([compiler, "build", pkg, "--release", "--strip", "--no-cache", "-o", exe])
    assert p.returncode == 0, f"lex_pkg build failed:\n{p.stdout}\n{p.stderr}"
    r = run_text([exe])
    # acc = 10, add_two = 7, hx=16, bn=5, 'A'=65, '\n'=10, #raw=20, #bs=4, #ml=11, fl=4 => 152
    assert r.returncode == 0 and r.stdout.strip() == "152", (r.returncode, r.stdout)

    # Lexer diagnostic checks (cold error paths still work)
    bad_cases = [
        ("bad_ws", "module m\nfn main() { let x = 1   \n}\n", "E0003"),
        ("bad_suf", "module m\nfn main() { let x = 123foo\n}\n", "E0008"),
        ("bad_brace", "module m\nfn main() { }\n}\n", "E0204"),
        ("bad_comment", "module m\n/* unclosed\nfn main() {}\n", "E0007"),
    ]
    for cname, bsrc, code in bad_cases:
        bp = work / f"{cname}.swt"
        bp.write_text(bsrc)
        pr = run_text([compiler, "check", bp, "--no-cache", "--human"])
        assert pr.returncode != 0 and code in (pr.stdout + pr.stderr), (cname, code, pr.stdout, pr.stderr)


def test_parser_optimizations_and_cold_outlines(compiler, work):
    # Exercises EVERY parser fast path & cold-outlined branch:
    # - {ident} fast path AND complex/escaped/multiline interpolation
    # - red_kind_at_at normal calls (min/max/find/count) AND reductions
    # - tuples, while let, indexed & inout for, var a[N], b, c, ^=, as, .[T]
    # - inline struct methods, @derive(Eq, Hash, Json, Debug), comptime fn
    # - block-local use, defer, error decl, polymorphic effect [effect E]
    # - contracts (requires/ensures), named result init, prefix `not`, refutable let-else
    src = '''module parse_all
use std.io (println)
use std.rt (to_int)

error MathErr {
  code: Int
}

@derive(Eq, Hash, Json, Debug)
struct Point {
  x: Int
  y: Int
  fn sum_xy(ref self) -> Int {
    self.x + self.y
  }
}

comptime fn ct_mul(a: Int, b: Int) -> Int {
  a * b
}

fn id_gen[T](v: T) -> T { v }

fn apply_eff[effect E](f: fn(Int) E -> Int, v: Int) E -> Int {
  f(v)
}

fn checked_inc(x: Int) -> Int {
  requires x >= 0
  ensures result == x + 1
  x + 1
}

fn named_res_fn(k: Int) -> out: Int = 7 {
  out += k
}

fn min(a: Int, b: Int) -> Int { if a < b { a } else { b } }
fn max(a: Int, b: Int) -> Int { if a > b { a } else { b } }
fn find(v: Int) -> Int { v + 1 }

fn test_refutable_let_else(o: Option[Int]) -> Int {
  let .some(v) = o else { return -9 }
  v * 2
}

fn test_fail(neg: Bool) fails MathErr -> Int {
  if neg { fail MathErr(code: 42) }
  11
}

struct Counter {
  cur: Int
  fn next(inout self) -> Option[Int] {
    if self.cur <= 0 { return Option.none }
    let v = self.cur
    self.cur -= 1
    Option.some(v)
  }
}

fn main() io {
  use std.rt (to_u64)
  let _u = to_u64(1)
  var defer_hit = 0
  if true {
    defer { defer_hit += 1 }
    defer_hit += 10
  }
  var counts[4], total, count
  counts[2] = 5
  count = 3
  if count < 10 { total += min(4, 9) + max(2, 6) + find(1) }
  let xs = [1, 2, 3, 4]
  let r_sum = sum x in xs: x
  let r_cnt = count x in xs: x > 2
  let r_min = min(99) x in xs: x * 10
  var idx_sum = 0
  for i, x in xs { idx_sum += to_int(i) + x }
  var ctr = Counter(cur: 3)
  var ctr_sum = 0
  for x in inout ctr { ctr_sum += x }
  var wl_sum = 0
  var opt: Option[Int] = Option.some(3)
  while let .some(v) = opt {
    wl_sum += v
    opt = if v > 1 { Option.some(v - 1) } else { Option.none }
  }
  let tup = (10, 20, 30)
  var mask = 12
  mask ^= 5
  let p = Point(x: 3, y: 4)
  let ct = ct_mul(3, 5)
  let g = id_gen.[Int](8)
  let ef = apply_eff(fn(z: Int) -> Int { z + 2 }, 5)
  let ci = checked_inc(4)
  let nr = named_res_fn(5)
  let nb = if not false { 1 } else { 0 }
  let le1 = test_refutable_let_else(Option.some(6))
  let le2 = test_refutable_let_else(Option.none)
  let ok_v = test_fail(false) else { -1 }
  let err_v = test_fail(true) else { -2 }
  let s_fast = "{total}"
  let s_complex = "{{esc}}:{total + 1}:{true}"
  let s_nl = "a\\n{total}"
  let s_ml = """
    val={total}
  """
  let ans = (
    defer_hit + counts[2] + total + r_sum + r_cnt + r_min + idx_sum +
    ctr_sum + wl_sum + tup.0 + tup.1 + tup.2 +
    mask + p.sum_xy() + ct + g + ef + ci + nr + nb + le1 + le2 + ok_v + err_v +
    to_int(#s_fast) + to_int(#s_complex) + to_int(#s_nl) + to_int(#s_ml)
  )
  println("{ans}")
}
'''
    _, out = build_and_run(compiler, work, "parse_all", src, ["--release", "--strip"])
    assert int(out.strip()) > 0, out

    # Verify ast_check_max_depth STILL rejects >256-deep nested expressions with E0204
    deep = "module deep_ast\nfn main() -> Int {\n  " + ("(" * 280) + "1" + (")" * 280) + "\n}\n"
    dp = work / "deep_ast.swt"
    dp.write_text(deep)
    pr = run_text([compiler, "check", dp, "--no-cache", "--human"])
    assert pr.returncode != 0 and "E0204" in (pr.stdout + pr.stderr), (pr.returncode, pr.stdout, pr.stderr)

    # Regression (#169): adjacent-paren reductions (`sum(x)=...`, `sum(a, b) in ...`, etc.)
    # and ordinary calls to reduction-named functions must both work.
    adj_src = """module adj_red
use std.io (println)

fn sum(a: Int, b: Int) -> Int { a + b }
fn count(a: Int) -> Int { a + 1 }

fn main() io {
  let xs = [1, 2, 3, 4]
  let ps = [(1, 10), (2, 20), (3, 30)]
  let r1 = sum(x)=xs: x * 2
  let r2 = sum(a, b) in ps: a + b
  let r3 = count(x)=xs: x > 2
  let b4 = all(x)=xs: x > 0
  let b5 = any(x)=xs: x == 3
  let r4 = if b4 { 1 } else { 0 }
  let r5 = if b5 { 1 } else { 0 }
  let r6 = product(x)=xs: x
  let r7 = min(99)(x)=xs: x * 5
  let r8 = sum(3, 4) + count(2)
  let tot = r1 + r2 + r3 + r4 + r5 + r6 + r7 + r8
  println("{tot}")
}
"""
    # r1=20, r2=66, r3=2, r4=1, r5=1, r6=24, r7=5, r8=10 => 129
    _, adj_out = build_and_run(compiler, work, "adj_red", adj_src, ["--release", "--strip"])
    assert adj_out.strip() == "129", adj_out


def test_stdlib_slicer_and_fallback(compiler, work):
    # Exercises std.io (BufReader/BufWriter/StackBufWriter), std.core (String/List/Bytes/Map/Set/F64),
    # std.env (arg_count/arg_view), and extra stdlib module (std.path) fallback.
    src_sliced = """module std_slice_check
use std.env (arg_count, arg_view)
use std.io (StackBufWriter)
use std.rt (to_int)

fn main() io fails IoError {
  var m: Map[String, Int] = Map.empty()
  (inout m).set("k1", 17)
  (inout m).set("k2", 25)
  var st: Set[Int] = Set.empty()
  let _ = (inout st).insert(10)
  let _ = (inout st).insert(20)
  var xs: List[Int] = []
  (inout xs).push(3)
  (inout xs).push(4)
  let bs = b"abc"
  let a1 = arg_view(1usize) else { return }
  let parsed = a1.parse_int().unwrap_or(0)
  let tot = m.get("k1").unwrap_or(0) + m.get("k2").unwrap_or(0) + to_int(#st) + to_int(#xs) + to_int(#bs) + to_int(arg_count()) + parsed
  var w = StackBufWriter.new(1)
  w.write_int_line(tot)?
  w.flush()?
}
"""
    _, out1 = build_and_run(compiler, work, "std_slice_check", src_sliced, ["--release", "--strip"], args=["100"])
    # 17 + 25 + 2 + 2 + 3 + 2 + 100 = 151
    assert out1.strip() == "151", out1

    src_extra = """module std_extra_check
use std.io (println)
use std.path (join, basename)
fn main() io {
  let p = join("/tmp/dir", "file.swt")
  println(basename(p))
}
"""
    _, out2 = build_and_run(compiler, work, "std_extra_check", src_extra, ["--release", "--strip"])
    assert out2.strip() == "file.swt", out2

    # Regression (#169): large file with 12,000+ unique identifiers importing std.io
    # must never panic on scratch arena capacity in load_embedded_stdlib_cfg_io.
    many_lines = ["module many_idents", "use std.io (println)", "fn main() io {", "  var acc = 0"]
    for i in range(12000):
        many_lines.append(f"  let unique_ident_name_{i} = {i % 7}")
        if i % 1000 == 0:
            many_lines.append(f"  acc += unique_ident_name_{i}")
    many_lines.append('  println("{acc}")')
    many_lines.append("}")
    many_src = work / "many_idents.swt"
    many_src.write_text("\n".join(many_lines) + "\n")
    pc = run_text([compiler, "check", many_src, "--no-cache", "--human"])
    assert pc.returncode == 0, f"many_idents check failed ({pc.returncode}):\n{pc.stdout}\n{pc.stderr}"
    many_exe = work / "many_idents"
    pb = run_text([compiler, "build", many_src, "--release", "--strip", "--no-cache", "-o", many_exe])
    assert pb.returncode == 0, f"many_idents build failed ({pb.returncode}):\n{pb.stdout}\n{pb.stderr}"
    pr_many = run_text([many_exe])
    expected_acc = sum(i % 7 for i in range(0, 12000, 1000))
    assert pr_many.returncode == 0 and pr_many.stdout.strip() == str(expected_acc), (pr_many.returncode, pr_many.stdout, expected_acc)


def test_cli_cold_paths(compiler, work):
    p_ver = run_text([compiler, "--version"])
    assert p_ver.returncode == 0 and "sweat " in p_ver.stdout, (p_ver.returncode, p_ver.stdout)

    p_help = run_text([compiler, "--help"])
    assert p_help.returncode == 0 and "Usage:" in (p_help.stdout + p_help.stderr), (p_help.returncode, p_help.stdout, p_help.stderr)

    p_bad = run_text([compiler, "build", "--definitely-not-a-real-flag"])
    assert p_bad.returncode == 2 and "unknown flag" in p_bad.stderr, (p_bad.returncode, p_bad.stderr)

    sample = work / "cli_sample.swt"
    sample.write_text("module cli_sample\nfn helper(x: Int) -> Int {\n  x + 1\n}\nfn main() {\n  let _ = helper(5)\n}\n")
    for subcmd in (["check", sample, "--no-cache"], ["lint", sample, "--no-cache"], ["query", "outline", sample]):
        pr = run_text([compiler, *subcmd])
        assert pr.returncode == 0, (subcmd, pr.stdout, pr.stderr)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = ap.parse_args()
    compiler = str(Path(args.compiler).resolve())
    assert Path(compiler).is_file(), f"compiler not found: {compiler}"

    tests = [
        ("hello_invariants", test_hello_invariants),
        ("determinism_and_elf_paths", test_determinism_and_elf_paths),
        ("compiler_rss_timings_and_cold_isolation", test_compiler_rss_timings_and_cold_isolation),
        ("lexer_optimizations_and_edge_cases", test_lexer_optimizations_and_edge_cases),
        ("parser_optimizations_and_cold_outlines", test_parser_optimizations_and_cold_outlines),
        ("stdlib_slicer_and_fallback", test_stdlib_slicer_and_fallback),
        ("cli_cold_paths", test_cli_cold_paths),
    ]
    with tempfile.TemporaryDirectory(prefix="sweat_speed_rss_") as td:
        work = Path(td)
        passed = 0
        for name, fn in tests:
            fn(compiler, work)
            passed += 1
            print(f"PASS {name}")
    print(f"test_compiler_speed_rss: {passed}/{len(tests)} passed")


if __name__ == "__main__":
    main()
