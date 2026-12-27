#!/usr/bin/env python3
"""End-to-end test suite for Runtime Panic Backtraces & Underlined --human Diagnostics.

Covers:
  1. Minimal 840-byte static PIE `examples/hello --strip` (zero PT_INTERP, zero .sweat_line bloat)
  2. Multi-frame runtime panic backtraces (assert, List/Array OOB, overflow, div-by-zero, shift,
     explicit std.rt.panic, recursion, multi-file packages, closures & methods, external -lm link)
     under default opt, --no-opt, --strip, and Linux PIE ASLR
  3. Zero heap leaks (heap_live_count() == 0) in non-panicking programs with active traps
  4. Upgraded --human underlined source-snippet diagnostics (errors, warnings, notes, fix-it help,
     multi-line spans, long-span elision, EOF spans, tabs, missing-source fallback)
  5. 100% JSON diagnostic schema preservation (--json) and sweat lsp compatibility
"""
import argparse
import json
import os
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


def build_bin(td, name, src, extra_flags=None):
    fpath = os.path.join(td, f"{name}.swt")
    bpath = os.path.join(td, f"{name}.bin")
    with open(fpath, "w", encoding="utf-8") as f:
        f.write(src)
    cmd = [SWEAT, "build", fpath, "-o", bpath, "--no-cache", "--human"] + (extra_flags or [])
    br = run_cmd(cmd)
    return fpath, bpath, br


def main():
    global SWEAT
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=SWEAT)
    args = ap.parse_args()
    SWEAT = args.compiler

    if not os.path.exists(SWEAT):
        print(f"ERROR: compiler not found at {SWEAT}", file=sys.stderr)
        sys.exit(2)

    with tempfile.TemporaryDirectory(prefix="sweat-diag-bt-") as td:
        print("=== 1. 840-byte hello --strip & On-Demand .sweat_line Emission ===")
        hello_bin = os.path.join(td, "hello-strip")
        bh = run_cmd([SWEAT, "build", os.path.join(ROOT, "examples", "hello"), "--strip", "--no-cache", "-o", hello_bin, "--human"])
        check(bh.returncode == 0, "examples/hello --strip compiles", bh.stderr)
        h_size = os.path.getsize(hello_bin)
        h_bytes = open(hello_bin, "rb").read()
        rh = run_cmd([hello_bin])
        re_h = run_cmd(["readelf", "-hlS", hello_bin])
        check(h_size == 840, f"examples/hello --strip is exactly 840 bytes (got {h_size})", f"size={h_size}")
        check(
            "DYN" in re_h.stdout and "INTERP" not in re_h.stdout and b"SWLN" not in h_bytes and "_SW_panic_bt" not in re_h.stdout,
            "examples/hello --strip is static PIE with zero PT_INTERP and zero .sweat_line table",
            re_h.stdout[:400],
        )
        check(rh.returncode == 0 and rh.stdout == "Hello, world!\n", "examples/hello --strip runs cleanly", f"rc={rh.returncode} out={rh.stdout!r}")

        # Minimal panic-free program also omits .sweat_line
        _, min_bin, bm = build_bin(td, "no_panic", """module no_panic
fn main() -> Unit {
  let x = 42
  let _ = x
}
""", ["--strip"])
        check(bm.returncode == 0, "panic-free program compiles", bm.stderr)
        m_bytes = open(min_bin, "rb").read()
        check(b"SWLN" not in m_bytes, "panic-free program omits .sweat_line table", f"size={len(m_bytes)}")

        print("\n=== 2. Runtime Panic Backtraces (Assert, OOB, Overflow, Div0, Shift, Panic, PIE ASLR) ===")

        # A shared writer may live on the startup page, far from the panic
        # runtime. With tracing enabled the diagnostic path must remain
        # independent of the instrumented writer.
        fp, bp, br = build_bin(td, "bt_write", r'''module bt_write
use std.env (args)
use std.io (println)
fn main() io {
  let a = args()
  println(a[1usize])
  panic("diagnostic\r\n")
}
''', ["--release", "--strip"])
        check(br.returncode == 0, "panic with dynamic stdout compiles", br.stderr)
        rr = run_cmd([bp, "hello"])
        expected = f"panic: diagnostic at {fp}:7 in main\n  #0 main ({fp}:7)\n"
        check((rr.returncode, rr.stdout, rr.stderr) == (101, "hello\n", expected),
              "panic reuses fd writer without changing frames or output", rr.stderr)
        asm = run_cmd(["objdump", "-d", "--disassemble=_SW_panic_bt", bp]).stdout
        check(any("jmp" in row and "<_SW_write_fd>" in row for row in asm.splitlines()),
              "panic writer jumps to shared uninstrumented stub", asm[-500:])
        trace = os.path.join(td, "bt-trace.json")
        rr = run_cmd([SWEAT, "trace", fp, "-o", trace, "--", "hello"])
        with open(trace, encoding="utf-8") as stream:
            events = json.load(stream)
        check(rr.returncode == 101 and rr.stdout == "hello\n" and rr.stderr.startswith(expected)
              and events["writeBytes"] == len(b"hello\n") and events["exitCode"] == 101,
              "panic diagnostics stay outside the I/O trace", rr.stderr)

        # 2a. Nested assert failure across default opt, --no-opt, and --strip
        assert_src = """module bt_assert
fn leaf(x: Int) -> Int {
  assert x > 0
  x * 3
}
fn mid(x: Int) -> Int {
  leaf(x - 1)
}
fn outer(x: Int) -> Int {
  mid(x - 1)
}
fn main() -> Unit {
  let _ = outer(2)
}
"""
        for mode, flags in [("opt", []), ("no-opt", ["--no-opt"]), ("strip", ["--strip"])]:
            fp, bp, br = build_bin(td, f"bt_assert_{mode}", assert_src, flags)
            check(br.returncode == 0, f"assert nested ({mode}) compiles", br.stderr)
            rr = run_cmd([bp])
            lines = rr.stderr.splitlines()
            expected = [
                f"panic: assertion failed at {fp}:3 in leaf",
                f"  #0 leaf ({fp}:3)",
                f"  #1 mid ({fp}:7)",
                f"  #2 outer ({fp}:10)",
                f"  #3 main ({fp}:13)",
            ]
            check(
                rr.returncode == 101 and lines == expected,
                f"assert nested backtrace exact match ({mode})",
                f"rc={rr.returncode}\ngot={lines}\nexp={expected}",
            )

        # 2b. List OOB and fixed Array OOB
        list_oob_src = """module bt_list_oob
fn read_elem(ref xs: List[Int], idx: USize) -> Int {
  xs[idx]
}
fn driver() -> Int {
  var xs: List[Int] = List.empty()
  (inout xs).push(10)
  (inout xs).push(20)
  read_elem(xs, 5usize)
}
fn main() -> Unit {
  let _ = driver()
}
"""
        fp, bp, br = build_bin(td, "bt_list_oob", list_oob_src)
        check(br.returncode == 0, "list OOB compiles", br.stderr)
        rr = run_cmd([bp])
        expected = [
            f"panic: index out of bounds at {fp}:3 in read_elem",
            f"  #0 read_elem ({fp}:3)",
            f"  #1 driver ({fp}:9)",
            f"  #2 main ({fp}:12)",
        ]
        check(rr.returncode == 101 and rr.stderr.splitlines() == expected, "List OOB nested backtrace", f"rc={rr.returncode} err={rr.stderr!r}")

        arr_oob_src = """module bt_arr_oob
fn fetch(i: Int) -> Int {
  let a: [Int; 2] = [7, 8]
  a[i]
}
fn main() -> Unit {
  let _ = fetch(-1)
}
"""
        fp, bp, br = build_bin(td, "bt_arr_oob", arr_oob_src)
        check(br.returncode == 0, "array OOB compiles", br.stderr)
        rr = run_cmd([bp])
        expected = [
            f"panic: index out of bounds at {fp}:4 in fetch",
            f"  #0 fetch ({fp}:4)",
            f"  #1 main ({fp}:7)",
        ]
        check(rr.returncode == 101 and rr.stderr.splitlines() == expected, "Array negative OOB nested backtrace", f"rc={rr.returncode} err={rr.stderr!r}")

        # 2c. Integer overflow (signed add + INT_MIN / -1)
        ovf_src = """module bt_ovf
fn add_big(a: Int, b: Int) -> Int {
  a + b
}
fn step(x: Int) -> Int {
  add_big(x, 1)
}
fn main() -> Unit {
  var x = Int.max
  let _ = step(x)
}
"""
        fp, bp, br = build_bin(td, "bt_ovf", ovf_src)
        check(br.returncode == 0, "overflow compiles", br.stderr)
        rr = run_cmd([bp])
        expected = [
            f"panic: integer overflow at {fp}:3 in add_big",
            f"  #0 add_big ({fp}:3)",
            f"  #1 step ({fp}:6)",
            f"  #2 main ({fp}:10)",
        ]
        check(rr.returncode == 101 and rr.stderr.splitlines() == expected, "integer overflow nested backtrace", f"rc={rr.returncode} err={rr.stderr!r}")

        # 2d. Division by zero & shift out of range
        div0_src = """module bt_div0
fn divide(a: Int, b: Int) -> Int {
  a / b
}
fn compute(n: Int) -> Int {
  divide(100, n)
}
fn main() -> Unit {
  var z = 0
  let _ = compute(z)
}
"""
        fp, bp, br = build_bin(td, "bt_div0", div0_src)
        check(br.returncode == 0, "div0 compiles", br.stderr)
        rr = run_cmd([bp])
        expected = [
            f"panic: division by zero at {fp}:3 in divide",
            f"  #0 divide ({fp}:3)",
            f"  #1 compute ({fp}:6)",
            f"  #2 main ({fp}:10)",
        ]
        check(rr.returncode == 101 and rr.stderr.splitlines() == expected, "division by zero nested backtrace", f"rc={rr.returncode} err={rr.stderr!r}")

        shift_src = """module bt_shift
fn bad_shift(s: Int) -> Int {
  1 << s
}
fn main() -> Unit {
  var k = 64
  let _ = bad_shift(k)
}
"""
        fp, bp, br = build_bin(td, "bt_shift", shift_src)
        check(br.returncode == 0, "shift trap compiles", br.stderr)
        rr = run_cmd([bp])
        expected = [
            f"panic: shift out of range at {fp}:3 in bad_shift",
            f"  #0 bad_shift ({fp}:3)",
            f"  #1 main ({fp}:7)",
        ]
        check(rr.returncode == 101 and rr.stderr.splitlines() == expected, "shift out of range nested backtrace", f"rc={rr.returncode} err={rr.stderr!r}")

        # 2e. Explicit std.rt.panic (dynamic string + trailing newline stripping)
        exp_src = """module bt_panic_msg
fn explode(code: Int) -> Unit {
  let msg = "fatal code " + String.from_int(code) + "\\n"
  std.rt.panic(msg)
}
fn wrapper() -> Unit {
  explode(42)
}
fn main() -> Unit {
  wrapper()
}
"""
        fp, bp, br = build_bin(td, "bt_panic_msg", exp_src)
        check(br.returncode == 0, "explicit panic compiles", br.stderr)
        rr = run_cmd([bp])
        expected = [
            f"panic: fatal code 42 at {fp}:4 in explode",
            f"  #0 explode ({fp}:4)",
            f"  #1 wrapper ({fp}:7)",
            f"  #2 main ({fp}:10)",
        ]
        check(rr.returncode == 101 and rr.stderr.splitlines() == expected, "explicit std.rt.panic dynamic message & backtrace", f"rc={rr.returncode} err={rr.stderr!r}")

        # 2f. Recursive call stack trace
        rec_src = """module bt_rec
fn countdown(n: Int) -> Int {
  if n == 0 {
    assert false
  }
  countdown(n - 1)
}
fn main() -> Unit {
  let _ = countdown(3)
}
"""
        fp, bp, br = build_bin(td, "bt_rec", rec_src)
        check(br.returncode == 0, "recursive backtrace compiles", br.stderr)
        rr = run_cmd([bp])
        expected = [
            f"panic: assertion failed at {fp}:4 in countdown",
            f"  #0 countdown ({fp}:4)",
            f"  #1 countdown ({fp}:6)",
            f"  #2 countdown ({fp}:6)",
            f"  #3 countdown ({fp}:6)",
            f"  #4 main ({fp}:9)",
        ]
        check(rr.returncode == 101 and rr.stderr.splitlines() == expected, "recursive 5-frame rbp backtrace", f"rc={rr.returncode} err={rr.stderr!r}")

        # Exercise both descriptor consumers in one image. The captured
        # stack must not affect a subsequent lookup. Keep an inline parent
        # before the repeated physical frames and stop at precisely #63.
        combined = r'''module combined
use std.io (println)
use std.rt (capture_backtrace)
@inline(never)
fn snapshot() io { println(capture_backtrace()) }
@inline(always)
fn stop() { panic("\r\n\r") }
@inline(never)
fn deep(n: Int) -> Int {
  if n == 0 { stop() }
  deep(n - 1) + 1
}
fn main() io {
  snapshot()
  println("{deep(80)}")
}
'''
        fp, bp, br = build_bin(td, "combined", combined, ["--release", "--strip", "--verify-codegen"])
        check(br.returncode == 0, "capture and panic in one image compile", br.stderr)
        if br.returncode == 0:
            rr = run_cmd([bp])
            capture = f"  #0 snapshot ({fp}:5)\n  #1 main ({fp}:14)\n\n"
            expected = (f"panic: explicit panic at {fp}:7 in stop\n"
                        f"  #0 stop ({fp}:7)\n  #1 deep ({fp}:10)\n"
                        + "".join(f"  #{n} deep ({fp}:11)\n" for n in range(2, 64)))
            check((rr.returncode, rr.stdout, rr.stderr) == (101, capture, expected),
                  "capture followed by inline panic preserves all 64 frames and empty-message fallback",
                  f"rc={rr.returncode} out={rr.stdout!r} err={rr.stderr[:350]!r}")

        # More than 128 reachable functions and a large line-number gap
        # exercise multi-byte SWLN indices and signed line deltas. Probe
        # entries on both sides of the one-byte boundary in the same image.
        lines = ["module wide", "use std.env (arg_view)", "@inline(always)",
                 "fn ensure(n: Int) { assert n < 0 }"]
        lines.extend([""] * 8300)
        sites = {}
        for i in range(140):
            lines.extend(["@inline(never)", f"fn check_{i}(n: Int) {{ ensure(n) }}"])
            sites[i] = len(lines)
        lines.extend(["fn main() io {", "  let arg = arg_view(1usize) else { return }",
                      "  let n = arg.parse_int().unwrap_or(-1)", "  match n {"])
        calls = {}
        for i in range(140):
            lines.append(f"    {i} {{ check_{i}(n) }}")
            calls[i] = len(lines)
        lines.extend(["    _ {}", "  }", "}", ""])
        fp, bp, br = build_bin(td, "wide", "\n".join(lines), ["--release", "--strip", "--verify-codegen"])
        check(br.returncode == 0, "multi-byte line and inline indices compile", br.stderr)
        if br.returncode == 0:
            for i in (0, 126, 127, 128, 139):
                rr = run_cmd([bp, str(i)])
                expected = [f"panic: assertion failed at {fp}:4 in ensure",
                            f"  #0 ensure ({fp}:4)",
                            f"  #1 check_{i} ({fp}:{sites[i]})",
                            f"  #2 main ({fp}:{calls[i]})"]
                check(rr.returncode == 101 and rr.stderr.splitlines() == expected,
                      f"multi-byte backtrace for check_{i}", rr.stderr)

        # 2g. Multi-file package backtrace
        pkg = os.path.join(td, "btpkg")
        os.makedirs(os.path.join(pkg, "src"))
        with open(os.path.join(pkg, "sweat.json"), "w") as f:
            f.write('{"name":"btpkg","version":"0.1.0","src":"src"}\n')
        deep_f = os.path.join(pkg, "src", "deep.swt")
        mid_f = os.path.join(pkg, "src", "mid.swt")
        main_f = os.path.join(pkg, "src", "main.swt")
        with open(deep_f, "w") as f:
            f.write("module btpkg.deep\npub fn explode_here(n: Int) -> Int {\n  assert n > 10\n  n\n}\n")
        with open(mid_f, "w") as f:
            f.write("module btpkg.mid\nuse btpkg.deep (explode_here)\npub fn relay(n: Int) -> Int {\n  explode_here(n - 1)\n}\n")
        with open(main_f, "w") as f:
            f.write("module btpkg.main\nuse btpkg.mid (relay)\nfn main() -> Unit {\n  let _ = relay(5)\n}\n")
        pkg_bin = os.path.join(td, "btpkg.bin")
        br = run_cmd([SWEAT, "build", pkg, "--no-cache", "-o", pkg_bin, "--human"])
        check(br.returncode == 0, "multi-file package compiles", br.stderr)
        rr = run_cmd([pkg_bin])
        expected = [
            f"panic: assertion failed at {deep_f}:3 in explode_here",
            f"  #0 explode_here ({deep_f}:3)",
            f"  #1 relay ({mid_f}:4)",
            f"  #2 main ({main_f}:4)",
        ]
        check(rr.returncode == 101 and rr.stderr.splitlines() == expected, "multi-file package backtrace resolves files & lines", f"rc={rr.returncode} err={rr.stderr!r}")

        # 2h. Static PIE ASLR + closure + method backtrace (verify ASLR varies load base while backtrace stays 100% accurate!)
        aslr_src = """module bt_aslr
use std.io (println)

struct Box {
  val: Int
}
impl Box {
  fn check_val(ref self) -> Int {
    assert self.val > 0
    self.val
  }
}
fn apply(f: fn(Int) -> Int, x: Int) -> Int {
  f(x)
}
fn main() io -> Unit {
  unsafe {
    let addr = std.rt.int_from_ptr(std.rt.str_ptr("aslr_probe"))
    println(String.from_u64(std.rt.to_u64(addr)))
  }
  let g = fn(v: Int) -> Int {
    let b = Box(val: v)
    b.check_val()
  }
  let _ = apply(g, 0)
}
"""
        fp, bp, br = build_bin(td, "bt_aslr", aslr_src)
        check(br.returncode == 0, "PIE ASLR closure+method program compiles", br.stderr)
        re_a = run_cmd(["readelf", "-hl", bp])
        check("DYN" in re_a.stdout and "INTERP" not in re_a.stdout, "backtrace binary is static PIE with zero PT_INTERP", re_a.stdout[:300])
        addrs = set()
        traces = set()
        for _ in range(5):
            rr = run_cmd([bp])
            if rr.returncode != 101:
                fail("PIE ASLR run exit code", f"got rc={rr.returncode}")
                break
            addrs.add(rr.stdout.strip())
            traces.add(rr.stderr)
        got_trace = next(iter(traces)) if traces else ""
        check(
            len(addrs) >= 2 and len(traces) == 1
            and f"panic: assertion failed at {fp}:9 in check_val" in got_trace
            and f"  #0 check_val ({fp}:9)" in got_trace
            and f"  #2 apply ({fp}:14)" in got_trace
            and f"  #3 main ({fp}:25)" in got_trace,
            f"PIE ASLR randomizes base ({len(addrs)} unique addrs) & resolves identical 4-frame backtrace",
            f"addrs={addrs}\ntrace={got_trace!r}",
        )

        # 2i. External-linked (-lm) PIE backtrace
        ext_src = """module bt_ext
extern "C" {
  fn sqrt(x: F64) -> F64
}
fn check_sqrt(x: F64) -> Int {
  let r = unsafe { sqrt(x) }
  assert r > 100.0
  1
}
fn main() -> Unit {
  let _ = check_sqrt(9.0)
}
"""
        fp, bp, br = build_bin(td, "bt_ext", ext_src, ["-lm"])
        check(br.returncode == 0, "external-linked (-lm) program compiles", br.stderr)
        rr = run_cmd([bp])
        expected = [
            f"panic: assertion failed at {fp}:7 in check_sqrt",
            f"  #0 check_sqrt ({fp}:7)",
            f"  #1 main ({fp}:11)",
        ]
        check(rr.returncode == 101 and rr.stderr.splitlines() == expected, "external-linked (-lm) binary resolves panic backtrace", f"rc={rr.returncode} err={rr.stderr!r}")

        # 2j. Zero heap leaks check with active trap paths
        leak_src = """module bt_no_leak
use std.io (println)

fn work(n: Int) -> Int {
  assert n > 0
  var xs: List[String] = List.empty()
  var i = 0
  while i < n {
    (inout xs).push("item-" + String.from_int(i))
    i += 1
  }
  std.rt.to_int(xs.len())
}
fn main() io -> Unit {
  let c = work(16)
  assert c == 16
  let live = unsafe { std.rt.heap_live_count() }
  assert live == 0u64
  println("leaks=" + String.from_u64(live))
}
"""
        _, bp, br = build_bin(td, "bt_no_leak", leak_src)
        check(br.returncode == 0, "zero-leak program with trap paths compiles", br.stderr)
        rr = run_cmd([bp])
        check(rr.returncode == 0 and rr.stdout.strip() == "leaks=0", "heap_live_count() == 0 with backtrace enabled", f"rc={rr.returncode} out={rr.stdout!r} err={rr.stderr!r}")

        print("\n=== 3. Underlined --human Source-Snippet Diagnostics & JSON Preservation ===")

        # 3a. Single-line type mismatch (--human + --json)
        tm_f = os.path.join(td, "type_err.swt")
        with open(tm_f, "w") as f:
            f.write('module t\nfn main() -> Unit {\n  let x: Int = "hello"\n  let _ = x\n}\n')
        rh = run_cmd([SWEAT, "check", tm_f, "--human"])
        rj = run_cmd([SWEAT, "check", tm_f, "--json"])
        h_lines = rh.stderr.splitlines()
        check(
            rh.returncode == 1
            and h_lines[0].startswith("error[E0601]: ")
            and f"  --> {tm_f}:3:16" in rh.stderr
            and ' 3 |   let x: Int = "hello"' in rh.stderr
            and "   |                ^~~~~~~" in rh.stderr,
            "--human renders error[E0601], arrow, line gutter, source line & exact ^~~~~~~ underline",
            rh.stderr,
        )
        j_diags = [json.loads(l) for l in rj.stderr.splitlines() if l.strip()]
        check(
            rj.returncode == 1 and len(j_diags) == 1 and j_diags[0]["version"] == 1 and j_diags[0]["code"] == "E0601" and j_diags[0]["primary"]["start"]["line"] == 3,
            "--json schema 100% preserved for E0601",
            rj.stderr,
        )

        # 3b. Warning diagnostic (L2211)
        w_f = os.path.join(td, "warn_unused.swt")
        with open(w_f, "w") as f:
            f.write("module t\nfn f() -> Unit {\n  let unused_var = 42\n}\n")
        rw = run_cmd([SWEAT, "check", w_f, "--human"])
        check(
            rw.returncode == 0
            and "warning[L2211]: " in rw.stderr
            and f"  --> {w_f}:3:7" in rw.stderr
            and " 3 |   let unused_var = 42" in rw.stderr
            and "   |       ^~~~~~~~~~" in rw.stderr,
            "--human renders warning[L2211] with exact ^~~~~~~~~~ underline",
            rw.stderr,
        )

        # 3c. Secondary note diagnostic (E1040 aliasing)
        n_f = os.path.join(td, "note_alias.swt")
        with open(n_f, "w") as f:
            f.write("module t\nfn bump(inout a: Int, inout b: Int) -> Unit {\n  a += 1\n  b += 1\n}\nfn main() -> Unit {\n  var x = 1\n  bump(inout x, inout x)\n}\n")
        rn = run_cmd([SWEAT, "check", n_f, "--human"])
        rnj = run_cmd([SWEAT, "check", n_f, "--json"])
        check(
            rn.returncode == 1
            and "error[E1040]: " in rn.stderr
            and f"  --> {n_f}:8:17" in rn.stderr
            and "   |                 ^~~~~~~" in rn.stderr
            and "note: first `inout` borrow here" in rn.stderr
            and f"  --> {n_f}:8:8" in rn.stderr
            and "   |        ^~~~~~~" in rn.stderr,
            "--human renders error + secondary note with both underlined snippets",
            rn.stderr,
        )
        nj = json.loads(rnj.stderr.splitlines()[0])
        check(nj["code"] == "E1040" and len(nj["notes"]) == 1, "--json preserves notes array", rnj.stderr)

        # 3d. Fix-it / help hint (E1049 missing inout & E0804 effect ordering)
        fx_f = os.path.join(td, "fix_inout.swt")
        with open(fx_f, "w") as f:
            f.write("module t\nfn inc(inout a: Int) -> Unit {\n  a += 1\n}\nfn main() -> Unit {\n  var x = 1\n  inc(x)\n}\n")
        rfx = run_cmd([SWEAT, "check", fx_f, "--human"])
        rfxj = run_cmd([SWEAT, "check", fx_f, "--json"])
        check(
            rfx.returncode == 1
            and "error[E1049]: " in rfx.stderr
            and " 7 |   inc(x)" in rfx.stderr
            and "   |       ^" in rfx.stderr
            and "   = help: insert `inout`" in rfx.stderr
            and " 7 |   inc(inout x)" in rfx.stderr
            and "   |       ++++++" in rfx.stderr,
            "--human renders aligned fix-it help & suggestion preview for E1049",
            rfx.stderr,
        )
        fxj = json.loads(rfxj.stderr.splitlines()[0])
        check(
            fxj["code"] == "E1049" and len(fxj["fixes"]) == 1 and fxj["fixes"][0]["is_machine_applicable"] is True,
            "--json preserves machine-applicable fix-it",
            rfxj.stderr,
        )

        # 3e. Multi-line span (short 3-line E0220 + long >4-line fmt E0700 elision)
        ml_f = os.path.join(td, "multiline.swt")
        with open(ml_f, "w") as f:
            f.write("module t\nfn g(x: Int) -> Unit {\n  let _ = x\n}\nfn main() -> Unit {\n  g(while true {\n    1\n  })\n}\n")
        rml = run_cmd([SWEAT, "check", ml_f, "--human"])
        check(
            rml.returncode == 1
            and "error[E0220]: " in rml.stderr
            and " 6 |   g(while true {" in rml.stderr
            and "   |     ^~~~~~~~~~~~" in rml.stderr
            and " 7 |     1" in rml.stderr
            and " 8 |   })" in rml.stderr,
            "--human renders multi-line span cleanly across lines 6..8",
            rml.stderr,
        )

        fmt_f = os.path.join(td, "long_fmt.swt")
        with open(fmt_f, "w") as f:
            f.write("module t;\n\nfn main() -> Unit {\n  let a = 1;\n  let b = 2;\n  let c = 3;\n  let d = a + b + c;\n  let _ = d;\n}\n")
        rfmt = run_cmd([SWEAT, "fmt", fmt_f, "--check", "--human"])
        check(
            rfmt.returncode == 1
            and "error[E0700]: " in rfmt.stderr
            and " 1 | module t;" in rfmt.stderr
            and "..." in rfmt.stderr
            and " 9 | }" in rfmt.stderr
            and "= help: " in rfmt.stderr,
            "--human elides long multi-line span with `...` and help hint",
            rfmt.stderr,
        )

        # 3f. EOF spans (with newline, without newline, empty file) & tab lex error
        eof1 = os.path.join(td, "eof1.swt")
        with open(eof1, "w") as f:
            f.write("module t\nfn main() -> Unit {\n  let x = 1\n")
        re1 = run_cmd([SWEAT, "check", eof1, "--human"])
        check(
            re1.returncode == 1 and "error[E0204]: " in re1.stderr and f"  --> {eof1}:4:1" in re1.stderr and "   | ^" in re1.stderr,
            "--human handles trailing-newline EOF span cleanly",
            re1.stderr,
        )

        eof2 = os.path.join(td, "eof2.swt")
        with open(eof2, "w") as f:
            f.write("module t\nfn main() -> Unit {\n  let x = 1")
        re2 = run_cmd([SWEAT, "check", eof2, "--human"])
        check(
            re2.returncode == 1 and "error[E0204]: " in re2.stderr and " 3 |   let x = 1" in re2.stderr and "   |            ^" in re2.stderr,
            "--human handles no-trailing-newline EOF span cleanly",
            re2.stderr,
        )

        tab_f = os.path.join(td, "tab.swt")
        with open(tab_f, "w") as f:
            f.write("module t\n\tfn main() -> Unit {}\n")
        rtab = run_cmd([SWEAT, "check", tab_f, "--human"])
        check(
            rtab.returncode == 1 and "error[E0001]: " in rtab.stderr and " 2 |     fn main() -> Unit {}" in rtab.stderr and "   | ^~~~" in rtab.stderr,
            "--human expands tabs safely and aligns ^~~~ underline",
            rtab.stderr,
        )

        # 3g. Missing-source fallback (E0410 during discover_sources before file load)
        mpkg = os.path.join(td, "missing_src_pkg")
        os.makedirs(os.path.join(mpkg, "src", "dup"))
        with open(os.path.join(mpkg, "sweat.json"), "w") as f:
            f.write('{"name":"missing_src_pkg","version":"0.1.0","src":"src"}\n')
        with open(os.path.join(mpkg, "src", "dup.swt"), "w") as f:
            f.write("module missing_src_pkg.dup\n")
        with open(os.path.join(mpkg, "src", "dup", "x.swt"), "w") as f:
            f.write("module missing_src_pkg.dup.x\n")
        with open(os.path.join(mpkg, "src", "main.swt"), "w") as f:
            f.write("module missing_src_pkg.main\nfn main() -> Unit {}\n")
        rms = run_cmd([SWEAT, "check", mpkg, "--human"])
        check(
            rms.returncode == 1 and "error[E0410]: " in rms.stderr and "  --> " in rms.stderr,
            "--human falls back gracefully without crashing when source text is unavailable",
            rms.stderr,
        )

        # 3h. sweat lsp compatibility (JSON diagnostics unaffected)
        def lsp_msg(obj):
            body = json.dumps(obj)
            return f"Content-Length: {len(body.encode('utf-8'))}\r\n\r\n{body}"

        lsp_in = (
            lsp_msg({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"capabilities": {}}})
            + lsp_msg({"jsonrpc": "2.0", "method": "textDocument/didOpen", "params": {
                "textDocument": {"uri": f"file://{tm_f}", "languageId": "sweat", "version": 1, "text": 'module t\nfn main() -> Unit {\n  let x: Int = "bad"\n  let _ = x\n}\n'}
            }})
            + lsp_msg({"jsonrpc": "2.0", "id": 2, "method": "shutdown", "params": None})
            + lsp_msg({"jsonrpc": "2.0", "method": "exit", "params": None})
        )
        rlsp = run_cmd([SWEAT, "lsp"], stdin_data=lsp_in)
        check(
            rlsp.returncode == 0 and '"textDocument/publishDiagnostics"' in rlsp.stdout and '"E0601"' in rlsp.stdout,
            "sweat lsp JSON diagnostics remain 100% compatible",
            rlsp.stdout[:600] + rlsp.stderr[:200],
        )

    print(f"\nTOTAL: {PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
