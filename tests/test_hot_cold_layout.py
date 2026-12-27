#!/usr/bin/env python3
"""Regression tests for Track 1: Hot/Cold Call-Graph Function Layout & Compact Startup RSS.

Verifies:
  1. Multi-dispatcher CLI programs (main -> two dispatchers + std.io decimal
     formatting + 40 leaf handlers + @cold handler + cold-only helper) pack
     main, hot std.io startup helpers, AND BOTH dispatchers onto Page 0 (< 4096)
     strictly BEFORE all 40 leaf handlers, while @cold functions and
     _SW_panic_bt sit at the very tail of .text.
  2. Cold-only transitive helpers (called only from @cold) are not promoted
     into low BFS distances ahead of hot dispatchers.
  3. Runtime execution parity across --no-opt, --release --strip
     (--verify-codegen), and --target aarch64-linux (QEMU when available).
  4. AArch64 call-graph layout keeps main, dispatchers, and hot std.io helpers
     before leaf handlers and @cold + _SW_panic_bt at the tail.
  5. examples/hello --release --strip stays exact 840 B (x86-64) and 792 B
     (AArch64) with 0 PT_INTERP, 0 RWX, and NX PT_GNU_STACK.

Usage:
  python3 tests/test_hot_cold_layout.py --compiler ./build/sweat-stage2
"""
import argparse
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from elf_checks import (
    PF_R,
    PF_W,
    PF_X,
    PT_GNU_STACK,
    PT_INTERP,
    PT_LOAD,
    assert_zero_libc_pie,
    parse_elf64,
)

ROOT = Path(__file__).resolve().parents[1]
NM = shutil.which("nm") or "/usr/bin/nm"
QEMU_A64 = (
    shutil.which("qemu-aarch64-static")
    or shutil.which("qemu-aarch64")
    or "/usr/bin/qemu-aarch64"
)
PAGE = 4096


def run(cmd, *, timeout=120):
    return subprocess.run(
        [str(c) for c in cmd],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def build(compiler, src, out, flags):
    p = run([compiler, "build", src, "-o", out, "--human", "--no-cache", *flags])
    assert p.returncode == 0, f"build failed ({flags}):\n{p.stdout}\n{p.stderr}"
    return p


def nm_symbols(exe):
    p = run([NM, "-n", "-S", exe])
    assert p.returncode == 0, f"nm failed on {exe}:\n{p.stderr}"
    rows = []
    for line in p.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 4:
            try:
                rows.append((int(parts[0], 16), int(parts[1], 16), parts[3]))
            except ValueError:
                pass
        elif len(parts) == 3:
            try:
                rows.append((int(parts[0], 16), 0, parts[2]))
            except ValueError:
                pass
    return rows


def find_symbol(rows, needle):
    matches = [(addr, size, name) for addr, size, name in rows if needle in name]
    assert len(matches) == 1, f"expected 1 symbol matching {needle!r}, got {matches}"
    return matches[0]


def make_multi_dispatcher_source():
    lines = [
        "module multi_cli",
        "use std.env (arg_count, arg_view, ArgView)",
        "use std.io (StackBufWriter)",
        "",
    ]
    # 20 numeric leaf handlers (h0..h19), marked @inline(never) with non-trivial
    # loops so each has a real body and stays out-of-line.
    for i in range(20):
        mult = 3 + (i % 7)
        add = 11 + i * 5
        lines.append(
            f"@inline(never)\n"
            f"fn h{i}(n: Int) -> Int {{\n"
            f"  var acc = n + {add}\n"
            f"  var k = 0\n"
            f"  while k < {(i % 5) + 4} {{\n"
            f"    acc = (acc * {mult} + k + {i + 1}) % 1000003\n"
            f"    k += 1\n"
            f"  }}\n"
            f"  acc\n"
            f"}}\n"
        )
    # 20 text leaf handlers (h20..h39)
    for i in range(20, 40):
        seed = 17 + i * 3
        mod = 997 + (i % 13) * 10
        lines.append(
            f"@inline(never)\n"
            f"fn h{i}(s: ArgView) -> Int {{\n"
            f"  var acc = {seed}\n"
            f"  for i in 0..s.size() {{\n"
            f"    acc = (acc * 31 + s[i] + {i}) % {mod}\n"
            f"  }}\n"
            f"  acc\n"
            f"}}\n"
        )
    # Helper reachable ONLY through @cold function (should not pollute Page 0).
    lines.append(
        "@inline(never)\n"
        "fn cold_only_helper(code: Int) -> Int {\n"
        "  var x = code * 13 + 7\n"
        "  var i = 0\n"
        "  while i < 5 {\n"
        "    x = (x * 17 + i) % 10007\n"
        "    i += 1\n"
        "  }\n"
        "  -x\n"
        "}\n"
    )
    lines.append(
        "@cold\n"
        "@inline(never)\n"
        "fn cold_error_handler(code: Int) -> Int {\n"
        "  cold_only_helper(code) - 1\n"
        "}\n"
    )
    # Dispatcher 1: numeric handlers 0..19
    num_arms = " ".join(f"{i} {{ h{i}(n) }}" for i in range(20))
    lines.append(
        f"@inline(never)\n"
        f"fn dispatch_num(k: Int, n: Int) -> Int {{\n"
        f"  match k {{ {num_arms} _ {{ 0 }} }}\n"
        f"}}\n"
    )
    # Dispatcher 2: text handlers 20..39
    txt_arms = " ".join(f"{i} {{ h{i}(s) }}" for i in range(20, 40))
    lines.append(
        f"@inline(never)\n"
        f"fn dispatch_txt(k: Int, s: ArgView) -> Int {{\n"
        f"  match k {{ {txt_arms} _ {{ 0 }} }}\n"
        f"}}\n"
    )
    lines.append(
        "fn main() io fails IoError -> Unit {\n"
        "  let sel = arg_view(1usize) else { return }\n"
        "  let k = sel.parse_int().unwrap_or(-1)\n"
        "  var out = StackBufWriter.new(1)\n"
        "  if k < 0 || k >= 40 {\n"
        "    out.write_int_line(cold_error_handler(k))?\n"
        "    out.flush()?\n"
        "    return\n"
        "  }\n"
        "  if k < 20 {\n"
        "    for i in 2usize..arg_count() {\n"
        "      let a = arg_view(i) else { return }\n"
        "      let v = a.parse_int().unwrap_or(0)\n"
        "      out.write_int_line(dispatch_num(k, v))?\n"
        "    }\n"
        "  } else {\n"
        "    for i in 2usize..arg_count() {\n"
        "      let a = arg_view(i) else { return }\n"
        "      out.write_int_line(dispatch_txt(k, a))?\n"
        "    }\n"
        "  }\n"
        "  out.flush()?\n"
        "}\n"
    )
    return "\n".join(lines)


def test_multi_dispatcher_layout_and_parity(compiler, work):
    src = work / "multi_cli.swt"
    src.write_text(make_multi_dispatcher_source())

    exe_rel = work / "multi_cli_rel"
    exe_noopt = work / "multi_cli_noopt"
    build(compiler, src, exe_rel, ["--release", "--strip", "--verify-codegen"])
    build(compiler, src, exe_noopt, ["--no-opt"])

    ok, err = assert_zero_libc_pie(exe_rel)
    assert ok, f"multi_cli_rel ELF check failed: {err}"

    rows = nm_symbols(exe_rel)
    start_a, _, _ = find_symbol(rows, "_start")
    wfd_a, wfd_sz, _ = find_symbol(rows, "_SW_write_fd")
    _, line_sz, _ = find_symbol(rows, "_SW_println_fd")
    # The short forward exits and retry branches stay inside the write
    # stub; the diagnostic writer appends LF at the retained byte count.
    assert wfd_sz <= 32 and line_sz <= 56, (wfd_sz, line_sz)
    main_a, main_sz, _ = find_symbol(rows, "9multi_cli4main")
    dnum_a, dnum_sz, _ = find_symbol(rows, "12dispatch_num")
    dtxt_a, dtxt_sz, _ = find_symbol(rows, "12dispatch_txt")
    new_a, new_sz, _ = find_symbol(rows, "3std2io3new")
    wil_a, wil_sz, _ = find_symbol(rows, "3std2io14write_int_line")
    flush_a, flush_sz, _ = find_symbol(rows, "3std2io5flush")
    try_dec_a, try_dec_sz, _ = find_symbol(rows, "3std2io11try_decimal")
    w_all_a, w_all_sz, _ = find_symbol(rows, "3std2io15io_write_all_fd")
    assert 0 < w_all_sz <= 80, f"resumable write loop should fit in caller-saved registers: {w_all_sz} B"
    cold_a, _, _ = find_symbol(rows, "18cold_error_handler")
    cold_help_a, _, _ = find_symbol(rows, "16cold_only_helper")
    fb_a, _, _ = find_symbol(rows, "22write_decimal_fallback")
    panic_a, _, _ = find_symbol(rows, "_SW_panic_bt")

    leaf_addrs = []
    for i in range(40):
        tok = f"{len(f'h{i}')}h{i}_"
        la, _, _ = find_symbol(rows, tok)
        leaf_addrs.append(la)
    min_leaf = min(leaf_addrs)
    max_leaf = max(leaf_addrs)

    # 1. Entry + hot runtime stub + main + hot std.io helpers + BOTH dispatchers
    #    must reside on Page 0 (< 4096) strictly BEFORE every leaf handler.
    assert start_a < wfd_a < main_a, (hex(start_a), hex(wfd_a), hex(main_a))
    page0_items = [
        ("main", main_a, main_sz),
        ("std.io.new", new_a, new_sz),
        ("std.io.write_int_line", wil_a, wil_sz),
        ("std.io.flush", flush_a, flush_sz),
        ("dispatch_num", dnum_a, dnum_sz),
        ("dispatch_txt", dtxt_a, dtxt_sz),
        ("std.io.try_decimal", try_dec_a, try_dec_sz),
        ("std.io.io_write_all_fd", w_all_a, w_all_sz),
    ]
    for label, addr, size in page0_items:
        assert addr + size <= PAGE, (
            f"{label} spilled past Page 0: {hex(addr)}..{hex(addr + size)} > {hex(PAGE)}"
        )
        assert addr < min_leaf, (
            f"{label} ({hex(addr)}) must come before first leaf handler ({hex(min_leaf)})"
        )

    # 2. Both dispatchers sit before all leaf handlers (dispatch_txt not pushed behind h0..h19).
    assert main_a < dnum_a < dtxt_a < min_leaf, (
        hex(main_a), hex(dnum_a), hex(dtxt_a), hex(min_leaf)
    )

    # 3. Cold-only helper must not be pulled ahead of hot dispatchers / leaf handlers.
    assert cold_help_a > max_leaf, (
        f"cold_only_helper ({hex(cold_help_a)}) should stay after hot leaves ({hex(max_leaf)})"
    )

    # 4. @cold functions and _SW_panic_bt sit strictly at the tail of .text.
    assert max_leaf < cold_a < panic_a, (hex(max_leaf), hex(cold_a), hex(panic_a))
    assert max_leaf < fb_a < panic_a, (hex(max_leaf), hex(fb_a), hex(panic_a))

    # 5. Runtime execution parity across --no-opt and --release --strip (and AArch64 QEMU).
    test_cases = [
        ["0", "7", "42", "12345"],
        ["19", "0", "999", "1000000000"],
        ["20", "hello", "sweat-layout"],
        ["39", "0123456789", "abcdef"],
        ["99"],   # triggers @cold cold_error_handler -> cold_only_helper
        ["-5"],   # triggers @cold path with negative selector
    ]
    expected = {}
    for tc in test_cases:
        r_noopt = run([exe_noopt, *tc])
        r_rel = run([exe_rel, *tc])
        assert r_noopt.returncode == 0 and r_rel.returncode == 0, (tc, r_noopt, r_rel)
        assert r_rel.stdout == r_noopt.stdout and r_rel.stderr == "", (
            tc, r_rel.stdout, r_noopt.stdout, r_rel.stderr
        )
        assert r_rel.stdout.strip() != "", tc
        expected[tuple(tc)] = r_rel.stdout

    # 6. AArch64 layout ordering + QEMU execution parity (if available).
    exe_a64 = work / "multi_cli_a64"
    build(compiler, src, exe_a64, ["--release", "--strip", "--target", "aarch64-linux"])
    ok_a64, err_a64 = assert_zero_libc_pie(exe_a64)
    assert ok_a64, f"multi_cli_a64 ELF check failed: {err_a64}"

    a64_rows = nm_symbols(exe_a64)
    a64_main = find_symbol(a64_rows, "9multi_cli4main")[0]
    a64_dnum = find_symbol(a64_rows, "12dispatch_num")[0]
    a64_dtxt = find_symbol(a64_rows, "12dispatch_txt")[0]
    a64_wil = find_symbol(a64_rows, "3std2io14write_int_line")[0]
    a64_flush = find_symbol(a64_rows, "3std2io5flush")[0]
    a64_cold = find_symbol(a64_rows, "18cold_error_handler")[0]
    a64_fb = find_symbol(a64_rows, "22write_decimal_fallback")[0]
    a64_panic = find_symbol(a64_rows, "_SW_panic_bt")[0]
    a64_leaves = [find_symbol(a64_rows, f"{len(f'h{i}')}h{i}_")[0] for i in range(40)]
    assert a64_main < a64_wil < a64_dnum < a64_dtxt < min(a64_leaves), (
        hex(a64_main), hex(a64_wil), hex(a64_dnum), hex(a64_dtxt), hex(min(a64_leaves))
    )
    assert a64_flush < min(a64_leaves)
    assert max(a64_leaves) < a64_cold < a64_panic
    assert max(a64_leaves) < a64_fb < a64_panic

    if os.path.exists(QEMU_A64):
        for tc in test_cases:
            r_a64 = run([QEMU_A64, exe_a64, *tc])
            assert r_a64.returncode == 0, (tc, r_a64.returncode, r_a64.stderr)
            assert r_a64.stdout == expected[tuple(tc)] and r_a64.stderr == "", (
                tc, r_a64.stdout, expected[tuple(tc)], r_a64.stderr
            )

    print(
        f"  [PASS] multi-dispatcher Page-0 layout & parity "
        f"(Page-0 end={hex(w_all_a + w_all_sz)}, dispatch_num={hex(dnum_a)}, "
        f"dispatch_txt={hex(dtxt_a)}, first_leaf={hex(min_leaf)}, "
        f"cold={hex(cold_a)}, panic_bt={hex(panic_a)})"
    )


def cross_module_traps(compiler, work):
    # Both modules export the same cold function name. After packing the
    # code, each failure must retain its own file, line and caller frame.
    pkg = work / "traps"
    src = pkg / "src"
    src.mkdir(parents=True)
    (pkg / "sweat.json").write_text('{"name":"traps"}\n')
    (src / "bounds.swt").write_text("""module traps.bounds
@cold
@inline(never)
pub fn inspect(i: USize) -> Int {
  let a: [Int; 1] = [7]
  a[i]
}
""")
    (src / "math.swt").write_text("""module traps.math
@cold
@inline(never)
pub fn inspect(i: USize) -> Int {
  let d = std.rt.to_int(i)
  let n = d - 2
  9 / n
}
""")
    (src / "main.swt").write_text("""module traps.main
use traps.bounds
use traps.math
fn main() io {
  let n = std.env.arg_count()
  if n == 1usize { assert bounds.inspect(n) > 0 }
  else { assert math.inspect(n) > 0 }
}
""")
    targets = [("x86_64-linux", [])]
    if os.path.exists(QEMU_A64):
        targets.append(("aarch64-linux", [QEMU_A64]))
    for target, runner in targets:
        for flags in (["--no-opt"], ["--release", "--strip", "--verify-codegen"]):
            exe = work / f"traps-{target}"
            build(compiler, pkg, exe, ["--target", target, *flags])
            for args, reason, file, line in (
                ([], "index out of bounds", "bounds.swt", 6),
                (["math"], "division by zero", "math.swt", 7),
            ):
                result = run([*runner, exe, *args])
                at = f"{src / file}:{line}"
                assert result.returncode == 101 and f"panic: {reason} at {at} in inspect" in result.stderr, result
                assert f"#0 inspect ({at})" in result.stderr and f"#1 main ({src / 'main.swt'}:" in result.stderr, result
            assert run([*runner, exe, "safe", "case"]).returncode == 0
    print("  [PASS] cross-module cold trap records and caller frames")


def check_hello_binary(path, expected_size, expected_arch):
    _, _, phdrs, actual_size = parse_elf64(path)
    assert actual_size == expected_size, (
        f"examples/hello ({expected_arch}) size drifted: got {actual_size} B, expected {expected_size} B"
    )
    ok, err = assert_zero_libc_pie(path)
    assert ok, f"examples/hello ({expected_arch}) ELF invariant failed: {err}"
    assert not any(p[0] == PT_INTERP for p in phdrs), f"{expected_arch}: unexpected PT_INTERP"
    assert not any(p[0] == PT_LOAD and (p[1] & (PF_W | PF_X)) == (PF_W | PF_X) for p in phdrs), (
        f"{expected_arch}: unexpected RWX PT_LOAD"
    )
    gnu_stacks = [p for p in phdrs if p[0] == PT_GNU_STACK]
    assert gnu_stacks and all((p[1] & PF_X) == 0 and (p[1] & (PF_R | PF_W)) == (PF_R | PF_W) for p in gnu_stacks), (
        f"{expected_arch}: PT_GNU_STACK must be NX RW, got {gnu_stacks}"
    )


def test_hello_size_invariants(compiler, work):
    hello_dir = ROOT / "examples" / "hello"
    hello_x64 = work / "hello-x64"
    hello_a64 = work / "hello-a64"
    build(compiler, hello_dir, hello_x64, ["--release", "--strip", "--target", "x86_64-linux"])
    build(compiler, hello_dir, hello_a64, ["--release", "--strip", "--target", "aarch64-linux"])
    check_hello_binary(hello_x64, 840, "x86-64")
    check_hello_binary(hello_a64, 792, "AArch64")
    if platform.machine() in ("x86_64", "amd64"):
        p = run([hello_x64])
        assert p.returncode == 0 and p.stdout == "Hello, world!\n", p
    if os.path.exists(QEMU_A64):
        p = run([QEMU_A64, hello_a64])
        assert p.returncode == 0 and p.stdout == "Hello, world!\n", p
    print("  [PASS] examples/hello --release --strip exact 840 B (x86-64) / 792 B (AArch64), 0 PT_INTERP, 0 RWX, NX stack")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = parser.parse_args()
    compiler = str(Path(args.compiler).resolve())
    if not os.path.exists(compiler):
        print(f"ERROR: compiler not found at {compiler}", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="sweat-hot-cold-layout-") as td:
        work = Path(td)
        cross_module_traps(compiler, work)
        test_multi_dispatcher_layout_and_parity(compiler, work)
        test_hello_size_invariants(compiler, work)
    print("HOT_COLD_LAYOUT SUMMARY: 3 passed, 0 failed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
