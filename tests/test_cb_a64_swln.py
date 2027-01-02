#!/usr/bin/env python3
"""Regression & verification suite for AArch64 compact delta-ULEB128 SWLN backtraces.

Verifies:
  1. Compact SWLN binary format in AArch64 `.rodata` (delta-ULEB128 line stream,
     4-byte aligned 12B deduplicated inline entries, 4B contiguous file/func descriptors
     with sentinel end offset — byte-identical format to x86-64 `backtrace.swt`).
  2. Exact AArch64 panic backtraces under `qemu-aarch64-static` across:
     - multi-frame X29 unwind (`--release --strip` & `--no-opt`)
     - multi-level `@inline(always)` call stacks (12B inline entry chain traversal)
     - all panic reasons (assert + assert values, overflow, div-by-zero, OOB, shift,
       dynamic `std.rt.panic` with CR/LF stripping & empty fallback)
     - 64-frame cap with inlined leaf + deep recursion
     - multi-byte ULEB128 indices (>128 functions), large positive/negative zigzag line
       deltas (>8300 lines), and `dpc >= 255` PC deltas
     - multi-file package (testing `files[last]` -> `funcs[0]` and `funcs[last]` -> sentinel)
     - `wide_branches` (>1 MiB AArch64 binary) backtrace soundness
     - line-for-line stderr parity against native x86-64
   3. Incremental x86-64 and AArch64 SWLN verification: compact relinks,
       clean binary parity and safe fallback on shifted lines, strings and layouts.
  4. Stripped AArch64 compiler size drop (`~22.59 MiB -> <= 20.3 MiB`, compact SWLN table)
     and exact `examples/hello` invariants (`840 B` x86-64, `792 B` AArch64, 0 SWLN).

Usage:
  python3 tests/test_cb_a64_swln.py [--compiler ./build/sweat-stage2]
"""
from __future__ import annotations

import argparse
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from elf_checks import assert_zero_libc_pie  # noqa: E402

QEMU_A64 = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")

PASS = 0
FAIL = 0


def check(cond: bool, name: str, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        msg = f"  [FAIL] {name}"
        if detail:
            msg += f"\n         {detail}"
        print(msg)


def run_cmd(cmd: list[str], cwd: Path | None = None, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(c) for c in cmd],
        cwd=str(cwd) if cwd else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )


def build_a64(compiler: str, src: Path, out: Path, extra_flags: list[str] | None = None) -> subprocess.CompletedProcess[str]:
    cmd = [compiler, "build", str(src), "--target", "aarch64-linux", "--no-cache", "--human", "-o", str(out)]
    if extra_flags:
        cmd.extend(extra_flags)
    return run_cmd(cmd)


def build_x64(compiler: str, src: Path, out: Path, extra_flags: list[str] | None = None) -> subprocess.CompletedProcess[str]:
    cmd = [compiler, "build", str(src), "--no-cache", "--human", "-o", str(out)]
    if extra_flags:
        cmd.extend(extra_flags)
    return run_cmd(cmd)


def run_a64(exe: Path, args: list[str] | None = None) -> subprocess.CompletedProcess[str]:
    assert QEMU_A64, "qemu-aarch64-static or qemu-aarch64 is required"
    return run_cmd([QEMU_A64, str(exe), *(args or [])])


def read_uleb32(buf: bytes, cur: int, end: int) -> tuple[bool, int, int]:
    val = 0
    sh = 0
    while cur < end and sh < 35:
        b = buf[cur]
        cur += 1
        val |= (b & 0x7F) << sh
        if (b & 0x80) == 0:
            return True, val & 0xFFFFFFFF, cur
        sh += 7
    return False, 0, cur


def parse_swln_from_elf(exe: Path) -> dict | None:
    """Locate and decode the compact delta-ULEB128 SWLN table from an ELF binary."""
    raw = exe.read_bytes()
    text_sz = len(raw)
    ro_data = raw
    if len(raw) >= 64 and raw[:6] == b"\x7fELF\x02\x01":
        shoff, = struct.unpack_from("<Q", raw, 40)
        shent, shnum, shstrndx = struct.unpack_from("<HHH", raw, 58)
        if shoff and shnum and shent >= 64 and shoff + shnum * shent <= len(raw):
            str_off = 0
            str_sz = 0
            if shstrndx < shnum:
                _, _, _, _, str_off, str_sz = struct.unpack_from("<IIQQQQ", raw, shoff + shstrndx * shent)
            for i in range(shnum):
                sh_name, sh_type, sh_flags, _, sh_foff, sh_fsz = struct.unpack_from("<IIQQQQ", raw, shoff + i * shent)
                name = b""
                if str_off and sh_name < str_sz:
                    end_z = raw.find(b"\x00", str_off + sh_name, str_off + str_sz)
                    if end_z >= 0:
                        name = raw[str_off + sh_name : end_z]
                if name == b".text":
                    text_sz = sh_fsz
                elif name == b".rodata" and sh_foff + sh_fsz <= len(raw):
                    ro_data = raw[sh_foff : sh_foff + sh_fsz]

    pos = 0
    while pos + 32 <= len(ro_data):
        at = ro_data.find(b"SWLN", pos)
        if at < 0 or at + 32 > len(ro_data):
            break
        magic, text_ue, stream_len, loff, ioff, floff, fnoff, soff = struct.unpack_from("<8I", ro_data, at)
        expect_ioff = 32 + ((stream_len + 3) & ~3)
        if (
            magic == 0x4E4C5753
            and loff == 32
            and ioff == expect_ioff
            and text_ue <= text_sz
            and ioff <= floff <= fnoff < soff
            and at + soff <= len(ro_data)
            and (floff - ioff) % 12 == 0
            and (fnoff - floff) % 4 == 0
            and (soff - fnoff) % 4 == 0
            and (soff - fnoff) >= 8
        ):
            # Decode stream
            s_start = at + 32
            s_end = s_start + stream_len
            cur = s_start
            pc = 0
            fni = 0
            fid = 0
            ln = 0
            entries = []
            ok = True
            while cur < s_end:
                tag = ro_data[cur]
                cur += 1
                dpc = tag >> 4
                if dpc == 15:
                    if cur >= s_end:
                        ok = False
                        break
                    b = ro_data[cur]
                    cur += 1
                    if b == 255:
                        ok_d, dv, cur = read_uleb32(ro_data, cur, s_end)
                        if not ok_d:
                            ok = False
                            break
                        dpc = dv
                    else:
                        dpc = b
                pc = (pc + dpc) & 0xFFFFFFFF
                if tag & 1:
                    ok_f, fni, cur = read_uleb32(ro_data, cur, s_end)
                    if not ok_f:
                        ok = False
                        break
                if tag & 2:
                    ok_fi, fid, cur = read_uleb32(ro_data, cur, s_end)
                    if not ok_fi:
                        ok = False
                        break
                if tag & 4:
                    ok_z, zv, cur = read_uleb32(ro_data, cur, s_end)
                    if not ok_z:
                        ok = False
                        break
                    dl = (zv >> 1) ^ (-(zv & 1) & 0xFFFFFFFF)
                    ln = (ln + dl) & 0xFFFFFFFF
                par = 0
                if tag & 8:
                    ok_p, par, cur = read_uleb32(ro_data, cur, s_end)
                    if not ok_p:
                        ok = False
                        break
                entries.append((pc, fid, fni, ln, par))
            if ok and cur == s_end:
                sentinel = struct.unpack_from("<I", ro_data, at + soff - 4)[0]
                if at + soff + sentinel <= len(ro_data):
                    file_cnt = (fnoff - floff) // 4
                    func_cnt = (soff - fnoff) // 4 - 1
                    inl_cnt = (floff - ioff) // 12
                    files = []
                    for i in range(file_cnt):
                        o0, o1 = struct.unpack_from("<2I", ro_data, at + floff + i * 4)
                        files.append(ro_data[at + soff + o0 : at + soff + o1].decode("utf-8", errors="replace"))
                    funcs = []
                    for i in range(func_cnt):
                        o0, o1 = struct.unpack_from("<2I", ro_data, at + fnoff + i * 4)
                        funcs.append(ro_data[at + soff + o0 : at + soff + o1].decode("utf-8", errors="replace"))
                    return {
                        "offset": at,
                        "total_size": soff + sentinel,
                        "text_user_end": text_ue,
                        "stream_len": stream_len,
                        "inl_cnt": inl_cnt,
                        "file_cnt": file_cnt,
                        "func_cnt": func_cnt,
                        "strs_len": sentinel,
                        "entries": entries,
                        "files": files,
                        "funcs": funcs,
                    }
        pos = at + 1
    return None


def check_layout_edits(compiler: str, pkg: Path, target: str, runner: list[str]) -> None:
    """Stripping debug information must not relax the clean-image contract."""
    work = pkg / "src/work.swt"
    main = pkg / "src/main.swt"
    main.write_text(
        "module incpkg.main\nuse incpkg.work (word, value, label, other)\n"
        "use std.io (println)\nfn main() io {\n"
        "  assert word() > 0u64\n"
        '  println(label(5) + other() + ":{value(4)}")\n}\n'
    )
    cache = pkg / f"cache-layout-{target}"
    cmd = [compiler, "build", str(pkg), "--target", target, "--no-opt", "--strip"]
    exe, clean = pkg / "inc", pkg / "clean"
    # Reusing an existing string must remove the dead bytes of the old one.
    # Shortening a body also changes subsequent symbol addresses and offsets.
    for edit, literal, expr, expected in [
        ("maximum U64", "FIRST!", "n ^ 1 ^ 2 ^ 3 ^ 4 ^ 5 ^ 6 ^ 7", "FIRST!SECOND:4"),
        ("smaller body", "FIRST!", "n ^ 1", "FIRST!SECOND:5"),
        ("merged literals", "SECOND", "n ^ 1", "SECONDSECOND:5"),
        ("interpolation", "id={n + 2}", "n ^ 1", "id=7SECOND:5"),
        ("edited interpolation", "id={n * 2}", "n ^ 1", "id=10SECOND:5"),
    ]:
        work.write_text(
            "module incpkg.work\n"
            "pub fn word() -> U64 { 0xffffffffffffffffu64 }\n"
            f"pub fn value(n: Int) -> Int {{ {expr} }}\n"
            'pub fn other() -> String { "SECOND" }\n'
            f'pub fn label(n: Int) -> String {{ "{literal}" }}\n'
        )
        inc = run_cmd([*cmd, "--incremental", "--cache-dir", cache, "-o", exe], cwd=pkg)
        fresh = run_cmd([*cmd, "--no-cache", "-o", clean], cwd=pkg)
        check(inc.returncode == fresh.returncode == 0 and exe.read_bytes() == clean.read_bytes(),
              f"{target} {edit}: clean binary parity", inc.stderr + fresh.stderr)
        if inc.returncode == 0:
            result = run_cmd([*runner, exe])
            check(result.returncode == 0 and result.stdout == expected + "\n",
                  f"{target} {edit}: edited result", result.stdout + result.stderr)


def check_wide_edit(compiler: str, pkg: Path) -> None:
    """A small edited function can be compiled in a different branch mode in isolation."""
    main = pkg / "src/main.swt"
    main.write_text(
        "module incpkg.main\nuse incpkg.work (small, large)\nuse std.io (println)\n"
        'fn main() io { println("{small(6)} {large(0)}") }\n'
    )
    body = "".join(f"    x = x ^ {i % 7 + 1}\n" for i in range(30000))
    cmd = [compiler, "build", pkg, "--target", "aarch64", "--no-opt", "--strip"]
    exe, clean = pkg / "inc", pkg / "clean"
    for limit in (5, 6):
        (pkg / "src/work.swt").write_text(
            "module incpkg.work\n@inline(never)\n"
            f"pub fn small(n: Int) -> Int {{ if n > {limit} {{ n ^ 3 }} else {{ n ^ 6 }} }}\n"
            "@inline(never)\npub fn large(n: Int) -> Int {\n  if n > 5 {\n"
            "    var x = n\n" + body + "    x\n  } else { 0 }\n}\n"
        )
        inc = run_cmd([*cmd, "--incremental", "--cache-dir", pkg / "cache-wide", "-o", exe], cwd=pkg)
        fresh = run_cmd([*cmd, "--no-cache", "-o", clean], cwd=pkg)
        check(inc.returncode == fresh.returncode == 0 and exe.stat().st_size > 1048576
              and exe.read_bytes() == clean.read_bytes(),
              f"AArch64 wide conditional branch layout {limit}: clean binary parity", inc.stderr + fresh.stderr)
        if inc.returncode == 0:
            result = run_a64(exe)
            check(result.returncode == 0 and result.stdout == ("5 0\n" if limit == 5 else "0 0\n"),
                  f"AArch64 wide conditional branch layout {limit}: edited result", result.stdout + result.stderr)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = ap.parse_args()
    compiler = str(Path(args.compiler).resolve())

    if not QEMU_A64:
        print("FAIL: qemu-aarch64-static / qemu-aarch64 not found on PATH")
        return 1

    with tempfile.TemporaryDirectory(prefix="sweat_cb_a64_swln_") as td_s:
        td = Path(td_s)

        # ------------------------------------------------------------------
        # 1. Basic multi-frame unwind + nested inlining + format validation
        # ------------------------------------------------------------------
        print("\n=== 1. AArch64 Compact SWLN Format, Inline Chains & x64 Parity ===")
        inl_src = """module a64_swln_inl
@inline(always)
fn leaf_trap(v: Int) -> Int {
  assert v > 0
  v
}
@inline(always)
fn inl_mid(v: Int) -> Int {
  leaf_trap(v - 1)
}
@inline(always)
fn inl_top(v: Int) -> Int {
  inl_mid(v - 1)
}
@inline(never)
fn phys_mid(v: Int) -> Int {
  inl_top(v)
}
@inline(never)
fn phys_outer(v: Int) -> Int {
  phys_mid(v)
}
fn main() -> Unit {
  let _ = phys_outer(2)
}
"""
        inl_path = td / "inl.swt"
        inl_path.write_text(inl_src)
        inl_a64_rel = td / "inl_a64_rel"
        inl_a64_dbg = td / "inl_a64_dbg"
        inl_x64_rel = td / "inl_x64_rel"

        check(build_a64(compiler, inl_path, inl_a64_rel, ["--release", "--strip"]).returncode == 0,
              "AArch64 nested-inline program builds (--release --strip)")
        check(build_a64(compiler, inl_path, inl_a64_dbg, ["--no-opt"]).returncode == 0,
              "AArch64 nested-inline program builds (--no-opt)")
        check(build_x64(compiler, inl_path, inl_x64_rel, ["--release", "--strip"]).returncode == 0,
              "x86-64 nested-inline program builds (--release --strip)")

        ok_elf, err_elf = assert_zero_libc_pie(inl_a64_rel)
        check(ok_elf, "AArch64 nested-inline binary is valid zero-libc PIE ELF", err_elf)

        swln_info = parse_swln_from_elf(inl_a64_rel)
        check(
            swln_info is not None
            and swln_info["inl_cnt"] >= 3
            and "leaf_trap" in swln_info["funcs"]
            and "inl_mid" in swln_info["funcs"]
            and "inl_top" in swln_info["funcs"]
            and "phys_mid" in swln_info["funcs"],
            "AArch64 SWLN parses as compact delta-ULEB128 with 12B inlines & 4B descriptors",
            repr(swln_info),
        )

        r_a64_rel = run_a64(inl_a64_rel)
        r_a64_dbg = run_a64(inl_a64_dbg)
        r_x64_rel = run_cmd([str(inl_x64_rel)])
        expected_inl = [
            f"panic: assertion failed at {inl_path}:4 in leaf_trap",
            f"  #0 leaf_trap ({inl_path}:4)",
            f"  #1 inl_mid ({inl_path}:9)",
            f"  #2 inl_top ({inl_path}:13)",
            f"  #3 phys_mid ({inl_path}:17)",
            f"  #4 phys_outer ({inl_path}:21)",
            f"  #5 main ({inl_path}:24)",
        ]
        check(
            r_a64_rel.returncode == 101 and r_a64_rel.stderr.splitlines() == expected_inl,
            "AArch64 --release --strip reports exact 3-level inlined + 3 physical frames",
            f"rc={r_a64_rel.returncode}\nGOT:\n{r_a64_rel.stderr}\nWANT:\n" + "\n".join(expected_inl),
        )
        check(
            r_a64_dbg.returncode == 101 and r_a64_dbg.stderr.splitlines() == expected_inl,
            "AArch64 --no-opt reports exact 6-frame backtrace",
            f"rc={r_a64_dbg.returncode}\nGOT:\n{r_a64_dbg.stderr}",
        )
        check(
            r_a64_rel.stderr == r_x64_rel.stderr,
            "AArch64 and x86-64 nested-inline panic stderr are byte-identical",
            f"a64={r_a64_rel.stderr!r}\nx64={r_x64_rel.stderr!r}",
        )

        # ------------------------------------------------------------------
        # 2. All panic reasons + assert values + dynamic msg + CR/LF strip
        # ------------------------------------------------------------------
        print("\n=== 2. Panic Reasons, Dynamic Messages, Assert Values & 64-Frame Cap ===")
        reasons_src = r"""module a64_reasons
use std.env (arg_view)

@inline(never)
fn do_ovf(a: Int, b: Int) -> Int {
  a + b
}
@inline(never)
fn do_div0(a: Int, b: Int) -> Int {
  a / b
}
@inline(never)
fn do_oob(idx: Int) -> Int {
  let arr: [Int; 3] = [10, 20, 30]
  arr[idx]
}
@inline(never)
fn do_shift(s: Int) -> Int {
  1 << s
}
@inline(never)
fn do_assert_eq(a: Int, b: Int) -> Unit {
  assert a == b
}
@inline(never)
fn do_dyn_panic(code: Int) -> Unit {
  let msg = "boom code=" + String.from_int(code) + "\r\n"
  std.rt.panic(msg)
}
@inline(always)
fn do_empty_panic() -> Unit {
  std.rt.panic("\r\n\r")
}
@inline(never)
fn recurse_panic(n: Int) -> Int {
  if n == 0 {
    do_empty_panic()
  }
  recurse_panic(n - 1) + 1
}
fn main() io -> Unit {
  let sel = arg_view(1usize) else { return }
  let k = sel.parse_int().unwrap_or(-1)
  if k == 0 { let _ = do_ovf(9223372036854775807, 1) }
  else if k == 1 { let _ = do_div0(99, 0) }
  else if k == 2 { let _ = do_oob(5) }
  else if k == 3 { let _ = do_shift(64) }
  else if k == 4 { do_assert_eq(-7, 42) }
  else if k == 5 { do_dyn_panic(77) }
  else if k == 6 { let _ = recurse_panic(80) }
}
"""
        r_path = td / "reasons.swt"
        r_path.write_text(reasons_src)
        r_exe = td / "reasons_a64"
        r_exe_dbg = td / "reasons_a64_dbg"
        rb = build_a64(compiler, r_path, r_exe, ["--release", "--strip"])
        check(rb.returncode == 0, "AArch64 panic reasons binary builds (--release --strip)", rb.stderr)
        rb_dbg = build_a64(compiler, r_path, r_exe_dbg, ["--no-opt"])
        check(rb_dbg.returncode == 0, "AArch64 panic reasons binary builds (--no-opt)", rb_dbg.stderr)

        reason_cases = [
            ("0", "integer overflow", f"{r_path}:6", "do_ovf"),
            ("1", "division by zero", f"{r_path}:10", "do_div0"),
            ("2", "index out of bounds", f"{r_path}:15", "do_oob"),
            ("3", "shift out of range", f"{r_path}:19", "do_shift"),
            ("5", "boom code=77", f"{r_path}:28", "do_dyn_panic"),
        ]
        for sel, want_msg, want_site, want_fn in reason_cases:
            rr = run_a64(r_exe, [sel])
            lines = rr.stderr.splitlines()
            ok = (
                rr.returncode == 101
                and len(lines) >= 3
                and lines[0] == f"panic: {want_msg} at {want_site} in {want_fn}"
                and lines[1] == f"  #0 {want_fn} ({want_site})"
                and f"  #1 main ({r_path}:" in lines[2]
            )
            check(ok, f"AArch64 panic reason '{want_msg}' resolves exact site & unwind", rr.stderr)

        rr_eq_rel = run_a64(r_exe, ["4"])
        check(
            rr_eq_rel.returncode == 101
            and f"panic: assertion failed at {r_path}:23 in do_assert_eq" in rr_eq_rel.stderr
            and f"  #0 do_assert_eq ({r_path}:23)" in rr_eq_rel.stderr,
            "AArch64 assert failure (--release --strip) resolves exact site",
            rr_eq_rel.stderr,
        )
        rr_eq_dbg = run_a64(r_exe_dbg, ["4"])
        check(
            rr_eq_dbg.returncode == 101
            and f"panic: assertion failed at {r_path}:23 in do_assert_eq" in rr_eq_dbg.stderr
            and f"  #0 do_assert_eq ({r_path}:23)" in rr_eq_dbg.stderr,
            "AArch64 assert failure (--no-opt) resolves exact site & unwind",
            rr_eq_dbg.stderr,
        )

        rr_rec = run_a64(r_exe, ["6"])
        expected_rec = (
            f"panic: explicit panic at {r_path}:32 in do_empty_panic\n"
            f"  #0 do_empty_panic ({r_path}:32)\n"
            f"  #1 recurse_panic ({r_path}:37)\n"
            + "".join(f"  #{n} recurse_panic ({r_path}:39)\n" for n in range(2, 64))
        )
        check(
            rr_rec.returncode == 101 and rr_rec.stderr == expected_rec,
            "AArch64 empty-message fallback + inline leaf + exact 64-frame cap (#0..#63)",
            f"rc={rr_rec.returncode} len={len(rr_rec.stderr.splitlines())}\n{rr_rec.stderr[:400]}",
        )

        # ------------------------------------------------------------------
        # 3. Multi-byte ULEB128 fn_idx (>128), large +/- zigzag line deltas & dpc >= 255
        # ------------------------------------------------------------------
        print("\n=== 3. Multi-Byte ULEB128 Indices, Large Signed Line Deltas & Multi-File ===")
        w_lines = [
            "module a64_wide_uleb",
            "use std.env (arg_view)",
            "@inline(always)",
            "fn ensure_neg(n: Int) { assert n < 0 }",
        ]
        w_lines.extend([""] * 8300)
        sites: dict[int, int] = {}
        for i in range(145):
            # Add enough body instructions on a few functions to trigger dpc >= 255 too
            if i == 128:
                w_lines.append("@inline(never)")
                w_lines.append(f"fn check_{i}(n: Int) -> Int {{")
                w_lines.append("  var acc = n")
                for k in range(20):
                    w_lines.append(f"  acc = (acc * 3 + {k + 1}) ^ (acc >> 1)")
                w_lines.append("  ensure_neg(n)")
                sites[i] = len(w_lines)
                w_lines.append("  acc")
                w_lines.append("}")
            else:
                w_lines.extend(["@inline(never)", f"fn check_{i}(n: Int) -> Int {{ ensure_neg(n); n }}"])
                sites[i] = len(w_lines)
        w_lines.extend([
            "fn main() io {",
            "  let arg = arg_view(1usize) else { return }",
            "  let n = arg.parse_int().unwrap_or(-1)",
            "  match n {",
        ])
        calls: dict[int, int] = {}
        for i in range(145):
            w_lines.append(f"    {i} {{ let _ = check_{i}(n) }}")
            calls[i] = len(w_lines)
        w_lines.extend(["    _ {}", "  }", "}", ""])
        w_path = td / "wide_uleb.swt"
        w_path.write_text("\n".join(w_lines))
        w_exe = td / "wide_uleb_a64"
        wb = build_a64(compiler, w_path, w_exe, ["--release", "--strip"])
        check(wb.returncode == 0, "AArch64 multi-byte ULEB128 (>145 fns, >8300 lines) builds", wb.stderr)
        w_swln = parse_swln_from_elf(w_exe)
        check(
            w_swln is not None and w_swln["func_cnt"] > 140,
            f"AArch64 wide ULEB SWLN valid with {w_swln['func_cnt'] if w_swln else 0} funcs",
        )
        for idx in (0, 126, 127, 128, 129, 144):
            rr = run_a64(w_exe, [str(idx)])
            want = [
                f"panic: assertion failed at {w_path}:4 in ensure_neg",
                f"  #0 ensure_neg ({w_path}:4)",
                f"  #1 check_{idx} ({w_path}:{sites[idx]})",
                f"  #2 main ({w_path}:{calls[idx]})",
            ]
            check(
                rr.returncode == 101 and rr.stderr.splitlines() == want,
                f"AArch64 multi-byte ULEB128 & zigzag delta exact for check_{idx}",
                rr.stderr,
            )

        # Multi-file package (tests 4B descriptor boundary files[last] -> funcs[0] -> sentinel)
        mpkg = td / "mfpkg"
        (mpkg / "src").mkdir(parents=True)
        (mpkg / "sweat.json").write_text('{"name":"mfpkg","version":"0.1.0","src":"src"}\n')
        f_deep = mpkg / "src" / "deep.swt"
        f_mid = mpkg / "src" / "mid.swt"
        f_main = mpkg / "src" / "main.swt"
        f_deep.write_text("module mfpkg.deep\npub fn boom(n: Int) -> Int {\n  assert n > 10\n  n\n}\n")
        f_mid.write_text("module mfpkg.mid\nuse mfpkg.deep (boom)\npub fn relay(n: Int) -> Int {\n  boom(n - 1)\n}\n")
        f_main.write_text("module mfpkg.main\nuse mfpkg.mid (relay)\nfn main() -> Unit {\n  let _ = relay(5)\n}\n")
        mpkg_exe = td / "mfpkg_a64"
        check(build_a64(compiler, mpkg, mpkg_exe, ["--release", "--strip"]).returncode == 0,
              "AArch64 multi-file package builds")
        rmf = run_a64(mpkg_exe)
        want_mf = [
            f"panic: assertion failed at {f_deep}:3 in boom",
            f"  #0 boom ({f_deep}:3)",
            f"  #1 relay ({f_mid}:4)",
            f"  #2 main ({f_main}:4)",
        ]
        check(
            rmf.returncode == 101 and rmf.stderr.splitlines() == want_mf,
            "AArch64 multi-file package resolves all 3 file names + last func via 4B descriptors",
            rmf.stderr,
        )

        # ------------------------------------------------------------------
        # 4. Incremental SWLN parity, including the actual cache representation
        # ------------------------------------------------------------------
        print("\n=== 4. Incremental SWLN Relink Parity ===")
        ipkg = td / "incpkg"
        (ipkg / "src").mkdir(parents=True)
        (ipkg / "sweat.json").write_text('{"name":"incpkg","version":"0.1.0","src":"src"}\n')
        f_work = ipkg / "src" / "work.swt"
        f_imain = ipkg / "src" / "main.swt"
        f_imain.write_text(
            "module incpkg.main\n"
            "use incpkg.work (compute)\n"
            "use std.env (arg_view)\n"
            "use std.io (println)\n"
            "fn main() io {\n"
            "  let a = arg_view(1usize) else { return }\n"
            "  let v = a.parse_int().unwrap_or(0)\n"
            "  println(\"{compute(v)}\")\n"
            "}\n"
        )
        # Change a call-free body, a trapping caller and finally both. The
        # second change to each body must find the *updated* mangled name.
        edits = [
            ("cold", 121, 221, 0, b"\x7fELF"),
            ("leaf", 121, 222, 0, b"SWDELTA1"),
            ("caller", 122, 222, 0, b"SWDELTA1"),
            ("both", 123, 223, 0, b"SWDELTA1"),
            ("shift", 124, 223, 15, b"\x7fELF"),
            ("restore", 121, 222, 0, None),
        ]
        for target, runner in [("aarch64", [QEMU_A64]), ("x86_64", [])]:
            for mode, extra in [("strip", ["--strip"]), ("debug", [])]:
                cache = td / f"cache-{target}-{mode}"
                cmd = [compiler, "build", str(ipkg), "--target", target, "--no-opt", *extra]
                inc_exe, clean = td / "inc", td / "clean"
                for edit, add, mask, shift, magic in edits:
                    label = f"{target} {mode} {edit}"
                    f_work.write_text(
                        "module incpkg.work\n" + "\n" * shift +
                        "@inline(never)\npub fn compute(n: Int) -> Int {\n"
                        "  if n < 0 {\n    assert false\n  }\n"
                        # Parallel initialization creates a hygienic temporary.
                        # The partial parse omits main.swt, so its package-wide
                        # node numbers differ from a clean build.
                        f"  var a, b = helper(n), {add}; a + b\n}}\n"
                        # An intervening method has a function ordinal of its own.
                        # Its body flag shares a bit with top-level dispatch arms.
                        "pub struct Local { pub n: Int }\n"
                        "impl Local { pub fn value(ref self) -> Int { self.n } }\n"
                        f"fn helper(n: Int) -> Int {{ n ^ {mask} }}\n"
                    )
                    objects = cache / "obj"
                    before = set(objects.glob("*.bin"))
                    inc_exe.unlink(missing_ok=True)
                    inc = run_cmd([*cmd, "--incremental", "--cache-dir", str(cache), "-o", str(inc_exe)], cwd=ipkg)
                    fresh = run_cmd([*cmd, "--no-cache", "-o", str(clean)], cwd=ipkg)
                    check(inc.returncode == fresh.returncode == 0 and inc_exe.read_bytes() == clean.read_bytes(),
                          f"{label}: clean binary parity", inc.stderr + fresh.stderr)
                    new = [p.read_bytes() for p in set(objects.glob("*.bin")) - before]
                    correct = not new if magic is None else len(new) == 1 and new[0].startswith(magic)
                    check(correct, f"{label}: expected cache object {magic or 'already present'}",
                          repr([data[:8] for data in new]))
                    r = run_cmd([*runner, str(inc_exe), "7"])
                    p = run_cmd([*runner, str(inc_exe), "-1"])
                    check(r.returncode == 0 and r.stdout.strip() == str((7 ^ mask) + add),
                          f"{label}: edited value", r.stdout + r.stderr)
                    check(p.returncode == 101 and f"{f_work}:{5 + shift} in compute" in p.stderr,
                          f"{label}: panic location", p.stderr)

        check_layout_edits(compiler, ipkg, "x86_64", [])
        check_layout_edits(compiler, ipkg, "aarch64", [QEMU_A64])
        check_wide_edit(compiler, ipkg)

        # ------------------------------------------------------------------
        # 5. Stripped AArch64 Compiler Size Drop & examples/hello Invariants
        # ------------------------------------------------------------------
        print("\n=== 5. Stripped AArch64 Compiler Size Drop & examples/hello Invariants ===")
        comp_a64 = td / "sweat_compiler_a64"
        bc = build_a64(compiler, ROOT / "compiler", comp_a64, ["--release", "--strip"])
        check(bc.returncode == 0, "Stripped AArch64 compiler builds cleanly", bc.stderr)
        if bc.returncode == 0:
            sz = comp_a64.stat().st_size
            mib = sz / (1024 * 1024)
            ok_celf, err_celf = assert_zero_libc_pie(comp_a64)
            check(ok_celf, "Stripped AArch64 compiler passes zero-libc PIE ELF invariants", err_celf)
            check(
                sz <= int(20.3 * 1024 * 1024),
                f"Stripped AArch64 compiler size {sz:,} B ({mib:.2f} MiB) <= 20.30 MiB (down from 23,690,048 B / 22.59 MiB)",
            )
            c_swln = parse_swln_from_elf(comp_a64)
            check(
                c_swln is not None and c_swln["total_size"] <= int(1.8 * 1024 * 1024),
                f"Stripped AArch64 compiler SWLN table compact: {c_swln['total_size'] if c_swln else -1:,} B "
                f"({(c_swln['total_size'] / (1024 * 1024)) if c_swln else -1:.2f} MiB) <= 1.80 MiB "
                f"(stream={c_swln['stream_len'] if c_swln else -1:,} B, inls={c_swln['inl_cnt'] if c_swln else -1:,})",
            )

        # Wide-branch (>1 MiB AArch64 binary) panic backtrace verification
        wb_lines = ["module a64_wide_br", "use std.io (println)"]
        for ci in range(40):
            chunk = f"C{ci:02d}_" + ("Z" * 28000)
            wb_lines.append(f'fn chunk_{ci}() -> String {{ "{chunk}" }}')
        wb_lines.extend([
            "@inline(always)",
            "fn wb_leaf(x: Int) -> Int {",
            "  assert x > 0",
            "  x",
            "}",
            "@inline(never)",
            "fn wb_caller(x: Int) -> Int {",
            "  wb_leaf(x)",
            "}",
            "fn main() io -> Unit {",
            "  var total: USize = 0usize",
        ])
        for ci in range(40):
            wb_lines.append(f"  total += chunk_{ci}().len()")
        wb_lines.extend([
            "  if total == 0usize { println(\"{total}\") }",
            "  let _ = wb_caller(0)",
            "}",
        ])
        wb_path = td / "wide_br.swt"
        wb_path.write_text("\n".join(wb_lines) + "\n")
        wb_exe = td / "wide_br_a64"
        wb_b = build_a64(compiler, wb_path, wb_exe, ["--release", "--strip"])
        check(wb_b.returncode == 0, "AArch64 wide-branch (>1 MiB) binary builds", wb_b.stderr)
        if wb_b.returncode == 0:
            check(wb_exe.stat().st_size > 1048576,
                  f"AArch64 wide-branch binary exceeds 1 MiB ({wb_exe.stat().st_size:,} B)")
            rwb = run_a64(wb_exe)
            leaf_line = 2 + 40 + 3
            caller_line = 2 + 40 + 8
            main_line = 2 + 40 + 11 + 40 + 2
            want_wb = [
                f"panic: assertion failed at {wb_path}:{leaf_line} in wb_leaf",
                f"  #0 wb_leaf ({wb_path}:{leaf_line})",
                f"  #1 wb_caller ({wb_path}:{caller_line})",
                f"  #2 main ({wb_path}:{main_line})",
            ]
            check(
                rwb.returncode == 101 and rwb.stderr.splitlines() == want_wb,
                "AArch64 wide-branch (>1 MiB) panic backtrace resolves exact inline + caller frames",
                rwb.stderr,
            )

        hello_src = ROOT / "examples" / "hello"
        h_x64 = td / "hello_x64"
        h_a64 = td / "hello_a64"
        check(build_x64(compiler, hello_src, h_x64, ["--release", "--strip"]).returncode == 0, "hello x64 builds")
        check(build_a64(compiler, hello_src, h_a64, ["--release", "--strip"]).returncode == 0, "hello a64 builds")
        sz_hx = h_x64.stat().st_size
        sz_ha = h_a64.stat().st_size
        check(sz_hx == 840 and b"SWLN" not in h_x64.read_bytes(), f"examples/hello x86-64 == exact 840 B, 0 SWLN (got {sz_hx} B)")
        check(sz_ha == 792 and b"SWLN" not in h_a64.read_bytes(), f"examples/hello AArch64 == exact 792 B, 0 SWLN (got {sz_ha} B)")
        rh = run_a64(h_a64)
        check(rh.returncode == 0 and rh.stdout == "Hello, world!\n", "examples/hello AArch64 runs under QEMU", rh.stdout)

    print(f"\nSUMMARY: {PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
