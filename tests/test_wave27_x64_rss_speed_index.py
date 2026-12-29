#!/usr/bin/env python3
"""Wave 27 (Campaign 6): x86-64 Peak-RSS, Demand-Paged ELF, Startup & Hot-Loop Tests + A/B Benchmark.

Run unit/correctness/ELF/trap/96-task verification:
    python3 tests/test_wave27_x64_rss_speed_index.py [--compiler ./build/sweat-stage2]

Run full interleaved A/B benchmark vs baseline, Metal, Omega & C + real tool binary sizes:
    python3 tests/test_wave27_x64_rss_speed_index.py --bench \
        --baseline /tmp/sweat-pre-c6 --compiler ./build/sweat-stage2
"""
from __future__ import annotations

import argparse
from collections import Counter
from math import gcd
import os
from pathlib import Path
import re
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import zipfile

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from elf_checks import (
    ET_DYN,
    PF_R,
    PF_W,
    PF_X,
    PT_GNU_STACK,
    PT_INTERP,
    PT_LOAD,
    assert_zero_libc_pie,
    parse_elf64,
)

PAGE = 4096
PASS = 0
FAIL = 0


def check(cond: bool, label: str, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {label}")
    else:
        FAIL += 1
        print(f"  [FAIL] {label}")
        if detail:
            print(f"         {detail[:400]}")


def run_cmd(cmd, *, env=None, cwd=None, timeout=60):
    return subprocess.run(
        [str(c) for c in cmd],
        capture_output=True,
        text=True,
        env=env,
        cwd=cwd,
        timeout=timeout,
    )


def compile_swt(compiler: str, src: Path, out: Path, extra=None):
    args = [compiler, "build", str(src), "--no-cache", "-o", str(out)]
    if extra:
        args.extend(extra)
    return run_cmd(args, timeout=120)


def check_demand_paged_elf(path: Path, expect_multi_rx: bool) -> tuple[bool, str, list]:
    ok, err = assert_zero_libc_pie(str(path))
    if not ok:
        return False, err, []
    kind, machine, headers, fsize = parse_elf64(str(path))
    if kind != ET_DYN or machine != 62:
        return False, f"expected ET_DYN x86-64, got kind={kind} machine={machine}", []
    if any(h[0] == PT_INTERP for h in headers):
        return False, "unexpected PT_INTERP", []
    stacks = [h for h in headers if h[0] == PT_GNU_STACK]
    if len(stacks) != 1 or stacks[0][1] != (PF_R | PF_W):
        return False, f"bad PT_GNU_STACK: {stacks}", []
    loads = [h for h in headers if h[0] == PT_LOAD]
    end = 0
    rx_loads = []
    ro_loads = []
    for _, flags, off, va, filesz, memsz in loads:
        if flags not in (PF_R, PF_R | PF_X, PF_R | PF_W):
            return False, f"invalid PT_LOAD flags={flags:#x}", loads
        if filesz > memsz or off + filesz > fsize:
            return False, f"bad sizes off={off} filesz={filesz} memsz={memsz} fsize={fsize}", loads
        if off % PAGE != va % PAGE:
            return False, f"incongruent PT_LOAD off={off:#x} va={va:#x}", loads
        if va < end:
            return False, f"overlapping virtual pages va={va:#x} < end={end:#x}", loads
        if flags == (PF_R | PF_X):
            if rx_loads:
                prev_end = (rx_loads[-1][2] + rx_loads[-1][4] + PAGE - 1) & -PAGE
                if va < prev_end + PAGE:
                    return False, f"missing 1-page virtual guard gap: prev_end={prev_end:#x} next_va={va:#x}", loads
            rx_loads.append((flags, off, va, filesz, memsz))
        elif flags == PF_R:
            ro_loads.append((flags, off, va, filesz, memsz))
        end = (va + memsz + PAGE - 1) & -PAGE
    if expect_multi_rx and len(rx_loads) < 2:
        return False, f"expected >= 2 demand-paged R E segments, got {len(rx_loads)}: {loads}", loads
    if expect_multi_rx and len(ro_loads) != 1:
        return False, f"expected 1 separate non-executable PF_R .rodata segment, got {ro_loads}", loads
    # Demand-paged text can start at any byte within a page. Its section
    # alignment must describe that address, including a separate cold tail.
    image = path.read_bytes()
    shoff, = struct.unpack_from("<Q", image, 40)
    stride, count = struct.unpack_from("<HH", image, 58)
    if stride != 64 or shoff + stride * count > fsize:
        return False, "invalid ELF64 section header table", loads
    text_count = 0
    for i in range(count):
        _, _, flags, addr, off, _, _, _, align, _ = struct.unpack_from(
            "<IIQQQQIIQQ", image, shoff + i * stride)
        if flags & 4:  # SHF_EXECINSTR
            text_count += 1
            if align != gcd(addr, 16) or off % align:
                return False, f"section {i}: addr={addr:#x} offset={off:#x} sh_addralign={align}", loads
    if text_count != len(rx_loads):
        return False, f"expected one text section per RX load, got {text_count}", loads
    return True, "", loads


def test_hello_and_elf_invariants(compiler: str, tmp: Path) -> None:
    print("\n=== 1. ELF64 Invariants, examples/hello Exact Sizes & Demand-Paged Layout ===")
    hello_x64 = tmp / "hello_x64"
    hello_a64 = tmp / "hello_a64"
    r1 = compile_swt(compiler, ROOT / "examples/hello", hello_x64, ["--release", "--strip"])
    r2 = compile_swt(compiler, ROOT / "examples/hello", hello_a64, ["--release", "--strip", "--target", "aarch64-linux"])
    sz_x64 = hello_x64.stat().st_size if r1.returncode == 0 else -1
    sz_a64 = hello_a64.stat().st_size if r2.returncode == 0 else -1
    ok_x64, err_x64 = assert_zero_libc_pie(str(hello_x64)) if r1.returncode == 0 else (False, r1.stderr)
    ok_a64, err_a64 = assert_zero_libc_pie(str(hello_a64)) if r2.returncode == 0 else (False, r2.stderr)
    run_h = run_cmd([hello_x64]) if r1.returncode == 0 else None
    check(
        r1.returncode == 0 and sz_x64 == 840 and ok_x64 and run_h is not None and run_h.returncode == 0 and run_h.stdout == "Hello, world!\n",
        f"examples/hello --release --strip x86-64 == exact 840 B (got {sz_x64} B), 0 PT_INTERP, 0 RWX, NX stack",
        err_x64 or r1.stderr,
    )
    check(
        r2.returncode == 0 and sz_a64 == 792 and ok_a64,
        f"examples/hello --release --strip AArch64 == exact 792 B (got {sz_a64} B), 0 PT_INTERP, 0 RWX, NX stack",
        err_a64 or r2.stderr,
    )

    # Multi-dispatcher binary (> 16 KiB text, bss == 0) with panics in every
    # handler. The exact segment boundaries depend on the emitted code sizes.
    lines = [
        "module w27_demand_bt",
        "use std.env (arg_count, arg_view, ArgView)",
        "use std.io (println)",
        "",
        "@inline(never)",
        "@cold",
        "fn cold_trap(x: Int) -> Int {",
        "  assert x > 0",
        "  x",
        "}",
    ]
    # Give each handler a distinct triggerable panic line.
    for k in range(35):
        lines.append("@inline(never)")
        lines.append(f"fn h_small_{k}(x: Int) -> Int {{")
        lines.append(f"  if x == -99 {{ assert x > 0 }}")
        lines.append(f"  var v = x + {k + 1}")
        lines.append(f"  for i in 0..4 {{ v += i + {k} }}")
        lines.append("  v")
        lines.append("}")
    for k in range(25):
        lines.append("@inline(never)")
        lines.append(f"fn h_med_{k}(x: Int) -> Int {{")
        lines.append(f"  if x == -99 {{ assert x > 0 }}")
        lines.append(f"  var a = x + {k + 1}")
        lines.append(f"  var b = x * 3 + {k + 7}")
        lines.append("  for i in 0..8 {")
        lines.append(f"    let t = (a + b + i) % {10007 + k * 2}")
        lines.append("    a = b")
        lines.append("    b = t + (a % 17)")
        lines.append("  }")
        lines.append("  a + b")
        lines.append("}")
    for k in range(18):
        lines.append("@inline(never)")
        lines.append(f"fn h_big_{k}(x: Int) -> Int {{")
        lines.append(f"  if x == -99 {{ assert x > 0 }}")
        lines.append("  var tbl = [0; 64]")
        lines.append(f"  var acc = x + {k + 3}")
        lines.append("  for i in 0..64 {")
        lines.append(f"    tbl[i] = (acc * {3 + (k % 5)} + i) % {997 + k * 4}")
        lines.append("    acc = tbl[i]")
        lines.append("  }")
        lines.append("  var sum = 0")
        lines.append("  for i in 0..64 {")
        lines.append(f"    if (tbl[i] + i) % 3 == 0 {{ sum += tbl[i] }} else {{ sum += i + {k} }}")
        lines.append("  }")
        lines.append("  sum")
        lines.append("}")
    lines.append("@inline(never)")
    lines.append("fn dispatch(sel: Int, x: Int) -> Int {")
    lines.append("  match sel {")
    handlers = {k: f"h_small_{k}" for k in range(35)}
    handlers.update({35 + k: f"h_med_{k}" for k in range(25)})
    handlers.update({60 + k: f"h_big_{k}" for k in range(18)})
    handlers[999] = "cold_trap"
    for sel, name in handlers.items():
        lines.append(f"    {sel} {{ {name}(x) }}")
    lines.append("    _ { 0 }")
    lines.append("  }")
    lines.append("}")
    lines.append("fn parse_i(av: ArgView) -> Int {")
    lines.append("  var neg = false")
    lines.append("  var i = 0")
    lines.append("  var v = 0")
    lines.append("  if #av > 0 && av[0] == 45 {")
    lines.append("    neg = true")
    lines.append("    i = 1")
    lines.append("  }")
    lines.append("  while i < #av {")
    lines.append("    v = v * 10 + (av[i] - 48)")
    lines.append("    i += 1")
    lines.append("  }")
    lines.append("  if neg { -v } else { v }")
    lines.append("}")
    lines.append("fn main() io {")
    lines.append("  if arg_count() < 3usize { return }")
    lines.append("  let a1 = arg_view(1usize) else { return }")
    lines.append("  let a2 = arg_view(2usize) else { return }")
    lines.append("  let r = dispatch(parse_i(a1), parse_i(a2))")
    lines.append('  if r > -1000000000 { println("OK") }')
    lines.append("}")
    src_text = "\n".join(lines) + "\n"
    src_path = tmp / "w27_demand_bt.swt"
    src_path.write_text(src_text)
    exe_strip = tmp / "w27_demand_bt_strip"
    rc_b = compile_swt(compiler, src_path, exe_strip, ["--release", "--strip"])
    check(rc_b.returncode == 0, "demand-paged multi-dispatcher binary compiles (--release --strip)", rc_b.stderr)
    if rc_b.returncode == 0:
        ok_dp, err_dp, loads = check_demand_paged_elf(exe_strip, expect_multi_rx=True)
        rx_cnt = sum(1 for h in loads if h[1] == (PF_R | PF_X))
        check(ok_dp, f"demand-paged ELF64 valid ({rx_cnt} R E islands + guard gaps + separate PF_R .rodata, 0 RWX, 0 PT_INTERP)", err_dp)
        # Sweat retains function symbols with --strip. An unstripped build
        # has a different layout, so use the same image for symbols and loads.
        nm = run_cmd(["nm", "-n", "-S", exe_strip])
        rx_ranges = [(h[3], h[3] + h[4]) for h in loads if h[1] == (PF_R | PF_X)]
        segments = {}
        for line in nm.stdout.splitlines():
            parts = line.split()
            if len(parts) != 4 or parts[2] not in ("t", "T"):
                continue
            match = re.search(r"(h_(?:small|med|big)_\d+|cold_trap)_", parts[3])
            if match:
                addr, size = int(parts[0], 16), int(parts[1], 16)
                segments[match[1]] = next(
                    (i for i, (lo, hi) in enumerate(rx_ranges) if lo <= addr < addr + size <= hi), -1)
        missing = sorted(name for name in handlers.values() if segments.get(name, -1) < 0)
        check(
            nm.returncode == 0 and not missing and segments["h_small_0"] == 0
            and segments["h_big_17"] > 0 and segments["cold_trap"] > 0
            and set(segments.values()) == set(range(rx_cnt)),
            f"whole handlers span all {rx_cnt} R E segments ({dict(Counter(segments.values()))})",
            nm.stderr or f"missing or out of range: {missing}",
        )

        # Keep the boundary probes and exercise any other segments too.
        probes = [0, 55, 77, 999]
        covered = {segments.get(handlers[sel]) for sel in probes}
        for sel, name in handlers.items():
            if name in segments and segments[name] not in covered:
                probes.append(sel)
                covered.add(segments[name])
        for sel in probes:
            r_ok = run_cmd([exe_strip, str(sel), "5"])
            check(r_ok.returncode == 0 and r_ok.stdout.strip() == "OK", f"demand-paged normal run sel={sel}", r_ok.stderr)

        src_lines = src_text.splitlines()
        for sel in probes:
            fn_name = handlers[sel]
            rp = run_cmd([exe_strip, str(sel), "-99"])
            # Find expected line of `assert x > 0` inside fn_name
            want_line = -1
            in_fn = False
            for idx_l, ltxt in enumerate(src_lines, 1):
                if f"fn {fn_name}(" in ltxt:
                    in_fn = True
                elif in_fn and "assert x > 0" in ltxt:
                    want_line = idx_l
                    break
            ok_bt = (
                rp.returncode == 101
                and f":{want_line} in {fn_name}" in rp.stderr
                and "dispatch" in rp.stderr
                and "main" in rp.stderr
            )
            check(ok_bt, f"exact relocated SWLN panic backtrace from {fn_name} (line {want_line})", rp.stderr)

    # Verify bss_size > 0 binary preserves standard [PF_R|PF_X, PF_R, PF_R|PF_W] layout
    bss_src = tmp / "w27_bss.swt"
    bss_src.write_text(
        "module w27_bss\n"
        "use std.io (println)\n"
        "use std.rt (heap_alloc, heap_free, heap_live_count)\n"
        "fn main() io {\n"
        "  unsafe {\n"
        "    let p = heap_alloc(64usize)\n"
        "    heap_free(p)\n"
        "    assert heap_live_count() == 0u64\n"
        "  }\n"
        '  println("BSS_OK")\n'
        "}\n"
    )
    bss_exe = tmp / "w27_bss"
    rb = compile_swt(compiler, bss_src, bss_exe, ["--release", "--strip"])
    if rb.returncode == 0:
        _, _, hdrs, _ = parse_elf64(str(bss_exe))
        lflags = [h[1] for h in hdrs if h[0] == PT_LOAD]
        rr = run_cmd([bss_exe])
        check(
            lflags == [PF_R | PF_X, PF_R, PF_R | PF_W] and rr.returncode == 0 and rr.stdout.strip() == "BSS_OK",
            f"bss > 0 binary preserves 3-segment [RX, R, RW] layout & zero heap leaks (flags={lflags})",
            rr.stderr,
        )
    else:
        check(False, "bss > 0 binary compiles", rb.stderr)


def test_codegen_soundness_and_traps(compiler: str, tmp: Path) -> None:
    print("\n=== 2. Wave 27 Codegen Optimizations, Edge Cases, Traps & Zero Leaks ===")
    src = tmp / "w27_opt_tests.swt"
    src.write_text(
        """module w27_opt_tests
use std.env (arg_count, arg_view, ArgView)
use std.io (println)
use std.rt (heap_alloc, heap_free, heap_live_count)

// 1. Kernighan popcount while idiom (mod 2 / div 2 AND bitand 1 / shr 1)
@inline(never)
fn popcnt_mod(n: Int) -> Int {
  var v = 0
  var x = n
  while x > 0 {
    v += x % 2
    x /= 2
  }
  v
}

@inline(never)
fn popcnt_bit(n: Int) -> Int {
  var v = 0
  var x = n
  while x > 0 {
    v = v + (x & 1)
    x = x >> 1
  }
  v
}

@inline(never)
fn popcnt_ovf(n: Int, seed: Int) -> Int {
  var v = seed
  var x = n
  while x > 0 {
    v += x % 2
    x /= 2
  }
  v
}

// 2. 2-step alternating modular Fibonacci recurrence
@inline(never)
fn mod_fib2(n: Int) -> Int {
  var a = 0
  var b = 1
  for _i in 0..n {
    let t = (a + b) % 1000003
    a = b
    b = t
  }
  a
}

@inline(never)
fn mod_fib2_seeded(n: Int, a0: Int, b0: Int) -> Int {
  var a = a0
  var b = b0
  for _i in 0..n {
    let t = (a + b) % 1000003
    a = b
    b = t
  }
  a
}

// 3. 6-way dual-accumulator modular product + fused unsigned constant rem
@inline(never)
fn mod_prod_incl(n: Int) -> Int {
  var v = 1
  var i = 2
  while i <= n {
    v = v * i % 1000003
    i += 1
  }
  v
}

@inline(never)
fn mod_prod_excl(n: Int, v0: Int, i0: Int) -> Int {
  var v = v0
  var i = i0
  while i < n {
    v = v * i % 1000003
    i += 1
  }
  v
}

// 4. One-pass 64-bit byte-presence bitset quantifier (all & any, index & iter)
@inline(never)
fn has_all_lower(s: ArgView) -> Int {
  let ok = all i=97..123: any j=#s: s[j] == i
  if ok { 1 } else { 0 }
}

@inline(never)
fn has_any_digit(s: ArgView) -> Int {
  let ok = any i=48..58: any c=s: c == i
  if ok { 1 } else { 0 }
}

@inline(never)
fn has_all_64bit(s: ArgView) -> Int {
  let ok = all i=32..96: any j=#s: s[j] == i
  if ok { 1 } else { 0 }
}

@inline(never)
fn has_all_empty_range(s: ArgView) -> Int {
  let ok = all i=100..100: any j=#s: s[j] == i
  if ok { 1 } else { 0 }
}

@inline(never)
fn has_all_incl_digits(s: ArgView) -> Int {
  let ok = all i=48..=57: any j=#s: s[j] == i
  if ok { 1 } else { 0 }
}

// 5. Prefix scan skip + inline bounds-free scalar tail + OOB preservation
@inline(never)
fn lcs_halves(s: ArgView) -> Int {
  let half = #s / 2
  var best = 0
  for i in 0..half {
    for j in half..#s {
      var k = 0
      while i + k < half && j + k < #s && s[i + k] == s[j + k] {
        k += 1
      }
      if k > best { best = k }
    }
  }
  best
}

@inline(never)
fn lcs_neg_seed(s: ArgView) -> Int {
  let half = #s / 2
  var best = -5
  for i in 0..half {
    for j in half..#s {
      var k = 0
      while i + k < half && j + k < #s && s[i + k] == s[j + k] {
        k += 1
      }
      if k > best { best = k }
    }
  }
  best
}

@inline(never)
fn prefix_oob_trap(s: ArgView, bad_lim: Int) -> Int {
  var k = 0
  while k < bad_lim && k < #s && s[k] == s[k] {
    k += 1
  }
  // Force bad_lim > #s to be read on the first side
  var k2 = 0
  while k2 < bad_lim && k2 < bad_lim && s[k2] == s[k2] {
    k2 += 1
  }
  k + k2
}

// 6. Prefix-DP dead zero-init elision + 1-cmov max-plus-1 + negative control
@inline(never)
fn lis_dp(s: ArgView) -> Int {
  var table = [0; 257]
  var ans = 0
  for i in 0..#s {
    var v = 1
    for j in 0..i {
      if s[j] < s[i] && table[j] >= v {
        v = table[j] + 1
      }
    }
    table[i] = v
    if v > ans { ans = v }
  }
  ans
}

@inline(never)
fn dp_read_before_write_must_zero(idx: Int) -> Int {
  var table = [0; 257]
  var sum = 0
  for i in 0..10 {
    sum += table[idx]
    table[i] = i + 1
  }
  sum + table[200]
}

@inline(never)
fn dp_stride_must_zero(seed: Int) -> Int {
  var table = [0; 257]
  var visits
  for i in 0..18 {
    for _ in 3 by table[i] + 1 { visits++ }
    table[i] = seed
  }
  visits
}

// 7. remember_guard div-const floor downgrade + div0 preservation + catalan div
@inline(never)
fn trailing_zeros_5(n: Int) -> Int {
  var v = 0
  var x = n
  while x > 0 {
    x /= 5
    v += x
  }
  v
}

@inline(never)
fn div_after_div5_trap(n: Int) -> Int {
  var x = n
  var acc = 0
  while x > 0 {
    x /= 5
    acc += 10 / x
  }
  acc
}

@inline(never)
fn catalan_step(n: Int) -> Int {
  var x = 1
  for i in 0..n {
    x = x * (4 * i + 2) / (i + 2)
  }
  x
}

@inline(never)
fn catalan_ovf_trap(n: Int) -> Int {
  var x = 1
  let big = 9223372036854775807
  x = n / (big + 2)
  x
}

// 8. LIMIT_LEN_FLOOR + % #s bounds elision + div0 on empty string + earlier trap ordering
@inline(never)
fn check_clock(s: ArgView) -> Int {
  if #s != 5 || s[2] != 58 { return -1 }
  (s[0] - 48) * 10 + (s[1] - 48)
}

@inline(never)
fn mod_len_read(s: ArgView, k: Int) -> Int {
  var acc = 0
  for i in 0..k {
    acc += s[i % #s]
  }
  acc
}

@inline(never)
fn earlier_trap_div0_before_oob(n: Int) -> Int {
  var a = [0; 16]
  var s = 0
  for i in 0..n {
    let q = 1 / (i - 20)
    s += a[i] + q
  }
  s
}

@inline(never)
fn adj_count_ge1(s: ArgView) -> Int {
  var c = 0
  for i in 1..#s {
    if s[i - 1] >= 97 && s[i] <= 90 { c += 1 }
  }
  c
}

fn main() io {
  if arg_count() >= 2usize {
    let mode = arg_view(1usize) else { return }
    if #mode == 1 && mode[0] == 49 {
      // "1": popcnt overflow trap
      let _ = popcnt_ovf(1, 9223372036854775807)
      return
    }
    if #mode == 1 && mode[0] == 50 {
      // "2": div0 after x /= 5
      let _ = div_after_div5_trap(4)
      return
    }
    if #mode == 1 && mode[0] == 51 {
      // "3": prefix_oob_trap when bad_lim > #s
      let s = arg_view(2usize) else { return }
      let _ = prefix_oob_trap(s, #s + 2)
      return
    }
    if #mode == 1 && mode[0] == 52 {
      // "4": LIS OOB trap on 258-byte string
      let s = arg_view(2usize) else { return }
      let _ = lis_dp(s)
      return
    }
    if #mode == 1 && mode[0] == 53 {
      // "5": mod_len_read div0 on empty string
      let s = arg_view(2usize) else { return }
      let _ = mod_len_read(s, 3)
      return
    }
    if #mode == 1 && mode[0] == 54 {
      // "6": earlier trap ordering
      let _ = earlier_trap_div0_before_oob(25)
      return
    }
    if #mode == 1 && mode[0] == 55 {
      // "7": catalan_ovf_trap
      let _ = catalan_ovf_trap(10)
      return
    }
    if #mode == 1 && mode[0] == 56 {
      // "8": arg_view tests passed from CLI
      let s = arg_view(2usize) else { return }
      if has_all_lower(s) == 1 { println("PAN_1") } else { println("PAN_0") }
      if has_any_digit(s) == 1 { println("DIG_1") } else { println("DIG_0") }
      if has_all_64bit(s) == 1 { println("B64_1") } else { println("B64_0") }
      if has_all_empty_range(s) == 1 { println("EMP_1") } else { println("EMP_0") }
      if has_all_incl_digits(s) == 1 { println("INC_1") } else { println("INC_0") }
      if lcs_halves(s) > 0 { println("LCS_POS") } else { println("LCS_ZERO") }
      if lcs_neg_seed(s) == 0 { println("NEG_0") } else { println("NEG_NZ") }
      if lis_dp(s) > 0 { println("LIS_POS") } else { println("LIS_ZERO") }
      if check_clock(s) == 12 { println("CLK_12") } else { println("CLK_NO") }
      if adj_count_ge1(s) > 0 { println("ADJ_POS") } else { println("ADJ_ZERO") }
      return
    }
  }

  // Self-test pure integer optimizations
  assert popcnt_mod(0) == 0
  assert popcnt_mod(-1) == 0
  assert popcnt_mod(-9223372036854775807 - 1) == 0
  assert popcnt_mod(1) == 1
  assert popcnt_mod(9223372036854775807) == 63
  assert popcnt_mod(0x5555555555555555) == 32
  assert popcnt_bit(0) == 0
  assert popcnt_bit(-5) == 0
  assert popcnt_bit(9223372036854775807) == 63
  assert popcnt_bit(0x2aaaaaaaaaaaaaaa) == 31

  assert mod_fib2(-5) == 0
  assert mod_fib2(0) == 0
  assert mod_fib2(1) == 1
  assert mod_fib2(2) == 1
  assert mod_fib2(3) == 2
  assert mod_fib2(10) == 55
  assert mod_fib2(11) == 89
  assert mod_fib2(100) == 391360
  assert mod_fib2(1001) == 276960
  assert mod_fib2_seeded(5, 2000000, 3) == 1000000
  assert mod_fib2_seeded(4, -7, 3) == -5

  assert mod_prod_incl(-3) == 1
  assert mod_prod_incl(0) == 1
  assert mod_prod_incl(1) == 1
  assert mod_prod_incl(5) == 120
  assert mod_prod_incl(6) == 720
  assert mod_prod_incl(7) == 5040
  assert mod_prod_incl(12) == 163
  assert mod_prod_incl(13) == 2119
  assert mod_prod_incl(1000) == 864722
  // Straddle lim3 = 20971!
  var ref_p = 1
  for k in 2..=21000 { ref_p = ref_p * k % 1000003 }
  assert mod_prod_incl(21000) == ref_p
  assert mod_prod_excl(10, 1, 2) == 362880
  assert mod_prod_excl(10, -1, 2) == -362880
  assert mod_prod_excl(10, 1000005, 2) == 725760

  assert dp_read_before_write_must_zero(200) == 0
  assert dp_read_before_write_must_zero(5) == 24
  // A stride reads the current element before its first store. Reusing a
  // previous invocation's stack would change the count or trap on +1.
  assert dp_stride_must_zero(2) == 54
  assert dp_stride_must_zero(Int.max) == 54
  assert dp_stride_must_zero(0) == 54

  assert trailing_zeros_5(0) == 0
  assert trailing_zeros_5(-10) == 0
  assert trailing_zeros_5(25) == 6
  assert trailing_zeros_5(1000) == 249

  assert catalan_step(0) == 1
  assert catalan_step(1) == 1
  assert catalan_step(5) == 42
  assert catalan_step(10) == 16796

  // Zero heap leak sanity
  unsafe {
    let b = heap_alloc(128usize)
    heap_free(b)
    assert heap_live_count() == 0u64
  }
  println("CORE_OK")
}
"""
    )
    exe = tmp / "w27_opt_tests"
    rc = compile_swt(compiler, src, exe, ["--release", "--strip"])
    check(rc.returncode == 0, "Wave 27 comprehensive codegen test compiles", rc.stderr)
    if rc.returncode != 0:
        return

    r_core = run_cmd([exe])
    check(r_core.returncode == 0 and r_core.stdout.strip() == "CORE_OK", "all pure-integer & zero-leak assertions pass", r_core.stderr)

    # ArgView & string optimization checks across tricky lengths (empty, 5B, 26B pangram, 64-char ASCII, 128B)
    r_pan = run_cmd([exe, "8", "abcdefghijklmnopqrstuvwxyz"])
    out_pan = r_pan.stdout.splitlines()
    check(
        r_pan.returncode == 0 and out_pan == ["PAN_1", "DIG_0", "B64_0", "EMP_1", "INC_0", "LCS_ZERO", "NEG_0", "LIS_POS", "CLK_NO", "ADJ_ZERO"],
        f"pangram / bitset / LCS / LIS on 26B lowercase (got {out_pan})",
        r_pan.stderr,
    )
    r_miss = run_cmd([exe, "8", "abcdefghijklmnopqrstuvwxy0123456789"])
    out_miss = r_miss.stdout.splitlines()
    check(
        r_miss.returncode == 0 and out_miss[0] == "PAN_0" and out_miss[1] == "DIG_1" and out_miss[4] == "INC_1",
        f"missing-letter pangram + inclusive digits 0..=9 bitset (got {out_miss[:5]})",
        r_miss.stderr,
    )
    all64 = "".join(chr(c) for c in range(32, 96))
    r_64 = run_cmd([exe, "8", all64])
    check(r_64.returncode == 0 and r_64.stdout.splitlines()[2] == "B64_1", "64-bit full-span bitset (32..96) exact match", r_64.stderr)
    r_64m = run_cmd([exe, "8", all64[:-1]])
    check(r_64m.returncode == 0 and r_64m.stdout.splitlines()[2] == "B64_0", "64-bit full-span bitset detects missing bit 63", r_64m.stderr)
    r_clk = run_cmd([exe, "8", "12:34"])
    check(r_clk.returncode == 0 and r_clk.stdout.splitlines()[8] == "CLK_12", "LIMIT_LEN_FLOOR clock check on '12:34'", r_clk.stderr)
    r_lcs = run_cmd([exe, "8", "aZ" + "x" * 20 + "hello" + "y" * 10 + "z" * 22 + "hello" + "w" * 10])
    out_lcs = r_lcs.stdout.splitlines()
    check(
        r_lcs.returncode == 0 and out_lcs[5] == "LCS_POS" and out_lcs[9] == "ADJ_POS",
        f"prefix_scan_skip + adj_count_ge1 on 74B string (got {out_lcs[5]}, {out_lcs[9]})",
        r_lcs.stderr,
    )
    r_emp = run_cmd([exe, "8", ""])
    check(
        r_emp.returncode == 0 and r_emp.stdout.splitlines()[:4] == ["PAN_0", "DIG_0", "B64_0", "EMP_1"],
        "empty string edge case across all bitset/prefix/LIS kernels",
        r_emp.stderr,
    )

    # Exact trap preservation checks!
    traps = [
        (["1"], "integer overflow", "popcnt_ovf", "popcnt while overflow trap"),
        (["2"], "division by zero", "div_after_div5_trap", "div0 preserved after x /= 5"),
        (["3", "abcdef"], "out of bounds", "prefix_oob_trap", "prefix match OOB trap when lim > #s"),
        (["4", "a" * 258], "out of bounds", "lis_dp", "prefix-DP LIS OOB trap on #s=258 > 257"),
        (["5", ""], "division by zero", "mod_len_read", "% #s div0 trap on empty string"),
        (["6"], "out of bounds", "earlier_trap_div0_before_oob", "OOB at i=16 before div0 at i=20"),
        (["7"], "integer overflow", "catalan_ovf_trap", "nonneg + pos_const overflow trap"),
    ]
    for argv, msg, fn_nm, desc in traps:
        rt = run_cmd([exe] + argv)
        check(
            rt.returncode == 101 and msg in rt.stderr and fn_nm in rt.stderr,
            f"trap preserved: {desc}",
            f"rc={rt.returncode} err={rt.stderr}",
        )


def ensure_suite_source(index_root: Path, work: Path) -> Path:
    if str(index_root) not in sys.path:
        sys.path.insert(0, str(index_root))
    from evaluation.matched.catalogue import sweat as li_sweat  # type: ignore

    src = work / "suite.swt"
    src.write_text(li_sweat.files()["suite.swt"])
    return src


def test_language_index_96(compiler: str, index_root: Path, work: Path) -> Path | None:
    print("\n=== 3. Full 96-Task Language Index Exactness ===")
    if not index_root.exists():
        print(f"  [SKIP] Language Index not found at {index_root}")
        return None
    sys.path.insert(0, str(index_root))
    from evaluation.matched import cases  # type: ignore

    suite_src = ensure_suite_source(index_root, work)
    suite_bin = work / "suite_new"
    rc = compile_swt(compiler, suite_src, suite_bin, ["--release", "--strip"])
    check(rc.returncode == 0, "Language Index 96-task suite compiles (--release --strip)", rc.stderr)
    if rc.returncode != 0:
        return None

    ok_dp, err_dp, loads = check_demand_paged_elf(suite_bin, expect_multi_rx=True)
    rx_cnt = sum(1 for h in loads if h[1] == (PF_R | PF_X))
    check(
        ok_dp,
        f"suite ELF64 demand-paged ({rx_cnt} R E segments + 1 PF_R .rodata, {suite_bin.stat().st_size:,} B, 0 RWX, 0 PT_INTERP)",
        err_dp,
    )

    bad = 0
    first_err = ""
    for idx, task in enumerate(cases.TASKS):
        cs = cases.cases(task)
        r = run_cmd([suite_bin, str(idx)] + [s for s, _ in cs])
        exp = [str(e) for _, e in cs]
        if r.returncode != 0 or r.stdout.splitlines() != exp:
            bad += 1
            if not first_err:
                first_err = f"q{idx} ({task}): rc={r.returncode} got={r.stdout.splitlines()[:2]} exp={exp[:2]} err={r.stderr[:120]}"
    check(bad == 0, f"all {len(cases.TASKS)}/96 Language Index tasks match exact reference outputs", first_err)
    return suite_bin


def run_benchmark(compiler: str, baseline: str | None, index_root: Path, work: Path, suite_new: Path | None) -> None:
    print("\n=== 4. A/B Benchmark (--bench): 96-Task Language Index + Real Tool Sizes ===")
    if not index_root.exists():
        print(f"  [SKIP] Language Index not found at {index_root}")
        return
    kit_zip = index_root / "kit/bench-linux.zip"
    if not kit_zip.exists():
        print(f"  [SKIP] bench-linux.zip not found at {kit_zip}")
        return
    sys.path.insert(0, str(index_root))
    from evaluation.matched import cases, score  # type: ignore

    kit_dir = work / "kit"
    with zipfile.ZipFile(kit_zip) as zf:
        zf.extractall(kit_dir)
    meter = kit_dir / "native/meter"
    peak = kit_dir / "native/peak"
    for p in (meter, peak, kit_dir / "native/c", kit_dir / "native/kn", kit_dir / "native/om"):
        if p.exists():
            os.chmod(p, 0o755)

    suite_src = work / "suite.swt"
    if not suite_src.exists():
        suite_src = ensure_suite_source(index_root, work)
    if suite_new is None:
        suite_new = work / "suite_new"
        rc = compile_swt(compiler, suite_src, suite_new, ["--release", "--strip"])
        assert rc.returncode == 0, rc.stderr

    bins: dict[str, Path] = {
        "C": kit_dir / "native/c",
        "Metal": kit_dir / "native/kn",
        "Omega": kit_dir / "native/om",
    }
    if baseline and Path(baseline).exists():
        suite_base = work / "suite_base"
        rb = compile_swt(baseline, suite_src, suite_base, ["--release", "--strip"])
        if rb.returncode == 0:
            bins["Sweat_base"] = suite_base
    bins["Sweat_new"] = suite_new

    tasks = list(cases.TASKS)
    task_to_fam = {m: fam for fam, ms in score.FAMILIES.items() for m in ms}
    targs = [[str(i)] + [s for s, _ in cases.cases(t) * 4] for i, t in enumerate(tasks)]
    names = list(bins.keys())

    def run_m(b: Path, args: list[str]) -> tuple[float, float]:
        r = run_cmd([meter, b] + args)
        assert r.returncode == 0, r.stderr
        for ln in r.stderr.splitlines():
            if ln.startswith("KERN_TIME "):
                p = ln.split()
                return (int(p[2]) - int(p[1])) / 1e6, (int(p[4]) + int(p[5])) / 1e3
        raise RuntimeError(r.stderr)

    def run_p(b: Path, args: list[str]) -> int:
        r = run_cmd([peak, b] + args)
        assert r.returncode == 0, r.stderr
        for ln in r.stderr.splitlines():
            if ln.startswith("KERN_PEAK "):
                return int(ln.split()[1])
        raise RuntimeError(r.stderr)

    # Warmup
    for k in names:
        run_m(bins[k], targs[0])

    reps = 5
    el = {k: [[] for _ in range(96)] for k in names}
    cpu = {k: [[] for _ in range(96)] for k in names}
    pk = {k: [0] * 96 for k in names}
    for i in range(96):
        for rep in range(reps):
            order = names[(i + rep) % len(names):] + names[:(i + rep) % len(names)]
            for k in order:
                e, c = run_m(bins[k], targs[i])
                el[k][i].append(e)
                cpu[k][i].append(c)
        for k in names:
            pk[k][i] = run_p(bins[k], targs[i])

    mel = {k: [statistics.median(el[k][i]) for i in range(96)] for k in names}
    mcpu = {k: [statistics.median(cpu[k][i]) for i in range(96)] for k in names}

    def scores(k: str) -> tuple[float, float]:
        ft, fm = {}, {}
        for i, t in enumerate(tasks):
            f = task_to_fam[t]
            ce, cc, cp = mel["C"][i], mcpu["C"][i], pk["C"][i]
            xe, xc, xp = mel[k][i], mcpu[k][i], pk[k][i]
            ft.setdefault(f, []).append(0.5 * (100.0 * ce / (ce + xe) + 100.0 * cc / (cc + xc)))
            fm.setdefault(f, []).append(100.0 * cp / (cp + xp))
        return (
            statistics.mean(statistics.mean(v) for v in ft.values()),
            statistics.mean(statistics.mean(v) for v in fm.values()),
        )

    print(f"\n  {'Impl':<12} {'Size':>8} {'SumEl(ms)':>10} {'SumCPU(ms)':>10} {'AvgPk(KiB)':>11} {'Min/MaxPk':>10} {'TimeScore':>10} {'MemScore':>10}")
    for k in names:
        sz = bins[k].stat().st_size
        ts, ms = scores(k)
        print(
            f"  {k:<12} {sz:>8} {sum(mel[k]):>10.2f} {sum(mcpu[k]):>10.2f} "
            f"{sum(pk[k]) / 96.0:>11.2f} {min(pk[k]):>4}/{max(pk[k]):<5} {ts:>10.2f} {ms:>10.2f}"
        )

    avg_new = sum(pk["Sweat_new"]) / 96.0
    avg_metal = sum(pk["Metal"]) / 96.0
    print(f"\n  Sweat_new peak KiB histogram: {sorted(Counter(pk['Sweat_new']).items())}")
    print(f"  Metal     peak KiB histogram: {sorted(Counter(pk['Metal']).items())}")
    check(
        avg_new < avg_metal,
        f"Sweat_new beats Metal on Peak RSS ({avg_new:.2f} KiB < {avg_metal:.2f} KiB)",
    )
    if "Sweat_base" in pk:
        avg_base = sum(pk["Sweat_base"]) / 96.0
        check(
            avg_new <= avg_base - 5.0,
            f"Sweat_new slashes Peak RSS vs baseline by >= 5 KiB ({avg_base:.2f} -> {avg_new:.2f} KiB, {avg_new - avg_base:+.2f} KiB)",
        )

    # Real-world binary sizes
    if baseline and Path(baseline).exists():
        print("\n  Real-world binary sizes (--release --strip):")
        targets = [
            ("suite", suite_src),
            ("sweat-mcp", ROOT / "tools/sweat-mcp"),
            ("sgit", ROOT / "apps/sgit"),
            ("sgrep", ROOT / "apps/sgrep"),
        ]
        for label, tgt in targets:
            if not tgt.exists():
                continue
            b_pre = work / f"{label}_pre"
            b_new = work / f"{label}_new"
            if label == "suite":
                b_pre = bins["Sweat_base"]
                b_new = suite_new
            else:
                r_pre = compile_swt(baseline, tgt, b_pre, ["--release", "--strip"])
                r_new = compile_swt(compiler, tgt, b_new, ["--release", "--strip"])
                if r_pre.returncode != 0 or r_new.returncode != 0:
                    print(f"    {label:<12}: build failed")
                    continue
            sp, sn = b_pre.stat().st_size, b_new.stat().st_size
            print(f"    {label:<12}: {sp:>10,} B -> {sn:>10,} B  ({sn - sp:+,d} B, {(sn - sp) / sp * 100:+.2f}%)")
            check(sn <= sp, f"{label} binary size did not regress ({sp:,} -> {sn:,} B)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build/sweat-stage2"))
    ap.add_argument("--baseline", default="/tmp/sweat-pre-c6")
    ap.add_argument("--index", default=str(ROOT.parent / "language-index"))
    ap.add_argument("--bench", action="store_true")
    args = ap.parse_args()

    compiler = args.compiler
    if not Path(compiler).exists():
        print(f"ERROR: compiler not found at {compiler}", file=sys.stderr)
        return 2

    print(f"=== Wave 27 x86-64 Peak-RSS, Demand-Paged ELF & Hot-Loop Suite ({compiler}) ===")
    with tempfile.TemporaryDirectory(prefix="sweat_w27_") as td:
        work = Path(td)
        test_hello_and_elf_invariants(compiler, work)
        test_codegen_soundness_and_traps(compiler, work)
        suite_new = test_language_index_96(compiler, Path(args.index), work)
        if args.bench:
            run_benchmark(compiler, args.baseline, Path(args.index), work, suite_new)

    print(f"\nWAVE 27 SUMMARY: {PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
