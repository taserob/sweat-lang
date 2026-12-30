#!/usr/bin/env python3
"""Comprehensive end-to-end tests for Sweat Dynamic Tracing & Telemetry.

Covers:
  1. Compiler & binary invariants:
     - examples/hello --release --strip --no-cache exact 840 B (x86-64) & 792 B (AArch64),
       0 PT_INTERP, 0 RWX, NX PT_GNU_STACK, and 0 .note.stapsdt sections
     - cold_tail == 0 isolation check on build/sweat (if available)
  2. Native zero-overhead ELF USDT probes (.note.stapsdt, NT_STAPSDT = 3):
     - x86-64 (--release --strip, --no-opt, -g DWARF) & AArch64 (--release --strip, --no-opt)
     - Parsed cleanly by `readelf -n`, `_.stapsdt.base` symbol matches Base, exact 1-byte NOP
       (0x90) on x86-64 and 4-byte NOP (0xd503201f) on AArch64 at every probe Location
     - Executes natively (x86-64) and via qemu-aarch64-static (AArch64) with 0 leaks
  3. Zero-allocation hot paths:
     - `--max-allocs 0`: disabled std.trace fast path, W3C traceparent parser, O(1) Log2 Histogram
     - Steady-state `alloc_scope_begin` / `heap_alloc_count() == 0` for disabled Tracer,
       AtomicHistogram.observe(), Counter.inc(), Gauge.inc()/dec()
  4. std.trace (@forbid(unsafe), --check-leaks):
     - Strict W3C traceparent valid & invalid vectors
     - Hierarchical span trees, RAII SpanGuard Drop, bounded 8-attr cap, cross-thread TraceContext handoff
     - Bounded ring buffer overflow protection under burst
     - Live dynamic filter reload (runtime API, filter spec, bounded file, and live Linux SIGUSR1)
     - Perfetto / Chrome Trace JSON & correlated JSONL schema validation
  5. std.telemetry (@forbid(unsafe), --check-leaks):
     - Lock-free Counter, Gauge, Histogram, AtomicHistogram (Log2 + custom bounds) + 4-thread contention
     - Prometheus/OpenMetrics name/label validation & cardinality DoS cap
     - Prometheus text exposition escaping & monotonic cumulative buckets
     - OTLP/JSON metrics & traces schema validation
     - SafeUrl SSRF rejection, secret-header redaction, and live loopback OTLP HTTP POST collector
  6. Live std.web auto-instrumentation E2E (@forbid(unsafe), --features leak-check, 0 leaks):
     - W3C traceparent propagation & invalid-header sanitization
     - Root HTTP span + nested handler child span in Perfetto JSON
     - Prometheus /metrics endpoint (Content-Type: text/plain; version=0.0.4; charset=utf-8)
  7. 5-target `sweat check` across x86_64-linux, aarch64-linux, macos-aarch64, windows-x64, wasm32.

Usage:
  python3 tests/test_trace_telemetry.py --compiler ./build/sweat-stage2
"""
import argparse
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

from elf_checks import assert_zero_libc_pie

ROOT = Path(__file__).resolve().parents[1]
READELF = shutil.which("readelf") or "/usr/bin/readelf"
NM = shutil.which("nm") or "/usr/bin/nm"
QEMU_A64 = (
    shutil.which("qemu-aarch64-static")
    or shutil.which("qemu-aarch64")
    or "/usr/bin/qemu-aarch64-static"
)

PASS = 0
FAIL = 0


def check(cond: bool, name: str, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail[:1200]}")


def run_cmd(cmd, *, cwd=None, env=None, timeout=120):
    return subprocess.run(
        [str(c) for c in cmd],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def parse_readelf_stapsdt(text: str):
    """Parse `readelf -n` output for NT_STAPSDT descriptors."""
    probes = []
    cur = None
    for line in text.splitlines():
        if "NT_STAPSDT" in line:
            if cur is not None:
                probes.append(cur)
            cur = {"provider": "", "name": "", "location": 0, "base": 0, "semaphore": 0, "args": ""}
        elif cur is not None:
            m = re.match(r"\s*Provider:\s*(.+?)\s*$", line)
            if m:
                cur["provider"] = m.group(1)
                continue
            m = re.match(r"\s*Name:\s*(.+?)\s*$", line)
            if m:
                cur["name"] = m.group(1)
                continue
            m = re.match(
                r"\s*Location:\s*(0x[0-9a-fA-F]+),\s*Base:\s*(0x[0-9a-fA-F]+),\s*Semaphore:\s*(0x[0-9a-fA-F]+)",
                line,
            )
            if m:
                cur["location"] = int(m.group(1), 16)
                cur["base"] = int(m.group(2), 16)
                cur["semaphore"] = int(m.group(3), 16)
                continue
            m = re.match(r"\s*Arguments:\s*(.*?)\s*$", line)
            if m:
                cur["args"] = m.group(1)
                continue
    if cur is not None:
        probes.append(cur)
    return probes


def elf_vaddr_to_file_offset(exe_path: Path, vaddr: int) -> int:
    """Resolve virtual address to file offset using ELF64 PT_LOAD headers."""
    data = exe_path.read_bytes()
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phentsz, phnum = struct.unpack_from("<HH", data, 54)
    for i in range(phnum):
        p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz, _memsz, _align = struct.unpack_from(
            "<IIQQQQQQ", data, phoff + i * phentsz
        )
        if p_type == 1 and p_vaddr <= vaddr < p_vaddr + p_filesz:
            return p_offset + (vaddr - p_vaddr)
    raise ValueError(f"vaddr {hex(vaddr)} not mapped in any PT_LOAD of {exe_path}")


def test_section_1_invariants(compiler: Path, td: Path) -> None:
    print("\n=== Section 1: Hello Binary Invariants & Compiler cold_tail == 0 ===")
    hello_src = ROOT / "examples" / "hello" / "src" / "main.swt"
    x64_out = td / "hello_x64"
    a64_out = td / "hello_a64"

    rx = run_cmd([compiler, "build", hello_src, "--release", "--strip", "--no-cache", "-o", x64_out])
    check(rx.returncode == 0, "build examples/hello x86-64", rx.stdout + rx.stderr)
    check(x64_out.stat().st_size == 840, f"examples/hello x86-64 exact 840 B (got {x64_out.stat().st_size})")
    ok_x, err_x = assert_zero_libc_pie(x64_out, expected_machine=62)
    check(ok_x, "examples/hello x86-64 zero-libc PIE / 0 RWX / NX stack", err_x)
    rn_x = run_cmd([READELF, "-SW", x64_out])
    check(".note.stapsdt" not in rn_x.stdout, "examples/hello x86-64 has no .note.stapsdt section")

    ra = run_cmd([
        compiler, "build", hello_src, "--target", "aarch64-linux",
        "--release", "--strip", "--no-cache", "-o", a64_out,
    ])
    check(ra.returncode == 0, "build examples/hello AArch64", ra.stdout + ra.stderr)
    check(a64_out.stat().st_size == 792, f"examples/hello AArch64 exact 792 B (got {a64_out.stat().st_size})")
    ok_a, err_a = assert_zero_libc_pie(a64_out, expected_machine=183)
    check(ok_a, "examples/hello AArch64 zero-libc PIE / 0 RWX / NX stack", err_a)
    rn_a = run_cmd([READELF, "-SW", a64_out])
    check(".note.stapsdt" not in rn_a.stdout, "examples/hello AArch64 has no .note.stapsdt section")

    # Check cold_tail == 0 on build/sweat (or compiler binary if build/sweat exists)
    sweat_rel = ROOT / "build" / "sweat"
    target_bin = sweat_rel if sweat_rel.exists() else compiler
    nm = run_cmd([NM, "-n", "-S", target_bin])
    if nm.returncode == 0 and nm.stdout.strip():
        syms = {}
        for line in nm.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[2] in ("t", "T"):
                syms[parts[3]] = int(parts[0], 16)
        hot_needles = [
            "12run_compiler_", "13lex_file_impl_", "18parse_module_batch_",
            "13std_slice_one_", "16elf_write_pie_ex_", "9sl_sym_ok_",
        ]
        hot_addrs = [a for n, a in syms.items() if any(h in n for h in hot_needles)]
        hot_end = max(hot_addrs)
        cold_needles = [
            "stdlib_telemetry", "usdt_", "std_extra_mod_bit_cold", "load_extra_stdlib_mods",
        ]
        leaked = [(n, hex(a)) for n, a in syms.items() if any(c in n for c in cold_needles) and a <= hot_end]
        found_cold = [n for n in syms if any(c in n for c in cold_needles)]
        check(
            len(found_cold) >= 8 and len(leaked) == 0,
            f"cold_tail == 0 on {target_bin.name} ({len(found_cold)} cold telemetry/USDT symbols strictly > hot_end {hex(hot_end)})",
            f"leaked={leaked}",
        )


def test_section_2_elf_usdt_probes(compiler: Path, td: Path) -> None:
    print("\n=== Section 2: Native Zero-Overhead ELF USDT Probes (.note.stapsdt) ===")
    src = td / "usdt_app.swt"
    src.write_text('''@forbid(unsafe)
module usdt_app

use std.trace (usdt_probe, usdt_probe1, usdt_probe2, usdt_probe3, usdt_probe4, usdt_probe_u64)
use std.io (println)

@inline(never)
fn compute(x: Int) -> Int {
  usdt_probe("sweat_svc", "compute_enter")
  usdt_probe1("sweat_svc", "compute_arg", x)
  let y = x * 3 + 7
  usdt_probe2("sweat_svc", "compute_pair", x, y)
  usdt_probe3("sweat_svc", "compute_triple", x, y, x + y)
  usdt_probe4("sweat_svc", "compute_quad", x, y, 1, 2)
  usdt_probe_u64("sweat_svc", "compute_u64", 100u64, 200u64)
  y
}

@inline(never)
fn finalize_tail() -> Unit {
  usdt_probe("sweat_svc", "tail_done")
}

fn main() io -> Unit {
  let r = compute(42)
  finalize_tail()
  println("{r}")
}
''', encoding="utf-8")

    expected_x64 = {
        "compute_enter": "",
        "compute_arg": "-8@%r8",
        "compute_pair": "-8@%r8 -8@%r9",
        "compute_triple": "-8@%r8 -8@%r9 -8@0(%rsp)",
        "compute_quad": "-8@%r8 -8@%r9 -8@0(%rsp) -8@8(%rsp)",
        "compute_u64": "8@%r8 8@%r9",
        "tail_done": "",
    }
    expected_a64 = {
        "compute_enter": "",
        "compute_arg": "-8@x4",
        "compute_pair": "-8@x4 -8@x5",
        "compute_triple": "-8@x4 -8@x5 -8@x6",
        "compute_quad": "-8@x4 -8@x5 -8@x6 -8@x7",
        "compute_u64": "8@x4 8@x5",
        "tail_done": "",
    }

    configs = [
        ("x86_64-linux", ["--release", "--strip", "--forbid-unsafe"], "usdt_x64_rel", 62, expected_x64),
        ("x86_64-linux", ["--no-opt", "--forbid-unsafe"], "usdt_x64_noopt", 62, expected_x64),
        ("x86_64-linux", ["-g", "--forbid-unsafe"], "usdt_x64_dwarf", 62, expected_x64),
        ("x86_64-linux", ["--release", "--strip", "--forbid-unsafe", "--features", "leak-check"], "usdt_x64_leak", 62, expected_x64),
        ("aarch64-linux", ["--release", "--strip", "--forbid-unsafe"], "usdt_a64_rel", 183, expected_a64),
        ("aarch64-linux", ["--no-opt", "--forbid-unsafe"], "usdt_a64_noopt", 183, expected_a64),
    ]

    for target, flags, name, mach, exp_map in configs:
        out = td / name
        rb = run_cmd([compiler, "build", src, "--target", target, "--no-cache", *flags, "-o", out, "--human"])
        check(rb.returncode == 0, f"USDT build {name}", rb.stdout + rb.stderr)
        if rb.returncode != 0:
            continue

        ok_elf, err_elf = assert_zero_libc_pie(out, expected_machine=mach)
        check(ok_elf, f"USDT {name} zero-libc static PIE invariants", err_elf)

        # Verify SHT_NOTE .note.stapsdt section header
        rsec = run_cmd([READELF, "-SW", out])
        check(".note.stapsdt" in rsec.stdout and "NOTE" in rsec.stdout, f"USDT {name} has SHT_NOTE .note.stapsdt section", rsec.stdout)

        # Verify _.stapsdt.base symbol in .symtab
        rnm = run_cmd([NM, "-n", out])
        base_sym_addr = None
        for line in rnm.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[-1] == "_.stapsdt.base":
                base_sym_addr = int(parts[0], 16)
                break
        check(base_sym_addr is not None and base_sym_addr > 0, f"USDT {name} defines _.stapsdt.base symbol", rnm.stdout)

        # Parse readelf -n notes
        rn = run_cmd([READELF, "-n", out])
        check(rn.returncode == 0, f"readelf -n parses {name} cleanly", rn.stderr)
        probes = parse_readelf_stapsdt(rn.stdout)
        got_map = {p["name"]: p["args"] for p in probes if p["provider"] == "sweat_svc"}
        check(
            len(probes) == 7 and got_map == exp_map,
            f"USDT {name} readelf -n has all 7 probes with exact provider/name/args",
            f"got={got_map}\nraw={rn.stdout}",
        )

        # Verify Base == _.stapsdt.base, distinct Location addresses, and exact NOP bytes at every Location!
        raw_bytes = out.read_bytes()
        locs = set()
        all_nops_ok = True
        nop_detail = ""
        for p in probes:
            locs.add(p["location"])
            if p["base"] != base_sym_addr:
                all_nops_ok = False
                nop_detail = f"probe {p['name']} base {hex(p['base'])} != _.stapsdt.base {hex(base_sym_addr)}"
                break
            foff = elf_vaddr_to_file_offset(out, p["location"])
            if mach == 62:
                if raw_bytes[foff] != 0x90:
                    all_nops_ok = False
                    nop_detail = f"x64 probe {p['name']} @ {hex(p['location'])} byte={hex(raw_bytes[foff])} != 0x90"
                    break
            else:
                word = struct.unpack_from("<I", raw_bytes, foff)[0]
                if word != 0xD503201F:
                    all_nops_ok = False
                    nop_detail = f"a64 probe {p['name']} @ {hex(p['location'])} word={hex(word)} != 0xd503201f"
                    break
        check(
            all_nops_ok and len(locs) == 7,
            f"USDT {name} all 7 probes have unique locations with exact {'1-byte 0x90' if mach == 62 else '4-byte 0xd503201f'} NOP & matching Base",
            nop_detail or f"locs={len(locs)}",
        )

        # Execute binary!
        if mach == 62:
            rr = run_cmd([out])
            check(rr.returncode == 0 and rr.stdout.strip() == "133" and rr.stderr == "", f"USDT {name} executes natively -> 133", rr.stdout + rr.stderr)
        elif Path(QEMU_A64).exists():
            rr = run_cmd([QEMU_A64, out])
            check(rr.returncode == 0 and rr.stdout.strip() == "133" and rr.stderr == "", f"USDT {name} executes under qemu-aarch64-static -> 133", rr.stdout + rr.stderr)


def test_section_3_zero_alloc_hot_paths(compiler: Path, td: Path) -> None:
    print("\n=== Section 3: Zero-Alloc Hot Paths (--max-allocs 0 & Steady-State alloc_scope) ===")
    za_src = td / "zero_alloc_tt.swt"
    za_src.write_text('''@forbid(unsafe)
module zero_alloc_tt

use std.trace (Tracer, TraceLevel, TraceContext, CAT_DEFAULT, CAT_HTTP, CAT_DB, usdt_probe, usdt_probe2)
use std.telemetry (Histogram)

test "disabled_trace_and_usdt_max_allocs_0" {
  let tr = Tracer.off()
  assert !tr.is_enabled(TraceLevel.Error, CAT_DEFAULT)
  for i in 0..1000 {
    var g = tr.span(TraceLevel.Debug, "hot_span")
    assert !g.is_active()
    (inout g).attr("k", "v")
    (inout g).set_ok()
    tr.event(TraceLevel.Trace, "hot_ev", "msg")
    usdt_probe("zero_alloc", "tick")
    usdt_probe2("zero_alloc", "step", i, i + 1)
  }
}

test "w3c_traceparent_parse_max_allocs_0" {
  let valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
  let bad_zero_tr = "00-00000000000000000000000000000000-00f067aa0ba902b7-01"
  let bad_zero_sp = "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"
  let bad_upper = "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01"
  for _ in 0..500 {
    let ctx = TraceContext.from_traceparent(valid) else panic("valid")
    assert ctx.is_valid() && ctx.is_sampled()
    assert ctx.trace_hi == 0x4bf92f3577b34da6u64
    assert ctx.trace_lo == 0xa3ce929d0e0e4736u64
    assert ctx.span_id == 0x00f067aa0ba902b7u64
    assert TraceContext.from_traceparent(bad_zero_tr).is_none()
    assert TraceContext.from_traceparent(bad_zero_sp).is_none()
    assert TraceContext.from_traceparent(bad_upper).is_none()
  }
}

test "histogram_observe_and_percentile_max_allocs_0" {
  var h = Histogram.new()
  var i: U64 = 1u64
  while i <= 1000u64 {
    (inout h).observe(i)
    i += 1u64
  }
  assert h.count() == 1000u64
  assert h.sum() == 500500u64
  assert h.min() == 1u64
  assert h.max() == 1000u64
  let p50 = h.percentile(0.50)
  let p95 = h.percentile(0.95)
  let p99 = h.percentile(0.99)
  let p999 = h.percentile(0.999)
  assert h.min() <= p50 && p50 <= p95 && p95 <= p99 && p99 <= p999 && p999 <= h.max()
  assert p50 >= 256u64 && p50 <= 512u64
  assert p95 >= 512u64 && p95 <= 1000u64
  assert p99 >= 900u64 && p99 <= 1000u64
}
''', encoding="utf-8")

    rz = run_cmd([compiler, "test", za_src, "--forbid-unsafe", "--check-leaks", "--report-allocs", "--max-allocs", "0", "--human"])
    check(rz.returncode == 0, "3 zero-alloc tests pass --max-allocs 0 --forbid-unsafe --check-leaks", rz.stdout + rz.stderr)

    # Steady-state 0-alloc proof on heap-backed Tracer (atomic load) + AtomicHistogram / Counter / Gauge
    ss_src = td / "steady_state_zero_alloc.swt"
    ss_src.write_text('''@forbid(unsafe)
module steady_state_zero_alloc

use std.trace (Tracer, TraceLevel, CAT_HTTP, CAT_DB)
use std.telemetry (MetricRegistry)
use std.rt (heap_alloc_count, alloc_scope_begin, alloc_scope_end, alloc_scope_allocs)

test "steady_state_atomic_disabled_trace_and_metrics_zero_allocs" {
  let tr_off = Tracer.with_level("svc", TraceLevel.Off, 32usize)
  let tr_filt = Tracer.with_level("svc", TraceLevel.Error, 32usize)
  tr_filt.set_category_mask(CAT_HTTP)

  let reg = MetricRegistry.new()
  let ctr = reg.counter_simple("req_total", "total") else panic("ctr")
  let g = reg.gauge_simple("in_flight", "active") else panic("g")
  let hist = reg.histogram_simple("latency_us", "lat") else panic("hist")

  let scoped = alloc_scope_begin(0u64, 0u64)
  let before = heap_alloc_count()
  var i: U64 = 0u64
  while i < 2000u64 {
    // 1. Disabled tracer (Off): 1 atomic load, 0 allocs
    var g1 = tr_off.span(TraceLevel.Error, "off_op")
    (inout g1).attr("a", "b")
    tr_off.event(TraceLevel.Error, "off_ev", "m")

    // 2. Level-filtered tracer (Debug > Error): 1 atomic load, 0 allocs
    var g2 = tr_filt.span_cat(TraceLevel.Debug, CAT_HTTP, "dbg_op")
    (inout g2).attr("x", "y")

    // 3. Category-filtered tracer (CAT_DB not in CAT_HTTP): 1 atomic load, 0 allocs
    var g3 = tr_filt.span_cat(TraceLevel.Error, CAT_DB, "db_op")
    (inout g3).set_error("ignored")

    // 4. Lock-free metrics hot path: 0 allocs
    ctr.inc()
    g.inc()
    g.dec()
    hist.observe(i + 1u64)
    i += 1u64
  }
  let delta = heap_alloc_count() - before
  if scoped == 1u64 {
    let bytes = alloc_scope_end()
    assert bytes == 0u64 && alloc_scope_allocs() == 0u64
  }
  assert delta == 0u64
  assert ctr.get() == 2000u64
  assert g.get() == 0
  assert hist.count() == 2000u64
  assert hist.sum() == 2001000u64
  assert hist.min() == 1u64
  assert hist.max() == 2000u64
}
''', encoding="utf-8")

    rss = run_cmd([compiler, "test", ss_src, "--forbid-unsafe", "--check-leaks", "--human"])
    check(rss.returncode == 0, "steady-state 0-alloc proof (2000x disabled Tracer + Counter + Gauge + AtomicHistogram)", rss.stdout + rss.stderr)


def test_section_4_std_trace_full(compiler: Path, td: Path) -> None:
    print("\n=== Section 4: std.trace (W3C traceparent, Spans, Cross-Thread, Ring Cap, SIGUSR1 Reload, Perfetto/JSONL) ===")
    perfetto_path = td / "trace_perfetto.json"
    jsonl_path = td / "trace_lines.jsonl"
    filter_file = td / "trace_filter.cfg"
    filter_file.write_text("level=warn\ncategories=http|db\n", encoding="utf-8")
    sig_file = td / "trace_sigusr1.cfg"
    sig_file.write_text("level=trace\ncategories=all\n", encoding="utf-8")

    src = td / "trace_suite.swt"
    src.write_text(f'''@forbid(unsafe)
module trace_suite

use std.trace (
  Tracer, TraceLevel, TraceContext, SpanStatus,
  CAT_DEFAULT, CAT_HTTP, CAT_DB, CAT_RPC, CAT_ALL,
  parse_traceparent, format_traceparent, format_correlated_log
)
use std.thread (Thread)
use std.fs (write_string)
use std.proc (pid, kill_pid, SIGUSR1)
use std.rt (to_i32)

fn main() io -> Unit {{
  // 1. Strict W3C traceparent valid & invalid vectors
  let tp_in = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
  let parsed = parse_traceparent(tp_in) else panic("valid traceparent failed")
  assert format_traceparent(parsed) == tp_in
  assert parsed.trace_id_hex() == "4bf92f3577b34da6a3ce929d0e0e4736"
  assert parsed.span_id_hex() == "00f067aa0ba902b7"
  assert parsed.is_sampled()

  let tp_unsampled = "00-0123456789abcdef0123456789abcdef-fedcba9876543210-00"
  let p2 = parse_traceparent(tp_unsampled) else panic("unsampled failed")
  assert !p2.is_sampled() && p2.to_traceparent() == tp_unsampled

  let bad_vecs = [
    "",
    "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
    "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
    "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra",
    "00-4bf92f3577b34da6a3ce929d0e0e473-00f067aa0ba902b7-01",
    "00_4bf92f3577b34da6a3ce929d0e0e4736_00f067aa0ba902b7_01",
    "00-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-00f067aa0ba902b7-01"
  ]
  for bv in bad_vecs {{
    assert TraceContext.from_traceparent(bv).is_none()
    assert parse_traceparent(bv).is_err()
  }}

  // 2. Hierarchical span trees + RAII Drop + bounded 8 attrs + cross-thread handoff
  let tr = Tracer.with_level("checkout-svc", TraceLevel.Debug, 64usize)
  if true {{
    var root = tr.span_with_parent(TraceLevel.Info, CAT_HTTP, "http.checkout", Option.some(parsed))
    (inout root).attr("http.method", "POST")
    (inout root).attr_int("http.status", 200)
    (inout root).attr_u64("bytes", 512u64)
    // Add 10 attributes total -> strictly capped at 8
    (inout root).attr("k3", "v3")
    (inout root).attr("k4", "v4")
    (inout root).attr("k5", "v5")
    (inout root).attr("k6", "v6")
    (inout root).attr("k7", "v7")
    (inout root).attr("k8_overflow", "dropped")
    (inout root).attr("k9_overflow", "dropped")

    let root_ctx = tr.current_context() else panic("missing root ctx")
    assert root_ctx.trace_id_hex() == parsed.trace_id_hex()
    let corr_log = format_correlated_log(Option.some(root_ctx), "checkout-svc", TraceLevel.Info, "processing order")
    assert corr_log.contains(parsed.trace_id_hex()) && corr_log.contains(root_ctx.span_id_hex())

    tr.event_cat(TraceLevel.Info, CAT_HTTP, "auth.ok", "token verified")

    // Child span on same thread (RAII Drop on block exit)
    if true {{
      var db = tr.span_cat(TraceLevel.Debug, CAT_DB, "db.insert_order")
      (inout db).attr("db.system", "sqlite")
      (inout db).set_error("retryable_busy")
    }}

    // Cross-thread explicit TraceContext handoff
    let worker_tr = tr
    let handoff = Option.some(root_ctx)
    let th = Thread.start_io(fn() io -> Int {{
      var w = worker_tr.span_with_parent(TraceLevel.Info, CAT_RPC, "rpc.notify_warehouse", handoff)
      (inout w).attr("peer", "warehouse-1")
      (inout w).set_ok()
      1
    }})
    let join_r = th.join()
    assert join_r == 1
  }}

  // Thread stack should be empty after all guards dropped
  assert tr.current_context().is_none()

  let spans = tr.snapshot_spans()
  assert spans.len() == 3usize
  var root_sid: U64 = 0u64
  var saw_db = false
  var saw_rpc = false
  for sp in spans {{
    assert sp.trace_id_hex() == parsed.trace_id_hex()
    if sp.name == "http.checkout" {{
      assert sp.parent_span_id == parsed.span_id
      assert sp.attrs.len() == 8usize
      root_sid = sp.span_id
    }}
  }}
  assert root_sid != 0u64
  for sp in spans {{
    if sp.name == "db.insert_order" {{
      assert sp.parent_span_id == root_sid
      assert sp.status == SpanStatus.Error
      assert sp.status_message == "retryable_busy"
      saw_db = true
    }}
    if sp.name == "rpc.notify_warehouse" {{
      assert sp.parent_span_id == root_sid
      assert sp.status == SpanStatus.Ok
      saw_rpc = true
    }}
  }}
  assert saw_db && saw_rpc

  let perfetto = tr.export_perfetto_json()
  let jsonl = tr.export_jsonl()
  write_string("{perfetto_path}", perfetto) else panic("write perfetto")
  write_string("{jsonl_path}", jsonl) else panic("write jsonl")

  // 3. Dynamic live filter reload: file-based + live SIGUSR1 signal!
  let ok_f = tr.reload_from_file("{filter_file}") else panic("reload file")
  assert ok_f
  assert tr.level() == TraceLevel.Warn
  assert tr.category_mask() == (CAT_HTTP | CAT_DB)
  assert !tr.is_enabled(TraceLevel.Info, CAT_HTTP)
  assert tr.is_enabled(TraceLevel.Warn, CAT_DB)
  assert !tr.is_enabled(TraceLevel.Error, CAT_RPC)

  tr.install_sigusr1_reload("{sig_file}") else panic("install sigusr1")
  assert !tr.poll_reload()
  kill_pid(to_i32(pid()), SIGUSR1) else panic("send SIGUSR1")
  assert tr.poll_reload()
  assert tr.level() == TraceLevel.Trace
  assert tr.category_mask() == CAT_ALL
  assert !tr.poll_reload()

  // 4. Bounded ring buffer overflow under 500-span burst (cap = 16 -> zero OOM!)
  let burst_tr = Tracer.with_level("burst", TraceLevel.Info, 16usize)
  for idx in 0..500 {{
    var s = burst_tr.span(TraceLevel.Info, "op_" + String.from_int(idx))
    (inout s).end()
  }}
  assert burst_tr.span_count() == 16usize
  assert burst_tr.total_spans() == 500u64
  assert burst_tr.dropped_spans() == 484u64
  let kept = burst_tr.snapshot_spans()
  assert kept.len() == 16usize
  assert kept[0usize].name == "op_484"
  assert kept[15usize].name == "op_499"
}}
''', encoding="utf-8")

    out = td / "trace_suite_bin"
    rb = run_cmd([compiler, "build", src, "--forbid-unsafe", "--features", "leak-check", "--no-cache", "-o", out, "--human"])
    check(rb.returncode == 0, "std.trace suite builds under --forbid-unsafe --features leak-check", rb.stdout + rb.stderr)
    if rb.returncode != 0:
        return
    rr = run_cmd([out])
    check(rr.returncode == 0 and rr.stderr == "", "std.trace suite executes with 0 leaks", rr.stdout + rr.stderr)

    # Validate Perfetto JSON strictly in Python
    pjson = json.loads(perfetto_path.read_text(encoding="utf-8"))
    check("traceEvents" in pjson and isinstance(pjson["traceEvents"], list), "Perfetto JSON has traceEvents array")
    evs = pjson["traceEvents"]
    x_evs = [e for e in evs if e.get("ph") == "X"]
    i_evs = [e for e in evs if e.get("ph") == "i"]
    check(len(x_evs) == 3 and len(i_evs) == 1, f"Perfetto JSON has 3 complete spans + 1 instant event (got {len(x_evs)}, {len(i_evs)})")
    check(pjson.get("metadata", {}).get("service") == "checkout-svc", "Perfetto JSON metadata.service == checkout-svc")
    tids = {e["tid"] for e in x_evs}
    check(len(tids) == 2, f"Perfetto JSON shows distinct OS thread IDs for cross-thread handoff ({tids})")
    check(
        all(e["args"].get("trace_id") == "4bf92f3577b34da6a3ce929d0e0e4736" for e in evs),
        "All Perfetto events carry correlated W3C trace_id",
    )

    # Validate JSONL lines strictly in Python
    lines = [json.loads(ln) for ln in jsonl_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    check(len(lines) == 4, f"JSONL export has 4 valid JSON lines (got {len(lines)})")
    check(
        all(obj.get("trace_id") == "4bf92f3577b34da6a3ce929d0e0e4736" and obj.get("span_id") for obj in lines),
        "All JSONL records carry correlated trace_id & span_id",
    )


def test_section_5_std_telemetry_full(compiler: Path, td: Path) -> None:
    print("\n=== Section 5: std.telemetry (Metrics, Prometheus, Cardinality Cap, OTLP/JSON & HTTP Export) ===")
    prom_path = td / "metrics.prom"
    otlp_m_path = td / "otlp_metrics.json"
    otlp_t_path = td / "otlp_traces.json"

    # Spin up local Python OTLP collector HTTP server to verify live bounded OTLP POST
    received = []

    class OtlpCollectorHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            clen = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(clen).decode("utf-8")
            received.append({
                "path": self.path,
                "content_type": self.headers.get("Content-Type", ""),
                "auth": self.headers.get("Authorization", ""),
                "body": body,
            })
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            resp_b = b'{"partialSuccess":{}}'
            self.send_header("Content-Length", str(len(resp_b)))
            self.end_headers()
            self.wfile.write(resp_b)

        def log_message(self, format, *args):
            pass

    otlp_port = pick_free_port()
    srv = HTTPServer(("127.0.0.1", otlp_port), OtlpCollectorHandler)
    srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
    srv_thread.start()

    try:
        src = td / "telemetry_suite.swt"
        src.write_text(f'''@forbid(unsafe)
module telemetry_suite

use std.telemetry (
  MetricRegistry, Counter, Gauge, Histogram, AtomicHistogram,
  OtlpExportConfig, ERR_INVALID_NAME, ERR_INVALID_LABEL, ERR_CARDINALITY_LIMIT, ERR_TYPE_CONFLICT,
  is_valid_metric_name, is_valid_label_name, is_secret_header_name, redact_headers_for_log,
  validate_otlp_endpoint, render_otlp_traces_json, export_otlp_metrics_http, export_otlp_traces_http
)
use std.trace (Tracer, TraceLevel, CAT_HTTP)
use std.thread (Thread)
use std.fs (write_string)

fn main() io -> Unit {{
  // 1. Name & label validation
  assert is_valid_metric_name("http_requests_total")
  assert is_valid_metric_name("app:latency:ms")
  assert !is_valid_metric_name("")
  assert !is_valid_metric_name("1bad")
  assert !is_valid_metric_name("bad-metric")
  assert !is_valid_metric_name("bad metric")

  assert is_valid_label_name("method")
  assert is_valid_label_name("_ok")
  assert !is_valid_label_name("")
  assert !is_valid_label_name("__reserved")
  assert !is_valid_label_name("1num")
  assert !is_valid_label_name("bad-key")

  // 2. Registry + label escaping + type conflict + 4-thread concurrent atomic updates
  let reg = MetricRegistry.new()
  var l1: List[(String, String)] = List.empty()
  (inout l1).push(("route", "/items/\\"quoted\\"\\nline"))
  (inout l1).push(("method", "GET"))
  let c1 = reg.counter("api_requests_total", "Total API\\nrequests", l1) else panic("c1")
  // Idempotent re-fetch returns same counter without duplicating series
  let c1_again = reg.counter("api_requests_total", "Total API\\nrequests", l1) else panic("c1 again")
  assert reg.series_count() == 1usize

  // Type conflict rejected
  match reg.gauge("api_requests_total", "conflict", l1) {{
    .ok(_) {{ panic("expected type conflict") }}
    .err(e) {{ assert e.code == ERR_TYPE_CONFLICT }}
  }}
  // Reserved `le` label on histogram rejected
  var bad_hl: List[(String, String)] = List.empty()
  (inout bad_hl).push(("le", "10"))
  match reg.histogram("bad_h", "help", bad_hl) {{
    .ok(_) {{ panic("expected invalid label") }}
    .err(e) {{ assert e.code == ERR_INVALID_LABEL }}
  }}

  let g1 = reg.gauge_simple("queue_depth", "Pending jobs") else panic("g1")
  g1.set(-7)
  assert g1.get() == -7
  g1.add(12)
  assert g1.get() == 5

  var hbounds: List[U64] = List.empty()
  (inout hbounds).push(10u64)
  (inout hbounds).push(50u64)
  (inout hbounds).push(200u64)
  var hl: List[(String, String)] = List.empty()
  (inout hl).push(("op", "query"))
  let h1 = reg.histogram_with_bounds("db_latency_ms", "DB query latency", hl, hbounds) else panic("h1")

  // 4 OS threads updating Counter & AtomicHistogram concurrently
  var threads: List[Thread] = List.empty()
  for t in 0..4 {{
    let ct = c1_again
    let ht = h1
    let th = Thread.start_io(fn() io -> Int {{
      var k: U64 = 1u64
      while k <= 250u64 {{
        ct.inc()
        ht.observe(k)
        k += 1u64
      }}
      1
    }})
    (inout threads).push(th)
  }}
  for th in threads {{
    assert th.join() == 1
  }}
  assert c1.get() == 1000u64
  assert h1.count() == 1000u64
  assert h1.sum() == 4u64 * (250u64 * 251u64 / 2u64)
  assert h1.min() == 1u64
  assert h1.max() == 250u64
  let p50 = h1.percentile(0.50)
  let p95 = h1.percentile(0.95)
  let p99 = h1.percentile(0.99)
  assert h1.min() <= p50 && p50 <= p95 && p95 <= p99 && p99 <= h1.max()

  // 3. Cardinality DoS cap enforcement
  let capped = MetricRegistry.with_max_series(5usize)
  for k in 0..5 {{
    var ls: List[(String, String)] = List.empty()
    (inout ls).push(("tenant", "t_" + String.from_int(k)))
    let c = capped.counter("tenant_hits", "hits", ls) else panic("within cap")
    c.inc()
  }}
  assert capped.series_count() == 5usize
  // Existing series still succeeds when at cap
  var existing_l: List[(String, String)] = List.empty()
  (inout existing_l).push(("tenant", "t_0"))
  let c_exist = capped.counter("tenant_hits", "hits", existing_l) else panic("existing should succeed")
  c_exist.inc()
  assert c_exist.get() == 2u64
  // 6th new label set rejected cleanly (no OOM!)
  var over_l: List[(String, String)] = List.empty()
  (inout over_l).push(("tenant", "t_overflow"))
  match capped.counter("tenant_hits", "hits", over_l) {{
    .ok(_) {{ panic("expected cardinality cap error") }}
    .err(e) {{ assert e.code == ERR_CARDINALITY_LIMIT }}
  }}
  assert capped.dropped_series() == 1u64

  // 4. Write Prometheus & OTLP/JSON snapshots
  let prom = reg.render_prometheus()
  write_string("{prom_path}", prom) else panic("write prom")

  let otlp_m = reg.render_otlp_metrics_json("billing-svc")
  write_string("{otlp_m_path}", otlp_m) else panic("write otlp_m")

  let tr = Tracer.with_level("billing-svc", TraceLevel.Info, 32usize)
  if true {{
    var sp = tr.span_cat(TraceLevel.Info, CAT_HTTP, "charge_card")
    (inout sp).attr("currency", "USD")
    (inout sp).set_ok()
  }}
  let otlp_t = render_otlp_traces_json(tr)
  write_string("{otlp_t_path}", otlp_t) else panic("write otlp_t")

  // 5. SSRF protection & secret-header hygiene
  assert validate_otlp_endpoint("https://otel.example.com/v1/metrics", false).is_ok()
  assert validate_otlp_endpoint("http://169.254.169.254/latest/meta-data", false).is_err()
  assert validate_otlp_endpoint("http://10.0.0.1:4318/v1/metrics", false).is_err()
  assert validate_otlp_endpoint("http://127.0.0.1:4318/v1/metrics", false).is_err()
  assert validate_otlp_endpoint("http://169.254.169.254/latest/meta-data", true).is_err()
  assert validate_otlp_endpoint("https://user:pass@otel.example.com/v1/metrics", false).is_err()
  assert validate_otlp_endpoint("file:///etc/passwd", true).is_err()

  assert is_secret_header_name("Authorization")
  assert is_secret_header_name("X-Api-Key")
  assert !is_secret_header_name("X-Tenant-Id")

  let cfg_m = OtlpExportConfig.new("http://127.0.0.1:{otlp_port}/v1/metrics")
    .with_allow_loopback(true)
    .with_timeout_ms(5000u64)
    .with_bearer_token("super-secret-token-xyz")
    .with_header("X-Tenant", "acme")
  let dbg = cfg_m.redacted_debug()
  assert !dbg.contains("super-secret-token-xyz")
  assert dbg.contains("[REDACTED]")
  assert dbg.contains("acme")

  // 6. Live loopback OTLP HTTP export (metrics + traces)
  let st_m = export_otlp_metrics_http(cfg_m, reg, "billing-svc") else panic("otlp metrics post")
  assert st_m == 200
  let cfg_t = OtlpExportConfig.new("http://127.0.0.1:{otlp_port}/v1/traces")
    .with_allow_loopback(true)
    .with_timeout_ms(5000u64)
    .with_bearer_token("super-secret-token-xyz")
  let st_t = export_otlp_traces_http(cfg_t, tr) else panic("otlp traces post")
  assert st_t == 200
}}
''', encoding="utf-8")

        out = td / "telemetry_suite_bin"
        rb = run_cmd([compiler, "build", src, "--forbid-unsafe", "--features", "leak-check", "--no-cache", "-o", out, "--human"])
        check(rb.returncode == 0, "std.telemetry suite builds under --forbid-unsafe --features leak-check", rb.stdout + rb.stderr)
        if rb.returncode != 0:
            return
        rr = run_cmd([out])
        check(rr.returncode == 0 and rr.stderr == "", "std.telemetry suite executes with 0 leaks", rr.stdout + rr.stderr)

        # Validate Prometheus exposition text
        prom = prom_path.read_text(encoding="utf-8")
        check("# HELP api_requests_total Total API\\nrequests" in prom, "Prometheus # HELP escapes newline properly", prom)
        check("# TYPE api_requests_total counter" in prom, "Prometheus # TYPE counter emitted")
        check('api_requests_total{method="GET",route="/items/\\"quoted\\"\\nline"} 1000' in prom, "Prometheus counter label escaping + sorted labels + exact 1000", prom)
        check("# TYPE queue_depth gauge" in prom and "queue_depth 5" in prom, "Prometheus gauge emitted")
        check(
            'db_latency_ms_bucket{op="query",le="10"} 40' in prom
            and 'db_latency_ms_bucket{op="query",le="50"} 200' in prom
            and 'db_latency_ms_bucket{op="query",le="200"} 800' in prom
            and 'db_latency_ms_bucket{op="query",le="+Inf"} 1000' in prom
            and 'db_latency_ms_count{op="query"} 1000' in prom,
            "Prometheus histogram cumulative buckets + +Inf + _count exact",
            prom,
        )

        # Validate OTLP/JSON metrics schema
        om = json.loads(otlp_m_path.read_text(encoding="utf-8"))
        rms = om["resourceMetrics"]
        check(len(rms) == 1 and rms[0]["resource"]["attributes"][0]["value"]["stringValue"] == "billing-svc", "OTLP metrics resource service.name valid")
        metrics = rms[0]["scopeMetrics"][0]["metrics"]
        m_by_name = {m["name"]: m for m in metrics}
        check(
            m_by_name["api_requests_total"]["sum"]["dataPoints"][0]["asInt"] == "1000"
            and m_by_name["queue_depth"]["gauge"]["dataPoints"][0]["asInt"] == "5"
            and m_by_name["db_latency_ms"]["histogram"]["dataPoints"][0]["count"] == "1000"
            and m_by_name["db_latency_ms"]["histogram"]["dataPoints"][0]["explicitBounds"] == [10, 50, 200]
            and m_by_name["db_latency_ms"]["histogram"]["dataPoints"][0]["bucketCounts"] == ["40", "160", "600", "200"],
            "OTLP/JSON metrics schema (sum, gauge, histogram explicitBounds & non-cumulative bucketCounts) valid",
            json.dumps(om)[:800],
        )

        # Validate OTLP/JSON traces schema
        ot = json.loads(otlp_t_path.read_text(encoding="utf-8"))
        ospans = ot["resourceSpans"][0]["scopeSpans"][0]["spans"]
        check(
            len(ospans) == 1
            and len(ospans[0]["traceId"]) == 32
            and len(ospans[0]["spanId"]) == 16
            and ospans[0]["name"] == "charge_card"
            and ospans[0]["status"]["code"] == 1,
            "OTLP/JSON traces schema valid",
            json.dumps(ot)[:800],
        )

        # Validate live HTTP collector received both POSTs with auth & valid JSON
        check(len(received) == 2, f"Live OTLP HTTP collector received 2 POST requests (got {len(received)})")
        if len(received) == 2:
            check(
                received[0]["path"] == "/v1/metrics"
                and received[0]["content_type"] == "application/json"
                and received[0]["auth"] == "Bearer super-secret-token-xyz"
                and "resourceMetrics" in json.loads(received[0]["body"]),
                "Live OTLP HTTP POST /v1/metrics verified",
            )
            check(
                received[1]["path"] == "/v1/traces"
                and received[1]["content_type"] == "application/json"
                and received[1]["auth"] == "Bearer super-secret-token-xyz"
                and "resourceSpans" in json.loads(received[1]["body"]),
                "Live OTLP HTTP POST /v1/traces verified",
            )
    finally:
        srv.shutdown()
        srv.server_close()


def test_section_6_live_web_auto_instrumentation(compiler: Path, td: Path) -> None:
    print("\n=== Section 6: Live std.web Auto-Instrumentation (/metrics + W3C traceparent + 0 Leaks) ===")
    port = pick_free_port()
    perfetto_out = td / "web_perfetto.json"

    srv_src = td / "web_tel_server.swt"
    srv_src.write_text(f'''@forbid(unsafe)
module web_tel_server

use std.web (App, Context, Response, WebError, telemetry_middleware, metrics_handler)
use std.trace (Tracer, TraceLevel, CAT_DB)
use std.telemetry (MetricRegistry)
use std.thread (AtomicInt)
use std.tls (TlsServerConfig)
use std.fs (write_string)
use std.rt (heap_live_count)

fn main() io -> Unit {{
  let stop = AtomicInt.new(0)
  let reg = MetricRegistry.new()
  let tr = Tracer.with_level("web-demo", TraceLevel.Info, 128usize)

  var app = App.new()
  (inout app).use_middleware(telemetry_middleware(reg, tr))
  (inout app).get("/metrics", metrics_handler(reg))
  (inout app).get("/work", fn(_ctx: Context) io fails WebError -> Response {{
    var child = tr.span_cat(TraceLevel.Info, CAT_DB, "db.fetch_user")
    (inout child).attr("table", "users")
    (inout child).set_ok()
    Response.ok("worked")
  }})
  (inout app).get("/boom", fn(_ctx: Context) io fails WebError -> Response {{
    fail WebError.internal("simulated failure")
  }})
  (inout app).get("/_stop", fn(_ctx: Context) io fails WebError -> Response {{
    stop.store(1)
    Response.ok("stopping")
  }})

  let srv = App.bind("127.0.0.1:{port}") else panic("bind failed")
  let res = app.serve_on(srv, false, TlsServerConfig.empty(), stop)
  srv.close()
  match res {{
    .ok(_) {{}}
    .err(e) {{ panic(e.message) }}
  }}
  let pf = tr.export_perfetto_json()
  write_string("{perfetto_out}", pf) else panic("write web perfetto")
}}
''', encoding="utf-8")

    srv_bin = td / "web_tel_server"
    rb = run_cmd([compiler, "build", srv_src, "--forbid-unsafe", "--features", "leak-check", "--no-cache", "-o", srv_bin, "--human"])
    check(rb.returncode == 0, "live std.web telemetry server builds under --forbid-unsafe --features leak-check", rb.stdout + rb.stderr)
    if rb.returncode != 0:
        return

    proc = subprocess.Popen([str(srv_bin)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        # Wait for port ready
        deadline = time.time() + 10.0
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    break
            except OSError:
                time.sleep(0.05)

        # 1. Request WITH valid W3C traceparent
        in_trace_id = "0af7651916cd43dd8448eb211c80319c"
        in_span_id = "b7ad6b7169203331"
        in_tp = f"00-{in_trace_id}-{in_span_id}-01"

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request("GET", "/work", headers={"traceparent": in_tp})
        r1 = conn.getresponse()
        b1 = r1.read().decode("utf-8")
        out_tp1 = r1.getheader("traceparent", "")
        conn.close()
        parts1 = out_tp1.split("-")
        check(
            r1.status == 200
            and b1 == "worked"
            and len(parts1) == 4
            and parts1[0] == "00"
            and parts1[1] == in_trace_id
            and len(parts1[2]) == 16
            and parts1[2] != in_span_id,
            "live /work propagates incoming W3C trace_id with fresh child span_id",
            f"status={r1.status} tp={out_tp1!r}",
        )
        root_span_id_from_hdr = parts1[2] if len(parts1) == 4 else ""

        # 2. Request WITHOUT traceparent -> fresh valid W3C traceparent returned
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request("GET", "/work")
        r2 = conn.getresponse()
        r2.read()
        out_tp2 = r2.getheader("traceparent", "")
        conn.close()
        check(
            r2.status == 200 and re.fullmatch(r"00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}", out_tp2) is not None,
            "live /work without traceparent generates fresh W3C traceparent",
            f"tp={out_tp2!r}",
        )

        # 3. Request WITH invalid (all-zero) traceparent -> replaced cleanly
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request("GET", "/boom", headers={"traceparent": "00-00000000000000000000000000000000-0000000000000000-01"})
        r3 = conn.getresponse()
        r3.read()
        out_tp3 = r3.getheader("traceparent", "")
        conn.close()
        check(
            r3.status == 500
            and re.fullmatch(r"00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}", out_tp3) is not None
            and not out_tp3.startswith("00-00000000000000000000000000000000-"),
            "live /boom rejects all-zero traceparent and returns fresh valid traceparent",
            f"status={r3.status} tp={out_tp3!r}",
        )

        # 4. Scrape Prometheus /metrics endpoint
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request("GET", "/metrics")
        rm = conn.getresponse()
        bm = rm.read().decode("utf-8")
        ct = rm.getheader("Content-Type", "")
        conn.close()
        check(
            rm.status == 200 and ct == "text/plain; version=0.0.4; charset=utf-8",
            "live GET /metrics returns 200 with exact Prometheus Content-Type",
            f"status={rm.status} ct={ct!r}",
        )
        check(
            'http_requests_total{method="GET",status="200"} 2' in bm
            and 'http_requests_total{method="GET",status="500"} 1' in bm
            and 'http_request_duration_ms_count{method="GET"} 3' in bm
            and 'http_request_duration_ms_bucket{method="GET",le="+Inf"} 3' in bm
            and "http_requests_active 1" in bm,
            "live /metrics exposes http_requests_total, http_request_duration_ms histogram & active gauge",
            bm,
        )

        # 5. Graceful shutdown + 0 heap leaks verification
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request("GET", "/_stop")
        rs = conn.getresponse()
        rs.read()
        conn.close()
        out_s, err_s = proc.communicate(timeout=10)
        check(
            proc.returncode == 0 and "leak-check" not in err_s,
            "live std.web telemetry server exited 0 with 0 heap leaks",
            f"rc={proc.returncode} out={out_s!r} err={err_s!r}",
        )

        # 6. Verify exported Perfetto JSON links incoming trace_id -> HTTP root span -> db.fetch_user child span!
        wp = json.loads(perfetto_out.read_text(encoding="utf-8"))
        evs = wp["traceEvents"]
        traced_evs = [e for e in evs if e.get("args", {}).get("trace_id") == in_trace_id]
        root_evs = [e for e in traced_evs if e["name"] == "HTTP GET /work"]
        child_evs = [e for e in traced_evs if e["name"] == "db.fetch_user"]
        boom_evs = [e for e in evs if e["name"] == "HTTP GET /boom"]
        check(
            len(root_evs) == 1
            and root_evs[0]["args"]["span_id"] == root_span_id_from_hdr
            and root_evs[0]["args"]["parent_span_id"] == in_span_id
            and len(child_evs) == 1
            and child_evs[0]["args"]["parent_span_id"] == root_span_id_from_hdr
            and len(boom_evs) == 1
            and boom_evs[0]["args"]["status"] == "error",
            "live std.web Perfetto trace links W3C parent -> HTTP root span -> nested db.fetch_user child & 500 error status",
            json.dumps(traced_evs + boom_evs)[:1000],
        )
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def test_section_7_five_target_check(compiler: Path, td: Path) -> None:
    print("\n=== Section 7: 5-Target `sweat check` Parity ===")
    src = td / "five_target.swt"
    src.write_text('''@forbid(unsafe)
module five_target

use std.trace (
  Tracer, TraceLevel, TraceContext, CAT_HTTP, CAT_DB, CAT_ALL,
  usdt_probe, usdt_probe1, usdt_probe2, usdt_probe3, usdt_probe4, usdt_probe_u64,
  parse_traceparent, format_traceparent, format_correlated_log
)
use std.telemetry (
  MetricRegistry, Counter, Gauge, Histogram, AtomicHistogram,
  OtlpExportConfig, render_otlp_traces_json, validate_otlp_endpoint,
  is_valid_metric_name, is_valid_label_name, is_secret_header_name,
  export_otlp_metrics_http, export_otlp_traces_http
)

fn smoke() io -> Int {
  usdt_probe("cross", "start")
  usdt_probe2("cross", "step", 1, 2)
  let tr = Tracer.new("cross-svc", 32usize)
  var g = tr.span_cat(TraceLevel.Info, CAT_HTTP, "op")
  (inout g).attr("k", "v")
  (inout g).end()
  let _ = tr.export_perfetto_json()
  let _ = tr.export_jsonl()
  let reg = MetricRegistry.new()
  let _ = reg.render_prometheus()
  let _ = reg.render_otlp_metrics_json("cross-svc")
  let _ = render_otlp_traces_json(tr)
  let cfg = OtlpExportConfig.new("https://otel.example.com/v1/metrics")
  let _ = cfg.redacted_debug()
  var h = Histogram.new()
  (inout h).observe(42u64)
  let _ = h.percentile(0.95)
  0
}
''', encoding="utf-8")

    for target in ("x86_64-linux", "aarch64-linux", "macos-aarch64", "windows-x64", "wasm32"):
        r = run_cmd([compiler, "check", src, "--target", target, "--forbid-unsafe", "--human"])
        check(r.returncode == 0, f"sweat check --forbid-unsafe --target {target}", r.stdout + r.stderr)


def test_section_8_adversarial_hardening(compiler: Path, td: Path) -> None:
    print("\n=== Section 8: Adversarial Hardening (Overflow, NaN/Inf, Symlink/Ancestor, Spoof, Bounds, CFG USDT) ===")
    real_dir = td / "real_cfg_dir"
    real_dir.mkdir()
    real_cfg = real_dir / "real_filter.cfg"
    real_cfg.write_text("level=trace\n", encoding="utf-8")
    sym_cfg = td / "sym_filter.cfg"
    os.symlink(real_cfg, sym_cfg)
    sym_dir = td / "sym_cfg_dir"
    os.symlink(real_dir, sym_dir)
    ancestor_sym_cfg = sym_dir / "real_filter.cfg"
    dotdot_cfg = td / "nonexistent" / ".." / "sym_cfg_dir" / "real_filter.cfg"
    oversized_cfg = real_dir / "huge_filter.cfg"
    oversized_cfg.write_text("# " + ("x" * 5000) + "\nlevel=trace\n", encoding="utf-8")
    spoof_pf = td / "spoof_perfetto.json"
    spoof_jl = td / "spoof_trace.jsonl"

    adv_src = td / "adversarial_tt.swt"
    adv_src.write_text(f'''@forbid(unsafe)
module adversarial_tt

use std.trace (Tracer, TraceLevel)
use std.telemetry (Counter, Gauge, Histogram, AtomicHistogram, MetricRegistry, OtlpExportConfig, ERR_INVALID_BOUNDS, validate_otlp_endpoint, export_otlp_json_http)
use std.web (App, Context, Response, WebError, Middleware, BeforeAction, telemetry_middleware)
use std.fs (write_string)

fn main() io -> Unit {{
  // 1. Counter monotonicity under U64::MAX saturation (never wraps negative)
  let c = Counter.new()
  c.add(0x7fffffffffffffffu64)
  c.add(0x7fffffffffffffffu64)
  c.inc()
  assert c.get() == 0x7fffffffffffffffu64

  // 2. Gauge saturation on Int.min / Int.max without overflow traps
  let g = Gauge.new(0)
  g.sub(Int.min)
  assert g.get() == Int.max
  g.add(100)
  assert g.get() == Int.max
  g.set(Int.min + 5)
  g.sub(100)
  assert g.get() == Int.min
  g.add(Int.min)
  assert g.get() == Int.min

  // 3. Histogram & AtomicHistogram U64::MAX + NaN/Inf percentile safety
  var h = Histogram.new()
  (inout h).observe(0u64)
  (inout h).observe(0xffffffffffffffffu64)
  (inout h).observe(0xffffffffffffffffu64)
  assert h.count() == 3u64
  assert h.sum() == 0xffffffffffffffffu64
  let nan_v = 0.0 / 0.0
  let pinf = 1.0 / 0.0
  let ninf = -1.0 / 0.0
  assert h.percentile(nan_v) == 0u64
  assert h.percentile(ninf) == 0u64
  assert h.percentile(pinf) == 0xffffffffffffffffu64
  let p50 = h.percentile(0.50)
  let p99 = h.percentile(0.99)
  assert p50 <= p99 && p99 <= 0xffffffffffffffffu64

  var ub: List[U64] = List.empty()
  (inout ub).push(10u64)
  (inout ub).push(0xffffffffffffffffu64)
  let ah = AtomicHistogram.with_bounds(ub) else panic("ah")
  ah.observe(0u64)
  ah.observe(0xffffffffffffffffu64)
  ah.observe(0xffffffffffffffffu64)
  assert ah.count() == 3u64
  assert ah.sum() == 0x7fffffffffffffffu64
  assert ah.percentile(nan_v) == 0u64
  assert ah.percentile(0.50) <= ah.percentile(0.99)

  // 4. Leaf symlink, ancestor symlink, .. traversal & oversized-file rejection on reload_from_file & install_sigusr1_reload
  let tr = Tracer.with_level("adv", TraceLevel.Info, 16usize)
  assert tr.reload_from_file("{sym_cfg}").is_err()
  assert tr.reload_from_file("{ancestor_sym_cfg}").is_err()
  assert tr.reload_from_file("{dotdot_cfg}").is_err()
  assert tr.reload_from_file("{oversized_cfg}").is_err()
  assert tr.install_sigusr1_reload("{sym_cfg}").is_err()
  assert tr.install_sigusr1_reload("{ancestor_sym_cfg}").is_err()
  assert tr.install_sigusr1_reload("{dotdot_cfg}").is_err()
  assert tr.level() == TraceLevel.Info

  // 4b. Perfetto JSON reserved-key spoofing & duplicate-key prevention
  if true {{
    var sp = tr.span(TraceLevel.Info, "spoof_check")
    (inout sp).attr("trace_id", "SPOOFED_TRACE_ID")
    (inout sp).attr("status", "SPOOFED_STATUS")
    (inout sp).attr("dup_k", "v1")
    (inout sp).attr("dup_k", "v2")
    (inout sp).set_ok()
  }}
  write_string("{spoof_pf}", tr.export_perfetto_json()) else panic("write spoof pf")
  write_string("{spoof_jl}", tr.export_jsonl()) else panic("write spoof jl")

  // 4c. Histogram family bucket mode & explicit bounds consistency enforcement
  let hreg = MetricRegistry.new()
  var hb1: List[U64] = List.empty()
  (inout hb1).push(10u64)
  (inout hb1).push(50u64)
  var hb2: List[U64] = List.empty()
  (inout hb2).push(1u64)
  (inout hb2).push(999u64)
  var hl_get: List[(String, String)] = List.empty()
  (inout hl_get).push(("m", "GET"))
  var hl_post: List[(String, String)] = List.empty()
  (inout hl_post).push(("m", "POST"))
  var hl_del: List[(String, String)] = List.empty()
  (inout hl_del).push(("m", "DELETE"))
  assert hreg.histogram_with_bounds("lat_ms", "latency", hl_get, hb1).is_ok()
  match hreg.histogram_with_bounds("lat_ms", "latency", hl_post, hb2) {{
    .ok(_) {{ panic("mismatched bounds should fail") }}
    .err(e) {{ assert e.code == ERR_INVALID_BOUNDS }}
  }}
  match hreg.histogram("lat_ms", "latency", hl_del) {{
    .ok(_) {{ panic("mismatched log2 vs custom mode should fail") }}
    .err(e) {{ assert e.code == ERR_INVALID_BOUNDS }}
  }}
  assert hreg.histogram_with_bounds("lat_ms", "latency", hl_post, hb1).is_ok()

  // 5. Loopback SSRF spoofing rejection even with allow_loopback=true
  assert validate_otlp_endpoint("http://localhost:evil.com/v1/metrics", true).is_err()
  assert validate_otlp_endpoint("http://127.0.0.1:99999/v1/metrics", true).is_err()
  assert validate_otlp_endpoint("http://127.0.0.1:0/v1/metrics", true).is_err()
  assert validate_otlp_endpoint("http://127.0.0.1.local/v1/metrics", true).is_err()
  assert validate_otlp_endpoint("http://localhost.internal/v1/metrics", true).is_err()
  assert validate_otlp_endpoint("http://127.0.0.1:4318@169.254.169.254/", true).is_err()
  assert validate_otlp_endpoint("http://127.0.0.1:4318", true).is_ok()
  assert validate_otlp_endpoint("https://127.0.0.1:4318/v1/metrics", true).is_ok()
  assert validate_otlp_endpoint("http://[::1]:4318/v1/traces", true).is_ok()

  // 5b. OTLP HTTP header injection rejection (colon/space in name, CRLF in value)
  let bad_hdr_name = OtlpExportConfig.new("http://127.0.0.1:4318/v1/metrics")
    .with_allow_loopback(true)
    .with_header("X-Bad: Injected", "val")
  assert export_otlp_json_http(bad_hdr_name, "{{}}").is_err()
  let bad_hdr_val = OtlpExportConfig.new("http://127.0.0.1:4318/v1/metrics")
    .with_allow_loopback(true)
    .with_header("X-Test", "ok\\r\\nEvil: 1")
  assert export_otlp_json_http(bad_hdr_val, "{{}}").is_err()

  // 5c. Injective metric label key (embedded 0x1f and '=' in values MUST NOT collide!)
  let kreg = MetricRegistry.new()
  var lb1: Bytes = Bytes.empty()
  (inout lb1).push(49u8)
  (inout lb1).push(31u8)
  (inout lb1).extend("b=2")
  var l1: List[(String, String)] = List.empty()
  (inout l1).push(("a", String.from_bytes(lb1)))
  var l2: List[(String, String)] = List.empty()
  (inout l2).push(("a", "1"))
  (inout l2).push(("b", "2"))
  let kc1 = kreg.counter("collision_test", "collision test", l1) else panic("kc1")
  let kc2 = kreg.counter("collision_test", "collision test", l2) else panic("kc2")
  kc1.add(10u64)
  kc2.add(20u64)
  assert kc1.get() == 10u64
  assert kc2.get() == 20u64
  assert kreg.series_count() == 2usize

  // 6. Earlier middleware short-circuit MUST NOT drive http_requests_active negative!
  let reg = MetricRegistry.new()
  var app = App.new()
  (inout app).use_middleware(Middleware.before_fn("blocker", fn(_ctx: Context) io fails WebError -> BeforeAction {{
    BeforeAction.Respond(Response.text(403, "blocked"))
  }}))
  (inout app).use_middleware(telemetry_middleware(reg, tr))
  (inout app).get("/secret", fn(_ctx: Context) io fails WebError -> Response {{ Response.ok("ok") }})
  let rblk = app.test_get("/secret")
  assert rblk.status == 403
  let prom = reg.render_prometheus()
  assert prom.contains("http_requests_active 0")
  assert !prom.contains("http_requests_active -1")
}}
''', encoding="utf-8")

    adv_bin = td / "adversarial_tt_bin"
    rb = run_cmd([compiler, "build", adv_src, "--release", "--strip", "--forbid-unsafe", "--features", "leak-check", "--no-cache", "-o", adv_bin, "--human"])
    check(rb.returncode == 0, "adversarial hardening suite builds under --release --strip --forbid-unsafe --features leak-check", rb.stdout + rb.stderr)
    if rb.returncode != 0:
        return
    rr = run_cmd([adv_bin])
    check(rr.returncode == 0 and rr.stderr == "", "adversarial hardening suite passes with 0 leaks & 0 traps", rr.stdout + rr.stderr)

    # Validate zero duplicate JSON keys & non-spoofable trace_id/status in Perfetto JSON & JSONL
    def parse_no_dup_keys(raw: str):
        def hook(pairs):
            d = {}
            for k, v in pairs:
                if k in d:
                    raise ValueError(f"duplicate JSON key: {k!r}")
                d[k] = v
            return d
        return json.loads(raw, object_pairs_hook=hook)

    pf_ok = True
    pf_err = ""
    try:
        pf_obj = parse_no_dup_keys(spoof_pf.read_text(encoding="utf-8"))
        ev0 = pf_obj["traceEvents"][0]
        args0 = ev0["args"]
        if args0["trace_id"] == "SPOOFED_TRACE_ID" or len(args0["trace_id"]) != 32:
            pf_ok = False
            pf_err = f"spoofed trace_id: {args0}"
        elif args0["status"] != "ok":
            pf_ok = False
            pf_err = f"spoofed status: {args0}"
        elif args0.get("attrs", {}).get("dup_k") != "v2" or args0.get("attrs", {}).get("trace_id") != "SPOOFED_TRACE_ID":
            pf_ok = False
            pf_err = f"unexpected isolated attrs: {args0}"
        for line in spoof_jl.read_text(encoding="utf-8").splitlines():
            if line.strip():
                jl_obj = parse_no_dup_keys(line)
                if jl_obj.get("attrs", {}).get("dup_k") != "v2":
                    pf_ok = False
                    pf_err = f"unexpected jsonl attrs: {jl_obj}"
    except Exception as exc:
        pf_ok = False
        pf_err = str(exc)
    check(pf_ok, "Perfetto JSON & JSONL have 0 duplicate keys and isolate user attrs from reserved trace_id/status", pf_err)

    # 7. Mixed static + dynamic + 0xe8-imm + CFG merge (if/else, match, let-if) USDT probe safety
    #    across x86-64 & AArch64 (--release --strip and --no-opt) with --features leak-check!
    usdt_adv_src = td / "usdt_adv.swt"
    usdt_adv_src.write_text('''@forbid(unsafe)
module usdt_adv

use std.trace (usdt_probe, usdt_probe1)

@inline(never)
fn dyn_str(tag: Int) -> String {
  "dyn_" + String.from_int(tag)
}

@inline(never)
fn mixed_usdt(dyn_prov: String, cond: Bool, x: Int) -> Int {
  usdt_probe("adv_static", "site_one")
  usdt_probe1("adv_static", "imm_0xe8", 232)
  usdt_probe(dyn_prov, "dynamic_site")
  usdt_probe("adv_static", if cond { dyn_str(1) } else { "boom_if_static" })
  usdt_probe("adv_static", match x {
    0 { dyn_str(2) }
    _ { "boom_match_static" }
  })
  let p = if cond { dyn_str(3) } else { "boom_let_static" }
  usdt_probe("adv_static", p)
  usdt_probe("adv_static", "site_two")
  7
}

fn main() -> Unit {
  let dyn_s = dyn_str(42)
  assert mixed_usdt(dyn_s, true, 0) == 7
  assert mixed_usdt(dyn_s, false, 1) == 7
}
''', encoding="utf-8")

    qemu = shutil.which("qemu-aarch64-static")
    for label, flags, is_a64 in [
        ("x64_rel_strip", ["--release", "--strip"], False),
        ("x64_noopt", ["--no-opt"], False),
        ("a64_rel", ["--target", "aarch64-linux", "--release"], True),
        ("a64_noopt", ["--target", "aarch64-linux", "--no-opt"], True),
    ]:
        ub = td / f"usdt_adv_{label}"
        rbu = run_cmd([compiler, "build", usdt_adv_src, *flags, "--forbid-unsafe", "--features", "leak-check", "--no-cache", "-o", ub, "--human"])
        check(rbu.returncode == 0, f"mixed static+dynamic+CFG USDT builds ({label})", rbu.stdout + rbu.stderr)
        if rbu.returncode != 0:
            continue
        if not is_a64:
            rru = run_cmd([ub])
            check(rru.returncode == 0 and rru.stderr == "", f"mixed static+dynamic+CFG USDT executes with 0 leaks ({label})", rru.stdout + rru.stderr)
        elif qemu:
            rru = run_cmd([qemu, ub])
            check(rru.returncode == 0 and rru.stderr == "", f"mixed static+dynamic+CFG USDT executes under qemu with 0 leaks ({label})", rru.stdout + rru.stderr)
        rn = run_cmd([READELF, "-n", ub])
        probes = parse_readelf_stapsdt(rn.stdout)
        names = sorted(p["name"] for p in probes if p["provider"] == "adv_static")
        check(
            names == ["imm_0xe8", "site_one", "site_two"],
            f"mixed static+dynamic+CFG USDT emits only the 3 true static probes & rejects all if/match merges ({label})",
            f"got={names}\n{rn.stdout}",
        )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = ap.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.exists(), f"compiler not found: {compiler}"
    print(f"Testing Dynamic Tracing & Telemetry with: {compiler}")

    with tempfile.TemporaryDirectory(prefix="sweat-trace-telemetry-") as tmp:
        td = Path(tmp)
        test_section_1_invariants(compiler, td)
        test_section_2_elf_usdt_probes(compiler, td)
        test_section_3_zero_alloc_hot_paths(compiler, td)
        test_section_4_std_trace_full(compiler, td)
        test_section_5_std_telemetry_full(compiler, td)
        test_section_6_live_web_auto_instrumentation(compiler, td)
        test_section_7_five_target_check(compiler, td)
        test_section_8_adversarial_hardening(compiler, td)

    print(f"\n=== SUMMARY (test_trace_telemetry): {PASS} passed, {FAIL} failed ===")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
