#!/usr/bin/env python3
"""Sweat Security, Memory-Safety, Binary-Hardening, Cross-Target Wave 3 Parity
& Deep Differential/Crash-Freedom Fuzzer Suite (600+ checks).

Covers:
  1. ELF64 Binary Hardening & Live PROT_NONE Stack Guard Page Audit
     - sweat-stage2, examples/hello --strip (840 B x64 / 792 B a64), tase-pqc, tase-httpd
     - 0 RWX segments, NX PT_GNU_STACK (PF_R|PF_W), ET_DYN PIE, 0 PT_INTERP on static builds
     - Verified live PROT_NONE 4 KiB guard pages on Thread.start, async task, and effect fibers
  2. Allocation Overflow, Integer Overflow & OOB Torture (x86-64, AArch64 QEMU, Wasm32 Node)
     - Huge/negative Channel & SyncChannel capacities, huge heap_alloc / Wasm32 32-bit wraparound
     - Slice bounds & UTF-8 char-boundary traps, List/Array OOB, narrow/64-bit mul/div/neg/shift traps
  3. Cross-Target Wave 3 Feature Parity (x64 --release & --no-opt, AArch64 QEMU, Wasm32 Node)
     - Checked slices (List/String/Bytes/temp), String Ord (< <= > >=), default struct fields,
       raw/multiline strings, generic trait bounds/default methods/conditional impls, Buf,
       effect-polymorphic List HOFs (x64 & AArch64), and optimizer/regalloc regression tests
  4. 300+ Case Randomized Differential Compiler Fuzzer (--release vs --no-opt + cross-target subset)
     - Arithmetic, shifts, slices, structs/SROA/LICM, Box/Weak, Drop/with, List HOFs, closures,
       enums, algebraic effects, comptime (0 mismatches, 0 crashes, 0 heap leaks)
  5. 220+ Case Hostile Malformed-Input Crash-Freedom Fuzzer (0 signal deaths, 0 runtime panics)
     - Sweat compiler (check/build/fmt), std.json.parse, std.regex, std.url.parse_url,
       std.base64.decode, std.uuid.parse, sweat cas corrupt SQLite3 DBs, sweat bindgen hostile .h
"""

import argparse
import concurrent.futures
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile

from elf_checks import ET_DYN, PF_R, PF_W, PF_X, PT_GNU_STACK, PT_INTERP, assert_zero_libc_pie, parse_elf64

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_COMPILER = os.path.join(ROOT, "build", "sweat-stage2")
QEMU_A64 = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64") or "/usr/bin/qemu-aarch64"
NODE = shutil.which("node") or "/usr/bin/node"

passed = 0
failed = 0
failures = []


def check(cond, name, detail=""):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        msg = f"  [FAIL] {name}" + (f"\n         {detail}" if detail else "")
        failures.append(msg)
        print(msg, flush=True)


def run_cmd(args, cwd=None, timeout=45):
    return subprocess.run(
        args, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout
    )


def run_cmd_bytes(args, cwd=None, timeout=45):
    return subprocess.run(
        args, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout
    )


def build_x64(compiler, src_path, out_path, extra=None):
    cmd = [compiler, "build", src_path, "--no-cache", "-o", out_path, "--human"]
    if extra:
        cmd.extend(extra)
    return run_cmd(cmd)


def build_a64(compiler, src_path, out_path, extra=None):
    cmd = [compiler, "build", src_path, "--target", "aarch64", "--no-cache", "-o", out_path, "--human"]
    if extra:
        cmd.extend(extra)
    return run_cmd(cmd)


def build_wasm(compiler, src_path, out_path, extra=None):
    cmd = [compiler, "build", src_path, "--target", "wasm32", "--no-cache", "-o", out_path, "--human"]
    if extra:
        cmd.extend(extra)
    return run_cmd(cmd)


def run_a64(bin_path, timeout=45):
    return run_cmd([QEMU_A64, bin_path], timeout=timeout)


def run_wasm_wasi(wasm_path, timeout=45):
    script = f"""
const fs = require('fs');
const {{ WASI }} = require('wasi');
const buf = fs.readFileSync({wasm_path!r});
if (!WebAssembly.validate(buf)) {{
  console.error('WebAssembly.validate failed');
  process.exit(2);
}}
const wasi = new WASI({{ version: 'preview1' }});
const mod = new WebAssembly.Module(buf);
const inst = new WebAssembly.Instance(mod, wasi.getImportObject());
const rc = wasi.start(inst);
if (rc) process.exit(rc);
"""
    return run_cmd([NODE, "-e", script], timeout=timeout)


def run_wasm_expect_trap(wasm_path, timeout=45):
    script = f"""
const fs = require('fs');
const {{ WASI }} = require('wasi');
const buf = fs.readFileSync({wasm_path!r});
if (!WebAssembly.validate(buf)) {{
  console.error('WebAssembly.validate failed');
  process.exit(2);
}}
const wasi = new WASI({{ version: 'preview1' }});
const mod = new WebAssembly.Module(buf);
const inst = new WebAssembly.Instance(mod, wasi.getImportObject());
try {{
  wasi.start(inst);
  console.error('ERROR: expected trap, exited normally');
  process.exit(3);
}} catch (e) {{
  const msg = String(e && e.message || e);
  if (e instanceof WebAssembly.RuntimeError && (msg.includes('unreachable') || msg.includes('out of bounds'))) {{
    console.log('TRAPPED_WASM');
    process.exit(0);
  }}
  console.error('ERROR: unexpected exception: ' + e);
  process.exit(4);
}}
"""
    return run_cmd([NODE, "-e", script], timeout=timeout)


# =============================================================================
# 1. ELF64 Binary Hardening & Live PROT_NONE Stack Guard Page Audit
# =============================================================================

def audit_elf_binary(path, label, expect_static=True, expect_size=None, expect_machine=None):
    e_type, e_machine, phdrs, fsize = parse_elf64(path)
    rwx = [p for p in phdrs if (p[1] & (PF_W | PF_X)) == (PF_W | PF_X)]
    interps = [p for p in phdrs if p[0] == PT_INTERP]
    gnu_stacks = [p for p in phdrs if p[0] == PT_GNU_STACK]

    check(e_type == ET_DYN, f"ELF {label}: ET_DYN PIE", f"e_type={e_type}")
    check(len(rwx) == 0, f"ELF {label}: 0 RWX segments", f"rwx={rwx}")
    check(
        len(gnu_stacks) >= 1 and all(p[1] == (PF_R | PF_W) for p in gnu_stacks),
        f"ELF {label}: PT_GNU_STACK is NX (PF_R|PF_W)",
        f"gnu_stacks={gnu_stacks}",
    )
    if expect_static:
        check(len(interps) == 0, f"ELF {label}: 0 PT_INTERP (zero-libc static)", f"interps={interps}")
    if expect_size is not None:
        check(fsize == expect_size, f"ELF {label}: exact size == {expect_size} B", f"got {fsize} B")
    if expect_machine is not None:
        check(e_machine == expect_machine, f"ELF {label}: e_machine == {expect_machine}", f"got {e_machine}")


def run_elf_and_guard_audit(compiler, td):
    print("\n=== 1. ELF64 Binary Hardening & Stack Guard Page Audit ===", flush=True)
    # 1a. sweat-stage2
    audit_elf_binary(compiler, "sweat-stage2", expect_static=True, expect_machine=62)

    # 1b. examples/hello --strip (x86-64 = 840 B, AArch64 = 792 B)
    hello_dir = os.path.join(ROOT, "examples", "hello")
    hx = os.path.join(td, "hello_x64")
    ha = os.path.join(td, "hello_a64")
    bx = build_x64(compiler, hello_dir, hx, ["--strip"])
    ba = build_a64(compiler, hello_dir, ha, ["--strip"])
    check(bx.returncode == 0, "build examples/hello --strip (x64)", bx.stderr)
    check(ba.returncode == 0, "build examples/hello --strip (a64)", ba.stderr)
    if bx.returncode == 0:
        audit_elf_binary(hx, "hello_x64_strip", expect_static=True, expect_size=840, expect_machine=62)
        # Exercise the shared header checker on non-executable fixture files.
        with open(hx, "rb") as f:
            image = f.read()
        base, = struct.unpack_from("<Q", image, 32)
        stride, count = struct.unpack_from("<HH", image, 54)
        stack = next(base + i * stride for i in range(count)
                     if struct.unpack_from("<I", image, base + i * stride)[0] == PT_GNU_STACK)
        fixture = os.path.join(td, "header-only.elf")
        for label, pos, fmt, value in (("missing stack", stack, "I", 0),
                                       ("executable stack", stack + 4, "I", PF_R | PF_X),
                                       ("writable executable", stack + 4, "I", PF_W | PF_X),
                                       ("interpreter", stack, "I", PT_INTERP),
                                       ("non-PIE", 16, "H", 2), ("truncated table", 54, "H", 1)):
            changed = bytearray(image)
            struct.pack_into("<" + fmt, changed, pos, value)
            with open(fixture, "wb") as f:
                f.write(changed)
            check(not assert_zero_libc_pie(fixture)[0], f"shared ELF checks reject {label}")
        rx = run_cmd([hx])
        check(rx.returncode == 0 and rx.stdout.strip() == "Hello, world!", "run hello_x64_strip", rx.stderr)
    if ba.returncode == 0:
        audit_elf_binary(ha, "hello_a64_strip", expect_static=True, expect_size=792, expect_machine=183)
        ra = run_a64(ha)
        check(ra.returncode == 0 and ra.stdout.strip() == "Hello, world!", "run hello_a64_strip (QEMU)", ra.stderr)

    # 1c. examples/tase-pqc (-lcrypto) & examples/tase-httpd (static PIE)
    pqc_bin = os.path.join(td, "tase_pqc")
    bp = build_x64(compiler, os.path.join(ROOT, "examples", "tase-pqc"), pqc_bin, ["-lcrypto"])
    check(bp.returncode == 0, "build examples/tase-pqc -lcrypto", bp.stderr)
    if bp.returncode == 0:
        audit_elf_binary(pqc_bin, "tase-pqc", expect_static=False, expect_machine=62)

    httpd_bin = os.path.join(td, "tase_httpd")
    bh = build_x64(compiler, os.path.join(ROOT, "examples", "tase-httpd"), httpd_bin)
    check(bh.returncode == 0, "build examples/tase-httpd", bh.stderr)
    if bh.returncode == 0:
        audit_elf_binary(httpd_bin, "tase-httpd", expect_static=True, expect_machine=62)

    # 1d. Live PROT_NONE 4 KiB guard-page verification on Thread.start, async spawn, and effect fibers!
    # We inspect /proc/self/maps from INSIDE each stack to confirm a `---p` 0x1000-byte VMA
    # immediately beneath the running stack's RW mapping.
    guard_src = r'''
module main
use std.io (println)
use std.fs (read_to_string)
use std.rt (heap_live_count, to_int)
use std.thread (Thread)

effect Ping {
  fn ping(x: Int) -> Int
}

fn parse_hex(s: String) -> Int {
  var v = 0
  var i = 0usize
  let n = s.len()
  while i < n {
    let b = s.byte_at(i)
    var d = 0
    if b >= 48u8 && b <= 57u8 {
      d = to_int(b - 48u8)
    } else if b >= 97u8 && b <= 102u8 {
      d = to_int(b - 97u8) + 10
    } else if b >= 65u8 && b <= 70u8 {
      d = to_int(b - 65u8) + 10
    }
    v = v * 16 + d
    i += 1usize
  }
  v
}

fn count_guard_pages() io -> Int {
  let maps = read_to_string("/proc/self/maps") else { return -1 }
  var cnt = 0
  let lines = maps.split("\n")
  for line in lines {
    if line.contains(" ---p 00000000 00:00 0") {
      let sp = line.split(" ")
      if sp.len() > 0usize {
        let rng = sp[0].split("-")
        if rng.len() == 2usize {
          let lo = parse_hex(rng[0])
          let hi = parse_hex(rng[1])
          if hi - lo == 4096 {
            cnt += 1
          }
        }
      }
    }
  }
  cnt
}

fn task_worker(base: Int) async io -> Int {
  let cur = count_guard_pages()
  cur - base
}

fn eff_worker(base: Int) io, Ping -> Int {
  let v = perform Ping.ping(10)
  let cur = count_guard_pages()
  (cur - base) * 100 + v
}

fn main() async io -> Unit {
  let base_g = count_guard_pages()
  /* 1. Thread.start guard page */
  let th = Thread.start(fn() io -> Int {
    let cur = count_guard_pages()
    cur - base_g
  })
  let th_delta = th.join()
  /* 2. Async task fiber guard page (and pooled reuse on second scope) */
  var task_delta = 0
  scope {
    let t = spawn task_worker(base_g)
    task_delta = t.join()
  }
  let pooled_g = count_guard_pages()
  var task_delta2 = 0
  scope {
    let t2 = spawn task_worker(base_g)
    task_delta2 = t2.join()
  }
  /* 3. Algebraic effect fiber guard page (non-tail-resumptive forces fiber) */
  let eff_res = handle {
    eff_worker(base_g)
  } with Ping {
    fn ping(x, resume) {
      let r = resume(x + 1)
      r + 0
    }
  }
  let after_g = count_guard_pages()
  assert th_delta >= 1
  assert task_delta >= 1
  assert task_delta2 >= 1
  assert (eff_res / 100) >= 1
  assert (eff_res % 100) == 11
  assert pooled_g == base_g + 1
  assert after_g == pooled_g
  println("GUARDS_OK {th_delta} {task_delta} {eff_res}")
}
'''
    gp = os.path.join(td, "guard_check.swt")
    gb_x64 = os.path.join(td, "guard_check_x64")
    with open(gp, "w") as f:
        f.write(guard_src)
    bgx = build_x64(compiler, gp, gb_x64)
    check(bgx.returncode == 0, "build live PROT_NONE guard-page test (x64)", bgx.stderr)
    if bgx.returncode == 0:
        rgx = run_cmd([gb_x64])
        check(
            rgx.returncode == 0 and rgx.stdout.strip().startswith("GUARDS_OK"),
            "live PROT_NONE 4 KiB guard pages verified on Thread/Task/Effect stacks (x64)",
            f"rc={rgx.returncode} out={rgx.stdout!r} err={rgx.stderr!r}",
        )

    # 1e. Guard-page active SIGSEGV enforcement on deep stack overflow inside Thread.start
    stk_ovf_src = r'''
module main
use std.thread (Thread)
struct Pad64 { a: Int, b: Int, c: Int, d: Int, e: Int, f: Int, g: Int, h: Int }
struct Pad512 {
  p0: Pad64
  p1: Pad64
  p2: Pad64
  p3: Pad64
  p4: Pad64
  p5: Pad64
  p6: Pad64
  p7: Pad64
}
fn mk_pad(n: Int) -> Pad64 {
  Pad64(a: n, b: n, c: n, d: n, e: n, f: n, g: n, h: n)
}
fn blow(n: Int) -> Int {
  let z = mk_pad(n)
  let buf = Pad512(p0: z, p1: z, p2: z, p3: z, p4: z, p5: z, p6: z, p7: z)
  if n == 0 {
    return buf.p0.a
  }
  blow(n - 1) + buf.p7.h
}
fn main() io -> Unit {
  let th = Thread.start(fn() -> Int { blow(700) })
  let _ = th.join()
}
'''
    sp_ovf = os.path.join(td, "stk_ovf.swt")
    sb_ovf = os.path.join(td, "stk_ovf_x64")
    with open(sp_ovf, "w") as f:
        f.write(stk_ovf_src)
    bso = build_x64(compiler, sp_ovf, sb_ovf, ["--no-opt"])
    check(bso.returncode == 0, "build Thread.start guard-page overflow test", bso.stderr)
    if bso.returncode == 0:
        rso = run_cmd([sb_ovf])
        # Guard page catches stack overflow with SIGSEGV (-11) instead of silently corrupting adjacent memory
        check(
            rso.returncode == -11,
            "Thread.start PROT_NONE guard page traps stack overflow with SIGSEGV",
            f"rc={rso.returncode}",
        )


# =============================================================================
# 2. Allocation Overflow, Integer Overflow & OOB Torture (x64, AArch64, Wasm32)
# =============================================================================

def run_overflow_and_oob_torture(compiler, td):
    print("\n=== 2. Allocation Overflow, Integer Overflow & OOB Torture (x64 / AArch64 / Wasm32) ===", flush=True)

    # 2a. x64 & AArch64 runtime allocation overflow traps (Channel, SyncChannel, heap_alloc)
    alloc_traps_native = [
        ("chan_neg_cap", "use std.io (println)\nfn main() async io { let n: Int = 0 - 1; let c = Channel[Int](n); println(\"{c.len()}\") }\n"),
        ("chan_mul_wrap", "use std.io (println)\nfn main() async io { let n: Int = 2305843009213693953; let c = Channel[Int](n); println(\"{c.len()}\") }\n"),
        ("chan_huge_cap", "use std.io (println)\nfn main() async io { let n: Int = 4611686018427387905; let c = Channel[Int](n); println(\"{c.len()}\") }\n"),
        ("schan_neg_cap", "use std.thread (SyncChannel)\nfn main() io { let n: Int = 0 - 5; let c = SyncChannel[Int](n); let _ = c.len() }\n"),
        ("schan_mul_wrap", "use std.thread (SyncChannel)\nfn main() io { let n: Int = 2305843009213693953; let c = SyncChannel[Int](n); let _ = c.len() }\n"),
        ("heap_alloc_wrap_u64max", "use std.rt (heap_alloc)\nfn main() io { let p = unsafe { heap_alloc(0xfffffffffffffff0usize) }; let _ = p }\n"),
        ("heap_alloc_huge_i64max", "use std.rt (heap_alloc)\nfn main() io { let p = unsafe { heap_alloc(0x7ffffffffffffff0usize) }; let _ = p }\n"),
    ]
    for name, src in alloc_traps_native:
        p = os.path.join(td, f"trap_{name}.swt")
        with open(p, "w") as f:
            f.write(src)
        bx_out = os.path.join(td, f"trap_{name}_x64")
        ba_out = os.path.join(td, f"trap_{name}_a64")
        bx = build_x64(compiler, p, bx_out)
        check(bx.returncode == 0, f"build x64 trap {name}", bx.stderr)
        if bx.returncode == 0:
            rx = run_cmd([bx_out])
            check(rx.returncode == 101, f"x64 trap {name} exits cleanly rc=101", f"rc={rx.returncode} err={rx.stderr!r}")
        ba = build_a64(compiler, p, ba_out)
        check(ba.returncode == 0, f"build a64 trap {name}", ba.stderr)
        if ba.returncode == 0:
            ra = run_a64(ba_out)
            check(ra.returncode == 101, f"a64 trap {name} exits cleanly rc=101 (QEMU)", f"rc={ra.returncode} err={ra.stderr!r}")

    # 2b. Wasm32 32-bit wraparound & allocation overflow traps
    wasm_alloc_traps = [
        ("wasm_alloc_64to32_wrap", "use std.rt (heap_alloc)\nfn main() { let _ = unsafe { heap_alloc(0x100000010usize) } }\n"),
        ("wasm_alloc_u32_max", "use std.rt (heap_alloc)\nfn main() { let _ = unsafe { heap_alloc(0xffffffffusize) } }\n"),
        ("wasm_alloc_above_2g", "use std.rt (heap_alloc)\nfn main() { let _ = unsafe { heap_alloc(0x7fff0001usize) } }\n"),
        ("wasm_alloc_u64_wrap", "use std.rt (heap_alloc)\nfn main() { let _ = unsafe { heap_alloc(0xfffffffffffffff0usize) } }\n"),
    ]
    for name, src in wasm_alloc_traps:
        p = os.path.join(td, f"{name}.swt")
        w = os.path.join(td, f"{name}.wasm")
        with open(p, "w") as f:
            f.write(src)
        bw = build_wasm(compiler, p, w)
        check(bw.returncode == 0, f"build {name}", bw.stderr)
        if bw.returncode == 0:
            rw = run_wasm_expect_trap(w)
            check(rw.returncode == 0, f"{name} traps cleanly (unreachable)", rw.stderr + rw.stdout)

    # 2c. Cross-target (x64, AArch64, Wasm32) Slice OOB, UTF-8 boundary, List OOB & Integer Overflow traps
    cross_traps = [
        ("slice_list_inverted", "fn main() { var xs = List[Int](); xs.push(1); xs.push(2); xs.push(3); let _ = xs[2..1] }\n"),
        ("slice_list_oob_hi", "fn main() { var xs = List[Int](); xs.push(1); xs.push(2); let _ = xs[0..3] }\n"),
        ("slice_list_oob_incl", "fn main() { var xs = List[Int](); xs.push(1); xs.push(2); let _ = xs[0..=2] }\n"),
        ("slice_list_neg_lo", "fn main() { var xs = List[Int](); xs.push(1); xs.push(2); let lo = 0 - 1; let _ = xs[lo..1] }\n"),
        ("slice_str_utf8_lo", "fn main() { let s = \"h\\u{e9}llo\"; let _ = s[2..4] }\n"),
        ("slice_str_utf8_hi", "fn main() { let s = \"h\\u{e9}llo\"; let _ = s[0..2] }\n"),
        ("slice_str_oob", "fn main() { let s = \"abc\"; let _ = s[0..4] }\n"),
        ("list_oob_neg", "fn main() { var xs = List[Int](); xs.push(42); let i = 0 - 1; let _ = xs[i] }\n"),
        ("list_oob_len", "fn main() { var xs = List[Int](); xs.push(42); let i = 1; let _ = xs[i] }\n"),
        ("mul_i64_ovf", "fn f(a: Int, b: Int) -> Int { a * b }\nfn main() { let _ = f(4611686018427387904, 2) }\n"),
        ("mul_u64_ovf", "fn f(a: U64, b: U64) -> U64 { a * b }\nfn main() { let _ = f(0x8000000000000001u64, 2u64) }\n"),
        ("mul_i32_ovf", "fn f(a: I32, b: I32) -> I32 { a * b }\nfn main() { let _ = f(1000000i32, 3000i32) }\n"),
        ("mul_i8_ovf", "fn f(a: I8, b: I8) -> I8 { a * b }\nfn main() { let _ = f(20i8, 10i8) }\n"),
        ("add_i16_ovf", "fn f(a: I16, b: I16) -> I16 { a + b }\nfn main() { let _ = f(32767i16, 1i16) }\n"),
        ("add_u16_ovf", "fn f(a: U16, b: U16) -> U16 { a + b }\nfn main() { let _ = f(65535u16, 1u16) }\n"),
        ("div_int_min_neg1", "fn f(a: Int, b: Int) -> Int { a / b }\nfn main() { let m: Int = -9223372036854775807 - 1; let _ = f(m, -1) }\n"),
        ("rem_int_min_neg1", "fn f(a: Int, b: Int) -> Int { a % b }\nfn main() { let m: Int = -9223372036854775807 - 1; let _ = f(m, -1) }\n"),
        ("neg_i32_min", "fn f(a: I32) -> I32 { -a }\nfn main() { let m: I32 = -2147483647i32 - 1i32; let _ = f(m) }\n"),
        ("neg_i8_min", "fn f(a: I8) -> I8 { -a }\nfn main() { let m: I8 = -127i8 - 1i8; let _ = f(m) }\n"),
        ("shift_oob_64", "fn f(a: Int, s: Int) -> Int { a << s }\nfn main() { let _ = f(1, 64) }\n"),
    ]
    for name, src in cross_traps:
        p = os.path.join(td, f"ctrap_{name}.swt")
        with open(p, "w") as f:
            f.write(src)
        ox = os.path.join(td, f"ctrap_{name}_x64")
        oa = os.path.join(td, f"ctrap_{name}_a64")
        ow = os.path.join(td, f"ctrap_{name}.wasm")
        bx = build_x64(compiler, p, ox)
        ba = build_a64(compiler, p, oa)
        bw = build_wasm(compiler, p, ow)
        if bx.returncode == 0:
            rx = run_cmd([ox])
            check(rx.returncode == 101, f"x64 trap {name} (rc=101)", f"rc={rx.returncode}")
        else:
            check(False, f"build x64 trap {name}", bx.stderr)
        if ba.returncode == 0:
            ra = run_a64(oa)
            check(ra.returncode == 101, f"a64 trap {name} (QEMU rc=101)", f"rc={ra.returncode}")
        else:
            check(False, f"build a64 trap {name}", ba.stderr)
        if bw.returncode == 0:
            rw = run_wasm_expect_trap(ow)
            check(rw.returncode == 0, f"wasm32 trap {name} (unreachable)", rw.stderr + rw.stdout)
        else:
            check(False, f"build wasm32 trap {name}", bw.stderr)


# =============================================================================
# 3. Cross-Target Wave 3 Feature Parity & Optimizer/Regalloc Regressions
# =============================================================================

def run_wave3_parity_and_opt_regressions(compiler, td):
    print("\n=== 3. Cross-Target Wave 3 Parity (x64 / AArch64 / Wasm32) & Opt Regressions ===", flush=True)

    # 3a. Full Wave 3 cross-target parity program (all 3 targets, 0 leaks)
    w3_parity_src = r'''
module main
use std.io (println)
use std.rt (heap_live_count, buf_alloc, buf_free, store_u8, load_u8, to_int)

trait Scorable {
  fn score(ref self) -> Int
  fn bonus(ref self) -> Int {
    self.score() * 2 + 5
  }
}

struct Metric {
  val: Int = 10
  tag: String = "def"
}

impl Scorable for Metric {
  fn score(ref self) -> Int {
    self.val + to_int(self.tag.len())
  }
}

struct Wrap[T] {
  item: T
}

impl[T: Scorable] Scorable for Wrap[T] {
  fn score(ref self) -> Int {
    self.item.score() + 100
  }
}

fn eval_score[T](ref x: T) -> Int where T: Scorable {
  x.bonus()
}

fn test_all() io -> String {
  /* 1. Default struct fields (omitted, partial, overridden, RC String default) */
  let m0 = Metric()
  let m1 = Metric(val: 20)
  let m2 = Metric(val: 30, tag: "custom")
  let w = Wrap(item: m2)
  let sc_sum = eval_score(m0) + eval_score(m1) + eval_score(w)

  /* 2. Raw & multiline dedented strings */
  let rs = r"a\nb\tc"
  let rs2 = r#"say "hi" \o/"#
  let ml = """
    line1
      line2
    line3
  """

  /* 3. Checked slices on List[Int], List[String], String (ASCII & UTF-8), Bytes & temps */
  var nums = List[Int]()
  for i in 0..8 {
    nums.push((i + 1) * 10)
  }
  let s_mid = nums[2..5]
  let s_incl = nums[1..=3]
  let s_open_l = nums[..3]
  let s_open_r = nums[5..]
  let s_all = nums[..]
  let s_empty = nums[4..4]
  var slice_acc = 0
  for v in s_mid { slice_acc += v }
  for v in s_incl { slice_acc += v }
  for v in s_open_l { slice_acc += v }
  for v in s_open_r { slice_acc += v }
  slice_acc += to_int(s_all.len()) * 1000 + to_int(s_empty.len())

  /* List[String] slicing (exercises RC retain + drop with 0 leaks!) */
  var words = List[String]()
  words.push("delta-" + "4")
  words.push("alpha-" + "1")
  words.push("gamma-" + "3")
  words.push("beta-" + "2")
  let wslice = words[1..=2]
  let w_joined = wslice[0] + "|" + wslice[1]

  /* String slicing (ASCII + multi-byte UTF-8 + temp concat) */
  let ascii = "abcdefghij"
  let sa1 = ascii[2..6]
  let sa2 = ascii[..3]
  let sa3 = ascii[7..]
  let sa4 = ascii[1..=4]
  let stemp = ("hello " + "world")[3..9]
  let u8s = "caf\u{e9}!"
  let su = u8s[0..5]

  /* Bytes slicing */
  var bs = Bytes.empty()
  bs.push(10u8)
  bs.push(20u8)
  bs.push(30u8)
  bs.push(40u8)
  let bsl = bs[1..=2]
  let bsum = to_int(bsl[0]) + to_int(bsl[1])

  /* 4. String Ord (<, <=, >, >=, ==, !=) & List[String].sort_by() */
  var ord_bits = 0
  if "apple" < "banana" { ord_bits += 1 }
  if "banana" < "apple" { ord_bits += 2 }
  if "abc" <= "abc" { ord_bits += 4 }
  if "abc" < "abcd" { ord_bits += 8 }
  if "abcd" > "abc" { ord_bits += 16 }
  if "z" >= "a" { ord_bits += 32 }
  if "" < "a" { ord_bits += 64 }
  if "" <= "" { ord_bits += 128 }
  let dyn_a = "foo" + "1"
  let dyn_b = "foo" + "2"
  if dyn_a < dyn_b && dyn_b > dyn_a && dyn_a <= dyn_a && dyn_b >= dyn_a {
    ord_bits += 256
  }
  let sorted_w = words.sort_by(fn(a: String, b: String) -> Int {
    if a < b { -1 } else if a > b { 1 } else { 0 }
  })
  let sort_chk = sorted_w[0] + "," + sorted_w[3]

  /* 5. Buf alloc/free (24B struct check on Wasm32 too!) */
  var buf_val = 0
  unsafe {
    let b = buf_alloc(32usize)
    store_u8(b.ptr, 0usize, 77u8)
    store_u8(b.ptr, 31usize, 88u8)
    buf_val = to_int(load_u8(b.ptr, 0usize)) + to_int(load_u8(b.ptr, 31usize)) + to_int(b.cap)
    buf_free(b)
  }

  "{sc_sum}|{rs.len()}|{rs2.len()}|{ml.len()}|{slice_acc}|{w_joined}|{sa1}|{sa2}|{sa3}|{sa4}|{stemp}|{su}|{bsum}|{ord_bits}|{sort_chk}|{buf_val}"
}

fn run_parity() io -> Unit {
  let out = test_all()
  println(out)
}

fn main() io -> Unit {
  run_parity()
  assert heap_live_count() == 0
}
'''
    w3p = os.path.join(td, "w3_parity.swt")
    with open(w3p, "w") as f:
        f.write(w3_parity_src)
    bx_rel = os.path.join(td, "w3_x64_rel")
    bx_no = os.path.join(td, "w3_x64_noopt")
    ba = os.path.join(td, "w3_a64")
    bw = os.path.join(td, "w3_wasm.wasm")

    r_bx_rel = build_x64(compiler, w3p, bx_rel, ["--release"])
    r_bx_no = build_x64(compiler, w3p, bx_no, ["--no-opt"])
    r_ba = build_a64(compiler, w3p, ba)
    r_bw = build_wasm(compiler, w3p, bw)

    check(r_bx_rel.returncode == 0, "Wave 3 parity build x64 --release", r_bx_rel.stderr)
    check(r_bx_no.returncode == 0, "Wave 3 parity build x64 --no-opt", r_bx_no.stderr)
    check(r_ba.returncode == 0, "Wave 3 parity build AArch64", r_ba.stderr)
    check(r_bw.returncode == 0, "Wave 3 parity build Wasm32", r_bw.stderr)

    outs = {}
    if r_bx_rel.returncode == 0:
        rr = run_cmd([bx_rel])
        check(rr.returncode == 0, "Wave 3 parity run x64 --release (0 leaks)", rr.stderr)
        outs["x64_rel"] = rr.stdout.strip()
    if r_bx_no.returncode == 0:
        rr = run_cmd([bx_no])
        check(rr.returncode == 0, "Wave 3 parity run x64 --no-opt (0 leaks)", rr.stderr)
        outs["x64_noopt"] = rr.stdout.strip()
    if r_ba.returncode == 0:
        rr = run_a64(ba)
        check(rr.returncode == 0, "Wave 3 parity run AArch64 QEMU (0 leaks)", rr.stderr)
        outs["a64"] = rr.stdout.strip()
    if r_bw.returncode == 0:
        rr = run_wasm_wasi(bw)
        check(rr.returncode == 0, "Wave 3 parity run Wasm32 Node (0 leaks)", rr.stderr)
        outs["wasm32"] = rr.stdout.strip()

    if len(outs) == 4:
        ref = outs["x64_noopt"]
        check(outs["x64_rel"] == ref, "Wave 3 parity: x64 --release == --no-opt", f"{outs['x64_rel']!r} != {ref!r}")
        check(outs["a64"] == ref, "Wave 3 parity: AArch64 QEMU == x64 (bit-for-bit)", f"{outs['a64']!r} != {ref!r}")
        check(outs["wasm32"] == ref, "Wave 3 parity: Wasm32 Node == x64 (bit-for-bit)", f"{outs['wasm32']!r} != {ref!r}")

    # 3b. Effect-polymorphic List HOFs (including abort unwinding with RC String elements, 0 leaks) on x64 & AArch64
    eff_hof_src = r'''
module main
use std.io (println)
use std.rt (heap_live_count, to_int)

effect Bail {
  fn stop(code: Int) -> Int
}

effect Scale {
  fn factor(x: Int) -> Int
}

fn run_eff_hofs() -> String {
  var xs = List[String]()
  xs.push("a-" + "1")
  xs.push("b-" + "2")
  xs.push("c-" + "3")
  xs.push("d-" + "4")

  /* 1. Resume-performing List.map & List.fold */
  let mapped = handle {
    xs.map(fn(s: String) Scale -> String {
      let f = perform Scale.factor(to_int(s.len()))
      s + ":" + String.from_int(f)
    })
  } with Scale {
    fn factor(x, resume) { resume(x * 10) }
  }

  /* 2. Aborting List.map (must drop partially-built dest list + closure env, 0 leaks!) */
  let prefix = "tag-" + "captured"
  let aborted_map = handle {
    let _ = xs.map(fn(s: String) Bail -> String {
      if s == "c-3" {
        let _ = perform Bail.stop(77)
      }
      prefix + s
    })
    0
  } with Bail {
    fn stop(c, resume) { c }
  }

  /* 3. Aborting List.filter */
  let aborted_flt = handle {
    let _ = xs.filter(fn(s: String) Bail -> Bool {
      if s == "b-2" {
        let _ = perform Bail.stop(88)
      }
      s.len() > 0usize
    })
    0
  } with Bail {
    fn stop(c, resume) { c }
  }

  /* 4. Aborting List.fold */
  let aborted_fld = handle {
    let _ = xs.fold("init-" + "acc", fn(acc: String, s: String) Bail -> String {
      if s == "c-3" {
        let _ = perform Bail.stop(99)
      }
      acc + s
    })
    0
  } with Bail {
    fn stop(c, resume) { c }
  }

  /* 5. Aborting List.sort_by */
  let aborted_srt = handle {
    let _ = xs.sort_by(fn(a: String, b: String) Bail -> Int {
      if a == "c-3" || b == "c-3" {
        let _ = perform Bail.stop(55)
      }
      if a < b { -1 } else if a > b { 1 } else { 0 }
    })
    0
  } with Bail {
    fn stop(c, resume) { c }
  }

  /* 6. Aborting List.any / List.all / List.find */
  let aborted_any = handle {
    let _ = xs.any(fn(s: String) Bail -> Bool {
      if s == "b-2" { let _ = perform Bail.stop(11) }
      false
    })
    0
  } with Bail { fn stop(c, resume) { c } }

  let aborted_find = handle {
    let _ = xs.find(fn(s: String) Bail -> Bool {
      if s == "b-2" { let _ = perform Bail.stop(22) }
      false
    })
    0
  } with Bail { fn stop(c, resume) { c } }

  "{mapped[0]}|{mapped[3]}|{aborted_map}|{aborted_flt}|{aborted_fld}|{aborted_srt}|{aborted_any}|{aborted_find}"
}

fn run_and_print_eff() io -> Unit {
  let r = run_eff_hofs()
  println(r)
}

fn main() io -> Unit {
  run_and_print_eff()
  assert heap_live_count() == 0
}
'''
    ehp = os.path.join(td, "eff_hof.swt")
    with open(ehp, "w") as f:
        f.write(eff_hof_src)
    eh_x64_r = os.path.join(td, "eff_hof_x64_rel")
    eh_x64_n = os.path.join(td, "eff_hof_x64_no")
    eh_a64 = os.path.join(td, "eff_hof_a64")
    for lbl, bfn, outp, extra in [
        ("eff_hof x64 --release", build_x64, eh_x64_r, ["--release"]),
        ("eff_hof x64 --no-opt", build_x64, eh_x64_n, ["--no-opt"]),
        ("eff_hof a64", build_a64, eh_a64, None),
    ]:
        br = bfn(compiler, ehp, outp, extra)
        check(br.returncode == 0, f"build {lbl}", br.stderr)
    if all(os.path.exists(p) for p in [eh_x64_r, eh_x64_n, eh_a64]):
        r1 = run_cmd([eh_x64_r])
        r2 = run_cmd([eh_x64_n])
        r3 = run_a64(eh_a64)
        check(r1.returncode == 0 and r2.returncode == 0 and r3.returncode == 0,
              "effect-polymorphic List HOF unwind (0 leaks on x64 & AArch64)",
              f"rc=({r1.returncode},{r2.returncode},{r3.returncode}) errs=({r1.stderr},{r2.stderr},{r3.stderr})")
        check(r1.stdout == r2.stdout and r1.stdout == r3.stdout and "a-1:30|d-4:30|77|88|99|55|11|22" in r1.stdout,
              "effect-polymorphic List HOF output matches x64==a64",
              f"x64_r={r1.stdout!r} x64_n={r2.stdout!r} a64={r3.stdout!r}")

    # 3c. Targeted Optimizer & Regalloc Soundness Regressions
    # Regression 1: LICM inout struct field inside hoisted loop + CoW shared-list element write at constant index
    opt_reg_src = r'''
module main
use std.io (println)
use std.rt (heap_live_count, to_int)

struct Big { x: Int, y: Int, z: Int, w: Int, a: Int }
fn inc_int(inout v: Int) -> Unit { v += 1 }

fn test_licm_inout() -> Int {
  var s = Big(x: 0, y: 1, z: 2, w: 3, a: 4)
  let arr: [Int; 6] = [1, 2, 3, 4, 5, 6]
  var sum = 0
  var i = 0
  while i < 6 {
    sum += s.x + arr[i]
    inc_int(inout s.x)
    i += 1
  }
  sum
}

fn test_cow_const_idx() -> Int {
  var xs = List[Int]()
  for i in 0..8 { xs.push(i * 10) }
  let alias = xs
  var sum = 0
  var i = 0
  while i < to_int(xs.len()) {
    sum += xs[i]
    if i == 2 {
      xs[0] = 999
    }
    i += 1
  }
  sum + xs[0] + alias[0]
}

/* Regression: combined Wave 3 features (slices + defaults + Box/Weak + Drop/with + multishot + SROA + LICM) */
struct DLog { events: List[Int] }
struct DGuard {
  id: Int = 7
  log: Box[DLog]
}
impl Enter for DGuard {
  fn enter(inout self) -> Unit {
    self.log.events.push(self.id * 10)
  }
}
impl Drop for DGuard {
  fn drop(inout self) -> Unit {
    self.log.events.push(self.id)
  }
}

effect Choice {
  fn pick() -> Bool
}

struct Small { a: Int = 3, b: Int = 4 }

fn test_combined_w3() -> Int {
  let log = Box.new(DLog(events: List.empty()))
  let wk = log.downgrade()
  var acc = 0
  with DGuard(log: log) as _ {
    let sm = Small()
    var vals = List[Int]()
    for i in 0..6 { vals.push(i + sm.a + sm.b) }
    let sl = vals[1..=4]
    for v in sl { acc += v }
  }
  let ms = handle {
    let a = perform Choice.pick()
    let b = perform Choice.pick()
    let va = if a { 10 } else { 1 }
    let vb = if b { 20 } else { 2 }
    va + vb
  } with Choice multishot {
    fn pick(resume) { resume(true) + resume(false) }
  }
  let up_ok = match wk.upgrade() {
    .some(bx) { to_int(bx.events.len()) }
    .none { -1 }
  }
  acc + ms + up_ok
}

/* Regression: 550+ call sites in one function (exceeds MAX_RA_CALLS=512) */
fn add1(x: Int) -> Int { x + 1 }
fn test_many_calls(seed: Int) -> Int {
  var a = seed
  var b = seed + 3
  var c = seed + 7
''' + "".join("  a = add1(a)\n" for _ in range(540)) + r'''
  a + b + c
}

fn main() io -> Unit {
  let r1 = test_licm_inout()
  let r2 = test_cow_const_idx()
  let r3 = test_combined_w3()
  let r4 = test_many_calls(5)
  println("{r1}|{r2}|{r3}|{r4}")
  assert heap_live_count() == 0
}
'''
    orp = os.path.join(td, "opt_reg.swt")
    with open(orp, "w") as f:
        f.write(opt_reg_src)
    or_rel = os.path.join(td, "opt_reg_rel")
    or_no = os.path.join(td, "opt_reg_no")
    b1 = build_x64(compiler, orp, or_rel, ["--release"])
    b2 = build_x64(compiler, orp, or_no, ["--no-opt"])
    check(b1.returncode == 0 and b2.returncode == 0, "build opt/regalloc regression suite", b1.stderr + b2.stderr)
    if b1.returncode == 0 and b2.returncode == 0:
        rr1 = run_cmd([or_rel])
        rr2 = run_cmd([or_no])
        check(
            rr1.returncode == 0 and rr2.returncode == 0 and rr1.stdout == rr2.stdout,
            "opt/regalloc regressions: --release == --no-opt (0 leaks)",
            f"rel=({rr1.returncode},{rr1.stdout!r}) no=({rr2.returncode},{rr2.stdout!r})",
        )

    # Regression: match modifying loop index inside while i < xs.len() MUST STILL TRAP OOB in --release!
    bchk_trap_src = r'''
module main
use std.rt (to_int)
fn main() -> Unit {
  var xs = List[Int]()
  for k in 0..4 { xs.push(k) }
  var i = 0
  var s = 0
  while i < to_int(xs.len()) {
    match i {
      1 { i = 99999 }
      _ { () }
    }
    s += xs[i]
    i += 1
  }
  let _ = s
}
'''
    btp = os.path.join(td, "bchk_match_oob.swt")
    with open(btp, "w") as f:
        f.write(bchk_trap_src)
    bt_rel = os.path.join(td, "bchk_match_rel")
    bt_no = os.path.join(td, "bchk_match_no")
    b1 = build_x64(compiler, btp, bt_rel, ["--release"])
    b2 = build_x64(compiler, btp, bt_no, ["--no-opt"])
    check(b1.returncode == 0 and b2.returncode == 0, "build match-in-loop OOB bounds-check regression", b1.stderr + b2.stderr)
    if b1.returncode == 0 and b2.returncode == 0:
        r1 = run_cmd([bt_rel])
        r2 = run_cmd([bt_no])
        check(
            r1.returncode == 101 and r2.returncode == 101,
            "match mutating loop index traps OOB cleanly in BOTH --release and --no-opt (no bounds-elision bypass)",
            f"rel={r1.returncode} no={r2.returncode}",
        )


# =============================================================================
# 4. 300+ Case Randomized Differential Compiler Fuzzer
# =============================================================================

def gen_safe_expr(rng, vnames, depth=0):
    if depth >= 3 or (depth > 0 and rng.random() < 0.45):
        if vnames and rng.random() < 0.65:
            return rng.choice(vnames)
        return str(rng.randint(-40, 40))
    op = rng.choice(["+", "-", "*", "&", "|", "^"])
    lhs = gen_safe_expr(rng, vnames, depth + 1)
    rhs = gen_safe_expr(rng, vnames, depth + 1)
    if op == "*":
        rhs = str(rng.randint(-9, 9))
    return f"({lhs} {op} {rhs})"


def gen_diff_program(rng, idx, cross_target_safe=False):
    """Generate a rich randomized Sweat program covering Wave 1/2/3 features."""
    vnames = [f"v{i}" for i in range(rng.randint(2, 4))]
    c_a = rng.randint(1, 20)
    c_b = rng.randint(1, 15)
    lim = rng.randint(4, 12)
    sh = rng.randint(0, 5)
    lo = rng.randint(0, 2)
    hi = rng.randint(lo, 4)
    incl = rng.choice([True, False])
    slice_op = "..=" if (incl and hi < 4) else ".."
    use_effects = (not cross_target_safe) and (idx % 3 == 0)
    use_multishot = (not cross_target_safe) and (idx % 7 == 0)
    use_comptime = (idx % 4 == 0)
    use_box_drop = (idx % 2 == 0)

    lines = [
        f"module dfuzz_{idx}",
        "use std.io (println)",
        "use std.rt (f64_to_int, heap_live_count, wrapping_add, wrapping_mul, to_int)",
        "",
        f"struct Rec {{ x: Int = {c_a}, y: Int = {c_b}, z: Int = {rng.randint(-10, 10)} }}",
        "enum Tag {",
        "  zero",
        "  one(Int)",
        "  pair(Int, Int)",
        "}",
        "",
        "fn inc_field(inout v: Int) -> Unit { v += 1 }",
    ]
    if use_box_drop:
        lines.extend([
            "struct DLog { events: List[Int] }",
            "struct Tracker { id: Int, log: Box[DLog] }",
            "impl Enter for Tracker {",
            "  fn enter(inout self) -> Unit {",
            "    self.log.events.push(self.id)",
            "  }",
            "}",
            "impl Drop for Tracker {",
            "  fn drop(inout self) -> Unit {",
            "    self.log.events.push(self.id * 2)",
            "  }",
            "}",
        ])
    if use_effects:
        lines.extend([
            "effect Bump { fn bump(n: Int) -> Int }",
        ])
    if use_multishot:
        lines.extend([
            "effect Fork { fn branch() -> Bool }",
        ])

    lines.append("fn compute() -> Int {")
    for vn in vnames:
        lines.append(f"  var {vn}: Int = {rng.randint(-25, 25)}")
    for _ in range(rng.randint(2, 5)):
        t = rng.choice(vnames)
        lines.append(f"  {t} = {gen_safe_expr(rng, vnames, 0)}")

    # Shifts + wrapping math
    lines.append(f"  let shv = ({vnames[0]} << {sh}) ^ ({vnames[1]} >> {rng.randint(0, 3)})")
    lines.append(f"  let wv = wrapping_add(wrapping_mul({vnames[0]}, {rng.randint(3, 17)}), {rng.randint(1, 99)})")

    # Struct default fields + SROA + LICM inout field inside loop
    lines.append(f"  var rec = Rec(x: {vnames[0]})")
    lines.append(f"  let arr: [Int; 5] = [{rng.randint(1,9)}, {rng.randint(1,9)}, {rng.randint(1,9)}, {rng.randint(1,9)}, {rng.randint(1,9)}]")
    lines.append("  var lsum = 0")
    lines.append("  var li = 0")
    lines.append("  while li < 5 {")
    lines.append("    lsum += rec.x + rec.y + arr[li]")
    if idx % 2 == 0:
        lines.append("    inc_field(inout rec.x)")
    else:
        lines.append("    rec.y += 2")
    lines.append("    li += 1")
    lines.append("  }")

    # List[Int] & List[String] + slices + HOFs + String Ord
    lines.append("  var xs = List[Int]()")
    lines.append(f"  for i in 0..{lim} {{ xs.push(i * {rng.randint(2, 5)} + {rng.randint(-5, 5)}) }}")
    lines.append(f"  let sl = xs[{lo}{slice_op}{hi}]")
    lines.append("  let bias = rec.z")
    lines.append("  let mapped = sl.map(fn(e: Int) -> Int { e * 2 + bias })")
    lines.append("  let flt = mapped.filter(fn(e: Int) -> Bool { (e & 1) == 0 || e > 0 })")
    lines.append("  let folded = flt.fold(0, fn(acc: Int, e: Int) -> Int { acc + e })")
    lines.append("  let srt = xs.sort_by(fn(a: Int, b: Int) -> Int { a - b })")
    lines.append("  let has_pos = srt.any(fn(e: Int) -> Bool { e > 0 })")
    lines.append("  let all_small = srt.all(fn(e: Int) -> Bool { e < 1000 })")
    lines.append("  let fnd = match srt.find(fn(e: Int) -> Bool { e >= 2 }) {")
    lines.append("    .some(v) { v }")
    lines.append("    .none { -1 }")
    lines.append("  }")

    # String slices + String Ord + List[String] slice RC
    lines.append("  var ss = List[String]()")
    lines.append("  for i in 0..5 { ss.push(\"s\" + String.from_int(i + 10)) }")
    lines.append(f"  let ssl = ss[{lo}{slice_op}{hi}]")
    lines.append("  var s_acc = to_int(ssl.len())")
    lines.append("  if ssl.len() > 0usize {")
    lines.append("    let sub = ssl[0][1..3]")
    lines.append("    if sub < \"20\" && sub >= \"10\" { s_acc += 7 }")
    lines.append("  }")

    # Enums + match
    lines.append(f"  let tg = Tag.pair({vnames[0]}, {vnames[1]})")
    lines.append("  let ev = match tg {")
    lines.append("    .zero { 0 }")
    lines.append("    .one(a) { a }")
    lines.append("    .pair(a, b) { a * 3 - b }")
    lines.append("  }")

    # Floats
    lines.append(f"  let fv = f64_to_int(({rng.randint(1,9)}.5 * {rng.randint(1,5)}.25) + 2.0)")

    # Box/Weak + Drop/with
    if use_box_drop:
        lines.append("  let bx = Box.new(DLog(events: List.empty()))")
        lines.append("  let wk = bx.downgrade()")
        lines.append("  with Tracker(id: 3, log: bx) as _ {")
        lines.append("    with Tracker(id: 9, log: bx) as _ {")
        lines.append("      lsum += 1")
        lines.append("    }")
        lines.append("  }")
        lines.append("  let dsum = match wk.upgrade() {")
        lines.append("    .some(b2) { b2.events.fold(0, fn(a: Int, x: Int) -> Int { a + x }) }")
        lines.append("    .none { -99 }")
        lines.append("  }")
    else:
        lines.append("  let dsum = 0")

    # Comptime
    if use_comptime:
        k1 = rng.randint(2, 9)
        k2 = rng.randint(3, 11)
        lines.append(f"  let ctv = comptime {{ var s = 0; for j in 0..{k1} {{ s += j * {k2} }}; s }}")
    else:
        lines.append("  let ctv = 0")

    # Algebraic effects
    if use_effects:
        lines.append("  let effv = handle {")
        lines.append("    let e1 = perform Bump.bump(lsum & 31)")
        lines.append("    let e2 = xs[0..3].fold(e1, fn(a: Int, x: Int) Bump -> Int { a + perform Bump.bump(x) })")
        lines.append("    e2")
        lines.append("  } with Bump {")
        lines.append(f"    fn bump(n, resume) {{ resume(n + {rng.randint(1, 5)}) }}")
        lines.append("  }")
    else:
        lines.append("  let effv = 0")

    if use_multishot:
        lines.append("  let msv = handle {")
        lines.append("    let b1 = perform Fork.branch()")
        lines.append("    let b2 = perform Fork.branch()")
        lines.append("    let mv1 = if b1 { 5 } else { 1 }")
        lines.append("    let mv2 = if b2 { 7 } else { 2 }")
        lines.append("    mv1 + mv2")
        lines.append("  } with Fork multishot {")
        lines.append("    fn branch(resume) { resume(true) + resume(false) }")
        lines.append("  }")
    else:
        lines.append("  let msv = 0")

    lines.append("  let bf1 = if has_pos { 1 } else { 0 }")
    lines.append("  let bf2 = if all_small { 2 } else { 0 }")
    lines.append("  let bflags = bf1 + bf2")
    lines.append("  wrapping_add(wrapping_add(shv, wv & 0xffff), lsum + folded + fnd + s_acc + ev + fv + dsum + ctv + effv + msv + bflags)")
    lines.append("}")
    lines.append("")
    lines.append("fn main() io -> Unit {")
    lines.append("  let ans = compute()")
    lines.append("  assert heap_live_count() == 0")
    lines.append("  println(String.from_int(ans))")
    lines.append("}")
    return "\n".join(lines) + "\n"


def _run_one_diff_case(args):
    compiler, td, idx, src, run_cross = args
    p = os.path.join(td, f"df_{idx}.swt")
    b_rel = os.path.join(td, f"df_{idx}_rel")
    b_no = os.path.join(td, f"df_{idx}_no")
    with open(p, "w") as f:
        f.write(src)
    br1 = build_x64(compiler, p, b_rel, ["--release"])
    if br1.returncode != 0:
        return (idx, False, f"build --release failed: {br1.stderr[:300]}", None)
    br2 = build_x64(compiler, p, b_no, ["--no-opt"])
    if br2.returncode != 0:
        return (idx, False, f"build --no-opt failed: {br2.stderr[:300]}", None)
    r1 = run_cmd([b_rel])
    r2 = run_cmd([b_no])
    if r1.returncode != 0 or r2.returncode != 0:
        return (idx, False, f"exec failed: rel=({r1.returncode},{r1.stderr[:160]}) no=({r2.returncode},{r2.stderr[:160]})", None)
    if r1.stdout != r2.stdout:
        return (idx, False, f"MISMATCH --release ({r1.stdout.strip()!r}) != --no-opt ({r2.stdout.strip()!r})", None)

    cross_res = None
    if run_cross:
        ba_out = os.path.join(td, f"df_{idx}_a64")
        bw_out = os.path.join(td, f"df_{idx}.wasm")
        ba = build_a64(compiler, p, ba_out)
        bw = build_wasm(compiler, p, bw_out)
        if ba.returncode != 0:
            cross_res = (False, f"a64 build failed: {ba.stderr[:200]}")
        elif bw.returncode != 0:
            cross_res = (False, f"wasm32 build failed: {bw.stderr[:200]}")
        else:
            ra = run_a64(ba_out)
            rw = run_wasm_wasi(bw_out)
            if ra.returncode != 0 or ra.stdout != r1.stdout:
                cross_res = (False, f"a64 mismatch: rc={ra.returncode} out={ra.stdout!r} vs x64={r1.stdout!r}")
            elif rw.returncode != 0 or rw.stdout != r1.stdout:
                cross_res = (False, f"wasm32 mismatch: rc={rw.returncode} out={rw.stdout!r} vs x64={r1.stdout!r}")
            else:
                cross_res = (True, "")
    return (idx, True, "", cross_res)


def run_differential_fuzzer(compiler, td, n_cases=300, n_cross=15):
    print(f"\n=== 4. Differential Compiler Fuzzer ({n_cases} cases --release vs --no-opt + {n_cross} cross-target) ===", flush=True)
    rng = random.Random(0x5EED_F022)
    jobs = []
    for i in range(n_cases):
        do_cross = i < n_cross
        src = gen_diff_program(rng, i, cross_target_safe=do_cross)
        jobs.append((compiler, td, i, src, do_cross))

    workers = min(8, os.cpu_count() or 4)
    diff_ok = 0
    cross_ok = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        for idx, ok, detail, cross_res in ex.map(_run_one_diff_case, jobs):
            check(ok, f"diff fuzz case #{idx:03d} (--release == --no-opt, 0 leaks)", detail)
            if ok:
                diff_ok += 1
            if cross_res is not None:
                c_ok, c_det = cross_res
                check(c_ok, f"cross-target fuzz case #{idx:03d} (x64 == AArch64 == Wasm32)", c_det)
                if c_ok:
                    cross_ok += 1
    print(f"  Differential summary: {diff_ok}/{n_cases} x64 (--release == --no-opt), {cross_ok}/{n_cross} cross-target (x64==a64==wasm32)", flush=True)


# =============================================================================
# 5. 220+ Case Hostile Malformed-Input Crash-Freedom Fuzzer
# =============================================================================

def no_signal_death(rc):
    """True iff process did NOT die from a fatal signal (SIGSEGV/SIGABRT/SIGFPE/SIGBUS/SIGILL)."""
    return rc >= 0


def build_stdlib_fuzz_driver(compiler, td):
    """Compile ONE Sweat binary that exercises std.json, std.regex, std.url, std.base64, std.uuid on a file."""
    drv_src = r'''
module main
use std.env (args)
use std.fs (read_to_string)
use std.io (println)
use std.rt (heap_live_count)
use std.json (parse as json_parse)
use std.regex (Regex)
use std.url (parse_url)
use std.base64 (decode as b64_decode, decode_url as b64_decode_url)
use std.uuid (parse as uuid_parse)

fn run_mode(mode: String, data: String) -> Int {
  if mode == "json" {
    let _ = json_parse(data) else { return 1 }
    return 0
  }
  if mode == "regex" {
    let re = Regex.compile(data)
    let _ = re.is_match("hello world 12345 abcdef")
    let _ = re.find("aaaabbbbcccc 0123456789")
    return 0
  }
  if mode == "url" {
    let _ = parse_url(data)
    return 0
  }
  if mode == "base64" {
    let _ = b64_decode(data) else {
      let _ = b64_decode_url(data) else { return 1 }
      return 0
    }
    return 0
  }
  if mode == "uuid" {
    let _ = uuid_parse(data) else { return 1 }
    return 0
  }
  2
}

fn main() io -> Unit {
  let av = args()
  if av.len() < 3usize {
    return
  }
  let mode = av[1]
  let path = av[2]
  let content = read_to_string(path) else { return }
  let rc = run_mode(mode, content)
  let _ = rc
}
'''
    p = os.path.join(td, "stdlib_fuzz_drv.swt")
    out = os.path.join(td, "stdlib_fuzz_drv")
    with open(p, "w") as f:
        f.write(drv_src)
    br = build_x64(compiler, p, out)
    check(br.returncode == 0, "build hostile stdlib fuzz driver", br.stderr)
    return out if br.returncode == 0 else None


def gen_corrupt_sqlite_blobs(rng, valid_db_bytes):
    """Generate 25 adversarial / corrupt SQLite3 files targeting B-tree, varint, overflow & record decoding."""
    blobs = []
    # 1-5: Basic header malformations
    blobs.append(("empty", b""))
    blobs.append(("tiny_magic", b"SQLite format 3\x00" + b"\x00" * 50))
    blobs.append(("bad_magic", b"NotSQLiteFormat\x00" + b"\x00" * 4096))
    blobs.append(("zero_pagesize", b"SQLite format 3\x00\x00\x00" + b"\x00" * 4096))
    blobs.append(("nonpow2_pagesize", b"SQLite format 3\x00\x03\x00" + b"\x00" * 4096))

    # 6: Huge reserved byte (usable_size underflow check)
    hdr_res = bytearray(4096)
    hdr_res[:16] = b"SQLite format 3\x00"
    struct.pack_into(">H", hdr_res, 16, 512)
    hdr_res[20] = 255
    blobs.append(("huge_reserved", bytes(hdr_res)))

    # 7: Crafted record with giant serial type blen followed by second column (targets sq_decode_record boff underflow!)
    pg = bytearray(4096)
    pg[:16] = b"SQLite format 3\x00"
    struct.pack_into(">H", pg, 16, 4096)
    pg[100] = 0x0D  # Table leaf
    struct.pack_into(">H", pg, 103, 1)  # 1 cell
    struct.pack_into(">H", pg, 108, 3000)  # cell at 3000
    # Cell: payload_len=12, rowid=1, record: hdr_len=7, col0=huge text (varint 0xFF... -> huge blen), col1=text(15)
    cell = bytes([
        12, 1,
        8,  # hdr_len
        0xFF, 0xFF, 0xFF, 0x7F,  # col0 huge serial type
        15, 15, 15,  # col1..3 text
        65, 66, 67, 68,  # 4 bytes of body
    ])
    pg[3000:3000 + len(cell)] = cell
    blobs.append(("sq_record_boff_underflow", bytes(pg)))

    # 8: Crafted record with 9-byte max varint serial type (0xFFFFFFFFFFFFFFFF -> blen overflow!)
    pg2 = bytearray(4096)
    pg2[:16] = b"SQLite format 3\x00"
    struct.pack_into(">H", pg2, 16, 4096)
    pg2[100] = 0x0D
    struct.pack_into(">H", pg2, 103, 1)
    struct.pack_into(">H", pg2, 108, 2000)
    cell2 = bytes([
        14, 1,
        12,  # hdr_len
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,  # 9-byte max varint
        15, 15,
        65, 66,
    ])
    pg2[2000:2000 + len(cell2)] = cell2
    blobs.append(("sq_record_u64max_serial", bytes(pg2)))

    # 9: Cyclic interior B-tree page pointing to itself
    pg3 = bytearray(8192)
    pg3[:16] = b"SQLite format 3\x00"
    struct.pack_into(">H", pg3, 16, 4096)
    pg3[100] = 0x05  # Table interior
    struct.pack_into(">H", pg3, 103, 1)
    struct.pack_into(">I", pg3, 108, 1)  # rightmost = page 1 (self cycle!)
    struct.pack_into(">H", pg3, 112, 500)
    struct.pack_into(">I", pg3, 500, 1)  # child = page 1
    blobs.append(("btree_self_cycle", bytes(pg3)))

    # 10: Cyclic overflow chain
    pg4 = bytearray(8192)
    pg4[:16] = b"SQLite format 3\x00"
    struct.pack_into(">H", pg4, 16, 4096)
    pg4[100] = 0x0D
    struct.pack_into(">H", pg4, 103, 1)
    struct.pack_into(">H", pg4, 108, 120)
    # payload_len = 6000 (0xAF 0x70 in SQLite varint: 47*128 + 112 = 6128), rowid = 1
    pg4[120] = 0xAF
    pg4[121] = 0x70
    pg4[122] = 0x01
    # overflow page = 2, and page 2 points back to page 2
    struct.pack_into(">I", pg4, 4096, 2)
    blobs.append(("overflow_cycle", bytes(pg4)))

    # 11: Huge ncells (65535)
    pg5 = bytearray(4096)
    pg5[:16] = b"SQLite format 3\x00"
    struct.pack_into(">H", pg5, 16, 4096)
    pg5[100] = 0x0D
    struct.pack_into(">H", pg5, 103, 65535)
    blobs.append(("huge_ncells", bytes(pg5)))

    # 12: OOB cell pointer offset
    pg6 = bytearray(4096)
    pg6[:16] = b"SQLite format 3\x00"
    struct.pack_into(">H", pg6, 16, 4096)
    pg6[100] = 0x0D
    struct.pack_into(">H", pg6, 103, 1)
    struct.pack_into(">H", pg6, 108, 65530)
    blobs.append(("oob_cell_ptr", bytes(pg6)))

    # 13-25: Randomized bitflips & truncations of a real Sweat CAS SQLite3 database
    for k in range(13):
        buf = bytearray(valid_db_bytes)
        if k < 4:
            cut = rng.randint(100, max(101, len(buf) - 1))
            buf = buf[:cut]
        else:
            for _ in range(rng.randint(1, 25)):
                pos = rng.randint(16, len(buf) - 1)
                buf[pos] = rng.choice([0, 1, 0x05, 0x0D, 0x7F, 0x80, 0xFF, rng.randint(0, 255)])
        blobs.append((f"mutated_real_db_{k}", bytes(buf)))
    return blobs


def gen_hostile_c_headers(rng):
    """Generate 25 adversarial C headers targeting sweat bindgen."""
    headers = [
        ("empty", b""),
        ("deep_parens_define", b"#define X " + b"(" * 4000 + b"1" + b")" * 4000 + b"\n"),
        ("deep_unary_minus", b"#define Y " + b"-" * 4000 + b"1\n"),
        ("deep_unary_tilde", b"#define Z " + b"~" * 4000 + b"1\n"),
        ("int_min_div_neg1", b"#define A (-9223372036854775807 - 1)\n#define B (A / -1)\n"),
        ("int_min_rem_neg1", b"#define A (-9223372036854775807 - 1)\n#define B (A % -1)\n"),
        ("div_by_zero", b"#define Z (100 / 0)\n#define R (100 % 0)\n"),
        ("enum_i64max_inc", b"enum E { A = 9223372036854775807, B, C };\n"),
        ("deep_nested_structs", b"struct S0 { " * 300 + b"int x;" + b" }; " * 300 + b"\n"),
        ("unterminated_comment", b"int foo(int a); /* unclosed comment forever"),
        ("unterminated_string", b'extern "C" { const char *s = "unterminated'),
        ("unterminated_char", b"#define C '\\\n"),
        ("weird_fnptr", b"typedef int (*(*(*f)(int))(void))(char*, ...);\nint (*g)(int a, ...);\n"),
        ("only_stars", b"*" * 500 + b"\n"),
        ("only_braces", b"{" * 300 + b"}" * 100 + b"\n"),
        ("ifdef_cplusplus_unclosed", b"#ifdef __cplusplus\n#ifdef FOO\nint x;\n"),
        ("nul_bytes", b"int f(\x00int\x00 x);\nstruct \x00S { int a; };\n"),
        ("huge_hex_num", b"#define H 0x" + b"F" * 200 + b"\n"),
        ("backslash_eof", b"#define M 1 \\"),
        ("bitfield_malformed", b"struct B { int x : ; int : 999999999999999999999; };\n"),
    ]
    toks = [b"struct", b"enum", b"typedef", b"union", b"const", b"unsigned", b"long", b"void",
            b"int", b"*", b"(", b")", b"{", b"}", b"[", b"]", b";", b",", b"=", b":", b"...", b"foo", b"123", b"#define"]
    for k in range(5):
        body = b" ".join(rng.choice(toks) for _ in range(rng.randint(30, 120))) + b"\n"
        headers.append((f"random_c_toks_{k}", body))
    return headers


def run_hostile_fuzzer(compiler, td):
    print("\n=== 5. Hostile Malformed-Input Crash-Freedom Fuzzer (225+ cases, 0 signal deaths) ===", flush=True)
    rng = random.Random(0xBAD_C0DE)

    # 5a. 80 hostile Sweat inputs across `check`, `build`, and `fmt`
    seed_srcs = [
        "fn main() { let x = 1 + 2 }\n",
        "struct S { x: Int = 1 }\nimpl[T: Eq] Foo for S where T: Ord { fn f(self) -> Int { self.x } }\n",
        "effect E { fn op(x: Int) -> Int }\nfn main() { let _ = handle multishot { perform E.op(1) } with { E.op(x) => resume(x) } }\n",
        "fn main() { let xs = [1, 2, 3]; let s = xs[0..=2]; let r = r#\"hi\"#; let m = \"\"\"\n  a\n\"\"\" }\n",
    ]
    hostile_sweat = [
        ("empty", b""),
        ("nul_storm", b"\x00" * 256),
        ("deep_parens", b"fn main() { let x = " + b"(" * 600 + b"1" + b")" * 600 + b" }\n"),
        ("deep_braces", b"fn main() " + b"{ " * 500 + b"1" + b" }" * 500 + b"\n"),
        ("deep_brackets", b"fn main() { let x = " + b"[" * 400 + b"1" + b"]" * 400 + b" }\n"),
        ("deep_unary_neg", b"fn main() { let x = " + b"-" * 600 + b"1 }\n"),
        ("deep_elseif_chain", b"fn main() { if true { 1 } " + b"else if false { 2 } " * 400 + b"else { 3 } }\n"),
        ("deep_type_nest", b"fn f(x: " + b"List[" * 300 + b"Int" + b"]" * 300 + b") { }\n"),
        ("unterm_raw_str", b'fn main() { let s = r####"unterminated raw string'),
        ("unterm_multiline", b'fn main() { let s = """\n  unterminated multiline'),
        ("bad_utf8_bytes", b"fn main() { let s = \"\xff\xfe\xfd\x80\xc0\"; }\n"),
        ("huge_int_lit", b"fn main() { let x = " + b"9" * 500 + b" }\n"),
        ("huge_hex_lit", b"fn main() { let x = 0x" + b"f" * 500 + b" }\n"),
        ("bad_slice_syntax", b"fn main() { let x = a[..=..=..]; let y = b[1..2..3] }\n"),
        ("bad_generics_where", b"fn f[T: : :](x: T) where : T: , U: { }\n"),
        ("bad_default_fields", b"struct S { a: Int = , b: = 5, c: Int = S(a: S(a: )) }\n"),
        ("bad_effect_handle", b"fn main() { handle multishot multishot { perform .() } with { => resume(resume()) } }\n"),
        ("bad_macro", b"macro m($x: expr, $y: ) { $x + $z + $$$$$ }\nfn main() { m!(1, 2, 3) }\n"),
    ]
    tok_pool = ["fn", "let", "var", "struct", "enum", "trait", "impl", "where", "effect", "handle",
                "multishot", "perform", "resume", "with", "match", "if", "else", "while", "for", "in",
                "comptime", "macro", "inout", "ref", "unsafe", "async", "(", ")", "{", "}", "[", "]",
                "..", "..=", "=>", "->", ":", "::", ",", ";", "=", "+", "-", "*", "/", "\"abc\"", "r#\"x\"#",
                "\"\"\"\na\n\"\"\"", "0", "999999999999999999999999", "foo", "T", ".some", "?"]
    for k in range(65):
        mode = rng.choice(["truncate", "bitflip", "splice", "random_toks", "binary"])
        if mode == "truncate":
            s = rng.choice(seed_srcs).encode("utf-8")
            blob = s[: rng.randint(0, len(s))]
        elif mode == "bitflip":
            b = bytearray(rng.choice(seed_srcs).encode("utf-8"))
            for _ in range(rng.randint(1, 15)):
                b[rng.randrange(len(b))] = rng.choice([0, 10, 34, 35, 39, 40, 41, 91, 92, 93, 123, 125, 255, rng.randint(0, 255)])
            blob = bytes(b)
        elif mode == "splice":
            a = rng.choice(seed_srcs)
            b = rng.choice(seed_srcs)
            blob = (a[: rng.randrange(len(a))] + b[rng.randrange(len(b)):]).encode("utf-8")
        elif mode == "random_toks":
            blob = (" ".join(rng.choice(tok_pool) for _ in range(rng.randint(5, 80))) + "\n").encode("utf-8")
        else:
            blob = bytes(rng.randint(0, 255) for _ in range(rng.randint(1, 256)))
        hostile_sweat.append((f"sweat_fuzz_{k:02d}_{mode}", blob))

    sweat_ok = 0
    for idx, (name, blob) in enumerate(hostile_sweat):
        fp = os.path.join(td, f"h_{idx}.swt")
        with open(fp, "wb") as f:
            f.write(blob)
        sub = ["check", "build", "fmt"][idx % 3]
        if sub == "check":
            cmd = [compiler, "check", fp, "--json"]
        elif sub == "build":
            cmd = [compiler, "build", fp, "--no-cache", "-o", os.path.join(td, f"h_{idx}.bin")]
        else:
            cmd = [compiler, "fmt", fp, "--check"]
        r = run_cmd_bytes(cmd, timeout=20)
        ok = no_signal_death(r.returncode) and r.returncode != 101
        check(ok, f"compiler {sub} crash-free on hostile input {name}", f"rc={r.returncode} err={r.stderr[:200]!r}")
        if ok:
            sweat_ok += 1

    # 5a-depth. Deep / chained AST stack-overflow regression suite (BOTH check AND build, 0 signals!)
    depth_vectors = [
        ("unary_neg_150", b"fn main() -> Unit { let x = " + b"-" * 150 + b"1 }\n"),
        ("unary_neg_180", b"fn main() -> Unit { let x = " + b"-" * 180 + b"1 }\n"),
        ("elseif_100", b"fn main() -> Unit { let x = " + b"if true { 1 } else " * 100 + b"{ 2 } }\n"),
        ("elseif_boundary_70", b"fn main() -> Unit { let x = " + b"if true { 1 } else " * 70 + b"{ 2 } }\n"),
        ("add_chain_150", b"fn main() -> Unit { let x = " + b"1 + " * 150 + b"1 }\n"),
        ("add_chain_200", b"fn main() -> Unit { let x = " + b"1 + " * 200 + b"1 }\n"),
        ("mul_chain_200", b"fn main() -> Unit { let x = " + b"1 * " * 200 + b"1 }\n"),
        ("and_chain_200", b"fn main() -> Unit { let x = " + b"true && " * 200 + b"true }\n"),
        ("or_chain_200", b"fn main() -> Unit { let x = " + b"false || " * 200 + b"false }\n"),
        ("bitor_chain_200", b"fn main() -> Unit { let x = " + b"1 | " * 200 + b"1 }\n"),
        ("field_chain_250", b"struct S { f: Int }\nfn main() -> Unit { let a = S(f: 1)\nlet x = a" + b".f" * 250 + b" }\n"),
        ("idx_chain_250", b"fn main() -> Unit { let a = [1]\nlet x = a" + b"[0]" * 250 + b" }\n"),
        ("call_chain_250", b"fn f() -> Int { 1 }\nfn main() -> Unit { let x = f" + b"()" * 250 + b" }\n"),
        ("try_chain_250", b"fn f() -> Option[Int] { Option.some(1) }\nfn main() -> Unit { let x = f()" + b"?" * 250 + b" }\n"),
        ("method_chain_2000", b"fn main() -> Unit { let a = 1\nlet x = a" + b".m()" * 2000 + b" }\n"),
        ("place_assign_400", b"struct S { f: Int }\nfn main() -> Unit { var a = S(f: 1)\na" + b".f" * 400 + b" = 2 }\n"),
        ("comptime_chain_500", b"fn main() -> Unit { let x = " + b"comptime " * 500 + b"1 }\n"),
        ("else_chain_250", b"fn g() -> Option[Int] { Option.some(1) }\nfn main() -> Unit { let x = g()" + b" else g()" * 250 + b" }\n"),
        ("interp_chain_200", b'use std.io (println)\nfn main() io -> Unit { let x = "a"\nlet s = "' + b"{x}" * 200 + b'"\nprintln("{s.len()}") }\n'),
        ("interp_chain_5000", b'fn main() -> Unit { let x = "a"\nlet s = "' + b"{x}" * 5000 + b'" }\n'),
        ("mixed_prec_chain", b"fn main() -> Unit { let x = " + b"(" * 40 + b"1" + b")" * 40 + b" + 1" * 40 + b" * 1" * 40 + b" }\n"),
        ("handle_with_chain_150", b"effect E { fn op() -> Int }\nfn main() -> Unit { let x = handle { 1 }" + b" with E { fn op(r) { r(1) } }" * 150 + b" }\n"),
        ("macro_deep_ast", b"macro big() { " + b"1 + " * 200 + b"1 }\nfn main() -> Unit { let x = big!() }\n"),
    ]
    depth_ok = 0
    for dname, dblob in depth_vectors:
        fp = os.path.join(td, f"depth_{dname}.swt")
        ob = os.path.join(td, f"depth_{dname}.bin")
        with open(fp, "wb") as f:
            f.write(dblob)
        rc_chk = run_cmd_bytes([compiler, "check", fp, "--json"], timeout=20)
        rc_bld = run_cmd_bytes([compiler, "build", fp, "--no-cache", "--release", "-o", ob], timeout=20)
        ok_c = no_signal_death(rc_chk.returncode) and rc_chk.returncode != 101
        ok_b = no_signal_death(rc_bld.returncode) and rc_bld.returncode != 101
        check(ok_c, f"depth check crash-free: {dname}", f"rc={rc_chk.returncode} err={rc_chk.stderr[:160]!r}")
        check(ok_b, f"depth build crash-free: {dname}", f"rc={rc_bld.returncode} err={rc_bld.stderr[:160]!r}")
        if ok_c and ok_b:
            depth_ok += 1
        if dname == "interp_chain_200" and rc_bld.returncode == 0:
            rr = run_cmd([ob])
            check(rr.returncode == 0 and rr.stdout.strip() == "200", "balanced interp_chain_200 compiles & runs == 200", f"rc={rr.returncode} out={rr.stdout!r}")

    # 5b. Hostile stdlib inputs (JSON=30, Regex=25, URL=25, Base64=25, UUID=20 = 125 cases)
    drv = build_stdlib_fuzz_driver(compiler, td)
    if drv:
        json_cases = [
            "", "{", "}", "[", "]", "{\"a\":", "[1,2,3,", "\"unterminated",
            "[" * 300 + "1" + "]" * 300,
            "{\"a\":" * 200 + "1" + "}" * 200,
            "{\"a\": 999999999999999999999999999999999999999999}",
            "{\"a\": -999999999999999999999999999999999999999999}",
            "{\"a\": 1e99999999}", "{\"a\": \"\\uDEAD\\u0000\\uZZZZ\\x\"}",
            "truefalse", "nul", "NaN", "Infinity", "-Infinity", "\"\\\"",
            "[1e+]", "[0123]", "{\"\"::1}", "{1:2}", "\"a\"\x00\"b\"",
        ]
        for k in range(5):
            json_cases.append("".join(rng.choice('{}[]":,0123456789-eE.tfn\\u \n\t') for _ in range(rng.randint(10, 120))))

        regex_cases = [
            "", "(", ")", "(((", ")))", "[", "]", "[a-", "[z-a]", "[^", "\\",
            "*", "+", "?", "**", "++", "??", "a{999999999}", "a{5,2}", "a{,}",
            "(a|)*", "(a+)+", "((a|b)*)*c", "[\\d-\\w]", "(?P<bad",
        ]

        url_cases = [
            "", "://", "http://", "https://:80", "http://host:9999999999999999999999/",
            "http://host:-1/", "http://host:abc/", "http://[::1", "http://[::1]:/",
            "http://user:pass@host:80/a/b?c=1#f", "http://a%ZZb.com/%2/%",
            "ftp://\x00host/path", "http://" + "a" * 2000 + ":8080/" + "b" * 2000,
            "://no-scheme", "http:/single-slash", "http://host:0/path?a=1&b=",
            "123://bad-scheme", "http://user@@host/", "http://[1:2:3:4:5:6:7:8:9]/",
            "/////", "???", "###", "http://host:65536/", "http://host:65535/ok",
            "http://example.com/\xff\xfe",
        ]

        b64_cases = [
            "", "=", "==", "===", "====", "A", "A=", "A==", "A===", "AB", "AB=",
            "AB==", "ABC", "ABC=", "AB=C", "A=BC", "!!!!", "SGVsbG8=extra",
            "AAAB====", "----____", "++++////", "AB==", "AQ==", "///+", "A\x00B=",
        ]

        uuid_cases = [
            "", "0", "not-a-uuid", "550e8400-e29b-41d4-a716-44665544000",
            "550e8400-e29b-41d4-a716-4466554400000",
            "550e8400e29b-41d4-a716-446655440000-",
            "550e8400-e29b-41d4-a716-44665544000g",
            "GGGGGGGG-GGGG-GGGG-GGGG-GGGGGGGGGGGG",
            "--------" + "-" * 28,
            "550e8400-e29b-41d4-a716-446655440000",
            "00000000-0000-0000-0000-000000000000",
            "ffffffff-ffff-ffff-ffff-ffffffffffff",
            "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
            "550e8400-e29b-41d4-a716-4466554400\x000",
            "550e8400_e29b_41d4_a716_446655440000",
            " 550e8400-e29b-41d4-a716-44665544000",
            "550e8400-e29b-41d4-a716-44665544000 ",
            "zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz",
            "12345678-1234-1234-1234-1234567890ab",
            "a" * 36,
        ]

        stdlib_suite = (
            [("json", i, s) for i, s in enumerate(json_cases)]
            + [("regex", i, s) for i, s in enumerate(regex_cases)]
            + [("url", i, s) for i, s in enumerate(url_cases)]
            + [("base64", i, s) for i, s in enumerate(b64_cases)]
            + [("uuid", i, s) for i, s in enumerate(uuid_cases)]
        )
        for mode, i, payload in stdlib_suite:
            in_p = os.path.join(td, f"std_{mode}_{i}.in")
            with open(in_p, "wb") as f:
                f.write(payload.encode("latin1"))
            r = run_cmd_bytes([drv, mode, in_p], timeout=10)
            ok = no_signal_death(r.returncode) and r.returncode != 101
            check(ok, f"std.{mode} crash-free on hostile case #{i:02d}", f"rc={r.returncode} err={r.stderr[:200]!r} in={payload[:60]!r}")

    # 5c. 25 hostile corrupt SQLite3 files thrown at `sweat cas`
    cas_seed_dir = os.path.join(td, "cas_seed_proj")
    os.makedirs(cas_seed_dir, exist_ok=True)
    with open(os.path.join(cas_seed_dir, "main.swt"), "w") as f:
        f.write("module seed\nfn main() -> Int { 42 }\n")
    valid_db = os.path.join(td, "valid.db")
    bi = run_cmd([compiler, "cas", "ingest", cas_seed_dir, "--db", valid_db])
    valid_bytes = open(valid_db, "rb").read() if (bi.returncode == 0 and os.path.exists(valid_db)) else b"SQLite format 3\x00" + b"\x00" * 4096
    for idx, (cname, blob) in enumerate(gen_corrupt_sqlite_blobs(rng, valid_bytes)):
        dbp = os.path.join(td, f"corrupt_{idx}.db")
        with open(dbp, "wb") as f:
            f.write(blob)
        r = run_cmd_bytes([compiler, "cas", "status", "--db", dbp], timeout=15)
        ok = no_signal_death(r.returncode) and r.returncode != 101
        check(ok, f"sweat cas crash-free on corrupt SQLite3 `{cname}`", f"rc={r.returncode} err={r.stderr[:200]!r}")

    # 5d. 25 hostile C headers thrown at `sweat bindgen`
    for idx, (hname, blob) in enumerate(gen_hostile_c_headers(rng)):
        hp = os.path.join(td, f"hostile_{idx}.h")
        op = os.path.join(td, f"hostile_{idx}.swt")
        with open(hp, "wb") as f:
            f.write(blob)
        r = run_cmd_bytes([compiler, "bindgen", hp, "-o", op], timeout=15)
        ok = no_signal_death(r.returncode) and r.returncode != 101
        check(ok, f"sweat bindgen crash-free on hostile C header `{hname}`", f"rc={r.returncode} err={r.stderr[:200]!r}")

    print(f"  Hostile fuzzing summary: compiler={sweat_ok}/{len(hostile_sweat)}, depth={depth_ok}/{len(depth_vectors)}, stdlib=125, cas=25, bindgen=25", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=DEFAULT_COMPILER)
    ap.add_argument("--diff-cases", type=int, default=300)
    ap.add_argument("--cross-cases", type=int, default=15)
    args = ap.parse_args()
    compiler = os.path.abspath(args.compiler)

    with tempfile.TemporaryDirectory(prefix="sweat_sec_mem_fuzz_") as td:
        run_elf_and_guard_audit(compiler, td)
        run_overflow_and_oob_torture(compiler, td)
        run_wave3_parity_and_opt_regressions(compiler, td)
        run_differential_fuzzer(compiler, td, n_cases=args.diff_cases, n_cross=args.cross_cases)
        run_hostile_fuzzer(compiler, td)

    total = passed + failed
    print("\n" + "=" * 72)
    print(f"SECURITY / MEMORY-SAFETY / CROSS-TARGET / FUZZ SUMMARY: {passed}/{total} passed, {failed} failed")
    print("=" * 72)
    if failures:
        print("\nFailures:")
        for m in failures[:40]:
            print(m)
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
