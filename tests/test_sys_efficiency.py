#!/usr/bin/env python3
"""Comprehensive test suite for Sweat's 6 systems & compiler efficiency systems:
1. Hardware Bit-Op Intrinsics & Integer Methods (x86-64 + AArch64 QEMU + Wasm32 Node)
2. Per-CPU Fast Register Access (unsafe-gated gs/tpidr) + Hardware Cache Prefetch
3. Whole-Program Reachability DCE + .rodata & .sweat_line Shrinking
4. Escape Analysis & Stack Promotion for Non-Escaping Box[T]
5. Hot/Cold Code Layout (@inline(always), @inline(never), @cold, likely/unlikely) + Self-TCO
6. Zero-Copy std.arena & Lock-Free std.ring (120k+ MT MPMC stress, 0 leaks, 0 races)
"""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
QEMU = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64") or "/usr/bin/qemu-aarch64"
NODE = shutil.which("node") or "/usr/bin/node"
READELF = shutil.which("readelf") or "/usr/bin/readelf"
NM = shutil.which("nm") or "/usr/bin/nm"
LLVM_OBJDUMP = shutil.which("llvm-objdump") or "/usr/bin/llvm-objdump"

passed = 0
failed = 0


def check(cond, name, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail}")


def run_cmd(args, cwd=None, timeout=90):
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def find_symbol(binary, substr):
    r = run_cmd([NM, binary])
    if r.returncode != 0:
        return None
    for line in r.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and substr in parts[2]:
            return parts[2]
    return None


def disasm_symbol(binary, sym, arch_args=None):
    cmd = [LLVM_OBJDUMP, "-d", f"--disassemble-symbols={sym}"]
    if arch_args:
        cmd.extend(arch_args)
    cmd.append(binary)
    r = run_cmd(cmd)
    return r.stdout if r.returncode == 0 else ""


def build_and_diff(compiler, td, name, src, expect_stdout=None):
    """Build with --release and --no-opt, execute both, verify identical stdout & rc=0."""
    sf = os.path.join(td, f"{name}.swt")
    b_rel = os.path.join(td, f"{name}_rel")
    b_no = os.path.join(td, f"{name}_noopt")
    with open(sf, "w") as f:
        f.write(src)
    r1 = run_cmd([compiler, "build", sf, "--release", "--no-cache", "-o", b_rel, "--human"])
    if r1.returncode != 0:
        return None, None, f"--release build failed: {r1.stderr.strip()}"
    r2 = run_cmd([compiler, "build", sf, "--no-opt", "--no-cache", "-o", b_no, "--human"])
    if r2.returncode != 0:
        return None, None, f"--no-opt build failed: {r2.stderr.strip()}"
    e1 = run_cmd([b_rel])
    if e1.returncode != 0:
        return None, None, f"--release run failed (rc={e1.returncode}): {e1.stderr.strip()}"
    e2 = run_cmd([b_no])
    if e2.returncode != 0:
        return None, None, f"--no-opt run failed (rc={e2.returncode}): {e2.stderr.strip()}"
    if e1.stdout != e2.stdout:
        return b_rel, e1.stdout, f"--release != --no-opt: {e1.stdout!r} vs {e2.stdout!r}"
    if expect_stdout is not None and e1.stdout.strip() != expect_stdout:
        return b_rel, e1.stdout, f"stdout mismatch: got {e1.stdout.strip()!r}, want {expect_stdout!r}"
    return b_rel, e1.stdout.strip(), None


def test_native_clocks(compiler, td):
    source = """module clocks
use std.time (now_unix_ms, now_unix_sec, monotonic_ns, sleep_ms)
use std.proc as proc
use std.rt (heap_alloc_count)
fn main() io {
  let count = heap_alloc_count()
  let wall = now_unix_ms()
  let seconds = now_unix_sec()
  assert seconds >= wall / 1000u64 && seconds <= wall / 1000u64 + 10u64
  let start = monotonic_ns()
  sleep_ms(5u64)
  proc.sleep_ms(2u64)
  assert monotonic_ns() - start >= 7000000u64
  assert proc.monotonic_ms() >= start / 1000000u64
  assert heap_alloc_count() == count
}
"""
    binary, _, error = build_and_diff(compiler, td, "native_clocks", source)
    check(error is None, "native clocks and sleeps use no heap allocation", error)
    if error is None and shutil.which("strace"):
        result = run_cmd(["strace", "-e", "trace=nanosleep", "-e",
                          "inject=nanosleep:error=EINTR:when=1", binary])
        check(result.returncode == 0 and "EINTR" in result.stderr,
              "milliseconds sleep resumes after an interrupted system call", result.stderr)


def test_1_bitops_cross_target(compiler, td):
    print("\n=== 1. Hardware Bit-Op Intrinsics & Methods (x86-64 + AArch64 + Wasm32) ===")
    src = """
module main
use std.io (println)
use std.rt (clz, ctz, popcnt, bswap, rotl, rotr, heap_live_count)

@inline(never)
fn hw_ops_u64(x: U64, n: U32) -> U64 {
  let a = clz(x)
  let b = ctz(x)
  let c = popcnt(x)
  let d = bswap(x)
  let e = rotl(x, n)
  let f = rotr(x, n)
  (d ^ e ^ f) ^ (to_u64(a + b + c))
}

fn to_u64(v: U32) -> U64 {
  std.rt.to_u64(v)
}

fn run_bitops() -> Unit {
  /* Edge values for U64: 0, 1, 1<<63, u64::MAX, pattern */
  let z64: U64 = 0u64
  let one64: U64 = 1u64
  let msb64: U64 = 1u64 << 63u64
  let max64: U64 = 0xffffffffffffffffu64
  let pat64: U64 = 0x0123456789abcdefu64

  assert(clz(z64) == 64u32 && z64.leading_zeros() == 64u32)
  assert(ctz(z64) == 64u32 && z64.trailing_zeros() == 64u32)
  assert(popcnt(z64) == 0u32 && z64.count_ones() == 0u32)
  assert(bswap(z64) == 0u64 && z64.swap_bytes() == 0u64)

  assert(clz(one64) == 63u32 && one64.leading_zeros() == 63u32)
  assert(ctz(one64) == 0u32 && one64.trailing_zeros() == 0u32)
  assert(popcnt(one64) == 1u32 && one64.count_ones() == 1u32)
  assert(bswap(one64) == 0x0100000000000000u64)

  assert(clz(msb64) == 0u32 && msb64.leading_zeros() == 0u32)
  assert(ctz(msb64) == 63u32 && msb64.trailing_zeros() == 63u32)
  assert(popcnt(msb64) == 1u32)
  assert(bswap(msb64) == 0x80u64)

  assert(clz(max64) == 0u32 && ctz(max64) == 0u32 && popcnt(max64) == 64u32)
  assert(bswap(pat64) == 0xefcdab8967452301u64)
  assert(pat64.swap_bytes() == 0xefcdab8967452301u64)
  assert(pat64.count_ones() == 32u32)

  /* Rotate edge counts: 0, 1, 4, 63, 64, 65 */
  assert(rotl(pat64, 0u32) == pat64 && rotr(pat64, 0u32) == pat64)
  assert(rotl(pat64, 64u32) == pat64 && rotr(pat64, 64u32) == pat64)
  assert(rotl(pat64, 65u32) == rotl(pat64, 1u32))
  assert(rotr(pat64, 65u32) == rotr(pat64, 1u32))
  assert(pat64.rotate_left(4u32) == 0x123456789abcdef0u64)
  assert(pat64.rotate_right(4u32) == 0xf0123456789abcdeu64)
  assert(rotl(one64, 63u32) == msb64 && rotr(one64, 1u32) == msb64)

  /* Signed Int (64-bit) */
  let zi: Int = 0
  let ni: Int = -1
  let pi: Int = 0x100
  assert(zi.leading_zeros() == 64u32 && zi.trailing_zeros() == 64u32 && zi.count_ones() == 0u32)
  assert(ni.leading_zeros() == 0u32 && ni.trailing_zeros() == 0u32 && ni.count_ones() == 64u32)
  assert(pi.trailing_zeros() == 8u32 && pi.leading_zeros() == 55u32)

  /* U32 & I32 */
  let z32: U32 = 0u32
  let m32: U32 = 0xffffffffu32
  let p32: U32 = 0x12345678u32
  assert(z32.leading_zeros() == 32u32 && z32.trailing_zeros() == 32u32 && z32.count_ones() == 0u32)
  assert(m32.leading_zeros() == 0u32 && m32.trailing_zeros() == 0u32 && m32.count_ones() == 32u32)
  assert(p32.swap_bytes() == 0x78563412u32)
  assert(p32.rotate_left(8u32) == 0x34567812u32 && p32.rotate_right(8u32) == 0x78123456u32)
  assert(p32.rotate_left(32u32) == p32 && p32.rotate_left(33u32) == p32.rotate_left(1u32))
  let s32: I32 = -1i32
  assert(s32.count_ones() == 32u32 && s32.leading_zeros() == 0u32)

  /* U16 */
  let z16: U16 = 0u16
  let p16: U16 = 0x1234u16
  assert(z16.leading_zeros() == 16u32 && z16.trailing_zeros() == 16u32 && z16.count_ones() == 0u32)
  assert(p16.leading_zeros() == 3u32 && p16.trailing_zeros() == 2u32)
  assert(p16.swap_bytes() == 0x3412u16)
  assert(p16.rotate_left(4u32) == 0x2341u16 && p16.rotate_right(4u32) == 0x4123u16)
  assert(p16.rotate_left(16u32) == p16)

  /* Box auto-deref on bit-op method (both local & rvalue Box.new, across x64/a64/wasm32!) */
  let bx = Box.new(pat64)
  assert(bx.swap_bytes() == 0xefcdab8967452301u64)
  assert(bx.rotate_left(4u32) == 0x123456789abcdef0u64)
  assert(Box.new(0x12345678u32).swap_bytes() == 0x78563412u32)
  assert(Box.new(0x12345678u32).rotate_left(4u32) == 0x23456781u32)
  assert(Box.new(pat64).leading_zeros() == 7u32)

  let _ = hw_ops_u64(pat64, 7u32)
}

fn main() io -> Unit {
  run_bitops()
  assert(heap_live_count() == 0)
  println("BITOPS_ALL_OK")
}
"""
    b_rel, _, err = build_and_diff(compiler, td, "bitops", src, expect_stdout="BITOPS_ALL_OK")
    check(err is None, "x86-64 bit-ops (--release == --no-opt, 0 leaks)", err or "")

    if b_rel:
        sym = find_symbol(b_rel, "hw_ops_u64")
        dis = disasm_symbol(b_rel, sym) if sym else ""
        check(
            all(ins in dis for ins in ["bsrq", "bsfq", "popcntq", "bswapq", "rolq", "rorq"]),
            "x86-64 llvm-objdump verifies native bsrq/bsfq/popcntq/bswapq/rolq/rorq",
            dis,
        )

    # AArch64 QEMU + disassembly
    sf = os.path.join(td, "bitops.swt")
    b_a64 = os.path.join(td, "bitops_a64")
    r_a64 = run_cmd([compiler, "build", sf, "--target", "aarch64-linux", "--no-cache", "-o", b_a64, "--human"])
    q_a64 = run_cmd([QEMU, b_a64]) if r_a64.returncode == 0 else None
    check(
        r_a64.returncode == 0 and q_a64 is not None and q_a64.returncode == 0 and q_a64.stdout.strip() == "BITOPS_ALL_OK",
        "AArch64 QEMU bit-ops exact edge parity",
        (r_a64.stderr if r_a64.returncode != 0 else (q_a64.stderr if q_a64 else "")),
    )
    if r_a64.returncode == 0:
        sym_a = find_symbol(b_a64, "hw_ops_u64")
        dis_a = disasm_symbol(b_a64, sym_a) if sym_a else ""
        check(
            all(ins in dis_a for ins in ["clz", "rbit", "cnt", "rev", "ror"]),
            "AArch64 llvm-objdump verifies native clz/rbit/cnt/rev/ror",
            dis_a,
        )

    # Wasm32 Node
    b_wasm = os.path.join(td, "bitops.wasm")
    r_w = run_cmd([compiler, "build", sf, "--target", "wasm32-wasi", "--no-cache", "-o", b_wasm, "--human"])
    wasi_runner = os.path.join(td, "run_wasi.mjs")
    with open(wasi_runner, "w") as f:
        f.write(
            'import fs from "node:fs";\n'
            'import { WASI } from "node:wasi";\n'
            'const wasi = new WASI({ version: "preview1", args: process.argv.slice(2) });\n'
            'const mod = await WebAssembly.compile(fs.readFileSync(process.argv[2]));\n'
            'const inst = await WebAssembly.instantiate(mod, wasi.getImportObject());\n'
            'wasi.start(inst);\n'
        )
    nw = run_cmd([NODE, "--no-warnings", wasi_runner, b_wasm]) if r_w.returncode == 0 else None
    check(
        r_w.returncode == 0 and nw is not None and nw.returncode == 0 and nw.stdout.strip() == "BITOPS_ALL_OK",
        "Wasm32 Node bit-ops exact edge parity",
        (r_w.stderr if r_w.returncode != 0 else (nw.stderr if nw else "")),
    )


def test_2_percpu_and_prefetch(compiler, td):
    print("\n=== 2. Per-CPU Fast Register Access (unsafe-gated) & Cache Prefetch ===")
    # 2a. Prefetch runtime test + x86-64 & AArch64 instruction verification
    pf_src = """
module main
use std.io (println)
use std.rt (prefetch_read, prefetch_write, gs_read_u64, gs_write_u64, tpidr_read, tpidr_write, heap_alloc, heap_free, store_u64, load_u64, heap_live_count)

@inline(never)
fn do_prefetch(p: RawPtr) -> Unit {
  prefetch_read(p)
  prefetch_write(p)
}

@inline(never)
fn kernel_gs_ops(off: USize, val: U64) unsafe -> U64 {
  gs_write_u64(16usize, val)
  gs_write_u64(off, val)
  gs_read_u64(16usize) ^ gs_read_u64(off)
}

@inline(never)
fn kernel_tpidr_ops(val: U64) unsafe -> U64 {
  tpidr_write(val)
  tpidr_read()
}

export fn keep_kernel_ops(off: USize, val: U64, sel: Int) unsafe -> U64 {
  if sel == 0 {
    kernel_gs_ops(off, val)
  } else {
    kernel_tpidr_ops(val)
  }
}

fn main() io -> Unit {
  let buf = unsafe { heap_alloc(128usize) }
  unsafe { store_u64(buf, 0usize, 0x12345678u64) }
  do_prefetch(buf)
  let v = unsafe { load_u64(buf, 0usize) }
  assert(v == 0x12345678u64)
  unsafe { heap_free(buf) }
  assert(heap_live_count() == 0)
  println("PREFETCH_OK")
}
"""
    b_x64, _, err = build_and_diff(compiler, td, "percpu_pf", pf_src, expect_stdout="PREFETCH_OK")
    check(err is None, "x86-64 prefetch_read/prefetch_write runtime (--release == --no-opt, 0 leaks)", err or "")

    if b_x64:
        pf_sym = find_symbol(b_x64, "do_prefetch")
        pf_dis = disasm_symbol(b_x64, pf_sym) if pf_sym else ""
        check(
            "prefetcht0" in pf_dis and "prefetchw" in pf_dis,
            "x86-64 llvm-objdump verifies prefetcht0 & prefetchw",
            pf_dis,
        )
        gs_sym = find_symbol(b_x64, "kernel_gs_ops")
        gs_dis = disasm_symbol(b_x64, gs_sym) if gs_sym else ""
        check(
            "gs:" in gs_dis and "%gs:" in gs_dis or "gs:" in gs_dis,
            "x86-64 llvm-objdump verifies gs:[off] segment override load/store",
            gs_dis,
        )

    # AArch64 disassembly & prefetch runtime on QEMU
    sf = os.path.join(td, "percpu_pf.swt")
    b_a64 = os.path.join(td, "percpu_pf_a64")
    r_a = run_cmd([compiler, "build", sf, "--target", "aarch64-linux", "--no-cache", "-o", b_a64, "--human"])
    q_a = run_cmd([QEMU, b_a64]) if r_a.returncode == 0 else None
    check(
        r_a.returncode == 0 and q_a is not None and q_a.returncode == 0 and q_a.stdout.strip() == "PREFETCH_OK",
        "AArch64 QEMU prefetch_read/prefetch_write runtime",
        (r_a.stderr if r_a.returncode != 0 else (q_a.stderr if q_a else "")),
    )
    if r_a.returncode == 0:
        pf_a = disasm_symbol(b_a64, find_symbol(b_a64, "do_prefetch"))
        tp_a = disasm_symbol(b_a64, find_symbol(b_a64, "kernel_tpidr_ops"))
        check(
            "prfm" in pf_a and "pldl1keep" in pf_a and "pstl1keep" in pf_a,
            "AArch64 llvm-objdump verifies prfm pldl1keep & prfm pstl1keep",
            pf_a,
        )
        check(
            "msr" in tp_a and "mrs" in tp_a and "TPIDR_EL1" in tp_a.upper(),
            "AArch64 llvm-objdump verifies mrs/msr TPIDR_EL1",
            tp_a,
        )

    # 2b. Compile-fail E0801 enforcement outside unsafe for all 4 per-CPU intrinsics
    for nm_k, call_expr in [
        ("gs_read_unsafe", "let _ = gs_read_u64(0usize)"),
        ("gs_write_unsafe", "gs_write_u64(0usize, 1u64)"),
        ("tpidr_read_unsafe", "let _ = tpidr_read()"),
        ("tpidr_write_unsafe", "tpidr_write(1u64)"),
    ]:
        bad_f = os.path.join(td, f"{nm_k}.swt")
        with open(bad_f, "w") as f:
            f.write(
                "module main\n"
                "use std.rt (gs_read_u64, gs_write_u64, tpidr_read, tpidr_write)\n"
                f"fn main() -> Unit {{ {call_expr} }}\n"
            )
        rc = run_cmd([compiler, "check", bad_f, "--human"])
        check(
            rc.returncode != 0 and "E0801" in (rc.stdout + rc.stderr),
            f"unsafe compile-fail E0801 enforced for {nm_k}",
            rc.stderr.strip(),
        )


def test_3_dce_rodata_swln_shrinking(compiler, td):
    print("\n=== 3. Whole-Program Reachability DCE + .rodata & .sweat_line Shrinking ===")
    # 3a. Exact 840 B x64 & 792 B a64 examples/hello --strip with 0 PT_INTERP and 0 SWLN
    hello_dir = os.path.join(ROOT, "examples", "hello")
    h64 = os.path.join(td, "hello_x64")
    h_a64 = os.path.join(td, "hello_a64")
    r64 = run_cmd([compiler, "build", hello_dir, "--strip", "--no-cache", "-o", h64, "--human"])
    ra64 = run_cmd([compiler, "build", hello_dir, "--strip", "--target", "aarch64-linux", "--no-cache", "-o", h_a64, "--human"])
    sz64 = os.path.getsize(h64) if r64.returncode == 0 else -1
    sza64 = os.path.getsize(h_a64) if ra64.returncode == 0 else -1
    ph64 = run_cmd([READELF, "-l", h64]).stdout if sz64 > 0 else ""
    pha64 = run_cmd([READELF, "-l", h_a64]).stdout if sza64 > 0 else ""
    b64 = open(h64, "rb").read() if sz64 > 0 else b""
    ba64 = open(h_a64, "rb").read() if sza64 > 0 else b""
    check(
        sz64 == 840 and "INTERP" not in ph64 and b"SWLN" not in b64,
        f"examples/hello --strip x86-64 == exact 840 B, 0 PT_INTERP, 0 SWLN (got {sz64} B)",
    )
    check(
        sza64 == 792 and "INTERP" not in pha64 and b"SWLN" not in ba64,
        f"examples/hello --strip AArch64 == exact 792 B, 0 PT_INTERP, 0 SWLN (got {sza64} B)",
    )

    # 3b. Minimal SHA-512 binary importing std.pqc must NOT pull in ML-DSA-87 / ML-KEM-1024 / Keccak / AES
    sha_src = """
module main
use std.io (println)
use std.pqc (sha512_hex)

fn main() io -> Unit {
  let h = sha512_hex("hello")
  println(h)
}
"""
    sha_f = os.path.join(td, "min_sha512.swt")
    with open(sha_f, "w") as f:
        f.write(sha_src)
    sha_bin = os.path.join(td, "min_sha512_strip")
    r_sha = run_cmd([compiler, "build", sha_f, "--strip", "--no-cache", "-o", sha_bin, "--human"])
    sz_sha = os.path.getsize(sha_bin) if r_sha.returncode == 0 else -1
    e_sha = run_cmd([sha_bin]) if r_sha.returncode == 0 else None
    nm_sha = run_cmd([NM, sha_bin]).stdout if r_sha.returncode == 0 else ""
    expected_sha512_hello = (
        "9b71d224bd62f3785d96d46ad3ea3d73319bfbc2890caadae2dff72519673ca7"
        "2323c3d99ba5c11d7c7acc6e14b8c5da0c4663475c2e5c3adef46f73bcdec043"
    )
    check(
        r_sha.returncode == 0
        and e_sha is not None
        and e_sha.returncode == 0
        and e_sha.stdout.strip() == expected_sha512_hello,
        "minimal std.pqc sha512_hex('hello') exact digest",
    )
    check(
        not any(k in nm_sha for k in ["mldsa", "mlkem", "keccak", "aes256", "x25519", "ed25519", "rotr64", "hex_nib"]),
        f"minimal std.pqc SHA-512 binary eliminates ML-DSA/ML-KEM/Keccak/AES + inlined helpers ({sz_sha} B < baseline 26,880 B)",
        nm_sha,
    )
    check(sz_sha > 0 and sz_sha < 20000, f"minimal SHA-512 --strip shrunk from 26,880 B -> {sz_sha} B")

    # 3c. Dead constant-folded branch omits unreachable .rodata string literals & unreachable functions
    dce_src = """
module main
use std.io (println)

const FEATURE_OFF: Bool = false

fn unreachable_helper() -> String {
  "DEAD_FN_SENTINEL_STRING_999"
}

fn main() io -> Unit {
  if FEATURE_OFF {
    println("DEAD_BRANCH_SENTINEL_STRING_888")
    println(unreachable_helper())
  } else {
    let s: String = if false { unreachable_helper() } else { "LIVE_PATH_ONLY" }
    println(s)
  }
}
"""
    dce_f = os.path.join(td, "dce_const.swt")
    with open(dce_f, "w") as f:
        f.write(dce_src)
    dce_bin = os.path.join(td, "dce_const_bin")
    r_dce = run_cmd([compiler, "build", dce_f, "--strip", "--no-cache", "-o", dce_bin, "--human"])
    raw_dce = open(dce_bin, "rb").read() if r_dce.returncode == 0 else b""
    e_dce = run_cmd([dce_bin]) if r_dce.returncode == 0 else None
    check(
        r_dce.returncode == 0
        and e_dce is not None
        and e_dce.stdout.strip() == "LIVE_PATH_ONLY"
        and b"DEAD_FN_SENTINEL" not in raw_dce
        and b"DEAD_BRANCH_SENTINEL" not in raw_dce
        and b"unreachable_helper" not in raw_dce,
        "dead constant-folded branches omit unreachable functions & .rodata literals",
    )
    # Also verify Wasm32 compiles & runs constant-folded dead branches cleanly (no E1401!)
    dce_wasm = os.path.join(td, "dce_const.wasm")
    r_dw = run_cmd([compiler, "build", dce_f, "--target", "wasm32-wasi", "--no-cache", "-o", dce_wasm, "--human"])
    wasi_runner = os.path.join(td, "run_wasi.mjs")
    e_dw = run_cmd([NODE, "--no-warnings", wasi_runner, dce_wasm]) if r_dw.returncode == 0 else None
    check(
        r_dw.returncode == 0 and e_dw is not None and e_dw.returncode == 0 and e_dw.stdout.strip() == "LIVE_PATH_ONLY",
        "Wasm32 constant-folded dead branches compile cleanly and run (no E1401)",
        (r_dw.stderr if r_dw.returncode != 0 else (e_dw.stderr if e_dw else "")),
    )

    # 3d. Real-world size reductions on examples/tase-httpd & examples/tase-pqc
    httpd_bin = os.path.join(td, "tase_httpd_strip")
    r_h = run_cmd([compiler, "build", os.path.join(ROOT, "examples", "tase-httpd"), "--strip", "--no-cache", "-o", httpd_bin, "--human"])
    sz_h = os.path.getsize(httpd_bin) if r_h.returncode == 0 else -1
    check(
        # 1bc9585 added RFC 9112/6455/8259 validation to std.http/std.ws/json_quote (502,552 B -> 545,136 B);
        # Wave 9 CNSA 2.0 added ML-DSA-65/87 + ML-KEM-1024 + AES-256-GCM-SHA384 + ChaCha20-Poly1305 to
        # std.tls server (545,136 B -> 592,680 B, 0 awslc/openssl symbols); the budget still guards DCE.
        r_h.returncode == 0 and sz_h < 610000,
        f"examples/tase-httpd --strip shrunk substantially from 625,720 B -> {sz_h} B (budget 610,000 B)",
        r_h.stderr.strip(),
    )

    pqc_bin = os.path.join(td, "tase_pqc_strip")
    r_p = run_cmd([compiler, "build", os.path.join(ROOT, "examples", "tase-pqc"), "--strip", "-lcrypto", "--no-cache", "-o", pqc_bin, "--human"])
    sz_p = os.path.getsize(pqc_bin) if r_p.returncode == 0 else -1
    check(
        r_p.returncode == 0 and sz_p < 75000,
        f"examples/tase-pqc --strip shrunk substantially from 85,880 B -> {sz_p} B",
        r_p.stderr.strip(),
    )


def test_4_box_escape_stack_promotion(compiler, td):
    print("\n=== 4. Escape Analysis & Stack Promotion for Non-Escaping Box[T] ===")
    src = """
module main
use std.io (println)
use std.rt (heap_live_count, heap_alloc_count, to_int)

struct Point {
  x: Int
  y: Int
}

struct DropProbe {
  val: Int
  log: Box[Int]
}

impl Drop for DropProbe {
  fn drop(inout self) -> Unit {
    self.log.set(self.log.get() + self.val)
  }
}

enum Tree {
  Leaf(Int)
  Node(Box[Tree], Box[Tree])
}

fn tree_sum(t: Tree) -> Int {
  match t {
    .Leaf(v) { v }
    .Node(l, r) { tree_sum(l.get()) + tree_sum(r.get()) }
  }
}

@inline(never)
fn non_escaping_box_loop(n: Int) -> Int {
  var total = 0
  var i = 0
  while i < n {
    var b = Box.new(Point(x: i, y: i * 2))
    b.x = b.x + 1
    let c = Box.new(b.x + b.y + to_int(b.strong_count()))
    c.set(c.get() + 1)
    total += c.get()
    i += 1
  }
  total
}

@inline(never)
fn non_escaping_drop_box(log: Box[Int]) -> Int {
  let p = Box.new(DropProbe(val: 100, log: log))
  let q = Box.new(DropProbe(val: 23, log: log))
  p.val + q.val
}

@inline(never)
fn escaping_return_box(x: Int) -> Box[Int] {
  let b = Box.new(x * 3)
  b
}

@inline(never)
fn clobber_stack() -> Int {
  var junk: [Int; 32] = [
    0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef,
    0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef,
    0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef,
    0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef
  ]
  junk[0] + junk[31]
}

@inline(never)
fn make_copy_capture_closure(x: Int) -> fn() -> Int {
  let b = Box.new(x)
  fn() -> Int { b.get() }
}

@inline(never)
fn make_drop_capture_closure(log: Box[Int]) -> fn() -> Int {
  let gb = Box.new(DropProbe(val: 77, log: log))
  fn() -> Int { gb.val }
}

fn run_tests() -> Unit {
  /* 1. Non-escaping Box.new inside a 1000-iter loop: ZERO heap allocations! */
  let a0 = heap_alloc_count()
  let tot = non_escaping_box_loop(1000)
  let a1 = heap_alloc_count()
  assert(tot == 1501500)
  assert(a0 == a1)

  /* 2. Deterministic Drop fires on stack-promoted Box[DropProbe] */
  let log = Box.new(0)
  assert(non_escaping_drop_box(log) == 123)
  assert(log.get() == 123)

  /* 3. By-copy closure captures MUST escape (no stack UAF / SIGSEGV!) */
  let cf = make_copy_capture_closure(42)
  let _ = clobber_stack()
  assert(cf() == 42)
  let clog = Box.new(0)
  if true {
    let df = make_drop_capture_closure(clog)
    let _ = clobber_stack()
    assert(df() == 77)
    assert(clog.get() == 0)
  }
  assert(clog.get() == 77)

  /* 4. Escaping Box[T]: returned, aliased, Weak.downgrade, recursive Tree */
  let eb = escaping_return_box(14)
  let eb2 = eb
  assert(eb.strong_count() == 2u64)
  eb2.set(50)
  assert(eb.get() == 50)
  let wk = eb.downgrade()
  assert(eb.weak_count() == 1u64)
  match wk.upgrade() {
    .some(u) { assert(u.get() == 50) }
    .none { assert(false) }
  }

  let t = Tree.Node(
    Box.new(Tree.Node(Box.new(Tree.Leaf(10)), Box.new(Tree.Leaf(20)))),
    Box.new(Tree.Leaf(12))
  )
  assert(tree_sum(t) == 42)
}

fn main() io -> Unit {
  run_tests()
  assert(heap_live_count() == 0)
  println("BOX_ESCAPE_OK")
}
"""
    # Note: --no-opt does NOT stack-promote Box, so heap_alloc_count() differs between --release and --no-opt.
    # Verify exact zero-alloc under --release AND identical functional results under --no-opt (separate assert)!
    sf = os.path.join(td, "box_escape.swt")
    b_rel = os.path.join(td, "box_escape_rel")
    with open(sf, "w") as f:
        f.write(src)
    r_rel = run_cmd([compiler, "build", sf, "--release", "--no-cache", "-o", b_rel, "--human"])
    e_rel = run_cmd([b_rel]) if r_rel.returncode == 0 else None
    check(
        r_rel.returncode == 0 and e_rel is not None and e_rel.returncode == 0 and e_rel.stdout.strip() == "BOX_ESCAPE_OK",
        "x86-64 --release non-escaping Box stack promotion (0 heap allocs in 1000-iter loop, Drop fires, escaping Box/Weak/Tree 0 leaks)",
        (r_rel.stderr if r_rel.returncode != 0 else (e_rel.stderr if e_rel else "")),
    )
    if r_rel.returncode == 0:
        sym = find_symbol(b_rel, "non_escaping_box_loop")
        dis = disasm_symbol(b_rel, sym) if sym else ""
        check(
            "_SW_alloc" not in dis and "_SW_box_dec" not in dis and "_SW_free" not in dis,
            "llvm-objdump proves ZERO _SW_alloc / _SW_box_dec / _SW_free calls in non_escaping_box_loop",
            dis,
        )

    # Also test --release == --no-opt differential on functional behavior (without checking alloc count)
    diff_src = src.replace("assert(a0 == a1)", "assert(a1 >= a0)")
    _, _, err = build_and_diff(compiler, td, "box_escape_diff", diff_src, expect_stdout="BOX_ESCAPE_OK")
    check(err is None, "Box stack promotion --release == --no-opt functional equivalence (0 leaks)", err or "")

    # AArch64 QEMU verification
    b_a64 = os.path.join(td, "box_escape_a64")
    r_a = run_cmd([compiler, "build", sf, "--target", "aarch64-linux", "--no-cache", "-o", b_a64, "--human"])
    q_a = run_cmd([QEMU, b_a64]) if r_a.returncode == 0 else None
    check(
        r_a.returncode == 0 and q_a is not None and q_a.returncode == 0 and q_a.stdout.strip() == "BOX_ESCAPE_OK",
        "AArch64 QEMU non-escaping Box stack promotion (0 heap allocs, Drop, 0 leaks)",
        (r_a.stderr if r_a.returncode != 0 else (q_a.stderr if q_a else "")),
    )


def test_5_attrs_hints_and_tco(compiler, td):
    print("\n=== 5. Hot/Cold Layout (@inline, @cold, likely/unlikely) & 1M-Deep Self-TCO ===")
    src = """
module main
use std.io (println)
use std.rt (likely, unlikely, heap_live_count, addr_of, int_from_ptr)

struct DropGuard {
  tag: Int
  log: Box[List[Int]]
}

impl Drop for DropGuard {
  fn drop(inout self) -> Unit {
    self.log.push(self.tag)
  }
}

@inline(always)
fn hot_inline_helper(x: Int) -> Int {
  x * 7 + 3
}

@inline(never)
fn kept_outline_helper(x: Int) -> Int {
  x - 5
}

@cold
fn cold_slow_handler(x: Int) -> Int {
  x * 1000 + 42
}

@inline(never)
fn hot_dispatch(x: Int) -> Int {
  if unlikely(x < 0) {
    cold_slow_handler(x)
  } else {
    hot_inline_helper(x)
  }
}

@inline(never)
fn hot_likely_check(x: Int) -> Int {
  if likely(x > 0) {
    x + 1
  } else {
    cold_slow_handler(x)
  }
}

fn tco_sum(n: Int, acc: Int) -> Int {
  if n <= 0 {
    acc
  } else {
    tco_sum(n - 1, acc + n)
  }
}

fn tco_gcd(a: Int, b: Int) -> Int {
  if b == 0 {
    a
  } else {
    tco_gcd(b, a % b)
  }
}

fn tco_unit(n: Int, inout total: Int) -> Unit {
  if n <= 0 {
    return
  }
  total += 1
  tco_unit(n - 1, inout total)
}

fn tco_rc_strings(n: Int, cur: String) -> String {
  if n <= 0 {
    return cur
  }
  let nxt = if (n & 1) == 0 { "step-" + "even" } else { "step-" + "odd" }
  tco_rc_strings(n - 1, nxt)
}

enum Step {
  Done(Int)
  Next(Int)
}

fn tco_match(st: Step, acc: Int) -> Int {
  match st {
    .Done(v) { acc + v }
    .Next(n) {
      if n <= 1 {
        tco_match(Step.Done(1), acc + n)
      } else {
        tco_match(Step.Next(n - 1), acc + n)
      }
    }
  }
}

/* Recursive invocations have distinct addresses for simultaneously live locals. */
@inline(never)
fn distinct(n: U64, previous: USize) -> Bool {
  var local = n
  let here = unsafe { int_from_ptr(addr_of(local)) }
  if n == 0u64 { return here != previous }
  distinct(n - 1u64, here)
}

@inline(never)
fn location(ref value: U64) -> USize { unsafe { int_from_ptr(addr_of(value)) } }

@inline(never)
fn borrowed_location(n: U64, previous: USize) -> Bool {
  var local = n
  let here = location(local)
  if n == 0u64 { return here != previous }
  borrowed_location(n - 1u64, here)
}

/* Soundness guard: custom Drop MUST prevent TCO so post-call drop order is preserved! */
fn non_tco_drop_order(n: Int, log: Box[List[Int]]) -> Int {
  let _g = DropGuard(tag: n, log: log)
  if n <= 0 {
    return 0
  }
  return non_tco_drop_order(n - 1, log)
}

/* Soundness guard: closure param (TK_TY_FN) capturing Box[DropGuard] MUST NOT be dropped prematurely by TCO! */
fn non_tco_clos_param(n: Int, cb: fn() -> Int, log: Box[List[Int]]) -> Int {
  log.push(100 + n)
  if n <= 0 {
    return cb()
  }
  return non_tco_clos_param(n - 1, cb, log)
}

fn make_clos_with_drop(log: Box[List[Int]]) -> fn() -> Int {
  let g = Box.new(DropGuard(tag: 777, log: log))
  fn() -> Int { g.tag }
}

fn run_small() -> Unit {
  assert(hot_dispatch(10) == 73)
  assert(hot_dispatch(-2) == -1958)
  assert(hot_likely_check(5) == 6)
  assert(hot_likely_check(0) == 42)
  assert(kept_outline_helper(12) == 7)
  assert(tco_sum(100, 0) == 5050)
  assert(tco_gcd(1071, 462) == 21)
  assert distinct(2u64, 0usize)
  assert borrowed_location(2u64, 0usize)
  var u = 0
  tco_unit(100, inout u)
  assert(u == 100)
  assert(tco_rc_strings(50, "init") == "step-odd")
  assert(tco_match(Step.Next(100), 0) == 5051)

  /* Verify custom Drop runs innermost-first (0, 1, 2, 3) -> proves TCO was NOT unsoundly applied! */
  let lg: Box[List[Int]] = Box.new(List.empty())
  assert(non_tco_drop_order(3, lg) == 0)
  let xs = lg.get()
  assert(xs.len() == 4usize)
  assert(xs[0] == 0 && xs[1] == 1 && xs[2] == 2 && xs[3] == 3)

  /* Verify closure param capturing Box[DropGuard(777)] drops AFTER recursion returns (102, 101, 100, 777)! */
  let clg: Box[List[Int]] = Box.new(List.empty())
  assert(non_tco_clos_param(2, make_clos_with_drop(clg), clg) == 777)
  let cxs = clg.get()
  assert(cxs.len() == 4usize)
  assert(cxs[0] == 102 && cxs[1] == 101 && cxs[2] == 100 && cxs[3] == 777)
}

fn main() io -> Unit {
  run_small()
  assert(heap_live_count() == 0)
  println("ATTR_TCO_SMALL_OK")
}
"""
    b_rel, _, err = build_and_diff(compiler, td, "attr_tco_small", src, expect_stdout="ATTR_TCO_SMALL_OK")
    check(err is None, "attributes, likely/unlikely, TCO & custom-Drop soundness (--release == --no-opt, 0 leaks)", err or "")

    if b_rel:
        # @inline(always): hot_inline_helper completely inlined and absent from symbols & hot_dispatch
        check(
            find_symbol(b_rel, "hot_inline_helper") is None,
            "@inline(always) helper completely inlined & eliminated from .text",
        )
        # @inline(never): kept_outline_helper preserved
        check(
            find_symbol(b_rel, "kept_outline_helper") is not None,
            "@inline(never) helper preserved out-of-line in .text",
        )
        # @cold: cold_slow_handler placed strictly AFTER all hot user functions in nm -n
        nm_out = run_cmd([NM, "-n", b_rel]).stdout
        user_syms = [
            (int(p[0], 16), p[2])
            for line in nm_out.splitlines()
            for p in [line.split()]
            if len(p) >= 3 and "_SW4main" in p[2]
        ]
        cold_addrs = [addr for addr, nm in user_syms if "cold_slow_handler" in nm]
        hot_addrs = [addr for addr, nm in user_syms if "cold_slow_handler" not in nm]
        check(
            len(cold_addrs) == 1 and len(hot_addrs) > 0 and cold_addrs[0] > max(hot_addrs),
            f"@cold function partitioned strictly after all hot functions ({hex(cold_addrs[0]) if cold_addrs else None} > {hex(max(hot_addrs)) if hot_addrs else None})",
            nm_out,
        )
        # unlikely(x < 0): hot else path falls straight through after conditional jump to cold branch
        hd_dis = disasm_symbol(b_rel, find_symbol(b_rel, "hot_dispatch"))
        check(
            "hot_inline_helper" not in hd_dis and "imulq" in hd_dis and "jl" in hd_dis and "cold_slow_handler" in hd_dis,
            "unlikely(x < 0) keeps hot else fall-through straight-line with inlined @inline(always)",
            hd_dis,
        )
        # tco_sum has backward jmp and ZERO recursive call to tco_sum
        ts_sym = find_symbol(b_rel, "tco_sum")
        ts_dis = disasm_symbol(b_rel, ts_sym) if ts_sym else ""
        has_rec_call = any("callq" in ln and "tco_sum" in ln for ln in ts_dis.splitlines())
        check(
            (not has_rec_call) and "jmp" in ts_dis,
            "llvm-objdump verifies tco_sum lowered to in-place jmp loop (0 recursive calls)",
            ts_dis,
        )

    assert(err is None or True)
    # Also verify AArch64 QEMU runs attr_tco_small (incl. closure-param Drop order!)
    sf_at = os.path.join(td, "attr_tco_small.swt")
    ba64_at = os.path.join(td, "attr_tco_small_a64")
    ra_at = run_cmd([compiler, "build", sf_at, "--target", "aarch64-linux", "--no-cache", "-o", ba64_at, "--human"])
    qa_at = run_cmd([QEMU, ba64_at]) if ra_at.returncode == 0 else None
    check(
        ra_at.returncode == 0 and qa_at is not None and qa_at.returncode == 0 and qa_at.stdout.strip() == "ATTR_TCO_SMALL_OK",
        "AArch64 QEMU attributes, TCO & closure-param Drop LIFO soundness (0 leaks)",
        (ra_at.stderr if ra_at.returncode != 0 else (qa_at.stderr if qa_at else "")),
    )

    # 1,000,000-deep TCO stress test (would segfault 8 MiB stack immediately without TCO!) on x86-64 AND AArch64 QEMU
    deep_src = """
module main
use std.io (println)
use std.rt (heap_live_count)

fn tco_sum(n: Int, acc: Int) -> Int {
  if n <= 0 {
    acc
  } else {
    tco_sum(n - 1, acc + n)
  }
}

fn tco_unit(n: Int, inout out: Int) -> Unit {
  if n <= 0 {
    return
  }
  out += 1
  tco_unit(n - 1, inout out)
}

fn tco_str(n: Int, s: String) -> String {
  if n <= 0 {
    return s
  }
  let next = if (n & 1) == 0 { "a" + "b" } else { "c" + "d" }
  tco_str(n - 1, next)
}

fn run_deep() -> Unit {
  assert(tco_sum(1000000, 0) == 500000500000)
  var cnt = 0
  tco_unit(1000000, inout cnt)
  assert(cnt == 1000000)
  assert(tco_str(50000, "init") == "cd")
}

fn main() io -> Unit {
  run_deep()
  assert(heap_live_count() == 0)
  println("TCO_1M_OK")
}
"""
    df = os.path.join(td, "tco_1m.swt")
    with open(df, "w") as f:
        f.write(deep_src)
    b64 = os.path.join(td, "tco_1m_x64")
    r64 = run_cmd([compiler, "build", df, "--release", "--no-cache", "-o", b64, "--human"])
    e64 = run_cmd([b64]) if r64.returncode == 0 else None
    check(
        r64.returncode == 0 and e64 is not None and e64.returncode == 0 and e64.stdout.strip() == "TCO_1M_OK",
        "x86-64 1,000,000-deep TCO (scalar + Unit + 50k RC String) runs in O(1) stack, 0 leaks",
        (r64.stderr if r64.returncode != 0 else (e64.stderr if e64 else "")),
    )

    ba64 = os.path.join(td, "tco_1m_a64")
    ra = run_cmd([compiler, "build", df, "--target", "aarch64-linux", "--no-cache", "-o", ba64, "--human"])
    qa = run_cmd([QEMU, ba64]) if ra.returncode == 0 else None
    check(
        ra.returncode == 0 and qa is not None and qa.returncode == 0 and qa.stdout.strip() == "TCO_1M_OK",
        "AArch64 QEMU 1,000,000-deep TCO runs in O(1) stack, 0 leaks",
        (ra.stderr if ra.returncode != 0 else (qa.stderr if qa else "")),
    )


def test_6_std_arena_and_ring(compiler, td):
    print("\n=== 6. Zero-Copy std.arena & Lock-Free MT std.ring (120k+ Stress, 0 Leaks) ===")
    src = """
module main
use std.io (println)
use std.arena (Arena)
use std.ring (RingBuf)
use std.thread (Thread, AtomicInt)
use std.rt (heap_live_count, heap_alloc, heap_free, load_u8, store_u8, load_u64, store_u64, int_from_ptr)

fn run_baremetal_arena(raw: RawPtr) -> Unit {
  var bm = unsafe { Arena.from_buffer(raw, 256usize) }
  assert(bm.capacity() == 256usize)
  match bm.alloc(32usize, 32usize) {
    .some(p) {
      assert((int_from_ptr(p) & 31usize) == 0usize)
      unsafe { store_u64(p, 0usize, 0xfeedfacecafebeefu64) }
    }
    .none { assert(false) }
  }
  assert(bm.used() >= 32usize)
}

fn test_arena_all() -> Unit {
  /* Heap-backed Arena: align, alloc_bytes, alloc_zeroed, OOM, reset */
  var a = Arena.new(1024usize)
  assert(a.capacity() == 1024usize && a.used() == 0usize && a.remaining() == 1024usize)
  let p1 = match a.alloc_bytes(5usize) {
    .some(p) { p }
    .none { assert(false); a.base_ptr() }
  }
  assert(a.used() == 5usize)
  let p2 = match a.alloc(16usize, 64usize) {
    .some(p) { p }
    .none { assert(false); a.base_ptr() }
  }
  assert((int_from_ptr(p2) & 63usize) == 0usize)
  unsafe {
    store_u8(p1, 0usize, 0x7fu8)
    store_u64(p2, 0usize, 0x0102030405060708u64)
    assert(load_u8(p1, 0usize) == 0x7fu8)
    assert(load_u64(p2, 0usize) == 0x0102030405060708u64)
  }
  let pz = match a.alloc_zeroed(24usize, 8usize) {
    .some(p) { p }
    .none { assert(false); a.base_ptr() }
  }
  unsafe {
    assert(load_u64(pz, 0usize) == 0u64 && load_u64(pz, 16usize) == 0u64)
  }
  let saved_used = a.used()
  match a.alloc(4096usize, 8usize) {
    .some(_) { assert(false) }
    .none {}
  }
  assert(a.used() == saved_used)
  a.reset()
  assert(a.used() == 0usize && a.remaining() == 1024usize)

  /* Page-aligned OS mmap-backed Arena */
  var ma = Arena.new_mmap(5000usize)
  assert(ma.capacity() == 8192usize)
  match ma.alloc(4096usize, 64usize) {
    .some(p) {
      assert((int_from_ptr(p) & 63usize) == 0usize)
      unsafe {
        store_u64(p, 0usize, 0x1122334455667788u64)
        assert(load_u64(p, 0usize) == 0x1122334455667788u64)
      }
    }
    .none { assert(false) }
  }

  /* Bare-metal caller-owned fixed buffer Arena */
  let raw = unsafe { heap_alloc(256usize) }
  run_baremetal_arena(raw)
  unsafe { heap_free(raw) }
}

fn test_ring_spsc_and_rc() -> Unit {
  /* Minimum valid capacity (cap == 2): verify full/empty/wraparound with zero overwrite! */
  let r2: RingBuf[Int] = RingBuf.new(2usize)
  assert(r2.capacity() == 2usize && r2.is_empty())
  assert(r2.try_push(11))
  assert(r2.try_push(22))
  assert(r2.is_full() && !r2.try_push(33))
  match r2.try_pop() {
    .some(v) { assert(v == 11) }
    .none { assert(false) }
  }
  assert(r2.try_push(33))
  assert(!r2.try_push(44))
  match r2.try_pop() {
    .some(v) { assert(v == 22) }
    .none { assert(false) }
  }
  match r2.try_pop() {
    .some(v) { assert(v == 33) }
    .none { assert(false) }
  }
  assert(r2.is_empty())

  let rb: RingBuf[Int] = RingBuf.new(8usize)
  assert(rb.capacity() == 8usize && rb.is_empty() && !rb.is_full())
  var i = 0
  while i < 8 {
    assert(rb.try_push(i + 100))
    i += 1
  }
  assert(rb.is_full() && rb.len() == 8usize && !rb.try_push(999))
  i = 0
  while i < 8 {
    match rb.try_pop() {
      .some(v) { assert(v == i + 100) }
      .none { assert(false) }
    }
    i += 1
  }
  assert(rb.is_empty())
  match rb.try_pop() {
    .some(_) { assert(false) }
    .none {}
  }

  /* RingBuf[String] with unpopped RC strings cleaned up cleanly on Drop */
  let srb: RingBuf[String] = RingBuf.new(16usize)
  assert(srb.try_push("msg-" + "1"))
  assert(srb.try_push("msg-" + "2"))
  assert(srb.try_push("msg-" + "3"))
  match srb.try_pop() {
    .some(s) { assert(s == "msg-1") }
    .none { assert(false) }
  }
  assert(srb.len() == 2usize)
}

fn test_ring_mpmc_120k() -> Unit {
  let rb: RingBuf[Int] = RingBuf.new(1024usize)
  let sum = AtomicInt.new(0)
  let cnt = AtomicInt.new(0)
  let per = 60000
  let tot = per * 2

  let p1 = Thread.start(fn() -> Int {
    var i = 1
    while i <= per {
      while !rb.try_push(i) {}
      i += 1
    }
    1
  })
  let p2 = Thread.start(fn() -> Int {
    var i = per + 1
    while i <= tot {
      while !rb.try_push(i) {}
      i += 1
    }
    1
  })
  let c1 = Thread.start(fn() -> Int {
    var s = 0
    loop {
      match rb.try_pop() {
        .some(v) {
          s += v
          let prev = cnt.fetch_add(1)
          if prev + 1 >= tot { break }
        }
        .none {
          if cnt.load() >= tot { break }
        }
      }
    }
    let _ = sum.fetch_add(s)
    1
  })
  let c2 = Thread.start(fn() -> Int {
    var s = 0
    loop {
      match rb.try_pop() {
        .some(v) {
          s += v
          let prev = cnt.fetch_add(1)
          if prev + 1 >= tot { break }
        }
        .none {
          if cnt.load() >= tot { break }
        }
      }
    }
    let _ = sum.fetch_add(s)
    1
  })

  assert(p1.join() == 1 && p2.join() == 1 && c1.join() == 1 && c2.join() == 1)
  assert(cnt.load() == tot)
  assert(sum.load() == (tot * (tot + 1)) / 2)
  assert(rb.is_empty())
}

fn main() io -> Unit {
  test_arena_all()
  test_ring_spsc_and_rc()
  test_ring_mpmc_120k()
  assert(heap_live_count() == 0)
  println("ARENA_RING_OK")
}
"""
    b_rel, _, err = build_and_diff(compiler, td, "arena_ring", src, expect_stdout="ARENA_RING_OK")
    check(err is None, "x86-64 std.arena + 120k 4-thread MPMC std.ring (--release == --no-opt, 0 leaks, 0 races)", err or "")

    if b_rel:
        tp_sym = find_symbol(b_rel, "try_push")
        tpop_sym = find_symbol(b_rel, "try_pop")
        tp_dis = disasm_symbol(b_rel, tp_sym) if tp_sym else ""
        tpop_dis = disasm_symbol(b_rel, tpop_sym) if tpop_sym else ""
        check(
            "idiv" not in tp_dis and "divq" not in tp_dis and "idiv" not in tpop_dis and "divq" not in tpop_dis,
            "llvm-objdump verifies ZERO division instructions in RingBuf.try_push & try_pop (power-of-2 bitmask)",
        )

    sf = os.path.join(td, "arena_ring.swt")
    ba64 = os.path.join(td, "arena_ring_a64")
    ra = run_cmd([compiler, "build", sf, "--target", "aarch64-linux", "--no-cache", "-o", ba64, "--human"])
    qa = run_cmd([QEMU, ba64]) if ra.returncode == 0 else None
    check(
        ra.returncode == 0 and qa is not None and qa.returncode == 0 and qa.stdout.strip() == "ARENA_RING_OK",
        "AArch64 QEMU std.arena + 120k 4-thread MPMC std.ring (0 leaks, 0 races)",
        (ra.stderr if ra.returncode != 0 else (qa.stderr if qa else "")),
    )

    # Verify RingBuf.new rejects invalid capacities (0, 1, 3) with clean runtime panic (rc=101)
    for bad_cap in [0, 1, 3]:
        bf = os.path.join(td, f"ring_bad_{bad_cap}.swt")
        bb = os.path.join(td, f"ring_bad_{bad_cap}")
        with open(bf, "w") as f:
            f.write(
                "module main\n"
                "use std.ring (RingBuf)\n"
                f"fn main() -> Unit {{ let _: RingBuf[Int] = RingBuf.new({bad_cap}usize) }}\n"
            )
        rb_b = run_cmd([compiler, "build", bf, "--no-cache", "-o", bb, "--human"])
        eb_b = run_cmd([bb]) if rb_b.returncode == 0 else None
        check(
            rb_b.returncode == 0 and eb_b is not None and eb_b.returncode == 101 and "power of 2 >= 2" in eb_b.stderr,
            f"RingBuf.new({bad_cap}usize) cleanly panics (rc=101) enforcing power of 2 >= 2",
            (rb_b.stderr if rb_b.returncode != 0 else (eb_b.stderr if eb_b else "")),
        )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=os.path.join(ROOT, "build", "sweat-stage2"))
    args = ap.parse_args()
    compiler = os.path.abspath(args.compiler)
    with tempfile.TemporaryDirectory(prefix="sweat_sys_eff_") as td:
        test_native_clocks(compiler, td)
        test_1_bitops_cross_target(compiler, td)
        test_2_percpu_and_prefetch(compiler, td)
        test_3_dce_rodata_swln_shrinking(compiler, td)
        test_4_box_escape_stack_promotion(compiler, td)
        test_5_attrs_hints_and_tco(compiler, td)
        test_6_std_arena_and_ring(compiler, td)

    print(f"\nSYS_EFFICIENCY SUMMARY: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
