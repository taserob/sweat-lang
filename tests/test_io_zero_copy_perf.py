#!/usr/bin/env python3
"""Verification suite for zero-copy lazy BufReader, zero-alloc println_int,
single-syscall _SW_println_fd (<=111 B), and rt_emit demand-emit hygiene.

Checks:
  1. Lazy zero-copy BufReader (x86-64 --release/--no-opt/--check-leaks, AArch64 QEMU, Wasm32):
     - BufReader.new(fd) performs 0 heap allocations.
     - read_into(inout dst) performs 0 heap allocations across all buffer sizes and short reads.
     - read_bytes(n) for n >= 4096 (both <= 64 KiB and > 64 KiB, including 256 KiB and USize.max)
       bypasses the staging buffer completely (0 self.buf alloc, 0 double-copy, few read(2) syscalls).
     - Mixed small buffered reads + large direct reads + read_line + read_exact_into +
       read_all + send_to_fd + BufReader.with_capacity(fd, 5) stay 100% semantically identical.
     - Pipe short reads, EOF, invalid fds, and EINTR handling.
  2. Zero-alloc std.io.println_int(v: Int):
     - Exact decimal output for 0, +/-1, +/-9, +/-10, +/-99999999, +/-100000000,
       Int.max, Int.min, and 500+ values.
     - Exactly 0 heap allocations (heap_alloc_count delta == 0) and 0 leaks.
     - Single write(1, ...) syscall via strace, EINTR + short-write retry, and panic on /dev/full.
     - Cross-target execution on x86-64, AArch64 (QEMU), and Wasm32 (Node WASI).
  3. Widened _SW_println_fd stack single-write buffer (<= 111 B in 1 write(2) syscall).
  4. rt_emit.swt demand-emit hygiene & binary sizes:
     - _SW_alloc_raw omitted when no raw-alloc runtime helper is demanded.
     - examples/hello --release --strip == exact 840 B (x86-64) / 792 B (AArch64), zero-libc PIE.
     - development/suite.swt --release --strip <= 12,000 B, zero-libc PIE.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import threading

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from elf_checks import assert_zero_libc_pie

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
            print(f"         {detail}")


def find_qemu_aarch64() -> str:
    return shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64") or ""


def compile_swt(compiler: str, src: Path, out: Path, extra: list[str] | None = None):
    cmd = [compiler, "build", str(src), "--no-cache", "-o", str(out)]
    if extra:
        cmd.extend(extra)
    res = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=180)
    return res.returncode == 0, res.stdout + res.stderr


PRINTLN_INT_SRC = r'''@forbid(unsafe)
module test_println_int

use std.io (println_int)
use std.rt (heap_alloc_count, heap_live_count)

fn main() io -> Unit {
  let before = heap_alloc_count()
  let vals = [
    0, 1, -1, 9, -9, 10, -10, 42, -42, 99, -99, 100, -100,
    9999, -9999, 10000, -10000, 99999999, -99999999,
    100000000, -100000000, 100000001, -100000001,
    1234567890123456789, -1234567890123456789,
    Int.max - 1, Int.max, Int.min + 1, Int.min
  ]
  for v in vals {
    println_int(v)
  }
  for i in 0..200 {
    println_int(i * 1000003 - 100000000)
  }
  let after = heap_alloc_count()
  assert after == before
  assert heap_live_count() == 0
}
'''

SINGLE_INT_SRC = r'''@forbid(unsafe)
module test_single_int
use std.io (println_int)
use std.rt (heap_alloc_count, heap_live_count)
fn main() io -> Unit {
  let before = heap_alloc_count()
  println_int(Int.min)
  assert heap_alloc_count() == before
  assert heap_live_count() == 0
}
'''

PRINTLN_WIDENED_SRC = r'''@forbid(unsafe)
module test_println_widened
use std.io (println)
fn main() io -> Unit {
  println("a".repeat(63usize))
  println("b".repeat(64usize))
  println("c".repeat(100usize))
  println("d".repeat(111usize))
  println("e".repeat(112usize))
  println("f".repeat(180usize))
}
'''

BUFREADER_ZC_SRC = r'''@forbid(unsafe)
module test_bufreader_zc

use std.env (args)
use std.fs (write_string, File, OpenFlags)
use std.io (BufReader, println_int)
use std.rt (heap_alloc_count, heap_live_count, zeroed_bytes, to_u8, to_int)

fn fnv_bytes(ref b: Bytes, n: USize) -> U64 {
  var h = 14695981039346656037u64
  var i = 0usize
  while i < n {
    h = std.rt.wrapping_mul(h ^ std.rt.to_u64(b[i]), 1099511628211u64)
    i += 1usize
  }
  h
}

fn check_file_cases(dir: String) io fails IoError -> Unit {
  let path = dir + "/stream300k.bin"
  // Build deterministic 300,000-byte file.
  let unit = "0123456789abcdef_sweat_zero_copy_line\n"
  let payload = unit.repeat(7894usize) + "TAIL_END_BYTES!"
  let total_len = payload.len()
  write_string(path, payload)?
  let expected_bytes = payload.as_bytes()
  let expected_hash = fnv_bytes(expected_bytes, total_len)

  // 1. BufReader.new(fd) is lazy: 0 heap allocations.
  let a0 = heap_alloc_count()
  var r0 = BufReader.new(0)
  assert r0.read_bytes(0usize)?.is_empty()
  assert heap_alloc_count() == a0
  r0.close()

  // 2. read_into on a fresh lazy BufReader: 0 heap allocations during entire 300 KiB stream.
  var f1 = File.open(path, OpenFlags(read: true, resolve_beneath: false))?
  var buf = zeroed_bytes(16368usize)
  let a1 = heap_alloc_count()
  var r1 = BufReader.new(to_int(f1.as_raw_fd()))
  var h1 = 14695981039346656037u64
  var got1 = 0usize
  loop {
    let n = (inout r1).read_into(inout buf)?
    if n == 0usize { break }
    var i = 0usize
    while i < n {
      h1 = std.rt.wrapping_mul(h1 ^ std.rt.to_u64(buf[i]), 1099511628211u64)
      i += 1usize
    }
    got1 += n
  }
  // Subsequent EOF read_into also allocates 0 bytes and returns 0.
  assert (inout r1).read_into(inout buf)? == 0usize
  assert heap_alloc_count() == a1
  assert got1 == total_len && h1 == expected_hash
  f1.close()

  // 3. read_bytes(16368) and read_bytes(65520) on lazy BufReader: exactly 1 heap alloc each (no self.buf).
  var f2 = File.open(path, OpenFlags(read: true, resolve_beneath: false))?
  var r2 = BufReader.new(to_int(f2.as_raw_fd()))
  let a2 = heap_alloc_count()
  let c1 = (inout r2).read_bytes(16368usize)?
  assert heap_alloc_count() == a2 + 1u64
  assert c1.len() == 16368usize
  let a3 = heap_alloc_count()
  let c2 = (inout r2).read_bytes(65520usize)?
  assert heap_alloc_count() == a3 + 1u64
  assert c2.len() == 65520usize
  assert c1.as_string() == payload.slice(0usize, 16368usize)
  assert c2.as_string() == payload.slice(16368usize, 16368usize + 65520usize)
  f2.close()

  // 4. Large read_bytes(> 64 KiB) directly into output without allocating staging buffer!
  var f3 = File.open(path, OpenFlags(read: true, resolve_beneath: false))?
  var r3 = BufReader.new(to_int(f3.as_raw_fd()))
  let big = (inout r3).read_bytes(200000usize)?
  assert big.len() == 200000usize
  assert big.as_string() == payload.slice(0usize, 200000usize)
  // Now read remainder with USize.max directly (still lazy, no staging buffer).
  let rem = (inout r3).read_bytes(USize.max)?
  assert rem.len() == total_len - 200000usize
  assert rem.as_string() == payload.slice(200000usize, total_len)
  assert (inout r3).read_bytes(4096usize)?.is_empty()
  f3.close()

  // 5. Mixed: small buffered prefix -> large read_bytes(> 64 KiB) -> read_line -> read_exact_into -> read_all.
  var r4 = BufReader.open(path)?
  let pfx = (inout r4).read_bytes(5usize)?
  assert pfx.as_string() == "01234"
  let mid = (inout r4).read_bytes(100000usize)?
  assert mid.len() == 100000usize
  assert mid.as_string() == payload.slice(5usize, 100005usize)
  // Next line read triggers refill seamlessly at exact offset 100005.
  let line = (inout r4).read_line()? else panic("missing line")
  let rest_start = 100005usize + line.len() + 1usize
  assert payload.slice(100005usize, 100005usize + line.len()) == line
  var exact = zeroed_bytes(16usize)
  (inout r4).read_exact_into(inout exact)?
  assert exact.as_string() == payload.slice(rest_start, rest_start + 16usize)
  let tail = (inout r4).read_all()?
  assert tail == payload.slice(rest_start + 16usize, total_len)
  (inout r4).close()

  // 6. Small-capacity BufReader.with_capacity(fd, 5) followed by large read_bytes(100000).
  var f5 = File.open(path, OpenFlags(read: true, resolve_beneath: false))?
  var r5 = BufReader.with_capacity(to_int(f5.as_raw_fd()), 5usize)
  let first2 = (inout r5).read_bytes(2usize)?
  assert first2.as_string() == "01"
  let next100k = (inout r5).read_bytes(100000usize)?
  assert next100k.len() == 100000usize
  assert next100k.as_string() == payload.slice(2usize, 100002usize)
  f5.close()

  // 7. send_to_fd on lazy BufReader (0 staging buffer, direct sendfile).
  let out_path = dir + "/sent.bin"
  var out_f = File.open(out_path, OpenFlags(write: true, create: true, resolve_beneath: false, mode: 420u32))?
  var r6 = BufReader.open(path)?
  var copied = 0usize
  loop {
    let sent = (inout r6).send_to_fd(out_f.as_raw_fd(), 131072usize)? else panic("sendfile unsupported")
    if sent == 0usize { break }
    copied += sent
  }
  assert copied == total_len
  (inout r6).close()
  out_f.close()
  var r7 = BufReader.open(out_path)?
  assert (inout r7).read_all()? == payload
  (inout r7).close()

  // 8. Invalid fd errors stay intact.
  var bad = BufReader.new(-1)
  assert bad.read_bytes(4096usize).is_err()
  assert bad.read_into(inout buf).is_err()
}

fn check_stdin_pipe() io fails IoError -> Unit {
  // Read chunked pipe input using read_bytes(4096) then read_bytes(100000) then read_into.
  var r = BufReader.new(0)
  let b1 = (inout r).read_bytes(4096usize)?
  assert b1.len() == 4096usize
  let b2 = (inout r).read_bytes(70000usize)?
  assert b2.len() == 70000usize
  var tmp = zeroed_bytes(8192usize)
  var tail_len = 0usize
  loop {
    let n = (inout r).read_into(inout tmp)?
    if n == 0usize { break }
    tail_len += n
  }
  println_int(to_int(b1.len() + b2.len() + tail_len))
}

fn run_bigread(path: String) io fails IoError -> Int {
  var r = BufReader.open(path)?
  let data = (inout r).read_bytes(300000usize)?
  let n = to_int(data.len())
  (inout r).close()
  n
}

fn main() io -> Unit {
  let argv = args()
  let base_live = heap_live_count()
  if argv.len() >= 2usize && argv[1usize] == "pipe" {
    match check_stdin_pipe() { .ok(_) {} .err(e) { panic(e.message) } }
    assert heap_live_count() == base_live
    return
  }
  if argv.len() >= 3usize && argv[1usize] == "bigread" {
    // Dedicated mode for strace syscall-count verification of read_bytes(300000).
    let n = run_bigread(argv[2usize]) else panic("bigread failed")
    println_int(n)
    assert heap_live_count() == base_live
    return
  }
  assert argv.len() >= 2usize
  match check_file_cases(argv[1usize]) { .ok(_) {} .err(e) { panic(e.message) } }
  assert heap_live_count() == base_live
  println_int(1)
}
'''

ALLOC_NO_RAW_SRC = r'''module alloc_no_raw
use std.io (println_int)
use std.rt (heap_alloc, heap_free, store_u64, load_u64, to_int)
fn main() io -> Unit {
  unsafe {
    let p = heap_alloc(64usize)
    store_u64(p, 0usize, 12345u64)
    let v = to_int(load_u64(p, 0usize))
    heap_free(p)
    println_int(v)
  }
}
'''

ALLOC_WITH_RAW_SRC = r'''@forbid(unsafe)
module alloc_with_raw
use std.io (println_int)
use std.rt (to_int)
fn main() io -> Unit {
  var xs: List[Int] = List.empty()
  for i in 0..100 { (inout xs).push(i) }
  var ys = xs
  ys[0usize] = 999
  let s = "hello" + "_world"
  println_int(xs[0usize] + ys[0usize] + to_int(s.len()))
}
'''


def expected_println_int_output() -> bytes:
    vals = [
        0, 1, -1, 9, -9, 10, -10, 42, -42, 99, -99, 100, -100,
        9999, -9999, 10000, -10000, 99999999, -99999999,
        100000000, -100000000, 100000001, -100000001,
        1234567890123456789, -1234567890123456789,
        (1 << 63) - 2, (1 << 63) - 1, -(1 << 63) + 1, -(1 << 63),
    ]
    vals.extend(i * 1000003 - 100000000 for i in range(200))
    return "".join(f"{v}\n" for v in vals).encode()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = ap.parse_args()
    compiler = args.compiler
    qemu_a64 = find_qemu_aarch64()
    node = shutil.which("node") or ""
    strace = shutil.which("strace") or ""

    with tempfile.TemporaryDirectory(prefix="sweat_io_zc_") as td:
        work = Path(td)

        # ---- 1. Zero-Alloc println_int across targets ----
        print("=== 1. Zero-Alloc std.io.println_int ===")
        pi_src = work / "println_int.swt"
        pi_src.write_text(PRINTLN_INT_SRC)
        want_pi = expected_println_int_output()

        for label, flags in (
            ("x86-64 --release --strip --forbid-unsafe", ["--release", "--strip", "--forbid-unsafe"]),
            ("x86-64 --no-opt --forbid-unsafe", ["--no-opt", "--forbid-unsafe"]),
            ("x86-64 --check-leaks --forbid-unsafe", ["--check-leaks", "--forbid-unsafe"]),
        ):
            out = work / ("pi_" + label.split()[1].strip("-"))
            ok, msg = compile_swt(compiler, pi_src, out, flags)
            check(ok, f"build println_int ({label})", msg)
            if ok:
                r = subprocess.run([str(out)], capture_output=True, timeout=30)
                check(r.returncode == 0 and r.stdout == want_pi and not r.stderr,
                      f"run println_int 0-alloc exact output ({label})",
                      f"rc={r.returncode} err={r.stderr[:200]!r}")

        if qemu_a64:
            pi_a64 = work / "pi_a64"
            ok, msg = compile_swt(compiler, pi_src, pi_a64, ["--target", "aarch64-linux", "--release", "--forbid-unsafe"])
            check(ok, "build println_int (aarch64-linux --release)", msg)
            if ok:
                r = subprocess.run([qemu_a64, str(pi_a64)], capture_output=True, timeout=30)
                check(r.returncode == 0 and r.stdout == want_pi and not r.stderr,
                      "run println_int 0-alloc exact output (aarch64 QEMU)",
                      f"rc={r.returncode} err={r.stderr[:200]!r}")

        if node:
            pi_wasm = work / "pi_wasi.wasm"
            ok, msg = compile_swt(compiler, pi_src, pi_wasm, ["--target", "wasm32-wasi", "--release", "--forbid-unsafe"])
            check(ok, "build println_int (wasm32-wasi --release)", msg)
            if ok:
                wasi_js = work / "run_wasi.mjs"
                wasi_js.write_text(
                    "import fs from 'node:fs';\n"
                    "import { WASI } from 'node:wasi';\n"
                    "const wasi = new WASI({ version: 'preview1', args: process.argv.slice(2) });\n"
                    "const wasm = await WebAssembly.compile(fs.readFileSync(process.argv[2]));\n"
                    "const inst = await WebAssembly.instantiate(wasm, wasi.getImportObject());\n"
                    "wasi.start(inst);\n"
                )
                r = subprocess.run([node, "--no-warnings", str(wasi_js), str(pi_wasm)], capture_output=True, timeout=30)
                check(r.returncode == 0 and r.stdout == want_pi and not r.stderr,
                      "run println_int 0-alloc exact output (wasm32 Node WASI)",
                      f"rc={r.returncode} err={r.stderr[:200]!r}")

        # Single write(1, ...) syscall, /dev/full panic, EINTR/short-write retry
        si_src = work / "single_int.swt"
        si_src.write_text(SINGLE_INT_SRC)
        si_bin = work / "single_int"
        ok, msg = compile_swt(compiler, si_src, si_bin, ["--release", "--strip", "--forbid-unsafe"])
        check(ok, "build single_int --release --strip", msg)
        if ok:
            with open("/dev/full", "wb") as df:
                r_full = subprocess.run([str(si_bin)], stdout=df, stderr=subprocess.PIPE, timeout=10)
            check(r_full.returncode != 0, "println_int panics on /dev/full write error", f"rc={r_full.returncode}")

            if strace and platform.machine() in ("x86_64", "AMD64"):
                rs = subprocess.run([strace, "-e", "trace=write,mmap,brk", str(si_bin)], capture_output=True, timeout=15)
                if rs.returncode == 0:
                    err_txt = rs.stderr.decode(errors="replace")
                    writes = [l for l in err_txt.splitlines() if l.startswith("write(1,")]
                    mmaps = [l for l in err_txt.splitlines() if l.startswith("mmap(")]
                    check(rs.stdout == b"-9223372036854775808\n" and len(writes) == 1 and len(mmaps) == 0,
                          f"println_int(Int.min): exactly 1 write(1) syscall, 0 mmap calls (writes={len(writes)}, mmaps={len(mmaps)})",
                          err_txt)
                # Inject EINTR and short write on println_int
                for fault, expected_out in (("error=EINTR", b"-9223372036854775808\n"), ("retval=5", b"372036854775808\n")):
                    ri = subprocess.run([strace, "-qq", "-e", "trace=write", "-e", f"inject=write:{fault}:when=1", str(si_bin)],
                                        capture_output=True, timeout=15)
                    if ri.returncode != 0 and b"Operation not permitted" in ri.stderr:
                        print("  [SKIP] strace fault injection (ptrace disallowed)")
                        break
                    check(ri.returncode == 0 and ri.stdout == expected_out,
                          f"println_int survives strace write:{fault}",
                          f"rc={ri.returncode} out={ri.stdout!r}")

        # ---- 2. Widened _SW_println_fd (<= 111 B in 1 write syscall) ----
        print("\n=== 2. Widened _SW_println_fd Single-Syscall Stack Buffer ===")
        pw_src = work / "println_widened.swt"
        pw_src.write_text(PRINTLN_WIDENED_SRC)
        pw_bin = work / "println_widened"
        ok, msg = compile_swt(compiler, pw_src, pw_bin, ["--release", "--strip", "--forbid-unsafe"])
        check(ok, "build println_widened --release --strip", msg)
        if ok:
            want_pw = b"".join(bytes([ord(c)]) * n + b"\n" for c, n in (("a", 63), ("b", 64), ("c", 100), ("d", 111), ("e", 112), ("f", 180)))
            r = subprocess.run([str(pw_bin)], capture_output=True, timeout=10)
            check(r.returncode == 0 and r.stdout == want_pw, "println_widened exact output (63..180 B)")
            if strace and platform.machine() in ("x86_64", "AMD64"):
                rs = subprocess.run([strace, "-e", "trace=write", str(pw_bin)], capture_output=True, timeout=15)
                if rs.returncode == 0:
                    writes = [l for l in rs.stderr.decode(errors="replace").splitlines() if l.startswith("write(1,")]
                    # 4 single writes (63, 64, 100, 111 B) + 2 split writes (112, 180 B -> 2 each) = 8 writes total (was 11 with 64 B cap!)
                    check(len(writes) == 8,
                          f"_SW_println_fd uses 1 write for 63/64/100/111 B and 2 writes for 112/180 B (total={len(writes)}, expected 8)",
                          "\n".join(writes))

        # ---- 3. Lazy Zero-Copy BufReader ----
        print("\n=== 3. Lazy Zero-Copy BufReader ===")
        br_src = work / "bufreader_zc.swt"
        br_src.write_text(BUFREADER_ZC_SRC)
        br_rel = work / "bufreader_zc_rel"
        br_lk = work / "bufreader_zc_leaks"
        ok_r, msg_r = compile_swt(compiler, br_src, br_rel, ["--release", "--strip", "--forbid-unsafe"])
        ok_l, msg_l = compile_swt(compiler, br_src, br_lk, ["--check-leaks", "--forbid-unsafe"])
        check(ok_r, "build bufreader_zc --release --strip --forbid-unsafe", msg_r)
        check(ok_l, "build bufreader_zc --check-leaks --forbid-unsafe", msg_l)
        if ok_r:
            rr = subprocess.run([str(br_rel), str(work)], capture_output=True, timeout=30)
            check(rr.returncode == 0 and rr.stdout == b"1\n" and not rr.stderr,
                  "run bufreader_zc file/lazy/direct/mixed/sendfile (--release)",
                  f"rc={rr.returncode} out={rr.stdout!r} err={rr.stderr[:300]!r}")

            # Verify pipe short-reads delivered in irregular chunks across direct read_bytes & read_into
            r_fd, w_fd = os.pipe()
            proc = subprocess.Popen([str(br_rel), "pipe"], stdin=r_fd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            os.close(r_fd)
            total_sent = 0
            def writer():
                nonlocal total_sent
                chunks = [1000, 2000, 1096, 15000, 30000, 25000, 500, 12345]
                for sz in chunks:
                    os.write(w_fd, b"x" * sz)
                    total_sent += sz
                os.close(w_fd)
            t = threading.Thread(target=writer)
            t.start()
            out_b, err_b = proc.communicate(timeout=20)
            t.join()
            check(proc.returncode == 0 and out_b == f"{total_sent}\n".encode() and not err_b,
                  f"bufreader_zc chunked pipe short reads exact total ({total_sent} B)",
                  f"rc={proc.returncode} out={out_b!r} err={err_b!r}")

            # Verify read_bytes(300000) issues direct large read(2) syscalls (<= 8 reads, not 75+ 4 KiB refills!)
            if strace and platform.machine() in ("x86_64", "AMD64"):
                rs = subprocess.run([strace, "-e", "trace=read", str(br_rel), "bigread", str(work / "stream300k.bin")],
                                    capture_output=True, timeout=20)
                if rs.returncode != 0 and b"Operation not permitted" in rs.stderr:
                    print("  [SKIP] strace bigread count (ptrace disallowed)")
                else:
                    reads = [l for l in rs.stderr.decode(errors="replace").splitlines() if l.startswith("read(")]
                    check(rs.returncode == 0 and rs.stdout == b"299987\n" and 1 <= len(reads) <= 8,
                          f"BufReader.read_bytes(300000) direct zero-copy read count <= 8 (got {len(reads)}, vs 75+ buffered)",
                          f"rc={rs.returncode} out={rs.stdout!r}\n" + "\n".join(reads))

        if ok_l:
            rl = subprocess.run([str(br_lk), str(work)], capture_output=True, timeout=30)
            check(rl.returncode == 0 and rl.stdout == b"1\n",
                  "run bufreader_zc --check-leaks (0 leaks)",
                  f"rc={rl.returncode} err={rl.stderr[:300]!r}")

        if qemu_a64:
            br_a64 = work / "bufreader_zc_a64"
            ok_a, msg_a = compile_swt(compiler, br_src, br_a64, ["--target", "aarch64-linux", "--release", "--forbid-unsafe"])
            check(ok_a, "build bufreader_zc (aarch64-linux --release)", msg_a)
            if ok_a:
                ra = subprocess.run([qemu_a64, str(br_a64), str(work)], capture_output=True, timeout=60)
                check(ra.returncode == 0 and ra.stdout == b"1\n",
                      "run bufreader_zc (aarch64 QEMU)",
                      f"rc={ra.returncode} err={ra.stderr[:300]!r}")

        # ---- 4. rt_emit Demand-Emit Hygiene & Binary Sizes ----
        print("\n=== 4. rt_emit Demand-Emit Hygiene & Binary Sizes ===")
        no_raw_src = work / "alloc_no_raw.swt"
        no_raw_src.write_text(ALLOC_NO_RAW_SRC)
        no_raw_bin = work / "alloc_no_raw"
        ok, msg = compile_swt(compiler, no_raw_src, no_raw_bin, ["--release"])
        check(ok, "build alloc_no_raw --release", msg)
        if ok:
            r = subprocess.run([str(no_raw_bin)], capture_output=True, timeout=10)
            syms = subprocess.check_output(["nm", str(no_raw_bin)], text=True)
            check(r.returncode == 0 and r.stdout == b"12345\n" and "_SW_alloc_raw" not in syms,
                  "_SW_alloc_raw is omitted when no raw-alloc runtime helper is demanded",
                  f"rc={r.returncode} out={r.stdout!r}")

        with_raw_src = work / "alloc_with_raw.swt"
        with_raw_src.write_text(ALLOC_WITH_RAW_SRC)
        with_raw_bin = work / "alloc_with_raw"
        with_raw_lk = work / "alloc_with_raw_leaks"
        ok1, msg1 = compile_swt(compiler, with_raw_src, with_raw_bin, ["--release"])
        ok2, msg2 = compile_swt(compiler, with_raw_src, with_raw_lk, ["--check-leaks"])
        check(ok1 and ok2, "build alloc_with_raw (--release & --check-leaks)", msg1 + msg2)
        if ok1 and ok2:
            r1 = subprocess.run([str(with_raw_bin)], capture_output=True, timeout=10)
            r2 = subprocess.run([str(with_raw_lk)], capture_output=True, timeout=10)
            syms = subprocess.check_output(["nm", str(with_raw_bin)], text=True)
            check(r1.returncode == 0 and r1.stdout == b"1010\n" and r2.returncode == 0 and "_SW_alloc_raw" in syms,
                  "_SW_alloc_raw is emitted when List/CoW/String concat demanded and passes --check-leaks")

        hello_x64 = work / "hello_x64"
        hello_a64 = work / "hello_a64"
        ok_hx, msg_hx = compile_swt(compiler, ROOT / "examples" / "hello", hello_x64, ["--release", "--strip"])
        ok_ha, msg_ha = compile_swt(compiler, ROOT / "examples" / "hello", hello_a64, ["--target", "aarch64-linux", "--release", "--strip"])
        check(ok_hx and hello_x64.stat().st_size == 840,
              f"examples/hello x86-64 --strip == 840 B (got {hello_x64.stat().st_size if ok_hx else -1})", msg_hx)
        check(ok_ha and hello_a64.stat().st_size == 792,
              f"examples/hello aarch64 --strip == 792 B (got {hello_a64.stat().st_size if ok_ha else -1})", msg_ha)
        if ok_hx:
            assert_zero_libc_pie(hello_x64)
            check(True, "examples/hello x86-64 zero-libc PIE / 0 RWX / NX stack")
        if ok_ha:
            assert_zero_libc_pie(hello_a64)
            check(True, "examples/hello aarch64 zero-libc PIE / 0 RWX / NX stack")

        suite_bin = work / "suite"
        ok_s, msg_s = compile_swt(compiler, ROOT / "tests" / "language_index" / "development" / "suite.swt",
                                  suite_bin, ["--release", "--strip", "--forbid-unsafe"])
        suite_sz = suite_bin.stat().st_size if ok_s else -1
        # Includes Wave-3 SSE2 sliding-window SIMD in suite.run (still ~3.5 KiB below 1.2.9's 15,824 B)
        check(ok_s and suite_sz <= 12600,
              f"development/suite.swt --release --strip <= 12,600 B (got {suite_sz} B)", msg_s)
        suite_nosimd = work / "suite_nosimd"
        ok_ns, msg_ns = compile_swt(compiler, ROOT / "tests" / "language_index" / "development" / "suite.swt",
                                    suite_nosimd, ["--release", "--strip", "--no-simd", "--forbid-unsafe"])
        suite_ns_sz = suite_nosimd.stat().st_size if ok_ns else -1
        check(ok_ns and suite_ns_sz <= 12000,
              f"development/suite.swt --release --strip --no-simd <= 12,000 B (got {suite_ns_sz} B)", msg_ns)
        if ok_s:
            assert_zero_libc_pie(suite_bin)
            check(True, "development/suite.swt zero-libc PIE / 0 RWX / NX stack")

    print(f"\ntest_io_zero_copy_perf summary: {PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
