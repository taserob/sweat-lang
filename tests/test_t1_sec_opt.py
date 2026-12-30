#!/usr/bin/env python3
"""Comprehensive security hardening & AVX-512F/optimizer/ELF test suite (t1-sec-opt)."""

import argparse
import os
import re
import subprocess
import sys
import tempfile
import time

PASS = 0
FAIL = 0


def check(cond, label, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {label}")
    else:
        FAIL += 1
        msg = f"  [FAIL] {label}"
        if detail:
            msg += f"\n         {detail}"
        print(msg)


def compile_and_run(compiler, tmpdir, name, src, extra_flags=None, run_timeout=15):
    src_path = os.path.join(tmpdir, f"{name}.swt")
    bin_path = os.path.join(tmpdir, name)
    with open(src_path, "w") as f:
        f.write(src)
    cmd = [compiler, "build", src_path, "--no-cache", "-o", bin_path]
    if extra_flags:
        cmd.extend(extra_flags)
    b = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if b.returncode != 0:
        return b, None, bin_path
    r = subprocess.run([bin_path], capture_output=True, text=True, timeout=run_timeout)
    return b, r, bin_path


def test_allocator_hardening(compiler, tmpdir):
    print("\n=== 1. Runtime Allocator & Memory-Safety Hardening ===")

    # 1a. Slab double-free trap (rc=101, not SIGSEGV)
    src_slab_df = """
module main
use std.rt (heap_alloc, heap_free)
fn main() -> Unit {
  unsafe {
    let p = heap_alloc(64usize)
    heap_free(p)
    heap_free(p)
  }
}
"""
    b, r, _ = compile_and_run(compiler, tmpdir, "slab_double_free", src_slab_df)
    check(
        b.returncode == 0 and r is not None and r.returncode == 101,
        "Slab double-free traps cleanly with rc=101 (no freelist corruption / no SIGSEGV)",
        f"build={b.returncode} rc={r.returncode if r else None} stderr={b.stderr or (r.stderr if r else '')}",
    )

    # 1b. Large mmap block double-free trap (rc=101)
    src_large_df = """
module main
use std.rt (heap_alloc, heap_free)
fn main() -> Unit {
  unsafe {
    let p = heap_alloc(8192usize)
    heap_free(p)
    heap_free(p)
  }
}
"""
    b, r, _ = compile_and_run(compiler, tmpdir, "large_double_free", src_large_df)
    check(
        b.returncode == 0 and r is not None and r.returncode == 101,
        "Large (>2048B) block double-free traps cleanly with rc=101",
        f"build={b.returncode} rc={r.returncode if r else None}",
    )

    # The threaded allocator puts this mapping into a size bin. Check
    # the poison guard before another allocation can take its place.
    threaded = src_large_df.replace("fn main() -> Unit {", """use std.thread (Thread)
fn main() io -> Unit {
  let worker = Thread.start_io(fn() -> Int { 1 })
  assert worker.join() == 1""")
    b, r, _ = compile_and_run(compiler, tmpdir, "cached_double_free", threaded)
    check(b.returncode == 0 and r is not None and r.returncode == 101,
          "Threaded cached block double-free traps cleanly with rc=101",
          f"build={b.returncode} rc={r.returncode if r else None}")

    # 1c. Freeing immortal .rodata string pointer traps cleanly with rc=101
    src_imm_free = """
module main
use std.rt (str_ptr, heap_free)
fn main() -> Unit {
  let s = "immortal-rodata-literal"
  unsafe {
    heap_free(str_ptr(s))
  }
}
"""
    b, r, _ = compile_and_run(compiler, tmpdir, "immortal_free", src_imm_free)
    check(
        b.returncode == 0 and r is not None and r.returncode == 101,
        "Freeing immortal .rodata pointer traps cleanly with rc=101",
        f"build={b.returncode} rc={r.returncode if r else None}",
    )

    # 1c2. The same frees trap on AArch64 (the runtime used to push a double-freed
    # block onto the slab freelist twice, aliasing two later allocations), and the
    # no-backtrace panic path names the failure instead of exiting silently.
    qemu = "/usr/bin/qemu-aarch64-static" if os.path.exists("/usr/bin/qemu-aarch64-static") else None
    for tag, src in [("slab", src_slab_df), ("large", src_large_df), ("immortal", src_imm_free)]:
        if qemu is None:
            break
        src_path = os.path.join(tmpdir, f"a64_{tag}_free.swt")
        bin_path = os.path.join(tmpdir, f"a64_{tag}_free")
        with open(src_path, "w") as f:
            f.write(src)
        b = subprocess.run([compiler, "build", src_path, "--no-cache", "--target", "aarch64-linux", "-o", bin_path], capture_output=True, text=True, timeout=30)
        r = subprocess.run([qemu, bin_path], capture_output=True, text=True, timeout=15) if b.returncode == 0 else None
        check(
            b.returncode == 0 and r is not None and r.returncode == 101 and "panic" in r.stderr,
            f"AArch64 {tag} invalid free traps with rc=101 and a panic message",
            f"build={b.returncode} rc={r.returncode if r else None} stderr={b.stderr or (r.stderr if r else '')}",
        )

    # 1d. Allocation size overflow (U64.max, 1<<63, 2^63 - 4096) traps cleanly with rc=101
    for tag, expr in [
        ("u64_max", "0xffffffffffffffffusize"),
        ("high_bit", "0x8000000000000000usize"),
        ("near_i64_max", "0x7ffffffffffff000usize"),
        ("mmap_enomem", "0x0001000000000000usize"),
    ]:
        src_ovf = f"""
module main
use std.rt (heap_alloc)
fn main() -> Unit {{
  unsafe {{
    let _ = heap_alloc({expr})
  }}
}}
"""
        b, r, _ = compile_and_run(compiler, tmpdir, f"alloc_ovf_{tag}", src_ovf)
        check(
            b.returncode == 0 and r is not None and r.returncode == 101,
            f"heap_alloc({tag}) overflow/mmap-fail traps cleanly with rc=101",
            f"build={b.returncode} rc={r.returncode if r else None}",
        )

    # 1e. Normal slab + large alloc/free/reuse across all classes, 0 leaks
    src_reuse = """
module main
use std.rt (heap_alloc, heap_free, heap_live_count, store_u64, load_u64)
fn main() io -> Unit {
  let sizes: [USize; 10] = [0usize, 1usize, 16usize, 32usize, 64usize, 128usize, 512usize, 2048usize, 4096usize, 65536usize]
  var iter: USize = 0usize
  while iter < 100usize {
    var i: USize = 0usize
    while i < 10usize {
      unsafe {
        let p = heap_alloc(sizes[i])
        store_u64(p, 0usize, 0x123456789abcdef0u64)
        assert load_u64(p, 0usize) == 0x123456789abcdef0u64
        heap_free(p)
      }
      i += 1usize
    }
    iter += 1usize
  }
  assert heap_live_count() == 0u64
  print("reuse-ok")
}
"""
    b, r, _ = compile_and_run(compiler, tmpdir, "alloc_reuse", src_reuse)
    check(
        b.returncode == 0 and r is not None and r.returncode == 0 and r.stdout.strip() == "reuse-ok",
        "Slab & large block alloc/free/reuse (1000 cycles across all classes) with 0 heap leaks",
        f"build={b.returncode} rc={r.returncode if r else None} out={r.stdout if r else ''} err={b.stderr or (r.stderr if r else '')}",
    )


def test_stdlib_dos_and_cloexec(compiler, tmpdir):
    print("\n=== 2. Stdlib DoS Hardening (std.json, std.regex) & FD_CLOEXEC ===")

    # 2a. Hostile deep JSON & boundary tests
    src_json = """
module main
use std.json (parse, JSON_MAX_DEPTH)
use std.rt (heap_live_count)

fn repeat_str(s: String, n: Int) -> String {
  var out = ""
  var i = 0
  while i < n {
    out = out + s
    i += 1
  }
  out
}

fn run_json_tests() -> Unit {
  assert JSON_MAX_DEPTH == 128
  /* Hostile 5000-deep array -> clean Err, NO SIGSEGV */
  let deep_arr = repeat_str("[", 5000)
  match parse(deep_arr) {
    .ok(_) { assert false }
    .err(_) {}
  }
  /* Hostile 5000-deep balanced array -> clean Err */
  let deep_bal = repeat_str("[", 5000) + repeat_str("]", 5000)
  match parse(deep_bal) {
    .ok(_) { assert false }
    .err(_) {}
  }
  /* Hostile 5000-deep object -> clean Err */
  let deep_obj = repeat_str("{\\"a\\":", 5000)
  match parse(deep_obj) {
    .ok(_) { assert false }
    .err(_) {}
  }
  /* Exact boundary: depth 128 succeeds, depth 129 fails */
  let ok_128 = repeat_str("[", 128) + repeat_str("]", 128)
  match parse(ok_128) {
    .ok(_) {}
    .err(_) { assert false }
  }
  let bad_129 = repeat_str("[", 129) + repeat_str("]", 129)
  match parse(bad_129) {
    .ok(_) { assert false }
    .err(_) {}
  }
  /* Sibling arrays do NOT accumulate depth */
  let sib = "[" + repeat_str("[],", 300) + "[]]"
  match parse(sib) {
    .ok(doc) { assert doc.arr_len(doc.root) == 301usize }
    .err(_) { assert false }
  }
  /* Truncated literals return clean Err */
  match parse("tr") { .ok(_) { assert false } .err(_) {} }
  match parse("fa") { .ok(_) { assert false } .err(_) {} }
  match parse("nu") { .ok(_) { assert false } .err(_) {} }
}

fn main() io -> Unit {
  run_json_tests()
  assert heap_live_count() == 0u64
  print("json-dos-ok")
}
"""
    b, r, _ = compile_and_run(compiler, tmpdir, "json_dos", src_json)
    check(
        b.returncode == 0 and r is not None and r.returncode == 0 and r.stdout.strip() == "json-dos-ok",
        "std.json.parse hostile depth 5000 arrays/objects -> clean Err, depth 128 ok / 129 Err, 0 leaks",
        f"build={b.returncode} rc={r.returncode if r else None} out={r.stdout if r else ''} err={b.stderr or (r.stderr if r else '')}",
    )

    # 2b. Hostile regex DoS & bounded quantifiers
    src_regex = """
module main
use std.regex (Regex, RX_MAX_PAT_LEN, RX_MAX_STATES, RX_MAX_DEPTH, RX_MAX_QUANT)
use std.rt (heap_live_count)

fn repeat_str(s: String, n: Int) -> String {
  var out = ""
  var i = 0
  while i < n {
    out = out + s
    i += 1
  }
  out
}

fn run_regex_tests() -> Unit {
  assert RX_MAX_PAT_LEN == 4096usize
  assert RX_MAX_STATES == 4096usize
  assert RX_MAX_DEPTH == 64
  assert RX_MAX_QUANT == 256

  /* Huge quantifier a{9999999} -> clean Err */
  match Regex.try_compile("a{9999999}") {
    .ok(_) { assert false }
    .err(_) {}
  }
  /* Huge integer-overflow quantifier -> clean Err */
  match Regex.try_compile("a{999999999999999999999999999999}") {
    .ok(_) { assert false }
    .err(_) {}
  }
  /* Inverted range a{5,2} -> clean Err */
  match Regex.try_compile("a{5,2}") {
    .ok(_) { assert false }
    .err(_) {}
  }
  /* Excessive nesting depth > 64 -> clean Err, 0 SIGSEGV */
  let deep_rx = repeat_str("(", 200) + "a" + repeat_str(")", 200)
  match Regex.try_compile(deep_rx) {
    .ok(_) { assert false }
    .err(_) {}
  }
  /* Pattern length > 4096 -> clean Err */
  let long_rx = repeat_str("a", 5000)
  match Regex.try_compile(long_rx) {
    .ok(_) { assert false }
    .err(_) {}
  }
  /* State explosion (a|b){100}{100} -> clean Err */
  match Regex.try_compile("(a|b){100}{100}") {
    .ok(_) { assert false }
    .err(_) {}
  }
  /* Infallible Regex.compile on hostile pattern returns safe invalid Regex */
  let bad_re = Regex.compile("a{9999999}")
  assert !bad_re.is_valid()
  assert bad_re.error().len() > 0usize
  assert !bad_re.is_match("aaaa")
  assert !bad_re.is_full_match("aaaa")

  /* Valid bounded quantifiers {n}, {n,m}, {n,}, {0} */
  match Regex.try_compile("^a{3}$") {
    .ok(r3) {
      assert r3.is_valid()
      assert !r3.is_full_match("aa")
      assert r3.is_full_match("aaa")
      assert !r3.is_full_match("aaaa")
    }
    .err(_) { assert false }
  }

  match Regex.try_compile("^a{2,4}$") {
    .ok(r24) {
      assert !r24.is_full_match("a")
      assert r24.is_full_match("aa")
      assert r24.is_full_match("aaa")
      assert r24.is_full_match("aaaa")
      assert !r24.is_full_match("aaaaa")
    }
    .err(_) { assert false }
  }

  match Regex.try_compile("^(ab){2,}$") {
    .ok(r2p) {
      assert !r2p.is_full_match("ab")
      assert r2p.is_full_match("abab")
      assert r2p.is_full_match("ababab")
    }
    .err(_) { assert false }
  }

  match Regex.try_compile("^x{0,2}$") {
    .ok(r02) {
      assert r02.is_full_match("")
      assert r02.is_full_match("x")
      assert r02.is_full_match("xx")
      assert !r02.is_full_match("xxx")
    }
    .err(_) { assert false }
  }

  match Regex.try_compile("^a{0}b$") {
    .ok(r0) {
      assert r0.is_full_match("b")
      assert !r0.is_full_match("ab")
    }
    .err(_) { assert false }
  }

  /* Linear-time ReDoS check */
  let redos = Regex.compile("^((a+)+)+b$")
  assert redos.is_valid()
  assert !redos.is_full_match(repeat_str("a", 40) + "c")

  var patterns: List[String] = List.empty()
  (inout patterns).push("a.*b")
  (inout patterns).push("^(ab){2,}$")
  (inout patterns).push("(a?)*b")
  (inout patterns).push("^$")
  (inout patterns).push("a|b")
  (inout patterns).push("a$")
  (inout patterns).push("$")
  (inout patterns).push("^a|b$")
  (inout patterns).push("(a?)*")
  (inout patterns).push("a{0}")
  var texts: List[String] = List.empty()
  (inout texts).push("")
  (inout texts).push("a")
  (inout texts).push("b")
  (inout texts).push("ab")
  (inout texts).push("abab")
  (inout texts).push("xaab")
  (inout texts).push("abx")
  (inout texts).push("x")
  (inout texts).push("\\n")
  for pattern in patterns {
    let re = Regex.compile(pattern)
    match re.matcher() {
      .ok(value) {
        var matcher = value
        for text in texts {
          let _ = (inout matcher).reset()
          for byte in text.as_bytes() {
            let _ = (inout matcher).advance(byte)
          }
          assert (inout matcher).finish() == re.is_match(text)
          assert (inout matcher).is_match(text) == re.is_match(text)
        }
      }
      .err(_) { assert false }
    }
  }
  match bad_re.matcher() {
    .ok(_) { assert false }
    .err(_) {}
  }
}

fn main() io -> Unit {
  run_regex_tests()
  assert heap_live_count() == 0u64
  print("regex-dos-ok")
}
"""
    t0 = time.perf_counter()
    b, r, _ = compile_and_run(compiler, tmpdir, "regex_dos", src_regex)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    check(
        b.returncode == 0 and r is not None and r.returncode == 0 and r.stdout.strip() == "regex-dos-ok",
        f"std.regex DoS caps (a{{9999999}}, depth>64, len>4096, states>4096, ReDoS) + valid {{n,m}} ({dt_ms:.0f} ms, 0 leaks)",
        f"build={b.returncode} rc={r.returncode if r else None} out={r.stdout if r else ''} err={b.stderr or (r.stderr if r else '')}",
    )

    # 2c. O_CLOEXEC / SOCK_CLOEXEC / EPOLL_CLOEXEC verification
    sock_path = os.path.join(tmpdir, "cloexec_test.sock")
    fs_path = os.path.join(tmpdir, "cloexec_file.txt")
    src_cloexec = f"""
module main
use std.net (Epoll, TcpListener, UnixListener)
use std.fs (write_string, read_to_string)
use std.rt (syscall, heap_live_count)
@cfg(all(target_arch = "aarch64", not(target_os = "macos")))
const SYS_FCNTL: Int = 25
@cfg(not(all(target_arch = "aarch64", not(target_os = "macos"))))
const SYS_FCNTL: Int = 72

fn has_cloexec(fd: I32) io -> Bool {{
  /* F_GETFD = 1, FD_CLOEXEC = 1 */
  let fl = unsafe {{ syscall(SYS_FCNTL, fd, 1, 0) }}
  fl >= 0 && (fl & 1) == 1
}}

fn run_cloexec_tests() io -> Unit {{
  match Epoll.new() {{
    .ok(ep) {{
      assert has_cloexec(ep.fd)
      ep.close()
    }}
    .err(_) {{ assert false }}
  }}
  match TcpListener.bind_ipv4(127u8, 0u8, 0u8, 1u8, 0u32) {{
    .ok(tl) {{
      assert has_cloexec(tl.fd)
      tl.close()
    }}
    .err(_) {{ assert false }}
  }}
  match UnixListener.bind("{sock_path}") {{
    .ok(ul) {{
      assert has_cloexec(ul.fd)
      ul.close()
    }}
    .err(_) {{ assert false }}
  }}
  match write_string("{fs_path}", "cloexec-ok") {{
    .ok(_) {{}}
    .err(_) {{ assert false }}
  }}
  match read_to_string("{fs_path}") {{
    .ok(s) {{ assert s == "cloexec-ok" }}
    .err(_) {{ assert false }}
  }}
}}

fn main() io -> Unit {{
  run_cloexec_tests()
  assert heap_live_count() == 0u64
  print("cloexec-ok")
}}
"""
    b, r, _ = compile_and_run(compiler, tmpdir, "cloexec_check", src_cloexec)
    check(
        b.returncode == 0 and r is not None and r.returncode == 0 and r.stdout.strip() == "cloexec-ok",
        "FD_CLOEXEC verified on std.net Epoll, TcpListener, UnixListener + std.fs roundtrip (0 leaks)",
        f"build={b.returncode} rc={r.returncode if r else None} out={r.stdout if r else ''} err={b.stderr or (r.stderr if r else '')}",
    )


def parse_readelf_wl(bin_path):
    r = subprocess.run(["readelf", "-Wl", bin_path], capture_output=True, text=True, check=True)
    loads = []
    has_interp = "INTERP" in r.stdout
    has_rwx = False
    gnu_stack_flags = None
    sec_map = {}
    in_map = False
    for line in r.stdout.splitlines():
        s = line.strip()
        if s.startswith("LOAD "):
            m = re.match(r"LOAD\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+([RWE ]+?)\s+0x", s)
            if m:
                flg = m.group(6).strip()
                loads.append((int(m.group(2), 16), int(m.group(5), 16), flg))
                if "W" in flg and "E" in flg:
                    has_rwx = True
        elif s.startswith("GNU_STACK"):
            m = re.search(r"0x0+\s+([RWE ]+?)\s+0x", s)
            if m:
                gnu_stack_flags = m.group(1).strip()
        elif "Segment Sections..." in line:
            in_map = True
        elif in_map:
            m = re.match(r"(\d+)\s+(.*)", s)
            if m:
                sec_map[int(m.group(1))] = m.group(2).strip().split()
    return loads, has_interp, has_rwx, gnu_stack_flags, sec_map


def test_elf_permissions_and_sizes(compiler, tmpdir, repo_root):
    print("\n=== 3. ELF64 Segment Hardening (PF_R .rodata vs PF_R|PF_X .text) & Sizes ===")

    hello_x64 = os.path.join(tmpdir, "hello_x64")
    hello_a64 = os.path.join(tmpdir, "hello_a64")
    httpd_bin = os.path.join(tmpdir, "tase_httpd")

    bx = subprocess.run([compiler, "build", os.path.join(repo_root, "examples/hello"), "--no-cache", "--strip", "-o", hello_x64], capture_output=True, text=True)
    ba = subprocess.run([compiler, "build", os.path.join(repo_root, "examples/hello"), "--no-cache", "--target", "aarch64-linux", "--strip", "-o", hello_a64], capture_output=True, text=True)
    # Keep embedded source paths independent of the checkout directory length.
    bh = subprocess.run([compiler, "build", "examples/tase-httpd", "--no-cache", "--strip", "-o", httpd_bin], cwd=repo_root, capture_output=True, text=True)

    sz_x64 = os.path.getsize(hello_x64) if bx.returncode == 0 else -1
    sz_a64 = os.path.getsize(hello_a64) if ba.returncode == 0 else -1
    sz_httpd = os.path.getsize(httpd_bin) if bh.returncode == 0 else -1

    rx = subprocess.run([hello_x64], capture_output=True, text=True) if bx.returncode == 0 else None
    loads_x, interp_x, rwx_x, stack_x, _ = parse_readelf_wl(hello_x64)
    check(
        bx.returncode == 0 and sz_x64 == 840 and rx is not None and rx.returncode == 0 and rx.stdout == "Hello, world!\n" and not interp_x and not rwx_x and stack_x == "RW",
        f"examples/hello --strip (x86-64) == exact 840 B, 0 PT_INTERP, 0 RWX, NX stack (got {sz_x64} B)",
        bx.stderr,
    )

    loads_a, interp_a, rwx_a, stack_a, _ = parse_readelf_wl(hello_a64)
    check(
        ba.returncode == 0 and sz_a64 == 792 and not interp_a and not rwx_a and stack_a == "RW",
        f"examples/hello --strip (AArch64) == exact 792 B, 0 PT_INTERP, 0 RWX, NX stack (got {sz_a64} B)",
        ba.stderr,
    )

    loads_h, interp_h, rwx_h, stack_h, sec_h = parse_readelf_wl(httpd_bin)
    text_seg_ok = len(loads_h) >= 3 and loads_h[0][2] == "R E" and sec_h.get(0) == [".text"]
    ro_seg_ok = len(loads_h) >= 3 and loads_h[1][2] == "R" and sec_h.get(1) == [".rodata"]
    bss_idx = len(loads_h) - 1
    cold_seg_ok = bss_idx == 2 or (bss_idx == 3 and loads_h[2][2] == "R E" and sec_h.get(2) == [".text.cold"])
    bss_seg_ok = len(loads_h) >= 3 and cold_seg_ok and loads_h[bss_idx][2] == "RW" and sec_h.get(bss_idx) == [".bss"]
    # Verify .text and .rodata live on strictly disjoint 4KiB virtual pages!
    text_end_page = (loads_h[0][0] + loads_h[0][1] - 1) >> 12 if loads_h else -1
    ro_start_page = (loads_h[1][0]) >> 12 if len(loads_h) > 1 else -1
    disjoint_pages = ro_start_page > text_end_page
    check(
        bh.returncode == 0 and not interp_h and not rwx_h and stack_h == "RW" and text_seg_ok and ro_seg_ok and bss_seg_ok and disjoint_pages,
        f"tase-httpd ELF64: separate PF_R .rodata (page {ro_start_page} > .text end page {text_end_page}), PF_R|PF_X .text, PF_R|PF_W .bss, 0 RWX, 0 PT_INTERP",
        f"loads={loads_h} sec_map={sec_h}",
    )
    check(
        bh.returncode == 0 and sz_httpd < 624640,
        f"tase-httpd --strip stays compact (< 610 KiB budget: {sz_httpd} B)",
        f"size={sz_httpd}",
    )


def test_optimizer_soundness(compiler, tmpdir):
    print("\n=== 4. Optimizer Soundness (Conditional Inc, addr_of, Unsigned Stride, LICM Aliasing, Volatile) ===")

    src_sound = """
module main
use std.rt (addr_of, store_u64, volatile_read_u64, volatile_write_u64, heap_live_count)

struct BoxedVal {
  pub x: U64
}

fn test_cond_inc(ref a: List[F64]) -> F64 {
  /* Last statement is conditional `if`, NOT bare `i += 1`; optimizer must NOT drop condition or vectorize! */
  var acc = 0.0
  var i: USize = 0usize
  var step = 0
  while i < a.len {
    acc += a[i]
    if step % 2 == 1 {
      i += 1usize
    } else {
      step += 1
      continue
    }
    step += 1
  }
  acc
}

fn test_addr_of_idx(ref a: List[U8]) -> Int {
  var i: USize = 0usize
  var sum = 0
  while i < a.len {
    sum += std.rt.to_int(a[i])
    unsafe {
      let pi = addr_of(i)
      store_u64(pi, 0usize, std.rt.to_u64(i + 2usize))
    }
  }
  sum
}

fn test_unsigned_high_j() -> Int {
  /* Unsigned j >= 2^63 is > bound, so strided fill loop MUST execute 0 times with 0 OOB writes! */
  var buf: List[U8] = List.empty()
  for _ in 0..64 {
    buf.push(7u8)
  }
  var j: USize = 0xfffffffffffffff0usize
  let step: USize = 3usize
  while j < buf.len {
    buf[j] = 0u8
    j += step
  }
  var ok = 0
  for i in 0usize..buf.len {
    if buf[i] == 7u8 { ok += 1 }
  }
  ok
}

fn test_licm_raw_store_alias() -> U64 {
  var bv = BoxedVal(x: 10u64)
  let p = unsafe { addr_of(bv) }
  var sum: U64 = 0u64
  var i = 0
  while i < 5 {
    sum += bv.x
    unsafe { store_u64(p, 0usize, bv.x + 1u64) }
    i += 1
  }
  sum
}

fn test_volatile_loop() -> U64 {
  var cell: U64 = 1u64
  let p = unsafe { addr_of(cell) }
  var acc: U64 = 0u64
  var i = 0
  while i < 8 {
    let v = unsafe { volatile_read_u64(p) }
    acc += v
    unsafe { volatile_write_u64(p, v + 1u64) }
    i += 1
  }
  acc
}

fn run_sound_tests() -> Unit {
  var xs: List[F64] = List.empty()
  for k in 1..6 {
    xs.push(std.rt.to_f64(k))
  }
  /* Each element visited twice: 2 * (1+2+3+4+5) = 30.0 */
  let c = test_cond_inc(xs)
  assert c == 30.0

  var bs: List[U8] = List.empty()
  for k in 0..10 {
    bs.push(std.rt.to_u8(k + 1))
  }
  /* Even indices 0,2,4,6,8 -> 1+3+5+7+9 = 25 */
  assert test_addr_of_idx(bs) == 25

  /* Unsigned j >= 2^63 -> all 64 bytes untouched */
  assert test_unsigned_high_j() == 64

  /* LICM must NOT hoist bv.x across store_u64: 10+11+12+13+14 = 60 */
  assert test_licm_raw_store_alias() == 60u64

  /* Volatile loop: 1+2+3+4+5+6+7+8 = 36 */
  assert test_volatile_loop() == 36u64
}

fn main() io -> Unit {
  run_sound_tests()
  assert heap_live_count() == 0u64
  print("sound-ok")
}
"""
    b1, r1, _ = compile_and_run(compiler, tmpdir, "opt_sound_rel", src_sound)
    b2, r2, _ = compile_and_run(compiler, tmpdir, "opt_sound_noopt", src_sound, ["--no-opt"])
    check(
        b1.returncode == 0 and r1 is not None and r1.returncode == 0 and r1.stdout.strip() == "sound-ok"
        and b2.returncode == 0 and r2 is not None and r2.returncode == 0 and r2.stdout.strip() == "sound-ok",
        "Optimizer soundness: conditional inc, addr_of(i), unsigned j>=2^63 strided fill, LICM raw-store alias, volatile (--release == --no-opt, 0 leaks)",
        f"rel=({b1.returncode},{r1.returncode if r1 else None},{r1.stdout if r1 else ''}) noopt=({b2.returncode},{r2.returncode if r2 else None})",
    )


def test_ordered_reductions(compiler, tmpdir):
    source = """
use std.rt (f64_bits, f64_from_bits, to_f64, to_int, heap_live_count)
use std.io (println)

fn fold(ref a: List[F64], ref b: List[F64], lo: USize) io {
  var sum = 0.25
  var dot = -1.25
  var squares = 0.5
  for i in lo..a.len() { sum += a[i] }
  for i in lo..a.len() { dot += a[i] * b[i] }
  for i in lo..a.len() { squares += b[i] * b[i] }
  println("{f64_bits(sum)} {f64_bits(dot)} {f64_bits(squares)}")
}

fn mix(ref a: List[F64], ref b: List[F64], inout c: List[F64], lo: USize, x: F64, y: F64) {
  for i in lo..a.len() { c[i] = a[i] * x + b[i] * y }
}

fn check_mix(ref a: List[F64], ref b: List[F64], lo: USize, x: F64, y: F64) {
  var c = a
  mix(a, b, inout c, lo, x, y)
  for i in 0usize..a.len {
    let expected = if i < lo { a[i] } else { a[i] * x + b[i] * y }
    assert f64_bits(c[i]) == f64_bits(expected)
  }
}

fn inputs() io {
  var a: List[F64] = List.empty()
  var b: List[F64] = List.empty()
  for n in 0usize..131usize {
    let lo = n % 4usize
    fold(a, b, lo)
    check_mix(a, b, lo, 0.1, -3.7)
    let v = match n % 4usize {
      0usize { 1.0e16 }
      2usize { -1.0e16 }
      _ { 0.7 }
    }
    a.push(v)
    b.push(to_f64(to_int(n) - 50) / 11.0)
  }
  // Reach the streaming path at every offset in a cache line. Both
  // the peeled head and the tail must agree with scalar arithmetic.
  let nan = f64_from_bits(0x7ff8000000000001u64)
  for i in a.len..720029usize {
    let sample = if i % 2usize == 0usize { nan } else { -0.0 }
    a.push(sample)
    b.push(-0.0)
  }
  for lo in 0usize..8usize {
    let x = if lo % 2usize == 0usize { 0.125 } else { f64_from_bits(0x7ff8000000000002u64) }
    check_mix(a, b, lo, x, 1.0)
  }
}
fn main() io {
  inputs()
  assert heap_live_count() == 0
}
"""
    expected = None
    for name, flags in [('scalar', ['--no-opt']), ('portable', ['--release', '--no-simd']),
                        ('optimized', ['--release'])]:
        build, run, _ = compile_and_run(compiler, tmpdir, 'ordered_' + name, source, flags)
        ok = run is not None and run.returncode == 0 and len(run.stdout.splitlines()) == 131
        if name == 'scalar' and ok:
            expected = run.stdout
        check(ok and run.stdout == expected, f"{name} ordered sums, dot products and weighted mixes",
              build.stderr if run is None else run.stderr)


    # These ordered reductions need only SSE2. Choose a nonzero start,
    # several full blocks and a tail without pulling in a SIMD runtime helper.
    strict = """
module ordered
fn one(ref a: List[F32], ref b: List[F32]) -> F32 {
  var sum = 0.5f32
  var dot = 0.0f32
  for i in 1usize..a.len { sum += a[i] }
  for i in 1usize..a.len { dot += a[i] * b[i] }
  sum + dot
}
fn two(ref a: List[F64]) -> F64 {
  var sum = 0.5
  var squares = 0.0
  for i in 1usize..a.len { sum += a[i] }
  for i in 1usize..a.len { squares += a[i] * a[i] }
  sum + squares
}
fn main() {
  var a = List[F32]()
  var b = List[F32]()
  var c = List[F64]()
  for _ in 0..36 { a.push(2.0f32); b.push(3.0f32); c.push(2.0) }
  assert one(a,b) == 280.5f32
  assert two(c) == 210.5
}
"""
    build, run, binary = compile_and_run(compiler, tmpdir, "ordered_only", strict, ["--release"])
    asm = subprocess.check_output(["objdump", "-d", binary], text=True) if run is not None else ""
    check(run is not None and run.returncode == 0 and "cpuid" not in asm and "xgetbv" not in asm,
          "ordered F32 and F64 reductions omit unused CPU feature detection",
          build.stderr if run is None else run.stderr)

    # The fixed input bounds the trip count even with a dynamic output and limit.
    bounded = """
use std.simd (f32_mul)
fn combine(ref a: [F64; 128], ref b: List[F64], inout c: List[F64], n: USize, x: F64, y: F64) {
  for i in 1usize..n { c[i] = a[i] * x + b[i] * y }
}
fn main() {
  let a: [F64; 128] = [2.0; 128]
  var b = List[F64]()
  for _ in 0..129 { b.push(3.0) }
  var c = b
  combine(a, b, inout c, 128usize, 0.5, 1.0)
  for i in 0usize..c.len {
    let expected = if i == 0usize || i == 128usize { 3.0 } else { 4.0 }
    assert c[i] == expected
    assert b[i] == 3.0
  }
  var left = List[F32]()
  var right = List[F32]()
  for _ in 0..19 { left.push(2.0f32) }
  for _ in 0..17 { right.push(3.0f32) }
  var product = left
  f32_mul(inout product, left, right)
  for i in 0usize..left.len {
    let expected = if i < right.len { 6.0f32 } else { 2.0f32 }
    assert product[i] == expected
    assert left[i] == 2.0f32
  }
}
"""
    build, run, binary = compile_and_run(compiler, tmpdir, "bounded_stores", bounded, ["--release"])
    asm = subprocess.check_output(["objdump", "-d", binary], text=True) if run is not None else ""
    check(run is not None and run.returncode == 0 and "vmulpd" in asm and "vaddpd" in asm
          and "vmulps" in asm and "vmovntpd" not in asm and "sfence" not in asm,
          "fixed arrays and std.simd.f32_mul use cached vectors and preserve bounds",
          build.stderr if run is None else run.stderr)


def test_avx512_differential_and_nosimd(compiler, tmpdir):
    print("\n=== 5. AVX-512F + AVX2 Differential Correctness (Edge Lengths 0..130, Streaming NT, --no-simd) ===")

    src_simd = """
module main
use std.rt (to_f64, to_u8, to_int, f64_to_int, heap_live_count, heap_alloc, store_u8, str_from_parts)

struct Vec2 {
  pub x: F64
  pub y: F64
}
impl Vec2 {
  pub fn dot(ref self, ref o: Vec2) -> F64 { self.x * o.x + self.y * o.y }
  pub fn norm2(ref self) -> F64 { self.x * self.x + self.y * self.y }
}

struct Vec3 {
  pub x: F64
  pub y: F64
  pub z: F64
}
impl Vec3 {
  pub fn dot(ref self, ref o: Vec3) -> F64 { self.x * o.x + self.y * o.y + self.z * o.z }
  pub fn norm2(ref self) -> F64 { self.x * self.x + self.y * self.y + self.z * self.z }
}

struct Vec4 {
  pub x: F64
  pub y: F64
  pub z: F64
  pub w: F64
}
impl Vec4 {
  pub fn dot(ref self, ref o: Vec4) -> F64 { self.x * o.x + self.y * o.y + self.z * o.z + self.w * o.w }
}

fn k_sum(ref a: List[F64], start: USize) -> F64 {
  var acc = 0.0
  var i = start
  while i < a.len {
    acc += a[i]
    i += 1usize
  }
  acc
}

fn k_dot(ref a: List[F64], ref b: List[F64], start: USize) -> F64 {
  var acc = 0.0
  var i = start
  while i < a.len {
    acc += a[i] * b[i]
    i += 1usize
  }
  acc
}

fn k_saxpy(ref a: List[F64], ref b: List[F64], inout c: List[F64], k: F64, start: USize) -> Unit {
  var i = start
  while i < a.len {
    c[i] = a[i] * k + b[i]
    i += 1usize
  }
}

fn k_saxpy_inplace(inout a: List[F64], ref b: List[F64], k: F64) -> Unit {
  var i: USize = 0usize
  while i < a.len {
    a[i] = a[i] * k + b[i]
    i += 1usize
  }
}

fn k_add(ref a: List[F64], ref b: List[F64], inout c: List[F64]) -> Unit {
  var i: USize = 0usize
  while i < a.len {
    c[i] = a[i] + b[i]
    i += 1usize
  }
}

fn k_scale(ref a: List[F64], inout c: List[F64], k: F64) -> Unit {
  var i: USize = 0usize
  while i < a.len {
    c[i] = a[i] * k
    i += 1usize
  }
}

fn k_vec3_linquad(ref pts: List[Vec3], ref q: Vec3) -> F64 {
  var acc = 0.0
  for i in 0usize..pts.len {
    acc += pts[i].dot(q) + pts[i].norm2()
  }
  acc
}

fn k_vec3_dot2(ref a: List[Vec3], ref b: List[Vec3]) -> F64 {
  var acc = 0.0
  for i in 0usize..a.len {
    acc += a[i].dot(b[i])
  }
  acc
}

fn k_vec2_linquad(ref pts: List[Vec2], ref q: Vec2) -> F64 {
  var acc = 0.0
  for i in 0usize..pts.len {
    acc += pts[i].dot(q) + pts[i].norm2()
  }
  acc
}

fn k_vec4_dot2(ref a: List[Vec4], ref b: List[Vec4]) -> F64 {
  var acc = 0.0
  for i in 0usize..a.len {
    acc += a[i].dot(b[i])
  }
  acc
}

fn k_strided_zero(inout buf: List[U8], start: USize, step: USize) -> USize {
  var j = start
  while j < buf.len {
    buf[j] = 0u8
    j += step
  }
  j
}

fn k_strided_val(inout buf: List[U8], start: USize, step: USize) -> USize {
  var j = start
  while j < buf.len {
    buf[j] = 9u8
    j += step
  }
  j
}

fn k_count_nz(ref buf: List[U8]) -> Int {
  var cnt = 0
  for i in 0usize..buf.len {
    if buf[i] != 0u8 {
      cnt += 1
    }
  }
  cnt
}

fn k_count_z(ref buf: List[U8]) -> Int {
  var cnt = 0
  for i in 0usize..buf.len {
    if buf[i] == 0u8 {
      cnt += 1
    }
  }
  cnt
}

fn make_str(n: USize, flip_at: Int) -> String {
  unsafe {
    let p = heap_alloc(n + 1usize)
    var i: USize = 0usize
    while i < n {
      var ch = to_u8(65usize + (i % 26usize))
      if flip_at >= 0 && i == std.rt.to_usize(flip_at) {
        ch = 90u8 - (ch - 65u8)
      }
      store_u8(p, i, ch)
      i += 1usize
    }
    store_u8(p, n, 0u8)
    str_from_parts(p, n)
  }
}

fn check_stores(big_n: USize) -> Int {
  var ba: List[F64] = List.empty()
  var bb: List[F64] = List.empty()
  var bc: List[F64] = List.empty()
  for i in 0usize..big_n {
    ba.push(to_f64(to_int(i % 8usize)) * 0.25)
    bb.push(to_f64(to_int((i + 3usize) % 8usize)) * 0.5)
    bc.push(0.0)
  }
  k_saxpy(ba, bb, inout bc, 1.5, 3usize)
  for i in 0usize..big_n {
    let expected = if i < 3usize { 0.0 } else { ba[i] * 1.5 + bb[i] }
    assert bc[i] == expected
  }
  let big_saxpy = k_sum(bc, 0usize)
  k_add(ba, bb, inout bc)
  let big_add = k_sum(bc, 0usize)
  k_scale(ba, inout bc, 2.0)
  let big_scale = k_sum(bc, 0usize)
  f64_to_int((big_saxpy + big_add + big_scale) * 4.0)
}

fn run_simd_diff() -> Int {
  var total_hash: Int = 0

  /* 1. Exhaustive edge lengths 0..130 for F64 SUM, DOT, SAXPY, ADD, SCALE, Vec2/3/4, U8 count, strided fill */
  var n: USize = 0usize
  while n <= 130usize {
    var a: List[F64] = List.empty()
    var b: List[F64] = List.empty()
    var c: List[F64] = List.empty()
    var v2: List[Vec2] = List.empty()
    var v3a: List[Vec3] = List.empty()
    var v3b: List[Vec3] = List.empty()
    var v4a: List[Vec4] = List.empty()
    var v4b: List[Vec4] = List.empty()
    var i: USize = 0usize
    while i < n {
      /* Exact dyadic floats (quarter/half steps) so FP sum/FMA is bit-exact across ALL SIMD widths! */
      let fi = to_f64(to_int(i % 16usize) - 7) * 0.25
      let gi = to_f64(to_int((i * 3usize + 1usize) % 16usize) - 8) * 0.5
      a.push(fi)
      b.push(gi)
      c.push(0.0)
      v2.push(Vec2(x: fi, y: gi))
      v3a.push(Vec3(x: fi, y: gi, z: fi + 0.5))
      v3b.push(Vec3(x: gi, y: fi - 0.25, z: 0.5))
      v4a.push(Vec4(x: fi, y: gi, z: 0.25, w: -0.5))
      v4b.push(Vec4(x: 0.5, y: fi, z: gi, w: 0.25))
      i += 1usize
    }
    let start: USize = if n > 3usize { n % 4usize } else { 0usize }
    let s1 = k_sum(a, start)
    let d1 = k_dot(a, b, start)
    k_saxpy(a, b, inout c, 2.5, start)
    let cs = k_sum(c, 0usize)
    k_add(a, b, inout c)
    let ca = k_sum(c, 0usize)
    k_scale(a, inout c, -1.5)
    let ck = k_sum(c, 0usize)
    /* In-place aliased SAXPY: a[i] = a[i] * k + b[i] */
    var a_alias: List[F64] = List.empty()
    for j in 0usize..n { a_alias.push(a[j]) }
    k_saxpy_inplace(inout a_alias, b, 2.0)
    let cal = k_sum(a_alias, 0usize)

    let q2 = Vec2(x: 0.5, y: -0.25)
    let q3 = Vec3(x: 0.5, y: -0.25, z: 1.5)
    let r2 = k_vec2_linquad(v2, q2)
    let r3 = k_vec3_linquad(v3a, q3)
    let r3d = k_vec3_dot2(v3a, v3b)
    let r4d = k_vec4_dot2(v4a, v4b)

    total_hash += f64_to_int((s1 + d1 + cs + ca + ck + cal + r2 + r3 + r3d + r4d) * 16.0)
    n += 1usize
  }

  /* 2. Exercise cached and streaming stores, including an odd tail. */
  total_hash += check_stores(300000usize)
  total_hash += check_stores(1048609usize)

  /* 3. Strided U8 fill (AVX-512F masked-zero p=2,3,5,7 + 8x dual-pointer p=1,4,6,11,13 + non-zero val) & U8 count */
  let steps: [USize; 9] = [1usize, 2usize, 3usize, 4usize, 5usize, 6usize, 7usize, 11usize, 13usize]
  var si: USize = 0usize
  while si < 9usize {
    let st = steps[si]
    let lens: [USize; 6] = [0usize, 1usize, 17usize, 129usize, 513usize, 2003usize]
    var li: USize = 0usize
    while li < 6usize {
      let ln = lens[li]
      var buf: List[U8] = List.empty()
      for _ in 0usize..ln { buf.push(1u8) }
      let st0: USize = if ln > 5usize { st % 5usize } else { 0usize }
      let endj = k_strided_zero(inout buf, st0, st)
      let nz = k_count_nz(buf)
      let zz = k_count_z(buf)
      assert nz + zz == to_int(ln)
      total_hash += to_int(endj) + nz * 7 + zz * 13
      /* Non-zero strided fill */
      let endj2 = k_strided_val(inout buf, st0, st)
      var cnt9 = 0
      for bi in 0usize..ln {
        if buf[bi] == 9u8 { cnt9 += 1 }
      }
      assert cnt9 == zz
      total_hash += to_int(endj2) + cnt9
      li += 1usize
    }
    si += 1usize
  }

  /* 4. _SW_str_eq across edge lengths 0..130, 255..257, 511..515, 1024, 4096 */
  var slen: USize = 0usize
  while slen <= 130usize {
    let sa = make_str(slen, -1)
    let sb = make_str(slen, -1)
    assert sa == sb
    if slen > 0usize {
      let sc0 = make_str(slen, 0)
      let scm = make_str(slen, to_int(slen / 2usize))
      let sce = make_str(slen, to_int(slen - 1usize))
      assert !(sa == sc0)
      assert !(sa == scm)
      assert !(sa == sce)
    }
    slen += 1usize
  }
  let big_lens: [USize; 9] = [255usize, 256usize, 257usize, 511usize, 512usize, 513usize, 515usize, 1024usize, 4096usize]
  for bi in 0usize..9usize {
    let bl = big_lens[bi]
    let sa = make_str(bl, -1)
    let sb = make_str(bl, -1)
    assert sa == sb
    assert !(sa == make_str(bl, 0))
    assert !(sa == make_str(bl, to_int(bl / 2usize)))
    assert !(sa == make_str(bl, to_int(bl - 1usize)))
  }

  total_hash
}

fn main() io -> Unit {
  let h = run_simd_diff()
  assert heap_live_count() == 0u64
  print("HASH=" + String.from_int(h))
}
"""
    b_rel, r_rel, bin_rel = compile_and_run(compiler, tmpdir, "simd_diff_rel", src_simd)
    b_fm, r_fm, bin_fm = compile_and_run(compiler, tmpdir, "simd_diff_fm", src_simd, ["--fast-math"])
    b_noopt, r_noopt, _ = compile_and_run(compiler, tmpdir, "simd_diff_noopt", src_simd, ["--no-opt"])
    b_nosimd, r_nosimd, bin_nosimd = compile_and_run(compiler, tmpdir, "simd_diff_nosimd", src_simd, ["--no-simd"])

    out_rel = r_rel.stdout.strip() if r_rel else ""
    out_fm = r_fm.stdout.strip() if r_fm else ""
    out_noopt = r_noopt.stdout.strip() if r_noopt else ""
    out_nosimd = r_nosimd.stdout.strip() if r_nosimd else ""

    check(
        b_rel.returncode == 0 and r_rel is not None and r_rel.returncode == 0 and out_rel.startswith("HASH="),
        f"AVX-512F/AVX2 strict IEEE-754 suite passed with 0 heap leaks ({out_rel})",
        f"build={b_rel.returncode} rc={r_rel.returncode if r_rel else None} err={b_rel.stderr or (r_rel.stderr if r_rel else '')}",
    )
    check(
        b_noopt.returncode == 0 and r_noopt is not None and r_noopt.returncode == 0 and out_rel == out_noopt,
        f"Bit-exact differential parity: --release ({out_rel}) == --no-opt ({out_noopt}) across 0..130, cached and streaming stores",
        f"rel={out_rel} noopt={out_noopt}",
    )
    check(
        b_nosimd.returncode == 0 and r_nosimd is not None and r_nosimd.returncode == 0 and out_rel == out_nosimd,
        f"Bit-exact differential parity: --release ({out_rel}) == --no-simd ({out_nosimd})",
        f"rel={out_rel} nosimd={out_nosimd}",
    )
    check(
        b_fm.returncode == 0 and r_fm is not None and r_fm.returncode == 0 and out_fm == out_noopt,
        f"--fast-math FMA/reduction suite passed ({out_fm})",
        f"fm={out_fm} noopt={out_noopt} err={b_fm.stderr or (r_fm.stderr if r_fm else '')}",
    )

    # Disassembly verification: strict AVX-512F avoids FMA/reassociation; --fast-math emits FMA + horizontal reduction!
    dis_rel = subprocess.run(["objdump", "-d", bin_rel], capture_output=True, text=True, check=True).stdout
    dis_fm = subprocess.run(["objdump", "-d", bin_fm], capture_output=True, text=True, check=True).stdout
    has_strict_simd = (
        "zmm" in dis_rel
        and "vmovntpd" in dis_rel
        and "vmulpd" in dis_rel
        and "vaddpd" in dis_rel
        and "vpandq" in dis_rel
        and "vfmadd231pd" not in dis_rel
        and "vextractf64x4" not in dis_rel
        and "(bad)" not in dis_rel
    )
    has_zmm = "zmm" in dis_fm
    has_vmovntpd = "vmovntpd" in dis_fm
    has_vfmadd = "vfmadd231pd" in dis_fm
    has_vpandq = "vpandq" in dis_fm
    has_vextract = "vextractf64x4" in dis_fm
    has_bad = "(bad)" in dis_fm
    check(
        has_strict_simd and has_zmm and has_vmovntpd and has_vfmadd and has_vpandq and has_vextract and not has_bad,
        "objdump -d verifies strict IEEE-754 SIMD (no FMA/reassoc) and --fast-math AVX-512F EVEX (zmm, vfmadd231pd, vmovntpd, vpandq, vextractf64x4, 0 (bad) opcodes)",
        f"strict={has_strict_simd} zmm={has_zmm} nt={has_vmovntpd} fma={has_vfmadd} andq={has_vpandq} ext={has_vextract} bad={has_bad}",
    )

    # Verify --no-simd on integer/byte/string code emits 0 XMM/YMM/ZMM instructions
    src_int_nosimd = """
module main
fn main() -> Unit {
  var buf: List[U8] = List.empty()
  for _ in 0..1024 { buf.push(1u8) }
  var j: USize = 0usize
  while j < buf.len {
    buf[j] = 0u8
    j += 3usize
  }
  var cnt = 0
  for i in 0usize..buf.len {
    if buf[i] != 0u8 { cnt += 1 }
  }
  let s1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  let s2 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  assert s1 == s2
  assert cnt == 682
}
"""
    bn, rn, bin_int_ns = compile_and_run(compiler, tmpdir, "nosimd_strict", src_int_nosimd, ["--no-simd"])
    dis_ns = subprocess.run(["objdump", "-d", bin_int_ns], capture_output=True, text=True, check=True).stdout if bn.returncode == 0 else ""
    simd_hits = re.findall(r"\b[xyz]mm\d+\b", dis_ns)
    check(
        bn.returncode == 0 and rn is not None and rn.returncode == 0 and len(simd_hits) == 0,
        f"--no-simd emits 0 XMM/YMM/ZMM registers on strided-fill + u8-count + str_eq (hits={len(simd_hits)})",
        f"hits={simd_hits[:10]}",
    )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="./build/sweat-stage2")
    args = ap.parse_args()
    compiler = os.path.abspath(args.compiler)
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

    with tempfile.TemporaryDirectory(prefix="sweat_t1_sec_opt_") as tmpdir:
        test_allocator_hardening(compiler, tmpdir)
        test_stdlib_dos_and_cloexec(compiler, tmpdir)
        test_elf_permissions_and_sizes(compiler, tmpdir, repo_root)
        test_optimizer_soundness(compiler, tmpdir)
        test_ordered_reductions(compiler, tmpdir)
        test_avx512_differential_and_nosimd(compiler, tmpdir)

    print(f"\nSUMMARY: {PASS} passed, {FAIL} failed")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
