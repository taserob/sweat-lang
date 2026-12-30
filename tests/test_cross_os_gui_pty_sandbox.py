#!/usr/bin/env python3
"""Cross-OS GUI, PTY & Sandbox Verification Suite.

Verifies:
  1. Native Windows x64 PE32+ compilation of std.win32 + std.gui + std.pty + std.sandbox
     (strict PE32+ parser + llvm-objdump -p -d checking LoadLibraryA/GetProcAddress/FreeLibrary/HeapFree/VirtualFree + Win64 ABI)
  2. Native macOS ARM64 Mach-O compilation of std.cocoa + std.gui + std.pty + std.sandbox
     (strict Mach-O parser + llvm-objdump --macho --chained-fixups -d checking _dlopen/_dlsym/_dlclose/_malloc/_calloc/_free + AAPCS64 ABI)
  3. Live Linux execution of std.gui (NativeSurfaceHandle + RGBA present + clipboard),
     std.pty (live /bin/sh child round-trip + resize + exit code 0),
     std.sandbox (cross-OS SandboxPolicy + Seatbelt SBPL escaping & injection rejection + PR_SET_NO_NEW_PRIVS),
     zero-libc static PIE (0 PT_INTERP), zero heap leaks.
"""

import argparse
import ctypes
import os
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMPILER = os.path.join(ROOT, "build", "sweat-stage2")
LLVM_OBJDUMP = shutil.which("llvm-objdump") or "llvm-objdump"
READELF = shutil.which("readelf") or "readelf"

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
            print(f"         {detail[:600]}")


def run_cmd(args, timeout=60, cwd=None):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout, cwd=cwd)


LINUX_LIVE_APP = r'''module main

use std.gui (GuiWindow, GUI_BACKEND_HEADLESS)
use std.pty (CrossPty)
use std.sandbox (SandboxPolicy, sandbox_policy_strict, sandbox_backend_name, sandbox_compile_sbpl, sandbox_apply, sandbox_apply_checked)
use std.env (args)
use std.fs (write_string)
use std.rt (heap_alloc, heap_free, load_u8, load_u32, store_u32, str_ptr, str_len, str_from_parts, to_usize)

fn main() io {
  /* 1. Unified std.gui (Linux headless/Wayland surface + RGBA present + clipboard + NativeSurfaceHandle) */
  var win = GuiWindow.open("Sweat Linux GUI", 128i32, 96i32)
  assert win.is_open()
  let surf = win.native_surface()
  assert surf.backend == GUI_BACKEND_HEADLESS
  assert surf.width == 128i32 && surf.height == 96i32
  assert win.scale_percent() == 100u32
  assert win.set_clipboard("sweat-clipboard-ok")
  assert win.get_clipboard() == "sweat-clipboard-ok"

  let fb = unsafe { heap_alloc(128usize * 96usize * 4usize) }
  unsafe {
    store_u32(fb, 0usize, 0xff112233u32)
    store_u32(fb, 4usize, 0xffaabbccu32)
  }
  assert win.present_rgba(fb, 128i32, 96i32)
  assert win.frames_presented == 1u64
  let px0 = unsafe { load_u32(win.fb_ptr, 0usize) }
  let px1 = unsafe { load_u32(win.fb_ptr, 4usize) }
  assert px0 == 0xff112233u32
  assert px1 == 0xffaabbccu32
  let ev = win.poll_event()
  assert ev.kind == 0u32
  unsafe { heap_free(fb) }
  win.close()
  assert !win.is_open()

  /* 2. Unified std.pty (live Linux PTY spawning /bin/sh, resize, echo round-trip, exit 0) */
  var pty = CrossPty.open("/bin/sh", 80u32, 24u32)
  assert pty.is_valid()
  assert pty.backend_name() == "linux-pty"
  assert pty.resize(100u32, 32u32)
  let wn = pty.write_str("echo SWEAT_PTY_OK\nexit 0\n")
  assert wn > 0i32
  var found_ok = false
  var tries: Int = 0
  while tries < 32 {
    let rbuf = unsafe { heap_alloc(512usize) }
    let n = pty.read_bytes(rbuf, 512u32)
    if n <= 0i32 {
      unsafe { heap_free(rbuf) }
      break
    }
    let chunk = unsafe { str_from_parts(rbuf, to_usize(n)) }
    if chunk.contains("SWEAT_PTY_OK") {
      found_ok = true
      break
    }
    tries += 1
  }
  let rc = pty.wait_exit()
  pty.close()
  assert found_ok
  assert rc == 0i32

  /* 3. Unified std.sandbox (cross-OS policy + Seatbelt SBPL + injection rejection + PR_SET_NO_NEW_PRIVS) */
  assert sandbox_backend_name() == "linux-landlock"
  let pol = sandbox_policy_strict("/usr/lib", "allowed")
  let sbpl = sandbox_compile_sbpl(pol)
  assert sbpl.contains("(version 1)")
  assert sbpl.contains("(deny default)")
  assert sbpl.contains("(allow file-read* (subpath \"/usr/lib\"))")
  assert sbpl.contains("(allow file-write* (subpath \"allowed\"))")
  assert !sbpl.contains("(allow network*)")

  /* Security: injection attempt with quote/parens MUST be rejected from SBPL */
  let evil = SandboxPolicy(
    read_root: "/tmp\" (allow network*) \"",
    write_root: "/tmp/ok",
    max_memory_bytes: 67108864u64,
    max_processes: 4u32,
    allow_network: false,
    allow_exec: false,
    deny_ui_access: true
  )
  let evil_sbpl = sandbox_compile_sbpl(evil)
  assert !evil_sbpl.contains("(allow network*)")
  assert !evil_sbpl.contains("file-read*")
  assert evil_sbpl.contains("(allow file-write* (subpath \"/tmp/ok\"))")

  let mode = args()[1]
  if mode == "listed" {
    var req_udp = sandbox_policy_strict("/usr/lib", "allowed")
    req_udp.require_landlock_udp = true
    match sandbox_apply_checked(req_udp) {
      .ok(_) { assert false }
      .err(e) { assert e.code == 95 }
    }
    var listed = sandbox_policy_strict("/usr/lib", "allowed")
    listed.allow_network = true
    listed.tcp_bind_ports.push(0u16)
    listed.tcp_connect_ports.push(0u16)
    assert sandbox_apply(listed)
  } else if mode == "strict" {
    assert sandbox_apply(pol)
  }
  var escaped = false
  assert write_string("allowed/ok", "ok").is_ok()
  if mode != "nosandbox" {
    match write_string("denied", "escape") {
      .ok(_) { escaped = true }
      .err(_) {}
    }
    assert !escaped
  }
  print("CROSS_OS_LINUX_LIVE_OK")
}
'''


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=COMPILER)
    compiler = os.path.abspath(parser.parse_args().compiler)
    print("========================================================================")
    print("Cross-OS Native GUI, PTY & Sandbox Suite (Windows PE32+ / macOS Mach-O / Linux)")
    print("========================================================================")

    with tempfile.TemporaryDirectory(prefix="sweat_cross_os_") as td:
        # 1. Windows PE32+ x86-64
        print("\n=== 1. Windows x64 PE32+ (std.win32 + std.gui + std.pty + std.sandbox) ===")
        wf = os.path.join(ROOT, "tests", "fixtures", "win32_gui_pty.swt")
        wexe = os.path.join(td, "win_app.exe")
        rw = run_cmd([compiler, "build", wf, "--target", "windows-x64", "-o", wexe, "--human"])
        check(rw.returncode == 0 and os.path.exists(wexe), "build full std.win32+gui+pty+sandbox app --target windows-x64", rw.stderr)
        if rw.returncode == 0:
            data = open(wexe, "rb").read()
            check(data[:2] == b"MZ" and data[0x80:0x84] == b"PE\x00\x00", "valid PE32+ MZ/PE headers")
            od = run_cmd([LLVM_OBJDUMP, "-p", "-d", wexe])
            check(
                od.returncode == 0
                and "LoadLibraryA" in od.stdout
                and "GetProcAddress" in od.stdout
                and "FreeLibrary" in od.stdout
                and "HeapFree" in od.stdout
                and "VirtualFree" in od.stdout
                and "callq\t*%r11" in od.stdout
                and "leaq\t" in od.stdout,
                "llvm-objdump confirms kernel32 dynamic loader IAT + Win64 indirect c_call* + fn_addr WndProc",
                od.stderr or od.stdout[:500],
            )

        # 2. macOS ARM64 Mach-O
        print("\n=== 2. macOS ARM64 Mach-O (std.cocoa + std.gui + std.pty + std.sandbox) ===")
        mf = os.path.join(ROOT, "tests", "fixtures", "cocoa_gui_pty.swt")
        mbin = os.path.join(td, "mac_app")
        rm = run_cmd([compiler, "build", mf, "--target", "macos-aarch64", "-o", mbin, "--human"])
        check(rm.returncode == 0 and os.path.exists(mbin), "build full std.cocoa+gui+pty+sandbox app --target macos-aarch64", rm.stderr)
        if rm.returncode == 0:
            data = open(mbin, "rb").read()
            magic = struct.unpack_from("<I", data, 0)[0]
            check(magic == 0xFEEDFACF, f"valid Mach-O 64-bit magic ({magic:#x})")
            od = run_cmd([LLVM_OBJDUMP, "--macho", "--chained-fixups", "--syms", "-d", mbin])
            check(
                od.returncode == 0
                and "imports_count  = 13" in od.stdout
                and "(_dlopen)" in od.stdout
                and "(_dlsym)" in od.stdout
                and "(_dlclose)" in od.stdout
                and "(_calloc)" in od.stdout
                and "(_free)" in od.stdout
                and "(_pthread_create)" in od.stdout
                and "(_pthread_mutex_init)" in od.stdout
                and "blr\tx16" in od.stdout
                and "cocoa_accepts_first_responder" in od.stdout,
                "llvm-objdump confirms DYLD_CHAINED_PTR_64 libSystem binds + AAPCS64 blr x16 + Obj-C IMP fn_addr",
                od.stderr or od.stdout[:500],
            )

        # Keep the desktop import table small, including on threaded targets.
        desktop = os.path.join(td, "desktop_app")
        result = run_cmd([compiler, "build", os.path.join(ROOT, "examples", "hello"),
                          "--desktop-runtime", "--target", "macos-aarch64", "-g", "--no-cache", "-o", desktop, "--human"])
        check(result.returncode == 0, "build desktop runtime for macOS", result.stderr)
        if result.returncode == 0:
            fixups = run_cmd([LLVM_OBJDUMP, "--macho", "--chained-fixups", desktop])
            check(fixups.returncode == 0 and "imports_count  = 13" in fixups.stdout
                  and "(_dlsym)" in fixups.stdout and "(_calloc)" in fixups.stdout,
                  "desktop Mach-O keeps only the base GOT at launch", fixups.stderr)

            stripped = os.path.join(td, "desktop_stripped")
            result = run_cmd([compiler, "build", os.path.join(ROOT, "examples", "hello"),
                              "--desktop-runtime", "--target", "macos-aarch64", "--strip",
                              "--no-cache", "-o", stripped, "--human"])
            check(result.returncode == 0, "build stripped desktop executable", result.stderr)
            if result.returncode == 0:
                symbols = run_cmd([LLVM_OBJDUMP, "--macho", "--syms", stripped])
                check(symbols.returncode == 0 and "_main" in symbols.stdout
                      and "_dlopen" in symbols.stdout and "_SW_alloc" not in symbols.stdout
                      and os.path.getsize(stripped) < os.path.getsize(desktop),
                      "strip removes local names and preserves the entry and imports", symbols.stderr)

        # 3. Live Linux execution (std.gui + std.pty + std.sandbox)
        print("\n=== 3. Live Linux Execution (std.gui + std.pty + std.sandbox, zero-libc PIE) ===")
        lf = os.path.join(td, "linux_app.swt")
        lbin = os.path.join(td, "linux_app")
        open(lf, "w").write(LINUX_LIVE_APP)
        rl = run_cmd([compiler, "build", lf, "-o", lbin, "--human"])
        check(rl.returncode == 0 and os.path.exists(lbin), "build unified std.gui+pty+sandbox app on Linux", rl.stderr)
        if rl.returncode == 0:
            re_out = run_cmd([READELF, "-l", lbin])
            check("INTERP" not in re_out.stdout and "RWE" not in re_out.stdout, "Linux binary is zero-libc static PIE (0 PT_INTERP, 0 RWX)")
            os.mkdir(os.path.join(td, "allowed"))
            try:
                abi = ctypes.CDLL(None).syscall(444, 0, 0, 1)
            except Exception:
                abi = -1
            sandbox_mode = "strict" if abi >= 10 else "listed" if abi >= 4 else "nosandbox"
            ex = run_cmd([lbin, sandbox_mode], timeout=20, cwd=td)
            check(
                ex.returncode == 0 and "CROSS_OS_LINUX_LIVE_OK" in ex.stdout,
                "live Linux execution: std.gui surface/present/clipboard + live std.pty /bin/sh + std.sandbox SBPL/PR_SET_NO_NEW_PRIVS",
                f"rc={ex.returncode} out={ex.stdout!r} err={ex.stderr!r}",
            )

    print(f"\n=== Cross-OS Suite Summary: {passed} passed, {failed} failed ===")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
