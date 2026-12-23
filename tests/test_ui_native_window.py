#!/usr/bin/env python3
"""SWT-099 borrowed native window handle tests (sweat_ui.native_window).

Covers packages/sweat-ui/src/native_window.swt and its host smoke
fixture (packages/sweat-ui/tests/native_window_smoke):

1. HOST RUN: the smoke fixture is built and run on this host. It
   exercises the pure tag/rejection/revocation logic everywhere
   (null/headless/closed/wrong-kind rejections, Wayland wire-id
   identity with a provably null raw pointer), fabricated-owner
   borrows on Windows/macOS, and a DesktopWindow.open_env() attempt
   on Linux (cleanly unavailable with no compositor — the headless
   CI shape — or a real borrow+close sequence under a compositor).
2. INLINE UNIT TEST: the module's pure-logic test block via
   `sweat test packages/sweat-ui --filter "borrowed handle"`.
3. PACKAGE CHECK: `sweat check packages/sweat-ui`.
4. CROSS-BUILDS (compile-only off the matching host, verified by
   Mach-O/PE/ELF headers, never reported as run): macos-aarch64,
   windows-x64, aarch64-linux. On a Darwin/Windows host the host run
   in step 1 already executes the corresponding live paths; the
   cross-builds still run so header evidence is host-independent.

Also guards the honesty invariant statically: native_window.swt must
use the existing owner accessors (native_hwnd/native_nswindow/
native_nsview) and must never convert a Wayland wire id into a
pointer (no ptr_from_int anywhere in the module).

Python standard library only.
"""

import argparse
import json
from pathlib import Path
import platform
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SMOKE = ROOT / "packages/sweat-ui/tests/native_window_smoke"
MODULE = ROOT / "packages/sweat-ui/src/native_window.swt"

NW_OK = 0
NW_ERR_CLOSED = 2


def run(command, cwd=ROOT, timeout=600):
    result = subprocess.run(
        [str(x) for x in command], cwd=cwd, capture_output=True,
        text=True, timeout=timeout,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout


def check_static_invariants():
    src = MODULE.read_text()
    for accessor in ("native_hwnd()", "native_nswindow()", "native_nsview()"):
        assert accessor in src, f"native_window.swt must use {accessor}"
    assert "from_desktop_window" in src and "borrow_wayland" in src, src[:400]
    assert "NW_ERR_HEADLESS" in src and "NW_ERR_WRONG_PLATFORM" in src
    # Wayland wire ids are U32 identity; converting one to a pointer
    # (ptr_from_int on an id) would be pretending a wl_surface* exists.
    assert "ptr_from_int" not in src, "wire ids must never become pointers"
    assert "is_open()" in src and "configured" in src
    print("static invariants passed (owner accessors used, no wire-id pointers)")


def check_host_report(report):
    assert report["sweat"] == "1.1.7", report
    assert report["ok"] is True and report["failures"] == 0, report
    host = platform.system()
    if host == "Darwin":
        assert report["host_kind"] == 2, report
        print(f"macOS host smoke passed (platform_real={report['platform_real']})")
    elif host == "Windows":
        assert report["host_kind"] == 1, report
        print(f"Windows host smoke passed (platform_real={report['platform_real']})")
    else:
        assert report["host_kind"] == 0, report
        if report["platform_real"]:
            # A compositor was present: borrow then close happened.
            assert report["platform_err"] == 1, report  # desktop opened
            assert report["platform_err2"] == NW_ERR_CLOSED, report
            print("Linux host smoke passed (live DesktopWindow borrow+close)")
        else:
            # Headless CI shape: open_env failed cleanly, no window claimed.
            assert report["platform_err"] == 0, report  # desktop unavailable
            print("Linux host smoke passed (desktop unavailable, as expected headless)")


def check_macho(path):
    data = path.read_bytes()
    magic = data[:4]
    assert magic in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"), magic
    assert len(data) > 8192, len(data)


def check_pe(path):
    data = path.read_bytes()
    assert data[:2] == b"MZ", path
    assert b"PE\0\0" in data[:4096], path
    assert len(data) > 8192, len(data)


def check_aarch64_elf(path):
    data = path.read_bytes()
    assert data[:4] == b"\x7fELF", path
    machine = struct.unpack_from("<H", data, 18)[0]
    assert machine == 183, machine  # EM_AARCH64
    assert len(data) > 8192, len(data)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=str(ROOT / "build/sweat-stage2"))
    parser.add_argument("--skip-cross", action="store_true")
    parser.add_argument("--skip-check", action="store_true")
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.is_file(), compiler

    check_static_invariants()

    with tempfile.TemporaryDirectory(prefix="sweat-ui-native-window-") as tmp:
        scratch = Path(tmp)

        if not args.skip_check:
            run([compiler, "check", ROOT / "packages/sweat-ui"])
            print("package check passed (packages/sweat-ui)")

        inline = run([compiler, "test", ROOT / "packages/sweat-ui",
                      "--filter", "borrowed handle"])
        assert "[PASS] borrowed handle" in inline, inline
        print("inline unit test passed (borrowed handle tags/rejections/revocation)")

        host_exe = scratch / "native-window-smoke"
        run([compiler, "build", SMOKE, "--no-cache", "-o", host_exe])
        out = run([host_exe], cwd=scratch)
        report = json.loads(out.strip().splitlines()[-1])
        check_host_report(report)
        print(f"host smoke passed: {report}")

        if not args.skip_cross:
            mac_bin = scratch / "native-window-smoke-macos-aarch64"
            run([compiler, "build", SMOKE, "--no-cache",
                 "--target", "macos-aarch64", "-o", mac_bin])
            check_macho(mac_bin)
            print("macos-aarch64 smoke cross-build passed (Mach-O verified, compile-only)")

            win_bin = scratch / "native-window-smoke-windows-x64.exe"
            run([compiler, "build", SMOKE, "--no-cache",
                 "--target", "windows-x64", "-o", win_bin])
            check_pe(win_bin)
            print("windows-x64 smoke cross-build passed (PE verified, compile-only)")

            a64_bin = scratch / "native-window-smoke-aarch64-linux"
            run([compiler, "build", SMOKE, "--no-cache",
                 "--target", "aarch64-linux", "-o", a64_bin])
            check_aarch64_elf(a64_bin)
            print("aarch64-linux smoke cross-build passed (ELF verified, compile-only)")

            host = platform.system()
            if host != "Darwin":
                print("SKIP macOS live smoke: not running on Darwin "
                      "(macOS paths are compile-only here; run on a Mac for live evidence)")
            if host != "Windows":
                print("SKIP Windows live smoke: not running on Windows "
                      "(Windows paths are compile-only here; run on Windows for live evidence)")

    print("UI_NATIVE_WINDOW_TESTS_OK")


if __name__ == "__main__":
    main()
