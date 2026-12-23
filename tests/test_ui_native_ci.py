#!/usr/bin/env python3
"""Native CI coverage for the desktop-runtime UI examples and smokes.

The Linux CI job cross-builds these binaries with --desktop-runtime
into build/platform-tests (see .github/workflows/ci.yml); the macOS
and Windows jobs then download that artifact and execute the binaries
built for their own platform instead of only compile-checking them:

  macOS  (macos-aarch64): ui-settings (default and --keyboard),
    cocoa_ime_smoke featured + plain (--features cocoa-ime gates the
    native Cocoa IME bridge), and the AX native smoke consumer from
    tests/test_ui_ax_native.py (real NSWindow attach/publish/actions).
  Windows (windows-x64): mixed integer/float callbacks in both modes,
    ui-settings (default and --keyboard), the
    Windows IME smoke consumer from tests/test_ui_windows_ime.py
    (featured --features wime_native binds imm32.dll; plain reports
    unavailable by design; both drive injected bridge events, never
    a live keyboard/IME session), and the UIA native smoke consumer
    from tests/test_ui_uia_windows_smoke.py, featured (live
    WM_GETOBJECT provider tree) and plain (reports unavailable by
    design).

Modes:
  (default)      build every binary into a scratch directory, verify
                 Mach-O/PE headers, and -- on a Darwin or Windows
                 host -- also execute the host binaries natively.
  --out DIR      build into DIR (the CI platform-tests artifact).
  --run-native D execute the already-built binaries in D natively;
                 fails loudly unless the host is Darwin or Windows,
                 so a cross-build host can never claim a native run.

Python standard library only.
"""

import argparse
import importlib.util
import json
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SETTINGS = ROOT / "examples/ui-settings"
COCOA_IME = ROOT / "packages/sweat-ui/tests/cocoa_ime_smoke"
WINDOW = ROOT / "packages/sweat-ui/tests/native_window_smoke"
CALLBACKS = ROOT / "tests/fixtures/win_callbacks.swt"

MACOS_BINS = ("ui-settings-macos", "cocoa-ime-macos-plain",
              "cocoa-ime-macos", "ui-ax-smoke-macos", "native-window-macos")
WINDOWS_BINS = ("callbacks-release.exe", "callbacks-no-opt.exe",
                "ui-settings-windows.exe", "ui-uia-smoke-windows.exe",
                "ui-uia-smoke-windows-plain.exe", "native-window-windows.exe",
                "windows-ime-windows.exe", "windows-ime-windows-plain.exe")

SETTINGS_DEFAULT = "SETTINGS_OK frames=13 alerts=1 focus=104 pending=0"
SETTINGS_KEYBOARD = "SETTINGS_OK frames=16 alerts=1 focus=104 pending=0"


def load_sibling(module):
    path = ROOT / "tests" / f"{module}.py"
    spec = importlib.util.spec_from_file_location(module, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run(command, cwd=None, timeout=600):
    result = subprocess.run([str(c) for c in command], cwd=cwd,
                            capture_output=True, encoding="utf-8", timeout=timeout)
    assert result.returncode == 0, (command, result.stdout, result.stderr)
    return result.stdout


def write_package(scratch, name, source):
    package = scratch / name
    (package / "src").mkdir(parents=True)
    (package / "sweat.json").write_text(json.dumps({
        "name": name.replace("-", "_"), "src": "src",
        "dependencies": {"sweat_ui": {"path": str(ROOT / "packages/sweat-ui")}}
    }))
    (package / "src/main.swt").write_text(source)
    return package


def check_binary(path, target):
    data = path.read_bytes()
    assert len(data) > 8192, (path, len(data))
    if target == "macos-aarch64":
        assert data[:4] == b"\xcf\xfa\xed\xfe", path  # Mach-O 64 LE
    else:
        assert data[:2] == b"MZ" and b"PE\0\0" in data[:4096], path
    print(f"built {path.name} ({len(data)} bytes)")


def check_callback_rejections(compiler, scratch):
    signatures = [
        "(x: Pair) -> I64 { x.a }",
        "(x: I64) -> Pair { Pair(a: x, b: x) }",
        "(" + ", ".join(f"x{i}: I64" for i in range(257)) + ") -> I64 { x0 }",
    ]
    for i, signature in enumerate(signatures):
        src = scratch / f"bad{i}.swt"
        dest = src.with_suffix(".exe")
        src.write_text("module main\nuse std.rt (fn_addr)\n"
                       "struct Pair { a: I64, b: I64 }\n"
                       f"fn bad{signature}\n"
                       "fn main() io { let _ = unsafe { fn_addr(bad) } }\n")
        result = subprocess.run([compiler, "build", src, "--no-cache",
                                 "--desktop-runtime", "--target", "windows-x64",
                                 "-o", dest], capture_output=True, text=True, timeout=120)
        assert result.returncode and not dest.exists(), (src, result)
        assert "E1401" in result.stderr and "Win64 desktop callbacks" in result.stderr, result


def build_all(compiler, out):
    out.mkdir(parents=True, exist_ok=True)
    ax = load_sibling("test_ui_ax_native")
    uia = load_sibling("test_ui_uia_windows_smoke")
    wime = load_sibling("test_ui_windows_ime")
    with tempfile.TemporaryDirectory(prefix="sweat-ui-native-ci-") as tmp:
        scratch = Path(tmp)
        check_callback_rejections(compiler, scratch)
        for mode in ("release", "no-opt"):
            dest = out / f"callbacks-{mode}.exe"
            run([compiler, "build", CALLBACKS, "--no-cache", f"--{mode}",
                 "--desktop-runtime", "--target", "windows-x64", "-o", dest])
            check_binary(dest, "windows-x64")
        ax_pkg = write_package(scratch, "ax-smoke", ax.SMOKE_CONSUMER)
        uia_pkg = write_package(scratch, "uia-smoke", uia.SMOKE)
        wime_pkg = write_package(scratch, "windows-ime-smoke", wime.SMOKE)
        jobs = [
            # (source, output name, extra build flags)
            (SETTINGS, "ui-settings-macos", []),
            (SETTINGS, "ui-settings-windows.exe", []),
            (WINDOW, "native-window-macos", []),
            (WINDOW, "native-window-windows.exe", []),
            (COCOA_IME, "cocoa-ime-macos",
             ["--features", "cocoa-ime"]),
            (COCOA_IME, "cocoa-ime-macos-plain", []),
            (ax_pkg, "ui-ax-smoke-macos", []),
            (uia_pkg, "ui-uia-smoke-windows.exe",
             ["--features", "uia-native"]),
            (uia_pkg, "ui-uia-smoke-windows-plain.exe", []),
            (wime_pkg, "windows-ime-windows.exe",
             ["--features", "wime_native"]),
            (wime_pkg, "windows-ime-windows-plain.exe", []),
        ]
        for source, name, extra in jobs:
            target = ("macos-aarch64" if name in MACOS_BINS
                      else "windows-x64")
            dest = out / name
            run([compiler, "build", source, "--no-cache", "--release",
                 "--desktop-runtime", "--target", target, *extra,
                 "-o", dest])
            check_binary(dest, target)


def last_json(out):
    lines = [line for line in out.strip().splitlines() if line.strip()]
    assert lines, out
    return json.loads(lines[-1])


def sign_macos(path):
    path.chmod(0o755)
    codesign = shutil.which("codesign")
    if codesign:
        run([codesign, "--force", "--sign", "-", path])


def run_settings(directory, exe_name):
    exe = directory / exe_name
    assert exe.is_file(), exe
    if platform.system() == "Darwin":
        sign_macos(exe)
    default = run([exe], timeout=120).strip()
    assert default == SETTINGS_DEFAULT, default
    keyboard = run([exe, "--keyboard"], timeout=120).strip()
    assert keyboard == SETTINGS_KEYBOARD, keyboard
    print(f"{exe_name}: default and --keyboard passed")


def run_native_macos(directory):
    window = directory / "native-window-macos"
    sign_macos(window)
    report = last_json(run([window], timeout=120))
    load_sibling("test_ui_native_window").check_host_report(report)
    assert report["platform_real"] is True, report
    sign_macos(directory / "ui-settings-macos")
    run_settings(directory, "ui-settings-macos")

    for name, available, register in (("cocoa-ime-macos", True, 30),
                                      ("cocoa-ime-macos-plain", False, 8)):
        exe = directory / name
        assert exe.is_file(), exe
        sign_macos(exe)
        report = last_json(run([exe], timeout=120))
        assert report["sweat"] == "1.1.7" and report["ok"] is True, report
        assert report["failures"] == 0, report
        assert report["native_available"] is available, report
        assert report["register"] == register, report
        # Injected mailbox events only (multilingual commits, stale
        # cancel replay); the smoke never sees a live keyboard/IME.
        assert report["source"] == "injected-bridge-events", report
        assert report["stale_cancel_rejected"] is True, report
        assert report["last_seq"] == 21, report
        assert report["text"] == ("ok\u306b\u307b\u3093\u6c49\u5b57"
                                  "\u0645\u0631\u062d\u0628\u0627!"), report
        print(f"{name}: Cocoa IME smoke passed (native_available={available})")

    exe = directory / "ui-ax-smoke-macos"
    assert exe.is_file(), exe
    sign_macos(exe)
    ax = load_sibling("test_ui_ax_native")
    ax.check_smoke_report(run([exe], timeout=120))
    print("ui-ax-smoke-macos: AX native smoke passed")


def run_native_windows(directory):
    for mode in ("release", "no-opt"):
        assert run([directory / f"callbacks-{mode}.exe"]).strip() == "CALLBACKS_OK"
        print(f"Win64 callbacks: {mode} passed")
    window = directory / "native-window-windows.exe"
    report = last_json(run([window], timeout=120))
    load_sibling("test_ui_native_window").check_host_report(report)
    assert report["platform_real"] is True, report
    run_settings(directory, "ui-settings-windows.exe")

    featured = directory / "ui-uia-smoke-windows.exe"
    assert featured.is_file(), featured
    report = last_json(run([featured], timeout=120))
    assert report["mode"] == "ok", report
    assert report["disposed"] == 12, report
    assert report["kids"] == ("Wi-Fi,Name,Volume,Save,General,Saved,"
                              "Ready,Done,ScrollPane,About"), report
    print("ui-uia-smoke-windows.exe: UIA native smoke passed")

    plain = directory / "ui-uia-smoke-windows-plain.exe"
    assert plain.is_file(), plain
    report = last_json(run([plain], timeout=120))
    assert report["mode"] == "unavailable", report
    print("ui-uia-smoke-windows-plain.exe: reports unavailable as designed")

    # Windows IME (IMM32): featured binds imm32.dll and handles the
    # context-free WM_IME messages; plain reports unavailable. Both
    # drive the same injected multilingual/stale sequences (no live
    # keyboard, window, or IME session; see test_ui_windows_ime.SMOKE).
    wime = load_sibling("test_ui_windows_ime")
    for name, featured in (("windows-ime-windows.exe", True),
                           ("windows-ime-windows-plain.exe", False)):
        exe = directory / name
        assert exe.is_file(), exe
        wime.check_smoke_report(run([exe], timeout=120), featured=featured)
        print(f"{name}: Windows IME smoke passed (featured={featured})")


def run_native(directory):
    system = platform.system()
    if system == "Darwin":
        run_native_macos(directory)
    elif system == "Windows":
        run_native_windows(directory)
    else:
        raise AssertionError(
            f"--run-native needs a Darwin or Windows host, not {system}: "
            "cross-built binaries must not be reported as natively run")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=ROOT / "build/sweat-stage2")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--run-native", type=Path)
    args = parser.parse_args()

    if args.run_native is not None:
        run_native(args.run_native.resolve())
        print("UI_NATIVE_CI_OK (native run)")
        return

    compiler = Path(args.compiler).resolve()
    assert compiler.is_file(), compiler
    if args.out is not None:
        build_all(compiler, args.out.resolve())
        print("UI_NATIVE_CI_OK (cross-builds in", args.out, ")")
        return

    with tempfile.TemporaryDirectory(prefix="sweat-ui-native-ci-out-") as tmp:
        out = Path(tmp)
        build_all(compiler, out)
        if platform.system() in ("Darwin", "Windows"):
            run_native(out)
        else:
            print("SKIP native execution: cross-built binaries only "
                  "(run --run-native on macOS/Windows CI jobs)")
    print("UI_NATIVE_CI_OK")


if __name__ == "__main__":
    main()
