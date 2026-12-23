#!/usr/bin/env python3
"""Wayland clipboard tests for sweat_ui.wayland_clipboard + desktop wiring.

Pure protocol tests run under the Sweat test runner (mock compositor
over a socketpair). The end-to-end run uses an isolated nested
headless sway on a private socket in a short temp runtime dir (the
user's session is never touched), a virtual-keyboard injector for
real Ctrl+C / Ctrl+V gestures, and the independent wl-clipboard
tools: wl-paste must read what the probe copied, and wl-copy must
supply what the probe pastes into its text field.
"""

import argparse
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
COPIED_TEXT = "copied-from-probe"
PASTE_TEXT = "pasted-by-wl-copy"


def run(command, cwd=ROOT, timeout=180, expected=0, env=None):
    result = subprocess.run(
        [str(x) for x in command], cwd=cwd, capture_output=True,
        text=True, timeout=timeout, env=env,
    )
    assert result.returncode == expected, (
        "command: %s\nstdout:\n%s\nstderr:\n%s" % (command, result.stdout, result.stderr)
    )
    return result.stdout


def build_probe(compiler, work, fixture, name, package_name):
    package = work / name
    (package / "src").mkdir(parents=True)
    (package / "src/main.swt").write_bytes((ROOT / fixture).read_bytes())
    (package / "sweat.json").write_text(json.dumps({
        "name": package_name, "src": "src",
        "dependencies": {"sweat_ui": {"path": str(ROOT / "packages/sweat-ui")}},
    }))
    exe = work / (name + "-bin")
    run([compiler, "build", package, "--no-cache", "-o", exe])
    return exe


def flatten(node, out):
    out.append(node)
    for child in node.get("nodes", []) + node.get("floating_nodes", []):
        flatten(child, out)
    return out


def swaymsg(ipc, *args, timeout=15):
    if args in (("get_tree",), ("get_outputs",)):
        command = ["swaymsg", "-s", ipc, "-t", args[0]]
    else:
        command = ["swaymsg", "-s", ipc, *args]
    out = run(command, timeout=timeout)
    return json.loads(out)


def wait_for_socket(runtime, pattern, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        for path in sorted(runtime.glob(pattern)):
            try:
                if stat.S_ISSOCK(path.stat().st_mode):
                    return path
            except FileNotFoundError:
                continue
        time.sleep(0.1)
    raise AssertionError("timed out waiting for %s in %s" % (pattern, runtime))


def wl_paste(env, timeout=10):
    """Independent clipboard reader; returns its text or None."""
    try:
        result = subprocess.run(
            ["wl-paste", "--no-newline"], env=env, capture_output=True,
            text=True, timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    return result.stdout


def sway_run(probe, injector, work):
    runtime = Path(tempfile.mkdtemp(prefix="swc-", dir="/tmp"))
    os.chmod(runtime, 0o700)
    config = work / "sway-clip.conf"
    config.write_text("output HEADLESS-1 resolution 1280x800\n")
    env = dict(os.environ)
    env.pop("WAYLAND_DISPLAY", None)
    env.pop("SWAYSOCK", None)
    env["XDG_RUNTIME_DIR"] = str(runtime)
    env["WLR_BACKENDS"] = "headless"
    env["WLR_HEADLESS_OUTPUTS"] = "1"
    log = open(work / "sway-clip.log", "wb")
    sway = subprocess.Popen(
        ["sway", "-c", str(config)], env=env, stdout=log, stderr=log,
    )
    proc = None
    injector_proc = None
    try:
        display = wait_for_socket(runtime, "wayland-*")
        ipc = wait_for_socket(runtime, "sway-ipc.*.sock")

        child_env = dict(env)
        child_env["WAYLAND_DISPLAY"] = display.name
        ready = work / "probe.ready"
        proc = subprocess.Popen(
            [str(probe), "--run", str(display), str(ready)],
            env=child_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True,
        )
        window = None
        deadline = time.time() + 15
        while time.time() < deadline and window is None:
            assert proc.poll() is None, "clipboard probe exited early"
            for node in flatten(swaymsg(ipc, "get_tree"), []):
                if node.get("app_id") == "sweat_ui_desktop" and node.get("focused"):
                    window = node
                    break
            if window is None:
                time.sleep(0.2)
        assert window is not None, "clipboard probe window never mapped+focused"
        print("tree window:", window.get("name"), window.get("rect"))

        # One injector session holds its virtual keyboard across
        # both taps (destroying it would clear the seat keyboard
        # focus, which a fresh device does not restore for this
        # surface). The injector pauses after creating the device
        # so wl_keyboard enter lands before the copy tap, writes
        # copy-done, and waits for paste-go before tapping paste.
        injector_proc = subprocess.Popen(
            [str(injector), str(display), "both", str(work)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        copy_done = work / "copy-done"
        deadline = time.time() + 20
        while time.time() < deadline and not copy_done.exists():
            assert proc.poll() is None, "clipboard probe exited before copy"
            assert injector_proc.poll() is None, "clipboard injector exited early"
            time.sleep(0.1)
        assert copy_done.exists(), "injector never tapped Ctrl+C"
        deadline = time.time() + 15
        while time.time() < deadline and not ready.exists():
            assert proc.poll() is None, "clipboard probe exited before ready"
            time.sleep(0.1)
        assert ready.exists(), "probe never observed keyboard focus"

        # The independent reader must obtain the probe's selection
        # while the probe keeps servicing source sends.
        observed = None
        deadline = time.time() + 15
        while time.time() < deadline and observed != COPIED_TEXT:
            observed = wl_paste(child_env)
            if observed != COPIED_TEXT:
                time.sleep(0.25)
        assert observed == COPIED_TEXT, "wl-paste observed: %r" % (observed,)
        print("wl-paste read probe selection:", observed)

        # Seed the selection with the independent writer, then ask
        # the probe to paste it with a real Ctrl+V gesture.
        # wl-copy forks a daemon that inherits stdout; DEVNULL keeps
        # the pipe from holding subprocess.run open until timeout.
        copy_proc = subprocess.Popen(
            ["wl-copy", PASTE_TEXT], env=child_env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        assert copy_proc.wait(timeout=15) == 0
        (work / "paste-go").write_text("go\n")
        inj_out, _inj_err = injector_proc.communicate(timeout=30)
        assert "CLIP_INJECTOR_OK" in inj_out, inj_out

        stdout, _stderr = proc.communicate(timeout=60)
        proc = None
        summary = json.loads(stdout.strip().splitlines()[-1])
        print("clipboard probe summary:", json.dumps(summary, sort_keys=True))
        assert summary["completed"] is True, summary
        assert summary["pre_focus"] == "needs_focus", summary
        assert summary["available"] is True, summary
        assert summary["ever_focused"] is True, summary
        assert summary["serial_nonzero"] is True, summary
        assert summary["copy_status"] == "copied", summary
        assert summary["paste_status"] == "started", summary
        assert summary["paste_result"] == "text", summary
        assert summary["pasted"] == PASTE_TEXT, summary
        assert summary["field"] == PASTE_TEXT, summary
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        try:
            if injector_proc is not None and injector_proc.poll() is None:
                injector_proc.terminate()
        except Exception:
            pass
        try:
            swaymsg(ipc, "exit", timeout=5)
        except Exception:
            pass
        if sway.poll() is None:
            sway.terminate()
            try:
                sway.wait(timeout=5)
            except subprocess.TimeoutExpired:
                sway.kill()
        log.close()
        shutil.rmtree(runtime, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=str(ROOT / "build/sweat-stage2"))
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    (ROOT / "build").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="sweat-ui-clipboard-", dir=ROOT / "build") as directory:
        work = Path(directory)
        probe = build_probe(
            compiler, work, "tests/fixtures/sweat_ui_clipboard_probe.swt",
            "clipboard-probe", "ui_clipboard_probe",
        )
        injector = build_probe(
            compiler, work, "tests/fixtures/sweat_ui_clipboard_injector.swt",
            "clipboard-injector", "ui_clipboard_injector",
        )
        self_test = json.loads(run([probe, "--self-test"], cwd=work))
        assert self_test["completed"] is True, self_test
        print("probe self-test:", self_test)

        tests = run([compiler, "test", ROOT / "packages/sweat-ui",
                     "--filter", "clipboard"], timeout=300)
        # 7 new clipboard tests + 1 pre-existing text-field test whose
        # name contains "clipboard".
        assert "8 passed" in tests and "0 failed" in tests, tests
        print("inline clipboard tests: 8 passed")

        if not (shutil.which("sway") and shutil.which("swaymsg")):
            print("SKIP nested sway run: sway/swaymsg not installed")
        elif not (shutil.which("wl-copy") and shutil.which("wl-paste")):
            print("SKIP nested sway run: wl-copy/wl-paste not installed")
        else:
            sway_run(probe, injector, work)
    print("SWEAT_UI_CLIPBOARD_TESTS_OK")


if __name__ == "__main__":
    main()
