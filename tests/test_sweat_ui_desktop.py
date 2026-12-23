#!/usr/bin/env python3
"""Desktop Wayland window tests for packages/sweat-ui/src/desktop*.swt.

Pure-helper tests run under the Sweat test runner; the end-to-end run
uses an isolated nested headless sway instance on a private socket in
a temp runtime dir. The user's own desktop session is never touched:
both sway and every child get the temp XDG_RUNTIME_DIR and the sway
socket is discovered (wayland-*) rather than assumed.

Evidence produced: synthetic pointer/keyboard/resize apply path
(--self-test), inline unit tests, and under sway: real presents,
fullscreen configure, output scale change, virtual-keyboard text
(Tab, a, b, BackSpace -> "a"), press-and-hold Left/BackSpace
repeats driven by the compositor's wl_keyboard.repeat_info
(probe summary repeat_keys >= 1, final text still "a"), and a
virtual-pointer click, plus a grim screenshot of the mapped
window when grim is available.
"""

import argparse
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]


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


def sway_run(probe, injector, settings, work):
    # Short path: socket paths must fit sockaddr_un (108 bytes), which
    # the deep build/ temp path would exceed for the IPC socket.
    runtime = Path(tempfile.mkdtemp(prefix="swd-", dir="/tmp"))
    os.chmod(runtime, 0o700)
    config = work / "sway.conf"
    config.write_text("output HEADLESS-1 resolution 1280x800\n")
    env = dict(os.environ)
    env.pop("WAYLAND_DISPLAY", None)
    env.pop("SWAYSOCK", None)
    env["XDG_RUNTIME_DIR"] = str(runtime)
    env["WLR_BACKENDS"] = "headless"
    env["WLR_HEADLESS_OUTPUTS"] = "1"
    log = open(work / "sway.log", "wb")
    sway = subprocess.Popen(
        ["sway", "-c", str(config)], env=env, stdout=log, stderr=log,
    )
    proc = None
    try:
        display = wait_for_socket(runtime, "wayland-*")
        ipc = wait_for_socket(runtime, "sway-ipc.*.sock")
        outputs = swaymsg(ipc, "get_outputs")
        output_name = outputs[0]["name"] if outputs else "HEADLESS-1"

        child_env = dict(env)
        child_env["WAYLAND_DISPLAY"] = display.name
        proc = subprocess.Popen(
            [str(probe), "--run", str(display), "160"],
            env=child_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True,
        )
        window = None
        deadline = time.time() + 15
        while time.time() < deadline and window is None:
            assert proc.poll() is None, "probe exited early"
            for node in flatten(swaymsg(ipc, "get_tree"), []):
                if node.get("app_id") == "sweat_ui_desktop":
                    window = node
                    break
            if window is None:
                time.sleep(0.2)
        assert window is not None, "desktop window never mapped in sway tree"
        print("tree window:", window.get("name"), window.get("rect"),
              "focused:", window.get("focused"))

        scale_reply = swaymsg(ipc, "output %s scale 2" % output_name)
        scale_checked = bool(scale_reply and scale_reply[0].get("success"))
        print("output scale 2 accepted:", scale_checked)

        injected = run([injector, display], timeout=30, expected=0)
        assert "KEY_INJECTOR_OK" in injected, injected
        print("virtual keyboard/pointer injection:", injected.strip())

        grim = shutil.which("grim")
        if grim:
            shot = work / "desktop.png"
            result = subprocess.run(
                [grim, str(shot)], env=child_env, capture_output=True,
                text=True, timeout=30,
            )
            assert result.returncode == 0, result.stdout + result.stderr
            assert shot.stat().st_size > 500, "screenshot looks empty"
            print("screenshot bytes:", shot.stat().st_size)
        else:
            print("SKIP screenshot: grim not installed")

        stdout, _stderr = proc.communicate(timeout=60)
        proc = None
        summary = json.loads(stdout.strip().splitlines()[-1])
        print("probe summary:", json.dumps(summary, sort_keys=True))
        assert summary["completed"] is True, summary
        assert summary["presents"] >= 10, summary
        assert summary["configured"] is True, summary
        assert summary["resizes"] >= 1, summary
        assert summary["ever_fullscreen"] is True, summary
        assert summary["fullscreen"] is True, summary
        if scale_checked:
            assert summary["max_scale"] == 2, summary
        else:
            print("SKIP scale assertions: swaymsg scale was rejected")
        assert summary["keys"] >= 8, summary
        # Real press-and-hold repeats from the Wayland seat (v4
        # repeat_info driving the client-side repeat engine).
        assert summary["repeat_keys"] >= 1, summary
        print("repeat_keys (synthetic holds under sway):", summary["repeat_keys"])
        assert summary["text_edits"] >= 3, summary
        assert summary["text"] == "a", summary
        assert summary["motions"] >= 1, summary
        assert summary["downs"] >= 1 and summary["ups"] >= 1, summary
        # sync_editor ran every iteration (focus gain, secret switch,
        # focus loss/regain) without a protocol error; a failed sync
        # would have made the probe exit nonzero before summarizing.
        assert summary["syncs"] >= 100, summary
        print("ime_events (0 without a running IME):", summary["ime_events"])
        assert summary["open"] is True, summary
        swaymsg(ipc, "output %s scale 1" % output_name)
        proc = subprocess.Popen(
            [settings, "--desktop"], env=child_env, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True,
        )
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise AssertionError(proc.communicate())
            windows = [node for node in flatten(swaymsg(ipc, "get_tree"), [])
                       if node.get("name") == "Workspace settings" and node.get("focused")]
            if windows:
                break
            time.sleep(0.1)
        else:
            raise AssertionError("settings never took keyboard focus")
        assert "KEY_INJECTOR_OK" in run([injector, display, "--settings"], timeout=30)
        if grim:
            shot = work / "settings.png"
            run([grim, shot], env=child_env)
            assert shot.stat().st_size > 1000
        swaymsg(ipc, "[con_id=%d] kill" % windows[0]["id"])
        stdout, stderr = proc.communicate(timeout=15)
        assert proc.returncode == 0, (stdout, stderr)
        assert "SETTINGS_DESKTOP presents=" in stdout and "saves=1 focus=100 pending=0" in stdout, stdout
        assert int(stdout.split("presents=")[1].split()[0]) > 1, stdout
        print(stdout.strip())
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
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
    with tempfile.TemporaryDirectory(prefix="sweat-ui-desktop-", dir=ROOT / "build") as directory:
        work = Path(directory)
        probe = build_probe(
            compiler, work, "tests/fixtures/sweat_ui_desktop_probe.swt",
            "desktop-probe", "ui_desktop_probe",
        )
        injector = build_probe(
            compiler, work, "tests/fixtures/sweat_ui_wayland_key_injector.swt",
            "key-injector", "ui_keyinjector",
        )
        self_test = json.loads(run([probe, "--self-test"], cwd=work))
        assert self_test["completed"] is True, self_test
        assert self_test["focused"] == 77 and self_test["text"] == "x", self_test
        assert self_test["width"] == 800 and self_test["height"] == 600, self_test
        print("probe self-test:", self_test)

        tests = run([compiler, "test", ROOT / "packages/sweat-ui",
                     "--filter", "desktop"], timeout=300)
        assert "15 passed" in tests and "0 failed" in tests, tests
        print("inline desktop tests: 15 passed")

        if not (shutil.which("sway") and shutil.which("swaymsg")):
            print("SKIP nested sway run: sway/swaymsg not installed")
        else:
            settings = work / "settings"
            run([compiler, "build", ROOT / "examples/ui-settings", "--release", "--no-cache", "-o", settings])
            sway_run(probe, injector, settings, work)
    print("SWEAT_UI_DESKTOP_TESTS_OK")


if __name__ == "__main__":
    main()
