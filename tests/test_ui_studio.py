#!/usr/bin/env python3
"""Exercise the public Studio package, audited semantic snapshots and CPU pixels."""
import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import time

from test_sweat_ui_desktop import build_probe, flatten, swaymsg, wait_for_socket

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "examples/ui-studio"
SCENES = ("appearance", "light", "compact", "confirm", "permissions", "shortcuts",
          "about", "palette", "search", "empty")


def run(*args, expected=0, env=None):
    p = subprocess.run(args, cwd=ROOT, stdin=subprocess.DEVNULL, text=True,
                       capture_output=True, timeout=120, env=env)
    assert p.returncode == expected, (args, p.returncode, p.stdout, p.stderr)
    return p.stdout


def snapshots(cmd, work):
    frames = {}
    for name in SCENES:
        path = work / f"{name}.png"
        raw = run(*cmd, "--scene", name, "--png", path, "--tree")
        frame = json.loads(raw)
        nodes = {n["key"]: n for n in frame["nodes"]}
        assert len(nodes) == len(frame["nodes"]) and 0 not in nodes
        assert not frame["duplicate_meta"] and not frame["orphan_meta"]
        assert all(n["parent"] == 0 or n["parent"] in nodes for n in nodes.values())
        if name in ("palette", "search", "empty"):
            assert nodes[frame["modal"]]["role"] == "dialog"
            assert nodes[frame["focused"]]["name"] == "Find a command"
            assert all(n["parent"] == frame["modal"] or n["key"] == frame["modal"]
                       for n in nodes.values())
            if name == "search":
                assert [n["name"] for n in nodes.values() if n["role"] == "button"] == [
                    "Esc", "Use light theme", "Use dark theme", "Appearance"]
            if name == "empty":
                assert any(n["name"] == "No matching commands" for n in nodes.values())
        elif name == "permissions":
            assert nodes[73]["action"] == 73
            assert nodes[83]["name"] == "Granted" and not nodes[83]["action"]
        elif name == "shortcuts":
            assert nodes[200]["name"] == "Toggle compact rows: Control plus D"
        elif name == "confirm":
            assert nodes[60]["name"] == "Confirm reset"
        elif name in ("appearance", "compact"):
            assert nodes[40]["name"] == "Compact rows"
            assert nodes[40]["checked_state"] == (2 if name == "compact" else 1)
        png = path.read_bytes()
        assert png.startswith(b"\x89PNG\r\n\x1a\n") and struct.unpack(">II", png[16:24]) == (868, 592)
        assert len(png) > 1000
        frames[name] = (raw, png)
        path.unlink()
    assert len({png for _, png in frames.values()}) == len(SCENES)
    return frames


def wayland(cc, exe, work):
    injector = build_probe(cc, work, "tests/fixtures/sweat_ui_wayland_ime_injector.swt",
                           "studio-injector", "ui_imeinjector")
    with tempfile.TemporaryDirectory(prefix="studio-") as rt:
        env = dict(os.environ)
        for key in ("DISPLAY", "WAYLAND_DISPLAY", "WAYLAND_SOCKET", "SWAYSOCK",
                    "DBUS_SESSION_BUS_ADDRESS", "AT_SPI_BUS_ADDRESS"):
            env.pop(key, None)
        env.update(HOME=rt, XDG_RUNTIME_DIR=rt, XDG_CONFIG_HOME=rt, WLR_BACKENDS="headless",
                   WLR_HEADLESS_OUTPUTS="1")
        config = work / "sway.conf"
        config.write_text("output HEADLESS-1 resolution 1280x800\n")
        app = None
        with (work / "sway.log").open("wb") as log:
            sway = subprocess.Popen(["sway", "-c", config], env=env, stdout=log, stderr=log)
            try:
                env["WAYLAND_DISPLAY"] = wait_for_socket(Path(rt), "wayland-*").name
                ipc = wait_for_socket(Path(rt), "sway-ipc.*.sock")
                app = subprocess.Popen([exe, "--desktop"], env=env, text=True,
                                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline:
                    assert app.poll() is None, app.communicate()
                    windows = [n for n in flatten(swaymsg(ipc, "get_tree"), [])
                               if n.get("name") == "Sweat Studio" and n.get("focused")]
                    if windows:
                        break
                    time.sleep(.05)
                else:
                    raise AssertionError("Studio never took keyboard focus")
                # The desktop adapter uses evdev codes on a US layout.
                # Ctrl+K, light, Return, Ctrl+D.
                run(injector, Path(rt) / env["WAYLAND_DISPLAY"], "ctrl_k,38,23,34,35,20,return,ctrl_d", env=env)
                swaymsg(ipc, f'[con_id={windows[0]["id"]}] kill')
                out, _ = app.communicate(timeout=15)
                assert app.returncode == 0 and "dark=false compact=true recording=false" in out, out
                print(out.strip())
            finally:
                for proc in (app, sway):
                    if proc and proc.poll() is None:
                        proc.terminate()
                        try:
                            proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.wait()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--wayland", action="store_true", help="require Sway and swaymsg")
    args = parser.parse_args()
    cc = args.compiler.resolve()
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as tmp:
        work = Path(tmp)
        exe = work / "studio"
        run(cc, "test", APP, "--check-leaks", "--no-cache")
        run(cc, "build", APP, "--no-cache", "-o", exe)
        assert "INTERP" not in run("readelf", "-lW", exe)
        run(exe, "--scene", "unknown", expected=2)
        run(exe, "--font", work / "missing", expected=1)
        run(exe, "--desktop", "--tree", expected=2)
        baseline = snapshots([exe], work)
        run(cc, "build", APP, "--no-opt", "--no-cache", "-o", exe)
        assert snapshots([exe], work) == baseline
        run(cc, "build", APP, "--release", "--strip", "--no-cache", "-o", exe)
        assert snapshots([exe], work) == baseline
        print("Studio: 10 distinct scenes, no-opt and release semantic and pixel parity")
        if args.wayland:
            wayland(cc, exe, work)
        qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        if qemu and os.uname().machine == "x86_64":
            run(cc, "build", APP, "--release", "--target", "aarch64-linux", "--no-cache", "-o", exe)
            assert snapshots([qemu, exe], work) == baseline
            print("Studio: 10 ARM64 scenes match under QEMU")


if __name__ == "__main__":
    main()
