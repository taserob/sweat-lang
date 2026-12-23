#!/usr/bin/env python3
"""Live cursor-rectangle and candidate-window placement tests (Wayland).

Extends tests/test_ui_live_ime.py: in an isolated nested headless sway
with real fcitx5 (pinyin, candidate UI enabled), verify with direct
evidence that the candidate rectangle an application sends with
zwp_text_input_v3 set_cursor_rectangle

  1. is delivered to the compositor byte-for-byte, across a simulated
     scroll (editor rect moves) and an output scale change to 2x
     (observed with a wire proxy shunting probe<->sway traffic,
     tests/fixtures/wl_wire_proxy.py), and
  2. reaches the IM and places fcitx's candidate window accordingly:
     fcitx logs the compositor's text_input_rectangle popup geometry
     (width follows the delivered rect at both scales), and grim
     screenshots show the candidate window's top edge tracking
     rect_y + rect_h at scale 1 and at 2x physical coordinates.

Findings encoded here (sway 1.12 / wlroots 0.20): wlroots never sends
cursor_rectangle events to input-method-v2 clients (there is no such
send API in libwlroots); placement instead flows through the
input-popup-surface text_input_rectangle geometry, which sway derives
from the delivered rect. The test asserts the positive evidence chain
(proxy delivery -> popup rectangle -> pixels) and only reports whether
direct cursor_rectangle events also arrive.

The probe fixture (tests/fixtures/sweat_ui_ime_probe.swt) supports a
scripted rect scroll via its optional RECT_Y2 argument and logs RECT /
SCALE phase markers the driver synchronizes on. No fixture-side
recovery toggles are used: the initial enable must enter on its own
(the sway dropped-enable race is exercised by the sibling live test's
ordering and must be handled by the library, not concealed here).

Usage: python3 -B tests/test_ui_live_ime_rect.py [--compiler PATH]
       [--require-live]
Without --require-live, missing prerequisites print SKIP and exit 0
(self-test and inline tests still run). With it, they are hard failures.
"""

import argparse
import json
import os
import re
import select
import shutil
import signal
import stat
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROBE_TITLE = "Sweat IME Probe"
RECT_RE = re.compile(r"TI c2s set_cursor_rectangle x=(-?\d+) y=(-?\d+) w=(-?\d+) h=(-?\d+)")
POPUP_RE = re.compile(r"text_input_rectangle\(0, -40, (\d+), 40\)")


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


def pinyin_available():
    conf = Path("/usr/share/fcitx5/inputmethod/pinyin.conf")
    libdir = Path("/usr/lib/fcitx5")
    return conf.exists() and (libdir / "libpinyin.so").exists()


class HoldInjector:
    def __init__(self, exe, display, env, work):
        self.log = open(work / "injector.log", "wb")
        self.proc = subprocess.Popen(
            [str(exe), str(display), "hold"], env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=self.log,
        )
        self.buf = b""
        self.wait_for(b"IME_INJECTOR_READY", 20, "injector ready")

    def wait_for(self, token, timeout, what):
        fd = self.proc.stdout.fileno()
        deadline = time.time() + timeout
        while time.time() < deadline:
            if token in self.buf:
                self.buf = self.buf.split(token, 1)[1]
                return
            ready, _, _ = select.select([fd], [], [], 0.5)
            if ready:
                chunk = os.read(fd, 4096)
                if not chunk:
                    break
                self.buf += chunk
        raise AssertionError(
            "timed out waiting for %s (%s); injector buffer=%r poll=%s"
            % (what, token, self.buf, self.proc.poll()))

    def send(self, codes):
        assert self.proc.poll() is None, "injector exited early"
        self.proc.stdin.write((codes + "\n").encode())
        self.proc.stdin.flush()
        self.wait_for(b"IME_INJECTOR_OK", 30, "injector ok for %s" % codes)
        time.sleep(0.3)

    def close(self):
        if self.proc.poll() is None:
            try:
                self.proc.stdin.write(b"quit\n")
                self.proc.stdin.flush()
                self.proc.stdin.close()
                self.proc.wait(timeout=10)
            except Exception:
                self.proc.kill()
        self.log.close()


class RectRun:
    def __init__(self, probe, injector_exe, work):
        self.work = work / "run-rect"
        self.work.mkdir(parents=True)
        self.runtime = Path(tempfile.mkdtemp(prefix="sime-"))
        os.chmod(self.runtime, 0o700)
        self.home = self.work / "home"
        (self.home / ".config" / "fcitx5").mkdir(parents=True)
        (self.home / ".config" / "fcitx5" / "profile").write_text(
            "[Groups/0]\nName=Default\nDefault Layout=us\nDefaultIM=pinyin\n\n"
            "[Groups/0/Items/0]\nName=keyboard-us\n\n"
            "[Groups/0/Items/1]\nName=pinyin\n\n[GroupOrder]\n0=Default\n")
        self.env = dict(os.environ)
        for key in ("WAYLAND_DISPLAY", "WAYLAND_SOCKET", "DISPLAY", "SWAYSOCK",
                    "DBUS_SESSION_BUS_ADDRESS", "DBUS_STARTER_ADDRESS", "AT_SPI_BUS_ADDRESS",
                    "GTK_IM_MODULE", "QT_IM_MODULE", "XMODIFIERS",
                    "SDL_IM_MODULE", "GLFW_IM_MODULE"):
            self.env.pop(key, None)
        self.env.update({
            "XDG_RUNTIME_DIR": str(self.runtime),
            "HOME": str(self.home),
            "XDG_CONFIG_HOME": str(self.home / ".config"),
            "XDG_DATA_HOME": str(self.home / ".local" / "share"),
            "XDG_CACHE_HOME": str(self.home / ".cache"),
            "WLR_BACKENDS": "headless",
            "WLR_HEADLESS_OUTPUTS": "1",
            "GTK_IM_MODULE": "wayland",
            "QT_IM_MODULE": "wayland",
            "XMODIFIERS": "@im=fcitx",
        })
        self.probe = probe
        self.injector_exe = injector_exe
        self.sway = None
        self.fcitx = None
        self.proc = None
        self.inj = None
        self.proxy = None
        self.dbus_pid = None
        self.ipc = None
        self.display = None
        self.child_env = None
        self.proxy_sock = self.runtime / "proxy-0"
        self.proxy_log_path = self.work / "proxy.log"
        self.probe_log_path = self.work / "probe.log"
        self.tree_y = None
        self.tree_x = None

    def swaymsg(self, *args, timeout=15):
        if args in (("get_tree",), ("get_outputs",)):
            command = ["swaymsg", "-s", str(self.ipc), "-t", args[0]]
        else:
            command = ["swaymsg", "-s", str(self.ipc), *args]
        return json.loads(run(command, timeout=timeout, env=self.env))

    def read(self, path):
        try:
            return path.read_text(errors="replace")
        except FileNotFoundError:
            return ""

    def log_tail(self, name, lines=30):
        path = self.work / name
        return "\n".join(self.read(path).splitlines()[-lines:])

    def wait_text(self, path, needle, timeout=30, count=1, what="log"):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.read(path).count(needle) >= count:
                return
            if self.proc is not None and path == self.probe_log_path and self.proc.poll() is not None:
                break
            time.sleep(0.2)
        raise AssertionError(
            "%s never contained %dx %r\n--- tail ---\n%s"
            % (what, count, needle, "\n".join(self.read(path).splitlines()[-30:])))

    def proxy_rects(self):
        return [(int(x), int(y), int(w), int(h))
                for (x, y, w, h) in RECT_RE.findall(self.read(self.proxy_log_path))]

    def wait_proxy_rect(self, rect, timeout=30):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if rect in self.proxy_rects():
                return
            time.sleep(0.2)
        raise AssertionError(
            "proxy never saw set_cursor_rectangle %r; saw %r\n--- proxy tail ---\n%s"
            % (rect, self.proxy_rects(), self.log_tail("proxy.log")))

    def remote(self, *args):
        result = subprocess.run(
            ["fcitx5-remote", *args], env=self.child_env,
            capture_output=True, text=True, timeout=10)
        return result.returncode, result.stdout.strip()

    def window_rect(self):
        for node in flatten(self.swaymsg("get_tree"), []):
            if node.get("name") == PROBE_TITLE:
                return node["rect"]
        raise AssertionError("probe window not in sway tree")

    def shot(self, name):
        path = self.work / name
        result = subprocess.run(["grim", str(path)], env=self.child_env,
                                capture_output=True, text=True, timeout=30)
        assert result.returncode == 0 and path.stat().st_size > 500, (
            "grim %s failed: %s %s" % (name, result.stdout, result.stderr))
        print("shot %s bytes=%d" % (name, path.stat().st_size), flush=True)
        return path

    def candidate_band(self, path, y_start=60, min_white=40):
        # The fcitx candidate window is a large near-white block; find
        # its row band (widest white run rows) and x extent. Returns
        # (top, bottom, x0, x1) or None when no candidate is visible.
        from PIL import Image
        im = Image.open(path).convert("RGB")
        px = im.load()
        w, h = im.size
        bands = []
        start = None
        xmin = xmax = None
        for y in range(y_start, h):
            xs = [x for x in range(0, w, 2)
                  if px[x, y][0] > 240 and px[x, y][1] > 240 and px[x, y][2] > 240]
            if len(xs) >= min_white:
                if start is None:
                    start = y
                    xmin, xmax = xs[0], xs[-1]
                else:
                    xmin = min(xmin, xs[0])
                    xmax = max(xmax, xs[-1])
            elif start is not None:
                bands.append((start, y, xmin, xmax))
                start = None
        if start is not None:
            bands.append((start, h, xmin, xmax))
        bands = [b for b in bands if b[1] - b[0] >= 15 and b[3] - b[2] > 150]
        if not bands:
            return None
        return max(bands, key=lambda b: b[1] - b[0])

    def poll_candidate(self, prefix, expected_top, tol, timeout=25, y_start=60, min_white=40):
        # The popup can linger at its old position briefly after a
        # rect/scale change; poll screenshots until the candidate
        # band sits at the expected top.
        deadline = time.time() + timeout
        i = 0
        last = None
        while time.time() < deadline:
            path = self.shot("%s%d.png" % (prefix, i))
            i += 1
            band = self.candidate_band(path, y_start=y_start, min_white=min_white)
            last = (path, band)
            if band is not None and abs(band[0] - expected_top) <= tol:
                return path, band
            time.sleep(0.8)
        raise AssertionError(
            "candidate band never reached top=%s (tol %s); last=%r"
            % (expected_top, tol, last))

    def start(self):
        bus = "unix:path=%s" % (self.runtime / "bus")
        pid_out = run(["dbus-daemon", "--session", "--address=" + bus,
                       "--fork", "--print-pid"], env=self.env, timeout=15)
        self.dbus_pid = int(pid_out.strip().splitlines()[-1])
        self.env["DBUS_SESSION_BUS_ADDRESS"] = bus
        wait_for_socket(self.runtime, "bus")
        deadline = time.time() + 10
        while time.time() < deadline:
            r = subprocess.run(
                ["dbus-send", "--session", "--print-reply",
                 "--dest=org.freedesktop.DBus", "/org/freedesktop/DBus",
                 "org.freedesktop.DBus.ListNames"],
                env=self.env, capture_output=True, text=True, timeout=5)
            if r.returncode == 0:
                break
            time.sleep(0.2)
        else:
            raise AssertionError("private dbus-daemon never answered")

        config = self.work / "sway.conf"
        config.write_text("output HEADLESS-1 resolution 1280x800\n")
        sway_log = open(self.work / "sway.log", "wb")
        self.sway = subprocess.Popen(
            ["sway", "--debug", "-c", str(config)], env=self.env,
            stdout=sway_log, stderr=sway_log)
        self.display = wait_for_socket(self.runtime, "wayland-*")
        self.ipc = wait_for_socket(self.runtime, "sway-ipc.*.sock")
        self.child_env = dict(self.env)
        self.child_env["WAYLAND_DISPLAY"] = self.display.name

        # Candidate UI (classicui) deliberately enabled for this test.
        fcitx_log = open(self.work / "fcitx5.log", "wb")
        self.fcitx = subprocess.Popen(
            ["fcitx5", "--verbose", "*=5", "--disable",
             "notificationitem,kimpanel,quickshell"],
            env=self.child_env, stdout=fcitx_log, stderr=fcitx_log)
        deadline = time.time() + 20
        while time.time() < deadline:
            if self.fcitx.poll() is not None:
                raise AssertionError(
                    "fcitx5 exited during startup (rc=%s)\n--- fcitx5.log tail ---\n%s"
                    % (self.fcitx.returncode, self.log_tail("fcitx5.log")))
            # Passive ownership check: fcitx5-remote before the name is
            # owned can auto-start a second process on the bus.
            owner = run(["dbus-send", "--session", "--print-reply",
                         "--dest=org.freedesktop.DBus", "/org/freedesktop/DBus",
                         "org.freedesktop.DBus.NameHasOwner", "string:org.fcitx.Fcitx5"],
                        env=self.child_env, timeout=5)
            if "boolean true" in owner:
                break
            time.sleep(0.3)
        else:
            raise AssertionError(
                "fcitx5 dbus service never appeared\n--- fcitx5.log tail ---\n%s"
                % self.log_tail("fcitx5.log"))
        deadline = time.time() + 20
        while time.time() < deadline:
            if "INIT IM V2" in self.log_tail("fcitx5.log", lines=400):
                break
            if self.fcitx.poll() is not None:
                raise AssertionError(
                    "fcitx5 exited before registering with sway (rc=%s)\n--- fcitx5.log tail ---\n%s"
                    % (self.fcitx.returncode, self.log_tail("fcitx5.log")))
            time.sleep(0.3)
        else:
            raise AssertionError(
                "fcitx5 waylandim never registered with sway\n--- fcitx5.log tail ---\n%s"
                % self.log_tail("fcitx5.log"))

        proxy_log = open(self.proxy_log_path, "wb")
        self.proxy = subprocess.Popen(
            ["python3", "-B", str(ROOT / "tests" / "fixtures" / "wl_wire_proxy.py"),
             str(self.proxy_sock), str(self.display), str(self.proxy_log_path)],
            env=self.env, stdout=proxy_log, stderr=subprocess.STDOUT)
        self.wait_text(self.proxy_log_path, "PROXY_READY", timeout=15, what="proxy log")

        probe_log = open(self.probe_log_path, "wb")
        self.proc = subprocess.Popen(
            [str(self.probe), "--run", str(self.proxy_sock), "1200", "280"],
            env=self.child_env, stdout=probe_log, stderr=subprocess.STDOUT)
        deadline = time.time() + 20
        while time.time() < deadline:
            assert self.proc.poll() is None, "probe exited early\n%s" % self.read(self.probe_log_path)
            try:
                rect = self.window_rect()
                break
            except AssertionError:
                time.sleep(0.2)
        else:
            raise AssertionError("probe window never mapped")
        self.tree_x, self.tree_y = rect["x"], rect["y"]
        time.sleep(2)
        self.inj = HoldInjector(self.injector_exe, self.display,
                                self.child_env, self.work)
        self.wait_text(self.probe_log_path, "IME_FOCUS", timeout=20, what="probe log")
        self.wait_text(self.proxy_log_path, "get_text_input", timeout=20, what="proxy log")
        self.wait_text(self.probe_log_path, "IME_BATCH batch=1", timeout=25, what="probe log")
        print("session up; window tree rect=%s" % (rect,), flush=True)

    def activate_pinyin(self):
        last = None
        for _attempt in range(4):
            self.inj.send("ctrl_space")
            deadline = time.time() + 8
            while time.time() < deadline:
                rc, name = self.remote("-n")
                last = name
                if rc == 0 and name == "pinyin":
                    return
                time.sleep(0.4)
        raise AssertionError(
            "fcitx5 never activated pinyin (last -n=%r)\n--- fcitx5.log tail ---\n%s"
            % (last, self.log_tail("fcitx5.log")))

    def popup_widths(self):
        return [int(w) for w in POPUP_RE.findall(self.read(self.work / "fcitx5.log"))]

    def wait_popup_width(self, width, timeout=30):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if width in self.popup_widths():
                return
            time.sleep(0.2)
        raise AssertionError(
            "fcitx popup text_input_rectangle width %s never seen; widths=%r\n--- fcitx5.log tail ---\n%s"
            % (width, sorted(set(self.popup_widths())), self.log_tail("fcitx5.log")))

    def finish(self):
        try:
            self.swaymsg('[title="%s"] kill' % PROBE_TITLE, timeout=10)
        except Exception:
            pass
        try:
            self.proc.wait(timeout=25)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
            self.proc.wait(timeout=10)
        summary = None
        for line in self.read(self.probe_log_path).splitlines():
            if line.startswith('{"completed"'):
                summary = json.loads(line)
        assert summary is not None, (
            "probe printed no summary (rc=%s)\n--- probe.log tail ---\n%s"
            % (self.proc.returncode, self.log_tail("probe.log")))
        print("summary: %s" % json.dumps(summary, sort_keys=True, ensure_ascii=False))
        return summary

    def cleanup(self):
        if self.inj is not None:
            self.inj.close()
            self.inj = None
        for proc in (self.proc, self.fcitx, self.proxy):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        pass
        if self.ipc is not None:
            try:
                self.swaymsg("exit", timeout=5)
            except Exception:
                pass
        if self.sway is not None and self.sway.poll() is None:
            self.sway.terminate()
            try:
                self.sway.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.sway.kill()
                try:
                    self.sway.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    pass
        if self.dbus_pid is not None:
            try:
                os.kill(self.dbus_pid, signal.SIGTERM)
            except OSError:
                pass
        for _attempt in range(10):
            shutil.rmtree(self.runtime, ignore_errors=True)
            if not self.runtime.exists():
                break
            time.sleep(0.3)

    def run(self, screenshots):
        try:
            self.start()
            # Baseline before activation: fcitx shows stub elements at
            # the rect once pinyin is toggled on, which would poison
            # baseline diffs; a pre-activation frame is guaranteed clean.
            baseline = self.shot("shot0-baseline.png") if screenshots else None
            if screenshots:
                assert self.candidate_band(baseline) is None, "candidate band in baseline shot"
            self.activate_pinyin()

            # Initial rect delivery (scale 1) + pinyin preedit/candidates.
            self.inj.send("49,23,35,30,24")
            self.wait_text(self.probe_log_path, 'preedit="ni hao"', timeout=30, what="probe log")
            rects = self.proxy_rects()
            assert rects, "proxy saw no set_cursor_rectangle at all"
            x0, y0, w1, h0 = rects[0]
            assert (x0, y0, h0) == (36, 80, 40), rects[0]
            self.wait_proxy_rect((36, 80, w1, 40))
            self.wait_popup_width(w1)
            cand_h1 = None
            if screenshots:
                from PIL import Image, ImageChops
                def diff_bbox(a, b):
                    ia = Image.open(a).convert("RGB")
                    ib = Image.open(b).convert("RGB")
                    assert ia.size == ib.size, (ia.size, ib.size)
                    d = ImageChops.difference(ia, ib).convert("L").point(
                        lambda v: 255 if v > 8 else 0)
                    return d.getbbox()
                time.sleep(1)
                shot_a = self.shot("shot1-nihao.png")
                bb = diff_bbox(baseline, shot_a)
                assert bb is not None, "no candidate window pixels at scale1/rect80"
                cand_h1 = bb[3] - bb[1]
                assert abs(bb[0] - (self.tree_x + x0)) <= 4, ("cand x", bb, x0)
                assert abs(bb[1] - (self.tree_y + y0 + h0)) <= 3, ("cand top", bb, y0, h0)
                assert bb[2] - bb[0] > 100, ("cand width", bb)
                print("scale1 rect80 candidate bbox=%s" % (bb,), flush=True)

            # Scroll: rect moves 80 -> 280 while preedit stays active.
            self.wait_text(self.probe_log_path, "RECT y=280", timeout=40, what="probe log")
            self.wait_proxy_rect((36, 280, w1, 40))
            if screenshots:
                deadline = time.time() + 30
                bb = None
                i = 0
                while time.time() < deadline:
                    shot_b = self.shot("shot2-scrolled%d.png" % i)
                    i += 1
                    bb = diff_bbox(baseline, shot_b)
                    if bb is not None and abs(bb[1] - (self.tree_y + 280 + 40)) <= 3:
                        break
                    time.sleep(0.8)
                assert bb is not None and abs(bb[1] - (self.tree_y + 280 + 40)) <= 3, \
                    ("scrolled cand top", bb)
                assert abs((bb[3] - bb[1]) - cand_h1) <= 4, ("scrolled cand height", bb, cand_h1)
                print("scale1 rect280 candidate bbox=%s" % (bb,), flush=True)

            # Scale 2: logical rect values stay logical; width follows
            # the resized surface (observed on the wire + popup event).
            rect_wide = self.window_rect()
            outname = self.swaymsg("get_outputs")[0]["name"]
            self.swaymsg("output %s scale 2" % outname)
            self.wait_text(self.probe_log_path, "SCALE 2", timeout=30, what="probe log")
            tree2 = self.window_rect()
            self.tree_x, self.tree_y = tree2["x"], tree2["y"]
            # Width at scale 2 is read back from the wire, then cross-checked.
            deadline = time.time() + 30
            w2 = None
            while time.time() < deadline and w2 is None:
                for r in self.proxy_rects():
                    if r[1] == 280 and r[2] != w1:
                        w2 = r[2]
                        break
                time.sleep(0.2)
            assert w2 is not None, "no scaled-width rect delivered; saw %r" % (self.proxy_rects(),)
            assert 0 < w2 < w1, (w1, w2)
            self.wait_popup_width(w2)
            shot_c = None
            if screenshots:
                from PIL import Image as _Im
                _sz = _Im.open(self.shot("shot3-scale2-probe.png")).size
                _scale = _sz[0] / float(self.swaymsg("get_outputs")[0]["rect"]["width"])
                _shot_c, band_c = self.poll_candidate(
                    "shot3-scale2", _scale * (self.tree_y + 280 + 40), tol=6,
                    y_start=int(_scale * (self.tree_y + 280 + 40)) - 8, min_white=60)
                print("scale2 rect280 candidate band=%s scale=%s" % (band_c, _scale), flush=True)
                shot_c = _shot_c

            # Scroll back at scale 2 (rect y 280 -> 80, logical coords).
            self.wait_text(self.probe_log_path, "RECT y=80", timeout=40, what="probe log")
            self.wait_proxy_rect((36, 80, w2, 40))
            self.wait_popup_width(w2)
            if screenshots:
                _shot_d, band_d = self.poll_candidate(
                    "shot4-scale2-back", _scale * (self.tree_y + 80 + 40), tol=6,
                    y_start=int(_scale * (self.tree_y + 80 + 40)) - 8, min_white=60)
                assert abs((band_d[1] - band_d[0]) - _scale * cand_h1) <= 14, \
                    ("scale2 cand height", band_d, cand_h1)
                print("scale2 rect80 candidate band=%s" % (band_d,), flush=True)

            # Back to scale 1: width restored on the wire.
            self.swaymsg("output %s scale 1" % outname)
            self.wait_text(self.probe_log_path, "SCALE 1", timeout=30, what="probe log")
            self.wait_proxy_rect((36, 80, w1, 40))

            # Full delivered-rect sequence sanity.
            rects = self.proxy_rects()
            for expect in ((36, 80, w1, 40), (36, 280, w1, 40),
                           (36, 280, w2, 40), (36, 80, w2, 40)):
                assert expect in rects, ("missing delivered rect", expect, rects)
            assert all(r[0] == 36 and r[3] == 40 for r in rects), rects
            proxy_text = self.read(self.proxy_log_path)
            assert "TI s2c enter" in proxy_text, "compositor never entered text input"
            dones = proxy_text.count("TI s2c done serial=")
            assert dones >= 5, proxy_text[-2000:]
            direct = "zwp_input_method_v2" in self.read(self.work / "fcitx5.log") and \
                "cursor_rectangle" in self.read(self.work / "fcitx5.log")
            print("direct cursor_rectangle events to IM present: %s "
                  "(popup text_input_rectangle is the delivery path used)" % direct,
                  flush=True)

            summary = self.finish()
            assert summary["completed"] is True, summary
            assert summary["text"] == "" and summary["commit_text"] == "", summary
            assert summary["nonempty_preedits"] >= 5, summary
            assert summary["serial_mismatches"] == 0, summary
            assert rect_wide["width"] > w1, (rect_wide, w1)
            print("LIVE_IME_RECT_OK w1=%d w2=%d" % (w1, w2), flush=True)
        finally:
            self.cleanup()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    parser.add_argument("--require-live", action="store_true",
                        help="fail hard when live prerequisites are unavailable")
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()

    (ROOT / "build").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="sweat-ui-live-rect-", dir=ROOT / "build") as directory:
        work = Path(directory)
        probe = build_probe(compiler, work, "tests/fixtures/sweat_ui_ime_probe.swt",
                            "ime-probe", "ui_ime_probe")
        injector = build_probe(compiler, work, "tests/fixtures/sweat_ui_wayland_ime_injector.swt",
                               "ime-injector", "ui_imeinjector")
        self_test = json.loads(run([probe, "--self-test"], cwd=work))
        assert self_test["completed"] is True and self_test["text"] == "\ud55c", self_test
        print("probe self-test:", self_test)
        for filt, want in (("ime", 6), ("compositor", 1)):
            tests = run([compiler, "test", ROOT / "packages" / "sweat-ui",
                         "--filter", filt], timeout=600)
            assert "%d passed" % want in tests and "0 failed" in tests, tests
            print("inline %s tests: %d passed" % (filt, want))

        missing = [t for t in ("sway", "swaymsg", "fcitx5", "fcitx5-remote",
                               "dbus-daemon", "dbus-send", "grim")
                   if not shutil.which(t)]
        try:
            import PIL.Image  # noqa: F401
            have_pil = True
        except ImportError:
            have_pil = False
        if not pinyin_available():
            missing.append("pinyin addon")
        if not have_pil:
            missing.append("PIL")
        screenshots = not missing
        if args.require_live:
            assert not missing, "REQUIRE_LIVE failed: missing %s" % ", ".join(missing)
        if missing:
            print("SKIP live rect run: missing %s" % ", ".join(missing))
            print("SWEAT_UI_LIVE_IME_RECT_TESTS_OK (live skipped)")
            return
        try:
            RectRun(probe, injector, work).run(screenshots=screenshots)
        except Exception:
            # Preserve logs/screenshots for diagnosis (temp work is removed).
            try:
                dst = Path(tempfile.mkdtemp(prefix="sweat-rect-fail-", dir=ROOT / "build")) / "run"
                shutil.copytree(work, dst)
                print("failure artifacts preserved in %s" % dst, flush=True)
            except OSError as error:
                print("could not preserve failure artifacts:", error, flush=True)
            raise
    print("SWEAT_UI_LIVE_IME_RECT_TESTS_OK")


if __name__ == "__main__":
    main()
