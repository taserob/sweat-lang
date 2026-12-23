#!/usr/bin/env python3
"""Live multilingual IME end-to-end tests for packages/sweat-ui (Wayland).

Runs the real stack in a fully isolated session: a private dbus-daemon,
a nested headless sway on a private socket in a temp runtime dir, a
private HOME with an fcitx5 profile, real fcitx5 input methods
(hangul / pinyin / mozc when installed), and the Sweat desktop probe
(tests/fixtures/sweat_ui_ime_probe.swt) driven by a held-open virtual
keyboard (tests/fixtures/sweat_ui_wayland_ime_injector.swt). The user's
own compositor, IME and config are never touched: every child gets the
temp XDG_RUNTIME_DIR/HOME/XDG_* and the private bus address.

Evidence required per IM (real preedit/commit traffic, unicode results):
  - hangul: g,k preedit, window blur cancels the composition, refocus
    re-enters text input and re-activates the IM, d,k,s + Space commits
    the exact syllable; no raw jamo letters leak as key text.
  - pinyin: ni,h preedit, Escape cancels (no commit), nihao + Space
    commits the exact hanzi; no ASCII leaks.
  - mozc: nihon preedit, Space converts, Return commits the exact
    kanji; no ASCII leaks.
Serial mismatches must stay zero and no composition may remain active.

Usage: python3 -B tests/test_ui_live_ime.py [--compiler PATH]
       [--require-live] [--ims hangul,pinyin,mozc]

Without --require-live, missing sway/fcitx5/dbus/foot or a missing IM
addon prints SKIP and exits 0 (the self-test and inline tests still
run). With --require-live, missing prerequisites or fewer than two IMs
run is a hard failure. Failures of IMs that do run always fail.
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
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROBE_TITLE = "Sweat IME Probe"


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


def im_available(name):
    conf = Path("/usr/share/fcitx5/inputmethod") / (name + ".conf")
    if not conf.exists():
        return False
    libdir = Path("/usr/lib/fcitx5")
    candidates = [libdir / ("lib%s.so" % name), libdir / ("fcitx5-%s.so" % name)]
    return any(p.exists() for p in candidates)


class HoldInjector:
    """One virtual-keyboard connection held for a whole IM run.

    Holding the device matters: in headless sway the seat has no
    keyboard device between one-shot injector connections, so
    wl_keyboard enter/leave and text-input activation are not
    delivered reliably across focus changes.
    """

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


class ImRun:
    def __init__(self, compiler, probe, injector_exe, work, im):
        self.im = im
        self.work = work / ("run-" + im)
        self.work.mkdir(parents=True)
        self.runtime = Path(tempfile.mkdtemp(prefix="sime-", dir=self.short_base()))
        os.chmod(self.runtime, 0o700)
        self.home = self.work / "home"
        (self.home / ".config" / "fcitx5").mkdir(parents=True)
        (self.home / ".config" / "fcitx5" / "profile").write_text(
            "[Groups/0]\nName=Default\nDefault Layout=us\nDefaultIM=%s\n\n"
            "[Groups/0/Items/0]\nName=keyboard-us\n\n"
            "[Groups/0/Items/1]\nName=%s\n\n[GroupOrder]\n0=Default\n" % (im, im))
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
        self.foot = None
        self.dbus_pid = None
        self.ipc = None
        self.display = None
        self.child_env = None
        self.probe_log_path = self.work / "probe.log"

    @staticmethod
    def short_base():
        return "/tmp/opencode" if Path("/tmp/opencode").is_dir() else "/tmp"

    def swaymsg(self, *args, timeout=15):
        if args in (("get_tree",), ("get_outputs",), ("get_seats",)):
            command = ["swaymsg", "-s", str(self.ipc), "-t", args[0]]
        else:
            command = ["swaymsg", "-s", str(self.ipc), *args]
        return json.loads(run(command, timeout=timeout, env=self.env))

    def probe_text(self):
        try:
            return self.probe_log_path.read_text(errors="replace")
        except FileNotFoundError:
            return ""

    def wait_probe(self, needle, timeout=25, count=1):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.probe_text().count(needle) >= count:
                return
            if self.proc is not None and self.proc.poll() is not None:
                break
            time.sleep(0.2)
        raise AssertionError(
            "probe log never contained %dx %r (im=%s)\n--- probe.log tail ---\n%s"
            % (count, needle, self.im, "\n".join(self.probe_text().splitlines()[-30:])))

    def remote(self, *args):
        result = subprocess.run(
            ["fcitx5-remote", *args], env=self.child_env,
            capture_output=True, text=True, timeout=10)
        return result.returncode, result.stdout.strip()

    def activate_im(self):
        # The toggle only lands once fcitx has an activated wayland IC;
        # retry across windows if the first Ctrl+Space raced activation
        # (a missed toggle leaves keyboard-us passthrough, never im).
        last = None
        for _attempt in range(4):
            self.inj.send("ctrl_space")
            deadline = time.time() + 8
            while time.time() < deadline:
                rc, name = self.remote("-n")
                last = name
                if rc == 0 and name == self.im:
                    return
                time.sleep(0.4)
        raise AssertionError(
            "fcitx5 never activated %s after Ctrl+Space retries (last -n=%r)\n--- fcitx5.log tail ---\n%s"
            % (self.im, last, self.log_tail("fcitx5.log")))

    def wait_remote_im(self, timeout=20):
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            rc, name = self.remote("-n")
            last = name
            if rc == 0 and name == self.im:
                return
            time.sleep(0.4)
        raise AssertionError(
            "fcitx5 never activated %s (last -n=%r)\n--- fcitx5.log tail ---\n%s"
            % (self.im, last, self.log_tail("fcitx5.log")))

    def log_tail(self, name, lines=30):
        path = self.work / name
        try:
            return "\n".join(path.read_text(errors="replace").splitlines()[-lines:])
        except FileNotFoundError:
            return "(no %s)" % name

    def start(self):
        bus = "unix:path=%s" % (self.runtime / "bus")
        pid_out = run(["dbus-daemon", "--session", "--address=" + bus,
                       "--fork", "--print-pid"], env=self.env, timeout=15)
        self.dbus_pid = int(pid_out.strip().splitlines()[-1])
        self.env["DBUS_SESSION_BUS_ADDRESS"] = bus
        wait_for_socket(self.runtime, "bus")
        # The socket file appears before the daemon accepts connections;
        # fcitx5 fails its dbus addon outright if it connects too early.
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
            ["sway", "-c", str(config)], env=self.env,
            stdout=sway_log, stderr=sway_log)
        self.display = wait_for_socket(self.runtime, "wayland-*")
        self.ipc = wait_for_socket(self.runtime, "sway-ipc.*.sock")
        self.child_env = dict(self.env)
        self.child_env["WAYLAND_DISPLAY"] = self.display.name

        fcitx_log = open(self.work / "fcitx5.log", "wb")
        self.fcitx = subprocess.Popen(
            ["fcitx5", "--verbose", "*=5", "--disable",
             "classicui,notificationitem,kimpanel,quickshell"],
            env=self.child_env, stdout=fcitx_log, stderr=fcitx_log)
        deadline = time.time() + 20
        while time.time() < deadline:
            if self.fcitx.poll() is not None:
                raise AssertionError(
                    "fcitx5 exited during startup (rc=%s)\n--- fcitx5.log tail ---\n%s"
                    % (self.fcitx.returncode, self.log_tail("fcitx5.log")))
            # Calling fcitx5-remote before the name is owned can cause
            # D-Bus to auto-start a second process outside the compositor.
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

        # Wait until fcitx's waylandim has registered its input-method
        # object with sway; enabling text input before that races sway's
        # IM activation and can leave the client unentered.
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

        probe_log = open(self.probe_log_path, "wb")
        # Generous iteration cap; the run ends by killing the window.
        self.proc = subprocess.Popen(
            [str(self.probe), "--run", str(self.display), "1200"],
            env=self.child_env, stdout=probe_log, stderr=subprocess.STDOUT)
        window = None
        deadline = time.time() + 20
        while time.time() < deadline and window is None:
            assert self.proc.poll() is None, (
                "probe exited early\n%s" % self.probe_text())
            for node in flatten(self.swaymsg("get_tree"), []):
                if node.get("name") == PROBE_TITLE:
                    window = node
                    break
            if window is None:
                time.sleep(0.2)
        assert window is not None, "probe window never mapped"
        time.sleep(1.5)
        self.inj = HoldInjector(self.injector_exe, self.display,
                                self.child_env, self.work)
        # First wl_keyboard enter lets sync_editor send its focus gain.
        self.wait_probe("IME_FOCUS", timeout=20)
        # The first done batch is only released by the client after the
        # compositor entered the text input, i.e. after sway activated
        # the IM for this surface. A Ctrl+Space toggle sent before that
        # is simply lost, so gate activation on it (fcitx5-remote state
        # reporting varies per engine and is not a reliable signal).
        self.wait_probe("IME_BATCH batch=1", timeout=25)
        print("[%s] session up: sway=%s fcitx5=%s" % (
            self.im, self.display.name, self.im), flush=True)

    def finish(self):
        summary = None
        try:
            self.swaymsg('[title="%s"] kill' % PROBE_TITLE, timeout=10)
        except Exception:
            pass
        try:
            self.proc.wait(timeout=25)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
            self.proc.wait(timeout=10)
        for line in self.probe_text().splitlines():
            if line.startswith('{"completed"'):
                summary = json.loads(line)
        assert summary is not None, (
            "probe printed no summary (rc=%s)\n--- probe.log tail ---\n%s"
            % (self.proc.returncode, "\n".join(self.probe_text().splitlines()[-30:])))
        print("[%s] summary: %s" % (self.im, json.dumps(summary, sort_keys=True, ensure_ascii=False)))
        return summary

    def cleanup(self):
        if self.inj is not None:
            self.inj.close()
            self.inj = None
        for proc in (self.foot, self.proc, self.fcitx):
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

    # -- per-IM phase scripts -------------------------------------------

    def run_hangul(self):
        self.activate_im()
        # g + k compose ㅎ -> 하 (no commit yet).
        self.inj.send("34,37")
        self.wait_probe('preedit="하"')
        # Window blur must cancel the composition without committing.
        foot_log = open(self.work / "foot.log", "wb")
        self.foot = subprocess.Popen(
            ["foot", "--title", "IME FOCUS DUMMY", "sleep", "90"],
            env=self.child_env, stdout=foot_log, stderr=foot_log)
        self.wait_probe("IME_BLUR")
        time.sleep(1.0)
        # Refocus: text input re-enters and the IM re-activates on its own.
        self.swaymsg('[title="%s"] focus' % PROBE_TITLE)
        self.wait_probe("IME_FOCUS", count=2)
        self.wait_remote_im()
        # d + k + s + Space commits exactly one syllable.
        self.inj.send("32,37,31,57")
        self.wait_probe('text="안"')
        summary = self.finish()
        assert summary["completed"] is True, summary
        assert summary["text"] == "\uc548", summary
        assert summary["commit_text"] == "\uc548", summary
        assert summary["nonempty_commits"] == 1, summary
        assert summary["nonempty_preedits"] >= 5, summary
        assert summary["blur_cancels"] >= 1, summary
        assert summary["blurs"] >= 1 and summary["focuses"] >= 2, summary
        assert summary["serial_mismatches"] == 0, summary
        assert summary["active"] is False, summary
        leaked = summary["leaked_text"]
        assert all(c not in leaked for c in "gksd"), (
            "raw jamo key letters leaked as text: %r" % leaked)
        assert summary["text"] == summary["commit_text"], summary

    def run_pinyin(self):
        self.activate_im()
        # n i h -> preedit "ni h", then Escape cancels (no commit).
        self.inj.send("49,23,35")
        self.wait_probe('preedit="ni h"')
        self.inj.send("esc")
        time.sleep(1.5)
        # Fresh nihao + Space commits exactly once.
        self.inj.send("49,23,35,30,24")
        self.wait_probe('preedit="ni hao"')
        self.inj.send("57")
        self.wait_probe('text="你好"')
        summary = self.finish()
        assert summary["completed"] is True, summary
        assert summary["text"] == "\u4f60\u597d", summary
        assert summary["commit_text"] == "\u4f60\u597d", summary
        assert summary["nonempty_commits"] == 1, summary
        assert summary["nonempty_preedits"] >= 6, summary
        assert summary["serial_mismatches"] == 0, summary
        assert summary["active"] is False, summary
        assert summary["leaked_text"] == "", summary
        assert "ni h" not in summary["commit_text"], summary

    def run_mozc(self):
        self.activate_im()
        # nihon -> kana preedit, Space converts to kanji, Return commits.
        self.inj.send("49,23,35,24,49")
        self.wait_probe('preedit="' + chr(0x306B) + chr(0x307B))
        self.inj.send("57")
        self.wait_probe("\u65e5\u672c", timeout=25)
        self.inj.send("return")
        self.wait_probe('text="日本"')
        summary = self.finish()
        assert summary["completed"] is True, summary
        assert summary["text"] == "\u65e5\u672c", summary
        assert summary["commit_text"] == "\u65e5\u672c", summary
        assert summary["nonempty_commits"] == 1, summary
        assert summary["nonempty_preedits"] >= 3, summary
        assert summary["serial_mismatches"] == 0, summary
        assert summary["active"] is False, summary
        assert summary["leaked_text"] == "", summary

    def run(self):
        try:
            self.start()
            getattr(self, "run_" + self.im)()
            print("[%s] LIVE_IME_%s_OK" % (self.im, self.im.upper()), flush=True)
        finally:
            self.cleanup()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    parser.add_argument("--require-live", action="store_true",
                        help="fail hard when live prerequisites or <2 IMs are unavailable")
    parser.add_argument("--ims", default="hangul,pinyin,mozc",
                        help="comma-separated IMs to run (default: hangul,pinyin,mozc)")
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    selected = list(dict.fromkeys(s.strip() for s in args.ims.split(",") if s.strip()))
    unknown = [s for s in selected if s not in ("hangul", "pinyin", "mozc")]
    assert not unknown, "unknown IMs: %s" % unknown

    (ROOT / "build").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="sweat-ui-live-ime-", dir=ROOT / "build") as directory:
        work = Path(directory)
        probe = build_probe(compiler, work, "tests/fixtures/sweat_ui_ime_probe.swt",
                            "ime-probe", "ui_ime_probe")
        injector = build_probe(compiler, work, "tests/fixtures/sweat_ui_wayland_ime_injector.swt",
                               "ime-injector", "ui_imeinjector")
        self_test = json.loads(run([probe, "--self-test"], cwd=work))
        assert self_test["completed"] is True, self_test
        assert self_test["text"] == "\ud55c", self_test
        print("probe self-test:", self_test)

        missing_tools = [t for t in ("sway", "swaymsg", "fcitx5", "fcitx5-remote",
                                     "dbus-daemon", "dbus-send") if not shutil.which(t)]
        available = {im: im_available(im) for im in selected}
        if "hangul" in available and not shutil.which("foot"):
            available["hangul"] = False
        to_run = [] if missing_tools else [im for im in selected if available.get(im)]
        problems = []
        if missing_tools:
            problems.append("missing tools: %s" % ", ".join(missing_tools))
        for im in selected:
            if not available.get(im):
                problems.append("IM unavailable: %s" % im)
        if args.require_live:
            assert not problems, "REQUIRE_LIVE failed: %s" % "; ".join(problems)
            assert len(to_run) >= 2, (
                "REQUIRE_LIVE needs >=2 IMs, only %d available: %s" % (len(to_run), to_run))
        if not to_run:
            print("SKIP live IME runs: %s" % "; ".join(problems or ["no IMs selected"]))
            print("SWEAT_UI_LIVE_IME_TESTS_OK (live skipped)")
            return
        if problems:
            print("live IME partial: %s" % "; ".join(problems))
        for im in to_run:
            ImRun(compiler, probe, injector, work, im).run()
    print("SWEAT_UI_LIVE_IME_TESTS_OK ims=%s" % ",".join(to_run))


if __name__ == "__main__":
    main()
