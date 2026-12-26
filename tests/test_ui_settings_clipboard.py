#!/usr/bin/env python3
"""Settings desktop example with real Wayland clipboard gestures.

Builds `examples/ui-settings` and runs it as
`settings --desktop --atspi` inside an isolated nested headless Sway
instance on a private session bus (the user's session is never
touched). A virtual-keyboard injector (script mode of
tests/fixtures/sweat_ui_clipboard_injector.swt) drives real evdev
Ctrl+A/C/X/V, Tab and Enter gestures; the independent wl-copy /
wl-paste tools verify the selection in both directions, and an
independent AT-SPI client observes the filter/editor values:

  * type "osaka" in the filter, Ctrl+A + Ctrl+C -> wl-paste reads it;
  * wl-copy "profile", Ctrl+V -> filter shows "profile" (rows
    103/104 visible);
  * late-paste cancellation: pause the clipboard provider for Ctrl+V
    and resume it after Tab moves focus to Sort -> filter unchanged;
  * dialog: open Profile region (104), Ctrl+C copies "Osaka",
    wl-copy "kyoto" + Ctrl+V replaces the editor selection,
    Ctrl+A + Ctrl+X cuts to wl-paste, Ctrl+V pastes it back,
    Escape cancels (row still "Osaka"), reopen, Ctrl+V, Enter
    saves ("kyoto", "Changes saved" notice).

Live assertions are skipped (printed) only when sway, swaymsg,
dbus-run-session, wl-copy/wl-paste or the a11y bus are unavailable.
"""

import argparse
import importlib.util
import json
import os
import shutil
import signal
import stat
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "examples/ui-settings"

_spec = importlib.util.spec_from_file_location(
    "test_ui_atspi_helpers", ROOT / "tests" / "test_ui_atspi.py")
_helpers = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_helpers)
write_package = _helpers.write_package
run = _helpers.run
assert_zero_libc_pie = _helpers.assert_zero_libc_pie

CLIENT_SRC = r'''
module atspi_clip_client.main

use std.env (args)
use std.io (println)
use std.rt (exit, to_i32, to_u32)
use std.time (sleep_ms)
use sweat_ui.atspi_client (AtspiClient, AtspiRef)
use sweat_ui.atspi_types (key_from_object_path, STATE_FOCUSED)

fn collect(inout cli: AtspiClient, bus: String, path: String, inout paths: List[String]) io -> Unit {
  paths.push(path)
  match cli.get_children(bus, path) {
    .ok(kids) {
      var i = 0usize
      while i < kids.len() {
        collect(inout cli, bus, kids[i].path, inout paths)
        i += 1usize
      }
    }
    .err(_) {}
  }
}

fn path_for_key(inout cli: AtspiClient, bus: String, root: String, key: U32) io -> String {
  var paths: List[String] = List.empty()
  collect(inout cli, bus, root, inout paths)
  var i = 0usize
  while i < paths.len() {
    if key_from_object_path(paths[i]) == key { return paths[i] }
    i += 1usize
  }
  ""
}

fn find_app(inout cli: AtspiClient) io -> Option[AtspiRef] {
  var tries = 0i32
  while tries < 250i32 {
    match cli.find_application("Workspace settings") {
      .ok(app) {
        match app {
          .some(r) { return Option.some(r) }
          .none {}
        }
      }
      .err(_) {}
    }
    sleep_ms(20u64)
    tries += 1i32
  }
  Option.none
}

fn poll_value(inout cli: AtspiClient, bus: String, root: String, key: U32, want: String, kind: String) io -> Bool {
  var last = "<none>"
  var tries = 0i32
  while tries < 500i32 {
    let path = path_for_key(inout cli, bus, root, key)
    if path.len() > 0usize {
      var got = ""
      var ok = false
      if kind == "text" {
        match cli.get_text(bus, path, 0i32, -1i32) {
          .ok(t) { got = t; ok = true }
          .err(_) {}
        }
      } else if kind == "focused" {
        match cli.get_state(bus, path) {
          .ok(states) {
            got = if AtspiClient.state_has(states, STATE_FOCUSED) { "1" } else { "0" }
            ok = true
          }
          .err(_) {}
        }
      } else if kind == "desc" {
        match cli.get_description(bus, path) {
          .ok(t) { got = t; ok = true }
          .err(_) {}
        }
      } else {
        match cli.get_name(bus, path) {
          .ok(t) { got = t; ok = true }
          .err(_) {}
        }
      }
      if ok {
        last = got
        if got == want { return true }
      }
    }
    sleep_ms(20u64)
    tries += 1i32
  }
  println("POLL_FAIL kind={kind} key={key} want={want} last={last}")
  false
}

fn poll_has(inout cli: AtspiClient, bus: String, root: String, key: U32, want: Bool) io -> Bool {
  var tries = 0i32
  while tries < 500i32 {
    let path = path_for_key(inout cli, bus, root, key)
    if (path.len() > 0usize) == want { return true }
    sleep_ms(20u64)
    tries += 1i32
  }
  println("HAS_FAIL key={key} want={want}")
  false
}

fn main() io {
  let av = args()
  if av.len() < 2usize {
    println("CLIENT_USAGE mode")
    exit(64i32)
  }
  let mode = av[1usize]
  match AtspiClient.connect_via_session("") {
    .ok(cli0) {
      var cli = cli0
      if mode == "wait-ready" {
        match find_app(inout cli) {
          .some(r) {
            println("APP_FOUND bus={r.bus}")
            (inout cli).close()
            return
          }
          .none {
            println("APP_NOT_FOUND")
            exit(4i32)
          }
        }
      }
      let app = find_app(inout cli) else {
        println("APP_NOT_FOUND")
        exit(4i32)
      }
      let bus = app.bus
      let root = app.path
      if mode == "text" || mode == "desc" || mode == "name" || mode == "focused" {
        let key = to_u32(av[2usize].parse_int() else 0)
        if poll_value(inout cli, bus, root, key, av[3usize], mode) {
          println("VALUE_OK {mode} {key}")
        } else {
          exit(4i32)
        }
      } else if mode == "has" {
        let key = to_u32(av[2usize].parse_int() else 0)
        let want = av[3usize] == "1"
        if poll_has(inout cli, bus, root, key, want) {
          println("HAS_OK {key}")
        } else {
          exit(4i32)
        }
      } else if mode == "invoke" {
        let key = to_u32(av[2usize].parse_int() else 0)
        let path = path_for_key(inout cli, bus, root, key)
        if path.is_empty() {
          println("INVOKE_NO_PATH {key}")
          exit(4i32)
        }
        match cli.do_action(bus, path, 0i32) {
          .ok(ok) {
            println("INVOKE {key} {ok}")
            if !ok { exit(4i32) }
          }
          .err(e) {
            println("INVOKE_ERR {key} {e.message}")
            exit(4i32)
          }
        }
      } else {
        println("CLIENT_UNKNOWN_MODE {mode}")
        exit(64i32)
      }
      (inout cli).close()
    }
    .err(e) {
      println("CLIENT_CONNECT_FAIL {e.message}")
      exit(3i32)
    }
  }
  let _ = to_i32(0u32)
}
'''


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
    result = run(command, ROOT, timeout=timeout, expected=0)
    return json.loads(result.stdout)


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


def wl_copy(env, text):
    proc = subprocess.Popen(
        ["wl-copy", text], env=env,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    assert proc.wait(timeout=15) == 0, "wl-copy failed"


def wl_paste(env, timeout=10):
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


def expect_wl_paste(env, want, timeout=20):
    deadline = time.time() + timeout
    observed = None
    while time.time() < deadline:
        observed = wl_paste(env)
        if observed == want:
            print("wl-paste observed:", observed)
            return
        time.sleep(0.25)
    raise AssertionError("wl-paste observed: %r (want %r)" % (observed, want))


class Script:
    """Drive the injector's step-N/done-N file protocol."""

    def __init__(self, directory, proc):
        self.dir = directory
        self.dir.mkdir(parents=True, exist_ok=True)
        self.proc = proc
        self.n = 0

    def step(self, token, timeout=40):
        (self.dir / ("step-%d" % self.n)).write_text(token + "\n")
        done = self.dir / ("done-%d" % self.n)
        deadline = time.time() + timeout
        while time.time() < deadline and not done.exists():
            if self.proc.poll() is not None:
                out, err = self.proc.communicate()
                raise AssertionError(
                    "clipboard injector exited early at step %d (%s):\n%s\n%s"
                    % (self.n, token, out, err))
            time.sleep(0.05)
        assert done.exists(), "injector never finished step %d (%s)" % (self.n, token)
        print("injector step %d: %s" % (self.n, token))
        self.n += 1


def client(cli_bin, client_env, *args, timeout=60):
    result = run([str(cli_bin), *args], ROOT, timeout=timeout, env=client_env)
    out = result.stdout + result.stderr
    assert result.returncode == 0, "client %s failed:\n%s" % (args, out)
    return out


def late_paste(env, script, cli_bin, client_env):
    # Separate Wayland messages can be dispatched in separate turns. Hold
    # the actual source until an independent client observes the new focus.
    subprocess.run(["wl-copy", "--clear"], env=env, check=True, timeout=10)
    proc = subprocess.Popen(
        ["wl-copy", "--foreground", "must-not-land"],
        env=env, stdout=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            types = subprocess.run(["wl-paste", "--list-types"], env=env,
                                   capture_output=True, text=True, timeout=5)
            if types.returncode == 0 and "text/plain" in types.stdout.splitlines():
                break
            assert proc.poll() is None, "wl-copy exited before offering text"
            time.sleep(0.05)
        else:
            raise AssertionError("wl-copy never offered text")
        proc.send_signal(signal.SIGSTOP)
        _, status = os.waitpid(proc.pid, os.WUNTRACED)
        assert os.WIFSTOPPED(status), "wl-copy exited before Ctrl+V"
        start = time.monotonic()
        script.step("ctrl-v-tab")
        print(client(cli_bin, client_env, "focused", "2", "1"))
        proc.send_signal(signal.SIGCONT)
        # Keep the selection alive. Losing it would independently cancel
        # the read, even if the application ignored the change of focus.
        expect_wl_paste(env, "must-not-land", timeout=5)
        assert time.monotonic() - start < 5, "clipboard transfer timed out"
        time.sleep(1.5)
        print(client(cli_bin, client_env, "text", "1", "profile"))
        assert proc.poll() is None, "clipboard owner exited during the test"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def check_settings_clipboard(compiler, scratch):
    settings_bin = scratch / "settings-bin"
    run([str(compiler), "build", str(APP), "--no-cache", "--release",
         "-o", str(settings_bin)], ROOT, expected=0)
    cli_pkg = write_package(scratch, "atspi-clip-client", CLIENT_SRC)
    cli_bin = scratch / "atspi-clip-client-bin"
    run([str(compiler), "build", str(cli_pkg), "--no-cache",
         "-o", str(cli_bin)], ROOT, expected=0)
    inj_pkg = scratch / "clip-injector"
    (inj_pkg / "src").mkdir(parents=True)
    (inj_pkg / "src/main.swt").write_bytes(
        (ROOT / "tests/fixtures/sweat_ui_clipboard_injector.swt").read_bytes())
    (inj_pkg / "sweat.json").write_text(json.dumps({
        "name": "ui_clipboard_injector", "src": "src",
        "dependencies": {"sweat_ui": {"path": str(ROOT / "packages/sweat-ui")}},
    }))
    inj_bin = scratch / "clip-injector-bin"
    run([str(compiler), "build", str(inj_pkg), "--no-cache",
         "-o", str(inj_bin)], ROOT, expected=0)
    for exe in (settings_bin, cli_bin):
        ok_pie, pie_err = assert_zero_libc_pie(str(exe))
        assert ok_pie, pie_err
    print("settings, AT-SPI client and injector built (zero-libc PIE)")

    if not (shutil.which("sway") and shutil.which("swaymsg")
            and shutil.which("dbus-run-session")):
        print("SKIP live settings clipboard: sway/swaymsg/dbus-run-session unavailable")
        return
    if not (shutil.which("wl-copy") and shutil.which("wl-paste")):
        print("SKIP live settings clipboard: wl-copy/wl-paste unavailable")
        return
    launcher = Path("/usr/lib/at-spi-bus-launcher")
    service = Path("/usr/share/dbus-1/services/org.a11y.Bus.service")
    if not launcher.exists() and not service.exists():
        print("SKIP live settings clipboard: at-spi-bus-launcher not installed")
        return

    runtime = Path(tempfile.mkdtemp(prefix="sclip-", dir="/tmp"))
    os.chmod(runtime, 0o700)
    config = scratch / "sway.conf"
    config.write_text("output HEADLESS-1 resolution 1280x800\n")
    sway_env = dict(os.environ)
    sway_env.pop("WAYLAND_DISPLAY", None)
    sway_env.pop("SWAYSOCK", None)
    sway_env.pop("DBUS_SESSION_BUS_ADDRESS", None)
    sway_env["XDG_RUNTIME_DIR"] = str(runtime)
    sway_env["WLR_BACKENDS"] = "headless"
    sway_env["WLR_HEADLESS_OUTPUTS"] = "1"
    ipc = None
    sway_log = open(scratch / "sway.log", "wb")
    sway = subprocess.Popen(["sway", "-c", str(config)], env=sway_env,
                            stdout=sway_log, stderr=sway_log)
    settings_proc = None
    injector_proc = None
    sess_file = scratch / "session.addr"
    settings_log_path = scratch / "settings.log"
    try:
        display = wait_for_socket(runtime, "wayland-*")
        ipc = wait_for_socket(runtime, "sway-ipc.*.sock")
        swaymsg(ipc, "get_outputs")

        child_env = dict(sway_env)
        child_env["WAYLAND_DISPLAY"] = display.name
        client_env = dict(child_env)

        with open(settings_log_path, "wb") as log:
            settings_proc = subprocess.Popen(
                ["dbus-run-session", "--", "sh", "-c",
                 'printf %s "$DBUS_SESSION_BUS_ADDRESS" > "$1"; exec "$2" --desktop --atspi',
                 "sh", str(sess_file), str(settings_bin)],
                stdout=log, stderr=subprocess.STDOUT, env=child_env,
                start_new_session=True)

            deadline = time.time() + 20
            window = None
            while time.time() < deadline and window is None:
                assert settings_proc.poll() is None, (
                    "settings exited early:\n"
                    + settings_log_path.read_text(errors="replace"))
                for node in flatten(swaymsg(ipc, "get_tree"), []):
                    if node.get("name") == "Workspace settings" and node.get("focused"):
                        window = node
                        break
                if window is None:
                    time.sleep(0.1)
            assert window is not None, "settings window never mapped+focused"
            print("settings window mapped+focused in nested sway")

            deadline = time.time() + 20
            while not sess_file.exists() and time.time() < deadline:
                time.sleep(0.1)
            assert sess_file.exists(), "session bus address was not captured"
            client_env["DBUS_SESSION_BUS_ADDRESS"] = sess_file.read_text().strip()
            print(client(cli_bin, client_env, "wait-ready"))

            injector_proc = subprocess.Popen(
                [str(inj_bin), str(display), "script", str(scratch / "steps")],
                env=child_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True)
            script = Script(scratch / "steps", injector_proc)
            time.sleep(1.0)

            # Filter copy: type, select all, copy out to wl-paste.
            script.step("type-osaka")
            print(client(cli_bin, client_env, "text", "1", "osaka"))
            script.step("ctrl-a")
            script.step("ctrl-c")
            expect_wl_paste(child_env, "osaka")

            # Filter paste: wl-copy supplies, Ctrl+V replaces.
            wl_copy(child_env, "profile")
            script.step("ctrl-v")
            print(client(cli_bin, client_env, "text", "1", "profile"))
            print(client(cli_bin, client_env, "has", "104", "1"))

            late_paste(child_env, script, cli_bin, client_env)

            # Dialog: Sort (focus after the cancelled paste's Tab)
            # -> Profile name (103) -> Profile region (104), Enter.
            script.step("tab")        # Profile name (103)
            script.step("tab")        # Profile region (104)
            script.step("enter")
            print(client(cli_bin, client_env, "text", "3", "Osaka"))

            # Editor copy goes to wl-paste; paste replaces selection.
            script.step("ctrl-c")
            expect_wl_paste(child_env, "Osaka")
            wl_copy(child_env, "kyoto")
            script.step("ctrl-v")
            print(client(cli_bin, client_env, "text", "3", "kyoto"))

            # Cut: select all + Ctrl+X empties and copies out;
            # Ctrl+V pastes it back.
            script.step("ctrl-a")
            script.step("ctrl-x")
            print(client(cli_bin, client_env, "text", "3", ""))
            expect_wl_paste(child_env, "kyoto")
            script.step("ctrl-v")
            print(client(cli_bin, client_env, "text", "3", "kyoto"))

            # Escape cancels; the row value is untouched.
            script.step("escape")
            print(client(cli_bin, client_env, "has", "3", "0"))
            print(client(cli_bin, client_env, "desc", "104", "Osaka"))

            # Reopen (focus restored to 104), paste, Enter saves.
            script.step("enter")
            print(client(cli_bin, client_env, "text", "3", "Osaka"))
            script.step("ctrl-v")
            print(client(cli_bin, client_env, "text", "3", "kyoto"))
            script.step("enter")
            print(client(cli_bin, client_env, "desc", "104", "kyoto"))
            print(client(cli_bin, client_env, "name", "7", "Changes saved"))
            print(client(cli_bin, client_env, "has", "3", "0"))

            script.step("exit")
            inj_out, _ = injector_proc.communicate(timeout=30)
            injector_proc = None
            assert "CLIP_INJECTOR_OK" in inj_out, inj_out

            swaymsg(ipc, "[con_id=%d] kill" % window["id"])
            settings_proc.communicate(timeout=20)
        settings_log = settings_log_path.read_text(errors="replace")
        assert settings_proc.returncode == 0, (settings_proc.returncode, settings_log)
        assert "SETTINGS_DESKTOP" in settings_log, settings_log
        assert "saves=1" in settings_log and "pending=0" in settings_log, settings_log
        assert "focus=104" in settings_log, settings_log
        summary = [ln for ln in settings_log.splitlines() if "SETTINGS_DESKTOP" in ln]
        print("settings summary:", summary[-1] if summary else settings_log.strip())
    finally:
        if injector_proc is not None and injector_proc.poll() is None:
            injector_proc.terminate()
        if settings_proc is not None and settings_proc.poll() is None:
            try:
                os.killpg(os.getpgid(settings_proc.pid), signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
            try:
                settings_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(settings_proc.pid), signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
                settings_proc.wait(timeout=5)
        elif settings_proc is not None:
            settings_proc.wait()
        if ipc is not None:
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
        sway_log.close()
        shutil.rmtree(runtime, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=ROOT / "build/sweat-stage2")
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.is_file(), compiler
    (ROOT / "build").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="sweat-ui-settings-clip-", dir=ROOT / "build") as tmp:
        check_settings_clipboard(compiler, Path(tmp))
    print("UI_SETTINGS_CLIPBOARD_TESTS_OK")


if __name__ == "__main__":
    main()
