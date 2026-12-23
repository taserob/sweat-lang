#!/usr/bin/env python3
"""Settings desktop example over real AT-SPI2 (SWT-084 integration).

Builds the real `examples/ui-settings` app and runs it as
`settings --desktop --atspi` inside an isolated nested headless Sway
instance, on a private session bus (`dbus-run-session`) whose
accessibility bus socket lives under a private XDG_RUNTIME_DIR.
The user's desktop session is never touched: sway, the session bus,
the a11y bus launcher and every client all get the temp runtime dir.

The app side is the specified interface: the settings session calls
`AtspiProvider.connect_access("Workspace settings", ...)`, polls
validated `AccessRequest`s in its desktop loop, applies them through
its reducer and republishes with `update_access`. This test's client
is an independent Sweat process (sweat_ui.atspi_client over std.dbus,
reusing the package-build helpers from tests/test_ui_atspi.py) that
never shares memory with the app:

  * key 8 switch "Compact rows" (initially unchecked): DoAction ->
    StateChanged event -> CHECKED state after republish;
  * key 1 "Search settings" textbox: SetTextContents "profile" ->
    filter shows Profile name (103) + Profile region (104) only;
  * key 2 sort: DoAction reverses visible order (104 before 103);
  * key 104 opens the modal editor (key 3, initial text "Osaka",
    focused); key 8 is rejected while the modal editor is open;
  * edit region via SetTextContents "Kyoto", Cancel (key 5) restores
    Osaka + focus to 104, reopen, edit again, Save (key 4) ->
    "Changes saved" announcement (key 7 notice), editor gone, focus
    restored to 104, row description reads "Kyoto";
  * after the settings process group is terminated, a fresh client
    reports the app stale.

Live assertions are skipped (printed) only when sway, swaymsg,
dbus-run-session or the a11y bus launcher are unavailable.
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
module atspi_settings_client.main

use std.env (args)
use std.io (println)
use std.rt (exit, to_i32)
use std.time (sleep_ms)
use sweat_ui.atspi_client (AtspiClient, AtspiRef)
use sweat_ui.atspi_types (key_from_object_path)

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

fn has_key(inout cli: AtspiClient, bus: String, root: String, key: U32) io -> Bool {
  path_for_key(inout cli, bus, root, key).len() > 0usize
}

fn wait_for_key(inout cli: AtspiClient, bus: String, root: String, key: U32) io -> String {
  for _ in 0usize..250usize {
    let path = path_for_key(inout cli, bus, root, key)
    if !path.is_empty() { return path }
    sleep_ms(20u64)
  }
  panic("missing accessible object")
}

fn order_pos(inout cli: AtspiClient, bus: String, root: String, key: U32) io -> I32 {
  var paths: List[String] = List.empty()
  collect(inout cli, bus, root, inout paths)
  var i = 0usize
  while i < paths.len() {
    if key_from_object_path(paths[i]) == key { return to_i32(i) }
    i += 1usize
  }
  -1i32
}

fn poll_text(inout cli: AtspiClient, bus: String, path: String, want: String) io -> String {
  var seen = ""
  var tries = 0i32
  while tries < 250i32 {
    match cli.get_text(bus, path, 0i32, -1i32) {
      .ok(t) {
        seen = t
        if t == want { break }
      }
      .err(_) {}
    }
    sleep_ms(20u64)
    tries += 1i32
  }
  seen
}

fn poll_state(inout cli: AtspiClient, bus: String, path: String, code: U32) io -> Bool {
  var tries = 0i32
  while tries < 250i32 {
    match cli.get_state(bus, path) {
      .ok(states) {
        if AtspiClient.state_has(states, code) { return true }
      }
      .err(_) {}
    }
    sleep_ms(20u64)
    tries += 1i32
  }
  false
}

fn poll_name(inout cli: AtspiClient, bus: String, path: String, want: String) io -> String {
  var seen = ""
  var tries = 0i32
  while tries < 250i32 {
    match cli.get_name(bus, path) {
      .ok(nm) {
        seen = nm
        if nm == want { break }
      }
      .err(_) {}
    }
    sleep_ms(20u64)
    tries += 1i32
  }
  seen
}

fn poll_desc(inout cli: AtspiClient, bus: String, path: String, want: String) io -> String {
  var seen = ""
  var tries = 0i32
  while tries < 250i32 {
    match cli.get_description(bus, path) {
      .ok(ds) {
        seen = ds
        if ds == want { break }
      }
      .err(_) {}
    }
    sleep_ms(20u64)
    tries += 1i32
  }
  seen
}

fn do_action_or_false(inout cli: AtspiClient, bus: String, path: String) io -> Bool {
  match cli.do_action(bus, path, 0i32) {
    .ok(ok) { ok }
    .err(_) { false }
  }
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
        var tries = 0i32
        while tries < 100i32 {
          match cli.find_application("Workspace settings") {
            .ok(app) {
              match app {
                .some(r) {
                  println("APP_FOUND bus={r.bus}")
                  (inout cli).close()
                  return
                }
                .none {}
              }
            }
            .err(_) {}
          }
          sleep_ms(200u64)
          tries += 1i32
        }
        println("APP_NOT_FOUND")
        exit(4i32)
      }
      if mode == "stale" {
        match cli.find_application("Workspace settings") {
          .ok(app) {
            match app {
              .some(r) {
                println("STALE_FAIL app_alive={r.bus}")
                exit(5i32)
              }
              .none { println("STALE_OK reason=app_gone") }
            }
          }
          .err(e) { println("STALE_OK reason=find_failed {e.message}") }
        }
        (inout cli).close()
        return
      }
      match (inout cli).add_event_matches() {
        .ok(_) {}
        .err(e) {
          println("CLIENT_MATCH_FAIL {e.message}")
          exit(6i32)
        }
      }
      match cli.find_application("Workspace settings") {
        .ok(app) {
          match app {
            .some(r) {
              println("APP bus={r.bus} path={r.path}")
              run_checks(inout cli, r)
            }
            .none {
              println("CLIENT_NO_APP")
              exit(4i32)
            }
          }
        }
        .err(e) {
          println("CLIENT_FIND_FAIL {e.message}")
          exit(4i32)
        }
      }
      (inout cli).close()
      println("CLIENT_DONE")
    }
    .err(e) {
      if mode == "stale" {
        println("STALE_OK reason=connect_failed {e.message}")
        return
      }
      println("CLIENT_CONNECT_FAIL {e.message}")
      exit(3i32)
    }
  }
}

fn run_checks(inout cli: AtspiClient, app: AtspiRef) io -> Unit {
  let bus = app.bus
  let root = app.path
  let root_name = cli.get_name(bus, root) else { println("FAIL_ROOTNAME"); exit(10i32) }
  println("ROOT_NAME {root_name}")
  let sw = path_for_key(inout cli, bus, root, 8u32)
  println("SWITCH_PATH {sw}")
  let sw_name = cli.get_name(bus, sw) else { println("FAIL_SWNAME"); exit(10i32) }
  println("SWITCH_NAME {sw_name}")
  let sw_role = cli.get_role(bus, sw) else { println("FAIL_SWROLE"); exit(10i32) }
  println("SWITCH_ROLE {sw_role}")
  let st0 = cli.get_state(bus, sw) else { println("FAIL_SWSTATE"); exit(10i32) }
  println("SWITCH_CHECKED0 {AtspiClient.state_has(st0, 4u32)}")
  let sw_do = do_action_or_false(inout cli, bus, sw)
  println("SWITCH_DO {sw_do}")
  let saw_state = cli.wait_event("StateChanged", 5000u64) else { false }
  println("SAW_STATE {saw_state}")
  let checked1 = poll_state(inout cli, bus, sw, 4u32)
  println("SWITCH_CHECKED1 {checked1}")

  let search = path_for_key(inout cli, bus, root, 1u32)
  println("SEARCH_PATH {search}")
  let search_name = cli.get_name(bus, search) else { println("FAIL_SEARCHNAME"); exit(10i32) }
  println("SEARCH_NAME {search_name}")
  let search_set = cli.set_text_contents(bus, search, "profile") else { println("FAIL_SEARCHSET"); exit(10i32) }
  println("SEARCH_SET {search_set}")
  let search_text = poll_text(inout cli, bus, search, "profile")
  println("SEARCH_TEXT {search_text}")
  println("FILTER_HAS_103 {has_key(inout cli, bus, root, 103u32)}")
  println("FILTER_HAS_104 {has_key(inout cli, bus, root, 104u32)}")
  println("FILTER_HAS_100 {has_key(inout cli, bus, root, 100u32)}")
  println("FILTER_HAS_105 {has_key(inout cli, bus, root, 105u32)}")

  let sort_path = path_for_key(inout cli, bus, root, 2u32)
  let sort_do = do_action_or_false(inout cli, bus, sort_path)
  println("SORT_DO {sort_do}")
  var reversed = false
  var tries_s = 0i32
  while tries_s < 250i32 {
    let p104 = order_pos(inout cli, bus, root, 104u32)
    let p103 = order_pos(inout cli, bus, root, 103u32)
    if p104 >= 0i32 && p103 >= 0i32 && p104 < p103 {
      reversed = true
      break
    }
    sleep_ms(20u64)
    tries_s += 1i32
  }
  println("SORTED_REVERSED {reversed}")

  let region = path_for_key(inout cli, bus, root, 104u32)
  let region_do = do_action_or_false(inout cli, bus, region)
  println("REGION_DO {region_do}")
  let editor = wait_for_key(inout cli, bus, root, 3u32)
  let old_save = wait_for_key(inout cli, bus, root, 4u32)
  println("EDITOR_PATH {editor}")
  let editor_text0 = poll_text(inout cli, bus, editor, "Osaka")
  println("EDITOR_TEXT0 {editor_text0}")
  let editor_focused = poll_state(inout cli, bus, editor, 12u32)
  println("EDITOR_FOCUSED {editor_focused}")
  let modal_sw_do = do_action_or_false(inout cli, bus, sw)
  println("MODAL_SWITCH_DO {modal_sw_do}")

  let edit_set = cli.set_text_contents(bus, editor, "Kyoto") else { println("FAIL_EDITSET"); exit(10i32) }
  println("EDIT_SET {edit_set}")
  let edit_text1 = poll_text(inout cli, bus, editor, "Kyoto")
  println("EDIT_TEXT1 {edit_text1}")
  let cancel_path = path_for_key(inout cli, bus, root, 5u32)
  let cancel_do = do_action_or_false(inout cli, bus, cancel_path)
  println("CANCEL_DO {cancel_do}")
  var editor_gone1 = false
  var tries_c = 0i32
  while tries_c < 250i32 {
    if !has_key(inout cli, bus, root, 3u32) {
      editor_gone1 = true
      break
    }
    sleep_ms(20u64)
    tries_c += 1i32
  }
  println("EDITOR_GONE_AFTER_CANCEL {editor_gone1}")
  let region2 = path_for_key(inout cli, bus, root, 104u32)
  let focus_after_cancel = poll_state(inout cli, bus, region2, 12u32)
  println("FOCUS_AFTER_CANCEL {focus_after_cancel}")
  let desc_after_cancel = poll_desc(inout cli, bus, region2, "Osaka")
  println("REGION_AFTER_CANCEL {desc_after_cancel}")

  let region_do2 = do_action_or_false(inout cli, bus, region2)
  println("REGION_DO2 {region_do2}")
  let reopened = wait_for_key(inout cli, bus, root, 3u32)
  assert reopened != editor
  match cli.set_text_contents(bus, editor, "late edit") {
    .ok(_) { panic("old editor still reachable") }
    .err(_) {}
  }
  match cli.do_action(bus, old_save, 0i32) {
    .ok(_) { panic("old save still reachable") }
    .err(_) {}
  }
  match cli.grab_focus(bus, cancel_path) {
    .ok(_) { panic("old cancel still reachable") }
    .err(_) {}
  }
  println("REOPEN_STALE_REJECTED")
  let editor_text2 = poll_text(inout cli, bus, reopened, "Osaka")
  println("EDITOR_TEXT2 {editor_text2}")
  let edit_set2 = cli.set_text_contents(bus, reopened, "Kyoto") else { println("FAIL_EDITSET2"); exit(10i32) }
  println("EDIT_SET2 {edit_set2}")
  let edit_text2 = poll_text(inout cli, bus, reopened, "Kyoto")
  println("EDIT_TEXT2 {edit_text2}")
  let save_path = path_for_key(inout cli, bus, root, 4u32)
  let save_do = do_action_or_false(inout cli, bus, save_path)
  println("SAVE_DO {save_do}")
  let saw_ann = cli.wait_event("Announcement", 10000u64) else { false }
  println("SAW_ANNOUNCE {saw_ann}")
  let notice_path = wait_for_key(inout cli, bus, root, 7u32)
  let notice_name = poll_name(inout cli, bus, notice_path, "Changes saved")
  println("NOTICE_NAME {notice_name}")
  var announce_detail = ""
  var ei = 0usize
  while ei < cli.events.len() {
    if cli.events[ei].member == "Announcement" {
      announce_detail = cli.events[ei].detail
    }
    ei += 1usize
  }
  println("ANNOUNCE_DETAIL {announce_detail}")
  var editor_gone2 = false
  var tries_g = 0i32
  while tries_g < 250i32 {
    if !has_key(inout cli, bus, root, 3u32) {
      editor_gone2 = true
      break
    }
    sleep_ms(20u64)
    tries_g += 1i32
  }
  println("EDITOR_GONE {editor_gone2}")
  let region3 = path_for_key(inout cli, bus, root, 104u32)
  let focus_restored = poll_state(inout cli, bus, region3, 12u32)
  println("FOCUS_RESTORED {focus_restored}")
  let region_saved = poll_desc(inout cli, bus, region3, "Kyoto")
  println("REGION_SAVED {region_saved}")
  println("CLIENT_OK")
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


def check_settings_atspi(compiler, scratch):
    settings_bin = scratch / "settings-bin"
    run([str(compiler), "build", str(APP), "--no-cache", "--release",
         "-o", str(settings_bin)], ROOT, expected=0)
    cli_pkg = write_package(scratch, "atspi-settings-client", CLIENT_SRC)
    cli_bin = scratch / "atspi-settings-client-bin"
    run([str(compiler), "build", str(cli_pkg), "--no-cache",
         "-o", str(cli_bin)], ROOT, expected=0)
    for exe in (settings_bin, cli_bin):
        ok_pie, pie_err = assert_zero_libc_pie(str(exe))
        assert ok_pie, pie_err
    print("settings app and independent client built (zero-libc PIE)")

    if not (shutil.which("sway") and shutil.which("swaymsg")
            and shutil.which("dbus-run-session")):
        print("SKIP live settings AT-SPI2: sway/swaymsg/dbus-run-session unavailable")
        return
    launcher = Path("/usr/lib/at-spi-bus-launcher")
    service = Path("/usr/share/dbus-1/services/org.a11y.Bus.service")
    if not launcher.exists() and not service.exists():
        print("SKIP live settings AT-SPI2: at-spi-bus-launcher not installed")
        return

    runtime = Path(tempfile.mkdtemp(prefix="sa11y-", dir="/tmp"))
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
                    if node.get("name") == "Workspace settings":
                        window = node
                        break
                if window is None:
                    time.sleep(0.1)
            assert window is not None, "settings window never mapped in sway tree"
            print("settings window mapped in nested sway:", window.get("name"))

            deadline = time.time() + 20
            while not sess_file.exists() and time.time() < deadline:
                time.sleep(0.1)
            assert sess_file.exists(), "session bus address was not captured"
            client_env["DBUS_SESSION_BUS_ADDRESS"] = sess_file.read_text().strip()

            ready = run([str(cli_bin), "wait-ready"], ROOT, timeout=60,
                        env=client_env)
            assert "APP_FOUND" in ready.stdout + ready.stderr, ready.stdout + ready.stderr
            print("independent client found Workspace settings on the private bus")

            live = run([str(cli_bin), "live"], ROOT, timeout=180, env=client_env)
            out = live.stdout + live.stderr
            if live.returncode != 0:
                raise AssertionError(
                    "settings AT-SPI client failed:\n" + out
                    + "\nsettings log:\n" + settings_log_path.read_text(errors="replace"))
            for needle in [
                "ROOT_NAME Workspace settings",
                "SWITCH_NAME Compact rows",
                "SWITCH_ROLE 62",
                "SWITCH_CHECKED0 false",
                "SWITCH_DO true",
                "SAW_STATE true",
                "SWITCH_CHECKED1 true",
                "SEARCH_NAME Search settings",
                "SEARCH_SET true",
                "SEARCH_TEXT profile",
                "FILTER_HAS_103 true",
                "FILTER_HAS_104 true",
                "FILTER_HAS_100 false",
                "FILTER_HAS_105 false",
                "SORT_DO true",
                "SORTED_REVERSED true",
                "REGION_DO true",
                "EDITOR_TEXT0 Osaka",
                "EDITOR_FOCUSED true",
                "MODAL_SWITCH_DO false",
                "EDIT_SET true",
                "EDIT_TEXT1 Kyoto",
                "CANCEL_DO true",
                "EDITOR_GONE_AFTER_CANCEL true",
                "FOCUS_AFTER_CANCEL true",
                "REGION_AFTER_CANCEL Osaka",
                "REGION_DO2 true",
                "REOPEN_STALE_REJECTED",
                "EDITOR_TEXT2 Osaka",
                "EDIT_SET2 true",
                "EDIT_TEXT2 Kyoto",
                "SAVE_DO true",
                "SAW_ANNOUNCE true",
                "ANNOUNCE_DETAIL Changes saved",
                "NOTICE_NAME Changes saved",
                "EDITOR_GONE true",
                "FOCUS_RESTORED true",
                "REGION_SAVED Kyoto",
                "CLIENT_OK",
            ]:
                assert needle in out, f"missing {needle!r} in client output:\n{out}"
            print("settings AT-SPI live checks passed")
    finally:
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
        sess = ""
        try:
            sess = sess_file.read_text().strip()
        except OSError:
            pass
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

    stale_env = dict(os.environ)
    stale_env.pop("DBUS_SESSION_BUS_ADDRESS", None)
    stale_env["XDG_RUNTIME_DIR"] = str(runtime)
    if sess:
        stale_env["DBUS_SESSION_BUS_ADDRESS"] = sess
    stale = run([str(cli_bin), "stale"], ROOT, timeout=30, env=stale_env)
    assert "STALE_OK" in stale.stdout + stale.stderr, stale.stdout + stale.stderr
    assert "STALE_FAIL" not in stale.stdout, stale.stdout
    print("stale check after settings close passed:", stale.stdout.strip())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=ROOT / "build/sweat-stage2")
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.is_file(), compiler
    (ROOT / "build").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="sweat-ui-settings-atspi-", dir=ROOT / "build") as tmp:
        check_settings_atspi(compiler, Path(tmp))
    print("UI_SETTINGS_ATSPI_TESTS_OK")


if __name__ == "__main__":
    main()
