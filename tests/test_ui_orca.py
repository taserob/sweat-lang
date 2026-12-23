#!/usr/bin/env python3
"""Live Orca screen-reader verification for the Sweat AT-SPI provider.

Runs GNOME Orca (installed or in a trusted ``--orca-root``) against
the real Settings example (``--desktop --atspi``) inside a private
nested headless Sway session with a private session bus, a private
``XDG_RUNTIME_DIR`` (so the a11y bus socket lives there, never under
the user's runtime dir), a private HOME, and a private
speech-dispatcher using the ``sd_dummy`` output module with the libao
``null`` audio driver (no audio hardware is opened or played).

Orca's own ``--debug-file`` log is the speech record: every
``SPEECH OUTPUT: '...'`` line is a real utterance Orca sent to its
speech server. The speech-dispatcher protocol log additionally proves
the dummy driver received those utterances. Check focus, dialog and
save confirmation speech as well as the underlying accessibility event.

An independent libatspi (PyGObject) walk through the registry desktop
runs in the same session and asserts names, roles and the
ACTIVE/FOCUSED states Orca relies on.

No system packages are installed and no user configuration, desktop
session, a11y bus or audio device is touched. Python standard library
only (plus PyGObject/Atspi for the probe phase).
"""

import argparse
import importlib.util
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import time
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "examples/ui-settings"

_spec = importlib.util.spec_from_file_location(
    "test_ui_atspi_helpers", ROOT / "tests" / "test_ui_atspi.py")
_helpers = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_helpers)
write_package = _helpers.write_package
run = _helpers.run

_spec2 = importlib.util.spec_from_file_location(
    "test_ui_settings_helpers", ROOT / "tests" / "test_ui_settings_atspi.py")
_settings_helpers = importlib.util.module_from_spec(_spec2)
_spec2.loader.exec_module(_settings_helpers)

# Slow variant of the settings live client: pauses between steps so
# Orca's event queue drains while each focused object is still alive.
CLIENT_SRC = _settings_helpers.CLIENT_SRC
for marker in ("SWITCH_CHECKED1", "SORTED_REVERSED", "EDITOR_FOCUSED",
               "REGION_AFTER_CANCEL", "EDIT_TEXT2"):
    CLIENT_SRC, count = re.subn(rf'  println\("{marker} [^\n]+', r'\g<0>\n  sleep_ms(4000u64)', CLIENT_SRC)
    assert count == 1, marker

LIBATSPI_PROBE_SRC = r'''
import gi, time
gi.require_version("Atspi", "2.0")
gi.require_version("Gio", "2.0")
from gi.repository import Atspi, GLib
Atspi.init()
desktop = Atspi.get_desktop(0)
ctx = GLib.MainContext.default()
end = time.time() + 6
while time.time() < end:
    while ctx.pending():
        ctx.iteration(False)
    time.sleep(0.02)
print("DESKTOP_CHILDREN", desktop.get_child_count(), flush=True)
STATE_NAMES = [n for n in dir(Atspi.StateType) if not n.startswith("_")]
def walk(obj, depth):
    ss = obj.get_state_set()
    active = []
    for n in STATE_NAMES:
        try:
            if ss.contains(getattr(Atspi.StateType, n)):
                active.append(n)
        except Exception:
            pass
    print("  " * depth, obj.get_role_name(), repr(obj.get_name()),
          "kids", obj.get_child_count(),
          "states", ",".join(active), flush=True)
    for j in range(obj.get_child_count()):
        child = obj.get_child_at_index(j)
        if child:
            walk(child, depth + 1)
for i in range(desktop.get_child_count()):
    app = desktop.get_child_at_index(i)
    if app and app.get_name() == "Workspace settings":
        walk(app, 0)
'''


def find_orca_prefix(args):
    """Return (prefix_root_or_None, orca_binary). Prefix mode means a
    bsdtar-extracted package tree (needs LD_LIBRARY_PATH/PYTHONPATH);
    None means a system Orca on PATH."""
    root = args.orca_root or os.environ.get("SWEAT_ORCA_ROOT")
    if root:
        prefix = Path(root).resolve()
        assert (prefix / "usr/bin/orca").is_file(), prefix
        return prefix, prefix / "usr/bin/orca"
    system = shutil.which("orca")
    if system:
        return None, Path(system)
    return None, None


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


def wait_for_socket(runtime, pattern, timeout=20):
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


def killpg(proc, name):
    if proc is not None and proc.poll() is None:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except (ProcessLookupError, PermissionError) as e:
            print(f"term {name}: {e}")
        try:
            proc.wait(timeout=6)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            proc.wait(timeout=5)


def speech_lines(debug_log):
    if not debug_log.exists():
        return []
    out = []
    for line in debug_log.read_text(errors="replace").splitlines():
        m = re.search(r"SPEECH OUTPUT: '([^']*)'", line)
        if m:
            out.append(m.group(1))
    return out


def modal_speech(lines):
    # Orca can coalesce window activation and a newly focused child into
    # the editor utterance. Both must identify the actual setting.
    return next((line for line in lines if line == "Edit Profile region dialog"
                 or line.startswith("Profile region entry ")), None)


def check_orca_session(compiler, args, prefix, orca_bin, scratch):
    settings_bin = scratch / "settings-bin"
    run([str(compiler), "build", str(APP), "--no-cache", "--release",
         "-o", str(settings_bin)], ROOT, expected=0)
    cli_pkg = write_package(scratch, "atspi-settings-client", CLIENT_SRC)
    cli_bin = scratch / "atspi-settings-client-bin"
    run([str(compiler), "build", str(cli_pkg), "--no-cache",
         "-o", str(cli_bin)], ROOT, expected=0)
    print("settings app and slow independent client built")

    if prefix is not None:
        pkgroot = prefix
        speechd_bin = pkgroot / "usr/bin/speech-dispatcher"
        speechd_modules = pkgroot / "usr/lib/speech-dispatcher/speech-dispatcher-modules"
        speechd_conf_src = pkgroot / "usr/share/speech-dispatcher/conf"
        orca_schema = pkgroot / "usr/share/glib-2.0/schemas/org.gnome.Orca.gschema.xml"
    else:
        pkgroot = None
        speechd_bin = Path(shutil.which("speech-dispatcher") or "")
        speechd_modules = Path("/usr/lib/speech-dispatcher/speech-dispatcher-modules")
        speechd_conf_src = Path("/usr/share/speech-dispatcher/conf")
        orca_schema = Path("/usr/share/glib-2.0/schemas/org.gnome.Orca.gschema.xml")
    assert speechd_bin.is_file(), "speech-dispatcher not available"

    base = scratch / "session"
    home = base / "home"
    # Short runtime path: Unix socket paths are capped at ~108 chars
    # and sway's IPC socket name is long.
    rt = Path(tempfile.mkdtemp(prefix="sweat-orca-rt-"))
    home.mkdir(parents=True)
    os.chmod(rt, 0o700)

    # Private speech-dispatcher config: dummy module, null audio driver.
    confdir = home / ".config/speech-dispatcher"
    confdir.mkdir(parents=True)
    shutil.copytree(speechd_conf_src, confdir, dirs_exist_ok=True)
    sd_dummy = speechd_modules / "sd_dummy"
    assert sd_dummy.exists(), sd_dummy
    (confdir / "speechd.conf").write_text(
        f'LogLevel 5\nLogDir "default"\n'
        f'CustomLogFile "protocol" "{home}/speechd-protocol.log"\n'
        f'Timeout 0\nAudioOutputMethod "libao"\n'
        f'AddModule "dummy" "{sd_dummy}" "dummy.conf"\n'
        f'DefaultModule dummy\nDefaultVoiceType "MALE1"\n'
        f'DefaultLanguage "en"\nSymbolsPreproc "char"\n'
        f'Include "clients/*.conf"\n')
    (confdir / "modules/dummy.conf").write_text("# dummy voices are builtin\n")
    (home / "speechd-protocol.log").touch()
    (home / ".libao").write_text("default_driver=null\n")

    # Orca's GSettings schema from the extracted package needs a
    # compiled private schema dir merged ahead of the system schemas.
    schemadir = base / "schemas/glib-2.0/schemas"
    schemadir.mkdir(parents=True)
    if orca_schema.exists():
        shutil.copy(orca_schema, schemadir)
        subprocess.run(["glib-compile-schemas", str(schemadir)],
                       check=True, capture_output=True, timeout=60)

    env = dict(os.environ)
    for key in ("WAYLAND_DISPLAY", "SWAYSOCK", "DBUS_SESSION_BUS_ADDRESS",
                "DISPLAY", "SPEECHD_ADDRESS", "AT_SPI_BUS_ADDRESS", "WAYLAND_SOCKET",
                "DBUS_STARTER_ADDRESS", "DBUS_STARTER_BUS_TYPE"):
        env.pop(key, None)
    env.update(
        HOME=str(home), XDG_RUNTIME_DIR=str(rt),
        XDG_CONFIG_HOME=str(home / ".config"),
        XDG_DATA_HOME=str(home / ".local/share"),
        XDG_CACHE_HOME=str(home / ".cache"), TMPDIR=str(base),
        WLR_BACKENDS="headless", WLR_HEADLESS_OUTPUTS="1",
        LANG="en_US.UTF-8", LANGUAGE="en_US:en")
    if prefix is not None:
        env["LD_LIBRARY_PATH"] = str(pkgroot / "usr/lib")
        env["PYTHONPATH"] = str(pkgroot / f"usr/lib/python{sys.version_info.major}.{sys.version_info.minor}/site-packages")
        env["GI_TYPELIB_PATH"] = str(pkgroot / "usr/lib/girepository-1.0")
        env["GST_PLUGIN_PATH"] = str(pkgroot / "usr/lib/gstreamer-1.0")
        env["SPEECHD_PLUGIN_DIR"] = str(pkgroot / "usr/lib/speech-dispatcher")
        env["PATH"] = str(pkgroot / "usr/bin") + ":" + env["PATH"]
        env["XDG_DATA_DIRS"] = ":".join(
            [str(base / "schemas"), str(pkgroot / "usr/share"),
             "/usr/local/share", "/usr/share"])

    config = scratch / "sway.conf"
    config.write_text("output HEADLESS-1 resolution 1280x800\n")
    sway_log = open(base / "sway.log", "wb")
    sway = subprocess.Popen(["sway", "-c", str(config)], env=env,
                            stdout=sway_log, stderr=sway_log)
    procs = {}
    ipc = None
    sess_file = scratch / "session.addr"
    try:
        display = wait_for_socket(rt, "wayland-*")
        ipc = wait_for_socket(rt, "sway-ipc.*.sock")
        swaymsg(ipc, "get_outputs")
        child_env = dict(env)
        child_env["WAYLAND_DISPLAY"] = display.name

        # Private session bus held by dbus-run-session (address captured).
        holder_log = open(base / "session-bus.log", "wb")
        procs["sessionbus"] = subprocess.Popen(
            ["dbus-run-session", "--", "sh", "-c",
             'printf %s "$DBUS_SESSION_BUS_ADDRESS" > "$1"; exec sleep 3600',
             "sh", str(sess_file)],
            stdout=holder_log, stderr=subprocess.STDOUT,
            env=child_env, start_new_session=True)
        deadline = time.time() + 20
        while not sess_file.exists() and time.time() < deadline:
            time.sleep(0.1)
        assert sess_file.exists(), "session bus address was not captured"
        client_env = dict(child_env)
        client_env["DBUS_SESSION_BUS_ADDRESS"] = sess_file.read_text().strip()

        # Speech Dispatcher with the dummy driver (no audio device).
        sp_log = open(base / "speechd.log", "wb")
        procs["speechd"] = subprocess.Popen(
            [str(speechd_bin), "-s", "-t", "0", "-C", str(confdir),
             "-m", str(speechd_modules)],
            stdout=sp_log, stderr=subprocess.STDOUT,
            env=client_env, start_new_session=True, cwd=str(base))
        for _ in range(60):
            time.sleep(0.2)
            if (rt / "speech-dispatcher/speechd.sock").exists():
                break
        assert (rt / "speech-dispatcher/speechd.sock").exists(), \
            "speech-dispatcher socket never appeared"

        # Real Orca, started before the app like a real session.
        orca_log = open(base / "orca.stdout.log", "wb")
        debug_log = base / "orca.debug.log"
        procs["orca"] = subprocess.Popen(
            [str(orca_bin), "--debug-file", str(debug_log)],
            stdout=orca_log, stderr=subprocess.STDOUT,
            env=client_env, start_new_session=True, cwd=str(base))
        time.sleep(8)
        assert procs["orca"].poll() is None, "orca exited during startup"
        assert "Screen reader on." in speech_lines(debug_log), \
            "orca startup speech missing:\n" + debug_log.read_text(errors="replace")[-3000:]
        print("real Orca running and speaking via dummy driver")

        # Settings app on the same private session bus.
        settings_log_path = base / "settings.log"
        with open(settings_log_path, "wb") as log:
            procs["settings"] = subprocess.Popen(
                [str(settings_bin), "--desktop", "--atspi"],
                stdout=log, stderr=subprocess.STDOUT,
                env=client_env, start_new_session=True)
            deadline = time.time() + 30
            window = None
            while time.time() < deadline and window is None:
                assert procs["settings"].poll() is None, \
                    settings_log_path.read_text(errors="replace")
                for node in flatten(swaymsg(ipc, "get_tree"), []):
                    if node.get("name") == "Workspace settings":
                        window = node
                        break
                if window is None:
                    time.sleep(0.1)
            assert window is not None, "settings window never mapped"
            ready = run([str(cli_bin), "wait-ready"], ROOT, timeout=60,
                        env=client_env)
            assert "APP_FOUND" in ready.stdout + ready.stderr, \
                ready.stdout + ready.stderr
            print("settings app registered on the private a11y bus")

            # Independent libatspi walk through the registry desktop.
            probe = base / "libatspi_probe.py"
            probe.write_text(LIBATSPI_PROBE_SRC)
            r = subprocess.run(["python3", str(probe)], capture_output=True,
                               text=True, timeout=60, env=client_env)
            out = r.stdout + r.stderr
            assert r.returncode == 0, out
            for needle in [
                "application 'Workspace settings' kids 1 states ENABLED,SENSITIVE,SHOWING,VISIBLE",
                "window '' kids 12 states ACTIVE,ENABLED,SENSITIVE,SHOWING,VISIBLE",
                "entry 'Search settings' kids 0 states EDITABLE,ENABLED,FOCUSABLE,FOCUSED,SENSITIVE,SHOWING,VISIBLE",
                "toggle button 'Compact rows'",
                "button 'Profile region'",
            ]:
                assert needle in out, f"libatspi walk missing {needle!r}:\n{out}"
            assert "expected 2 values in states array" not in out, out
            print("independent libatspi registry walk passed")

            # Wait for Orca to announce the initially focused widget.
            deadline = time.time() + 60
            while time.time() < deadline:
                if "Search settings entry" in speech_lines(debug_log):
                    break
                time.sleep(1)
            assert "Search settings entry" in speech_lines(debug_log), \
                "initial focus announcement missing; got: " + \
                repr(speech_lines(debug_log))
            print("Orca announced initial focus: 'Search settings entry'")

            # Drive the app slowly through the independent client.
            live = run([str(cli_bin), "live"], ROOT, timeout=300,
                       env=client_env)
            lout = live.stdout + live.stderr
            if live.returncode != 0:
                raise AssertionError(
                    "settings AT-SPI client failed:\n" + lout +
                    "\nsettings log:\n" +
                    settings_log_path.read_text(errors="replace"))
            for needle in ["SWITCH_CHECKED1 true", "EDITOR_FOCUSED true",
                           "REGION_SAVED Kyoto", "CLIENT_OK"]:
                assert needle in lout, f"missing {needle!r} in:\n{lout}"
            print("slow settings drive passed (toggle, modal edit, save)")

            # Let Orca drain its queue, then read its speech record.
            deadline = time.time() + 45
            while time.time() < deadline:
                lines = speech_lines(debug_log)
                if modal_speech(lines) and "Changes saved" in lines:
                    break
                time.sleep(1)
            lines = speech_lines(debug_log)
            print("Orca utterances:", lines)
            if not modal_speech(lines) or "Changes saved" not in lines:
                events = [line for line in debug_log.read_text(errors="replace").splitlines()
                          if any(word in line.lower() for word in
                                 ("window:activate", "edit profile region", "object:announcement", "is dead"))]
                print("\n".join(events[-50:]))
            modal = modal_speech(lines)
            assert modal and "Changes saved" in lines, lines
            assert lines.index("Search settings entry") < lines.index(modal) < lines.index("Changes saved"), lines
            debug_txt = debug_log.read_text(errors="replace")
            assert "window:activate for [dialog: 'Edit Profile region'" in debug_txt, "missing dialog activation"
            assert "object:announcement:changes saved" in debug_txt, \
                "save announcement never reached Orca's event queue"
            protocol = (home / "speechd-protocol.log").read_text(errors="replace")
            spoken = re.sub(r"<[^>]*>", "", protocol)  # SSML index marks
            assert all(text in spoken for text in ("Screen reader on", "Search settings entry",
                                                    modal, "Changes saved")), \
                "dummy speech driver did not receive Orca utterances"
            assert procs["orca"].poll() is None, "orca died during the session"
            print("Orca sent the initial focus, dialog and save confirmation to Speech Dispatcher")
    finally:
        for name in ("orca", "settings", "speechd", "sessionbus"):
            killpg(procs.get(name), name)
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
        shutil.rmtree(rt, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=ROOT / "build/sweat-stage2")
    parser.add_argument("--require-live", action="store_true", help="fail if live prerequisites are missing")
    parser.add_argument("--orca-root", default=None,
                        help="extracted package prefix containing usr/bin/orca")
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.is_file(), compiler
    (ROOT / "build").mkdir(exist_ok=True)

    prefix, orca_bin = find_orca_prefix(args)
    if orca_bin is None:
        if args.require_live:
            parser.error("Orca unavailable")
        print("SKIP live Orca verification: no Orca found "
              "(install orca or set SWEAT_ORCA_ROOT)")
        print("UI_ORCA_TESTS_OK (skipped: orca unavailable)")
        return
    if not (shutil.which("sway") and shutil.which("swaymsg")
            and shutil.which("dbus-run-session")):
        if args.require_live:
            parser.error("Sway or dbus-run-session unavailable")
        print("SKIP live Orca verification: sway/dbus-run-session unavailable")
        print("UI_ORCA_TESTS_OK (skipped: compositor unavailable)")
        return
    launcher = Path("/usr/lib/at-spi-bus-launcher")
    service = Path("/usr/share/dbus-1/services/org.a11y.Bus.service")
    if not launcher.exists() and not service.exists():
        if args.require_live:
            parser.error("AT-SPI bus launcher unavailable")
        print("SKIP live Orca verification: at-spi-bus-launcher not installed")
        print("UI_ORCA_TESTS_OK (skipped: a11y bus launcher unavailable)")
        return
    print(f"using Orca at {orca_bin} (prefix: {prefix})")
    with tempfile.TemporaryDirectory(prefix="sweat-ui-orca-",
                                     dir=ROOT / "build") as tmp:
        check_orca_session(compiler, args, prefix, orca_bin, Path(tmp))
    print("UI_ORCA_TESTS_OK")


if __name__ == "__main__":
    main()
