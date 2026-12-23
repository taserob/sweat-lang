#!/usr/bin/env python3
"""Sweat UI file-dialog tests (SWT-098): Linux portal file chooser client.

Builds a throwaway consumer package against packages/sweat-ui and
drives it against an independent mock portal implemented here in
Python on top of libdbus (dbus-python + GLib) - never the Sweat
std.dbus code on the portal side, so the wire format asserted below
(a{sv} option variants, filter structs, ay byte arrays, handle
paths, Response signals) is checked by a second implementation.

Everything runs on a private bus from dbus-run-session on a scratch
socket. The user's session bus is never contacted, the mock owns
org.freedesktop.portal.Desktop only on that private bus, and the
client sends NO_AUTO_START, so no real xdg-desktop-portal and no
real desktop dialog are ever involved. The mock and rogue
subprocesses may run under a different interpreter than this harness
(see portal_python): CI drives the harness with setup-python, whose
isolated site-packages cannot see the apt python3-dbus/python3-gi
bindings installed for the system interpreter, so those subprocesses
fall back to /usr/bin/python3 there. Malicious-reply scenarios
feed the client wrong handles, non-local / malformed / oversized
file URIs, bad response codes, wrong variant/signatures, duplicate
or missing results, and a rogue Response emission from a second
connection racing the genuine portal response.
"""

import argparse
import functools
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from elf_checks import assert_zero_libc_pie  # noqa: E402

CONSUMER_SRC = r"""
module dialog_consumer.main
use std.env (args)
use std.io (println)
use std.rt (exit)
use std.time (sleep_ms)
use sweat_ui.file_dialog (
  FileDialogClient, FileDialogOptions, FileDialogPending, FileDialogResult,
  FileFilter, decode_file_uri, file_dialog_status_name, sender_token_for
)

fn show_uri(uri: String) io -> Unit {
  match decode_file_uri(uri) {
    .some(p) { println("URI_OK {uri} -> {p}") }
    .none { println("URI_BAD {uri}") }
  }
}

fn run_pure() io -> Unit {
  let tok = sender_token_for(":1.42")
  println("SENDER_TOKEN {tok}")
  show_uri("file:///tmp/caf%C3%A9%20notes.txt")
  show_uri("file://localhost/etc/hostname")
  show_uri("file:///")
  show_uri("file:///tmp/dir/")
  show_uri("file:///tmp/%41.txt")
  show_uri("file://evil.example/etc/passwd")
  show_uri("file:relative/path")
  show_uri("file:///tmp/%00evil")
  show_uri("file:///tmp/%zz")
  show_uri("file:///tmp/%ff%fe")
  show_uri("file:///tmp/a.txt?download=1")
  show_uri("file:///tmp/a.txt#frag")
  show_uri("file:///tmp/../etc/passwd")
  show_uri("file:///tmp/%2e%2e/etc/passwd")
  show_uri("file:///tmp/a%2Fb")
  show_uri("file:///tmp/a b.txt")
  show_uri("https://example.com/x")
  var big = "file:///"
  var bi = 0usize
  while bi < 9000usize { big = big + "a"; bi += 1usize }
  match decode_file_uri(big) {
    .some(_p) { println("URI_BAD oversized-accepted") }
    .none { println("URI_BAD oversized") }
  }
  let g = FileFilter.glob("Text", "*.txt")
  let m = FileFilter.mime("Plain", "text/plain")
  println("FILTERS glob={g.label} {g.globs.len()} mime={m.label} {m.mime_types.len()}")
  println("PURE_OK")
}

fn make_options(mode: String) -> FileDialogOptions {
  var opts = FileDialogOptions.new("Pick a file")
  opts.parent_window = "x11:4242"
  opts.accept_label = "Open"
  var globs: List[String] = List.from(["*.txt", "*.md"])
  var mimes: List[String] = List.from(["text/plain"])
  let filt = FileFilter(label: "Text", globs: globs, mime_types: mimes)
  opts.filters.push(filt)
  opts.current_filter_index = 0i32
  if mode == "open2" { opts.multiple = true }
  if mode == "save" {
    opts.title = "Save report"
    opts.parent_window = ""
    opts.accept_label = "Save"
    opts.current_name = "report.txt"
    opts.current_folder = "/tmp/sweat-dialog-test"
  }
  opts
}

fn show_result(ref r: FileDialogResult, ref pending: FileDialogPending) io -> Unit {
  println("DIALOG_RESULT status={file_dialog_status_name(r.status)} response={r.response} ignored={pending.ignored_count} paths={r.paths.len()} uris={r.uris.len()} choices={r.choices.len()}")
  if r.message.len() > 0usize { println("DIALOG_MSG {r.message}") }
  if r.current_filter_label.len() > 0usize { println("FILTER_LABEL {r.current_filter_label}") }
  var i = 0usize
  while i < r.paths.len() {
    println("PATH {r.paths[i]}")
    i += 1usize
  }
  var j = 0usize
  while j < r.uris.len() {
    println("URI {r.uris[j]}")
    j += 1usize
  }
  var k = 0usize
  while k < r.choices.len() {
    println("CHOICE {r.choices[k].id}={r.choices[k].selected}")
    k += 1usize
  }
}

fn main() io {
  let av = args()
  if av.len() < 2usize {
    println("USAGE mode")
    exit(64i32)
  }
  let mode = av[1usize]
  if mode == "pure" {
    run_pure()
    return
  }
  match FileDialogClient.connect("") {
    .ok(client0) {
      var cli = client0
      if mode == "available" {
        let avail = (inout cli).portal_available()
        println("PORTAL_AVAILABLE {avail}")
        (inout cli).close()
        return
      }
      if mode == "open-oneshot" {
        var opts2 = make_options(mode)
        let r = (inout cli).open_file(ref opts2, 5000u64)
        var dummy = FileDialogPending(
          request_path: "", handle_token: "", expected_sender: "",
          is_save: false, multiple: false, done: true, ignored_count: 0u32, result: r
        )
        show_result(ref r, ref dummy)
        (inout cli).close()
        println("DIALOG_DONE")
        return
      }
      var opts = make_options(mode)
      if mode == "badopts" { opts.parent_window = "no-colon-here" }
      var opened = if mode == "save" { (inout cli).start_save(ref opts) } else { (inout cli).start_open(ref opts) }
      match opened {
        .ok(pending0) {
          var pending = pending0
          println("DIALOG_STARTED path={pending.request_path} sender={pending.expected_sender} token={pending.handle_token}")
          if mode == "open-slow" {
            match (inout cli).try_poll(inout pending) {
              .ok(r1) { println("POLL1 status={file_dialog_status_name(r1.status)} ignored={pending.ignored_count}") }
              .err(e1) { println("POLL1_FAIL {e1.message}") }
            }
          }
          if mode == "open-rogue" {
            var spins = 0usize
            var announced = false
            while spins < 500usize && !pending.done {
              match (inout cli).try_poll(inout pending) {
                .ok(_r) {}
                .err(e2) {
                  println("POLL_FAIL {e2.message}")
                  spins = 500usize
                }
              }
              if pending.ignored_count > 0u32 && !announced {
                println("ROGUE_SEEN ignored={pending.ignored_count}")
                announced = true
              }
              if !pending.done { sleep_ms(10u64) }
              spins += 1usize
            }
          }
          var timeout_ms = 5000u64
          if mode == "open-timeout" { timeout_ms = 400u64 }
          let result = (inout cli).wait(inout pending, timeout_ms)
          show_result(ref result, ref pending)
          if mode == "open-timeout" { sleep_ms(500u64) }
          (inout cli).close()
          println("DIALOG_DONE")
        }
        .err(e) {
          println("DIALOG_START_FAIL {e.message}")
          (inout cli).close()
        }
      }
    }
    .err(e) {
      println("DIALOG_CONNECT_FAIL {e.message}")
      exit(3i32)
    }
  }
}

"""


def variant_json(v):
    """Render a dbus Variant (or plain value) as JSON-able data."""
    import dbus

    if hasattr(v, "get_value") and hasattr(v, "get_signature"):
        return variant_json(v.get_value())
    if isinstance(v, dbus.Array):
        return [variant_json(x) for x in v]
    if isinstance(v, dbus.Struct):
        return [variant_json(x) for x in v]
    if isinstance(v, dbus.Dictionary):
        return {str(k): variant_json(x) for k, x in v.items()}
    if isinstance(v, dbus.Boolean):
        return bool(v)
    if isinstance(v, dbus.ByteArray):
        return list(bytes(v))
    if isinstance(v, bytes):
        return list(v)
    if isinstance(v, (dbus.String,)):
        return str(v)
    if isinstance(v, (dbus.UInt32, dbus.Int32, dbus.Int64, dbus.UInt64)):
        return int(v)
    return v


def run_mock_portal(mode, log_path, scratch):
    """Process entry point: the independent mock portal (--mock-portal)."""
    import dbus
    import dbus.mainloop.glib
    import dbus.service
    from dbus.lowlevel import SignalMessage
    from gi.repository import GLib

    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    bus = dbus.SessionBus()
    scratch = Path(scratch)

    def log(obj):
        with open(log_path, "a") as f:
            f.write(json.dumps(obj) + "\n")
            f.flush()

    def anchored_results(items):
        return dbus.Dictionary(items, signature="sv")

    def uris(items):
        return dbus.Array([dbus.String(u) for u in items], signature="s")

    class Request(dbus.service.Object):
        def __init__(self, path):
            super().__init__(bus, path)
            self.path = path

        @dbus.service.method("org.freedesktop.portal.Request", in_signature="", out_signature="")
        def Close(self):
            log({"event": "close", "path": self.path})

        @dbus.service.signal("org.freedesktop.portal.Request", signature="ua{sv}")
        def Response(self, response, results):
            pass

    def emit(req, respond_mode):
        log({"event": "respond", "mode": respond_mode, "path": req.path})
        if respond_mode == "wrong_sig":
            msg = SignalMessage(req.path, "org.freedesktop.portal.Request", "Response")
            msg.append(dbus.UInt32(0), signature="u")
            bus.send_message(msg)
            return False
        if respond_mode == "happy_open":
            results = anchored_results({
                "uris": uris(["file:///tmp/caf%C3%A9%20notes.txt", "file:///tmp/second.txt"]),
                "choices": dbus.Array(
                    [dbus.Struct((dbus.String("encoding"), dbus.String("utf8")), signature="ss")],
                    signature="(ss)"),
                "current_filter": dbus.Struct(
                    (dbus.String("Text"),
                     dbus.Array([dbus.Struct((dbus.UInt32(0), dbus.String("*.txt")), signature="us"),
                                 dbus.Struct((dbus.UInt32(1), dbus.String("text/plain")), signature="us")],
                                signature="(us)")),
                    signature="sa(us)"),
                "experimental_flag": dbus.Boolean(True),
            })
            req.Response(dbus.UInt32(0), results)
        elif respond_mode == "happy_save":
            req.Response(dbus.UInt32(0), anchored_results(
                {"uris": uris(["file:///tmp/sweat-dialog-test/report.txt"])}))
        elif respond_mode == "happy_single":
            req.Response(dbus.UInt32(0), anchored_results(
                {"uris": uris(["file:///tmp/genuine.txt"])}))
        elif respond_mode == "slow":
            req.Response(dbus.UInt32(0), anchored_results(
                {"uris": uris(["file:///tmp/slow.txt"])}))
        elif respond_mode == "rogue_first":
            req.Response(dbus.UInt32(0), anchored_results(
                {"uris": uris(["file:///tmp/genuine.txt"])}))
        elif respond_mode == "cancelled":
            req.Response(dbus.UInt32(1), anchored_results({}))
        elif respond_mode == "ended":
            req.Response(dbus.UInt32(2), anchored_results({}))
        elif respond_mode == "bad_uri_relative":
            req.Response(dbus.UInt32(0), anchored_results({"uris": uris(["file:relative/path.txt"])}))
        elif respond_mode == "bad_uri_host":
            req.Response(dbus.UInt32(0), anchored_results({"uris": uris(["file://evil.example/etc/passwd"])}))
        elif respond_mode == "bad_uri_escape":
            req.Response(dbus.UInt32(0), anchored_results({"uris": uris(["file:///tmp/%zz.txt"])}))
        elif respond_mode == "bad_uri_utf8":
            req.Response(dbus.UInt32(0), anchored_results({"uris": uris(["file:///tmp/%ff%fe.txt"])}))
        elif respond_mode == "bad_uri_query":
            req.Response(dbus.UInt32(0), anchored_results({"uris": uris(["file:///tmp/a.txt?download=1"])}))
        elif respond_mode == "bad_uri_oversized":
            req.Response(dbus.UInt32(0), anchored_results({"uris": uris(["file:///" + "a" * 9000])}))
        elif respond_mode == "success_no_uris":
            req.Response(dbus.UInt32(0), anchored_results({}))
        elif respond_mode == "success_empty_uris":
            req.Response(dbus.UInt32(0), anchored_results({"uris": uris([])}))
        elif respond_mode == "bad_response_code":
            req.Response(dbus.UInt32(99), anchored_results({"uris": uris(["file:///tmp/x.txt"])}))
        elif respond_mode == "bad_variant":
            req.Response(dbus.UInt32(0), anchored_results({"uris": dbus.String("file:///tmp/x.txt")}))
        elif respond_mode == "multi_when_single":
            req.Response(dbus.UInt32(0), anchored_results(
                {"uris": uris(["file:///tmp/one.txt", "file:///tmp/two.txt"])}))
        elif respond_mode == "save_two_uris":
            req.Response(dbus.UInt32(0), anchored_results(
                {"uris": uris(["file:///tmp/one.txt", "file:///tmp/two.txt"])}))
        elif respond_mode == "never":
            log({"event": "never_responds", "path": req.path})
        else:
            raise AssertionError("unknown mock mode " + respond_mode)
        return False

    class Portal(dbus.service.Object):
        def __init__(self):
            super().__init__(bus, "/org/freedesktop/portal/desktop")

        def begin(self, parent_window, title, options, sender, member_name):
            logged = {str(k): variant_json(v) for k, v in dict(options).items()}
            token = str(variant_json(options["handle_token"])) if "handle_token" in options else ""
            log({"event": member_name, "parent": str(parent_window), "title": str(title),
                 "sender": str(sender), "options": logged})
            sender_tok = str(sender).lstrip(":").replace(".", "_")
            correct = "/org/freedesktop/portal/desktop/request/" + sender_tok + "/" + token
            handle = correct
            if mode == "wrong_handle":
                handle = "/org/freedesktop/portal/desktop/request/" + sender_tok + "/bogus_token"
            req = Request(correct)
            if mode == "wrong_handle":
                log({"event": "wrong_handle", "returned": handle, "correct": correct})
                return dbus.ObjectPath(handle)
            if mode == "rogue_first":
                (scratch / "request_path.txt").write_text(correct)

                def poll_rogue():
                    if (scratch / "rogue_done.txt").exists():
                        emit(req, "rogue_first")
                        return False
                    return True

                GLib.timeout_add(50, poll_rogue)
            else:
                delay = 1500 if mode == "slow" else 100
                GLib.timeout_add(delay, emit, req, mode)
            return dbus.ObjectPath(handle)

        @dbus.service.method("org.freedesktop.portal.FileChooser", in_signature="ssa{sv}",
                             out_signature="o", sender_keyword="sender")
        def OpenFile(self, parent_window, title, options, sender=None):
            return self.begin(parent_window, title, options, sender, "OpenFile")

        @dbus.service.method("org.freedesktop.portal.FileChooser", in_signature="ssa{sv}",
                             out_signature="o", sender_keyword="sender")
        def SaveFile(self, parent_window, title, options, sender=None):
            return self.begin(parent_window, title, options, sender, "SaveFile")

    name = dbus.service.BusName("org.freedesktop.portal.Desktop", bus, do_not_queue=True)
    log({"event": "ready", "unique": name.get_name()})
    Portal()
    GLib.MainLoop().run()


def run_rogue(request_path_file, done_file):
    """Process entry point (--rogue): forged Response from another client."""
    import dbus
    from dbus.lowlevel import SignalMessage

    bus = dbus.SessionBus()
    deadline = time.time() + 15
    path = ""
    while time.time() < deadline:
        if os.path.exists(request_path_file):
            path = Path(request_path_file).read_text().strip()
            if path:
                break
        time.sleep(0.02)
    assert path, "rogue never saw the request path"
    results = dbus.Dictionary(
        {"uris": dbus.Array([dbus.String("file:///tmp/rogue.txt")], signature="s")},
        signature="sv")
    msg = SignalMessage(path, "org.freedesktop.portal.Request", "Response")
    msg.append(dbus.UInt32(0), signature="u")
    msg.append(results, signature="a{sv}")
    bus.send_message(msg)
    Path(done_file).write_text("sent via " + bus.get_unique_name())


def write_package(base, name, source):
    pkg = base / name
    (pkg / "src").mkdir(parents=True)
    (pkg / "sweat.json").write_text(json.dumps({
        "name": name.replace("-", "_"), "src": "src",
        "dependencies": {"sweat_ui": {"path": str(ROOT / "packages/sweat-ui")}},
        "lints": {"unused_must_use": "deny"},
    }))
    (pkg / "src/main.swt").write_text(source)
    return pkg


def run(command, cwd=None, timeout=120, env=None, expected=None):
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env)
    if expected is not None:
        assert result.returncode == expected, result.stdout + result.stderr
    return result


def check_pure(compiler, scratch, skip_aarch64):
    pkg = write_package(scratch, "dialog-consumer", CONSUMER_SRC)
    exe = scratch / "dialog-consumer-bin"
    run([str(compiler), "build", str(pkg), "--no-cache", "-o", str(exe)], expected=0)
    ok_pie, pie_err = assert_zero_libc_pie(str(exe))
    assert ok_pie, pie_err
    out = run([str(exe), "pure"], cwd=scratch, expected=0).stdout
    for needle in [
        "SENDER_TOKEN 1_42",
        "URI_OK file:///tmp/caf%C3%A9%20notes.txt -> /tmp/café notes.txt",
        "URI_OK file://localhost/etc/hostname -> /etc/hostname",
        "URI_OK file:/// -> /",
        "URI_OK file:///tmp/dir/ -> /tmp/dir",
        "URI_BAD file://evil.example/etc/passwd",
        "URI_BAD file:relative/path",
        "URI_BAD file:///tmp/%00evil",
        "URI_BAD file:///tmp/%zz",
        "URI_BAD file:///tmp/%ff%fe",
        "URI_BAD file:///tmp/a.txt?download=1",
        "URI_BAD file:///tmp/a.txt#frag",
        "URI_BAD file:///tmp/../etc/passwd",
        "URI_BAD file:///tmp/%2e%2e/etc/passwd",
        "URI_BAD file:///tmp/a%2Fb",
        "URI_BAD file:///tmp/a b.txt",
        "URI_BAD https://example.com/x",
        "URI_BAD oversized",
        "FILTERS glob=Text 1 mime=Plain 1",
        "PURE_OK",
    ]:
        assert needle in out, f"missing {needle!r} in pure output:\n{out}"
    assert "URI_OK file://evil" not in out
    print("pure URI decoding consumer passed")
    if not skip_aarch64 and os.uname().machine == "x86_64":
        qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        if qemu:
            run([str(compiler), "build", str(pkg), "--no-cache", "--release",
                 "--target", "aarch64-linux", "-o", str(exe)], expected=0)
            out = run([qemu, str(exe), "pure"], cwd=scratch, expected=0).stdout
            assert "PURE_OK" in out, out
            print("pure AArch64 consumer passed under QEMU")
        else:
            print("SKIP pure AArch64 consumer: no qemu-aarch64")
    return exe


_PORTAL_PROBE = (
    "import dbus, dbus.mainloop.glib, dbus.service; "
    "from gi.repository import GLib"
)


def _probe_portal_python(path):
    """Return None if `path` can run the mock portal, else a failure string."""
    try:
        result = subprocess.run([path, "-c", _PORTAL_PROBE],
                                capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"{type(exc).__name__}: {exc}"
    if result.returncode == 0:
        return None
    detail = (result.stderr or result.stdout).strip().splitlines()
    return detail[-1] if detail else f"exit {result.returncode}"


@functools.cache
def portal_python():
    """Prefer the harness interpreter, then try distribution bindings."""
    forced = os.environ.get("SWEAT_UI_PORTAL_PYTHON", "").strip()
    candidates = [forced] if forced else [sys.executable, "/usr/bin/python3", "python3"]
    failures = []
    for cand in dict.fromkeys(candidates):
        failure = _probe_portal_python(cand)
        if failure is None:
            return cand
        failures.append(f"{cand}: {failure}")
    raise AssertionError(
        "no interpreter can run the mock portal (dbus + GLib required); "
        "install the apt python3-dbus/python3-gi packages for the system "
        "python3 (CI: /usr/bin/python3) or set SWEAT_UI_PORTAL_PYTHON to "
        "one that can. Probe failures: " + "; ".join(failures))


def _read_text(path):
    try:
        return Path(path).read_text(errors="replace")
    except OSError:
        return ""


class PrivateBus:
    def __init__(self, scratch):
        self.scratch = scratch
        self.addr_file = scratch / "bus.addr"
        self.err_path = scratch / "bus.stderr.log"
        self.proc = None
        self.addr = ""

    def __enter__(self):
        self.err_path.write_text("")
        with open(self.err_path, "ab") as err:
            self.proc = subprocess.Popen(
                ["dbus-run-session", "--", "sh", "-c",
                 'printf %s "$DBUS_SESSION_BUS_ADDRESS" > "$1"; exec sleep 600',
                 "sh", str(self.addr_file)],
                stdout=err, stderr=subprocess.STDOUT,
                start_new_session=True)
        deadline = time.time() + 15
        while time.time() < deadline:
            if self.addr_file.exists() and self.addr_file.read_text().strip():
                self.addr = self.addr_file.read_text().strip()
                break
            if self.proc.poll() is not None:
                break
            time.sleep(0.05)
        if "dbus-" not in self.addr:
            stop_proc(self.proc)
            raise AssertionError(
                "private session bus never published an address "
                f"(dbus-run-session exit={self.proc.poll()}); stderr/stdout:\n"
                f"{_read_text(self.err_path)}")
        return self

    def __exit__(self, *exc):
        stop_proc(self.proc)
        return False

    def env(self):
        env = dict(os.environ)
        env["DBUS_SESSION_BUS_ADDRESS"] = self.addr
        # The mock portal and client must never reach for a real desktop:
        # the private address above is the only bus they can see, and no
        # display/session hints from the host environment leak through.
        for key in ("DISPLAY", "WAYLAND_DISPLAY", "XDG_CURRENT_DESKTOP",
                    "DBUS_SESSION_BUS_PID"):
            env.pop(key, None)
        return env


_counter = [0]


def read_events(log_path):
    events = []
    if log_path.exists():
        for line in log_path.read_text(errors="replace").splitlines():
            line = line.strip()
            if line:
                events.append(json.loads(line))
    return events


def start_mock(scratch, bus, mode, python=None):
    """Launch the independent mock portal; returns (proc, log_path, err_path).

    The mock's stdout/stderr are captured to err_path (never DEVNULL) so
    a startup failure -- e.g. ModuleNotFoundError under an interpreter
    without dbus -- is reported verbatim instead of timing out silently.
    """
    mock_py = python or portal_python()
    _counter[0] += 1
    log_path = scratch / f"mock-{_counter[0]}.jsonl"
    err_path = scratch / f"mock-{_counter[0]}.stderr.log"
    log_path.write_text("")
    err_path.write_text("")
    with open(err_path, "ab") as err:
        proc = subprocess.Popen(
            [mock_py, str(Path(__file__).resolve()), "--mock-portal", mode,
             str(log_path), str(scratch)],
            stdout=err, stderr=subprocess.STDOUT, env=bus.env(),
            start_new_session=True)
    deadline = time.time() + 15
    while time.time() < deadline:
        if any(e.get("event") == "ready" for e in read_events(log_path)):
            return proc, log_path, err_path
        if proc.poll() is not None:
            break
        time.sleep(0.05)
    stop_proc(proc)
    raise AssertionError(
        f"mock portal ({mode}) never became ready using {mock_py} "
        f"(harness interpreter: {sys.executable}); exit={proc.poll()}\n"
        f"--- mock stdout/stderr ---\n{_read_text(err_path)}\n"
        f"--- mock log ---\n{_read_text(log_path)}")


def stop_proc(proc):
    """Terminate a start_new_session process group; never leak it."""
    if proc is None or proc.poll() is not None:
        return
    # Every subprocess passed here was started as a new session leader.
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(proc.pid, sig)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=5)
            return
        except subprocess.TimeoutExpired:
            if sig == signal.SIGKILL:
                raise


def run_consumer(exe, mode, env, timeout=30):
    result = subprocess.run([str(exe), mode], capture_output=True, text=True,
                            timeout=timeout, env=env)
    return result.stdout + result.stderr, result.returncode


def scenario(scratch, bus, exe, mock_mode, consumer_mode, mock_scratch=None,
             python=None):
    """Run one mock+consumer pair on the private bus; return (output, events)."""
    proc, log_path, _err_path = start_mock(scratch, bus, mock_mode, python=python)
    try:
        out, _rc = run_consumer(exe, consumer_mode, bus.env())
    finally:
        stop_proc(proc)
    time.sleep(0.2)
    return out, read_events(log_path)


def find_event(events, name):
    for e in events:
        if e.get("event") == name:
            return e
    return None


def check_live(exe, scratch):
    # The live portal checks are never skipped: CI installs the dbus
    # package and the python3-dbus/python3-gi bindings for the system
    # interpreter, and a missing piece must fail loudly here (with the
    # probe output) rather than silently pass without a mock portal.
    if not shutil.which("dbus-run-session"):
        raise AssertionError(
            "live file-dialog checks require dbus-run-session on PATH "
            "(apt package: dbus); refusing to skip the private-bus "
            "portal scenarios")
    mock_py = portal_python()
    print(f"live file-dialog mock interpreter: {mock_py} "
          f"(harness interpreter: {sys.executable})")
    rogue_scratch = scratch / "rogue-case"
    rogue_scratch.mkdir()
    with PrivateBus(scratch) as bus:
        # --- happy open: exact wire format seen by the independent mock
        out, events = scenario(scratch, bus, exe, "happy_open", "open2")
        for needle in [
            "DIALOG_RESULT status=success response=0 ignored=0 paths=2 uris=2 choices=1",
            "FILTER_LABEL Text",
            "PATH /tmp/café notes.txt",
            "PATH /tmp/second.txt",
            "URI file:///tmp/caf%C3%A9%20notes.txt",
            "CHOICE encoding=utf8",
            "DIALOG_DONE",
        ]:
            assert needle in out, f"missing {needle!r}:\n{out}\n{events}"
        opened = find_event(events, "OpenFile")
        assert opened is not None, events
        assert opened["parent"] == "x11:4242", opened
        assert opened["title"] == "Pick a file", opened
        opts = opened["options"]
        assert opts["accept_label"] == "Open", opts
        assert opts["modal"] is True and opts["multiple"] is True and opts["directory"] is False, opts
        assert opts["filters"] == [["Text", [[0, "*.txt"], [0, "*.md"], [1, "text/plain"]]]], opts
        assert opts["current_filter"] == ["Text", [[0, "*.txt"], [0, "*.md"], [1, "text/plain"]]], opts
        tok = opts["handle_token"]
        assert isinstance(tok, str) and tok.startswith("sweat_fd_"), opts
        started = [ln for ln in out.splitlines() if ln.startswith("DIALOG_STARTED")]
        assert started and ("/" + tok) in started[0] and "token=" + tok in started[0], out
        print("happy open wire format passed")

        # --- happy save: no parent, current_name/current_folder as ay
        out, events = scenario(scratch, bus, exe, "happy_save", "save")
        assert "DIALOG_RESULT status=success response=0" in out, out
        assert "PATH /tmp/sweat-dialog-test/report.txt" in out, out
        saved = find_event(events, "SaveFile")
        assert saved is not None, events
        assert saved["parent"] == "", saved
        assert saved["title"] == "Save report", saved
        sopts = saved["options"]
        assert sopts["current_name"] == "report.txt", sopts
        assert bytes(sopts["current_folder"]) == b"/tmp/sweat-dialog-test\x00", sopts
        assert "multiple" not in sopts and "directory" not in sopts, sopts
        print("happy save wire format passed")

        # --- polling: a slow portal stays pending on the first try_poll
        out, _events = scenario(scratch, bus, exe, "slow", "open-slow")
        assert "POLL1 status=pending ignored=0" in out, out
        assert "DIALOG_RESULT status=success" in out and "PATH /tmp/slow.txt" in out, out
        print("pollable slow response passed")

        # --- one-shot convenience API
        out, _events = scenario(scratch, bus, exe, "happy_single", "open-oneshot")
        assert "DIALOG_RESULT status=success" in out and "PATH /tmp/genuine.txt" in out, out
        print("one-shot open_file passed")

        # --- user cancellation and abnormal end
        out, _e = scenario(scratch, bus, exe, "cancelled", "open")
        assert "DIALOG_RESULT status=cancelled response=1" in out and " paths=0" in out, out
        out, _e = scenario(scratch, bus, exe, "ended", "open")
        assert "DIALOG_RESULT status=ended response=2" in out, out
        print("cancelled/ended responses passed")

        # --- timeout: client must close the request
        out, events = scenario(scratch, bus, exe, "never", "open-timeout")
        assert "DIALOG_RESULT status=timeout" in out, out
        started = [ln for ln in out.splitlines() if ln.startswith("DIALOG_STARTED")]
        assert started, out
        req_path = started[0].split("path=", 1)[1].split(" ")[0]
        closed = find_event(events, "close")
        assert closed is not None and closed["path"] == req_path, (closed, req_path, events)
        print("timeout closes the portal request passed")

        # --- rogue sender racing the genuine portal
        proc, log_path, _mock_err = start_mock(rogue_scratch, bus, "rogue_first",
                                               python=mock_py)
        rogue_err_path = rogue_scratch / "rogue.stderr.log"
        rogue = None
        try:
            with open(rogue_err_path, "wb") as rogue_err:
                rogue = subprocess.Popen(
                    [mock_py, str(Path(__file__).resolve()), "--rogue",
                     str(rogue_scratch / "request_path.txt"), str(rogue_scratch / "rogue_done.txt")],
                    stdout=rogue_err, stderr=subprocess.STDOUT, env=bus.env(),
                    start_new_session=True)
            out, _rc = run_consumer(exe, "open-rogue", bus.env())
        finally:
            stop_proc(rogue)
            stop_proc(proc)
        time.sleep(0.2)
        rogue_out = _read_text(rogue_err_path)
        assert "ROGUE_SEEN ignored=1" in out, f"{out}\n--- rogue stdout/stderr ---\n{rogue_out}"
        assert "DIALOG_RESULT status=success" in out and "PATH /tmp/genuine.txt" in out, (
            f"{out}\n--- rogue stdout/stderr ---\n{rogue_out}")
        assert "/tmp/rogue.txt" not in out, out
        print("rogue Response signal rejected, genuine response accepted")

        # --- invalid options are rejected before any portal call
        out, events = scenario(scratch, bus, exe, "happy_single", "badopts")
        assert "DIALOG_START_FAIL file_dialog: invalid options:" in out, out
        assert find_event(events, "OpenFile") is None and find_event(events, "SaveFile") is None, events
        print("invalid options rejected client-side passed")

        # --- malicious / malformed portal replies
        malicious = [
            ("malicious", "bad_uri_relative", "open"),
            ("malicious", "bad_uri_host", "open"),
            ("malicious", "bad_uri_escape", "open"),
            ("malicious", "bad_uri_utf8", "open"),
            ("malicious", "bad_uri_query", "open"),
            ("malicious", "bad_uri_oversized", "open"),
            ("malicious", "success_no_uris", "open"),
            ("malicious", "success_empty_uris", "open"),
            ("malicious", "bad_response_code", "open"),
            ("malicious", "bad_variant", "open"),
            ("malicious", "wrong_sig", "open"),
            ("malicious", "multi_when_single", "open"),
            ("malicious", "save_two_uris", "save"),
        ]
        for _tag, mock_mode, consumer_mode in malicious:
            out, _events = scenario(scratch, bus, exe, mock_mode, consumer_mode)
            assert "DIALOG_RESULT status=invalid_response" in out, (mock_mode, out)
            assert "PATH " not in out, (mock_mode, out)
            print(f"malicious reply rejected: {mock_mode}")

        # --- wrong Request handle returned by the portal
        out, _events = scenario(scratch, bus, exe, "wrong_handle", "open")
        assert "DIALOG_START_FAIL file_dialog: invalid request path:" in out, out
        assert "DIALOG_STARTED" not in out, out
        print("wrong request handle rejected passed")

        # --- no portal service on the bus: explicit failure, no activation
        out, rc = run_consumer(exe, "available", bus.env())
        assert "PORTAL_AVAILABLE false" in out, out
        out, rc = run_consumer(exe, "open", bus.env())
        assert "DIALOG_START_FAIL file_dialog: no portal service:" in out, out
        out, rc = run_consumer(exe, "open-oneshot", bus.env())
        assert "DIALOG_RESULT status=no_service" in out, out
        # --- and no session bus at all
        env = bus.env()
        env.pop("DBUS_SESSION_BUS_ADDRESS", None)
        out, rc = run_consumer(exe, "open", env)
        assert "DIALOG_CONNECT_FAIL file_dialog: DBUS_SESSION_BUS_ADDRESS is not set" in out, out
        print("explicit no-service / no-bus failures passed")


def main():
    argv = sys.argv[1:]
    if "--mock-portal" in argv:
        i = argv.index("--mock-portal")
        run_mock_portal(argv[i + 1], argv[i + 2], argv[i + 3])
        return
    if "--rogue" in argv:
        i = argv.index("--rogue")
        run_rogue(argv[i + 1], argv[i + 2])
        return
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=ROOT / "build/sweat-stage2")
    parser.add_argument("--skip-aarch64", action="store_true")
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.is_file(), compiler
    with tempfile.TemporaryDirectory(prefix="sweat-ui-file-dialog-") as tmp:
        scratch = Path(tmp)
        exe = check_pure(compiler, scratch, args.skip_aarch64)
        check_live(exe, scratch)
    print("UI_FILE_DIALOG_TESTS_OK")


if __name__ == "__main__":
    main()
