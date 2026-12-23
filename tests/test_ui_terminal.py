#!/usr/bin/env python3
"""Real-PTY regression tests for the zero-libc terminal surface (SWT-095).

Builds a small Sweat probe against packages/sweat-ui (terminal,
terminal_settings, terminal_tty) and drives it through an actual pseudo
terminal: raw-mode shutdown and Ctrl-C/Escape cleanup, write failure
when the master disappears, unbounded partial paste and escape floods,
hostile winsizes/dimensions, and hostile input bytes. Python standard
library only.

Usage: python3 tests/test_ui_terminal.py [--compiler ./build/sweat-stage2]
"""

import argparse
import fcntl
import os
import pty
import select
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

PROBE_SOURCE = r"""
module termprobe.main

use std.env (args)
use std.io (eprintln)
use std.os (termios_get)
use std.rt (exit, to_usize)
use sweat_ui.terminal (TermBuffer, TermKey, TermTheme)
use sweat_ui.terminal_settings (TermSettingRow, TermSettingsView,
  SET_ACT_ACTIVATE, SET_ACT_EDIT_COMMIT, SET_ACT_QUIT, SET_ACT_CANCEL)
use sweat_ui.terminal_tty (TermSession)

fn present_or_die(inout session: TermSession, ref buf: TermBuffer) io -> Unit {
  match session.present(buf) {
    .ok(_) {}
    .err(_) {
      eprintln("PRESENT_ERR")
      session.close()
      exit(3i32)
    }
  }
}

fn settings_mode(cols_arg: USize, rows_arg: USize) io -> Unit {
  var session = TermSession.open() else panic("not a tty")
  var cols = cols_arg
  var rows = rows_arg
  if cols == 0usize { cols = session.cols }
  if rows == 0usize { rows = session.rows }
  let esc = String.from_byte(27u8)
  let bel = String.from_byte(7u8)
  var model: List[TermSettingRow] = List.empty()
  model.push(TermSettingRow.toggle(1u32, "Wi-Fi", false))
  model.push(TermSettingRow.text_row(2u32,
    "Hostile " + esc + "[31mEVIL" + esc + "]0;pwn" + bel,
    esc + "[31m" + "漢字" + esc + "[0m"))
  model.push(TermSettingRow.choice(3u32, "Theme", "dark"))
  var view = TermSettingsView.new()
  let theme = TermTheme.dark()
  var buf = TermBuffer.new(cols, rows)
  var iter = 0
  loop {
    iter += 1
    if iter > 300000 { break }
    if session.ended() { break }
    view.draw(inout buf, model, "Settings", theme)
    present_or_die(inout session, buf)
    let key = session.poll_key(50i32) else { continue }
    match key {
      .some(k) {
        let act = view.handle_key(model, k)
        if act.kind == SET_ACT_QUIT || act.kind == SET_ACT_CANCEL { break }
        if act.kind == SET_ACT_ACTIVATE && act.id == 1u32 {
          model[0usize].checked = !model[0usize].checked
        }
        if act.kind == SET_ACT_EDIT_COMMIT && act.id == 2u32 {
          model[1usize].value = act.text
        }
        match k {
          .resize(cols: c, rows: r) { buf = TermBuffer.new(to_usize(c), to_usize(r)) }
          _ {}
        }
      }
      .none { if session.ended() { break } }
    }
  }
  session.close()
}

fn writefail_mode() io -> Unit {
  let before = termios_get(0i32) else panic("termios_get before failed")
  var session = TermSession.open() else panic("not a tty")
  let theme = TermTheme.dark()
  var buf = TermBuffer.new(80usize, 24usize)
  buf.clear(theme.normal())
  buf.draw_box(0usize, 0usize, 80usize, 24usize, theme.border())
  let flip_a = buf.write_text(2usize, 2usize, "FAILMODE A", theme.normal())
  let _ = flip_a
  eprintln("READY")
  var flip = false
  var iter = 0
  loop {
    iter += 1
    if iter > 1000000 { break }
    flip = !flip
    let cell = if flip { "A" } else { "B" }
    let _ = buf.write_text(13usize, 2usize, cell, theme.normal())
    match session.present(buf) {
      .ok(_) {}
      .err(_) {
        eprintln("PRESENT_ERR")
        session.close()
        match termios_get(0i32) {
          .ok(now) {
            if now.c_lflag == before.c_lflag && now.c_iflag == before.c_iflag {
              eprintln("TERMIOS_RESTORED")
            } else { eprintln("TERMIOS_STILL_RAW") }
          }
          .err(_) { eprintln("TERMIOS_GET_ERR") }
        }
        exit(3i32)
      }
    }
  }
  session.close()
}

// The pty output buffer is pre-filled and stdout is nonblocking, so
// open()'s very first write fails with EAGAIN. open() must restore the
// termios it saved before failing; the probe verifies from the inside.
fn openfail_mode() io -> Unit {
  match termios_get(0i32) {
    .ok(before) {
      match TermSession.open() {
        .ok(s) {
          var session = s
          session.close()
          eprintln("OPEN_OK")
          exit(0i32)
        }
        .err(_) {
          eprintln("OPEN_ERR")
          match termios_get(0i32) {
            .ok(now) {
              if now.c_lflag == before.c_lflag && now.c_iflag == before.c_iflag {
                eprintln("TERMIOS_RESTORED")
              } else { eprintln("TERMIOS_STILL_RAW") }
            }
            .err(_) { eprintln("TERMIOS_GET_ERR") }
          }
          exit(4i32)
        }
      }
    }
    .err(_) {
      eprintln("TERMIOS_GET_ERR")
      exit(5i32)
    }
  }
}

fn main() io {
  let argv = args()
  if argv.len() < 2usize { panic("mode required") }
  let mode = argv[1usize]
  if mode == "settings" {
    var cols = 80usize
    var rows = 24usize
    if argv.len() >= 4usize {
      match argv[2usize].parse_int() { .some(v) { cols = to_usize(v) } .none {} }
      match argv[3usize].parse_int() { .some(v) { rows = to_usize(v) } .none {} }
    }
    settings_mode(cols, rows)
  } else if mode == "writefail" {
    writefail_mode()
  } else if mode == "openfail" {
    openfail_mode()
  } else {
    panic("unknown mode")
  }
}
"""


def run(command, cwd=ROOT, timeout=180):
    result = subprocess.run(
        [str(x) for x in command], cwd=cwd, capture_output=True,
        text=True, timeout=timeout,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout


class PtyProc:
    """Child on a fresh pty slave; parent keeps master+slave fds."""

    def __init__(self, argv, winsize=(24, 80)):
        self.master, self.slave = pty.openpty()
        rows, cols = winsize
        fcntl.ioctl(self.slave, termios.TIOCSWINSZ,
                    struct.pack("HHHH", rows, cols, 0, 0))
        self.termios_before = termios.tcgetattr(self.slave)
        self.proc = subprocess.Popen(
            argv, stdin=self.slave, stdout=self.slave,
            stderr=subprocess.PIPE, start_new_session=True,
            restore_signals=False, close_fds=True,
        )
        os.set_blocking(self.master, False)
        self.out = bytearray()
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.master_closed = False
        self.reader = threading.Thread(target=self._read_loop, daemon=True)
        self.reader_started = True
        self.reader.start()

    def _read_loop(self):
        while not self.stop.is_set():
            try:
                ready, _, _ = select.select([self.master], [], [], 0.05)
            except (OSError, ValueError):
                break
            if not ready:
                continue
            try:
                chunk = os.read(self.master, 65536)
            except BlockingIOError:
                continue
            except OSError:
                break
            if not chunk:
                break
            with self.lock:
                self.out += chunk

    def snapshot(self):
        with self.lock:
            return bytes(self.out)

    def wait_for(self, needle, timeout=15.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if needle in self.snapshot():
                return True
            if self.proc.poll() is not None:
                return needle in self.snapshot()
            time.sleep(0.02)
        return needle in self.snapshot()

    def wait_idle(self, quiet=0.8, timeout=60.0, min_wait=0.3):
        deadline = time.time() + timeout
        started = time.time()
        last_len = -1
        last_change = time.time()
        while time.time() < deadline:
            n = len(self.snapshot())
            if n != last_len:
                last_len = n
                last_change = time.time()
            if time.time() - started >= min_wait and time.time() - last_change >= quiet:
                return True
            if self.proc.poll() is not None:
                return True
            time.sleep(0.05)
        return False

    def send(self, data, timeout=60.0):
        view = memoryview(data)
        deadline = time.time() + timeout
        while view:
            try:
                n = os.write(self.master, view[:65536])
                view = view[n:]
                continue
            except BlockingIOError:
                pass
            if time.time() > deadline:
                raise AssertionError("timed out writing to pty master")
            select.select([], [self.master], [], 0.1)

    def termios_now(self):
        return termios.tcgetattr(self.slave)

    def raw_mode_active(self):
        lflag = self.termios_now()[3]
        return not (lflag & termios.ICANON) and not (lflag & termios.ECHO)

    def assert_termios_restored(self):
        before = self.termios_before
        after = self.termios_now()
        # flags + cc must round-trip exactly; speed fields are derived.
        for idx in (0, 1, 2, 3, 6):
            assert before[idx] == after[idx], (
                f"termios field {idx} not restored: {before[idx]!r} != {after[idx]!r}")

    def close_master(self):
        if not self.master_closed:
            self.master_closed = True
            self.stop.set()
            if self.reader_started:
                self.reader.join(timeout=2)
            try:
                os.close(self.master)
            except OSError:
                pass

    def finish(self, timeout=20.0):
        try:
            rc = self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)
            raise AssertionError(f"probe did not exit within {timeout}s")
        # Stop the reader but keep master+slave open: tcgetattr on the
        # slave fails with EIO once the master is closed, and callers
        # verify termios restoration after finish(). cleanup() closes.
        self.stop.set()
        if self.reader_started:
            self.reader.join(timeout=2)
        stderr = self.proc.stderr.read() if self.proc.stderr else b""
        return rc, stderr

    def cleanup(self):
        if self.proc.poll() is None:
            self.proc.kill()
            try:
                self.proc.wait(timeout=5)
            except Exception:
                pass
        self.close_master()
        for fd in (self.slave,):
            try:
                os.close(fd)
            except OSError:
                pass


def start(binary, mode_args, winsize=(24, 80)):
    return PtyProc([binary, *mode_args], winsize=winsize)


def test_ctrl_c_cleanup_and_toggle(binary):
    proc = start(binary, ["settings", "80", "24"])
    try:
        assert proc.wait_for(b"Settings"), proc.snapshot()[:500]
        assert proc.raw_mode_active(), "raw mode not active during run"
        proc.send(b"\r")
        # Diff rendering emits only the changed cell (" " -> "x"),
        # so "[x]" itself never appears contiguously in the byte stream.
        assert proc.wait_for(b"x]"), "toggle did not flip on Enter"
        proc.send(b"\x03")  # Ctrl-C byte in raw mode
        rc, stderr = proc.finish(timeout=15)
        assert rc == 0, (rc, stderr)
        assert b"\x1b[?1049l" in proc.snapshot(), "alternate screen not left"
        assert b"PRESENT_ERR" not in stderr
        proc.assert_termios_restored()
    finally:
        proc.cleanup()
    print("ctrl-c cleanup + toggle: ok")


def test_escape_cancel_cleanup(binary):
    proc = start(binary, ["settings", "40", "12"], winsize=(12, 40))
    try:
        assert proc.wait_for(b"Settings"), proc.snapshot()[:500]
        assert proc.raw_mode_active()
        proc.send(b"\x1b")  # lone ESC: flushed on poll timeout -> Cancel
        rc, stderr = proc.finish(timeout=15)
        assert rc == 0, (rc, stderr)
        assert b"\x1b[?1049l" in proc.snapshot()
        proc.assert_termios_restored()
    finally:
        proc.cleanup()
    print("escape cancel cleanup (40x12): ok")


def test_hostile_dimensions(binary):
    cases = [
        # (argv dims, winsize rows x cols, needle or None)
        (["settings", "0", "0"], (24, 80), b"Settings"),      # autodims from winsize
        (["settings", "1", "1"], (24, 80), b"\x1b[?1049h"),   # degenerate 1x1
        (["settings", "99999", "99999"], (24, 80), b"Settings"),  # clamped to max
        (["settings", "0", "0"], (0, 0), b"Settings"),        # winsize 0 -> fallback
        (["settings", "0", "0"], (65535, 65535), b"Settings"),  # huge winsize -> clamped buffer
    ]
    for argv, winsize, needle in cases:
        proc = start(binary, argv, winsize=winsize)
        try:
            assert proc.wait_for(needle, timeout=20), (argv, winsize, proc.snapshot()[:300])
            assert proc.raw_mode_active(), (argv, winsize)
            proc.send(b"\x03")
            rc, stderr = proc.finish(timeout=20)
            assert rc == 0, (argv, winsize, rc, stderr)
            assert b"\x1b[?1049l" in proc.snapshot(), (argv, winsize)
            proc.assert_termios_restored()
        finally:
            proc.cleanup()
    print("hostile dimensions: ok")


def test_write_failure(binary):
    proc = start(binary, ["writefail"])
    try:
        assert proc.wait_for(b"FAILMODE", timeout=15), proc.snapshot()[:300]
        assert proc.raw_mode_active()
        # Master disappears mid-stream: writes fail, probe must report
        # PRESENT_ERR, close (restoring termios), exit 3 -- not hang/crash.
        proc.close_master()
        rc = proc.proc.wait(timeout=20)
        stderr = proc.proc.stderr.read() if proc.proc.stderr else b""
        assert rc == 3, (rc, stderr)
        assert b"PRESENT_ERR" in stderr, stderr
        # With the master gone, TCGETS fails with EIO from both sides,
        # so post-hangup termios state is unobservable by construction;
        # the probe reports TERMIOS_GET_ERR after its close() restore
        # attempt. (Restoration itself is verified with the master open
        # in the Ctrl-C, Escape, and initial-write-failure scenarios.)
        assert b"TERMIOS_RESTORED" in stderr or b"TERMIOS_GET_ERR" in stderr, stderr
        try:
            os.close(proc.slave)
        except OSError:
            pass
    finally:
        proc.cleanup()
    print("write failure on master close: ok")


def test_unbounded_partial_paste(binary):
    proc = start(binary, ["settings", "80", "24"])
    try:
        assert proc.wait_for(b"Settings")
        proc.send(b"\x1b[B")   # focus text row
        proc.send(b"\r")       # begin editing
        proc.wait_idle(quiet=0.5, timeout=10)
        unit = b"A" * 1000 + b"\x1b[31mEVIL\x1b]0;pwn\x07"
        payload = unit * 260   # ~264 KiB: exceeds the 256 KiB pending cap
        proc.send(b"\x1b[200~" + payload + b"\x1b[201~")
        assert proc.wait_idle(quiet=1.0, timeout=90), "probe stuck on unbounded paste"
        proc.send(b"\r")       # commit whatever was accepted
        proc.wait_idle(quiet=0.8, timeout=30)
        proc.send(b"\x03")
        rc, stderr = proc.finish(timeout=30)
        assert rc == 0, (rc, stderr[:500])
        out = proc.snapshot()
        assert b"\x1b[31m" not in out, "paste injected a CSI color sequence"
        assert b"\x1b]0;" not in out, "paste injected an OSC sequence"
        assert b"PRESENT_ERR" not in stderr
        proc.assert_termios_restored()
    finally:
        proc.cleanup()
    print("unbounded partial paste: ok")


def test_oversize_paste_tail_discarded(binary):
    # Regression: an over-cap paste is delivered once (truncated) and the
    # remaining pasted bytes are discarded up to ESC[201~ instead of being
    # re-decoded as keystrokes. The tail here is ~266 KiB past the cap and
    # ends with a pasted Ctrl-C + Down past the cap: interpreting the tail
    # as keys would flood one huge redraw per key (starving the genuine
    # Ctrl-C queued after the terminator) and the pasted Ctrl-C itself
    # would act as Quit. The terminator is also split across writes.
    proc = start(binary, ["settings", "80", "24"])
    try:
        assert proc.wait_for(b"Settings")
        proc.send(b"\x1b[B")   # focus text row
        proc.send(b"\r")       # begin editing
        proc.wait_idle(quiet=0.5, timeout=10)
        unit = b"A" * 1000 + b"\x1b[31mEVIL\x1b]0;pwn\x07"
        payload = unit * 520   # ~528 KiB: ~266 KiB of tail past the 256 KiB cap
        proc.send(b"\x1b[200~" + payload + b"\x03\x1b[B" + b"\x1b[20")
        time.sleep(0.3)        # let the partial terminator land in the carry
        proc.send(b"1~")       # completes ESC[201~
        assert proc.wait_idle(quiet=1.0, timeout=30), "probe stuck on oversize paste tail"
        assert proc.proc.poll() is None, "pasted Ctrl-C past the cap acted as Quit"
        proc.send(b"\r\x03")   # commit, then a genuine Ctrl-C after the terminator
        rc, stderr = proc.finish(timeout=30)
        assert rc == 0, (rc, stderr[:500])
        out = proc.snapshot()
        assert b"\x1b[31m" not in out, "paste injected a CSI color sequence"
        assert b"\x1b]0;" not in out, "paste injected an OSC sequence"
        assert b"\x1b[?1049l" in out, "alternate screen not left"
        assert b"PRESENT_ERR" not in stderr
        proc.assert_termios_restored()
    finally:
        proc.cleanup()
    print("oversize paste tail discarded (split terminator): ok")


def test_unbounded_partial_escape(binary):
    proc = start(binary, ["settings", "80", "24"])
    try:
        assert proc.wait_for(b"Settings")
        proc.send(b"\x1b[" + b"9" * 270000)  # CSI params never terminated
        assert proc.wait_idle(quiet=1.0, timeout=90), "probe stuck on partial escape flood"
        proc.send(b"A")       # terminate any surviving sequence
        proc.send(b"\x03")    # then Ctrl-C must still quit cleanly
        rc, stderr = proc.finish(timeout=30)
        assert rc == 0, (rc, stderr[:500])
        assert b"PRESENT_ERR" not in stderr
        proc.assert_termios_restored()
    finally:
        proc.cleanup()
    print("unbounded partial escape: ok")


def test_hostile_bytes(binary):
    proc = start(binary, ["settings", "40", "12"], winsize=(12, 40))
    try:
        assert proc.wait_for(b"Settings")
        garbage = (
            b"\xff\xfe\x80\x00\x01\x02\x7f"
            + b"\x1b[<99999999999999999999999999;1;1M"   # saturating mouse params
            + b"\x1b[999999999999999999999999999999999999999999A"  # saturating CSI
            + b"\x1b]8;;http://evil.example\x07"        # terminated OSC
            + bytes([0x9B]) + b"31m"                     # raw C1 CSI byte
            + b"\x1b[200~unterminated paste:"
            + b"\x1b[201~"                               # immediately terminated
        )
        proc.send(garbage)
        proc.send(b"\x1b[H")   # Home -> first row (toggle) regardless of garbage focus moves
        proc.send(b"\r")       # activate toggle
        assert proc.wait_for(b"x]", timeout=20), "toggle did not flip after hostile bytes"
        out = proc.snapshot()
        assert b"EVIL" in out, "hostile label from model not visible literally"
        assert b"\x1b[31m" not in out
        assert b"\x1b]8" not in out
        proc.send(b"\x03")
        rc, stderr = proc.finish(timeout=20)
        assert rc == 0, (rc, stderr[:500])
        assert b"PRESENT_ERR" not in stderr
        proc.assert_termios_restored()
    finally:
        proc.cleanup()
    print("hostile bytes: ok")


def test_initial_write_failure(binary):
    # stdout is a read-only slave fd: isatty and termios_set_raw succeed
    # (ioctls work), but open()'s very first write fails with EBADF.
    # open() must restore the saved termios before failing instead of
    # leaking a half-open raw-mode session (active=false must not skip
    # cleanup). The master stays open so both sides can verify termios.
    master, slave = pty.openpty()
    proc = None
    rdonly = None
    try:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        before = termios.tcgetattr(slave)
        rdonly = os.open(os.ttyname(slave), os.O_RDONLY)
        proc = subprocess.Popen(
            [binary, "openfail"], stdin=slave, stdout=rdonly,
            stderr=subprocess.PIPE, start_new_session=True,
            restore_signals=False, close_fds=True,
        )
        os.close(rdonly)
        rdonly = None
        rc = proc.wait(timeout=20)
        stderr = proc.stderr.read()
        assert rc == 4, (rc, stderr)
        assert b"OPEN_ERR" in stderr, stderr
        assert b"TERMIOS_RESTORED" in stderr, stderr
        assert b"TERMIOS_STILL_RAW" not in stderr, stderr
        after = termios.tcgetattr(slave)
        for idx in (0, 1, 2, 3, 6):
            assert before[idx] == after[idx], f"termios field {idx} not restored"
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        for fd in (rdonly, master, slave):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
    print("initial write failure cleanup: ok")


def test_eof_hup(binary):
    proc = start(binary, ["settings", "80", "24"])
    try:
        assert proc.wait_for(b"Settings")
        proc.close_master()  # hangup: POLLHUP + EOF on the child's stdin
        rc = proc.proc.wait(timeout=20)
        stderr = proc.proc.stderr.read() if proc.proc.stderr else b""
        assert rc == 0, (rc, stderr)
        assert b"PRESENT_ERR" not in stderr, stderr
    finally:
        proc.cleanup()
    print("EOF/HUP via ended(): ok")


def test_tiny_sizes_pty(binary):
    cases = [(1, 1), (2, 2), (3, 3), (4, 4), (5, 5), (8, 8), (3, 8), (8, 3)]
    for cols, rows in cases:
        proc = start(binary, ["settings", str(cols), str(rows)], winsize=(rows, cols))
        try:
            # Titles ellipsize below 10 cols; alt-screen entry is the
            # size-independent "session is up" needle.
            assert proc.wait_for(b"\x1b[?1049h", timeout=15), (cols, rows, proc.snapshot()[:200])
            proc.wait_idle(quiet=0.4, timeout=10)
            proc.send(b"\x03")
            rc, stderr = proc.finish(timeout=15)
            assert rc == 0, (cols, rows, rc, stderr)
            proc.assert_termios_restored()
        finally:
            proc.cleanup()
    print("tiny PTY sizes 1..8 subset: ok")


def test_no_tty(binary):
    result = subprocess.run(
        [binary, "settings"], stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15,
    )
    assert result.returncode != 0, result.stdout[-300:]
    assert b"not a tty" in result.stderr, result.stderr[-500:]
    print("no-tty refusal: ok")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    args = parser.parse_args()
    compiler = args.compiler.resolve()
    (ROOT / "build").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="sweat-ui-terminal-test-", dir=ROOT / "build") as directory:
        work = Path(directory)
        package = work / "termprobe"
        (package / "src").mkdir(parents=True)
        (package / "sweat.json").write_text(
            '{"name":"termprobe","src":"src","dependencies":'
            f'{{"sweat_ui":{{"path":"{ROOT / "packages/sweat-ui"}"}}}}}}'
        )
        (package / "src" / "main.swt").write_text(PROBE_SOURCE)
        binary = work / "termprobe-bin"
        run([compiler, "build", package, "--no-cache", "-o", binary])

        test_no_tty(binary)
        test_ctrl_c_cleanup_and_toggle(binary)
        test_escape_cancel_cleanup(binary)
        test_hostile_dimensions(binary)
        test_write_failure(binary)
        test_initial_write_failure(binary)
        test_eof_hup(binary)
        test_tiny_sizes_pty(binary)
        test_hostile_bytes(binary)
        test_unbounded_partial_escape(binary)
        test_unbounded_partial_paste(binary)
        test_oversize_paste_tail_discarded(binary)
    print("UI_TERMINAL_TESTS_OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
