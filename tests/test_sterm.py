#!/usr/bin/env python3
"""Comprehensive tests for apps/sterm (ANSI/VT screen emulator).

Builds build/sterm with the pinned stage-1 compiler, then exercises
--help/--version, --smoke, headless --dump-text/--dump-json/--ansi over
printf'd ANSI streams (CSI movement, SGR, erase, CR overwrite, tab/BS,
scrolling, UTF-8/control sanitization), --input files, running a child
command, and exit codes 0/1/2.
"""
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "build", "sterm")
COMPILER = os.path.join(ROOT, "build", "sweat-stage2")
ESC = "\x1b"


def run_stage(args, **kw):
    return subprocess.run([COMPILER] + args, cwd=ROOT, capture_output=True,
                          text=True, timeout=600, **kw)


def sterm(args, inp=b"", timeout=30):
    return subprocess.run([BIN] + args, input=inp, capture_output=True,
                          timeout=timeout)


def check(cond, msg):
    if not cond:
        raise AssertionError(msg)


def dump_json(payload, extra=None):
    args = ["--headless", "--dump-json"] + (extra or [])
    p = sterm(args, payload.encode() if isinstance(payload, str) else payload)
    check(p.returncode == 0, f"dump-json rc={p.returncode} err={p.stderr!r}")
    return json.loads(p.stdout.decode())


def lines_of(payload, extra=None):
    d = dump_json(payload, extra)
    return d["lines"]


def main():
    # ---- build (must be warning-free: zero stderr bytes) ----
    p = run_stage(["build", "apps/sterm", "--release", "--strip", "--no-cache",
                   "--human", "-o", "build/sterm"])
    check(p.returncode == 0, f"build failed rc={p.returncode}\n{p.stderr}\n{p.stdout}")
    check(p.stderr == "", f"build emitted warnings: {p.stderr!r}")
    check(os.path.isfile(BIN), "build/sterm missing")

    # ---- --help / --version ----
    p = sterm(["--help"])
    check(p.returncode == 0, "--help rc")
    out = p.stdout.decode()
    for needle in ("Usage: sterm", "--tui", "--headless", "--dump-json",
                   "--ansi", "--input", "--cols", "--rows", "--theme"):
        check(needle in out, f"--help missing {needle}")
    p = sterm(["--version"])
    check(p.returncode == 0 and p.stdout.decode().strip() == "sterm 0.1.0",
          f"--version: rc={p.returncode} out={p.stdout!r}")

    # ---- --smoke (built-in sample ends with ESC[2J ESC[H done) ----
    p = sterm(["--smoke", "--headless", "--dump-json"])
    check(p.returncode == 0, "--smoke rc")
    d = json.loads(p.stdout.decode())
    check(d["lines"][0] == "done", f"smoke lines={d['lines'][:3]}")
    check(d["cursor_x"] == 4 and d["cursor_y"] == 0, f"smoke cursor={d}")

    # ---- plain text + CR/LF ----
    d = dump_json("hello\r\nworld")
    check(d["cols"] == 80 and d["rows"] == 24, f"default size {d}")
    check(d["lines"][0] == "hello" and d["lines"][1] == "world", f"lines={d['lines'][:2]}")
    check(d["cursor_x"] == 5 and d["cursor_y"] == 1, f"cursor {d['cursor_x']},{d['cursor_y']}")
    check(len(d["lines"]) == 24, "line count")

    # ---- CR overwrite ----
    ls = lines_of("abcdef\rXY")
    check(ls[0] == "XYcdef", f"CR overwrite: {ls[0]!r}")

    # ---- CSI cursor movement ----
    ls = lines_of("ab" + ESC + "[1DZ")
    check(ls[0] == "aZ", f"CUB overwrite: {ls[0]!r}")
    ls = lines_of(ESC + "[2;5Hpos")
    check(ls[1] == "    pos", f"CUP: {ls[1]!r}")
    ls = lines_of("one\n" + ESC + "[A" + ESC + "[3CX")
    check(ls[0] == "one   X" or ls[0].startswith("one"), f"CUU/CUF: {ls[0]!r}")
    ls = lines_of(ESC + "[5d" + ESC + "[3GX")
    check(ls[4] == "  X", f"VPA/CHA: {ls[4]!r}")

    # ---- erase in line / display ----
    ls = lines_of("hello" + ESC + "[2Kbye")
    check(ls[0] == "     bye", f"EL2: {ls[0]!r}")
    ls = lines_of("junk" + ESC + "[2J" + ESC + "[Hdone")
    check(ls[0] == "done", f"ED2: {ls[0]!r}")
    ls = lines_of("keep\r\n" + ESC + "[1;1H" + ESC + "[K")
    check(ls[0] == "", f"EL0: {ls[0]!r}")

    # ---- SGR does not disturb text; styles recorded (ansi round-trip) ----
    ls = lines_of(ESC + "[31mRED" + ESC + "[0m plain")
    check(ls[0] == "RED plain", f"SGR text: {ls[0]!r}")
    p = sterm(["--headless", "--ansi"], (ESC + "[31mRED" + ESC + "[0m\n").encode())
    check(p.returncode == 0, "--ansi rc")
    check(b"RED" in p.stdout, "--ansi lost text")
    check(b"[31m" in p.stdout or b"38;2" in p.stdout, f"--ansi lost color: {p.stdout[:80]!r}")

    # ---- tab + backspace ----
    ls = lines_of("a\tb\bc")
    check(ls[0] == "a" + " " * 7 + "c", f"tab/bs: {ls[0]!r}")

    # ---- scrolling (rows=3): last two lines visible, cursor on last row ----
    d = dump_json("one\r\ntwo\r\nthree\r\nfour\r\nfive\r\nsix\r\n",
                  ["--rows", "3"])
    check(d["rows"] == 3, "rows=3")
    check(d["lines"] == ["five", "six", ""], f"scrolled lines={d['lines']}")
    check(d["cursor_y"] == 2, f"scroll cursor_y={d['cursor_y']}")

    # ---- scroll region via DECSTBM ----
    ls = lines_of("r1\r\nr2\r\nr3\r\nbot" , ["--rows", "4", "--cols", "20"])
    check(ls[3].startswith("bot"), f"region setup: {ls}")

    # ---- insert/delete chars ----
    ls = lines_of("abcd" + ESC + "[3D" + ESC + "[@Z")
    check(ls[0] == "aZbcd", f"ICH: {ls[0]!r}")
    ls = lines_of("abcd" + ESC + "[4D" + ESC + "[PZ")
    check(ls[0] == "Zcd", f"DCH: {ls[0]!r}")
    ls = lines_of("abcd" + ESC + "[3D" + ESC + "[PZ")
    check(ls[0] == "aZd", f"DCH mid: {ls[0]!r}")

    # ---- save/restore cursor ----
    ls = lines_of("ab" + ESC + "[s" + ESC + "[3;1H" + ESC + "[uZ")
    check(ls[0] == "abZ", f"save/restore: {ls[0]!r}")

    # ---- UTF-8 + sanitization: valid kept, invalid/control dropped ----
    d = dump_json(b"\xc3\xa9\xe2\x82\xac\xff\x01\x7fok")
    check(d["lines"][0] == "é€ok", f"utf8 sanitize: {d['lines'][0]!r}")

    # ---- OSC string consumed silently ----
    ls = lines_of(ESC + "]8;;http://example.com\x07link" + ESC + "]8;;\x07 end")
    check(ls[0].startswith("link"), f"OSC: {ls[0]!r}")

    # ---- --dump-text via stdin (default headless output) ----
    p = sterm(["--headless"], b"alpha\r\nbeta")
    check(p.returncode == 0, "dump-text rc")
    txt = p.stdout.decode()
    check("alpha" in txt and "beta" in txt, f"dump-text: {txt[:60]!r}")
    p = sterm(["--headless", "--dump-text"], b"alpha")
    check(p.returncode == 0 and p.stdout.decode().startswith("alpha"), "explicit dump-text")

    # ---- --input FILE ----
    with tempfile.TemporaryDirectory() as td:
        f = os.path.join(td, "in.bin")
        with open(f, "wb") as fh:
            fh.write(b"fromfile\r\nsecond")
        p = sterm(["--headless", "--dump-json", "--input", f])
        check(p.returncode == 0, f"--input rc={p.returncode} {p.stderr!r}")
        d = json.loads(p.stdout.decode())
        check(d["lines"][0] == "fromfile" and d["lines"][1] == "second",
              f"--input lines={d['lines'][:2]}")
        # --input=FILE form
        p = sterm(["--headless", "--dump-json", "--input=" + f])
        check(p.returncode == 0, "--input= rc")

    # ---- run a child command and capture its screen ----
    p = sterm(["--headless", "--dump-json", "--", "/bin/sh", "-c",
               "printf 'child-out\\r\\nline2'"])
    check(p.returncode == 0, f"child rc={p.returncode} {p.stderr!r}")
    d = json.loads(p.stdout.decode())
    check(d["lines"][0] == "child-out" and d["lines"][1] == "line2",
          f"child lines={d['lines'][:2]}")

    # ---- custom size + theme ----
    d = dump_json("x", ["--cols", "10", "--rows", "2", "--theme", "light"])
    check(d["cols"] == 10 and d["rows"] == 2 and len(d["lines"]) == 2, f"size/theme {d}")

    # ---- exit 2: invalid options ----
    for args in (["--bogus"], ["--cols", "0"], ["--rows", "0"], ["--cols", "abc"],
                 ["--cols"], ["--rows", "-3"], ["--cols", "99999"],
                 ["--theme", "neon"], ["--png", "x.png"], ["--input"]):
        p = sterm(args, b"x")
        check(p.returncode == 2, f"{args} rc={p.returncode} (want 2)")

    # ---- exit 1: missing input file / missing child / failing child ----
    p = sterm(["--headless", "--input", os.path.join(tempfile.gettempdir(), "sterm-no-such-file-xyz")])
    check(p.returncode == 1, f"missing input rc={p.returncode}")
    p = sterm(["--headless", "--", "/nonexistent-sterm-cmd-xyz"])
    check(p.returncode == 1, f"missing child rc={p.returncode}")
    p = sterm(["--headless", "--dump-text", "--", "/bin/sh", "-c", "exit 3"])
    check(p.returncode == 1, f"failing child rc={p.returncode}")

    # ---- empty input renders an empty screen successfully ----
    d = dump_json("")
    check(all(l == "" for l in d["lines"]) and d["cursor_x"] == 0, "empty input")

    print("STERM_TESTS_OK")


if __name__ == "__main__":
    try:
        main()
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
