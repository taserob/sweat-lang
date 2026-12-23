#!/usr/bin/env python3
"""End-to-end checks for build/sbat: flags, languages, ANSI, fidelity, exit codes."""
import os
import pty
import select
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SBAT = str(ROOT / "build/sbat")
ESC = b"\x1b["
KEYWORD = b"\x1b[38;5;111m"
TYPE = b"\x1b[38;5;81m"
STRING = b"\x1b[38;5;114m"
NUMBER = b"\x1b[38;5;209m"
COMMENT = b"\x1b[38;5;244m"
FUNCTION = b"\x1b[38;5;75m"
KEY = b"\x1b[38;5;150m"
HEADING = b"\x1b[1;38;5;81m"

BASE_ENV = {k: v for k, v in os.environ.items() if k != "NO_COLOR"}


def run(args, data=b"", env=None, cwd=None):
    return subprocess.run([SBAT, *args], input=data, capture_output=True,
                          timeout=30, cwd=cwd, env=env or BASE_ENV)


def ok(args, data=b"", env=None, cwd=None):
    r = run(args, data, env, cwd)
    assert r.returncode == 0, (args, r.returncode, r.stderr[:400])
    return r.stdout


def seed(root: Path):
    (root / "main.swt").write_bytes(
        b'fn main() -> Int { let x = 42 } // done\n'
        b'let s = "text"\n'
        b"/* block\ncomment */\n")
    (root / "lines.txt").write_bytes(b"one\ntwo\nthree\nfour\nfive\n")


def checks(root: Path):
    assert Path(SBAT).exists(), "build/sbat missing"
    seed(root)

    # help / version / languages
    assert ok(["--help"]).startswith(b"Usage: sbat")
    assert ok(["-h"]).startswith(b"Usage: sbat")
    assert ok(["--version"]) == b"sbat 0.1.0\n"
    langs = ok(["--list-languages"]).decode()
    for name in ("sweat", "rust", "python", "javascript", "typescript", "c",
                 "cpp", "go", "shell", "json", "toml", "yaml", "markdown",
                 "sql", "html", "css", "plain"):
        assert name in langs, name

    # plain + never: exact byte fidelity over a file, stdin, binary, CRLF,
    # no trailing newline, and NUL/ESC bytes
    raw_all = bytes(range(256)) * 8
    (root / "bin.dat").write_bytes(raw_all)
    assert ok(["-p", "--color=never", "bin.dat"], cwd=root) == raw_all
    assert ok(["-p", "--color=never"], data=raw_all, cwd=root) == raw_all
    assert ok(["-p", "--color=never", "-"], data=raw_all, cwd=root) == raw_all
    crlf = b"a\r\nb\r\nc"
    assert ok(["-p", "--color=never"], data=crlf, cwd=root) == crlf
    assert ok(["-p", "--color=never", "-r", "2"], data=crlf, cwd=root) == b"b\r\n"
    # plain auto (piped stdout is not a tty): also byte exact
    assert ok(["-p"], data=raw_all, cwd=root) == raw_all
    assert ok(["--plain", "--color=never"], data=b"no newline at end", cwd=root) == b"no newline at end"

    # decorated (never): header + gutter; -n: gutter only
    content = (root / "main.swt").read_bytes()
    out = ok(["--color=never", "main.swt"], cwd=root)
    assert b"File: main.swt" in out and b"\xe2\x94\x82" in out
    assert b"   1 \xe2\x94\x82 fn main" in out
    assert out.endswith(b"comment */\n")
    numbered = ok(["-n", "--color=never", "main.swt"], cwd=root)
    assert b"File:" not in numbered and b"   1 \xe2\x94\x82" in numbered
    plain_colored = ok(["-p", "--color=always", "main.swt"], cwd=root)
    assert b"File:" not in plain_colored and b"\xe2\x94\x82" not in plain_colored

    # color always: keyword/string/comment/number/function/type codes
    colored = ok(["--color=always", "main.swt"], cwd=root)
    for code in (KEYWORD, STRING, COMMENT, NUMBER, FUNCTION, TYPE):
        assert code in colored, code
    assert ok(["-p", "--color=always", "main.swt"], cwd=root).count(ESC) >= 5
    # color auto on a pipe: no escapes at all
    assert ESC not in ok(["--color=auto", "main.swt"], cwd=root)
    assert ESC not in ok(["main.swt"], cwd=root)

    # NO_COLOR + tty behavior via a pty
    rc, tty_out = run_tty(["main.swt"], {}, root)
    assert rc == 0 and ESC in tty_out, tty_out[:200]
    rc, tty_out = run_tty(["main.swt"], {"NO_COLOR": "1"}, root)
    assert rc == 0 and ESC not in tty_out, tty_out[:200]
    rc, tty_out = run_tty(["--color=never", "main.swt"], {}, root)
    assert rc == 0 and ESC not in tty_out

    # multi-line block comment state carries across lines
    block = ok(["-p", "--color=always", "main.swt"], cwd=root)
    assert COMMENT + b"comment */" in block

    # line ranges: exact selection, forms, repeated, gutter real numbers
    assert ok(["-p", "--color=never", "-r", "2:4", "lines.txt"], cwd=root) == b"two\nthree\nfour\n"
    assert ok(["-p", "--color=never", "-r", "3", "lines.txt"], cwd=root) == b"three\n"
    assert ok(["-p", "--color=never", "-r", "3:", "lines.txt"], cwd=root) == b"three\nfour\nfive\n"
    assert ok(["-p", "--color=never", "-r", ":2", "lines.txt"], cwd=root) == b"one\ntwo\n"
    assert ok(["-p", "--color=never", "-r", "1:1", "-r", "3:3", "lines.txt"], cwd=root) == b"one\nthree\n"
    assert ok(["-p", "--color=never", "--line-range=2:3", "lines.txt"], cwd=root) == b"two\nthree\n"
    assert ok(["-p", "--color=never", "-r2:3", "lines.txt"], cwd=root) == b"two\nthree\n"
    guttered = ok(["-n", "--color=never", "-r", "3:3", "lines.txt"], cwd=root)
    assert b"   3 \xe2\x94\x82 three" in guttered and b"   1 " not in guttered
    assert ok(["-p", "--color=never", "-r", "99:100", "lines.txt"], cwd=root) == b""
    for bad in (["-r", "5:2"], ["-r", "abc"], ["-r", "1:2:3"], ["-r", "0:0"], ["-r"]):
        r = run([*bad, "lines.txt"], cwd=root)
        assert r.returncode == 2 and b"sbat:" in r.stderr, (bad, r.returncode, r.stderr)

    # language detection by extension: expected ANSI colors per language
    samples = {
        "x.py": (b"def f():\n    return 's'  # note\n", (KEYWORD, STRING, COMMENT)),
        "x.rs": (b"fn f() { let s = \"x\"; } // note\nlet r: &'a str = \"y\";\n", (KEYWORD, STRING, COMMENT)),
        "x.js": (b"const s = `tpl ${v}`; // note\n", (KEYWORD, STRING, COMMENT)),
        "x.ts": (b"const n: number = 42;\n", (KEYWORD, NUMBER)),
        "x.c": (b"#include <stdio.h>\nint main(void) { return 0; }\n", (KEYWORD, NUMBER)),
        "x.cpp": (b"class A { public: int x; };\n", (KEYWORD, TYPE)),
        "x.go": (b"package main\nfunc f() { s := `raw` }\n", (KEYWORD, STRING)),
        "x.sh": (b"if true; then echo hi; fi # note\n", (KEYWORD, COMMENT)),
        "x.json": (b'{"key": [1, true, null], "s": "v"}\n', (KEY, NUMBER, KEYWORD)),
        "x.toml": (b'title = "t" # note\ncount = 3\n', (KEY, STRING, COMMENT, NUMBER)),
        "x.yaml": (b"name: value\ncount: 3 # note\n", (KEY, NUMBER, COMMENT)),
        "x.md": (b"# Title\n\n```\ncode\n```\ntext `code` end\n", (HEADING, STRING)),
        "x.sql": (b"select * from t where x = 'it''s'; -- note\n", (KEYWORD, STRING, COMMENT)),
        "x.html": (b'<div class="c" id="i">text</div> <!-- note -->\n', (KEYWORD, STRING, COMMENT)),
        "x.css": (b".a { color: #fff; margin: 0; } /* note */\n", (TYPE, KEY, NUMBER, COMMENT)),
        "x.swt": (b"fn f() -> Int { 1 } // note\n", (KEYWORD, NUMBER, COMMENT)),
    }
    for name, (data_bytes, codes) in samples.items():
        (root / name).write_bytes(data_bytes)
        colored_out = ok(["-p", "--color=always", name], cwd=root)
        for code in codes:
            assert code in colored_out, (name, code, colored_out[:300])
    # plain fallback extension: no highlighting even with color=always
    (root / "x.weirdext").write_bytes(b"fn main() { return 1 }\n")
    assert ESC not in ok(["-p", "--color=always", "x.weirdext"], cwd=root)

    # -l / --language override + shebang detection
    (root / "script").write_bytes(b"#!/usr/bin/env python3\ndef f():\n    return 1\n")
    assert KEYWORD in ok(["-p", "--color=always", "script"], cwd=root)
    assert KEYWORD in ok(["-p", "--color=always", "-"], data=(root / "script").read_bytes(), cwd=root)
    (root / "note.txt").write_bytes(b"def f():\n    return 's'\n")
    assert ESC not in ok(["-p", "--color=always", "note.txt"], cwd=root)
    assert KEYWORD in ok(["-p", "--color=always", "-l", "python", "note.txt"], cwd=root)
    assert KEYWORD in ok(["-p", "--color=always", "--language=python", "note.txt"], cwd=root)
    assert KEYWORD in ok(["-p", "--color=always", "-lpython", "note.txt"], cwd=root)
    r = run(["-l", "boguslang", "note.txt"], cwd=root)
    assert r.returncode == 2 and b"boguslang" in r.stderr

    # python triple-quoted string and JS template state across lines
    (root / "tri.py").write_bytes(b's = """one\ntwo\n"""\nx = 1\n')
    triple = ok(["-p", "--color=always", "tri.py"], cwd=root)
    assert STRING + b'two' in triple

    # binary sanitization when decorating/coloring; untouched when plain+never
    payload = b"ok \x1b[31mRED\x1b[0m \x00\x07\x7fend\n"
    (root / "evil.dat").write_bytes(payload)
    colored_bin = ok(["-p", "--color=always", "evil.dat"], cwd=root)
    assert b"\x1b[31m" not in colored_bin and b"\x00" not in colored_bin
    assert b"RED" in colored_bin and b"?" in colored_bin
    decorated_bin = ok(["--color=never", "evil.dat"], cwd=root)
    assert b"\x1b[31m" not in decorated_bin and b"File: evil.dat" in decorated_bin
    assert ok(["-p", "--color=never", "evil.dat"], cwd=root) == payload
    # tabs pass through decorated output
    (root / "tabs.txt").write_bytes(b"\tindented\n")
    assert b"\tindented" in ok(["--color=never", "tabs.txt"], cwd=root)

    # long line spanning many chunks
    long_line = b"a" * 200000 + b"\nlet x = 1\n"
    assert ok(["-p", "--color=never"], data=long_line, cwd=root) == long_line
    long_colored = ok(["-p", "--color=always", "-l", "sweat"], data=long_line, cwd=root)
    assert KEYWORD + b"let" in long_colored

    # multi-file: concatenation, missing middle file continues, exit 1
    (root / "a.txt").write_bytes(b"AAA\n")
    (root / "b.txt").write_bytes(b"BBB\n")
    assert ok(["-p", "--color=never", "a.txt", "b.txt"], cwd=root) == b"AAA\nBBB\n"
    r = run(["-p", "--color=never", "a.txt", "missing.txt", "b.txt"], cwd=root)
    assert r.returncode == 1 and r.stdout == b"AAA\nBBB\n"
    assert b"missing.txt" in r.stderr and b"sbat:" in r.stderr
    r = run(["-p", "--color=never", "missing.txt"], cwd=root)
    assert r.returncode == 1 and r.stdout == b"" and b"missing.txt" in r.stderr
    r = run(["-p", "--color=never", "."], cwd=root)
    assert r.returncode == 1

    # repeated stdin operand reads once
    assert ok(["-p", "--color=never", "-", "-"], data=b"once\n", cwd=root) == b"once\n"

    # -- separator and dash-named files
    (root / "-weird").write_bytes(b"dash\n")
    (root / "-p").write_bytes(b"dashp\n")
    assert ok(["-p", "--color=never", "--", "-weird"], cwd=root) == b"dash\n"
    assert ok(["-p", "--color=never", "--", "-p"], cwd=root) == b"dashp\n"

    # invalid options exit 2 before reading files
    for args in (["--bogus"], ["-x"], ["--color=bogus"], ["--color"], ["-l"], ["--colo"]):
        r = run([*args, "a.txt"], cwd=root)
        assert r.returncode == 2 and r.stdout == b"" and b"sbat:" in r.stderr, (args, r.returncode, r.stderr)

    # combined short flags
    both = ok(["-pn", "--color=never", "lines.txt"], cwd=root)
    assert b"   1 \xe2\x94\x82 one" in both and b"File:" not in both
    both = ok(["-np", "--color=never", "lines.txt"], cwd=root)
    assert b"   1 \xe2\x94\x82 one" in both

    # empty file, unterminated final line in decorated mode
    (root / "empty.txt").write_bytes(b"")
    assert ok(["-p", "--color=never", "empty.txt"], cwd=root) == b""
    decorated_empty = ok(["--color=never", "empty.txt"], cwd=root)
    assert b"File: empty.txt" in decorated_empty
    assert ok(["--color=never"], data=b"tail", cwd=root).endswith(b"tail\n")
    assert ok(["-p", "--color=never"], data=b"tail", cwd=root) == b"tail"

    # gutter width grows past 9999 lines
    many = b"\n".join(b"line%d" % i for i in range(10001)) + b"\n"
    out = ok(["-n", "--color=never"], data=many, cwd=root).decode()
    lines_out = out.splitlines()
    assert lines_out[0].endswith("line0") and lines_out[-1].endswith("line10000")
    assert lines_out[-1].startswith("10001 │")

    # CRLF preserved in decorated mode
    out = ok(["--color=never"], data=b"a\r\nb\r\n", cwd=root)
    assert b"\xe2\x94\x82 a\r\n" in out


def run_tty(args, extra_env, cwd):
    master, slave = pty.openpty()
    env = dict(BASE_ENV, **extra_env)
    proc = subprocess.Popen([SBAT, *args], stdin=subprocess.DEVNULL,
                            stdout=slave, stderr=slave, cwd=cwd, env=env)
    os.close(slave)
    out = b""
    while True:
        ready, _, _ = select.select([master], [], [], 10)
        if not ready:
            break
        try:
            chunk = os.read(master, 65536)
        except OSError:
            break
        if not chunk:
            break
        out += chunk
    proc.wait(timeout=10)
    os.close(master)
    return proc.returncode, out


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        checks(Path(tmp))
        print("sbat checks passed")
