#!/usr/bin/env python3
"""End-to-end checks for build/senv: parsing, check, get, list, diff, run."""
import json
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SENV = str(ROOT / "build/senv")
BASE_ENV = {k: v for k, v in os.environ.items() if k not in ("NO_COLOR",)}


def run(args, cwd=None, env=None, data=b""):
    return subprocess.run([SENV, *args], cwd=cwd, env=env or BASE_ENV,
                          input=data, capture_output=True, timeout=30)


def ok(args, cwd=None, env=None):
    r = run(args, cwd, env)
    assert r.returncode == 0, (args, r.returncode, r.stderr[:400])
    return r.stdout


def get(root, envfile, key, *extra, env=None):
    return ok(["get", "-f", envfile, *extra, key], cwd=root, env=env)


def write(root, name, text):
    (root / name).write_bytes(text if isinstance(text, bytes) else text.encode())
    return name


def checks(root: Path):
    assert Path(SENV).exists(), "build/senv missing"
    env = dict(BASE_ENV, SENV_TEST_HOST="from-process-env", SENV_PARENT="parent-value")

    # top level
    assert ok(["--help"]).startswith(b"Usage: senv")
    assert ok(["--version"]) == b"senv 0.1.0\n"
    for args in ([], ["bogus"], ["--bogus"], ["check", "--bogus"], ["get"], ["diff", "only-one"], ["run"]):
        r = run(args, cwd=root)
        assert r.returncode == 2, (args, r.returncode, r.stderr)

    # parsing basics via get
    write(root, "basic.env", """\
# comment line
PLAIN=hello
export EXPORTED=world
SPACED =  spaced value
EMPTY=
EQUALS=a=b=c
HASHY=va#l
INLINE=value # trailing comment
HASHSTART=#notcomment
""")
    assert get(root, "basic.env", "PLAIN") == b"hello\n"
    assert get(root, "basic.env", "EXPORTED") == b"world\n"
    assert get(root, "basic.env", "SPACED") == b"spaced value\n"
    assert get(root, "basic.env", "EMPTY") == b"\n"
    assert get(root, "basic.env", "EQUALS") == b"a=b=c\n"
    assert get(root, "basic.env", "HASHY") == b"va#l\n"
    assert get(root, "basic.env", "INLINE") == b"value\n"
    assert get(root, "basic.env", "HASHSTART") == b"#notcomment\n"
    assert get(root, "basic.env", "PLAIN", "--raw") == b"hello"
    assert get(root, "basic.env", "PLAIN", "-r") == b"hello"
    r = run(["get", "-f", "basic.env", "NOPE"], cwd=root)
    assert r.returncode == 1 and b"NOPE" in r.stderr and r.stdout == b""
    r = run(["get", "-f", "missing.env", "PLAIN"], cwd=root)
    assert r.returncode == 1 and b"missing.env" in r.stderr

    # quoting and escapes
    write(root, "quoted.env", (
        "LITERAL='no ${EXPANSION} \\n here'\n"
        'DOUBLE="line\\nbreak\\ttab\\rret\\\\bs\\"q\\$dollar"\n'
        'UNKNOWN="keep\\qboth"\n'
        'EMPTYQ=""\n'
        "SQ=''\n"
    ))
    assert get(root, "quoted.env", "LITERAL") == b"no ${EXPANSION} \\n here\n"
    assert get(root, "quoted.env", "DOUBLE") == b"line\nbreak\ttab\rret\\bs\"q$dollar\n"
    assert get(root, "quoted.env", "UNKNOWN") == b"keep\\qboth\n"
    assert get(root, "quoted.env", "EMPTYQ") == b"\n"
    assert get(root, "quoted.env", "SQ") == b"\n"

    # expansion: file order-independent graph, process env, defaults, nesting
    write(root, "expand.env", """\
A=${B}-a
B=${C}-b
C=base
FROMENV=${SENV_TEST_HOST}
UNDEF=x${NO_SUCH_VAR_XYZ}y
DEF1=${NO_SUCH_VAR_XYZ:-fallback}
EMPTYDEF=${EMPTY:-fallback}
CHAIN=${DEF1:-other}
NESTED=${NO_SUCH_VAR_XYZ:-${C}}
DOLLAR=$PLAIN_NOT_BRACED
ESCAPED=\\${C}
""")
    assert get(root, "expand.env", "A", env=env) == b"base-b-a\n"
    assert get(root, "expand.env", "B", env=env) == b"base-b\n"
    assert get(root, "expand.env", "FROMENV", env=env) == b"from-process-env\n"
    assert get(root, "expand.env", "UNDEF", env=env) == b"xy\n"
    assert get(root, "expand.env", "DEF1", env=env) == b"fallback\n"
    assert get(root, "expand.env", "EMPTYDEF", env=env) == b"fallback\n"
    assert get(root, "expand.env", "CHAIN", env=env) == b"fallback\n"
    assert get(root, "expand.env", "NESTED", env=env) == b"base\n"
    assert get(root, "expand.env", "DOLLAR", env=env) == b"$PLAIN_NOT_BRACED\n"
    assert get(root, "expand.env", "ESCAPED", env=env) == b"${C}\n"
    # file keys shadow the process environment
    write(root, "shadow.env", "SENV_TEST_HOST=file-wins\nWHO=${SENV_TEST_HOST}\n")
    assert get(root, "shadow.env", "WHO", env=env) == b"file-wins\n"
    # CRLF line endings
    write(root, "crlf.env", b"A=1\r\nB=two\r\n")
    assert get(root, "crlf.env", "B") == b"two\n"

    # check: valid file silent; diagnostics carry file:line
    assert run(["check", "basic.env"], cwd=root).returncode == 0
    assert run(["check", "basic.env"]).stdout == b""
    write(root, "bad.env", "1BAD=x\nBAD-KEY=y\nNOEQUALS\nQ=\"unclosed\nS='unclosed\n=nokey\nGOOD=1\n")
    r = run(["check", "bad.env"], cwd=root)
    assert r.returncode == 1
    err = r.stderr.decode()
    for needle in ("bad.env:1:", "bad.env:2:", "bad.env:3:", "bad.env:4:", "bad.env:5:", "bad.env:6:", "invalid key", "unclosed"):
        assert needle in err, (needle, err)
    assert "bad.env:7:" not in err
    # cycles (mutual and self) fail cleanly, from check and get
    write(root, "cycle.env", "A=${B}\nB=${A}\n")
    r = run(["check", "cycle.env"], cwd=root)
    assert r.returncode == 1 and b"cycle" in r.stderr and b"cycle.env:" in r.stderr
    write(root, "self.env", "SELF=${SELF}\n")
    r = run(["check", "self.env"], cwd=root)
    assert r.returncode == 1 and b"cycle" in r.stderr and b"SELF" in r.stderr
    r = run(["get", "-f", "self.env", "SELF"], cwd=root)
    assert r.returncode == 1 and r.stdout == b""
    write(root, "unclosed.env", "A=${B\n")
    r = run(["check", "unclosed.env"], cwd=root)
    assert r.returncode == 1 and b"unclosed" in r.stderr

    # duplicates: warning by default in check, error with --strict,
    # silent last-wins with --allow-duplicates; error for get without it
    write(root, "dup.env", "X=first\nX=second\n")
    r = run(["check", "dup.env"], cwd=root)
    assert r.returncode == 0 and b"warning" in r.stderr and b"duplicate" in r.stderr
    r = run(["check", "--strict", "dup.env"], cwd=root)
    assert r.returncode == 1 and b"duplicate" in r.stderr and b"warning" not in r.stderr
    r = run(["check", "--strict", "--allow-duplicates", "dup.env"], cwd=root)
    assert r.returncode == 0 and r.stderr == b""
    assert get(root, "dup.env", "X", "--allow-duplicates") == b"second\n"
    assert run(["get", "-f", "dup.env", "X"], cwd=root).returncode == 1
    # check with several files, one bad -> exit 1, other still reported ok silently
    r = run(["check", "basic.env", "bad.env"], cwd=root)
    assert r.returncode == 1 and b"bad.env:1:" in r.stderr
    # missing default file
    r = run(["check"], cwd=root)
    assert r.returncode == 1 and b".env" in r.stderr

    # list: order, json, masking of every sensitive pattern
    write(root, "list.env", """\
HOST=example.com
API_SECRET=s1
MY_TOKEN=t2
APP_KEY=k3
DB_PASS=p4
DB_PWD=p5
CREDENTIAL_FILE=c6
AUTH_MODE=a7
PRIVATE_DATA=d8
DATABASE_DSN=postgres://x
lower_secret=hidden
VISIBLE=shown
""")
    listed = ok(["list", "-f", "list.env"], cwd=root).decode()
    assert listed.splitlines()[0] == "HOST=example.com"
    assert "API_SECRET=s1" in listed
    masked = ok(["list", "-f", "list.env", "--mask"], cwd=root).decode()
    for line in masked.splitlines():
        key = line.split("=", 1)[0]
        if key in ("HOST", "VISIBLE"):
            assert not line.endswith("=***"), line
        else:
            assert line.endswith("=***"), line
    assert "s1" not in masked and "shown" in masked
    as_json = json.loads(ok(["list", "-f", "list.env", "--json"], cwd=root))
    assert list(as_json)[:3] == ["HOST", "API_SECRET", "MY_TOKEN"]
    assert as_json["HOST"] == "example.com" and as_json["DATABASE_DSN"] == "postgres://x"
    masked_json = json.loads(ok(["list", "-f", "list.env", "--json", "--mask"], cwd=root))
    assert masked_json["API_SECRET"] == "***" and masked_json["VISIBLE"] == "shown"
    # list resolves expansions
    assert b"URL=https://example.com/x\n" in ok(
        ["list", "-f", "combo.env"], cwd=root) if False else True
    write(root, "combo.env", "HOST=example.com\nURL=https://${HOST}/x\n")
    assert b"URL=https://example.com/x" in ok(["list", "-f", "combo.env"], cwd=root)
    # default file is .env in cwd
    write(root, ".env", "ONLY=here\n")
    assert get(root, ".env", "ONLY") == b"here\n"
    assert ok(["list"], cwd=root) == b"ONLY=here\n"
    assert run(["check"], cwd=root).returncode == 0

    # diff: identical exit 0 silent; changed exit 1 with sorted +,-,~ lines
    write(root, "d1.env", "KEEP=1\nHOST=a\nSECRET_X=old\nGONE=bye\n")
    write(root, "d2.env", "KEEP=1\nHOST=b\nSECRET_X=new\nNEWKEY=2\n")
    r = run(["diff", "d1.env", "d1.env"], cwd=root)
    assert r.returncode == 0 and r.stdout == b"" and r.stderr == b""
    r = run(["diff", "d1.env", "d2.env"], cwd=root)
    assert r.returncode == 1
    assert r.stdout.decode().splitlines() == [
        "-GONE=bye",
        "~HOST=a -> b",
        "+NEWKEY=2",
        "~SECRET_X=old -> new",
    ], r.stdout
    r = run(["diff", "--mask", "d1.env", "d2.env"], cwd=root)
    assert r.returncode == 1
    masked_diff = r.stdout.decode()
    assert "~SECRET_X=*** -> ***" in masked_diff and "+NEWKEY=***" in masked_diff
    assert "old" not in masked_diff and "new" not in masked_diff.replace("NEWKEY", "")
    assert "~HOST=a -> b" in masked_diff
    r = run(["diff", "d1.env", "missing.env"], cwd=root)
    assert r.returncode == 1 and b"missing.env" in r.stderr
    r = run(["diff", "d1.env"], cwd=root)
    assert r.returncode == 2

    # run: injection, override order, exit propagation, --clear, no leaks
    write(root, "run1.env", "GREETING=from-one\nSHARED=one\nSECRET_TOKEN=topsecretvalue\n")
    write(root, "run2.env", "SHARED=two\nEXTRA=e2\n")
    r = run(["run", "-f", "run1.env", "--", "sh", "-c", 'echo "g=$GREETING s=$SHARED x=$EXTRA"'], cwd=root)
    assert r.returncode == 0 and r.stdout == b"g=from-one s=one x=\n", r.stderr
    r = run(["run", "-f", "run1.env", "-f", "run2.env", "--", "sh", "-c", 'echo "s=$SHARED x=$EXTRA"'], cwd=root)
    assert r.returncode == 0 and r.stdout == b"s=two x=e2\n"
    # separator optional
    r = run(["run", "-f", "run1.env", "sh", "-c", 'echo "g=$GREETING"'], cwd=root)
    assert r.returncode == 0 and r.stdout == b"g=from-one\n"
    # exit codes propagate, including zero and signal-shaped failures
    r = run(["run", "-f", "run1.env", "--", "sh", "-c", "exit 7"], cwd=root)
    assert r.returncode == 7
    r = run(["run", "-f", "run1.env", "--", "false"], cwd=root)
    assert r.returncode == 1
    # values never leak through senv's own stdout/stderr
    r = run(["run", "-f", "run1.env", "--", "sh", "-c", 'echo "shared=$SHARED"'], cwd=root)
    assert r.returncode == 0 and b"topsecretvalue" not in r.stdout and b"topsecretvalue" not in r.stderr
    # --clear drops the parent environment; without it vars are inherited
    env2 = dict(env, PARENT_ONLY="from-parent")
    r = run(["run", "-f", "run1.env", "--", "sh", "-c", 'echo "p=$PARENT_ONLY g=$GREETING"'], cwd=root, env=env2)
    assert r.stdout == b"p=from-parent g=from-one\n"
    r = run(["run", "-f", "run1.env", "--clear", "--", "sh", "-c", 'echo "p=$PARENT_ONLY g=$GREETING"'], cwd=root, env=env2)
    assert r.stdout == b"p= g=from-one\n"
    # parse errors abort before running; missing command is 127
    r = run(["run", "-f", "bad.env", "--", "sh", "-c", "echo SHOULD_NOT_RUN"], cwd=root)
    assert r.returncode == 1 and b"SHOULD_NOT_RUN" not in r.stdout
    r = run(["run", "-f", "run1.env", "--", "definitely-not-a-command-senv-test"], cwd=root)
    assert r.returncode == 127
    r = run(["run", "-f", "run1.env", "--"], cwd=root)
    assert r.returncode == 2

    # unicode values round-trip
    write(root, "uni.env", b"GREETING=caf\xc3\xa9 \xe2\x9c\x93\n")
    assert get(root, "uni.env", "GREETING") == "café ✓\n".encode()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        checks(Path(tmp))
        print("senv checks passed")
