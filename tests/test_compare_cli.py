"""Differential tests for native comparison commands. Use --bench for local timings."""
import argparse
import os
from pathlib import Path
from statistics import median
import subprocess
import tempfile
import time

BIN = Path(__file__).resolve().parents[1] / "build"
ENV = dict(os.environ, LC_ALL="C")


def run(command, *args, data=b"", out=subprocess.PIPE):
    return subprocess.run([command, *args], input=data, stdout=out, stderr=subprocess.PIPE,
                          timeout=30, env=ENV)


def check(name, *args, data=b"", out=subprocess.PIPE):
    actual = run(BIN / ("s" + name), *args, data=data, out=out)
    ref = run(name, *args, data=data, out=out)
    # GNU cmp calls the byte offset "char" in the C locale.
    stdout = ref.stdout
    if name == "cmp" and stdout:
        stdout = stdout.replace(b" differ: char ", b" differ: byte ")
    assert actual.returncode == ref.returncode, (actual.args, actual.returncode, ref.returncode, actual.stderr)
    assert actual.stdout == stdout, (actual.args, str(actual.stdout)[:160], str(stdout)[:160])
    assert bool(actual.stderr) == bool(ref.stderr), (actual.args, actual.stderr, ref.stderr)
    if name == "cmp" and ref.returncode == 1:
        assert actual.stderr == ref.stderr.replace(b"cmp: ", b"scmp: ", 1)
    return ref.returncode


def checks(a, b):
    a.write_bytes(b"abc\n")
    b.write_bytes(b"def\n")
    for name in ("cmp", "diff", "comm"):
        for flag in ("--help", "--version"):
            p = run(BIN / ("s" + name), flag)
            assert p.returncode == 0 and p.stdout
        for args in [(), ("--bad",), (a, b, a), (a, a.parent / "missing"), (a.parent, "-")]:
            assert check(name, *args) == (1 if name == "comm" else 2)
        with open("/dev/full", "wb") as full:
            check(name, a, b, out=full)
        check(name, "--", a, b)
        check(name, "-", b, data=a.read_bytes())
    check("cmp", "-s", a, a.parent / "missing")
    check("cmp", "-", "-", data=b"same")
    check("diff", "-", "-", data=b"same")
    for flags in ([], ["-q"], ["-u"], ["--"]):
        # Equal stdin operands must not consume input from the calling process.
        with a.open("rb") as stream:
            p = subprocess.run([BIN / "sdiff", *flags, "-", "-"], stdin=stream,
                               capture_output=True, timeout=5, env=ENV)
            assert (p.returncode, p.stdout, p.stderr, stream.tell()) == (0, b"", b"", 0), p
    a.write_bytes(b"start\nleft\nsame\nold\nend\n")
    b.write_bytes(b"start\nright\nsame\nnew\nend\n")
    all_lines = run(BIN / "sdiff", "-U5", a, b)
    large = run(BIN / "sdiff", "--unified=9223372036854775807", a, b)
    assert all_lines.returncode == large.returncode == 1
    assert b"@@ -1,5 +1,5 @@\n" in all_lines.stdout and all_lines.stdout == large.stdout
    assert not all_lines.stderr and not large.stderr
    blob = bytes(range(256)) * 1200
    for n in (0, 1, 11, 65535, 65536, 65537, 262144, 300000):
        prefix = blob[:n]
        a.write_bytes(prefix)
        b.write_bytes(prefix + b"x")
        check("cmp", a, b)
        check("cmp", b, a)
        check("cmp", "-s", a, b)
        check("cmp", a, data=prefix)
        a.write_bytes(prefix + b"y")
        check("cmp", a, b)
        check("cmp", "-s", a, b)
        check("cmp", a, data=b.read_bytes())
    for x, y in [(b"", b""), (b"", b"one\ntwo"), (b"abc", b"abc\n"),
                 (b"a\nx\ny\nb\nc\n", b"a\nb\nz\nc\n"),
                 (b"same\n" * 60000 + b"old\n", b"same\n" * 60000 + b"new"),
                 (b"x" * 300000, b"x" * 300001), (b"a\n" * 2100, b"b\n" * 2100)]:
        a.write_bytes(x)
        b.write_bytes(y)
        check("diff", a, b)
        check("diff", b, a)
        check("diff", "-q", a, b)
    for sep, option in [(b"\n", ""), (b"\0", "z")]:
        a.write_bytes(sep.join([b"", b"a", b"a", b"b", b"q" * 300000, b"\xff"]))
        b.write_bytes(sep.join([b"", b"a", b"c", b"q" * 300000, b"\x80", b""]))
        for flags in ("", "1", "2", "3", "12", "13", "23", "123"):
            opts = ["-" + flags + option] if flags or option else []
            check("comm", *opts, a, b)
            check("comm", *opts, a, "-", data=b.read_bytes())

        # Unequal group lengths alternate which side retains a surplus.
        # Split a repeated binary row across refills and omit the last terminator.
        embedded = b"\0" if sep == b"\n" else b"\n"
        row = b"a" + embedded + sep
        a.write_bytes(sep * 2 + row * 90000 + (b"b" + sep) * 4 + b"\xff")
        b.write_bytes(sep * 5 + row * 88001 + (b"b" + sep) * 9 + b"\xff" + sep)
        for flags in ("", "1", "2", "3", "12", "13", "23", "123"):
            opts = ["-" + flags + option] if flags or option else []
            check("comm", *opts, a, b)
        check("comm", "-12" + option, "-", b, data=a.read_bytes())

        # Sweat diagnoses even identical disordered inputs. A shorter prefix
        # can sort before the previous row despite having a larger delimiter.
        for bad in (b"a" + embedded + sep + b"a" + sep, b"z" * 262143 + sep + b"a"):
            terminated = bad if bad.endswith(sep) else bad + sep
            a.write_bytes(bad)
            b.write_bytes(bad)
            for flags, expected in (("12", terminated), ("123", b"")):
                p = run(BIN / "scomm", "-" + flags + option, a, b)
                assert p.returncode == 1 and p.stdout == expected
                assert p.stderr == b"scomm: input is not in sorted order\n"
    a.write_bytes(b"z\na\n")
    b.write_bytes(b"")
    assert check("comm", a, b) == 1
    print("PASS comparison commands, short reads, long records, NULs, missing LF and I/O errors")


def bench(name, *args):
    status = check(name, *args)
    commands = [BIN / ("s" + name), name]
    times = [[], []]
    for i in range(10):
        for k in (i % 2, 1 - i % 2):
            start = time.perf_counter_ns()
            p = run(commands[k], *args)
            elapsed = time.perf_counter_ns() - start
            assert p.returncode == status
            if i:
                times[k].append(elapsed)
    print("s" + name, "vs", name, *(round(median(row) / 1e6, 3) for row in times), "ms")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bench", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        parser.error("requires assertions")
    with tempfile.TemporaryDirectory() as tmp:
        a, b = Path(tmp) / "a", Path(tmp) / "b"
        checks(a, b)
        if args.bench:
            a.write_bytes(b"")
            b.write_bytes(b"")
            for tool in ("cmp", "diff", "comm"):
                bench(tool, a, b)
            block = bytes(range(256)) * 65536
            a.write_bytes(block)
            b.write_bytes(block[:-1] + b"x")
            bench("cmp", a, b)
            rows = [b"item%08d\n" % i for i in range(150000)]
            a.write_bytes(b"".join(rows))
            b.write_bytes(b"".join(rows[:-1]) + b"updated\n")
            bench("diff", a, b)
            a.write_bytes(b"".join(rows[::2]))
            b.write_bytes(b"".join(rows[::3]))
            bench("comm", a, b)
