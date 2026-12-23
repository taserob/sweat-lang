#!/usr/bin/env python3
"""Tests for apps/ssd (find-and-replace CLI).

Builds apps/ssd with the given compiler, then covers stdin and file
modes, -F literal replacement (including matches spanning the streaming
read boundary and binary data), std.regex templates ($0, $1, ${1}, $$),
-f i/m flags, -n caps, -p preview (files untouched), atomic no-touch
behaviour on zero matches (mtime + inode preserved), multi-file
replacement, symlink refusal, missing-file/directory errors with no
leftover temp files, exit codes, and a 10 MB literal speed check.

Python standard library only.
"""

import argparse
import os
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "apps" / "ssd"


def run_cmd(command, cwd=ROOT, timeout=300, input_bytes=None):
    result = subprocess.run(
        [os.fsencode(x) for x in command], cwd=cwd, input=input_bytes,
        capture_output=True, timeout=timeout,
    )
    return result.returncode, result.stdout, result.stderr


class Ssd:
    def __init__(self, exe):
        self.exe = exe

    def __call__(self, args, cwd, input_bytes=None, timeout=120):
        return run_cmd([self.exe, *args], cwd=cwd, input_bytes=input_bytes, timeout=timeout)


def assert_no_temps(work: Path):
    leftovers = [p.name for p in work.rglob("*") if ".tmp." in p.name or ".ssd.tmp" in p.name]
    assert not leftovers, f"leftover temp files: {leftovers}"


def stdin_cases(ssd, work):
    def check(args, data, want, want_rc=0):
        rc, out, err = ssd(args, work, input_bytes=data)
        assert rc == want_rc, (args, rc, out, err)
        if want_rc == 0:
            assert out == want, (args, out, want)
            assert err == b"", (args, err)

    check(["hello", "bye"], b"hello world hello\n", b"bye world bye\n")
    check(["-F", "a.c", "X"], b"a.c abc aac\n", b"X abc aac\n")
    check(["-F", "$HOME", "$$"], b"cost $HOME and $x\n", b"cost $$ and $x\n")
    check([r"(\w+)@(\w+)", "${2}::$1::$0"], b"user@host end\n", b"host::user::user@host end\n")
    check([r"[0-9]+", "<$0>"], b"a1 b22 c333\n", b"a<1> b<22> c<333>\n")
    check([r"(x)", "$$${1}"], b"x x\n", b"$x $x\n")
    check(["-n", "2", "a", "b"], b"a a a a\n", b"b b a a\n")
    check(["-n2", "a", "b"], b"a a a\n", b"b b a\n")
    check(["--max-replacements=1", "a", "b"], b"a a a\n", b"b a a\n")
    check(["-n", "0", "a", "b"], b"a a\n", b"a a\n")
    check(["-F", "-n", "1", "aa", "b"], b"aaaaaa\n", b"baaaa\n")
    check(["-f", "i", "hello", "bye"], b"HELLO Hello hello\n", b"bye bye bye\n")
    check(["-F", "-f", "i", "Hello", "bye"], b"HELLO hello HeLLo\n", b"bye bye bye\n")
    check(["-fm", "^b", "X"], b"alpha\nbeta\ngamma\nbeta\n", b"alpha\nXeta\ngamma\nXeta\n")
    check(["^b", "X"], b"alpha\nbeta\n", b"alpha\nbeta\n")  # no -m: ^ anchors at start only
    check(["-F", "a", ""], b"banana\n", b"bnn\n")
    check(["x*", "-"], b"abx\n", b"-a-b--\n-")  # empty matches at every position + end
    # Streaming fixed mode: needle straddling the 256 KiB read boundary.
    data = b"a" * (262144 - 3) + b"NEEDLE" + b"b" * 1000 + b"NEEDLE\n"
    check(["-F", "NEEDLE", "X"], data, data.replace(b"NEEDLE", b"X"))
    # Errors: exit 2, nothing on stdout.
    for args in (["-z", "a", "b"], ["(unclosed", "b"], ["x", "$nope"], ["-F", "", "b"],
                 ["-n", "NaN", "a", "b"], ["-f", "q", "a", "b"], ["onlyfind"], []):
        rc, out, err = ssd(args, work, input_bytes=b"data\n")
        assert rc == 2 and out == b"" and err, (args, rc, out, err)
    rc, out, err = ssd(["--version"], work)
    assert rc == 0 and out == b"ssd 0.1.0\n", (rc, out, err)
    rc, out, err = ssd(["--help"], work)
    assert rc == 0 and out.startswith(b"Usage: ssd"), (rc, out, err)


def file_cases(ssd, work):
    target = work / "doc.txt"
    target.write_bytes(b"hello world hello\n")
    before = target.stat()
    rc, out, err = ssd(["hello", "bye", "doc.txt"], work)
    assert rc == 0 and err == b"", (rc, out, err)
    assert target.read_bytes() == b"bye world bye\n"
    after = target.stat()
    assert (after.st_ino, after.st_mtime_ns) != (before.st_ino, before.st_mtime_ns), \
        "changed file should be atomically replaced (new inode)"

    # No match: file untouched (mtime + inode), exit 0.
    rc, out, err = ssd(["zzz", "x", "doc.txt"], work)
    assert rc == 0 and err == b"", (rc, out, err)
    same = target.stat()
    assert (same.st_ino, same.st_mtime_ns) == (after.st_ino, after.st_mtime_ns), \
        "no-match run must not touch the file"

    # Preview: transformed result on stdout, file byte-identical afterwards.
    rc, out, err = ssd(["-p", "bye", "ciao", "doc.txt"], work)
    assert rc == 0 and err == b"", (rc, out, err)
    assert out == b"--- doc.txt\nciao world ciao\n", out
    assert target.read_bytes() == b"bye world bye\n"
    assert target.stat().st_mtime_ns == after.st_mtime_ns
    # Preview with no match prints nothing for that file.
    rc, out, err = ssd(["-p", "qqq", "x", "doc.txt"], work)
    assert rc == 0 and out == b"", (rc, out, err)

    # Per-file cap and multi-file behaviour (third file has no match).
    (work / "m1.txt").write_bytes(b"a a a\n")
    (work / "m2.txt").write_bytes(b"a a\n")
    (work / "m3.txt").write_bytes(b"zzz\n")
    m3_before = (work / "m3.txt").stat()
    rc, out, err = ssd(["-n", "1", "-F", "a", "b", "m1.txt", "m2.txt", "m3.txt"], work)
    assert rc == 0 and err == b"", (rc, out, err)
    assert (work / "m1.txt").read_bytes() == b"b a a\n"
    assert (work / "m2.txt").read_bytes() == b"b a\n"
    assert (work / "m3.txt").stat().st_mtime_ns == m3_before.st_mtime_ns

    # Binary safety in fixed mode (NUL and 0xFF bytes pass through).
    blob = bytes(range(256)) * 8
    (work / "bin.dat").write_bytes(blob)
    # argv cannot contain NUL bytes on any OS, so the needle is a raw
    # high-byte pair passed as bytes argv; the payload keeps its NULs.
    rc, out, err = ssd([b"-F", b"\xfe\xff", b"\x01\x02", "bin.dat"], work)
    assert rc == 0 and err == b"", (rc, out, err)
    assert (work / "bin.dat").read_bytes() == blob.replace(b"\xfe\xff", b"\x01\x02")

    # "--" so FIND and a dash-named file operand are taken literally.
    (work / "-x").write_bytes(b"aaa\n")
    rc, out, err = ssd(["--", "a", "b", "-x"], work)
    assert rc == 0 and err == b"", (rc, out, err)
    assert (work / "-x").read_bytes() == b"bbb\n"

    # Symlink refusal: target and link both untouched, exit 1.
    (work / "real.txt").write_bytes(b"secret data\n")
    link = work / "link.txt"
    link.symlink_to("real.txt")
    real_before = (work / "real.txt").stat()
    rc, out, err = ssd(["secret", "x", "link.txt"], work)
    assert rc == 1 and b"symlink" in err, (rc, out, err)
    assert (work / "real.txt").read_bytes() == b"secret data\n"
    assert (work / "real.txt").stat().st_mtime_ns == real_before.st_mtime_ns
    assert link.is_symlink()

    # Missing file + directory: exit 1, other files still processed.
    rc, out, err = ssd(["bye", "again", "missing.txt", "doc.txt"], work)
    assert rc == 1 and b"missing.txt" in err, (rc, out, err)
    assert target.read_bytes() == b"again world again\n"
    rc, out, err = ssd(["again", "x", "."], work)
    assert rc == 1 and out == b"", (rc, out, err)

    assert_no_temps(work)


def big_case(ssd, work):
    # ~10 MB literal text with many matches; fixed mode must stay fast
    # and byte-exact. Timing is reported, with a generous hard bound.
    chunk = b"the quick brown fox jumps over the lazy dog 0123456789\n"
    data = chunk * (10 * 1024 * 1024 // len(chunk))
    (work / "big.txt").write_bytes(data)
    start = time.perf_counter_ns()
    rc, out, err = ssd(["-F", "quick brown", "slow red", "big.txt"], work, timeout=60)
    elapsed = (time.perf_counter_ns() - start) / 1e6
    assert rc == 0 and err == b"", (rc, out, err)
    assert (work / "big.txt").read_bytes() == data.replace(b"quick brown", b"slow red")
    print(f"big: 10 MB fixed replace in {elapsed:.1f} ms")
    assert elapsed < 10000, elapsed
    assert_no_temps(work)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build" / "sweat-stage2")
    args = parser.parse_args()
    compiler = args.compiler.resolve()
    assert compiler.is_file(), f"compiler not found: {compiler}"
    with tempfile.TemporaryDirectory(prefix="ssd-") as tmp:
        work = Path(tmp)
        exe = work / "ssd"
        rc, out, err = run_cmd(
            [compiler, "build", APP, "--release", "--strip", "--no-cache", "--human", "-o", exe],
            timeout=600)
        assert rc == 0, (out, err)
        assert b"warning" not in (out + err).lower(), (out, err)
        ssd = Ssd(exe)
        stdin_cases(ssd, work)
        file_cases(ssd, work)
        big_case(ssd, work)
    print("SSD_TESTS_OK")


if __name__ == "__main__":
    main()
