"""CLI92 regression checks for the ssort fast whole-line path.

Covers the in-memory radix/counting path in apps/ssort/src/fast92.swt:
byte order, numeric order (counting and radix shapes), reverse, unique,
stable, -o, multi-file concatenation, and the fallback shapes (stdin,
-S spill budgets, keys, fold-case, separators, oversized numbers)
against GNU sort (LC_ALL=C) and exact records-semantics expectations
where GNU tie handling differs. Builds build/ssort92 with the stage2
compiler when missing.
"""
import os
import random
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "build" / "ssort92"
STAGE2 = ROOT / "build" / "sweat-stage2"
ENV = {**os.environ, "LC_ALL": "C"}


def ensure_binary():
    if BIN.is_file():
        return
    assert STAGE2.is_file(), "build/sweat-stage2 missing; run make bootstrap"
    subprocess.run(
        [str(STAGE2), "build", "apps/ssort", "--release", "--strip",
         "--no-cache", "-o", str(BIN)],
        cwd=ROOT, check=True, capture_output=True, env=ENV)


def run(args, inp=None):
    r = subprocess.run([str(BIN), *args], input=inp, capture_output=True,
                       env=ENV, timeout=30)
    return r.returncode, r.stdout


def gnu(args, inp=None):
    r = subprocess.run(["sort", *args], input=inp, capture_output=True,
                       env=ENV, timeout=30)
    assert r.returncode == 0, r.stderr
    return r.stdout


def check(args, inp):
    rc, out = run(args, inp)
    assert rc == 0, (args, rc)
    assert out == gnu(args, inp), (args, inp[:60], out[:80])


def check_exact(args, inp, expected):
    rc, out = run(args, inp)
    assert rc == 0, (args, rc)
    assert out == expected, (args, out, expected)


def main():
    ensure_binary()
    rng = random.Random(92)

    # Byte order shapes (fast MSD path and stdin fallback).
    lex_cases = [
        b"banana\napple\n\ncherry\napple\n",
        b"no-newline-end",
        b"",
        b"\n\n\n",
        b"b\na\nc\na\nb\n",
        b"Zebra\nalpha\nAlpha\nzebra\n10\n2\n",
        b"a\naa\naaa\na\naa\n",
        b"x" * 5000 + b"\n" + b"x" * 4999 + b"y\nshort\n",
    ]
    for inp in lex_cases:
        for args in ([], ["-r"], ["-u"], ["-r", "-u"], ["-s"], ["-s", "-r"]):
            check(args, inp)

    # Long common prefixes (exercises MSD prefix skipping).
    rows = [b"2026-12-10T12:00:%02dZ level=INFO svc=svc-%02d req=%07d" %
            (i % 60, i % 30, i) for i in range(3000)]
    data = b"\n".join(rows) + b"\n"
    shuffled = rows[:]
    rng.shuffle(shuffled)
    check([], b"\n".join(shuffled) + b"\n")
    check(["-r"], data)

    # Numeric order: integers, fractions, blanks, junk suffixes,
    # signed zeros, leading zeros (GNU -n agrees on these).
    num_cases = [
        b"10\n2\n-3\n02\n2.0\n  5\n1e3\n-0\n.5\n0.5\n",
        b"3.14159\n3.14\n-2.5\n0.001\n100\n",
        b"  -42\n\t7\n+9\nabc\n-\n.\n",
        b"999999999999999999999\n5\n",          # >19 digits: records fallback
        b"0.00000000000000000001\n0\n-1\n",      # long fraction: fallback
        b"1234567890123456789\n-1234567890123456789\n0\n",  # counting range too wide: radix
        b"1.5\n1.45\n1.05\n15\n.15\n",
        b"-0.5\n-0.05\n-5\n0\n5\n",
    ]
    for inp in num_cases:
        for args in (["-n"], ["-n", "-r"], ["-n", "-u"]):
            check(args, inp)

    # Records tie semantics where GNU differs: equal numeric keys keep
    # input order under -s/-u, and whole-line byte order (flipped by
    # -r) otherwise.
    check_exact(["-n", "-s"], b"02,z\n2,b\n2.0,a\n1,c\n",
                b"1,c\n02,z\n2,b\n2.0,a\n")
    check_exact(["-n", "-u"], b"02,z\n2,b\n1,c\n1,d\n",
                b"1,c\n02,z\n")
    check_exact(["-n"], b"2.0,a\n02,z\n2,b\n",
                b"02,z\n2,b\n2.0,a\n")
    check_exact(["-n", "-r"], b"2.0,a\n02,z\n2,b\n",
                b"2.0,a\n2,b\n02,z\n")
    check_exact(["-n", "-r", "-s"], b"02,z\n2,b\n2.0,a\n1,c\n",
                b"02,z\n2,b\n2.0,a\n1,c\n")

    # Randomised numeric corpus across the counting-sort range and
    # beyond it (wide range forces the radix key path).
    vals = [str(rng.randrange(-50000, 50000)) for _ in range(20000)]
    data = ("\n".join(vals) + "\n").encode()
    check(["-n"], data)
    check(["-n", "-u"], data)
    wide = [str(rng.randrange(-10**18, 10**18)) for _ in range(20000)]
    check(["-n"], ("\n".join(wide) + "\n").encode())

    # File inputs: concatenation (partial final line joins), -o output,
    # and missing-file errors fall back to records handling.
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        (tmp / "a.txt").write_bytes(b"pear\napple\npear\n")
        (tmp / "b.txt").write_bytes(b"fig\napple2")
        for args in ([], ["-u"], ["-r"], ["-n"]):
            rc, out = run([*args, str(tmp / "a.txt"), str(tmp / "b.txt")])
            assert rc == 0 and out == gnu(args, b"pear\napple\npear\nfig\napple2"), args
        out_path = tmp / "out.txt"
        rc, _ = run(["-o", str(out_path), "-u", str(tmp / "a.txt"), str(tmp / "b.txt")])
        assert rc == 0
        assert out_path.read_bytes() == b"apple\napple2\nfig\npear\n"
        rc, _ = run([str(tmp / "missing.txt")])
        assert rc != 0
        # Empty file still creates the -o target.
        (tmp / "empty.txt").write_bytes(b"")
        rc, _ = run(["-o", str(out_path), str(tmp / "empty.txt")])
        assert rc == 0 and out_path.read_bytes() == b""

    # Fallback shapes keep records semantics: stdin, spill budget,
    # keys, fold-case, field separator.
    check(["-S1K"], b"b\na\nc\n" * 50)
    check(["-k1,1", "-u"], b"b,2\na,1\nb,1\n")
    check(["-t,", "-k2,2"], b"a,2\nb,1\nc,10\n")
    check(["-f"], b"Banana\napple\nCherry\n")
    check(["-t,", "-k2,2n"], b"a,10\nb,2\nc,-3\n")

    # Larger lex corpus through the file fast path.
    lines = [("line-%06d-%s" % (rng.randrange(10**6), rng.choice("abcdefg")))
             for _ in range(50000)]
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "big.txt"
        p.write_text("\n".join(lines) + "\n")
        for args in ([], ["-r"], ["-u"]):
            rc, out = run([*args, str(p)])
            assert rc == 0 and out == gnu(args, ("\n".join(lines) + "\n").encode()), args

    # Exact-page-size files: last record ends at the mapping EOF, so
    # prefix loads near EOF must stay in bounds (zero-copy mmap path).
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        page = tmp / "page4096.txt"
        page.write_bytes(b"9\n" * 2048)
        assert page.stat().st_size == 4096
        for args in ([], ["-n"], ["-u"], ["-r"]):
            rc, out = run([*args, str(page)])
            assert rc == 0 and out == gnu(args, b"9\n" * 2048), args
        page2 = tmp / "page4096b.txt"
        data2 = b"a\n" * 2047 + b"bc"
        assert len(data2) == 4096
        page2.write_bytes(data2)
        rc, out = run([str(page2)])
        assert rc == 0 and out == gnu([], data2)
        rc, out = run(["-r", str(page2)])
        assert rc == 0 and out == gnu(["-r"], data2)
        # Canonical-integer numeric fast path via file (biased keys
        # stored during indexing; equal keys are identical lines).
        vals = [str(rng.randrange(-10**17, 10**17)) for _ in range(20000)]
        vals += ["0", "-1", "1", "999999999999999999", "-999999999999999999"]
        cdata = ("\n".join(vals) + "\n").encode()
        cpath = tmp / "canon.txt"
        cpath.write_bytes(cdata)
        for args in (["-n"], ["-n", "-r"], ["-n", "-u"]):
            rc, out = run([*args, str(cpath)])
            assert rc == 0 and out == gnu(args, cdata), args
        # Two-pass counting range (256 < range <= 131071, count >= range).
        cvals = [str((i * 37) % 2001 - 1000) for i in range(6000)]
        cdata2 = ("\n".join(cvals) + "\n").encode()
        cpath2 = tmp / "canon2.txt"
        cpath2.write_bytes(cdata2)
        for args in (["-n"], ["-n", "-r"]):
            rc, out = run([*args, str(cpath2)])
            assert rc == 0 and out == gnu(args, cdata2), args
        # Short-line lex fast path via file (max_len <= 8).
        sdata = ("\n".join(vals) + "\n").encode()
        rc, out = run(["-r", str(cpath)])
        assert rc == 0 and out == gnu(["-r"], sdata)
        # Long common-prefix MSD path via file.
        lpath = tmp / "loglike.txt"
        lpath.write_bytes(b"\n".join(shuffled) + b"\n")
        for args in ([], ["-r"], ["-u"]):
            rc, out = run([*args, str(lpath)])
            assert rc == 0 and out == gnu(args, b"\n".join(shuffled) + b"\n"), args

    # Short-lex U64-key path via file: empty lines, 1..8-byte lines,
    # duplicates, reverse/unique/stable; embedded-NUL and >8-byte
    # lines must fall back to the descriptor path with same output.
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        short = tmp / "short.txt"
        sdata = b"\n".join([b"", b"a", b"zzzzzzzz", b"12345678", b"a", b"",
                            b"mid", b"1234567", b"z", b"mid"]) + b"\n"
        short.write_bytes(sdata)
        for args in ([], ["-r"], ["-u"], ["-r", "-u"], ["-s"], ["-s", "-r"]):
            rc, out = run([*args, str(short)])
            assert rc == 0 and out == gnu(args, sdata), args
        nul = tmp / "nul.txt"
        ndata = b"a\x00b\na\x00a\nb\n\x00\n"
        nul.write_bytes(ndata)
        for args in ([], ["-r"], ["-u"]):
            rc, out = run([*args, str(nul)])
            assert rc == 0 and out == gnu(args, ndata), args
        longl = tmp / "long.txt"
        ldata = b"\n".join([b"short", b"a-very-long-line-here", b"tiny"]) + b"\n"
        longl.write_bytes(ldata)
        for args in ([], ["-r"]):
            rc, out = run([*args, str(longl)])
            assert rc == 0 and out == gnu(args, ldata), args
        # Single-pass canonical streaming: out-of-window outlier
        # forces fallback; output must still match GNU -n exactly.
        ovals = [str((i * 37) % 201 - 100) for i in range(6000)]
        ovals[3000] = "999999999"
        ovals[4000] = "-999999999"
        odata = ("\n".join(ovals) + "\n").encode()
        opath = tmp / "canon-out.txt"
        opath.write_bytes(odata)
        for args in (["-n"], ["-n", "-r"], ["-n", "-u"]):
            rc, out = run([*args, str(opath)])
            assert rc == 0 and out == gnu(args, odata), args

    # Deep-common-prefix lex buckets (>192 lines sharing a >8-byte
    # prefix, differences deep in the line) exercise the MSD leaf
    # rec_p reload; short-line buckets >512 exercise u64 quicksort.
    deep_lines = [f"2026-12-10T12:00:00Z level=INFO msg-{i:04d} payload".encode()
                  for i in range(800)]
    random.Random(7).shuffle(deep_lines)
    deep = b"\n".join(deep_lines) + b"\n"
    with tempfile.TemporaryDirectory() as td:
        dpath = Path(td) / "deep.txt"
        dpath.write_bytes(deep)
        for args in ([], ["-r"], ["-u"]):
            rc, out = run([*args, str(dpath)])
            assert rc == 0 and out == gnu(args, deep), args
        short_lines = [f"{(i * 7919) % 100000:05d}".encode() for i in range(5000)]
        sdata2 = b"\n".join(short_lines) + b"\n"
        spath = Path(td) / "short2.txt"
        spath.write_bytes(sdata2)
        for args in ([], ["-r"], ["-u"], ["-r", "-u"]):
            rc, out = run([*args, str(spath)])
            assert rc == 0 and out == gnu(args, sdata2), args

    print("test_ssort_cli92: ok")


if __name__ == "__main__":
    main()
