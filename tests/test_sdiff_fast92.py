"""CLI92 regression checks for the records.diff fast paths.

Covers unified and normal output byte-identical to GNU diff
(--label headers to match sdiff's header format), context sizes,
chunked -q comparison (equal/differ/empty/stdin/missing), binary
content via GNU --text, no-trailing-newline edges, and a generated
50k-line scattered-change corpus. Builds build/sdiff with the
stage2 compiler when missing.
"""
import os
import random
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "build" / "sdiff"
STAGE2 = ROOT / "build" / "sweat-stage2"
ENV = {**os.environ, "LC_ALL": "C"}


def ensure_binary():
    if BIN.is_file():
        return
    assert STAGE2.is_file(), "build/sweat-stage2 missing; run make bootstrap"
    subprocess.run(
        [str(STAGE2), "build", "apps/sdiff", "--release", "--strip",
         "--no-cache", "-o", str(BIN)],
        cwd=ROOT, check=True, capture_output=True, env=ENV)


def run(args, inp=None):
    r = subprocess.run([str(BIN), *args], input=inp, capture_output=True,
                       env=ENV, timeout=30)
    return r.returncode, r.stdout, r.stderr


def gnu(args, a, b, inp=None):
    """GNU diff with labels matching sdiff's `--- path` headers."""
    cmd = ["diff", *args, "--label", a, "--label", b, a, b]
    r = subprocess.run(cmd, input=inp, capture_output=True, env=ENV, timeout=30)
    return r.returncode, r.stdout


def check_u(args, a_data, b_data, inp_a=None, inp_b=None):
    with tempfile.TemporaryDirectory() as td:
        pa = Path(td) / "a.txt"
        pb = Path(td) / "b.txt"
        pa.write_bytes(a_data)
        pb.write_bytes(b_data)
        arc = str(pa)
        brc = str(pb)
        rc, out, err = run([*args, arc, brc])
        grc, gout = gnu(args, arc, brc)
        assert rc == grc, (args, rc, grc, err)
        assert out == gout, (args, out[:200], gout[:200])
        assert err == b"", (args, err)


def check_both_modes(a_data, b_data):
    check_u(["-u"], a_data, b_data)
    check_u([], a_data, b_data)


def main():
    ensure_binary()
    rng = random.Random(92)

    identical = b"one\ntwo\nthree\n"
    check_both_modes(identical, identical)
    check_both_modes(b"", b"")
    check_both_modes(b"", b"only\n")
    check_both_modes(b"only\n", b"")
    check_both_modes(b"alpha\nbeta\ngamma\n", b"one\ntwo\nthree\n")
    check_both_modes(b"a\nb\nc\nd\ne\nf\ng\n", b"a\nB\nc\nd\ne\nf\nG\n")
    check_both_modes(b"x\n", b"y\n")
    check_both_modes(b"x", b"y")
    check_both_modes(b"same\nlast-no-newline", b"same\nlast-no-newline")
    check_both_modes(b"same\nlast-no-newline", b"same\nchanged-no-newline")
    check_both_modes(b"same\nlast\n", b"same\nlast-no-newline")
    check_both_modes(b"\n\n\n", b"\n\nx\n")
    check_both_modes(b"dup\ndup\ndup\n", b"dup\ndup\n")

    # Context sizes and where the change sits (prefix/suffix trims).
    base = b"".join(b"line%02d\n" % i for i in range(20))
    for pos in (0, 3, 10, 19):
        lines = base.split(b"\n")
        lines[pos] = b"CHANGED"
        changed = b"\n".join(lines)
        for args in (["-U0"], ["-U1"], ["-U3"], ["-U5"], ["--unified=2"], ["-u"]):
            check_u(args, base, changed)

    # Binary-ish content (NUL bytes within short lines): compare
    # against GNU --text so both treat the inputs as text.
    with tempfile.TemporaryDirectory() as td:
        pa = Path(td) / "a.bin"
        pb = Path(td) / "b.bin"
        pa.write_bytes(b"a\x00b\na\x00a\nb\n\x00\n")
        pb.write_bytes(b"a\x00b\na\x00z\nb\n\x00\n")
        rc, out, err = run(["-u", str(pa), str(pb)])
        g = subprocess.run(["diff", "-u", "--text", "--label", str(pa),
                            "--label", str(pb), str(pa), str(pb)],
                           capture_output=True, env=ENV)
        assert rc == g.returncode == 1 and out == g.stdout, (out[:120], g.stdout[:120])

    # -q brief mode: equal, differ, empty, stdin, missing.
    with tempfile.TemporaryDirectory() as td:
        pa = Path(td) / "a.txt"
        pb = Path(td) / "b.txt"
        pa.write_bytes(b"a\nb\n")
        pb.write_bytes(b"a\nb\n")
        rc, out, _ = run(["-q", str(pa), str(pb)])
        assert rc == 0 and out == b"", (rc, out)
        pb.write_bytes(b"a\nc\n")
        rc, out, _ = run(["-q", str(pa), str(pb)])
        assert rc == 1 and out == ("Files %s and %s differ\n" % (pa, pb)).encode(), out
        rc, out, _ = run(["--brief", str(pa), str(pb)])
        assert rc == 1
        pb.write_bytes(b"")
        rc, out, _ = run(["-q", str(pa), str(pb)])
        assert rc == 1, (rc, out)
        rc, out, err = run(["-q", str(pa), str(Path(td) / "missing.txt")])
        assert rc == 2 and b"cannot open" in err, (rc, err)
        rc, out, _ = run(["-q", "-", str(pa)], inp=b"a\nb\n")
        assert rc == 0 and out == b"", (rc, out)
        rc, out, _ = run(["-q", "-", str(pa)], inp=b"a\nx\n")
        assert rc == 1 and out.startswith(b"Files - and "), out
        rc, out, _ = run(["-q", str(pa), "-"], inp=b"a\nb\n")
        assert rc == 0, (rc, out)
        rc, out, _ = run(["-q", "-", "-"], inp=b"anything\n")
        assert rc == 0 and out == b"", (rc, out)

    # Stdin unified diff (one side).
    with tempfile.TemporaryDirectory() as td:
        pa = Path(td) / "a.txt"
        pa.write_bytes(b"a\nb\nc\n")
        rc, out, err = run(["-u", str(pa), "-"], inp=b"a\nx\nc\nd\n")
        g = subprocess.run(["diff", "-u", "--label", str(pa), "--label", "-",
                            str(pa), "-"], input=b"a\nx\nc\nd\n",
                           capture_output=True, env=ENV)
        assert rc == g.returncode and out == g.stdout, (out, g.stdout)

    # Large scattered-change corpus (50k lines): unified and normal
    # output byte-identical to GNU diff.
    lines = [("line %d content xxxxxxxx" % i).encode() for i in range(50000)]
    changed = lines[:]
    for i in range(0, 50000, 977):
        changed[i] = ("changed %d" % i).encode()
    del changed[40000:40100]
    changed[20000:20000] = [b"inserted-a", b"inserted-b"]
    a_data = b"\n".join(lines) + b"\n"
    b_data = b"\n".join(changed) + b"\n"
    check_both_modes(a_data, b_data)
    for args in (["-U0"], ["-U7"]):
        check_u(args, a_data, b_data)

    # Prompt-style corpus: frequent single-line changes, deletes and
    # inserts (exercises the window-resync path), plus a >8-line
    # changed block and a >8-line deletion (hash-table fallback).
    plines = [("row %d payload yyyyyyyy" % i).encode() for i in range(50000)]
    pchanged = []
    for i, l in enumerate(plines):
        if i % 97 == 96:
            continue
        pchanged.append(("replaced %d" % i).encode() if i % 89 == 0 else l)
        if i % 331 == 330:
            pchanged.append(("inserted after %d" % i).encode())
    check_both_modes(b"\n".join(plines) + b"\n", b"\n".join(pchanged) + b"\n")
    bchanged = plines[:]
    for i in range(20000, 20060):
        bchanged[i] = ("block changed %d" % i).encode()
    del bchanged[30000:30150]
    check_both_modes(b"\n".join(plines) + b"\n", b"\n".join(bchanged) + b"\n")

    # Large duplicate-heavy repeated lines (window path must match GNU).
    check_both_modes(b"X\n" * 6000 + b"Y\n", b"X\n" * 5999 + b"Y\n")
    check_both_modes(b"X\n" * 5999 + b"Y\n", b"X\n" * 6000 + b"Y\n")
    check_both_modes(b"same\n" * 7000, b"same\n" * 7000)
    check_both_modes(b"ab\n" * 5000 + b"cd\n", b"ab\n" * 4999 + b"ef\n" + b"cd\n")

    # Streaming sync-diff adversarial shapes: close edit clusters
    # (delete + insert separated by one matched line), blank-line and
    # repeated-line traps, consecutive changes, first/last line edits.
    # Each must match GNU exactly or bail cleanly to the indexed path.
    ulines = [("uniq %05d payload zzzzzzzz" % i).encode() for i in range(6000)]
    uchanged = ulines[:]
    del uchanged[3000]
    uchanged.insert(3002, b"inserted close by")
    uchanged[100] = b"changed hundred"
    uchanged[-1] = b"changed final line"
    uchanged[0] = b"changed first line"
    check_both_modes(b"\n".join(ulines) + b"\n", b"\n".join(uchanged) + b"\n")
    check_u(["-U0"], b"\n".join(ulines) + b"\n", b"\n".join(uchanged) + b"\n")
    check_u(["-U5"], b"\n".join(ulines) + b"\n", b"\n".join(uchanged) + b"\n")

    blanks_a = []
    for i in range(3000):
        blanks_a.append(("code %d" % i).encode())
        blanks_a.append(b"")
    blanks_b = blanks_a[:]
    blanks_b[2000] = b""
    del blanks_b[4001]
    blanks_b.insert(5002, b"inserted between blanks")
    check_both_modes(b"\n".join(blanks_a) + b"\n", b"\n".join(blanks_b) + b"\n")

    check_both_modes(b"a\nx\ny\nb\nc\n" * 900, b"a\nb\nz\nc\n" * 900)
    consec_a = [("row %d" % i).encode() for i in range(5000)]
    consec_b = consec_a[:]
    for i in range(2500, 2505):
        consec_b[i] = ("replaced %d" % i).encode()
    check_both_modes(b"\n".join(consec_a) + b"\n", b"\n".join(consec_b) + b"\n")

    # Missing file in unified/normal modes: exit 2, no stdout.
    rc, out, err = run(["-u", "/nonexistent-sdiff-a", "/nonexistent-sdiff-b"])
    assert rc == 2 and out == b"" and b"cannot open" in err, (rc, out, err)

    print("test_sdiff_fast92: ok")


if __name__ == "__main__":
    main()
