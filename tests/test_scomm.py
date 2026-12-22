#!/usr/bin/env python3
"""Differential tests for scomm against GNU comm (LC_ALL=C, byte order).

Covers the run/emit fast paths: adjacent unequal rows, duplicate runs at
file and refill-block starts, runs spanning refills, embedded terminator
bytes, unterminated final records, non-ASCII records, -z records, and
the unsorted-input diagnostic. Uses build/scomm by default; set
SCOMM_BIN to test another build.
"""
import os
import random
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCOMM = Path(os.environ.get("SCOMM_BIN", ROOT / "build" / "scomm"))
ENV = dict(os.environ, LC_ALL="C")


IS_GNU_COMM = b"GNU coreutils" in subprocess.run(
    ["comm", "--version"], capture_output=True, timeout=10, env=ENV
).stdout


def run(program, args, data=b"", cwd=None, out=subprocess.PIPE):
    return subprocess.run([str(program), *args], input=data, stdout=out,
                          stderr=subprocess.PIPE, timeout=60, env=ENV, cwd=cwd)


def ref_comm(args, data=b"", cwd=None):
    """Exact POSIX/GNU C-locale byte-order comm oracle for sorted inputs."""
    s1 = s2 = s3 = False
    sep = b"\n"
    operands = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            operands.extend(args[i + 1:])
            break
        if arg.startswith("-") and arg != "-":
            for ch in arg[1:]:
                if ch == "1":
                    s1 = True
                elif ch == "2":
                    s2 = True
                elif ch == "3":
                    s3 = True
                elif ch == "z":
                    sep = b"\0"
                else:
                    raise ValueError(f"unsupported test option -{ch}")
        else:
            operands.append(arg)
        i += 1
    assert len(operands) == 2, args

    def load(op):
        if op == "-":
            blob = data
        else:
            p = Path(op)
            if cwd is not None and not p.is_absolute():
                p = Path(cwd) / p
            blob = p.read_bytes()
        if not blob:
            return []
        if blob.endswith(sep):
            blob = blob[:-1]
        return blob.split(sep)

    left = load(operands[0])
    right = load(operands[1])
    assert left == sorted(left) and right == sorted(right), "ref_comm expects sorted inputs"
    p1 = b""
    p2 = b"" if s1 else b"\t"
    p3 = b"\t" * ((0 if s1 else 1) + (0 if s2 else 1))
    out = []
    li = ri = 0
    while li < len(left) and ri < len(right):
        lv, rv = left[li], right[ri]
        if lv < rv:
            if not s1:
                out.append(p1 + lv + sep)
            li += 1
        elif lv > rv:
            if not s2:
                out.append(p2 + rv + sep)
            ri += 1
        else:
            if not s3:
                out.append(p3 + lv + sep)
            li += 1
            ri += 1
    while li < len(left):
        if not s1:
            out.append(p1 + left[li] + sep)
        li += 1
    while ri < len(right):
        if not s2:
            out.append(p2 + right[ri] + sep)
        ri += 1
    return b"".join(out)


def check(args, a, b, data=b"", cwd=None):
    """scomm must match POSIX/GNU C-locale comm byte-for-byte on sorted inputs."""
    actual = run(SCOMM, args, data, cwd)
    expected = ref_comm(args, data, cwd)
    assert actual.returncode == 0, (args, actual.returncode, actual.stderr)
    assert actual.stdout == expected, (args, actual.stdout[:200], expected[:200])
    assert not actual.stderr, (args, actual.stderr)
    if IS_GNU_COMM:
        ref = run("comm", args, data, cwd)
        assert actual.returncode == ref.returncode, (args, actual.returncode, ref.returncode, actual.stderr)
        assert actual.stdout == ref.stdout, (args, actual.stdout[:200], ref.stdout[:200])
        assert bool(actual.stderr) == bool(ref.stderr), (args, actual.stderr, ref.stderr)


def write(directory, name, data):
    path = directory / name
    path.write_bytes(data)
    return path


def main():
    if not SCOMM.exists():
        raise SystemExit(f"scomm binary not found at {SCOMM} (set SCOMM_BIN or build apps/scomm)")
    flags_list = ("", "1", "2", "3", "12", "13", "23", "123")
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        a, b = d / "a", d / "b"

        # help/version, argument and I/O errors
        for flag in ("--help", "--version"):
            p = run(SCOMM, [flag])
            assert p.returncode == 0 and p.stdout, flag
        a.write_bytes(b"abc\n")
        b.write_bytes(b"def\n")
        for args in ([], ["--bad"], [str(a)], [str(a), str(b), str(a)],
                     [str(a), str(d / "missing")], [str(d), "-"], ["-9", str(a), str(b)]):
            p = run(SCOMM, args)
            assert p.returncode == 1 and not p.stdout and p.stderr.startswith(b"scomm: "), (args, p)
        with open("/dev/full", "wb") as full:
            p = run(SCOMM, [str(a), str(b)], out=full)
            assert p.returncode == 1, p
        # operand beginning with '-' after '--'
        write(d, "-x", b"one\n")
        p = run(SCOMM, ["--", "-x", "a"], cwd=d)
        q = run("comm", ["--", "-x", "a"], cwd=d)
        assert (p.returncode, p.stdout) == (q.returncode, q.stdout) == (0, b"\tabc\none\n")

        # short records around the 8/16-byte compare boundaries, empty
        # records, embedded NUL/LF and high bytes; every suppression flag combination
        for sep, option in ((b"\n", ""), (b"\0", "z")):
            emb = b"\0" if sep == b"\n" else b"\n"
            left = sep.join([b"", emb, emb * 2, b"a", b"aa", b"a" * 7, b"a" * 8,
                             b"a" * 8 + emb, b"a" * 9, b"a" * 15, b"a" * 16,
                             b"a" * 16 + emb, b"a" * 17, b"b", b"\x80", b"\xff", b"\xff\xff"])
            right = sep.join([b"", emb + b"a", b"a", b"a" * 8, b"a" * 8 + b"\x01",
                              b"a" * 16, b"a" * 17, b"b", b"\xfe", b"\xff"])
            a.write_bytes(left + sep)
            b.write_bytes(right + sep)
            for flags in flags_list:
                opts = ["-" + flags + option] if flags or option else []
                check([*opts, str(a), str(b)], a, b)
                check([*opts, str(a), "-"], a, b, data=b.read_bytes())
            # stdin on the left as well
            check((["-z"] if option else []) + ["-", str(b)], a, b, data=left + sep)

        # duplicate groups with unequal counts on both sides (surplus alternates)
        for sep, option in ((b"\n", ""), (b"\0", "z")):
            embedded = b"\0" if sep == b"\n" else b"\n"
            row = b"k" + embedded + sep
            a.write_bytes(sep * 3 + row * 700 + (b"m" + sep) * 5 + b"\xff")
            b.write_bytes(sep + row * 701 + (b"m" + sep) * 2 + b"\xff" + sep)
            for flags in flags_list:
                opts = ["-" + flags + option] if flags or option else []
                check([*opts, str(a), str(b)], a, b)
                check([*opts, "-", str(b)], a, b, data=a.read_bytes())

        # runs spanning reader refills (256 KiB blocks), unterminated tails
        a.write_bytes(b"same\n" * 60000 + b"tame\n")
        b.write_bytes(b"same\n" * 60000 + b"tnew")
        check([str(a), str(b)], a, b)
        check(["-12", str(a), "-"], a, b, data=a.read_bytes())
        blob = b"q" * 300000
        a.write_bytes(blob)
        b.write_bytes(blob + b"\n")
        check([str(a), str(b)], a, b)
        check([str(b), str(a)], a, b)

        # long records differing only near the end, and at the start
        rows = [b"x" * 250 + b"%06d\n" % i for i in range(4000)]
        a.write_bytes(b"".join(rows[::2]))
        b.write_bytes(b"".join(rows[::3]))
        check([str(a), str(b)], a, b)
        rows = [b"%06d" % i + b"y" * 250 + b"\n" for i in range(4000)]
        a.write_bytes(b"".join(rows[::2]))
        b.write_bytes(b"".join(rows[::3]))
        check([str(a), str(b)], a, b)

        # unsorted inputs: exact stdout/stderr/status, even when identical.
        # Sweat diagnoses descending pairs anywhere, including across blocks
        # and when a shorter prefix sorts before the previous record.
        for sep, option in ((b"\n", ""), (b"\0", "z")):
            embedded = b"\0" if sep == b"\n" else b"\n"
            for bad in (b"z" + sep + b"a" + sep, b"a" + embedded + sep + b"a" + sep,
                        b"z" * 262143 + sep + b"a"):
                terminated = bad if bad.endswith(sep) else bad + sep
                a.write_bytes(bad)
                b.write_bytes(bad)
                for flags, expected in (("12", terminated), ("123", b"")):
                    p = run(SCOMM, ["-" + flags + option, str(a), str(b)])
                    assert p.returncode == 1 and p.stdout == expected, (flags, option, p)
                    assert p.stderr == b"scomm: input is not in sorted order\n", p.stderr
        a.write_bytes(b"z\na\n")
        b.write_bytes(b"")
        p = run(SCOMM, [str(a), str(b)])
        assert (p.returncode, p.stdout, p.stderr) == (1, b"z\na\n", b"scomm: input is not in sorted order\n")

        # seeded random sorted corpora: duplicates, empties, high bytes,
        # records crossing block boundaries, both separators
        rng = random.Random(20261221)
        alphabet = [b"", b"a", b"ab", b"\x00", b"\xff\xfe", b"item", b"\x80z", b"a" * 13, b"q" * 40]
        for trial in range(48):
            sep = b"\n" if trial % 2 == 0 else b"\0"
            option = "z" if sep == b"\0" else ""
            pool = []
            for _ in range(rng.randrange(0, 60)):
                rec = rng.choice(alphabet) + (bytes([rng.randrange(256)]) if rng.random() < 0.3 and sep == b"\n" else b"")
                if sep in rec:
                    continue
                pool.append(rec)
            pool.sort()
            def side():
                out = []
                for rec in pool:
                    out.extend([rec] * rng.choice((0, 1, 1, 2, 3)))
                data = sep.join(out)
                if out and rng.random() < 0.7:
                    data += sep
                return data
            a.write_bytes(side())
            b.write_bytes(side())
            for flags in ("", "12", "123", "3"):
                opts = ["-" + flags + option] if flags or option else []
                check([*opts, str(a), str(b)], a, b)

    print("PASS scomm differential tests")


if __name__ == "__main__":
    main()
