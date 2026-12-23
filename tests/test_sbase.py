#!/usr/bin/env python3
"""Tests for apps/sbase (RFC 4648 base64/base64url/base32/base32hex/hex).

Builds apps/sbase with the given compiler, then verifies RFC 4648 test
vectors, random binary round-trips across all five encodings,
byte-identical differential output against Python's base64 module and
against GNU base64/base32 (default wrap, -w 64, -w 0), >128 KiB chunk
straddles, --no-pad encode/decode, --strict rejection of whitespace and
non-canonical trailing bits, corrupt-input and missing-file exit 1,
invalid-option exit 2, and a 10 MB speed sanity check.

Python standard library only.
"""

import argparse
import base64 as pyb64
import random
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "apps" / "sbase"

FORMATS = ["base64", "base64url", "base32", "base32hex", "hex"]


def run_cmd(command, cwd=ROOT, timeout=300, input_bytes=None):
    result = subprocess.run(
        [str(x) for x in command], cwd=cwd, input=input_bytes,
        capture_output=True, timeout=timeout,
    )
    return result.returncode, result.stdout, result.stderr


def py_encode(fmt, data):
    if fmt == "base64":
        return pyb64.b64encode(data)
    if fmt == "base64url":
        return pyb64.urlsafe_b64encode(data)
    if fmt == "base32":
        return pyb64.b32encode(data)
    if fmt == "base32hex":
        return pyb64.b32hexencode(data)
    return data.hex().encode()


def py_wrap(encoded: bytes, width: int) -> bytes:
    if width == 0 or not encoded:
        return encoded
    lines = [encoded[i:i + width] for i in range(0, len(encoded), width)]
    return b"\n".join(lines) + b"\n"


class Sbase:
    def __init__(self, exe):
        self.exe = exe

    def __call__(self, args, cwd, input_bytes=None, timeout=120):
        return run_cmd([self.exe, *args], cwd=cwd, input_bytes=input_bytes, timeout=timeout)

    def encode(self, fmt, data, extra=(), cwd=None):
        rc, out, err = self(["--" + fmt, *extra], cwd or ROOT, input_bytes=data)
        assert rc == 0 and err == b"", (fmt, extra, rc, out, err)
        return out

    def decode(self, fmt, data, extra=()):
        return self(["--" + fmt, "-d", *extra], ROOT, input_bytes=data)


def rfc_vectors(sbase, work):
    vectors = {
        "base64": [(b"", b""), (b"f", b"Zg=="), (b"fo", b"Zm8="), (b"foo", b"Zm9v"),
                   (b"foob", b"Zm9vYg=="), (b"fooba", b"Zm9vYmE="), (b"foobar", b"Zm9vYmFy")],
        "base32": [(b"", b""), (b"f", b"MY======"), (b"fo", b"MZXQ===="), (b"foo", b"MZXW6==="),
                   (b"foob", b"MZXW6YQ="), (b"fooba", b"MZXW6YTB"), (b"foobar", b"MZXW6YTBOI======")],
        "hex": [(b"", b""), (b"f", b"66"), (b"fo", b"666f"), (b"foobar", b"666f6f626172")],
    }
    for fmt, pairs in vectors.items():
        # base64url/base32hex share vectors via the Python oracle below.
        for raw, encoded in pairs:
            got = sbase.encode(fmt, raw, extra=("-w", "0"))
            assert got == encoded, (fmt, raw, got, encoded)
            rc, out, err = sbase.decode(fmt, encoded)
            assert rc == 0 and out == raw, (fmt, encoded, rc, out, err)
    for fmt in ("base64url", "base32hex"):
        for raw in (b"", b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar", b"\xfb\xff\xfe"):
            want = py_encode(fmt, raw)
            got = sbase.encode(fmt, raw, extra=("-w", "0"))
            assert got == want, (fmt, raw, got, want)
            rc, out, err = sbase.decode(fmt, want)
            assert rc == 0 and out == raw, (fmt, want, rc, out, err)


def roundtrips_and_wrap(sbase, work):
    rng = random.Random(20261222)
    for size in (0, 1, 2, 3, 4, 5, 10, 100, 1000, 4097):
        data = rng.randbytes(size)
        for fmt in FORMATS:
            encoded = py_encode(fmt, data)
            for width in (0, 64, 76):
                got = sbase.encode(fmt, data, extra=("-w", str(width)))
                assert got == py_wrap(encoded, width), (fmt, size, width, got[:80])
            # Default wrap is 76.
            got = sbase.encode(fmt, data)
            assert got == py_wrap(encoded, 76), (fmt, size, "default")
            # Decode the canonical wrapped form back.
            rc, out, err = sbase.decode(fmt, py_wrap(encoded, 76))
            assert rc == 0 and out == data, (fmt, size, rc, out[:40], err)
            # No-pad round-trip.
            stripped = encoded.rstrip(b"=")
            got = sbase.encode(fmt, data, extra=("-w", "0", "--no-pad"))
            assert got == stripped, (fmt, size, "nopad-enc", got, stripped)
            rc, out, err = sbase.decode(fmt, stripped, extra=("--no-pad",))
            assert rc == 0 and out == data, (fmt, size, "nopad-dec", rc, out, err)


def gnu_differential(sbase, work):
    for tool, fmt in (("base64", "base64"), ("base32", "base32")):
        exe = shutil.which(tool)
        if not exe:
            print(f"gnu differential skipped: no {exe}")
            continue
        rng = random.Random(7)
        for size in (0, 1, 57, 5000, 200000):
            data = rng.randbytes(size)
            for args in ((), ("-w", "0"), ("-w", "64")):
                rc_g, out_g, err_g = run_cmd([exe, *args], input_bytes=data)
                assert rc_g == 0, (tool, args, err_g)
                got = sbase.encode(fmt, data, extra=args)
                assert got == out_g, (tool, args, size, got[:80], out_g[:80])
                # Decode GNU's output with sbase.
                rc, out, err = sbase.decode(fmt, out_g)
                assert rc == 0 and out == data, (tool, args, size, rc, err)


def decode_edges(sbase, work):
    def dec(fmt, data, extra=()):
        return sbase.decode(fmt, data, extra=extra)

    # Corrupt inputs: exit 1.
    for fmt, data in [("base64", b"Zg!"), ("base64", b"Zg="), ("base64", b"Zg"),
                      ("base64", b"Z"), ("base64", b"===="), ("base64", b"Z==="),
                      ("base32", b"MZXW6YQ"), ("base32", b"MZXW6Y=="),
                      ("hex", b"abc"), ("hex", b"zz"), ("hex", b"6g")]:
        rc, out, err = dec(fmt, data)
        assert rc == 1 and err, (fmt, data, rc, out, err)
    # Whitespace ignored by default, rejected under --strict.
    rc, out, err = dec("base64", b"Z m9\nv\tYmFy\r\n")
    assert rc == 0 and out == b"foobar", (rc, out, err)
    rc, out, err = dec("base64", b"Zm9v\nYmFy", extra=("--strict",))
    assert rc == 1, (rc, out, err)
    # Non-canonical trailing bits: accepted by default, rejected strict.
    rc, out, err = dec("base64", b"Zh==")
    assert rc == 0 and out == b"f", (rc, out, err)
    rc, out, err = dec("base64", b"Zh==", extra=("--strict",))
    assert rc == 1, (rc, out, err)
    rc, out, err = dec("base32", b"MZ======")
    assert rc == 0 and out == b"f", (rc, out, err)
    rc, out, err = dec("base32", b"MZ======", extra=("--strict",))
    assert rc == 1, (rc, out, err)
    # Canonical input passes --strict; data after padding: strict rejects,
    # default accepts the next quantum (GNU-compatible).
    rc, out, err = dec("base64", b"Zm9vYmFy", extra=("--strict",))
    assert rc == 0 and out == b"foobar", (rc, out, err)
    rc, out, err = dec("base64", b"Zg==Zg==")
    assert rc == 0 and out == b"ff", (rc, out, err)
    rc, out, err = dec("base64", b"Zg==Zg==", extra=("--strict",))
    assert rc == 1, (rc, out, err)
    # --no-pad decode rejects '=' anywhere.
    rc, out, err = dec("base64", b"Zg==", extra=("--no-pad",))
    assert rc == 1, (rc, out, err)
    # Uppercase hex accepted; lowercase is what we emit.
    rc, out, err = dec("hex", b"666F6F")
    assert rc == 0 and out == b"foo", (rc, out, err)
    # base64url alphabet is honoured and '+'/'/' rejected there.
    rc, out, err = dec("base64url", b"-_8=")
    assert rc == 0 and out == b"\xfb\xff", (rc, out, err)
    rc, out, err = dec("base64url", b"+/8=")
    assert rc == 1, (rc, out, err)


def io_and_errors(sbase, work):
    data = b"file content here\n" * 100
    (work / "in.bin").write_bytes(data)
    rc, out, err = sbase(["-w", "0", "in.bin"], work)
    assert rc == 0 and out == py_encode("base64", data) and err == b"", (rc, out, err)
    assert (work / "in.bin").read_bytes() == data  # file untouched by encode
    # Explicit "-" operand and format selector forms.
    rc, out, err = sbase(["--hex", "-"], work, input_bytes=b"AB")
    assert rc == 0 and out == b"4142\n", (rc, out, err)
    rc, out, err = sbase(["-f", "base32hex", "-w0"], work, input_bytes=b"foo")
    assert rc == 0 and out == pyb64.b32hexencode(b"foo"), (rc, out, err)
    rc, out, err = sbase(["--base16", "-w0"], work, input_bytes=b"foo")
    assert rc == 0 and out == b"666f6f", (rc, out, err)
    # Missing file: exit 1, message names the path.
    rc, out, err = sbase(["nope.bin"], work)
    assert rc == 1 and b"nope.bin" in err and out == b"", (rc, out, err)
    # Invalid options: exit 2.
    for args in (["--bogus"], ["-z"], ["-w"], ["-w", "NaN"], ["-f"], ["-f", "rot13"]):
        rc, out, err = sbase(args, work, input_bytes=b"x")
        assert rc == 2 and out == b"" and err, (args, rc, out, err)
    rc, out, err = sbase(["--version"], work)
    assert rc == 0 and out == b"sbase 0.1.0\n", (rc, out, err)
    rc, out, err = sbase(["--help"], work)
    assert rc == 0 and out.startswith(b"Usage: sbase"), (rc, out, err)


def big_case(sbase, work):
    rng = random.Random(99)
    data = rng.randbytes(10 * 1024 * 1024)
    (work / "big.bin").write_bytes(data)
    for fmt in FORMATS:
        start = time.perf_counter_ns()
        rc, out, err = sbase(["--" + fmt, "-w", "0", "big.bin"], work, timeout=120)
        enc_ms = (time.perf_counter_ns() - start) / 1e6
        assert rc == 0 and err == b"", (fmt, rc, err)
        assert out == py_encode(fmt, data), (fmt, "encode mismatch")
        start = time.perf_counter_ns()
        rc, back, err = sbase.decode(fmt, out)
        dec_ms = (time.perf_counter_ns() - start) / 1e6
        assert rc == 0 and back == data and err == b"", (fmt, rc, err)
        print(f"big {fmt}: encode {enc_ms:.1f} ms, decode {dec_ms:.1f} ms")
        assert enc_ms < 10000 and dec_ms < 10000, (fmt, enc_ms, dec_ms)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build" / "sweat-stage2")
    args = parser.parse_args()
    compiler = args.compiler.resolve()
    assert compiler.is_file(), f"compiler not found: {compiler}"
    with tempfile.TemporaryDirectory(prefix="sbase-") as tmp:
        work = Path(tmp)
        exe = work / "sbase"
        rc, out, err = run_cmd(
            [compiler, "build", APP, "--release", "--strip", "--no-cache", "--human", "-o", exe],
            timeout=600)
        assert rc == 0, (out, err)
        assert b"warning" not in (out + err).lower(), (out, err)
        sbase = Sbase(exe)
        rfc_vectors(sbase, work)
        roundtrips_and_wrap(sbase, work)
        gnu_differential(sbase, work)
        decode_edges(sbase, work)
        io_and_errors(sbase, work)
        big_case(sbase, work)
    print("SBASE_TESTS_OK")


if __name__ == "__main__":
    main()
