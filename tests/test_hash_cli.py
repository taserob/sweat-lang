#!/usr/bin/env python3
"""Run against the release builds. Add --bench to time successful commands."""
import argparse
import hashlib
from pathlib import Path
import resource
import shutil
from statistics import median
import subprocess
import tempfile
import time

from test_cas_vcs import ref_blake3_hex

BUILD = Path(__file__).resolve().parents[1] / "build"
VECTORS = {
    "sha256sum": (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    ),
    "b3sum": (
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
    ),
}


def cap_memory():
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    resource.setrlimit(resource.RLIMIT_AS, (16 << 20, 16 << 20))


def exercise(directory, name, bench):
    tool = BUILD / ("s" + name)
    reference = shutil.which(name)

    def run(*args, data=b"", status=0, compare=False, limited=False, program=tool):
        result = subprocess.run(
            [program, *args], input=data, cwd=directory, capture_output=True,
            timeout=60, preexec_fn=cap_memory if limited else None,
        )
        assert result.returncode == status, (program, args, result)
        if compare and reference:
            expected = run(*args, data=data, status=status, program=reference)
            assert expected == result.stdout, (args, expected, result)
        return result.stdout

    assert tool.name.encode() in run("--help")
    assert tool.name.encode() in run("--version")
    run("--bad", status=2)
    run("--quiet", status=2)
    for data, digest in zip((b"", b"abc"), VECTORS[name]):
        assert run(data=data, compare=True) == f"{digest}  -\n".encode()
    for n in (55, 56, 63, 64, 65, 1023, 1024, 1025, 65535, 65536, 65537):
        data = bytes(i % 251 for i in range(n))
        digest = hashlib.sha256(data).hexdigest() if name == "sha256sum" else ref_blake3_hex(data)
        assert run("-", data=data) == f"{digest}  -\n".encode(), n

    (directory / "abc").write_bytes(b"abc")
    (directory / "-file").write_bytes(b"")
    (directory / "a b").write_bytes(b"abc")
    assert run("-c", data=run("a b", compare=True)) == b"a b: OK\n"
    sums = run("--", "abc", "-file", compare=True)
    manifest = directory / "sums"
    manifest.write_bytes(sums)
    ok = b"abc: OK\n-file: OK\n"
    assert run("-c", "sums", compare=True) == ok
    assert run("-c", "--quiet", data=sums * 100, limited=True) == b""
    assert run("--check", data=sums.replace(b"\n", b"\r\n")) == ok
    assert run("-c", "--quiet", "sums") == b""
    assert run("-c", data=sums[:64].upper() + b" *abc") == b"abc: OK\n"
    (directory / "abc").write_bytes(b"changed")
    assert run("-c", "sums", status=1, compare=True) == b"abc: FAILED\n-file: OK\n"
    run("missing", status=1, compare=True)
    assert run("--", "missing", "-file", status=1) == sums.splitlines(keepends=True)[1]
    run("-c", data=sums.replace(b"  abc", b"  missing"), status=1)
    for bad in (b"", b"broken\n" + sums, b"x" * 8193, sums[:66] + b"a\x00b"):
        run("-c", data=bad, status=1)

    # 32 MiB plus 17 bytes. BLAKE3 oracle generated with libblake3 1.8.7.
    big = directory / "big"
    with big.open("wb") as stream:
        for _ in range(32):
            stream.write(bytes(range(256)) * 4096)
        stream.write(bytes(range(17)))
    digest = "a0d30bd00ec1db11fd451aace4a004d2b4f320a3d0b7d0daf4e31e359e628cd9"
    if name == "sha256sum":
        with big.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
    record = run("big", limited=True, compare=True)
    assert record == f"{digest}  big\n".encode()
    assert run("-c", data=record, limited=True) == b"big: OK\n"
    print(tool.name, "passed", reference or "(no external CLI, vectors only)")
    if bench:
        for program in filter(None, (tool, reference)):
            for args in [(), ("big",)]:
                samples = []
                for _ in range(5):
                    start = time.perf_counter()
                    run(*args, program=program)
                    samples.append((time.perf_counter() - start) * 1000)
                print(program, args or "empty stdin", f"{median(samples):.3f} ms")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bench", action="store_true")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        for name in VECTORS:
            exercise(Path(tmp), name, options.bench)
