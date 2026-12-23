#!/usr/bin/env python3
"""Regression tests for the fast hash/zstd paths (hashcli + szstd bulk I/O).

Covers, with no timing assertions (CI noise):
  * sb3sum byte-identity across -j1/default/-j8 (parallel chunk-tree
    windows must never change the digest) at boundary sizes, plus the
    known empty-input BLAKE3 vector;
  * ssha256sum against hashlib.sha256 at the same sizes;
  * multi-file batches: exact argument order on stdout, per-file
    stderr messages, exit status 1 when any file is missing;
  * stdin hashing and -c manifest verification for both tools;
  * szstd round-trips (incl. multi-frame concat, levels -1/-3,
    --max-output) and interop both ways with system zstd when present;
  * szstd error semantics (truncated/garbage/empty -> rc 1 + stderr).

Builds sb3sum/ssha256sum/szstd with --compiler into a temp dir.
Python standard library only.
"""

import argparse
import hashlib
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BLAKE3_EMPTY = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
SIZES = [0, 1, 1023, 1024, 1025, 4096, 65536, 1048576,
         2097151, 2097152, 2097153, 8388607, 8388608, 8388609,
         16777215, 16777217]


def run(cmd, inp=None, expected=0):
    p = subprocess.run(cmd, input=inp, capture_output=True, timeout=300)
    assert p.returncode == expected, (cmd, p.returncode, p.stderr)
    return p


def pattern(n):
    tile = bytes((i * 31 + 7) % 251 for i in range(65536))
    return (tile * (n // len(tile) + 1))[:n]


def build(compiler, scratch):
    bins = {}
    for app in ("sb3sum", "ssha256sum", "szstd"):
        exe = scratch / app
        run([str(compiler), "build", str(ROOT / "apps" / app),
             "--release", "--strip", "--no-cache", "-o", str(exe)])
        bins[app] = exe
    return bins


def check_sizes(bins, scratch):
    data_dir = scratch / "sizes"
    data_dir.mkdir()
    for size in SIZES:
        path = data_dir / f"f{size}.bin"
        data = pattern(size)
        path.write_bytes(data)
        expect_sha = hashlib.sha256(data).hexdigest()
        sha = run([str(bins["ssha256sum"]), str(path)]).stdout.decode()
        assert sha == f"{expect_sha}  {path}\n", (size, sha)
        outs = set()
        for threads in (["-j1"], [], ["-j8"]):
            out = run([str(bins["sb3sum"])] + threads + [str(path)]).stdout
            outs.add(out)
        assert len(outs) == 1, (size, outs)
        line = outs.pop().decode()
        digest = line.split(" ")[0]
        if size == 0:
            assert digest == BLAKE3_EMPTY, digest
        if size == len(data) and size:
            pass  # digest equality across thread counts is the check
    print("boundary-size identity passed")


def check_stdin_and_check(bins, scratch):
    data = pattern(1234567)
    path = scratch / "stdin.bin"
    path.write_bytes(data)
    for app, oracle in (("sb3sum", None), ("ssha256sum", hashlib.sha256(data).hexdigest())):
        via_file = run([str(bins[app]), str(path)]).stdout.decode().split(" ")[0]
        via_stdin = run([str(bins[app]), "-"], inp=data).stdout.decode().split(" ")[0]
        assert via_file == via_stdin, (app, via_file, via_stdin)
        if oracle:
            assert via_file == oracle
    manifests = {}
    for app in ("sb3sum", "ssha256sum"):
        manifest = scratch / f"manifest-{app}.txt"
        manifest.write_bytes(run([str(bins[app]), str(path)]).stdout)
        manifests[app] = manifest
        p = run([str(bins[app]), "-c", str(manifest)])
        assert b": OK" in p.stdout, p.stdout
    # Tamper: verification must fail with exit 1.
    path.write_bytes(pattern(1234567)[:-1] + b"\x00")
    for app, manifest in manifests.items():
        assert run([str(bins[app]), "-c", str(manifest)], expected=1).returncode == 1
    print("stdin and check-mode passed")


def check_batch(bins, scratch):
    batch = scratch / "batch"
    batch.mkdir()
    files = []
    for i, size in enumerate([2097153, 1048576, 4194305, 65536, 3145729, 8388609, 1025]):
        path = batch / f"b{i}.bin"
        path.write_bytes(pattern(size))
        files.append(path)
    for app in ("sb3sum", "ssha256sum"):
        expected = b"".join(run([str(bins[app]), "-j1", str(f)]).stdout for f in files)
        got = run([str(bins[app])] + [str(f) for f in files]).stdout
        assert got == expected, (app, got, expected)
        assert [ln.split("/")[-1].split("\n")[0] for ln in got.decode().splitlines()] == \
               [f.name for f in files]
    # Missing file in the middle: good lines keep order, rc=1, stderr names it.
    mixed = [files[1], batch / "nope.bin", files[3]]
    for app in ("sb3sum", "ssha256sum"):
        p = run([str(bins[app])] + [str(f) for f in mixed], expected=1)
        first = run([str(bins[app]), str(files[1])]).stdout
        third = run([str(bins[app]), str(files[3])]).stdout
        assert p.stdout == first + third, (app, p.stdout, first, third)
        assert b"nope.bin" in p.stderr, (app, p.stderr)
    print("multi-file batch order/errors passed")


def check_szstd(bins, scratch):
    tool = str(bins["szstd"])
    ref = shutil.which("zstd")
    for size in (0, 1, 4096, 1048577, 3145729):
        data = pattern(size)
        packed = run([tool, "-c"], inp=data).stdout
        assert run([tool, "-dc"], inp=packed).stdout == data, size
        if ref:
            assert run([ref, "-qdc"], inp=packed).stdout == data, size
            other = run([ref, "-qc"], inp=data).stdout
            assert run([tool, "-dc"], inp=other).stdout == data, size
    for level in ("-1", "-3"):
        data = pattern(2097153)
        packed = run([tool, level, "-c"], inp=data).stdout
        assert run([tool, "-dc"], inp=packed).stdout == data, level
        if ref:
            assert run([ref, "-qdc"], inp=packed).stdout == data, level
    # Multi-frame stream and limits.
    f1 = run([tool, "-c"], inp=b"hello ").stdout
    f2 = run([tool, "-c"], inp=b"world").stdout
    assert run([tool, "-dc"], inp=f1 + f2).stdout == b"hello world"
    data = pattern(100000)
    packed = run([tool, "-c"], inp=data).stdout
    p = run([tool, "-dc", "--max-output", "1000"], inp=packed, expected=1)
    assert p.stderr
    for bad in (b"", b"garbagegarbage", packed[:len(packed) // 2], packed[:9]):
        p = run([tool, "-dc"], inp=bad, expected=1)
        assert p.stderr, bad[:10]
    print("szstd bulk streaming passed", "(with system zstd interop)" if ref else "(no system zstd)")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default=ROOT / "build/sweat-stage2")
    args = parser.parse_args()
    compiler = Path(args.compiler).resolve()
    assert compiler.is_file(), compiler
    (ROOT / "build").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="hash-zstd-fast92-", dir=ROOT / "build") as tmp:
        scratch = Path(tmp)
        bins = build(compiler, scratch)
        check_sizes(bins, scratch)
        check_stdin_and_check(bins, scratch)
        check_batch(bins, scratch)
        check_szstd(bins, scratch)
    print("HASH_ZSTD_FAST92_TESTS_OK")


if __name__ == "__main__":
    main()
