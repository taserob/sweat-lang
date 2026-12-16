"""Run from the repository root after building sgzip and szstd."""
import argparse
import gzip
from pathlib import Path
import random
import shutil
from statistics import median
import struct
import subprocess
import tempfile
import time
import zlib


def run(tool, *args, data=b"", status=0):
    p = subprocess.run([tool, *args], input=data, capture_output=True, timeout=30)
    assert p.returncode == status, (tool, args, p.returncode, p.stderr)
    if status:
        assert p.stderr, (tool, args)
        if tool.startswith("build/"):
            assert not p.stdout, (tool, args)
    return p.stdout


def check(name, path, log):
    tool = "build/s" + name
    reference = shutil.which(name)
    assert b"--max-output" in run(tool, "--help")
    assert run(tool, "--version").startswith(("s" + name + " ").encode())
    for args in (("--bad",), ("a", "b"), ("--max-output",), ("--max-input", "-1"),
                 ("--max-output", "0"), ("--max-input", "oops")):
        run(tool, *args, status=2)
    run(tool, path.with_name("missing"), status=1)
    for raw in (b"", bytes(range(256)) * 513, b"x" * 1048576, log):
        packed = run(tool, "-c", "-", data=raw)
        assert run(tool, "-dc", data=packed) == raw
        if reference:
            assert run(reference, "-dc", data=packed) == raw
            other = run(reference, "-c", data=raw)
            assert run(tool, "-d", data=other) == raw

    packed = run(tool, "--max-input", str(len(log)), "--", path)
    compressed = path.with_suffix("." + name)
    compressed.write_bytes(packed)
    assert run(tool, "--decompress", "--max-output", str(len(log)), compressed) == log
    run(tool, "--max-input", str(len(log) - 1), path, status=1)
    run(tool, "-d", "--max-output", str(len(log) - 1), compressed, status=1)
    run(tool, "--max-input", "1", data=b"ab", status=1)
    tiny = run(tool, data=b"abc")
    assert run(tool, "-d", data=tiny + tiny) == b"abcabc"
    run(tool, "-d", "--max-output", "5", data=tiny + tiny, status=1)
    for bad in (b"", b"garbage", tiny[:-1], tiny[:-1] + bytes([tiny[-1] ^ 1])):
        run(tool, "-d", data=bad, status=1)
        if reference:
            run(reference, "-dc", data=bad, status=1)
    print(tool, "passed", "(reference missing, skipped interop)" if not reference else "(including interop)")


def check_gzip_history(path):
    tool = "build/sgzip"
    # Mix long back-references crossing input batches with short, overlapping matches.
    rng = random.Random(49)
    prefix = rng.randbytes(23000)
    raw = prefix + rng.randbytes(30000) * 4 + b"".join(bytes(range(n)) * 513 for n in range(1, 10))
    for strategy in (zlib.Z_DEFAULT_STRATEGY, zlib.Z_FIXED):
        c = zlib.compressobj(6, zlib.DEFLATED, 31, 8, strategy)
        path.write_bytes(c.compress(raw) + c.flush() + gzip.compress(prefix))
        size = len(raw) + len(prefix)
        assert run(tool, "-dc", "--max-output", str(size), path) == raw + prefix
        run(tool, "-dc", "--max-output", str(size - 1), path, status=1)

    # A new member cannot refer to its predecessor, even with matching CRC and size.
    c = zlib.compressobj(6, zlib.DEFLATED, -15, zdict=prefix)
    body = c.compress(prefix) + c.flush()
    header = gzip.compress(b"")[:10]
    trailer = struct.pack("<II", zlib.crc32(prefix), len(prefix))
    run(tool, "-dc", data=gzip.compress(prefix) + header + body + trailer, status=1)
    print(tool, "passed gzip history and member boundary checks")


def measure(cmd, source, dest):
    timings = []
    for _ in range(5):
        with source.open("rb") as src, dest.open("wb") as dst:
            start = time.perf_counter()
            subprocess.run(cmd, stdin=src, stdout=dst, check=True)
            timings.append((time.perf_counter() - start) * 1000)
    # wait4 ru_maxrss includes the harness before exec on some Linux kernels.
    # Sample post-exec VmHWM in a separate run to avoid affecting timings.
    peak = 0
    binary = Path(shutil.which(cmd[0])).resolve()
    with source.open("rb") as src, dest.open("wb") as dst:
        with subprocess.Popen(cmd, stdin=src, stdout=dst) as p:
            proc = Path(f"/proc/{p.pid}")
            while p.poll() is None:
                try:
                    if (proc / "exe").resolve() != binary:
                        continue
                    lines = (proc / "status").read_text().splitlines()
                except (FileNotFoundError, ProcessLookupError):
                    break
                for line in lines:
                    if line.startswith("VmHWM:"):
                        peak = max(peak, int(line.split()[1]))
                time.sleep(0.0005)
            assert p.returncode == 0, cmd
    return median(timings), peak / 1024


def bench(name, path):
    packed, decoded = path.with_suffix(".packed"), path.with_suffix(".decoded")
    for tool in ["build/s" + name, name]:
        if not shutil.which(tool):
            continue
        encode, enc_mem = measure([tool, "-c"], path, packed)
        decode, dec_mem = measure([tool, "-dc"], packed, decoded)
        assert decoded.read_bytes() == path.read_bytes()
        print(f"{tool}: {path.stat().st_size} -> {packed.stat().st_size} bytes, "
              f"encode {encode:.1f} ms, decode {decode:.1f} ms, "
              f"peak RSS {enc_mem:.1f}/{dec_mem:.1f} MiB")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bench", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as root:
        path = Path(root) / "events.log"
        log = b"".join(f"GET /events?id={i:07d} status=200 elapsed={i % 999}ms\n".encode()
                       for i in range(200000))
        path.write_bytes(log)
        for codec in ("gzip", "zstd"):
            check(codec, path, log)
        check_gzip_history(path.with_suffix(".history.gz"))
        if args.bench:
            for codec in ("gzip", "zstd"):
                bench(codec, path)
