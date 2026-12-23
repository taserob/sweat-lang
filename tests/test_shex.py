"""Tests for apps/shex: canonical/plain/include dump formats byte-exact
against a Python reference, plain and canonical reverse round-trips
(all 256 byte values, large 4 MB binary), stdin, seek/length, error
exit codes, Sweat compile-verification of -i output, and speed sanity.
Builds build/shex with the stage2 compiler when missing.
"""
import os
import random
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "build" / "shex"
STAGE2 = ROOT / "build" / "sweat-stage2"
ENV = {**os.environ, "LC_ALL": "C"}


def ensure_binary():
    if BIN.is_file():
        return
    assert STAGE2.is_file(), "build/sweat-stage2 missing; run make bootstrap"
    subprocess.run(
        [str(STAGE2), "build", "apps/shex", "--release", "--strip",
         "--no-cache", "-o", str(BIN)],
        cwd=ROOT, check=True, capture_output=True, env=ENV)


def run(args, inp=None):
    r = subprocess.run([str(BIN), *args], input=inp, capture_output=True,
                       env=ENV, timeout=120)
    return r.returncode, r.stdout, r.stderr


def ref_canonical(data, cols=16, group=8, upper=False, seek=0):
    fmt = "{:02X}" if upper else "{:02x}"

    def width(cols_, group_):
        if group_ <= 0 or group_ >= cols_:
            ngroups = 1
        else:
            ngroups = -(-cols_ // group_)
        return 3 * cols_ - 1 + (ngroups - 1)

    full_w = width(cols, group)
    out = []
    for off in range(0, len(data), cols):
        chunk = data[off:off + cols]
        if group > 0:
            parts = []
            for i in range(0, len(chunk), group):
                parts.append(" ".join(fmt.format(b) for b in chunk[i:i + group]))
            hexpart = "  ".join(parts)
        else:
            hexpart = " ".join(fmt.format(b) for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        out.append(f"{seek + off:08x}  {hexpart:<{full_w}}  |{ascii_part}|\n")
    return "".join(out).encode()


def ref_plain(data, upper=False):
    if not data:
        return b""
    h = data.hex()
    if upper:
        h = h.upper()
    return h.encode() + b"\n"


def check_file(data, args, inp=None):
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "in.bin"
        p.write_bytes(data)
        return run([*args, str(p)], inp=inp)


def main():
    ensure_binary()
    rng = random.Random(92)

    # --help / --version
    rc, out, err = run(["--version"])
    assert rc == 0 and out == b"shex 0.1.0\n", (rc, out)
    rc, out, err = run(["--help"])
    assert rc == 0 and b"Usage: shex" in out and b"--reverse" in out, (rc, out)

    # Spec example, byte-exact.
    rc, out, err = run([], inp=b"Hello, world!\n")
    assert rc == 0 and err == b"", (rc, err)
    assert out == b"00000000  48 65 6c 6c 6f 2c 20 77  6f 72 6c 64 21 0a        |Hello, world!.|\n", out

    # Canonical format vs reference across sizes and shapes.
    datasets = [
        b"",
        b"\x00",
        b"A",
        b"0123456789abcde",      # 15: partial row padding
        b"0123456789abcdef",    # 16: exactly one full row
        b"0123456789abcdefg",   # 17: full row + 1
        bytes(range(256)),      # every byte value incl. sidebar dots
        bytes(rng.randrange(256) for _ in range(1000)),
    ]
    shapes = [
        [], ["-c", "1"], ["-c", "2"], ["-c", "8"], ["-c", "32"], ["-c", "256"],
        ["-g", "1"], ["-g", "4"], ["-g", "16"], ["-g", "0"], ["-g", "100"],
        ["-c", "8", "-g", "2"], ["-u"], ["-c", "4", "-u"],
        ["--cols=24", "--groups=6"],
    ]
    shape_kwargs = [
        {}, {"cols": 1}, {"cols": 2}, {"cols": 8}, {"cols": 32}, {"cols": 256},
        {"group": 1}, {"group": 4}, {"group": 16}, {"group": 0}, {"group": 100},
        {"cols": 8, "group": 2}, {"upper": True}, {"cols": 4, "upper": True},
        {"cols": 24, "group": 6},
    ]
    for data in datasets:
        for args, kw in zip(shapes, shape_kwargs):
            rc, out, err = check_file(data, args)
            assert rc == 0 and err == b"", (args, len(data), rc, err)
            assert out == ref_canonical(data, **kw), (args, len(data), out[:120])

    # Plain mode vs reference.
    for data in datasets[1:]:
        for args, kw in [ (["-p"], {}), (["-p", "-u"], {"upper": True}),
                          (["--plain"], {}), (["-pu"], {"upper": True}) ]:
            rc, out, err = check_file(data, args)
            assert rc == 0 and out == ref_plain(data, **kw), (args, out[:80])
    rc, out, _ = run(["-p"], inp=b"")
    assert rc == 0 and out == b"", (rc, out)

    # Seek (decimal + hex) and length, on file and stdin.
    blob = bytes(rng.randrange(256) for _ in range(10000))
    for args, kw, refdata in [
        (["-s", "100"], {"seek": 100}, blob[100:]),
        (["-s", "0x100"], {"seek": 256}, blob[256:]),
        (["-s", "0X10", "-n", "32"], {"seek": 16}, blob[16:48]),
        (["-n", "0"], {}, b""),
        (["-n", "7"], {}, blob[:7]),
        (["--length=9"], {}, blob[:9]),
        (["-s", "999999"], {"seek": 999999}, b""),
        (["-s", "9990", "-n", "999"], {"seek": 9990}, blob[9990:]),
        (["-p", "-s", "0x20", "-n", "16"], {}, blob[32:48]),
    ]:
        rc, out, err = check_file(blob, args)
        assert rc == 0 and err == b"", (args, rc, err)
        if "-p" in args:
            assert out == ref_plain(refdata), (args, out[:80])
        else:
            assert out == ref_canonical(refdata, **kw), (args, out[:120])
    # stdin seek discards correctly.
    rc, out, _ = run(["-s", "0x10"], inp=blob)
    assert rc == 0 and out == ref_canonical(blob[16:], seek=16), out[:120]
    rc, out, _ = run(["-s", "999999"], inp=blob)
    assert rc == 0 and out == b"", (rc, out)
    # "-" operand behaves like stdin.
    rc, out, _ = run(["-"], inp=b"AB")
    assert rc == 0 and out == ref_canonical(b"AB"), out
    # -- stops option parsing (file named like an option via temp path is
    # covered by the missing-file error below); -s beyond EOF on stdin
    # already covered. Attached short values:
    rc, out, _ = run(["-c8", "-n4"], inp=blob)
    assert rc == 0 and out == ref_canonical(blob[:4], cols=8), out[:120]

    # Plain + canonical round-trips.
    def roundtrip(data, dump_args):
        rc, dumped, derr = check_file(data, dump_args)
        assert rc == 0, (dump_args, derr)
        rc, back, rerr = run(["-r"], inp=dumped)
        assert rc == 0 and back == data, (dump_args, rc, rerr, len(back), len(data))
        rc, back, rerr = run(["--reverse"], inp=dumped)
        assert rc == 0 and back == data, (dump_args, rc, rerr)

    roundtrip(bytes(range(256)), ["-p"])
    roundtrip(bytes(range(256)), [])
    roundtrip(b"", ["-p"])
    roundtrip(b"", [])
    roundtrip(blob, ["-p"])
    roundtrip(blob, ["-p", "-u"])
    roundtrip(blob, [])
    roundtrip(blob, ["-c", "32", "-g", "4"])
    roundtrip(blob, ["-c", "7"])
    # Plain text with irregular whitespace splits.
    hexed = blob[:200].hex()
    spaced = "  \n".join(hexed[i:i + 3] for i in range(0, len(hexed), 3))
    rc, back, _ = run(["-r"], inp=spaced.encode())
    assert rc == 0 and back == blob[:200], (rc, back[:20])
    # Uppercase plain hex and xxd-style lines.
    rc, back, _ = run(["-r"], inp=blob[:50].hex().upper().encode() + b"\n")
    assert rc == 0 and back == blob[:50], rc
    xxd_like = b"00000000: 4865 6c6c 6f2c 2077 6f72 6c64 210a\n0000000d: 5859\n"
    rc, back, _ = run(["-r"], inp=xxd_like)
    assert rc == 0 and back == b"Hello, world!\nXY", (rc, back)

    # Large 4 MB binary: plain and canonical round-trips + speed sanity.
    big = rng.randbytes(4 * 1024 * 1024) if hasattr(rng, "randbytes") else bytes(
        rng.randrange(256) for _ in range(4 * 1024 * 1024))
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "big.bin"
        p.write_bytes(big)
        t0 = time.perf_counter()
        rc, plain, _ = run(["-p", str(p)])
        dt_plain = time.perf_counter() - t0
        assert rc == 0 and plain == big.hex().encode() + b"\n"
        rc, back, _ = run(["-r"], inp=plain)
        assert rc == 0 and back == big, (rc, len(back))
        t0 = time.perf_counter()
        rc, canon, _ = run([str(p)])
        dt_canon = time.perf_counter() - t0
        assert rc == 0 and canon.startswith(b"00000000  ")
        rc, back, _ = run(["-r"], inp=canon)
        assert rc == 0 and back == big, (rc, len(back))
        assert dt_plain < 10.0 and dt_canon < 10.0, (dt_plain, dt_canon)
        print(f"test_shex: 4MB plain dump {dt_plain:.2f}s canonical dump {dt_canon:.2f}s")

    # Include mode: exact text and compile-verified with sweat-stage2.
    rc, out, _ = run(["-i"], inp=b"AB\x00\xff")
    assert rc == 0 and out == b'const DATA: Bytes = b"\\x41\\x42\\x00\\xff"\n', out
    rc, out, _ = run(["-i"], inp=b"")
    assert rc == 0 and out == b'const DATA: Bytes = b""\n', out
    rc, out, _ = run(["-i", "-u"], inp=b"\xab\xcd")
    assert rc == 0 and out == b'const DATA: Bytes = b"\\xAB\\xCD"\n', out

    def compile_check(data):
        rc, lit, _ = run(["-i"], inp=data)
        assert rc == 0, (rc, lit)
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src"
            src.mkdir()
            (src / "main.swt").write_text(
                "module inctest.main\n"
                "use std.io (println)\n"
                + lit.decode()
                + 'fn main() io { let n = DATA.len(); println("n={n}") }\n')
            (Path(td) / "sweat.json").write_text(
                '{ "name": "inctest", "version": "0.1.0", "src": "src" }\n')
            outbin = Path(td) / "inctest-bin"
            r = subprocess.run(
                [str(STAGE2), "build", td, "--release", "--strip",
                 "--no-cache", "-o", str(outbin)],
                capture_output=True, env=ENV, timeout=180)
            assert r.returncode == 0, r.stderr[:400]
            r = subprocess.run([str(outbin)], capture_output=True, env=ENV, timeout=30)
            assert r.returncode == 0 and r.stdout == f"n={len(data)}\n".encode(), (r.stdout, r.stderr)

    compile_check(b"")
    compile_check(b"Hello, world!\n")
    compile_check(bytes(range(256)))

    # Error cases: exit codes and clean reverse rejection (no stdout).
    rc, out, err = run(["/nonexistent-shex-file.bin"])
    assert rc == 1 and out == b"" and err != b"", (rc, out, err)
    with tempfile.TemporaryDirectory() as td:
        rc, out, err = run([td])  # directory
        assert rc == 1 and out == b"", (rc, out, err)
    for args in (["-z"], ["--bogus"], ["-c"], ["--cols"], ["-c", "0"],
                 ["-c", "257"], ["-g", "257"], ["-c", "abc"], ["-s", "xyz"],
                 ["-s", "0x"], ["-n", "-1"], ["-c", "16", "a.bin", "b.bin"]):
        rc, out, err = run(args, inp=b"data")
        assert rc == 2, (args, rc, out, err)
    for bad in (b"zz", b"abc", b"48 6g\n", b"48656c6c6f2", b"48 65 6c\x00\n"):
        rc, out, err = run(["-r"], inp=bad)
        assert rc == 1 and out == b"", (bad, rc, out, err)
    rc, out, err = run(["-r"], inp=b"00000000  48 6g  |Hg|\n")
    assert rc == 1 and out == b"", (rc, out, err)
    rc, out, err = run(["-r"], inp=b"00000000  486  |...\n")
    assert rc == 1 and out == b"", (rc, out, err)
    # Missing file with -r also exits 1.
    rc, out, err = run(["-r", "/nonexistent-shex-hex.txt"])
    assert rc == 1 and out == b"", (rc, out, err)

    print("test_shex: ok")


if __name__ == "__main__":
    main()
