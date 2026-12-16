"""Differential checks for the embedded std.xz module. Run with python3 tests/test_xz.py."""
import lzma
from pathlib import Path
import random
import shutil
import subprocess
import tempfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
DRIVER = """module probe
use std.rt (to_usize)
use std.io (println)
use std.fs (read_bounded,atomic_write_bytes)
use std.env (args)
use std.xz (xz_decompress)
fn main() io {
  let a=args()
  let raw=match read_bounded(a[1usize],134217728usize) { .ok(v) { v.as_bytes() } .err(e) { panic(e.message) } }
  match xz_decompress(raw,to_usize(a[2usize].parse_u64().unwrap_or(0u64))) {
    .ok(b) { assert atomic_write_bytes(a[3usize],b).is_ok(); println("ok") }
    .err(e) { println(e) }
  }
}
"""


def test_xz():
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "probe.swt").write_text(DRIVER)
        subprocess.run([ROOT / "build/sweat-stage3", "build", "probe.swt",
                        "--release", "--human", "-o", "probe"], cwd=d, check=True)

        def run(data, limit, expected=None):
            (d / "data").write_bytes(data)
            p = subprocess.run(["./probe", "data", str(limit), "out"], cwd=d,
                               capture_output=True, timeout=30, check=True)
            if expected is None:
                assert b"XZ" in p.stdout and p.stdout.strip() != b"ok", p
            else:
                assert p.stdout.strip() == b"ok", p
                assert (d / "out").read_bytes() == expected

        rng = random.Random(14)
        for i, raw in enumerate([b"", b"a", rng.randbytes(200000), b"task"*750000,
                                 (b"0123456789"+rng.randbytes(9000))*50,
                                 rng.randbytes(123456)+b"b"*900000+bytes(range(256))*3000]):
            packed = lzma.compress(raw, check=[0, 1, 4, 10][i % 4])
            run(packed, len(raw), raw)
            if raw:
                run(packed, len(raw)-1)

        raw = b"abcdefghi"*10000
        for lc, lp, pb in [(0, 0, 0), (0, 4, 4), (4, 0, 2), (2, 2, 1)]:
            packed = lzma.compress(raw, filters=[dict(id=lzma.FILTER_LZMA2, lc=lc, lp=lp, pb=pb)])
            run(packed, len(raw), raw)
        padded = packed + bytes(8) + packed + bytes(4)
        run(padded, 2*len(raw), raw*2)
        run(padded, 2*len(raw)-1)
        run(packed + bytes(1), len(raw))
        run(packed + b"junk", len(raw))
        delta = [dict(id=lzma.FILTER_DELTA, dist=n) for n in (1, 4, 256)]
        last = dict(id=lzma.FILTER_LZMA2)
        sample = rng.randbytes(65537) + bytes([232, 233, 255, 0, 0, 0])*4096
        sample += bytes(rng.choices([232, 233, 0, 255, 1, 128], k=131072))
        for chain in [delta[:1], delta, *[[dict(id=f, start_offset=0xfffffff0)]
                                         for f in (lzma.FILTER_X86, lzma.FILTER_POWERPC,
                                                   lzma.FILTER_IA64, lzma.FILTER_ARM,
                                                   lzma.FILTER_ARMTHUMB, lzma.FILTER_SPARC)]]:
            payload = lzma.compress(sample, filters=chain+[last], check=lzma.CHECK_SHA256)
            run(payload, len(sample), sample)
            run(payload, len(sample)-1)
        # Preserve the header CRC so invalid filter metadata reaches the parser.
        valid = lzma.compress(raw, filters=[delta[0], last])
        for index, value in [(13, 5), (14, 12), (15, 0), (15, 127), (17, 3)]:
            bad = bytearray(valid)
            bad[index] = value
            end = 12 + 4*bad[12]
            bad[end:end+4] = zlib.crc32(bad[12:end]).to_bytes(4, "little")
            run(bad, len(raw))
        bad = bytearray(packed)
        bad[16] = 33
        bad[20:24] = zlib.crc32(bad[12:20]).to_bytes(4, "little")
        run(bad, len(raw))
        for i in range(len(packed)):
            run(packed[:i], len(raw))
        for i in [0, 7, 8, 12, 24, 30, -25, -19, -12, -1]:
            bad = bytearray(packed)
            bad[i] ^= 1
            run(bad, len(raw))
        if shutil.which("xz"):
            packed = subprocess.check_output(["xz", "--block-size=4096", "-c"], input=raw)
            run(packed, len(raw), raw)
            help_text = subprocess.check_output(["xz", "--long-help"])
            branches = bytes.fromhex("ef00000097000000938000000000009400000090e800000000000000")
            sample = branches*4096 + rng.randbytes(131071)
            for name in ("x86", "arm64", "riscv"):
                if ("--"+name).encode() in help_text:
                    chain = ["--"+name+"=start=4096", "--delta=dist=3", "--lzma2"]
                    payload = subprocess.check_output(["xz", "-c", "--block-size=4096", *chain], input=sample)
                    run(payload + valid, len(sample+raw), sample+raw)
        seed = (ROOT / "bootstrap/sweat-linux-x86_64.xz").read_bytes()
        raw = lzma.decompress(seed)
        run(seed, len(raw), raw)


if __name__ == "__main__":
    test_xz()
