"""Regression tests for the mem_delim_project2 intrinsic (ID 280).

Covers the direct intrinsic contract (stop-before-row semantics for quotes,
CR, wrong width, >8-byte fields, empty lines, missing trailing LF, the
8-byte tail guard and the dst-capacity guard) and end-to-end apps/scsv
behaviour built normally and with --no-simd, which must agree byte for
byte. Run from the repository root:

    python3 tests/test_delim_project2.py [--compiler build/sweat-stage2]
"""
import argparse
import csv
import io
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def mirror(data: bytes, delim: int, f0: int, f1: int, width: int, crlf: bool, dcap: int):
    """Python mirror of the documented intrinsic contract."""
    out = bytearray()
    pos = 0
    while pos < len(data):
        rec_end = data.find(b"\n", pos)
        if rec_end == -1:
            break
        row = data[pos:rec_end]
        if not row or b'"' in row or b"\r" in row:
            break
        fields = row.split(bytes([delim]))
        if len(fields) != width:
            break
        a, b = fields[f0], fields[f1]
        if len(a) > 8 or len(b) > 8:
            break
        s0 = pos + sum(len(f) + 1 for f in fields[:f0])
        s1 = pos + sum(len(f) + 1 for f in fields[:f1])
        if s0 + 8 > len(data) or s1 + 8 > len(data):
            break
        if len(out) > dcap - 20:
            break
        out += a + bytes([delim]) + b + (b"\r\n" if crlf else b"\n")
        pos = rec_end + 1
    return pos, bytes(out)


PROBE_MAIN = """
use std.rt (mem_delim_project2, zeroed_bytes, store_u64, load_u64, addr_of, to_usize)
use std.io (println)

fn main() io -> Unit {
  var src = zeroed_bytes(SRCLENusize)
  STORE_LINES
  var dst = zeroed_bytes(DSTLENusize)
  var state = zeroed_bytes(24usize)
  let sp = unsafe { addr_of(state[0usize]) }
  let dp = unsafe { addr_of(dst[0usize]) }
  let xp = unsafe { addr_of(src[0usize]) }
  unsafe { store_u64(sp, 0usize, DCAPu64) }
  let pos = unsafe { mem_delim_project2(xp, SRCLENusize, dp, sp, SPECEXPR) }
  let written = unsafe { to_usize(load_u64(sp, 8usize)) }
  let rows = unsafe { to_usize(load_u64(sp, 16usize)) }
  println("pos={pos} written={written} rows={rows}")
  var i = 0usize
  var line = "dst:"
  while i < written {
    line += " {dst[i]}"
    i += 1usize
  }
  println(line)
}
"""


def run_probe(compiler: Path, work: Path, src: bytes, delim: int, f0: int, f1: int,
              width: int, crlf: bool, dcap: int) -> tuple:
    stores = "\n".join(f"  src[{i}usize] = {b}u8" for i, b in enumerate(src)) or "  src[0usize] = src[0usize]"
    spec = (str(delim) + "u64"
            + (f" | ({f0}u64 << 8u64)" if f0 else "")
            + (f" | ({f1}u64 << 24u64)" if f1 else "")
            + f" | ({width}u64 << 40u64)"
            + (" | (1u64 << 56u64)" if crlf else ""))
    main = (PROBE_MAIN.replace("SRCLEN", str(len(src)))
            .replace("DSTLEN", str(max(dcap, 64)))
            .replace("DCAP", str(dcap))
            .replace("SPECEXPR", spec)
            .replace("STORE_LINES", stores))
    app = work / "probe"
    (app / "src").mkdir(parents=True, exist_ok=True)
    (app / "sweat.json").write_text(
        '{ "name": "probe", "version": "0.1.0", "src": "src", '
        '"lints": { "unsafe": "allow", "unused_must_use": "deny" } }')
    (app / "src" / "main.swt").write_text(main)
    binp = work / "probe_bin"
    subprocess.run([str(compiler), "build", str(app), "--release", "--strip",
                    "--no-cache", "--human", "-o", str(binp)],
                   cwd=ROOT, check=True, capture_output=True, text=True)
    out = subprocess.run([str(binp)], check=True, capture_output=True, text=True).stdout
    head, dst_line = out.strip().splitlines()
    meta = dict(part.split("=") for part in head.split())
    got_dst = bytes(int(x) for x in dst_line[4:].split()) if dst_line != "dst:" else b""
    return int(meta["pos"]), int(meta["written"]), int(meta["rows"]), got_dst


def check_probe(compiler, work, name, src, delim=44, f0=0, f1=2, width=3, crlf=True, dcap=4096):
    epos, eout = mirror(src, delim, f0, f1, width, crlf, dcap)
    erows = eout.count(b"\r\n" if crlf else b"\n")
    pos, written, rows, got = run_probe(compiler, work, src, delim, f0, f1, width, crlf, dcap)
    assert pos == epos, (name, "pos", pos, epos)
    assert written == len(eout), (name, "written", written, len(eout))
    assert rows == erows, (name, "rows", rows, erows)
    assert got == eout, (name, "dst", got, eout)
    print(f"probe {name}: ok (pos={pos} rows={rows})")


def build_scsv(compiler: Path, out: Path, extra):
    subprocess.run([str(compiler), "build", "apps/scsv", "--release", "--strip",
                    "--no-cache", "--human", *extra, "-o", str(out)],
                   cwd=ROOT, check=True, capture_output=True, text=True)


def run_scsv(binp: Path, data: bytes, cols="id,bytes"):
    with tempfile.NamedTemporaryFile("wb", suffix=".csv", delete=False) as fh:
        fh.write(data)
        path = fh.name
    try:
        return subprocess.run([str(binp), "-c", cols, path], capture_output=True)
    finally:
        Path(path).unlink(missing_ok=True)


def expected_csv(data: bytes, cols=("id", "bytes")):
    rows = list(csv.reader(io.StringIO(data.decode())))
    idx = [rows[0].index(c) for c in cols]
    out = ",".join(cols) + "\r\n"
    for r in rows[1:]:
        if r:
            out += ",".join(r[i] for i in idx) + "\r\n"
    return out.encode()


def check_scsv(bins, name, data: bytes, expect_rc=0):
    exp = expected_csv(data) if expect_rc == 0 else None
    for label, binp in bins:
        r = run_scsv(binp, data)
        assert r.returncode == expect_rc, (name, label, r.returncode, r.stderr[:200])
        if expect_rc == 0:
            assert r.stdout == exp, (name, label, r.stdout[:200], exp[:200])
    print(f"scsv {name}: ok")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="build/sweat-stage2")
    ap.add_argument("--quick", action="store_true", help="skip scsv end-to-end builds")
    opts = ap.parse_args()
    compiler = (ROOT / opts.compiler) if not Path(opts.compiler).is_absolute() else Path(opts.compiler)
    assert compiler.exists(), compiler

    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        check_probe(compiler, work, "clean+tail",
                    b"1,aa,22\n333,bb,44\n555,cc,66\n")
        check_probe(compiler, work, "quote-stops",
                    b"11,aa,22x\n\"q,aa,22x\nzz,bb,33x\n")
        check_probe(compiler, work, "cr-stops",
                    b"11,aa,22x\n33,bb,44\r\n55,cc,66x\n")
        check_probe(compiler, work, "width-stops",
                    b"11,aa,22x\n33,bb\n44,cc,55x,66\n")
        check_probe(compiler, work, "wide-field-stops",
                    b"123456789,aa,22x\n11,aa,22x\n")
        check_probe(compiler, work, "empty-line-stops",
                    b"11,aa,22x\n\n33,bb,44x\n")
        check_probe(compiler, work, "tiny-tail-guard",
                    b"1,a,2\n")
        check_probe(compiler, work, "no-trailing-lf",
                    b"11,aa,22x\n33,bb,44")
        check_probe(compiler, work, "tab-lf",
                    b"aa\tbb\tcc\n" * 4, delim=9, f0=0, f1=1, width=3, crlf=False)
        check_probe(compiler, work, "dst-guard",
                    b"11,aa,22x\n" * 30, dcap=64)
        check_probe(compiler, work, "empty-fields",
                    b",aa,\n11,,22x\n")

        if not opts.quick:
            normal = work / "scsv"
            nosimd = work / "scsv_nosimd"
            build_scsv(compiler, normal, [])
            build_scsv(compiler, nosimd, ["--no-simd"])
            bins = [("normal", normal), ("no-simd", nosimd)]

            clean_row = b"12345,region-x,98765,10,200\n"
            check_scsv(bins, "clean", b"id,region,bytes,ms,status\n" + clean_row * 50)
            check_scsv(bins, "crlf",
                       b"id,region,bytes,ms,status\r\n" + clean_row.replace(b"\n", b"\r\n") * 5)
            mixed = (b"id,region,bytes,ms,status\n" + clean_row * 2000
                     + b'999,"reg,ion",111,1,200\n' + clean_row * 2000)
            check_scsv(bins, "quote-mid-file", mixed)
            check_scsv(bins, "wide-fields",
                       b"id,region,bytes,ms,status\n7,a-very-long-region-name,1234567890123,1,200\n")
            check_scsv(bins, "empty-lines",
                       b"id,region,bytes,ms,status\n\n1,r,2,3,200\n\n")
            check_scsv(bins, "tiny", b"id,region,bytes,ms,status\n1,r,2,3,200\n")
            check_scsv(bins, "no-final-lf",
                       b"id,region,bytes,ms,status\n1,r,2,3,200")
            check_scsv(bins, "wrong-width",
                       b"id,region,bytes,ms,status\n1,r,2,3\n", expect_rc=1)

            # stdin agrees with file input on both builds
            data = b"id,region,bytes,ms,status\n" + clean_row * 10
            for label, binp in bins:
                r = subprocess.run([str(binp), "-c", "id,bytes", "-"],
                                   input=data, capture_output=True)
                assert r.returncode == 0 and r.stdout == expected_csv(data), label
            print("scsv stdin: ok")
    print("mem_delim_project2 tests passed")


if __name__ == "__main__":
    main()
