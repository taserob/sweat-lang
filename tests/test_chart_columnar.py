"""Feed native Sweat Arrow IPC and Parquet fixtures to the chart CLI."""

import argparse
import html
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FORMATS = ("--arrow", "--arrow-stream", "--parquet")
HEADER = "category,series,value\n"

# Use the actual writers, so the test needs no third-party Python packages.
WRITER = r'''module columnar_fixture.main

use dataframe (DataFrame, Kind)
use dataframe.arrow
use dataframe.parquet
use std.env (args)
use std.fs (atomic_write_bytes)
use std.io (eprintln)
use std.proc (exit)
use std.rt (heap_live_count)

fn run() io fails String {
  let av = args()
  let types = av[1usize]
  var schema: List[Kind] = List.empty()
  for i in 0usize..types.len() {
    let kind = match types.byte_at(i) {
      116u8 { Kind.text }
      105u8 { Kind.integer }
      114u8 { Kind.real }
      98u8 { Kind.boolean }
      _ { fail "unknown type" }
    }
    schema.push(kind)
  }
  let frame = DataFrame.parse_csv(av[2usize], schema)?
  let file = arrow.encode_file(frame)?
  let stream = arrow.encode_stream(frame)?
  let parquet_file = parquet.encode_file(frame)?
  if atomic_write_bytes("arrow", file).is_err() { fail "write Arrow file" }
  if atomic_write_bytes("arrow-stream", stream).is_err() { fail "write Arrow stream" }
  if atomic_write_bytes("parquet", parquet_file).is_err() { fail "write Parquet file" }
}

fn main() io {
  match run() {
    .ok(_) {}
    .err(e) { eprintln(e); exit(1) }
  }
  assert heap_live_count() == 0
}
'''


def dataset(page):
    found = re.search(rb'<div id="dataset" hidden>(.*?)</div>', page, re.S)
    assert found
    return json.loads(html.unescape(found[1].decode()))[3]


def exercise(work, writer, app):
    def fixtures(kinds, csv):
        subprocess.run([writer, kinds, csv], cwd=work, check=True, timeout=15)
        return [(fmt, work / fmt[2:]) for fmt in FORMATS]

    def render(fmt, source, *options, error=None):
        pipe = isinstance(source, bytes)
        args = [app, fmt, *options, "-" if pipe else source]
        p = subprocess.run(args, input=source if pipe else b"", capture_output=True, timeout=15)
        if error is not None:
            assert p.returncode == 1 and not p.stdout and p.stderr and error in p.stderr, (
                args[:2], p.returncode, p.stderr[:300])
        else:
            assert p.returncode == 0 and not p.stderr, (args[:2], p.returncode, p.stderr[:300])
        return p.stdout

    label = "東京</div><script>fail()</script>"
    rows = f"{label},X,2.5\nB,X,-1.25\n{label},Y,1\n{label},X,-0.5\n"
    reference = render("--csv", (HEADER + rows).encode())
    assert dataset(reference) == [
        [label, "X", 2, 2, 1, 1, 2.5, -.5, 2.5],
        ["B", "X", 1, -1.25, -1.25, -1.25, -1.25, -1.25, -1.25],
        [label, "Y", 1, 1, 1, 1, 1, 1, 1],
    ]
    for fmt, path in fixtures("ttr", HEADER + rows):
        assert render(fmt, path) == reference
        assert render(fmt, path.read_bytes()) == reference
        assert render(fmt, path, "--static") == render("--csv", (HEADER + rows).encode(), "--static")
        render(fmt, path.read_bytes()[:-1], error=b"")
        render(fmt, b"", error=b"")
        for other in FORMATS:
            if other != fmt:
                render(other, path, error=b"")

    # Same length, first, middle and last bytes. A later invalid byte must
    # still be rejected, even after a repeated label has been decoded.
    for fmt, path in fixtures("tti", HEADER + "aX0bZ,x,1\naY0bZ,x,2\naX0bZ,x,3\n"):
        rows = dataset(render(fmt, path))
        assert [r[:4] for r in rows] == [["aX0bZ", "x", 2, 4], ["aY0bZ", "x", 1, 2]]
        data = bytearray(path.read_bytes())
        data[data.rindex(b"aX0bZ") + 1] = 0xFF
        render(fmt, bytes(data), error=b"UTF-8")

    # Resolve names independently of order and keep both safe integer endpoints exact.
    limit = 2**53 - 1
    csv = f"value,series,category\n{limit},A,north\n{-limit},A,south\n"
    for fmt, path in fixtures("itt", csv):
        table = dataset(render(fmt, path))
        assert [r[:4] for r in table] == [["north", "A", 1, limit], ["south", "A", 1, -limit]], table

    for fmt, path in fixtures("tti", HEADER + "a,x,1\n" * 8193):
        assert dataset(render(fmt, path.read_bytes())) == [["a", "x", 8193, 8193, 1, 1, 1, 1, 1]]

    for kinds, csv, error in [
        ("tti", HEADER, b"empty"),
        ("tti", HEADER + "a,x,1\n,x,2", b"null"),
        ("tti", HEADER + "a,,1", b"null"),
        ("ttr", HEADER + "a,x,", b"null"),
        ("tti", HEADER + 'a,"",1', b"label"),
        ("tti", HEADER + "x" * 16385 + ",a,1", b"label"),
        ("tti", HEADER + "a,x,9007199254740992", b"precision"),
        ("tti", HEADER + "a,x,-9007199254740992", b"precision"),
        ("ttb", HEADER + "a,x,true", b"expected"),
        ("ttt", HEADER + "a,x,012", b"expected"),
        ("iti", HEADER + "1,x,1", b"expected"),
        ("tbi", HEADER + "a,false,1", b"expected"),
        ("tti", "name,series,value\na,x,1", b"expected"),
        ("ttit", "category,series,value,id\na,x,1,z", b"expected"),
    ]:
        for fmt, path in fixtures(kinds, csv):
            render(fmt, path, error=error)

    # The native encoders emit uncompressed little-endian doubles.
    for fmt, path in fixtures("ttr", HEADER + "a,x,12345.625"):
        original = path.read_bytes()
        field = struct.pack("<d", 12345.625)
        assert original.count(field) == 1
        for x in [float("nan"), float("inf"), -float("inf")]:
            render(fmt, original.replace(field, struct.pack("<d", x)), error=b"nonfinite")

    huge = work / "huge"
    with huge.open("wb") as f:
        f.truncate(128 * 1024**2 + 1)
    fifo = work / "fifo"
    os.mkfifo(fifo)
    link = work / "link"
    link.symlink_to(work / "arrow")
    for fmt in FORMATS:
        render(fmt, huge, error=b"128 MiB")
        render(fmt, fifo, error=b"regular")
        render(fmt, link, error=b"regular")
    # Exercise the bounded reader on fd 0 without buffering 128 MiB in Python.
    with huge.open("rb") as f:
        p = subprocess.run([app, "--arrow-stream", "-"], stdin=f, capture_output=True, timeout=30)
    assert p.returncode == 1 and not p.stdout and b"128 MiB" in p.stderr


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    compiler = parser.parse_args().compiler.resolve()
    with tempfile.TemporaryDirectory(prefix="sweat-chart-columnar-") as name:
        work = Path(name)
        (work / "src").mkdir()
        (work / "src/main.swt").write_text(WRITER)
        (work / "sweat.json").write_text(json.dumps({
            "name": "columnar_fixture",
            "dependencies": {"dataframe": {"path": str(ROOT / "packages/dataframe")}},
        }))
        writer = work / "write"
        app = work / "analytics"
        build = [compiler, "build", "--no-cache", "--human", "--release"]
        subprocess.run([*build, work, "--forbid-unsafe", "-o", writer], check=True, timeout=60)
        subprocess.run([*build, ROOT / "examples/analytics", "-o", app], check=True, timeout=60)
        exercise(work, writer, app)
        print("Arrow file, Arrow stream and Parquet charts passed")


if __name__ == "__main__":
    main()
