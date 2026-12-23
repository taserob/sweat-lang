"""Check sjq's bool/null/mixed-type projection handling against jq.

The learned-shape record scanner must accept true/false/null scalar
leaves (a boolean field used to defeat shape learning entirely and
send every record through the full parser). Filters that need an
integer (select thresholds, += updates) must fall back to the
evaluator for non-integer tokens instead of misreading them.
"""

import argparse
import json
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path(__file__).resolve().parents[1] / "build/sjq92")
    binary = parser.parse_args().binary
    if not __debug__:
        parser.error("requires assertions")
    cases = 0

    def compare(data, query, flags="-c", invalid=False):
        nonlocal cases
        args = [flags, query] if flags else [query]
        expected, got = (subprocess.run([exe, *args], input=data, capture_output=True, timeout=10)
                         for exe in ("jq", binary))
        if invalid:
            assert expected.returncode > 0 and expected.stderr, args
            assert got.returncode == 2 and got.stderr and not got.stdout, (args, got)
        else:
            assert (expected.returncode, expected.stderr) == (0, b""), expected
            assert (got.returncode, got.stdout, got.stderr) == (0, expected.stdout, b""), (args, got)
        cases += 1

    # Records carrying boolean and null leaves under every projection shape.
    rows = []
    for i in range(1, 40):
        rows.append({
            "id": i,
            "level": "error" if i % 3 == 0 else "info",
            "status": 500 if i % 4 == 0 else 200,
            "ok": i % 2 == 0,
            "note": None,
            "ms": i * 7,
        })
    ndjson = b"\n".join(json.dumps(r, separators=(",", ":")).encode() for r in rows) + b"\n"
    for flags, query in [
        ("-r", ".level"),
        ("-r", ".ok"),
        ("-c", ".ok"),
        ("-c", ".note"),
        ("-c", "."),
        ("-c", "{id, level, ok, note}"),
        ("-c", "select(.status >= 400) | {id, level, ms}"),
        ("-c", "select(.status == 200) | {id, ok}"),
        ("-r", "select(.status >= 500) | .level"),
        ("-c", ".n += 1"),
    ]:
        data = ndjson if ".n +=" not in query else b"\n".join(
            json.dumps({"n": i, "ok": i % 2 == 0, "note": None}).encode() for i in range(10)) + b"\n"
        compare(data, query, flags)

    # The same field changes type between records, including in output
    # position, predicate position and inside a top-level array.
    mixed = [b'{"v":"text","status":500}', b'{"v":42,"status":200}',
             b'{"v":true,"status":500}', b'{"v":false,"status":200}',
             b'{"v":null,"status":500}', b'{"v":0,"status":200}',
             b'{"v":"","status":500}', b'{"status":200}']
    stream = b"\n".join(mixed * 3) + b"\n"
    for flags, query in [
        ("-r", ".v"),
        ("-c", ".v"),
        ("-c", "{v:.v, status:.status}"),
        ("-c", "select(.status >= 400) | .v"),
        ("-c", "select(.v >= 400)"),
        ("-c", "select(.v == 42)"),
        ("-c", "."),
    ]:
        compare(stream, query, flags)
    compare(b"[" + b",".join(mixed) + b"]", ".[] | .v", "-r")
    compare(b"[" + b",".join(mixed) + b"]", ".[] | select(.status >= 500) | .v", "-r")
    compare(b"[" + b",".join(mixed) + b"]", ".[] | select(.status >= 500) | .status", "-r")
    compare(b"[" + b",".join(mixed) + b"]", ".[] | .ok", "-r")

    # Misspelled null/true/false after the shape is established must be a
    # parse error, never a silently accepted token.
    warm = b'{"v":true,"w":false,"x":null,"id":1}\n' * 4
    for bad in (b"tru", b"fals", b"nul", b"truex", b"false1", b"nulll",
                b"True", b"FALSE", b"Null", b"tr ue", b"fals e"):
        compare(warm + b'{"v":' + bad + b',"w":false,"x":null,"id":2}\n', ".v", "-r", invalid=True)
        compare(warm + b'{"v":true,"w":' + bad + b',"x":null,"id":2}\n', ".id", "-r", invalid=True)
        compare(warm + b'{"v":true,"w":false,"x":' + bad + b',"id":2}\n', "{v:.v}", "-c", invalid=True)
    compare(warm + b'{"v":true,"w":false,"x":null,"id":2}\n', ".v", "-r")

    # A boolean in a numeric update slot falls back and reports the error.
    compare(b'{"n":1,"ok":true}\n{"n":2,"ok":true}\n{"n":false,"ok":true}\n',
            ".n += 1", "-c", invalid=True)

    # Escaped keys and duplicate keys stay on the validating paths.
    dup = b'{"id":1,"id":2,"ok":true}\n{"id":3,"ok":false}\n' * 3
    compare(dup, "{id:.id, ok:.ok}", "-c")
    compare(dup, ".", "-c")
    esc = b'{"a\\"b":true,"id":7}\n{"a\\"b":false,"id":8}\n' * 3
    compare(esc, ".id", "-r")
    compare(esc, ".", "-c")

    # Benchmark-shaped streams at medium scale, exact output vs jq.
    big = []
    for i in range(1, 20001):
        big.append({"id": i, "level": "error" if i % 5 == 0 else "info",
                    "status": 500 if i % 10 == 0 else 200, "ms": i % 977,
                    "ok": i % 2 == 0, "note": None})
    compare(b"\n".join(json.dumps(r, separators=(",", ":")).encode() for r in big),
            "select(.status >= 400) | {id, level, ms}", "-c")
    compare(b"\n".join(json.dumps(r, separators=(",", ":")).encode() for r in big), ".level", "-r")
    compare(b"[" + b",".join(json.dumps(r, separators=(",", ":")).encode() for r in big) + b"]",
            ".[] | select(.status >= 500) | .id", "-r")

    print(f"PASS {cases} sjq bool/mixed checks")


if __name__ == "__main__":
    main()
