"""Run from the repository root. Install Python yq and jq for comparisons."""
import argparse
import importlib.util
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SYQ = ["build/syq"]
REF = ([sys.executable, "-m", "yq"] if importlib.util.find_spec("yq")
       and shutil.which("jq") else None)

DOC = b"""---
items:
  - name: "a: #1" # keep the quoted hash
    active: true
    about: |
      First line
      # literal comment

      Last line
  - name: 'O''Brien'
    active: false
    about: >-
      Fold this
      line

      next paragraph
    tags: [one, 'two,three', {key: 4}]
"odd.key": "one\\ntwo"
...
"""


def run(cmd, args, data):
    return subprocess.run(cmd + args, input=data, capture_output=True, timeout=30)


def compare(args, data, expected, status=0):
    for cmd in [SYQ, REF] if REF else [SYQ]:
        result = run(cmd, args, data)
        assert (result.returncode, result.stdout) == (status, expected), (
            cmd, args, result.returncode, result.stdout[:300], result.stderr[:300])


def checks():
    for flag in ["--help", "--version"]:
        result = run(SYQ, [flag], b"")
        assert result.returncode == 0 and b"syq" in result.stdout
    compare(["-cr", ".items[].name"], DOC, b"a: #1\nO'Brien\n")
    compare(["-c", ".items[] | select(.active == true) | .about"], DOC,
            b'"First line\\n# literal comment\\n\\nLast line\\n"\n')
    compare(["-c", ".items[1].about"], DOC, b'"Fold this line\\nnext paragraph"\n')
    compare(["-c", ".items[1].tags"], DOC, b'["one","two,three",{"key":4}]\n')
    compare(["-r", '.["odd.key"]'], DOC.replace(b"\n", b"\r\n"), b"one\ntwo\n")
    compare(["-c", "."], b'- "a # b"\n- "c: d"\n', b'["a # b","c: d"]\n')
    compare(["-c", "."], b'x: |\n  hi', b'{"x":"hi"}\n')
    compare(["-c", "."], b'x: |+\n  hi\n\n', b'{"x":"hi\\n\\n"}\n')
    compare(["-c", "."], b'x: "hi\n    there"\n', b'{"x":"hi there"}\n')
    compare(["-c", "."], b'x: [null, -2, 1.25, "false", true]\n',
            b'{"x":[null,-2,1.25,"false",true]}\n')
    compare(["-ce", ".items[2].name"], DOC, b"null\n", 1)
    compare(["-ce", ".items[] | select(.name == \"absent\")"], DOC, b"", 4)
    compare(["-c", "."], b"", b"")
    compare(["-c", "."], b"a:\n- x\n- y\nb: 2\n", b'{"a":["x","y"],"b":2}\n')
    compare(["-c", "."], b"x: [invalid", b"", 1)
    compare(["-c", "."], b"x: 'unclosed", b"", 1)
    large = b"a" * 300000
    compare(["-r", ".text"], b"text: |-\n  " + large + b"\n", large + b"\n")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "input.yaml"
        path.write_bytes(DOC)
        compare(["-r", ".items[1].name", str(path)], b"", b"O'Brien\n")
        result = run(SYQ, [".", str(path) + ".missing"], b"")
        assert result.returncode == 2 and result.stderr
    for args, data in [([".x["], DOC), (["-z"], DOC), (["."], b"a: 1\na: 2"),
                       (["."], b"x: *missing"), (["."], b"x: 1\n  y: 2")]:
        result = run(SYQ, args, data)
        assert result.returncode in (1, 2) and result.stderr and not result.stdout

    # Multi-document YAML (--- / ...), -s slurp, document-scoped anchors.
    multi = b"---\nname: first\nval: 1\n...\n---\nname: second\nval: 2\n"
    compare(["-r", ".name"], multi, b"first\nsecond\n")
    compare(["-cs", "map(.val) | add"], multi, b"3\n")
    compare(["-c", "."], b"--- 1\n--- 2\n", b"1\n2\n")
    # Anchors, aliases, and merge keys (<<: *base and <<: [*a, *b]).
    anchored = (
        b"defaults: &def\n  host: localhost\n  port: 8080\n"
        b"extra: &ext\n  port: 9090\n  tls: true\n"
        b"svc:\n  <<: *def\n  port: 443\n"
        b"svc2:\n  <<: [*def, *ext]\n  name: api\n"
        b"pair: [&p 42, *p]\n"
        b"flow_merge: {<<: *def, host: prod}\n"
    )
    compare(["-c", ".svc"], anchored, b'{"host":"localhost","port":443}\n')
    compare(["-c", ".svc2 | keys"], anchored, b'["host","name","port","tls"]\n')
    compare(["-c", ".svc2.port, .svc2.tls"], anchored, b"8080\ntrue\n")
    compare(["-c", ".pair"], anchored, b"[42,42]\n")
    compare(["-c", ".flow_merge.host"], anchored, b'"prod"\n')
    # Anchors reset between documents.
    cross_doc = b"a: &x 1\n---\nb: *x\n"
    assert run(SYQ, ["."], cross_doc).returncode == 1
    # Multiline flow collections and trailing commas.
    flow_ml = b"items: [\n  1,\n  {a: 2, b: 3,},\n  4,\n]\n"
    compare(["-c", ".items"], flow_ml, b'[1,{"a":2,"b":3},4]\n')
    # Block scalar explicit indentation indicators (|2-, >2+).
    compare(["-c", ".s"], b"s: |2-\n    indented\n  base\n", b'"  indented\\nbase"\n')
    compare(["-c", ".s"], b"s: >2+\n  a\n  b\n\n", b'"a b\\n\\n"\n')
    # Richer query features: negative index, slice, select with boolean ops, map, builtins, object/array literals.
    compare(["-c", ".items[-1].name"], DOC, b"\"O'Brien\"\n")
    compare(["-c", ".items[0:1] | length"], DOC, b"1\n")
    compare(["-c", '.items | map(select(.active == false or .name == "a: #1") | {name, ok: .active})'],
            DOC, b'[{"name":"a: #1","ok":true},{"name":"O\'Brien","ok":false}]\n')
    compare(["-c", '.items[] | select(.name | startswith("O")) | .tags[1:] | reverse'],
            DOC, b'[{"key":4},"two,three"]\n')
    compare(["-c", '.items[1] | has("tags"), (.missing? | type)'], DOC, b'true\n"null"\n')
    compare(["-c", "[3, 1, 2, 1] | sort | unique"], b"null\n", b"[1,2,3]\n")
    print("syq checks passed", "(Python yq differential)" if REF else "(Python yq unavailable)")


def bench():
    cases = [
        ("startup", ["-c", ".x"], b"x: 1\n", b"1\n"),
        ("pipe", ["-r", ".[] | select(.active == true) | .name"],
         b'- name: "a: #1"\n  active: true\n  about: |-\n    one\n    two\n' * 10000,
         b"a: #1\n" * 10000),
    ]
    for label, args, data, expected in cases:
        compare(args, data, expected)
        for cmd in [SYQ, REF] if REF else [SYQ]:
            times = []
            for _ in range(5):
                start = time.perf_counter()
                result = run(cmd, args, data)
                times.append((time.perf_counter() - start) * 1000)
                assert result.returncode == 0 and result.stdout == expected
            print(label, len(data), cmd[-1], f"{statistics.median(times):.2f} ms")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bench", action="store_true")
    options = parser.parse_args()
    checks()
    if options.bench:
        bench()
