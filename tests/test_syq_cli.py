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
    # Lookahead retains the original indentation and consumes comments
    # outside quotes, including between lines of a flow collection.
    compare(["-c", ".items"], b"items:\r\n  - &n 7   # anchor\r\n\r\n"
            b"  # gap\r\n  - *n\r\n  - [3,\r\n    # nested\r\n    ' # ']\r\n"
            b"  - key: ' x '  \r\n    other: false\r\nnext: value\r\n",
            b'[7,7,[3," # "],{"key":" x ","other":false}]\n')
    for invalid in (b"items:\n  - a\n  \t- b\n", b"x: 1\n\ty: 2\n"):
        result = run(SYQ, ["."], invalid)
        assert result.returncode == 1 and result.stderr and not result.stdout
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

    # Delimiters inside later items and nested, quoted flow collections.
    compare(["-c", ".x"], b"""x: [true, ['a,b', "c: d"], {"k,k": 'it''s # ok'}, false,]\n""",
            b"""[true,["a,b","c: d"],{"k,k":"it's # ok"},false]\n""")
    for bad in (b"x: [1,,2]", b"x: {a: 1,,b: 2}", b"x: {a: 1, a: 2}", b"x: {a: 1, b}"):
        result = run(SYQ, ["."], bad)
        assert result.returncode == 1 and result.stderr and not result.stdout
    # Check a long flow sequence and mapping without counting wall time in CI.
    fields = b", ".join(b"v%d: true" % i for i in range(4096))
    document = b"list: [" + b"true," * 4096 + b"]\nmap: {" + fields + b"}\n"
    compare(["-c", "[(.list | length), (.map | length)]"], document, b"[4096,4096]\n")

    # Multi-document YAML (--- / ...), -s slurp, document-scoped anchors.
    multi = b"---\nname: first\nval: 1\n...\n---\nname: second\nval: 2\n"
    compare(["-r", ".name"], multi, b"first\nsecond\n")
    compare(["-cs", "map(.val) | add"], multi, b"3\n")
    compare(["-cs", 'map(.["thing"] | length)'],
            b'---\nthing: ["",1]\n---\nthing: [2,3]\n', b'[2,2]\n')
    # Duplicate input keys are rejected. A filter constructing an object
    # still gives the last assignment precedence, as in jq.
    compare(["-c", "{a: 1, a: .k} | .a"], b"k: 12\n", b"12\n")
    compare(["-cr", '.["a\\u002eb"]'], b'"a.b": ok\n', b'ok\n')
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
    # Cached sort keys preserve jq's total order, missing keys as null, and
    # stable input order for duplicate keys.
    compare(["-c", "sort"], b"[3, 'a', null, true, false, [], {}]\n",
            b'[null,false,true,3,"a",[],{}]\n')
    compare(["-c", "sort_by(.)"], b"[3, 'a', null, true, false, [], {}]\n",
            b'[null,false,true,3,"a",[],{}]\n')
    rows = (b"rows:\n"
            b"  - {id: a, rank: 2, name: beta}\n"
            b"  - {id: b, rank: 1, name: alpha}\n"
            b"  - {id: c, rank: 2, name: alpha}\n"
            b"  - {id: d, name: beta}\n"
            b"  - {id: e, rank: 1, name: alpha}\n")
    compare(["-c", ".rows | sort_by(.rank) | map(.id)"], rows,
            b'["d","b","e","a","c"]\n')
    compare(["-c", ".rows | sort_by(.name) | map(.id)"], rows,
            b'["b","c","e","a","d"]\n')
    compare(["-c", ".rows | sort_by(.missing) | map(.id)"], rows,
            b'["a","b","c","d","e"]\n')
    nested = (b"rows:\n"
              b"  - {id: a, meta: {rank: 2}}\n"
              b"  - {id: b, meta: {rank: 1}}\n"
              b"  - {id: c}\n"
              b"  - {id: d, meta: {rank: 2}}\n")
    compare(["-c", ".rows | sort_by(.meta.rank) | map(.id)"], nested,
            b'["c","b","a","d"]\n')
    computed = (b"rows:\n"
                b"  - {id: a, n: 2, s: 'z'}\n"
                b"  - {id: b, n: 1, s: 'a'}\n"
                b"  - {id: c, n: 2, s: 'a'}\n")
    compare(["-c", '.rows | map({id, k: .n}) | sort_by(.k) | map(.id)'],
            computed, b'["b","a","c"]\n')
    compare(["-c", '.rows | map({id, k: .s}) | sort_by(.k) | map(.id)'],
            computed, b'["b","c","a"]\n')
    compare(["-c", "[1, 1.0, 1] | unique"], b"null\n", b"[1]\n")
    # Exact numeric ordering and structural arrays/objects, not F64 rounding
    # or insertion-order serialization.
    compare(["-c", "[9007199254740993, 9007199254740992] | sort"],
            b"null\n", b"[9007199254740992,9007199254740993]\n")
    compare(["-c", "[9007199254740993, 9007199254740992] | unique"],
            b"null\n", b"[9007199254740992,9007199254740993]\n")
    compare(["-c", "[9223372036854775808, 9223372036854775809, -9223372036854775809] | sort"],
            b"null\n", b"[-9223372036854775809,9223372036854775808,9223372036854775809]\n")
    compare(["-c", "[1.2, 1.19, 0.2, 0.1, 2, 10] | sort"],
            b"null\n", b"[0.1,0.2,1.19,1.2,2,10]\n")
    compare(["-c", "[1, 1.0, 1.00] | unique"], b"null\n", b"[1]\n")
    # Exact signed exponents avoid saturation for huge positive and negative
    # powers. Python yq rounds these through binary64, so check directly.
    huge = (b"x: [1e1000000000, 1e1000000001, 1e999999999999999999999, "
            b"-1e999999999999999999999, -1e1000000001, -1e1000000000, 0]\n")
    result = run(SYQ, ["-c", ".x | sort"], huge)
    assert (result.returncode, result.stdout) == (0,
            b"[-1e999999999999999999999,-1e1000000001,-1e1000000000,0,"
            b"1e1000000000,1e1000000001,1e999999999999999999999]\n"), result.stderr
    result = run(SYQ, ["-c", ".x | unique | length"], huge)
    assert (result.returncode, result.stdout) == (0, b"7\n"), result.stderr
    same = (b"x: [1e+0000000000000000000019, 10000000000000000000, 1e19, "
            b"1e-0000000000000000000001, 0.1, 1e-1]\n")
    result = run(SYQ, ["-c", ".x | unique | length"], same)
    assert (result.returncode, result.stdout) == (0, b"2\n"), result.stderr
    result = run(SYQ, ["-c", ".x | unique | sort | length"], same)
    assert (result.returncode, result.stdout) == (0, b"2\n"), result.stderr
    compare(["-c", "[[10], [2], [], [1]] | sort"],
            b"null\n", b"[[],[1],[2],[10]]\n")
    compare(["-c", "[[10], [2], [], [1]] | unique"],
            b"null\n", b"[[],[1],[2],[10]]\n")
    objects = b"[{a: 10}, {a: 2}, {b: 0, a: 1}, {a: 1, b: 0}]\n"
    compare(["-c", "sort"], objects,
            b'[{"a":2},{"a":10},{"b":0,"a":1},{"a":1,"b":0}]\n')
    compare(["-c", "unique"], objects,
            b'[{"a":2},{"a":10},{"b":0,"a":1}]\n')
    compare(["-c", "[9007199254740993 == 9007199254740992, 9007199254740993 == 9007199254740993]"],
            b"null\n", b"[false,true]\n")
    compare(["-c", "[{a: 1, b: 2}] | map(. == {b: 2, a: 1})"], b"null\n", b"[true]\n")
    # Empty, singleton, and computed object/array sort keys.
    for query in ["sort", "unique", "sort_by(.)"]:
        compare(["-c", "[] | " + query], b"null\n", b"[]\n")
    compare(["-c", "[5] | sort"], b"null\n", b"[5]\n")
    compare(["-c", "[5] | unique"], b"null\n", b"[5]\n")
    compare(["-c", "sort_by(.k)"], b"[{id: a, k: 2}]\n",
            b'[{"id":"a","k":2}]\n')
    computed_objects = (b"[{id: a, n: 2, s: z}, {id: b, n: 1, s: a}, "
                        b"{id: c, n: 2, s: a}]\n")
    compare(["-c", "map({id, k: {v: [.n]}}) | sort_by(.k) | map(.id)"],
            computed_objects, b'["b","a","c"]\n')
    compare(["-c", "map({id, k: .s}) | sort_by(.k) | map(.id)"],
            computed_objects, b'["b","c","a"]\n')
    compare(["-c", "map({id, k: [.n]}) | sort_by(.k)"],
            b"[{id: a, n: 2}]\n", b'[{"id":"a","k":[2]}]\n')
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
