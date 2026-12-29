"""Check dispatch streams against ordinary ordered, checked loops."""

import argparse
import json
from pathlib import Path
import platform
import random
import re
import shutil
import subprocess
import tempfile

from test_backends import run_wasm_wasi
from test_short_functions import diagnostics, expect_reject, lsp_exchange, run


HEADER = """@forbid(unsafe)
module readings
use std.io (println)
use std.rt (to_int)

fn sums(x: Int) -> Int { x+1 }
fn stream(x: Int) -> Int { x*2 }
fn last(x: Int) -> Int { x-1 }
fn tap(inout calls: Int, x: Int) -> Int { calls++; x }

dispatch measure(k, ref s: [Int; 5]) -> v {
  var bins[5]
  stream i, [prev, x, next] = s
  view high = x >= 3
  view offset = x - 3
  view value = bins[i]
  span odds = 1..#s by 2
  stream j, [back, y, ahead] = s
"""

ROWS = [
    "sum x", "sum ..3 x", "sum ..=3 x", "sum 1.. by 2 x", "sum by 2 x",
    "sum odds x", "sum 1..-1 x+prev+next", "sum ..-1 next", "max(-99) x",
    "sum.square odds x", "sum mod 7", "pack 3 mod 17", "sum 1.. mod 7 x",
    "sum before y", "sum prefix y", "sum after y", "sum suffix y",
    "sum odds suffix y", "sum odds prefix y", "sum sums x",
    "max sums floor 0 offset", "min(100) sums ceiling 2 offset", "last sums offset",
    "count suffix sums y==0", "sum prefix sums y", "sum for ..i sums y",
    "sum if high sums x", "last balance high", "last balance 0..=2 !high",
    "find balance high==0 -> to_int(i)+1", "count balance high<0", "sum rolling 2 x",
    "max(-99) rolling 3 offset", "sum rolling 1 x", "last rolling 6 x",
    "sum rolling 3 x", "count rolling 2 x>0", "find rolling 2 x>0 -> to_int(i)",
    "sum sums(x)", "sum stream(x)", "sum last(x)", "var last for last+=x last",
    "var scan scan=2 sum scan+x", "for 1.. bins[i]=x bins[3]",
    "flag all i==0||prev==s[i-1]", "flag any i==0||next==x",
    "find(7) i==0 -> next", "find(9) false -> next", "count #s==5",
    "flag all any y==x", "sum count y==x", "sum suffix sums y",
    "sum 1..3 by 2 x", "sum ..3 mod 5 x", "sum ..-1 if high x",
    "sum ..3:0-x", "sum 1..=3 x", "sum x<0?0:x", "last balance 3..=5 high",
    "var calls hit:=(find sums tap(inout calls, 1)==2 -> to_int(i)) 10*calls+hit",
    "last ..4 x", "max(7) rolling 6 x", "count 1..3 x>1",
]

NUMERIC = """
  _ -1
}

dispatch sizes(k, n) -> v {
  digits of n
  stream i = n
  0 sum bits 3
  1 sum bits(3)
  2 pack digits 4
  3 sum quotients 3
  4 steps 1 divisions 8
  5 steps exact divisions 2
  6 sum bits 3 b=n:b
  7 sum bits 3 of 7
  8 steps 2 t while t<5:t++
  9 product 2..= mod 101
  10 sum while 2..= mod i 7
  11 sum 1..= over i i
  12 pack 10
  13 bisect i<3
  14 bisect last mid=n:mid<3
  15 sum sums i
  16 last sums i
  17 last balance 4..=7 true
  18 find balance false==1
  19 max rolling 3 i
  20 sum bits 0
  21 pack digits 2 of 143
  _ -3
}

// After leaving a stream declaration, bare numbers start new statements.
dispatch classic(k, n) -> answer {
  digits of n
  each j = n
  0 if n>0 return sum bits 7
  1 if n>0 return pack digits 3
  2 sum 1.. by 2:j
  3 sum j=n:j
  _ -1
}
"""


def expected(xs):
    def sums(values, floor=None, ceiling=None):
        total = 0
        for n in values:
            total += n
            if floor is not None:
                total = max(total, floor)
            if ceiling is not None:
                total = min(total, ceiling)
            yield total

    def balance(low, high, reverse=False):
        state = low
        for x in xs:
            state += 1 if (x >= 3) != reverse else -1
            state = min(high, max(low, state))
        return state

    def windows(width, values):
        return [sum(values[i:i+width]) for i in range(6-width)]

    def rem(n, m):
        return n % m if n >= 0 else -(-n % m)

    def reduce(values, radix, m):
        acc = 0
        for x in values:
            acc = rem(radix * acc + x, m)
        return acc

    delta = [x-3 for x in xs]
    prefix = [xs[:i+1] for i in range(5)]
    suffix = [xs[i:] for i in range(5)]
    steps = list(sums(1 if x >= 3 else -1 for x in xs))
    hits = [i+1 for i, n in enumerate(steps) if n == 0]
    pairs = windows(2, xs)
    ends = [i+1 for i, n in enumerate(pairs) if n > 0]
    return [
        sum(xs), sum(xs[:3]), sum(xs[:4]), sum(xs[1::2]), sum(xs[::2]),
        sum(xs[1::2]), sum(windows(3, xs)), sum(xs[1:]), max(xs),
        sum(x*x for x in xs[1::2]), reduce(xs, 1, 7), reduce(xs, 3, 17), reduce(xs[1:], 1, 7),
        sum(map(sum, prefix))-sum(xs), sum(map(sum, prefix)),
        sum(map(sum, suffix))-sum(xs), sum(map(sum, suffix)),
        xs[1]+2*xs[3], 2*xs[1]+xs[3], sum(sums(xs)),
        max(sums(delta, floor=0)), min(sums(delta, ceiling=2)), sum(delta),
        sum(n == 0 for seq in suffix for n in sums(seq)),
        sum(sum(sums(seq)) for seq in prefix), sum(sum(sums(seq[:-1])) for seq in prefix),
        sum(sums(x for x in xs if x >= 3)), steps[-1], balance(0, 2, True),
        hits[0] if hits else -1, sum(n < 0 for n in steps), sum(pairs),
        max(windows(3, delta)), sum(xs), 0, sum(windows(3, xs)),
        sum(n > 0 for n in pairs), ends[0] if ends else -1,
        sum(xs)+5, sum(xs)*2, sum(xs)-5, sum(xs),
        sum(xs)+10, xs[3], 1, 1, xs[1], 9, 5, 1, sum(xs.count(x) for x in xs),
        sum(sum(sums(seq)) for seq in suffix), xs[1], reduce(xs[:3], 1, 5),
        sum(x for x in xs[:-1] if x >= 3), -sum(xs[:3]), sum(xs[1:4]),
        sum(max(x, 0) for x in xs), balance(3, 5), 21, xs[3], 7,
        sum(x > 1 for x in xs[1:3]),
    ]


def program():
    rng = random.Random(2952)
    inputs = [[0]*5, [2, 5, 1, 4, 3], [-3, 3, 0, -3, 3], [-1]*5, [9]*5]
    inputs.extend([rng.randint(-7, 8) for _ in range(5)] for _ in range(11))
    lines = [HEADER.rstrip(), *(f"  {i} {s}" for i, s in enumerate(ROWS)), NUMERIC,
             "fn main() io {", "  assert classic(0, 0) == 7 && classic(1, 0) == 3"]
    for i, want in enumerate([2, 6, 9, 15]):
        lines.append(f"  assert classic({i}, 6) == {want}")
    for k, n, want in [(0, 13, 2), (1, 13, 2), (2, 123, 3210), (3, 27, 13),
                       (4, 64, 3), (5, 40, 3), (6, 13, 2), (7, 0, 3), (8, 0, 6),
                       (9, 5, 19), (10, 5, 3), (11, 4, 1), (12, 4, 123),
                       (13, 7, 3), (13, 0, 0), (14, 7, 2), (15, 4, 10),
                       (16, 0, 0), (17, 1, 5), (17, 0, 0), (18, 2, -1),
                       (19, 4, 6), (20, 5, 0), (21, 0, 34)]:
        lines.append(f"  assert sizes({k}, {n}) == {want}")
    for i, xs in enumerate(inputs):
        lines.append(f"  let row{i} = {xs}")
        for k, want in enumerate(expected(xs)):
            lines.append(f"  assert measure({k}, ref row{i}) == {want}")
        assert len(expected(xs)) == len(ROWS)
    return "\n".join([*lines, '  println("ok")', "}", ""])


def targets():
    yield "native", []
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    if platform.machine() == "x86_64" and qemu:
        yield "aarch64-linux", [qemu]


def functional(cc, work):
    path, out = work / "readings.swt", work / "readings"
    path.write_text(program())
    for target, runner in [*targets(), *([("wasm32", None)] if shutil.which("node") else [])]:
        flags = [] if target == "native" else ["--target", target]
        for mode in ("--no-opt", "--release"):
            p = run(cc, "build", path, "--no-cache", "--human", "--forbid-unsafe",
                    *flags, mode, "--verify-codegen", "-o", out)
            assert p.returncode == 0, (target, mode, p.stderr)
            r = (run_wasm_wasi(str(out)) if runner is None else
                 subprocess.run([*runner, out], capture_output=True, text=True, timeout=20))
            assert r.returncode == 0 and r.stdout == "ok\n", (target, mode, r)
        print(f"streams: {target} checked and release passed")
    for target in ("macos-aarch64", "windows-x64"):
        p = run(cc, "build", path, "--target", target, "--no-cache", "--release",
                "--desktop-runtime", "--human", "-o", work / target)
        assert p.returncode == 0, (target, p.stderr)


def malformed(cc, work):
    for i, term in enumerate([
        "max rolling 0 x", "max rolling 5u32 x", "max rolling 2 prev",
        "max rolling 2 value", "max rolling 2 next", "max rolling 2 n",
        "max by 2 rolling 2 x", "max odds rolling 2 x", "max if high rolling 2 x",
        "last balance 3..=1 high", "count balance 0..2 high==1", "last balance 3 high",
        "sum sums floor 2u32 x", "sum sums ceiling 9223372036854775808 x",
        "sum exclusive sum sums x", "chain sums x", "max rolling 1",
        "sum ..3:", "count i = 5 i==1", "bisect i=3 i<2",
    ]):
        expect_reject(cc, work, f"bad{i}", HEADER + "  _ " + term + "\n}\n")
    for i, spec in enumerate(["stream i = n\n  each j = n\n  _ sum i",
                              "each i = n\n  stream j = n\n  _ sum j",
                              "stream _ = n\n  _ bisect n<2",
                              "stream i = n\n  _ sum quotients 1",
                              "stream i = n\n  _ steps 2 divisions 0",
                              "stream i = n\n  _ pack digits 3u32"]):
        expect_reject(cc, work, f"decl{i}", "module bad\ndispatch f(k,n) {\n  digits of n\n  " + spec + "\n}\n",
                      code="E0200")
    expect_reject(cc, work, "depth", HEADER + "  _ " + "sum " * 140 + "x\n}\n", code="E0204")


EDITOR = """module editor
use std.env (ArgView)
pub dispatch calculate(key, data: ArgView) -> answer {
  stream idx, [prev, current, next] = data
  view delta = current - 50
  span odds = 1..#data by 2
  stream sub, other = data
  0 sum idx
  1 bisect current<50
  2 max rolling 2 delta
  3 count prefix sums other==0
  4 find sums delta>0 -> idx
  5 last ..3 current
  6 sum odds current
  7 sum for ..idx other
  8 last balance 0..=4 !false
  9 sum .. by 2 current
  10 sum ..3 mod 7 current
  11 count ..3 current==0
  12 for 1.. answer+=current
  _ count suffix sub>=idx
}
"""


def tooling(cc, work):
    path = work / "editor.swt"
    for width in (40, 72, 100, 200):
        path.write_text(EDITOR.replace("..3 ", " .. 3  ").replace("-> idx", "->    idx")
                        .replace("..idx", " .. idx").replace("1.. answer", "1..answer"))
        fmt = ("fmt", path, "--width", width, "--no-cache")
        p = run(cc, *fmt)
        assert not p.returncode, p
        formatted = path.read_text()
        assert formatted.split("  0 sum")[1] == EDITOR.split("  0 sum")[1], formatted
        assert run(cc, *fmt, "--check").returncode == 0
        p, items = diagnostics(cc, path)
        assert not p.returncode and not items, (p.stderr, items)
    path.write_text(EDITOR)
    p = run(cc, "inspect", path, "--json")
    assert not p.returncode and "$case" not in p.stdout and "$scan" not in p.stdout
    assert [f["name"] for f in json.loads(p.stdout)["modules"][0]["functions"]] == ["calculate"]
    requests, expected = [], {}
    for word in ("idx", "sub", "current", "delta", "other", "odds", "data"):
        spans = [(i, m.start(), m.end()) for i, line in enumerate(EDITOR.splitlines())
                 for m in re.finditer(rf"\b{word}\b", line)]
        expected[word] = spans
        line, col, _ = spans[-1]
        at = {"position": {"line": line, "character": col}}
        requests.extend([((word, "def"), "definition", at),
                         ((word, "refs"), "references", {**at, "context": {"includeDeclaration": True}}),
                         ((word, "edits"), "rename", {**at, "newName": "renamed"})])
    results = lsp_exchange(cc, path, EDITOR, requests)

    def span(item):
        r = item["range"]
        return r["start"]["line"], r["start"]["character"], r["end"]["character"]

    for word, spans in expected.items():
        assert span(results[word, "def"]) == spans[0], (word, results[word, "def"])
        edits = results[word, "edits"]["changes"][path.as_uri()]
        for uses in (results[word, "refs"], edits):
            assert sorted(map(span, uses)) == spans, (word, spans, uses)
        assert all(e["newText"] == "renamed" for e in edits)
    print("streams: canonical formatting and cross-arm tooling passed")


def traps(cc, work):
    path, out = work / "alarms.swt", work / "alarms"
    terms = [
        # Addition happens before expiration, filtering and comparison.
        ("max rolling 1 x", "integer overflow"),
        ("max sums ceiling 9223372036854775807 x", "integer overflow"),
        ("count sums x==0", "integer overflow"),
        ("sum over 0 x", "division by zero"),
        # This array has a USize counter. At zero the previous index
        # underflows before it could become an out-of-bounds access.
        ("sum prev", "integer overflow"),
        ("find sums x>0 -> prev", "integer overflow"),
        ("last next", "bounds"),
        ("find sums x>0 -> x", None),
        ("flag any sums x>0", None),
        ("flag all sums x<=0", None),
        ("find false -> prev", None),
        ("sum if i>0 sums x", None),
        ("find rolling 1 x>0 -> x", None),
    ]
    lines = ["module alarms", "use std.env (arg_view, ArgView)",
             "dispatch lookup(k, sorted: ArgView) -> answer {",
             "  stream idx, [_, current, _] = sorted",
             "  view small = current < 50", "  0 bisect small",
             "  1 bisect current<48", "  2 bisect current<58", "  _ bisect current<50", "}",
             "dispatch alarm(k, ref data: [Int; 2]) -> v {",
             "  stream i, [prev, x, next] = data"]
    start = len(lines) + 1
    lines.extend(f"  {k} {s}" for k, (s, _) in enumerate(terms))
    path.write_text("\n".join([*lines, "  _ -1", "}", "fn main() io {",
                               "  let arg = arg_view(1usize) else { return }",
                               "  let s = arg_view(2usize) else { return }",
                               "  assert lookup(0,s)==2 && lookup(1,s)==0",
                               "  assert lookup(2,s)==5 && lookup(3,s)==2",
                               "  let data = [Int.max, 1]",
                               "  let _ = alarm(arg.parse_int().unwrap(), ref data)", "}", ""]))
    for target, runner in targets():
        flags = [] if not runner else ["--target", target]
        for mode in ("--no-opt", "--release"):
            p = run(cc, "build", path, "--no-cache", "--human", *flags, mode,
                    "--verify-codegen", "-o", out)
            assert p.returncode == 0, p.stderr
            for k, (_, reason) in enumerate(terms):
                r = run(*runner, out, k, "01224")
                assert r.returncode == (101 if reason else 0), (mode, k, r)
                if reason:
                    assert reason in r.stderr and f" alarm ({path}:{start+k})" in r.stderr, (k, r)
                    assert "$case" not in r.stderr and "$scan" not in r.stderr
                else:
                    assert not r.stderr and not r.stdout, (k, r)
    print("streams: rejection, update order, lazy projection and exact trap checks passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=Path("build/sweat-stage2"))
    compiler = parser.parse_args().compiler.resolve()
    with tempfile.TemporaryDirectory(prefix="sweat-streams-") as tmp:
        work = Path(tmp)
        functional(compiler, work)
        malformed(compiler, work)
        traps(compiler, work)
        tooling(compiler, work)
