#!/usr/bin/env python3
"""Check typo selection against full byte edit distance and optionally time the CLI."""

import argparse
import json
from pathlib import Path
import random
from statistics import median
import subprocess
import tempfile
from time import perf_counter

from test_levenshtein import distance

ROOT = Path(__file__).resolve().parents[1]


def field_cases():
    yield "a", ["b"]
    yield "ab", ["cd"]
    yield "ab", ["ac"]
    yield "cout", ["court", "count"]  # tie, in reverse lexical order
    yield "count", ["_count"]
    yield "_cout", ["_count"]
    yield "a" * 63 + "b", ["a" * 64]
    yield "a" * 64 + "b", ["a" * 64]
    yield "a" * 64, ["a" * 65]
    yield "x" + "ab" * 31 + "b", ["ab" * 32]
    rng = random.Random(722)
    for length in (3, 4, 5, 8, 16, 31, 62, 63, 64):
        for _ in range(24):
            bad = "".join(rng.choices("abcxyz", k=length))
            candidates = []
            for _ in range(3):
                word = bad
                for _ in range(rng.randint(1, 4)):
                    pos = rng.randrange(len(word) + 1)
                    word = word[:pos] + rng.choice(("", "b", "x")) + word[pos + rng.randrange(2):]
                if word and word != bad and word not in candidates:
                    candidates.append(word)
            yield bad, candidates or ["fallback"]


def reference(bad, names):
    scored = sorted((distance(bad, name), name) for name in names
                    if max(len(bad), len(name)) <= 64 and (bad.startswith("_") or not name.startswith("_")))
    if not scored or scored[0][0] > 2 or scored[0][0] >= len(bad):
        return None
    tied = len(scored) > 1 and scored[0][0] == scored[1][0]
    return scored[0][1], "low" if tied else "high"


def check_fields(check):
    cases = list(field_cases())
    for start in range(0, len(cases), 24):
        group = cases[start:start + 24]
        source = ""
        for i, (bad, names) in enumerate(group):
            fields = ", ".join(name + ": Int" for name in names)
            source += f"struct Record{i} {{ {fields} }}\n"
            source += f"fn read{i}(x: Record{i}) -> Int {{ x.{bad} }}\n"
        rows = check(source)
        assert len(rows) == len(group), rows
        for (bad, names), row in zip(group, rows):
            expected = reference(bad, names)
            assert row["code"] == "E0401", row
            if expected is None:
                assert row["message"] == "struct has no such field" and not row["fixes"], row
                continue
            name, confidence = expected
            assert row["message"] == f"struct has no field `{bad}`; did you mean `{name}`?", (bad, names, row)
            fix, = row["fixes"]
            edit, = fix["edits"]
            assert fix["confidence"] == confidence and edit["new_text"] == name, row
            assert fix["is_machine_applicable"] == (confidence == "high"), row
            assert source[edit["start"]["byte"]:edit["end"]["byte"]] == bad, row
    print(f"Checked {len(cases)} field diagnostics against full edit distance")


def check_method_fixes(compiler, path):
    source = """struct Meter { count: Int }
impl Meter {
  fn measure(ref self) -> Int { self.count }
  fn shifted(ref self, amount: Int) -> Int { self.count + amount }
}
fn wrong(x: Meter) -> Int {
  x.measur() + x.shiftd(
    4
  )
}
"""
    path.write_text(source)
    result = subprocess.run([compiler, "fix", path, "--include-medium", "--json"],
                            capture_output=True, timeout=30)
    assert result.returncode == 0, result
    stats = json.loads(result.stdout)
    assert stats["fixes_applied"] == 2 and stats["remaining_errors"] == 0, stats
    assert path.read_text() == source.replace(".measur(", ".measure(").replace(".shiftd(", ".shifted(")


def check_constructor_fields(compiler, path):
    def diagnostics(source=None, project=path):
        if source is not None:
            path.write_text(source)
        run = subprocess.run([compiler, "check", project, "--no-cache", "--json"],
                             capture_output=True, timeout=30)
        assert run.returncode == 1, run
        return [json.loads(line) for line in run.stderr.splitlines()]

    declarations = """struct Meter { count: Int, ready: Bool = true, total: Int }
enum Event { moved(delta: Int, duration: Int)
  pair(Int, Int) }
"""
    rows = diagnostics(declarations + """fn empty() -> Meter { Meter() }
fn named() -> Event { Event.moved(duration: 1) }
fn tuple() -> Event { Event.pair(1) }
fn duplicate() -> Event { Event.moved(delta: 1, delta: 2) }
fn wrong() -> Event { Event.moved(delta: 1, nope: 2) }
fn valid() -> Meter { Meter(total: 4, count: 3) }
""")
    assert [(r["code"], r["message"]) for r in rows] == [
        ("E0601", "missing required struct fields `count`, `total`"),
        ("E0601", "missing required variant field `delta`"),
        ("E0601", "enum variant argument count mismatch"),
        ("E0601", "duplicate variant field"),
        ("E0601", "missing required variant field `duration`"),
        ("E0401", "variant has no field `nope`"),
        ("E0601", "missing required variant field `duration`"),
    ], rows
    assert not any(r["fixes"] for r in rows), rows

    rows = diagnostics(declarations + """struct Tie { count: Int, court: Int }
fn first() -> Meter { Meter(cout: 1, count: 2, total: 3) }
fn last() -> Meter { Meter(count: 2, total: 3, cout: 1) }
fn ambiguous() -> Tie { Tie(cout: 1) }
""")
    assert [r["code"] for r in rows] == ["E0401", "E0401", "E0401", "E0601"], rows
    assert all(not r["fixes"] and "did you mean" not in r["message"] for r in rows), rows

    source = declarations + """fn value() -> Meter {
  Meter(total: 2,
    cout /* keep */ : 1 +
      2)
}
fn named() -> Event {
  Event.moved(duration: 5,
    dela:
      3)
}
fn update(meter: Meter, cout: Int) -> Meter {
  Meter(..meter, cout: cout)
}
"""
    rows = diagnostics(source)
    assert len(rows) == 3, rows
    for row, (bad, good) in zip(rows, [("cout", "count"), ("dela", "delta"), ("cout", "count")]):
        fix, = row["fixes"]
        edit, = fix["edits"]
        assert row["code"] == "E0401" and fix["confidence"] == "high", row
        assert fix["is_machine_applicable"] and edit["new_text"] == good, row
        assert edit["start"] == row["primary"]["start"] and edit["end"] == row["primary"]["end"], row
        assert source[edit["start"]["byte"]:edit["end"]["byte"]] == bad, row
    run = subprocess.run([compiler, "fix", path, "--include-medium", "--json"],
                         capture_output=True, timeout=30)
    assert run.returncode == 0 and json.loads(run.stdout)["remaining_errors"] == 0, run
    assert path.read_text() == (source.replace("cout /*", "count /*").replace("dela:", "delta:")
                               .replace("cout: cout", "count: cout"))

    provider, client = path.parent / "provider", path.parent / "client"
    for project in (provider, client):
        (project / "src").mkdir(parents=True)
    (provider / "sweat.json").write_text('{"name":"provider"}')
    (provider / "src/lib.swt").write_text("""module provider
pub struct Item { pub count: Int, secret: Int, pub(pkg) restricted: Int }
pub struct Widget { pub width: Int, hidden: Int = 2 }
""")
    (client / "sweat.json").write_text('{"name":"client","dependencies":{"provider":{"path":"../provider"}}}')
    (client / "src/main.swt").write_text("""module client.main
use provider (Item, Widget)
fn create() -> Item { Item(secrt: 1, restricte: 2) }
fn read(x: Item) -> Int { x.secrt }
fn valid() -> Widget { Widget(width: 3) }
""")
    rows = diagnostics(project=client)
    assert [r["code"] for r in rows] == ["E0401", "E0401", "E0601", "E0601", "E0401"], rows
    assert rows[2]["message"] == "missing required struct field `count`", rows
    assert "private" in rows[3]["message"] and not any(r["fixes"] for r in rows), rows
    assert not any(name in json.dumps(rows) for name in ("secret", "restricted", "hidden")), rows
    print("Checked constructor diagnostics, visibility and label-only fixes")


def check_typo_fix_e2e(compiler, path):
    # A unique suggestion is machine-applicable at high confidence, so plain
    # `sweat fix` (no --include-medium) applies the rename end-to-end.
    source = 'use std.io (println)\nfn main() io { printlnn("hi") }\n'
    path.write_text(source)
    run = subprocess.run([compiler, "check", path, "--no-cache", "--json"],
                         capture_output=True, timeout=30)
    assert run.returncode == 1, run
    row, = [json.loads(line) for line in run.stderr.splitlines()]
    fix, = row["fixes"]
    assert row["code"] == "E0401" and fix["is_machine_applicable"] and fix["confidence"] == "high", row
    run = subprocess.run([compiler, "fix", path, "--json"], capture_output=True, timeout=30)
    assert run.returncode == 0, run
    stats = json.loads(run.stdout)
    assert stats["fixes_applied"] >= 1 and stats.get("fixes_skipped", 0) == 0, stats
    assert stats["remaining_errors"] == 0, stats
    assert path.read_text() == source.replace("printlnn(", "println(")
    run = subprocess.run([compiler, "check", path, "--no-cache", "--json"],
                         capture_output=True, timeout=30)
    assert run.returncode == 0, run

    # An ambiguous typo (two equally close candidates) stays low-confidence
    # and is skipped by plain `sweat fix`; the file is left unchanged.
    source = "fn ambiguous(mango: Int, manga: Int) -> Int { mangx }\n"
    path.write_text(source)
    run = subprocess.run([compiler, "check", path, "--no-cache", "--json"],
                         capture_output=True, timeout=30)
    assert run.returncode == 1, run
    row, = [json.loads(line) for line in run.stderr.splitlines()]
    fix, = row["fixes"]
    assert fix["confidence"] == "low" and not fix["is_machine_applicable"], row
    run = subprocess.run([compiler, "fix", path, "--json"], capture_output=True, timeout=30)
    assert run.returncode == 1, run
    stats = json.loads(run.stdout)
    assert stats["fixes_applied"] == 0 and stats.get("fixes_skipped", 0) >= 1, stats
    assert path.read_text() == source
    print("Checked plain sweat fix applies unique typo and skips ambiguous typo")


def check_tail_question_and_never_fixes(compiler, path):
    # GAP-32: a `fails E` function whose tail is a matching
    # `Result[T, E]` gets a machine-applicable fix appending `?`.
    source = """fn inner() -> Result[Int, String] { Result.ok(1) }
fn outer() fails String -> Int { inner() }
fn main() {}
"""
    path.write_text(source)
    run = subprocess.run([compiler, "check", path, "--no-cache", "--json"],
                         capture_output=True, timeout=30)
    assert run.returncode == 1, run
    rows = [json.loads(line) for line in run.stderr.splitlines()]
    row, = [r for r in rows if r["code"] == "E0601"]
    fix, = row["fixes"]
    assert fix["is_machine_applicable"] and fix["edits"][0]["new_text"] == "?", row
    run = subprocess.run([compiler, "fix", path, "--json"], capture_output=True, timeout=30)
    assert run.returncode == 0, run
    stats = json.loads(run.stdout)
    assert stats["fixes_applied"] == 1 and stats["remaining_errors"] == 0, stats
    assert path.read_text() == source.replace("{ inner() }", "{ inner()? }")
    run = subprocess.run([compiler, "check", path, "--no-cache", "--json"],
                         capture_output=True, timeout=30)
    assert run.returncode == 0, run

    # GAP-42: `L2219` (`never_return`) is allow-by-default under `sweat check`
    # and `sweat build`, and fires with its machine-applicable `-> Never` fix
    # under `sweat lint`, `sweat fix --lint`, `@warn(never_return)`, and
    # `sweat.json` `"lints": {"never_return": "warn"}`. A conditional-exit
    # helper whose body type is not `Never` does not fire.
    source = """use std.proc (exit)
fn usage_error() io { exit(1) }
fn die() { loop {} }
fn maybe(c: Bool) { if c { loop {} } }
fn main() io {
  let _ = maybe(true)
  if false { usage_error() }
}
"""
    path.write_text(source)
    run = subprocess.run([compiler, "check", path, "--no-cache", "--json"],
                         capture_output=True, timeout=30)
    assert run.returncode == 0 and b"L2219" not in run.stderr, run

    # Explicit `@warn(never_return)` enables L2219 during plain `sweat check`.
    warn_src = "@warn(never_return)\nfn die() { loop {} }\nfn main() {}\n"
    path.write_text(warn_src)
    run = subprocess.run([compiler, "check", path, "--no-cache", "--json"],
                         capture_output=True, timeout=30)
    assert run.returncode == 0, run
    wrows = [json.loads(line) for line in run.stderr.splitlines() if line.startswith(b"{")]
    wfired, = [r for r in wrows if r["code"] == "L2219"]
    assert wfired["fixes"][0]["is_machine_applicable"] and wfired["fixes"][0]["edits"][0]["new_text"] == " -> Never", wfired

    # `sweat.json` `"lints": {"never_return": "warn"}` enables L2219 during `sweat check`.
    nr_pkg = path.parent / "nr_pkg"
    (nr_pkg / "src").mkdir(parents=True, exist_ok=True)
    (nr_pkg / "sweat.json").write_text('{"name":"nr_pkg","lints":{"never_return":"warn"}}')
    (nr_pkg / "src/main.swt").write_text(source)
    run = subprocess.run([compiler, "check", nr_pkg, "--no-cache", "--json"],
                         capture_output=True, timeout=30)
    assert run.returncode == 0, run
    prows = [json.loads(line) for line in run.stderr.splitlines() if line.startswith(b"{")]
    pfired = [r for r in prows if r["code"] == "L2219"]
    assert len(pfired) == 2 and all(r["fixes"][0]["edits"][0]["new_text"] == " -> Never" for r in pfired), prows

    # `sweat lint` and `sweat fix --lint` fire and apply `-> Never`.
    path.write_text(source)
    run = subprocess.run([compiler, "lint", path, "--no-cache", "--json"],
                         capture_output=True, timeout=30)
    assert run.returncode == 0, run
    rows = [json.loads(line) for line in run.stderr.splitlines() if line.startswith(b"{")]
    fired = [r for r in rows if r["code"] == "L2219"]
    assert len(fired) == 2, rows
    for frow in fired:
        fix, = frow["fixes"]
        assert fix["is_machine_applicable"] and fix["edits"][0]["new_text"] == " -> Never", frow
    run = subprocess.run([compiler, "fix", path, "--lint", "--json"], capture_output=True, timeout=30)
    assert run.returncode == 0, run
    stats = json.loads(run.stdout)
    assert stats["fixes_applied"] == 2 and stats["remaining_warnings"] == 0, stats
    assert path.read_text() == (source.replace("fn usage_error() io {", "fn usage_error() io -> Never {")
                                      .replace("fn die() {", "fn die() -> Never {"))
    run = subprocess.run([compiler, "lint", path, "--no-cache", "--json"],
                         capture_output=True, timeout=30)
    assert run.returncode == 0, run
    assert b"L2219" not in run.stderr, run
    print("Checked tail-`?` and allow-by-default `-> Never` fixes apply end-to-end")


def benchmark(check):
    rng = random.Random(181)
    for width, common in ((12, True), (48, True), (64, True), (20, False)):
        def prefix():
            if common:
                return "x" * (width - 4)
            return "".join(rng.choices("abcdefghijklmnopqrstuvwxyz", k=width - 4))

        fields = "".join(f"  {prefix()}{i:04}: Int\n" for i in range(500))
        lookups = "".join(f"fn read{i}(x: Record) -> Int {{ x.{prefix()}{i:03}z }}\n" for i in range(32))
        label = f"{width} bytes, " + ("shared prefix" if common else "unrelated names")
        rows = check(f"struct Record {{\n{fields}}}\n{lookups}", label)
        assert len(rows) == 32 and all(row["code"] == "E0401" for row in rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--bench", action="store_true")
    opts = parser.parse_args()
    compilers = [opts.compiler.resolve()]
    if opts.baseline:
        compilers.insert(0, opts.baseline.resolve())
    with tempfile.TemporaryDirectory(prefix="sweat-typo-") as temp:
        path = Path(temp) / "probe.swt"

        def check(source, label=None):
            path.write_text(source)
            times = {c: [] for c in compilers}
            expected = None
            for turn in range(6 if label else 1):
                for compiler in (compilers[::-1] if turn % 2 else compilers):
                    start = perf_counter()
                    run = subprocess.run([compiler, "check", path, "--no-cache", "--json"],
                                         capture_output=True, timeout=30)
                    if turn:
                        times[compiler].append(1000 * (perf_counter() - start))
                    assert run.returncode == 1, run
                    if expected is None:
                        expected = run.stderr
                    assert run.stderr == expected, run.stderr
            rows = [json.loads(line) for line in expected.splitlines()]
            if label:
                print(label,
                      *(f"{c.name} {median(values):.2f} ms" for c, values in times.items()))
            return rows

        check_fields(check)
        local, = check("fn ambiguous(mango: Int, manga: Int) -> Int { mangx }\n")
        fix, = local["fixes"]
        assert fix["edits"][0]["new_text"] == "manga" and fix["confidence"] == "low", local
        check_method_fixes(opts.compiler.resolve(), path)
        check_typo_fix_e2e(opts.compiler.resolve(), path)
        check_constructor_fields(opts.compiler.resolve(), path)
        check_tail_question_and_never_fixes(opts.compiler.resolve(), path)
        if opts.bench:
            benchmark(check)


if __name__ == "__main__":
    main()
