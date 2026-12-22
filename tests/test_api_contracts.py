#!/usr/bin/env python3
"""Contract snapshots are opt-in and compare public clauses in source order."""

import argparse
import json
import subprocess
import tempfile
from pathlib import Path


SOURCE = """module demo
pub fn positive(x: Int) -> Int {
  requires x >= 0
  ensures result >= 0
  x
}
pub fn tag(s: String) -> String {
  requires s != "  //  literal  "
  s
}
"""
POSITIVE = "demo::pub fn positive(x: Int) -> Int"
TAG = "demo::pub fn tag(s: String) -> String"
CLAUSES = ["requires x >= 0", "ensures result >= 0"]
CLEAN = dict(breaking=False, removed=[], added=[], effect_widened=[], effect_narrowed=[])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", default="./build/sweat-stage2")
    compiler = Path(parser.parse_args().compiler).resolve()
    with tempfile.TemporaryDirectory(prefix="api_contracts_") as tmp:
        src, old, snap = (Path(tmp) / name for name in ("demo.swt", "old.api", "new.api"))

        def run(*args, status=0):
            result = subprocess.run(
                [compiler, "api-check", src, *args], capture_output=True, text=True, timeout=30
            )
            assert result.returncode == status, (args, result.returncode, result.stderr, result.stdout)
            return result.stderr if status == 2 else result.stdout

        def compare(source, status):
            src.write_text(source, encoding="utf-8")
            return json.loads(run("--contracts", "--check", snap, "--json", status=status))

        src.write_text(SOURCE, encoding="utf-8")
        run("--snapshot", old)
        run("--contracts", "--snapshot", snap)
        assert old.read_text() == f"{POSITIVE}\n{TAG}\n"
        assert run("--contracts") == snap.read_text()
        assert json.loads(run("--json")) == {"items": [POSITIVE, TAG]}
        assert json.loads(run("--contracts", "--json"))["contracts"] == [
            {"signature": POSITIVE, "clauses": CLAUSES},
            {"signature": TAG, "clauses": ['requires s != "  //  literal  "']},
        ]
        assert "--contracts --snapshot" in run("--contracts", "--check", old, status=2)
        assert "--contracts" in run("--check", snap, status=2)
        snap.write_bytes(snap.read_text().replace("\n", "\r\n").encode())

        trivia = SOURCE.replace("x >= 0", "x/* comment */>=0 // note").replace(
            "  x\n", "  example positive(1) == 1\n  x\n"
        )
        trivia += "fn hidden(x: Int) -> Int {\n  requires x < 0\n  x\n}\n"
        assert compare(trivia, 0) == dict(CLEAN, contracts_changed=[])

        edited = SOURCE.replace("x >= 0", "x > 0")
        report = compare(edited, 1)
        assert json.loads(run("--check", old, "--json")) == CLEAN
        change = dict(signature=POSITIVE, before=CLAUSES, after=["requires x > 0", CLAUSES[1]])
        assert report == dict(CLEAN, contracts_changed=[change])
        human = run("--contracts", "--check", snap, status=1)
        assert "[CONTRACT CHANGED]" in human and "matches baseline" not in human

        # An unsorted legacy baseline should retain the old report, even when
        # an effect edit, a removal and a new symbol occur together.
        old.write_text(f"{TAG}\n{POSITIVE}\n")
        mixed = edited.replace("fn tag", "fn label").replace("x: Int) ->", "x: Int) io ->")
        src.write_text(mixed, encoding="utf-8")
        legacy = json.loads(run("--check", old, "--json", status=1))
        assert legacy == dict(
            CLEAN, breaking=True, removed=[TAG], added=[TAG.replace("tag", "label")],
            effect_widened=[dict(before=POSITIVE, after=POSITIVE.replace(" ->", " io ->"),
                                 added=["io"], removed=[])],
        )

        literal_edit = compare(SOURCE.replace("//  literal", "// literal"), 1)
        assert literal_edit["contracts_changed"][0]["signature"] == TAG
        widened = compare(edited.replace("x: Int) ->", "x: Int) io ->"), 1)
        assert widened["breaking"] and widened["effect_widened"][0]["added"] == ["io"]
        assert widened["contracts_changed"] == [dict(change, signature=POSITIVE.replace(" ->", " io ->"))]
        assert not widened["removed"] and not widened["added"]

        bare = SOURCE.replace("  requires x >= 0\n  ensures result >= 0\n", "")
        assert compare(bare, 1)["contracts_changed"] == [dict(change, after=[])]
        run("--contracts", "--snapshot", snap)
        assert compare(SOURCE, 1)["contracts_changed"] == [dict(change, before=[], after=CLAUSES)]
        snap.write_text(snap.read_text().replace('"clauses":[', '"clauses":[,'))
        assert "invalid contract snapshot" in run("--contracts", "--check", snap, status=2)
    print("PASS api-check contract snapshots, compatibility, effects and migration")


if __name__ == "__main__":
    main()
