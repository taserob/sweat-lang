#!/usr/bin/env python3
"""SAPI integration with checked packages, workspaces and offline snapshots."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

SOURCE = """module alpha

pub const COUNT: Int = 1

pub struct Widget {
  pub id: Int
  cache: Bool
}

impl Widget {
  pub fn value(ref self) -> Int { self.id }
  fn private_value(ref self) -> Int { self.id + 1 }
}

pub enum Response {
  ok(Int)
  error(String)
}

pub trait Readable {
  fn read(ref self) -> Int
}

impl Readable for Widget {
  fn read(ref self) -> Int { self.id }
}

struct Secret { pub code: Int }
impl Secret { pub fn code(ref self) -> Int { self.code } }
pub(pkg) fn restricted() -> Int { 2 }
fn helper() -> Int { 3 }

pub fn transform(n: Int) -> Int { n + 1 }
"""


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    compiler = p.parse_args().compiler.resolve()
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        binary = root / "sapi"
        subprocess.run([compiler, "build", ROOT / "apps/sapi", "--no-cache", "--release", "--strip",
                        "--human", "-o", binary], check=True, timeout=30)
        count = 0

        def run(*args, status=0):
            nonlocal count
            r = subprocess.run([binary, *args], capture_output=True, text=True, cwd=root, timeout=15)
            assert r.returncode == status, (args, r.returncode, r.stderr, r.stdout)
            if status == 2:
                assert r.stderr and not r.stdout, (args, r.stderr, r.stdout)
            else:
                assert not r.stderr, (args, r.stderr)
            count += 1
            return r.stdout

        def package(folder, name, code):
            (folder / "src").mkdir(parents=True)
            (folder / "sweat.json").write_text(json.dumps({"name": name}))
            file = folder / "src/lib.swt"
            file.write_text(code)
            return file

        project = root / "alpha with spaces"
        old = root / "before.json"
        new = root / "after.json"
        lib = package(project, "alpha", SOURCE)
        cc = ["--compiler", compiler]
        check = ["check", project, "--baseline", old, *cc]
        snapshot = ["snapshot", project, *cc]
        run(*snapshot, "-o", old)
        initial = old.read_text()
        assert initial == run(*snapshot)
        assert str(root) not in initial
        symbols = dict(json.loads(initial)["entries"])
        assert sorted(symbols) == [
            "alpha::alpha::const COUNT",
            "alpha::alpha::enum Response",
            "alpha::alpha::fn transform",
            "alpha::alpha::impl Readable for Widget",
            "alpha::alpha::method Widget.value",
            "alpha::alpha::struct Widget",
            "alpha::alpha::trait Readable",
            "package alpha",
        ], symbols
        for hidden in ["Secret", "cache", "restricted", "private_value", "helper"]:
            assert hidden not in initial
        lib.write_text(SOURCE.replace("cache: Bool", "internal: String").replace("n + 1", "n + 2")
                       .replace("helper()", "renamed()").replace("private_value", "renamed_private"))
        assert run(*snapshot) == initial
        unchanged = {"compatible": True, "breaking": 0, "added": 0, "changes": []}
        assert json.loads(run(*check, "--json")) == unchanged
        for altered, expected in [
            (SOURCE.replace("pub fn transform", "@must_use\npub fn transform"), "@must_use"),
            (SOURCE.replace("-> Int { n + 1 }", "-> Int {\n  requires n >= 0\n  n + 1\n}"), "requires"),
            (SOURCE.replace("-> Int { n + 1 }", "fails String -> Int { n + 1 }"), "fails String"),
            (SOURCE.replace("transform(n: Int)", "transform(ref n: Int)"), "ref n"),
        ]:
            lib.write_text(altered)
            delta = json.loads(run(*check, "--json", status=1))
            assert delta["breaking"] == 1 and expected in delta["changes"][0]["after"], delta
        lib.write_text(SOURCE + "\npub fn added() -> Int { 42 }\n")
        growth = json.loads(run(*check, "--json"))
        assert growth["compatible"] and growth["added"] == 1
        assert growth["changes"][0]["before"] is None
        assert growth["changes"][0]["symbol"] == "alpha::alpha::fn added"
        lib.write_text(SOURCE.replace("pub fn value", "fn value")
                       .replace("pub const COUNT: Int = 1", "pub const COUNT: Bool = true")
                       .replace("pub id: Int", "id: Int")
                       .replace("ok(Int)", "ok(Int)\n  retry")
                       .replace("fn transform(n: Int) -> Int", "fn transform(n: Int) io -> Int")
                       .replace("pub trait Readable {", "pub trait Readable {\n  fn other(ref self) -> Int")
                       .replace("impl Readable for Widget {", "impl Readable for Widget {\n  fn other(ref self) -> Int { 5 }"))
        report = run(*check, "--json", status=1)
        parsed = json.loads(report)
        assert not parsed["compatible"] and parsed["breaking"] == 7 and parsed["added"] == 0, report
        names = [x["symbol"] for x in parsed["changes"]]
        assert sorted(names) == names
        assert "removed" in run(*check, status=1)
        assert report == run(*check, "--json", status=1)
        run(*snapshot, "-o", new)
        assert report == run("diff", old, new, "--json", status=1)
        assert json.loads(run("diff", new, new, "--json")) == unchanged
        assert old.read_text() == initial

        # Failed compilation and unsafe files cannot replace a baseline.
        lib.write_text("module alpha\npub fn bad() -> Int { true }\n")
        run(*snapshot, "-o", old, status=2)
        run(*check, "--json", status=2)
        assert old.read_text() == initial
        lib.write_text(SOURCE)
        link = root / "link"
        link.symlink_to(old)
        run(*snapshot, "-o", link, status=2)
        run("diff", link, old, status=2)
        assert old.read_text() == initial
        os.mkfifo(root / "fifo")
        run("diff", "fifo", old, status=2)
        run("snapshot", project, status=2)
        run("snapshot", project, "--compiler", root / "unknown", status=2)
        run("check", project, *cc, status=2)
        run("diff", old, old, "--json", "--json", status=2)
        for value in ["", "{}", initial[:-5], initial.replace("sapi-v1", "sapi-v2"),
                      '{"format":"sapi-v1","kind":"package","entries":[]}',
                      '{"format":"sapi-v1","kind":"package","entries":[["package a","a"],["package a","a"]]}']:
            new.write_text(value)
            run("diff", old, new, status=2)
        with new.open("wb") as f:
            f.truncate(16777217)
        run("diff", old, new, status=2)

        # Workspace order and file paths never affect the canonical snapshot.
        ws = root / "workspace"
        a = package(ws / "one", "alpha", SOURCE)
        package(ws / "two", "beta", "module beta\npub fn ping() -> Bool { true }\n")
        config = ws / "sweat.json"
        config.write_text('{"workspace":{"members":["one","two"]}}')
        workspace = ["snapshot", ws, *cc, "--workspace"]
        run(*workspace, "-o", new)
        config.write_text('{"workspace":{"members":["two","one"]}}')
        assert new.read_text() == run(*workspace)
        assert "beta::beta::fn ping" in new.read_text()
        assert str(root) not in new.read_text()
        run("diff", old, new, status=2)
        a.write_text(SOURCE.replace("pub fn transform", "fn transform"))
        ws_report = json.loads(run("check", ws, *cc, "--workspace", "--baseline", new, "--json", status=1))
        assert ws_report["breaking"] == 1 and ws_report["changes"][0]["status"] == "removed"

        print(f"sapi passed {count} CLI checks")


if __name__ == "__main__":
    main()
