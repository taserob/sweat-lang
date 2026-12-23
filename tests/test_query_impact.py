#!/usr/bin/env python3
"""Regression coverage for resolved impact queries and module-qualified filters."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

LEFT = """module probe.left
pub fn tick() -> Int { 11 }
pub fn ping() -> Int { tick() }
pub fn validate(n: Int) { assert n > 1 }
fn recurse(n: Int) -> Int {
  if n == 0 { return tick() }
  next(n - 1)
}
fn next(n: Int) -> Int { recurse(n) }
fn generic[T](n: T) -> Int { tick() }
fn generic_caller() -> Int { generic(1) }
fn captured() -> Int {
  let x = fn() -> Int { tick() }
  x()
}
fn apply() -> Int {
  let call = tick
  call()
}
struct Watch { index: Int }
impl Drop for Watch {
  fn drop(inout self) { assert tick() == 11 }
}
fn guarded() { let w = Watch(index: 0) }
test "drop tick" { guarded() }
test "cycle tick" { assert recurse(2) == 11 }
test "unrelated" { assert true }
"""

RIGHT = """module probe.right
pub fn tick() -> Int { 12 }
pub fn ping() -> Int { tick() }
pub fn validate(n: Int) { assert n > 2 }
test "right tick" { assert tick() == 12 }
"""

MAIN = """module probe.main
use probe.left
use probe.right
fn both() -> Int { left.ping() + right.ping() }
fn main() { assert both() == 23 }
fn left_only() -> Int { left.ping() + left.ping() }
test "shared" { assert both() == 23 }
test "left" { assert left_only() == 22 }
"""


def query(compiler, project, tool, name):
    proc = subprocess.run(
        [compiler, "query", tool, project, name],
        capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 0, (tool, name, proc.returncode, proc.stdout, proc.stderr)
    key = {"impact": "affected", "effect_set": "functions"}.get(tool, tool)
    return json.loads(proc.stdout)[key]


def limited(compiler, project, name, limit):
    cmd = [compiler, "query", "impact", project, name, "--limit", str(limit)]
    return json.loads(subprocess.check_output(cmd, timeout=30))


def impact_doc(compiler, project, name):
    cmd = [compiler, "query", "impact", project, name]
    return json.loads(subprocess.check_output(cmd, timeout=30))


def certify(result, matched, truncated):
    assert result["matched"] is matched, result
    assert result["truncated"] is truncated, result
    assert result["complete"] is (matched and not truncated), result


def check_modules(compiler, project):
    src = project / "src"
    for path, source in (("left", LEFT), ("right", RIGHT), ("main", MAIN)):
        (src / f"{path}.swt").write_text(source)

    def ask(tool, name):
        return query(compiler, project, tool, name)

    combined = ask("impact", "tick")
    left = ask("impact", "probe.left.tick")
    right = ask("impact", "probe.right.tick")
    # A limit selects nearest callers first, including all matching roots.
    roots = limited(compiler, project, "tick", 2)
    assert roots["truncated"] and [(r["module"], r["distance"]) for r in roots["affected"]] == [
        ("probe.left", 0), ("probe.right", 0)]
    certify(roots, True, True)
    cycle = limited(compiler, project, "probe.left.next", 2)
    assert cycle["truncated"] and [(r["function"], r["distance"]) for r in cycle["affected"]] == [
        ("next", 0), ("recurse", 1)]
    certify(cycle, True, True)
    full = limited(compiler, project, "probe.left.tick", len(left))
    assert not full["truncated"]
    certify(full, True, False)
    first = limited(compiler, project, "probe.left.tick", 1)
    certify(first, True, True)
    assert [(r["function"], r["distance"]) for r in first["affected"]] == [("tick", 0)]
    exact = impact_doc(compiler, project, "probe.left.tick")
    certify(exact, True, False)
    assert exact["affected"] == left and all("distance" not in r for r in exact["affected"])
    ambiguous = impact_doc(compiler, project, "tick")
    certify(ambiguous, True, False)
    assert ambiguous["affected"] == combined
    assert next(r for r in full["affected"] if r.get("test") == "drop tick")["distance"] == 3
    depths = [r.pop("distance") for r in full["affected"]]
    assert depths == sorted(depths)
    assert len(full["affected"]) == len(left) and all(row in full["affected"] for row in left)
    assert limited(compiler, project, "unknown", 1) == {
        "affected": [], "matched": False, "truncated": False, "complete": False}
    assert impact_doc(compiler, project, "probe.left.tickx") == {
        "affected": [], "matched": False, "truncated": False, "complete": False}
    # A builtin-only name is never a reportable target, even though user code
    # may call it: the walk seeds nothing and must not claim completeness.
    builtin = impact_doc(compiler, project, "panic")
    assert builtin["affected"] == [], builtin
    certify(builtin, False, False)

    assert left == [r for r in combined if r in left]
    assert right == [r for r in combined if r in right]
    assert all(r in left or r in right for r in combined)
    assert len(combined) == len({(r["module"], r.get("function"), r.get("test")) for r in combined})
    assert {r["test"] for r in left if "test" in r} == {"drop tick", "cycle tick", "left", "shared"}
    assert {r["test"] for r in right if "test" in r} == {"right tick", "shared"}
    assert {r["module"] for r in left} == {"probe.left", "probe.main"}
    assert {r["module"] for r in right} == {"probe.right", "probe.main"}
    assert {r["function"] for r in right if "function" in r} == {"tick", "ping", "both", "main"}
    assert {"tick", "ping", "next", "recurse", "generic", "generic_caller", "captured", "apply",
            "drop", "guarded", "both", "main", "left_only"} <= {r.get("function") for r in left}
    assert ask("impact", "probe.left.next") == ask("impact", "recurse")
    for miss in ("left.tick", "probe.left.tickx", "probe.other.tick", ".tick"):
        assert ask("impact", miss) == [], miss

    # Call sites preserve multiplicity. Impact lists a caller once.
    callers = ask("callers", "probe.left.ping")
    assert sorted(r["caller"] for r in callers) == ["both", "left_only", "left_only"]
    assert [r["caller"] for r in ask("callers", "probe.right.ping")] == ["both"]
    for tool, name in (("callees", "ping"), ("effect_set", "tick"), ("failure_points", "validate")):
        rows = ask(tool, name)
        assert len(rows) == 2, (tool, rows)
        for mod in ("left", "right"):
            expected = [r for r in rows if Path(r["file"]).stem == mod]
            assert len(expected) == 1 and ask(tool, f"probe.{mod}.{name}") == expected


def check_body_sites(compiler, project):
    source = """module probe.main
fn tick() -> Int { 9 }
fn valid(n: Int) -> Bool { n >= 0 }
fn risky(n: Int) fails String -> Int {
  if n == 0 { fail "zero" }
  n
}
fn display(n: Int) fails String -> String {
  requires valid(n)
  ensures valid(old(tick()))
  assert valid(n)
  "score={tick()} nested={risky(tick())?}"
}
fn render() -> String { "score={tick()}" }
fn checked() -> Int {
  requires valid(0) || panic("bad")
  example tick() == 9
  1
}
fn main() { assert render() == "score=9" }
"""
    (project / "src/main.swt").write_text(source)

    def ask(tool, name):
        return query(compiler, project, tool, "probe.main." + name)

    # Calls keep source order and repeated sites, even inside one string.
    calls = ask("callees", "display")
    assert [(r["callee"], r["line"]) for r in calls] == [
        ("valid", 9), ("valid", 10), ("tick", 10), ("valid", 11),
        ("tick", 12), ("risky", 12), ("tick", 12),
    ], calls
    callers = ask("callers", "tick")
    assert [r for r in callers if r["caller"] == "display"] == [r for r in calls if r["callee"] == "tick"]
    assert [r["callee"] for r in ask("callees", "render")] == ["tick"]
    # The example is a separate test. Its call must not be attributed to checked.
    assert [r["line"] for r in callers] == [10, 12, 12, 14, 17], callers
    assert [r["callee"] for r in ask("callees", "checked")] == ["valid", "panic"]
    points = ask("failure_points", "display")
    assert [(r["kind"], r["line"], r["col"]) for r in points] == [
        ("assert", 11, 3), ("try", 12, 27),
    ], points
    assert [r["kind"] for r in ask("failure_points", "checked")] == ["panic"]
    assert [r["kind"] for r in ask("failure_points", "risky")] == ["fail"]
    impact = ask("impact", "tick")
    assert [r.get("function", r.get("test")) for r in impact] == [
        "tick", "display", "render", "example: checked #1", "main",
    ], impact
    whole = impact_doc(compiler, project, "probe.main.tick")
    certify(whole, True, False)
    assert whole["affected"] == impact
    # `checked` calls the builtin panic, but a builtin-only match is not a
    # reportable target and can never certify a complete list.
    builtin = impact_doc(compiler, project, "panic")
    assert builtin["affected"] == [], builtin
    certify(builtin, False, False)


def check_deep_chain(compiler, project):
    # The old per-candidate DFS exhausted a typical 8 MiB stack here.
    count = 1500
    source = "module probe.main\nfn f0() -> Int { 0 }\n"
    source += "".join(f"fn f{i}() -> Int {{ f{i-1}() }}\n" for i in range(1, count))
    source += f"fn main() {{ assert f{count-1}() == 0 }}\n"
    (project / "src/main.swt").write_text(source)
    first = limited(compiler, project, "f0", 4)
    assert first["truncated"] and [(r["function"], r["distance"]) for r in first["affected"]] == [
        ("f0", 0), ("f1", 1), ("f2", 2), ("f3", 3)]
    certify(first, True, True)
    cmd = [compiler, "query", "impact", project, "f0", "--limit"]
    for value in ([], ["0"], ["-1"], ["2x"], ["4294967296"]):
        proc = subprocess.run(cmd + value, capture_output=True, text=True, timeout=10)
        assert proc.returncode == 2 and "--limit" in proc.stderr, value
    rows = query(compiler, project, "impact", "f0")
    assert [r["function"] for r in rows] == [f"f{i}" for i in range(count)] + ["main"]
    whole = impact_doc(compiler, project, "f0")
    certify(whole, True, False)
    assert whole["affected"] == rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    compiler = parser.parse_args().compiler.resolve()
    for check in (check_modules, check_body_sites, check_deep_chain):
        with tempfile.TemporaryDirectory(prefix="sweat-query-") as td:
            project = Path(td)
            (project / "src").mkdir()
            (project / "sweat.json").write_text('{"name":"probe","src":"src","version":"0.1.0"}')
            check(compiler, project)
            print(f"PASS {check.__name__}")


if __name__ == "__main__":
    main()
