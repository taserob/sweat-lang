"""SWT-046: `test --affected` explains why each test was selected.

Reasons are emitted on stderr only when cache tracing is on
(`SWEAT_CACHE_TRACE=1`, the existing trace switch; there is no
`--cache-trace` flag in the CLI parser):
`sweat: affected selected "<name>" reason=<token> [via="<definition>"]`.
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


QUOTED = r'"(?:\\.|[^"\\])*"'
REASON = re.compile(rf'sweat: affected selected ({QUOTED}) reason=([a-z-]+)(?: via=({QUOTED}))?')


def run(compiler, cwd, *args, success=True, trace=True):
    env = {**os.environ}
    env.pop("SWEAT_CACHE_TRACE", None)
    if trace:
        env["SWEAT_CACHE_TRACE"] = "1"
    proc = subprocess.run([compiler, *args], cwd=cwd, capture_output=True, text=True, timeout=60, env=env)
    assert (proc.returncode == 0) == success, (args, proc.returncode, proc.stderr, proc.stdout)
    return proc


def reasons(proc):
    # Names are JSON-escaped on the line; decode so hostile names compare raw.
    return {json.loads(m.group(1)): (m.group(2), json.loads(m.group(3)) if m.group(3) else None)
            for m in REASON.finditer(proc.stderr)}


def selected(compiler, cwd, target, expected, unchanged, *extra, fails=False, trace=True):
    p = run(compiler, cwd, "test", target, "--affected", "--json", *extra, success=not fails, trace=trace)
    summary = json.loads(p.stdout)
    assert summary["ok"] != fails and summary["unchanged"] == unchanged, summary
    assert sorted(t["name"] for t in summary["tests"]) == sorted(expected), summary
    if not trace:
        assert "affected selected" not in p.stderr, p.stderr
    return summary, reasons(p)


def single(compiler, root):
    program = root / "sample.swt"
    source = """fn base() -> Int { 1 }
fn wrapper() -> Int { base() + 2 }
fn other() -> Int { 42 }
test "direct" { assert base() > 0 }
test "transitive" { assert wrapper() > 0 }
test "unrelated" { assert other() == 42 }
"""
    names = ["direct", "transitive", "unrelated"]
    program.write_text(source)
    # No baseline at all: precise conservative fallback, all tests selected.
    _, why = selected(compiler, root, program, names, 0)
    assert why == {n: ("fallback-no-baseline", None) for n in names}, why
    # Unchanged: tier-1 raw hit explains that nothing was selected.
    _, why = selected(compiler, root, program, [], 3)
    assert why == {}, why
    p = run(compiler, root, "test", program, "--affected")
    assert 'sweat: affected selected none reason=raw-unchanged' in p.stderr, p.stderr
    # Tracing off: no reason lines at all.
    selected(compiler, root, program, [], 3, trace=False)
    # Body-only edit: reverse-BFS provenance names the dirty definition,
    # once directly and once through the caller.
    program.write_text(source.replace("{ 1 }", "{ 2 }"))
    _, why = selected(compiler, root, program, ["direct", "transitive"], 1)
    assert why == {"direct": ("transitive-changed", "base"),
                   "transitive": ("transitive-changed", "base")}, why
    source = source.replace("{ 1 }", "{ 2 }")
    program.write_text(source.replace("base() + 2", "base() + 3"))
    _, why = selected(compiler, root, program, ["transitive"], 2)
    assert why == {"transitive": ("transitive-changed", "wrapper")}, why
    source = source.replace("base() + 2", "base() + 3")
    # Editing the test body itself.
    program.write_text(source.replace("assert base() > 0", "assert base() >= 0"))
    _, why = selected(compiler, root, program, ["direct"], 2)
    assert why == {"direct": ("test-changed", None)}, why
    source = source.replace("assert base() > 0", "assert base() >= 0")
    # A new test.
    program.write_text(source + 'test "added" { assert true }\n')
    _, why = selected(compiler, root, program, ["added"], 3)
    assert why == {"added": ("new-test", None)}, why
    source += 'test "added" { assert true }\n'
    all_names = names + ["added"]
    # Adding a previously absent definition (e.g. an overload): its signature
    # is shared/interface state, so selection falls back conservatively and
    # selects the whole suite, exactly as a clean run would.
    program.write_text(source + "fn extra() -> Int { 9 }\n")
    _, why = selected(compiler, root, program, all_names, 0)
    assert why == {n: ("fallback-interface-changed", None) for n in all_names}, why
    # Removing it again is the same conservative fallback.
    program.write_text(source)
    _, why = selected(compiler, root, program, all_names, 0)
    assert why == {n: ("fallback-interface-changed", None) for n in all_names}, why
    selected(compiler, root, program, [], 4)


def failed_and_corrupt(compiler, root):
    program = root / "fail.swt"
    source = """fn other() -> Int { 42 }
test "unrelated" { assert other() == 42 }
test "steady" { assert true }
"""
    cdir = ("--cache-dir", "failcache")
    program.write_text(source)
    selected(compiler, root, program, ["unrelated", "steady"], 0, *cdir)
    selected(compiler, root, program, [], 2, *cdir)
    # A failed verdict is never reused: the baseline does not advance, so the
    # same failing test is selected again with the same reason.
    program.write_text(source.replace("other() == 42", "other() == 0"))
    for _ in range(2):
        _, why = selected(compiler, root, program, ["unrelated"], 1, *cdir, fails=True)
        assert why == {"unrelated": ("test-changed", None)}, why
    # Restoring the baseline source selects nothing.
    program.write_text(source)
    selected(compiler, root, program, [], 2, *cdir)
    # Corrupt baseline data falls back to selecting everything.
    cache, = (root / "failcache" / "affected").iterdir()
    data = cache.read_bytes()
    cache.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
    _, why = selected(compiler, root, program, ["unrelated", "steady"], 0, *cdir)
    assert why == {"unrelated": ("fallback-corrupt-baseline", None),
                   "steady": ("fallback-corrupt-baseline", None)}, why
    selected(compiler, root, program, [], 2, *cdir)


def not_clean_baseline(compiler, root):
    program = root / "warn.swt"
    source = """fn other() -> Int { 42 }
test "unrelated" { assert other() == 42 }
test "steady" { assert true }
"""
    program.write_text(source)
    selected(compiler, root, program, ["unrelated", "steady"], 0)
    selected(compiler, root, program, [], 2)
    # A warning-producing run saves a non-clean baseline. Its own selection
    # is still precise (the body edit names `other` via `unrelated`).
    warned = source.replace("{ 42 }", "{\n  let unused = 3\n  42\n}")
    program.write_text(warned)
    p = run(compiler, root, "test", program, "--affected", "--json")
    assert "L2211" in p.stderr, p.stderr
    assert reasons(p) == {"unrelated": ("transitive-changed", "other")}, p.stderr
    # Re-running the warned source rechecks bodies (the warning is re-emitted)
    # but fingerprint-equal tests are still skipped, with no reason lines.
    _, why = selected(compiler, root, program, [], 2)
    assert why == {}, why
    # A changed test under a not-clean baseline reports the fallback instead
    # of a precise cause: the previous verdict cannot be trusted.
    program.write_text(warned.replace("assert true", "assert 1 == 1"))
    _, why = selected(compiler, root, program, ["steady"], 1)
    assert why == {"steady": ("fallback-previous-not-clean", None)}, why
    # Removing the warning also falls back (previous run was not clean), then
    # the refreshed clean baseline selects nothing.
    program.write_text(source)
    _, why = selected(compiler, root, program, ["unrelated", "steady"], 0)
    assert why == {"unrelated": ("fallback-previous-not-clean", None),
                   "steady": ("fallback-previous-not-clean", None)}, why
    selected(compiler, root, program, [], 2)


def imports_constraints_and_generics(compiler, root):
    # Import changes are shared/interface state: renaming an import (and its
    # use) must select everything, like a clean run.
    program = root / "imports.swt"
    source = """use std.strings (split as parts)
fn helper() -> Bool {
  var sp = parts("a,b", ",")
  let first = sp.next()
  first.is_some()
}
test "uses" { assert helper() }
test "other" { assert true }
"""
    program.write_text(source)
    selected(compiler, root, program, ["uses", "other"], 0)
    selected(compiler, root, program, [], 2)
    program.write_text(source.replace("split as parts", "split as parts2").replace("= parts(", "= parts2("))
    _, why = selected(compiler, root, program, ["uses", "other"], 0)
    assert why == {"uses": ("fallback-interface-changed", None),
                   "other": ("fallback-interface-changed", None)}, why

    # Changing a contract clause or a generic body is likewise shared state
    # (such items are not isolated), never a silent body-only edit.
    program = root / "contracts.swt"
    source = """fn safe(x: Int) -> Int {
  requires x >= 0
  x + 1
}
fn ident[T](x: T) -> T { x }
test "safe" { assert safe(1) == 2 }
test "generic" { assert ident(3) == 3 }
"""
    program.write_text(source)
    selected(compiler, root, program, ["safe", "generic"], 0)
    selected(compiler, root, program, [], 2)
    program.write_text(source.replace("x >= 0", "x >= -1"))
    _, why = selected(compiler, root, program, ["safe", "generic"], 0)
    assert why == {"safe": ("fallback-interface-changed", None),
                   "generic": ("fallback-interface-changed", None)}, why
    source = source.replace("x >= 0", "x >= -1")
    program.write_text(source.replace("{ x }", "{\n  let y = x\n  y\n}"))
    _, why = selected(compiler, root, program, ["safe", "generic"], 0)
    assert why == {"safe": ("fallback-interface-changed", None),
                   "generic": ("fallback-interface-changed", None)}, why


def hostile_names(compiler, root):
    # Quotes, backslashes and control characters in a test name must not
    # break out of the quoted field or split the reason line.
    program = root / "hostile.swt"
    hostile = 'bad "quoted" \\ slash\nnewline\ttab'
    source = 'fn base() -> Int { 1 }\n' \
        'test "bad \\"quoted\\" \\\\ slash\\nnewline\\ttab" { assert base() > 0 }\n' \
        'test "plain" { assert true }\n'
    program.write_text(source)
    _, why = selected(compiler, root, program, [hostile, "plain"], 0)
    assert why == {hostile: ("fallback-no-baseline", None),
                   "plain": ("fallback-no-baseline", None)}, why
    p = run(compiler, root, "test", program, "--affected", "--json")
    assert 'sweat: affected selected none reason=raw-unchanged' in p.stderr, p.stderr
    # Transitive selection of the hostile-named test: one physical line,
    # JSON-decodable name, no raw tab/newline carried from the name.
    program.write_text(source.replace("{ 1 }", "{ 2 }"))
    p = run(compiler, root, "test", program, "--affected", "--json")
    lines = [ln for ln in p.stderr.splitlines() if "affected selected" in ln]
    assert len(lines) == 1 and "\t" not in lines[0], p.stderr
    assert reasons(p) == {hostile: ("transitive-changed", "base")}, p.stderr


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=Path("build/sweat-stage2"))
    args = parser.parse_args()
    exe = args.compiler.resolve()
    with tempfile.TemporaryDirectory() as temp:
        single(exe, Path(temp))
        failed_and_corrupt(exe, Path(temp))
        not_clean_baseline(exe, Path(temp))
        imports_constraints_and_generics(exe, Path(temp))
        hostile_names(exe, Path(temp))
    print("Affected-test reasons passed (SWT-046)")
