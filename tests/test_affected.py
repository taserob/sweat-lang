"""Regression tests for opt-in, source-dependent test selection."""
import argparse
import json
import os
from pathlib import Path
from statistics import median
import subprocess
import tempfile
from time import perf_counter


def run(compiler, cwd, *args, success=True):
    proc = subprocess.run([compiler, *args], cwd=cwd, capture_output=True, text=True, timeout=30,
                          env={**os.environ, 'SWEAT_CACHE_TRACE': '1'})
    assert (proc.returncode == 0) == success, (args, proc.returncode, proc.stderr, proc.stdout)
    return proc


def selected(compiler, cwd, target, expected, unchanged, *extra, fails=False):
    p = run(compiler, cwd, "test", target, "--affected", "--json", *extra, success=not fails)
    summary = json.loads(p.stdout)
    assert summary["ok"] != fails and summary["unchanged"] == unchanged, summary
    assert sorted(t["name"] for t in summary["tests"]) == sorted(expected), summary
    return summary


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
    selected(compiler, root, program, names, 0)
    selected(compiler, root, program, [], 3)
    flags = ("--features", "extra", "--forbid-unsafe", "--deny-unused-must-use")
    selected(compiler, root, program, names, 0, *flags)
    selected(compiler, root, program, [], 3, *flags)
    human = run(compiler, root, "test", program, "--affected")
    assert "0 selected, 3 unchanged" in human.stdout, human
    assert "cache hit affected" in human.stderr, human
    program.write_text("// trivia\n" + source.replace("base() + 2", "base()  +  2"))
    selected(compiler, root, program, [], 3)
    source = source.replace("{ 1 }", "{ 2 }")
    program.write_text(source)
    selected(compiler, root, program, ["direct", "transitive"], 1)
    source = source.replace("base() + 2", "base() + 3")
    program.write_text(source)
    selected(compiler, root, program, ["transitive"], 2)
    # Normal and filtered runs must never consume another invocation's baseline.
    selected(compiler, root, program, ["direct"], 0, "--filter", "direct")
    selected(compiler, root, program, [], 1, "--filter", "direct")
    selected(compiler, root, program, [], 3)
    full = json.loads(run(compiler, root, "test", program, "--json").stdout)
    assert full["passed"] == 3 and "unchanged" not in full, full
    program.write_text(source.replace("other() == 42", "other() == 0"))
    for _ in range(2):
        selected(compiler, root, program, ["unrelated"], 2, fails=True)
    program.write_text(source.replace("42 }", "unknown_name }", 1))
    run(compiler, root, "test", program, "--affected", success=False)
    program.write_text(source)
    selected(compiler, root, program, [], 3)
    source += 'test "added" { assert true }\n'
    program.write_text(source)
    selected(compiler, root, program, ["added"], 3)
    source = 'const VALUE: Int = 1\n' + source
    program.write_text(source)
    selected(compiler, root, program, names + ["added"], 0)
    args = ("--cache-dir", "custom")
    selected(compiler, root, program, names + ["added"], 0, *args)
    cache, = (root / "custom" / "affected").iterdir()
    data = cache.read_bytes()
    cache.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
    selected(compiler, root, program, names + ["added"], 0, *args)
    selected(compiler, root, program, [], 4, *args)
    for cmd in [("check",), ("test", "--coverage"), ("test", "--no-cache")]:
        run(compiler, root, *cmd, program, "--affected", success=False)


def callbacks(compiler, root):
    f = root / "callbacks.swt"
    source = """fn helper() -> Int { 2 }
fn other() -> Int { 3 }
fn apply(f: fn() -> Int) -> Int { f() }
fn identity[T](x:T) -> T { x }
test "callback" { assert apply(helper) > 0 }
test "closure" { assert apply(fn() -> Int { helper() + 1 }) > 0 }
test "generic" { assert identity(other()) > 0 }
test "branch" { if false { assert helper() > 0 } }
test "unrelated" { assert 1 == 1 }
"""
    names = ["callback", "closure", "generic", "branch", "unrelated"]
    f.write_text(source)
    selected(compiler, root, f, names, 0)
    selected(compiler, root, f, [], 5)
    source = source.replace("{ 2 }", "{ 4 }")
    f.write_text(source)
    selected(compiler, root, f, ["callback", "closure", "branch"], 2)
    source = source.replace("{ 3 }", "{ 5 }")
    f.write_text(source)
    selected(compiler, root, f, ["generic"], 4)
    f.write_text(source.replace("{ x }", "{ let result_value = x\n result_value }"))
    selected(compiler, root, f, names, 0)


def check(compiler, root, target, *args, hits=0, success=True):
    p = run(compiler, root, "check", target, "--incremental", "--cache-dir", "inc",
            *args, success=success)
    assert p.stderr.count("cache hit check") == hits, p
    return p


def template_imports(compiler, root):
    # A library can expose a generic without instantiating it locally.
    root = root / "templates"
    root.mkdir()
    f = root / "generic_use.swt"
    source = """@warn(unused_imports)
module generic_use
use std.io (println as show)
/// Render a value.
pub fn render[T](item: T) io { show("ok") }
"""
    client = "/// Instantiate the template.\npub fn client() io { render.[Int](1) }\n"
    for program in (source, source + client):
        f.write_text(program)
        run(compiler, root, "lint", f, "--deny-warnings")
        f.write_text(program.replace("as show)", "as show, eprintln)"))
        unused = run(compiler, root, "lint", f, "--deny-warnings", "--json", success=False)
        records = [json.loads(line) for line in unused.stderr.splitlines() if line.startswith("{")]
        assert [r["code"] for r in records] == ["L2213"], unused
        assert records[0]["primary"]["start"]["col"] == 30, unused

    # Names can be used in a signature or captured by a nested closure.
    f.write_text(source.replace("/// Render", "use std.vecmath (Vec3 as Point)\n/// Render")
                 .replace("item: T", "item: T, point: Point")
                 .replace('show("ok")', 'let nested = fn() io { show("ok") }; nested()'))
    run(compiler, root, "lint", f, "--deny-warnings")

    # Builtin constructors bypass module lookup even if an import has that spelling.
    f.write_text("""module builtin_names
use std.io (println as List, eprintln as Option)
fn values[T](v: T) {
  let xs: Option[List[T]] = Option.none
  let _ = xs
}
""")
    unused = run(compiler, root, "lint", f, "--deny-warnings", "--json", success=False)
    assert unused.stderr.count("L2213") == 2, unused

    # A local with the same spelling must still leave the import unused.
    f.write_text(source)
    assert "L2213" not in check(compiler, root, f).stderr
    check(compiler, root, f, hits=1)
    f.write_text(source.replace('show("ok")', 'let show = item; let _ = show; std.io.println("ok")'))
    assert check(compiler, root, f).stderr.count("L2213") == 1
    f.write_text(source.replace('"ok"', '"again"'))
    assert "L2213" not in check(compiler, root, f).stderr


def many_imports(compiler, root):
    # Shared uses must be recorded once per body, even after a previous
    # body used the same entry. User module and import ordinals are local
    # to this interface; empty modules and unrelated imports are common.
    root = root / "import_check"
    pkg = root / "many"
    src = pkg / "src"
    src.mkdir(parents=True)
    (pkg / "sweat.json").write_text(json.dumps({"name": "many"}))
    count = 600
    (src / "values.swt").write_text("module many.values\n" + "".join(
        f"pub fn get{i}() -> Int {{ {i} }}\n" for i in range(count)))
    (src / "other.swt").write_text("""@warn(unused_imports)
module many.other
use many.values (get0 as first, get599 as last)
pub fn other() -> Int { first() + last() }
""")
    path = src / "lib.swt"
    base = ("@warn(unused_imports)\nmodule many\nuse many.values (" +
            ", ".join(f"get{i}" for i in range(count)) + ")\n" +
            "".join(f"fn f{i}() -> Int {{ get{i}() + get{i}() }}\n" for i in range(count)) +
            "fn extra() -> Int { get0() + get599() }\n")
    path.write_text(base)
    assert "L2213" not in check(compiler, root, pkg).stderr
    check(compiler, root, pkg, hits=1)
    changed = base.replace("get0() + get0()", "10").replace("get599() + get599()", "20")
    path.write_text(changed)
    result = check(compiler, root, pkg)
    assert "cache hit iface (2/" in result.stderr and "L2213" not in result.stderr, result
    path.write_text(changed.replace("get0() + get599()", "30"))
    result = check(compiler, root, pkg, "--json")
    assert "cache hit iface (1/" in result.stderr, result
    unused = [json.loads(line)["primary"] for line in result.stderr.splitlines()
              if line.startswith("{") and json.loads(line)["code"] == "L2213"]
    assert len(unused) == 2 and all(Path(u["file"]).name == "lib.swt" for u in unused), unused
    assert {base[u["start"]["byte"]:u["end"]["byte"]] for u in unused} == {"get0", "get599"}, unused


def checks(compiler, root):
    f = root / "checked.swt"
    f.write_text("fn f() -> Int { 1 }")
    check(compiler, root, f)
    check(compiler, root, f, "--json", hits=1)
    cache, = (root / "inc" / "checks").iterdir()
    cache.write_bytes(b"invalid")
    check(compiler, root, f)
    check(compiler, root, f, "--no-cache")
    check(compiler, root, f, "--features", "extra")
    check(compiler, root, f, "--features", "extra", hits=1)
    f.write_text("fn f() -> Int { 2 }")
    check(compiler, root, f)
    check(compiler, root, f, hits=1)
    f.write_text('fn f() -> Int { "wrong type" }')
    for _ in range(2):
        check(compiler, root, f, success=False)
    f.write_text("fn f() -> Int {\n  let unused = 3\n  4\n}")
    for _ in range(2):
        p = check(compiler, root, f)
        assert "L2211" in p.stderr, p
    f.write_text(f.read_text() + '\ntest "warning" { assert f() == 4 }')
    for i in range(2):
        proc = run(compiler, root, "test", f, "--affected", "--json")
        assert "L2211" in proc.stderr and "cache hit affected" not in proc.stderr, proc
        assert json.loads(proc.stdout)["unchanged"] == i, proc
    f.write_text("fn f() -> Int { unsafe { 1 } }")
    check(compiler, root, f)
    check(compiler, root, f, "--forbid-unsafe", success=False)


def workspace(compiler, root):
    ws = root / "workspace"
    for pkg in ["lib_a", "consumer"]:
        (ws / pkg / "src").mkdir(parents=True)
        spec = {"name": pkg}
        if pkg == "consumer":
            spec["dependencies"] = {"lib_a": {"path": "../lib_a"}}
        (ws / pkg / "sweat.json").write_text(json.dumps(spec))
    (ws / "sweat.json").write_text(json.dumps({"workspace": {"members": ["lib_a", "consumer"]}}))
    lib = ws / "lib_a" / "src" / "lib.swt"
    lib.write_text('module lib_a\npub fn get() -> Int { 1 }\ntest "leaf" { assert get() > 0 }\n')
    (ws / "consumer" / "src" / "lib.swt").write_text(
        'module consumer\nuse lib_a (get)\ntest "dependent" { assert get() > 0 }\n'
        'test "local" { assert true }\n')
    selected(compiler, root, ws, ["leaf", "dependent", "local"], 0, "--workspace")
    # GAP-42: `test --no-deps` is a documented no-op. The consumer
    # package's own tests run identically with and without the flag,
    # and the dependency's `leaf` test never runs either way.
    plain = json.loads(run(compiler, root, "test", ws / "consumer", "--json").stdout)
    nodeps = json.loads(run(compiler, root, "test", ws / "consumer", "--json", "--no-deps").stdout)
    assert sorted(x["name"] for x in plain["tests"]) == ["dependent", "local"], plain
    assert sorted(x["name"] for x in nodeps["tests"]) == ["dependent", "local"], nodeps
    assert nodeps["passed"] == plain["passed"] and nodeps["failed"] == plain["failed"] == 0, (plain, nodeps)
    selected(compiler, root, ws, [], 3, "--workspace")
    check(compiler, root, ws, "--workspace")
    check(compiler, root, ws, "--workspace", hits=2)
    warm = run(compiler, root, "test", ws, "--affected", "--workspace")
    assert warm.stderr.count("cache hit affected") == 2, warm
    consumer = ws / "consumer" / "src" / "lib.swt"
    consumer.write_text(consumer.read_text() + "// revised\n")
    hit = check(compiler, root, ws, "--workspace", hits=1)
    assert "cache hit check lib_a" in hit.stderr, hit
    lib.write_text(lib.read_text().replace("{ 1 }", "{ 3 }"))
    ws_body = check(compiler, root, ws, "--workspace")
    assert "cache hit iface lib_a (1/" in ws_body.stderr, ws_body
    assert "cache hit iface consumer (0/" in ws_body.stderr, ws_body
    # Next unchanged run hits raw check cache for both crates (dep-iface refreshed raw_hash).
    check(compiler, root, ws, "--workspace", hits=2)
    # Body error in lib_a must still fail workspace check.
    lib.write_text(lib.read_text().replace("{ 3 }", '{ "bad" }'))
    check(compiler, root, ws, "--workspace", success=False)
    # Restoring valid body keeps consumer cached; changing exported signature invalidates consumer!
    lib.write_text(lib.read_text().replace('{ "bad" }', "{ 3 }"))
    check(compiler, root, ws, "--workspace", hits=2)
    lib.write_text('module lib_a\npub fn get() -> String { "hi" }\ntest "leaf" { assert get().len() > 0usize }\n')
    sig_fail = check(compiler, root, ws, "--workspace", success=False)
    assert "E0601" in sig_fail.stderr, sig_fail
    # Restore lib_a to Int body { 3 } for affected test selection check (consumer kept its clean Int baseline).
    lib.write_text('module lib_a\npub fn get() -> Int { 3 }\ntest "leaf" { assert get() > 0 }\n')
    check(compiler, root, ws, "--workspace", hits=1)
    summary = selected(compiler, root, ws, ["leaf", "dependent"], 1, "--workspace")
    assert sorted(t["crate"] for t in summary["tests"]) == ["consumer", "lib_a"]
    selected(compiler, root, ws / "lib_a", ["leaf"], 0)
    selected(compiler, root, ws / "lib_a", [], 1)
    (ws / "lib_a" / "sweat.json").write_text('{"name":"lib_a","version":"0.2.0"}')
    selected(compiler, root, ws / "lib_a", ["leaf"], 0)


def soundness(compiler, root):
    # 1. Fine-grained check --incremental: 1-fn body edit, trivia edit, type error, signature invalidation.
    pkg = root / "sound_pkg"
    (pkg / "src").mkdir(parents=True)
    (pkg / "sweat.json").write_text(json.dumps({"name": "sound_pkg"}))
    (pkg / "src" / "helper.swt").write_text(
        "module sound_pkg.helper\n"
        "/// Helper A\npub fn used_a() -> Int { 10 }\n"
        "/// Helper B\npub fn used_b() -> Int { 20 }\n"
    )
    main_f = pkg / "src" / "lib.swt"
    base_lib = (
        "@warn(unused_imports)\n"
        "@warn(missing_docs)\n"
        "module sound_pkg\n"
        "use sound_pkg.helper (used_a, used_b)\n"
        "/// Doc f1\npub fn f1() -> Int { used_a() + 1 }\n"
        "/// Doc f2\npub fn f2() -> Int { used_b() + 2 }\n"
        "/// Doc f3\npub fn f3() -> Int { 99 }\n"
        'test "t1" { assert f1() > 0 }\n'
        'test "t2" { assert f2() > 0 }\n'
    )
    main_f.write_text(base_lib)
    check(compiler, root, pkg)
    check(compiler, root, pkg, hits=1)
    # Trivia-only edit: 0 bodies checked
    main_f.write_text("// harmless comment\n" + base_lib)
    triv = check(compiler, root, pkg)
    assert "cache hit iface (0/" in triv.stderr, triv
    # Body-only edit to f3: only 1 body checked, L2213 stays clean (replayed for f1 & f2)
    main_f.write_text(base_lib.replace("{ 99 }", "{ 100 }"))
    one = check(compiler, root, pkg)
    assert "cache hit iface (1/" in one.stderr and "L2213" not in one.stderr, one
    # Edit f1 so it stops using used_a: L2213 MUST fire for used_a, NOT for used_b!
    main_f.write_text(base_lib.replace("{ 99 }", "{ 100 }").replace("{ used_a() + 1 }", "{ 42 }"))
    imp_warn = check(compiler, root, pkg, "--human")
    assert "cache hit iface (1/" in imp_warn.stderr, imp_warn
    assert "L2213" in imp_warn.stderr and "used_a" in imp_warn.stderr, imp_warn
    assert imp_warn.stderr.count("L2213") == 1, imp_warn
    # Removing a `///` doc comment must invalidate and emit L2204!
    main_f.write_text(base_lib.replace("/// Doc f3\n", ""))
    doc_warn = check(compiler, root, pkg)
    assert "L2204" in doc_warn.stderr, doc_warn
    # Restore clean baseline, then verify type error in edited body fails.
    main_f.write_text(base_lib)
    check(compiler, root, pkg)
    main_f.write_text(base_lib.replace("{ 99 }", '{ "oops" }'))
    check(compiler, root, pkg, success=False)
    main_f.write_text(base_lib)
    check(compiler, root, pkg, hits=1)

    # 2. On-demand new call-edge discovery in test --affected.
    edge_f = root / "edges.swt"
    edge_src = (
        "fn f1() -> Int { 1 }\n"
        "fn f2() -> Int { 2 }\n"
        'test "t1" { assert f1() > 0 }\n'
        'test "t2" { assert f2() > 0 }\n'
    )
    edge_f.write_text(edge_src)
    selected(compiler, root, edge_f, ["t1", "t2"], 0)
    # Edit f1 to call f2 (new edge f1 -> f2); only t1 is affected now, f2 checked on demand.
    edge_src2 = edge_src.replace("{ 1 }", "{ f2() + 1 }")
    edge_f.write_text(edge_src2)
    selected(compiler, root, edge_f, ["t1"], 1)
    # Now edit ONLY f2 body; because edge (f1 -> f2) was persisted, BOTH t1 and t2 must run!
    edge_f.write_text(edge_src2.replace("{ 2 }", "{ 5 }"))
    selected(compiler, root, edge_f, ["t1", "t2"], 0)
    # Unchanged run hits cache for both tests.
    selected(compiler, root, edge_f, [], 2)

    # 3. @realtime soundness: body edit in callee must still fail E1901 through unchanged @realtime caller.
    rt_f = root / "rt_inc.swt"
    rt_ok = (
        "use std.rt (to_int)\n"
        "fn leaf() -> Int { 1 }\n"
        "@realtime fn tick() -> Int { leaf() + 1 }\n"
        "fn main() { assert tick() == 2 }\n"
    )
    rt_f.write_text(rt_ok)
    check(compiler, root, rt_f)
    rt_f.write_text(rt_ok.replace("{ 1 }", '{ let s = "a" + "b"\n  to_int(s.len()) }'))
    rt_bad = check(compiler, root, rt_f, success=False)
    assert "E1901" in rt_bad.stderr, rt_bad

    # Realtime checks traverse builtins appended after the user item map
    # was allocated. Their node IDs must never index that map.
    tiny = root / "rt_map.swt"
    source = ("@realtime\nfn pass_through(x: Int) -> Int { x }\n"
              "fn main() { let _ = pass_through(42) }\n")
    tiny.write_text(source)
    check(compiler, root, tiny)
    check(compiler, root, tiny, hits=1)
    tiny.write_text(source.replace("42", "43"))
    check(compiler, root, tiny)
    check(compiler, root, tiny, hits=1)
    tests = (source + 'test "direct" { assert pass_through(7) > 0 }\n'
             'test "other" { assert 1 == 1 }\n')
    tiny.write_text(tests)
    selected(compiler, root, tiny, ["direct", "other"], 0)
    selected(compiler, root, tiny, [], 2)
    tiny.write_text(tests.replace("{ x }", "{ x + 1 }"))
    selected(compiler, root, tiny, ["direct"], 1)
    selected(compiler, root, tiny, [], 2)


def benchmark(compiler, root):
    """Include compiler startup, fixture checks and test execution, exclude edits."""
    source = root / "many.swt"
    count = 200
    names = [f"case{i}" for i in range(count)]
    body = "".join(f'fn value{i}() -> Int {{ {i} }}\n'
                   f'test "case{i}" {{ assert value{i}() >= 0 }}\n' for i in range(count))
    source.write_text(body)
    selected(compiler, root, source, names, 0)
    check(compiler, root, source)
    results = {k: [] for k in ["check", "check unchanged", "check one edit", "test", "test unchanged", "test one edit"]}

    def measure(label, *args):
        start = perf_counter()
        proc = run(compiler, root, *args)
        results[label].append(1000 * (perf_counter() - start))
        return proc

    for i in range(6):
        measure("check", "check", source)
        cached = measure("check unchanged", "check", source, "--incremental", "--cache-dir", "inc")
        assert "cache hit check" in cached.stderr, cached
        full = measure("test", "test", source, "--json")
        assert json.loads(full.stdout)["passed"] == count, full
        warm = measure("test unchanged", "test", source, "--affected", "--json")
        assert json.loads(warm.stdout)["unchanged"] == count, warm
        assert "cache hit affected" in warm.stderr, warm
        source.write_text(body.replace("{ 0 }", f"{{ {count + i} }}", 1))
        chk_ed = measure("check one edit", "check", source, "--incremental", "--cache-dir", "inc")
        assert "cache hit iface (1/" in chk_ed.stderr, chk_ed
        edited = measure("test one edit", "test", source, "--affected", "--json")
        result = json.loads(edited.stdout)
        assert result["unchanged"] == count - 1 and result["passed"] == 1, result
        assert result["tests"][0]["name"] == names[0], result

    for label, samples in results.items():
        print(f"{label:18} {median(samples[1:]):8.2f} ms")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=Path("build/sweat-stage2"))
    parser.add_argument("--benchmark", action="store_true", help="time rechecks and affected tests on 200 functions")
    args = parser.parse_args()
    exe = args.compiler.resolve()
    with tempfile.TemporaryDirectory() as temp:
        single(exe, Path(temp))
        callbacks(exe, Path(temp))
        template_imports(exe, Path(temp))
        many_imports(exe, Path(temp))
        checks(exe, Path(temp))
        workspace(exe, Path(temp))
        soundness(exe, Path(temp))
        if args.benchmark:
            benchmark(exe, Path(temp))
    print("Affected tests passed for files, packages and workspaces")
