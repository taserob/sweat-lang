"""Scoped pool calls: transfer checks, concurrent execution and native ABIs."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "tests" / "concurrency" / "scoped_all.swt").read_text()


def run(root, *cmd, error=None):
    env = {**os.environ, "SWEAT_CACHE_TRACE": "1"}
    if "--race" in cmd:
        # The worker park loop and the final completion handshake can
        # generate many atomic reads when a thread is preempted.
        env["SWEAT_RACE_MAX_MB"] = "96"
    result = subprocess.run(cmd, cwd=root, text=True, capture_output=True, timeout=60,
                            env=env)
    if error:
        assert result.returncode == 1 and error in result.stderr, (cmd, result)
    else:
        assert result.returncode == 0, (cmd, result)
    return result


BASE = """module scoped
use std.thread (TaskPool)
fn read(ref x: Int) -> Int { x }
fn copy(x: Int) -> Int { x }
fn value() -> Int { 42 }
"""


def reject(compiler, root):
    path = root / "bad.swt"

    def case(arms, helpers="", setup="", *, params="ref pool: TaskPool", effects="io", error="E1203", flags=()):
        source = BASE + helpers + f"\nfn bad({params}) {effects} {{\n"
        if setup:
            source += "  " + setup + "\n"
        path.write_text(source + "  let _ = all(pool) { " + arms + " }\n}\n")
        run(root, compiler, "check", path, "--human", "--no-cache", *flags, error=error)

    for arms in ("", "value()", ", ".join(["value()"] * 33), "value(), 1", "value(), copy(value())",
                 "value(), read(ref 7)", "value(), read(value())", "value(), value() + 1"):
        case(arms)
    case("value(), value()", params="pool: Int")
    case("value(), value()", params="inout pool: TaskPool")
    case("value(), value()", effects="", error="E0801")
    case("value(), value()", flags=("--stage0",), error="E1601")
    for target in ("wasm32", "windows-x64", "macos-aarch64"):
        case("value(), value()", flags=("--target", target))
    case("value(), modify(inout x)", "fn modify(inout x: Int) { x += 1 }", "var x = 0")
    case("read((inout x)), value()", setup="var x = 0")
    case("(inout x).get(), value()", "struct X { n: Int }\nimpl X { fn get(ref self) -> Int { self.n } }",
         "var x = X(n: 0)")
    case("read(ref x), value()", params="ref pool: TaskPool, inout x: Int")
    case("read(ref x), value()", "var x: Int = 0")
    case("read(r), value()", "var x: Int = 0", "let r = ref x")
    case("read(ref r), value()", "struct Item { n: Int }",
         "let b = Box.new(Item(n: 1)); let r = ref b.n")
    case("read(ref r), value()", setup="let r = ref x", params="ref pool: TaskPool, inout x: Int")
    case("value(), f()", setup="let f = fn() -> Int { 7 }")
    case("value(), f()", "fn f() unsafe -> Int { 1 }", effects="unsafe io")
    case("value(), f()", "fn f() async -> Int { 1 }", effects="async io")
    case("value(), f(ref pool)", "fn f(ref p: TaskPool) -> USize { p.workers }")
    case("value(), f(y: 3, x: 1)", "fn f(x: Int, y: Int) -> Int { x - y }")
    case("value(), f(ref x)", "struct Hidden { p: RawPtr }\nfn f(ref h: List[Hidden]) {}",
         params="ref pool: TaskPool, ref x: List[Hidden]")
    case("value(), f(ref x)", "struct AtomicInt { p: RawPtr }\nfn f(ref h: AtomicInt) {}",
         params="ref pool: TaskPool, ref x: AtomicInt")
    case("value(), f(ref x)", "fn f(ref b: Box[Int]) {}", params="ref pool: TaskPool, ref x: Box[Int]")
    case("value(), f(ref x)", "resource struct File { fd: Int }\nfn f(ref h: File) {}",
         params="ref pool: TaskPool, ref x: File")
    case("value(), f()", "resource struct File { fd: Int }\nfn f() -> File { File(fd: 1) }")
    case("value(), f()", "fn f() -> Box[Int] { Box.new(2) }")
    case("value(), f()", "fn f() -> fn() -> Int { fn() -> Int { 1 } }")
    case("value(), f()", "var total: Int = 0\nfn g() -> Int { total }\nfn f() -> Int { g() }")
    case("value(), f()", "var total: Int = 0\nfn f() { let g = fn() { total += 1 }; g() }")
    case("value(), f()", """var total: Int = 0
resource struct Guard { n: Int }
impl Drop for Guard { fn drop(inout self) { total += self.n } }
fn f() { let _ = Guard(n: 1) }""")
    guard = """struct Guard[T] { x: T }
impl[T] Drop for Guard[T] { fn drop(inout self) {} }
"""
    case("value(), f()", guard + "fn f() -> Guard[Int] { Guard[Int](x: 1) }")
    case("value(), f(ref g)", guard + "fn f(ref g: Guard[Int]) {}", "let g = Guard[Int](x: 1)")
    # The worker can reach a mutable global without an explicit call in its
    # source, through an operator, iterator, derived helper or runtime hook.
    global_var = "var total: Int = 0\n"
    case("value(), f()", global_var + """struct X { n: Int }
impl Add for X { fn add(ref self, other: X) -> X { total += 1; other } }
fn f() { let x = X(n: 1); let _ = x + x }""")
    for expr in ("[x]", "(x, 7)", "items", "Option.some([x])", "Box.new([x])",
                 "(1, Option.some(Box.new(x)))"):
        case("value(), f()", global_var + """struct X { n: Int }
impl X { fn hash(ref self) -> U64 { total += self.n; std.rt.to_u64(total) } }
fn f() -> U64 {
  let x = X(n: 1)
  let items: List[X] = [x, x]
  std.rt.hash_val(""" + expr + """)
}""")
    case("value(), f()", global_var + """trait Iterator {
  type Item
  fn next(inout self) -> Option[Self.Item]
}
struct X { n: Int }
impl Iterator for X {
  type Item = Int
  fn next(inout self) -> Option[Int] { total += 1; Option.none }
}
fn f() { for _ in X(n: 1) {} }""")
    fields = global_var + """struct X { n: Int }
impl X { pub fn zeroize(inout self) { total += self.n } }
"""
    case("value(), f()", fields + """@derive(ZeroizeOnDrop)
struct Y { item: Option[X] }
fn f() { let _ = Y(item: Option.some(X(n: 1))) }""")
    case("value(), f()", fields + """@derive(Zeroize)
enum Y {
  a(X)
  b
}
fn f() { var y = Y.a(X(n: 1)); (inout y).zeroize() }""")
    case("value(), f()", global_var + """@global_allocator
fn alloc(x: USize, y: USize) unsafe -> RawPtr { total += 1; std.rt.ptr_from_int(0usize) }
fn f() -> String { String.from_int(42) }""")
    case("value(), f()", global_var + """@global_dealloc
fn free(ptr: RawPtr, size: USize, align: USize) unsafe -> Unit { total += 1 }
fn f() { let _ = String.from_int(42) }""")
    case("f(x), f(x)", "fn f(a: [Int; 4200]) -> Int { a[0] }", "let x: [Int; 4200] = [1; 4200]")
    path.write_text("module bad\nuse std.thread (ws_scoped_all)\n")
    run(root, compiler, "check", path, "--no-cache", "--human", error="E0401")
    path.write_text("""module bad
struct TaskPool { n: Int }
fn read() -> Int { 0 }
fn bad(ref pool: TaskPool) io { let _ = all(pool) { read(), read() } }
""")
    run(root, compiler, "check", path, "--no-cache", "--human", error="E1203")


def forwarded(compiler, root):
    """Trace a loan through helper calls, including cycles and method receivers."""
    path = root / "forward.swt"
    helpers = BASE + """struct Item { n: Int }
var global: Item = Item(n: 1)
var cells: [Int; 2] = [1, 2]
fn index() -> USize { 1usize }
fn borrowed[T](ref v: T) -> Int { 7 }
fn pair[T](ref pool: TaskPool, ref v: T) io -> (Int, Int) {
  all(pool) { borrowed(ref v), borrowed(v) }
}
fn forward[T](ref pool: TaskPool, ref arg: T) io -> (Int, Int) { pair(pool, arg) }
fn leaf(ref pool: TaskPool, ref x: Int) io -> (Int, Int) {
  all(pool) { read(ref x), read(x) }
}
fn relay(ref pool: TaskPool, ref x: Int, n: Int) io -> (Int, Int) {
  if n == 0 { return leaf(pool, x) }
  relay(pool, x, n - 1)
}
fn standalone(ref x: Int) io {
  let pool = TaskPool.new(1usize)
  let _ = leaf(pool, x)
  pool.shutdown()
}
impl Item {
  fn pair(ref self, ref pool: TaskPool) io -> (Int, Int) {
    relay(pool, self.n, 1)
  }
  fn run(ref self) io { standalone(self.n) }
}
fn caller(ref pool: TaskPool, inout x: Int) io {
  let item = Item(n: 42)
  let b = Box.new(item)
  let r = ref global.n
  let local: [Int; 2] = [7, 9]
  let _ = item.pair(pool)
"""
    for expr in ("leaf(pool, global.n)", "relay(pool, ref global.n, 2)", "relay(pool, r, 2)",
                 "standalone(ref b.n)", "relay(pool, x, 0)", "global.pair(pool)", "b.run()", "b.run",
                 "(inout global).pair(pool)", "leaf(pool, (inout x))", "leaf(pool, (inout global.n))",
                 "forward(pool, global)", "pair(pool, ref global.n)", "leaf(pool, cells[index()])",
                 "relay(pool, ref cells[index()], global.n)", "unsafe { std.rt.fn_addr(standalone) }"):
        path.write_text(helpers + f"  let _ = {expr}\n}}\n")
        run(root, compiler, "check", path, "--no-cache", "--human", error="E1203")
    path.write_text(helpers + """  let _ = relay(pool, item.n, 2)
  let _ = relay(pool, local[index()], global.n)
  let _ = forward(pool, item)
  let _ = leaf(pool, global.n + 1)
  var owned = item
  let _ = (inout owned).pair(pool)
  let _ = leaf(pool, (inout owned.n))
}
""")
    run(root, compiler, "check", path, "--no-cache", "--human")
    # A handler captures by address. Its binding must not be mistaken
    # for a local snapshot when following a forwarded shared parameter.
    path.write_text(helpers.split("fn caller(")[0] + """effect Read { fn get() -> Int }
fn handle_read(ref pool: TaskPool, ref v: Int) io -> Int {
  handle { perform Read.get() } with Read {
    fn get(resume) { let (a, _) = leaf(pool, v); resume(a) }
  }
}
fn top(ref pool: TaskPool) io { let _ = handle_read(pool, global.n) }
""")
    run(root, compiler, "check", path, "--no-cache", "--human", error="E1203")
    dispatch = helpers.split("fn caller(")[0] + """trait Go { fn go(ref self) io }
impl Go for Item { fn go(ref self) io { standalone(self.n) } }
fn run(target: dyn Go) io { target.go() }
impl Eq for Item {
  fn eq(ref self, ref other: Item) io -> Bool { standalone(self.n); self.n == other.n }
}
impl Item { fn hash(ref self) io -> U64 { standalone(self.n); std.rt.to_u64(self.n) } }
fn main() io {
  let item = Item(n: 42)
"""
    # Method calls synthesized while comparing or hashing containers do
    # not pass the source expression itself as the method's receiver.
    for expr in ("run(global)", "global == item", "[global] == [item]",
                 "(global, 1) == (item, 1)", "Box.new(global) == Box.new(item)",
                 "std.rt.hash_val(Box.new(global))", "std.rt.hash_val([global])"):
        path.write_text(dispatch + f"  let _ = {expr}\n}}\n")
        run(root, compiler, "check", path, "--no-cache", "--human", error="E1203")


def incremental(compiler, root):
    """A new global read can be hidden behind unchanged signatures."""
    check = [compiler, "check", ".", "--incremental", "--cache-dir", "check", "--human"]
    body = "var state: Int = 1\nfn get() -> Int { 7 }\npub fn worker() -> Int { get() }\n"
    caller = "fn pair(ref pool: TaskPool) io { let _ = all(pool) { worker(), worker() } }\n"
    single = root / "single.swt"
    single.write_text(BASE + body + caller)
    check[2] = single
    run(root, *check)
    assert "cache hit check" in run(root, *check).stderr
    single.write_text(single.read_text().replace("{ 7 }", "{ state }"))
    run(root, *check, error="E1203")
    tests = """test "join" {
  state += 1
  let pool = TaskPool.new(1usize)
  pair(pool)
  pool.shutdown()
}
test "other" { assert value() == 42 }
"""
    single.write_text(BASE + body + caller + tests)
    affected = [compiler, "test", single, "--affected", "--json", "--cache-dir", "tests"]
    assert json.loads(run(root, *affected).stdout)["passed"] == 2
    assert json.loads(run(root, *affected).stdout)["unchanged"] == 2
    single.write_text(single.read_text().replace("{ 7 }", "{ 8 }"))
    edited = run(root, *affected)
    assert 'selected "join" reason=fallback-scoped' in edited.stderr, edited
    assert json.loads(edited.stdout)["unchanged"] == 1, edited
    single.write_text(single.read_text().replace("{ 8 }", "{ state }"))
    run(root, *affected, error="E1203")
    ws = root / "ws"
    (ws / "data" / "src").mkdir(parents=True)
    (ws / "app" / "src").mkdir(parents=True)
    (ws / "sweat.json").write_text(json.dumps({"workspace": {"members": ["data", "app"]}}))
    (ws / "data" / "sweat.json").write_text('{"name": "data"}')
    (ws / "app" / "sweat.json").write_text('{"name": "app", "dependencies": {"data": {"path": "../data"}}}')
    lib = ws / "data" / "src" / "lib.swt"
    lib.write_text("module data\n" + body)
    (ws / "app" / "src" / "lib.swt").write_text(
        "module app\nuse std.thread (TaskPool)\nuse data (worker)\n" + caller)
    check[2] = ws
    check.append("--workspace")
    run(root, *check)
    assert run(root, *check).stderr.count("cache hit check") == 2
    lib.write_text(lib.read_text().replace("{ 7 }", "{ state }"))
    run(root, *check, error="E1203")
    lib.write_text("""module data
use std.thread (TaskPool)
pub var shared: Int = 17
fn read(ref n: Int) -> Int { n }
pub fn pair(ref pool: TaskPool, ref n: Int) io { let _ = all(pool) { read(n), read(n) } }
""")
    app = ws / "app" / "src" / "lib.swt"
    app.write_text("""module app
use std.thread (TaskPool)
use data (pair, shared)
fn test_pair(ref pool: TaskPool) io { let local = shared; pair(pool, local) }
""")
    run(root, *check)
    prefix = app.read_text().split("pair(pool,")[0]
    for expr in ("pair(pool, shared)", "data.pair(pool, ref shared)"):
        app.write_text(prefix + expr + " }\n")
        run(root, *check, error="E1203")


def format_and_cache(compiler, root):
    path = root / "format.swt"
    path.write_text(BASE + """fn main() io {
  let pool = TaskPool.new(2usize)
  let number = 42
  let (first, second) = all(pool) { read(ref number), copy(number) }
  assert first == 42 && second == 42
  pool.shutdown()
}
""")
    original = path.read_text()
    for width in (400, 100, 64, 48, 40):
        path.write_text(original)
        fmt = [compiler, "fmt", path, "--width", str(width)]
        run(root, *fmt)
        if width == 40:
            assert "all(pool) {\n    read(ref number),\n    copy(number)\n  }" in path.read_text()
        run(root, *fmt, "--check")
        run(root, compiler, "check", path, "--no-cache", "--human")
    flags = [compiler, "build", path, "--human", "--release", "--strip", "--forbid-unsafe"]
    cached = [*flags, "--incremental", "--cache-dir", "cache", "-o", root / "warm"]
    run(root, *cached)
    path.write_text(path.read_text().replace("{ x }", "{ x + 1 }", 1).replace("first == 42", "first == 43"))
    assert re.search(r"fn-cache: hits=[1-9]", run(root, *cached).stderr)
    run(root, *flags, "--no-cache", "-o", root / "clean")
    assert (root / "warm").read_bytes() == (root / "clean").read_bytes()
    run(root, root / "warm")
    # Cover the largest legal join and exact result ordering.
    calls = ",\n    ".join(f"copy({i})" for i in range(32))
    checks = "\n".join(f"  assert values.{i} == {i}" for i in range(32))
    path.write_text(BASE + "fn main() io {\n  let pool = TaskPool.new(3usize)\n"
                    f"  let values = all(pool) {{\n    {calls},\n  }}\n{checks}\n  pool.shutdown()\n}}\n")
    run(root, *flags, "--no-cache", "-o", root / "full")
    run(root, root / "full")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build" / "sweat-stage2")
    parser.add_argument("--repeat", type=int, default=5)
    parser.add_argument("--aarch64", action="store_true")
    parser.add_argument("--instrumented", action="store_true")
    args = parser.parse_args()
    compiler = args.compiler.resolve()
    with tempfile.TemporaryDirectory(prefix="sweat-scoped-") as td:
        root = Path(td)
        reject(compiler, root)
        forwarded(compiler, root)
        incremental(compiler, root)
        format_and_cache(compiler, root)
        source = root / "scoped.swt"
        section = (ROOT / "SPEC.md").read_text().split("## 16.1.1", 1)[1]
        source.write_text(section.split("```sweat\n", 1)[1].split("```", 1)[0])
        exe = root / "join"
        run(root, compiler, "build", source, "--no-cache", "--human", "--forbid-unsafe", "-o", exe)
        run(root, exe)
        source.write_text(SOURCE)
        targets = [([], [])]
        if args.aarch64:
            qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
            if not qemu:
                parser.error("--aarch64 requires qemu-aarch64")
            targets.append((["--target", "aarch64-linux"], [qemu]))
        for target, prefix in targets:
            for mode in ("--no-opt", "--release"):
                run(root, compiler, "build", source, "--no-cache", "--human", "--forbid-unsafe",
                    "--verify-codegen", "--features", "leak-check", *target, mode, "-o", exe)
                for _ in range(max(1, args.repeat) if not prefix and mode == "--release" else 1):
                    observed = run(root, *prefix, exe)
                    assert not observed.stdout and not observed.stderr, observed
        if args.instrumented:
            # Each race trace has its own event budget. Keep saturation at
            # real queue capacity, reducing only repeated equivalent calls.
            helpers = SOURCE.split("fn main() io {")[0]
            for case in ("overlap", "allocation_free", "ownership", "abi", "local_fallback", "fairness", "competing_callers"):
                for mode in ("--race", "--sanitize"):
                    suite = helpers + f'test "{case}" {{ {case}(); assert heap_live_count() == 0 }}\n'
                    if mode == "--race":
                        suite = suite.replace("0..100 {", "0..4 {").replace("== 200 &&", "== 8 &&")
                        suite = suite.replace("== 402", "== 18").replace("0..80 {", "0..4 {")
                        suite = suite.replace("0..200 {", "0..8 {").replace("== 1600 &&", "== 64 &&")
                    source.write_text(suite)
                    result = run(root, compiler, "test", source, mode, "--human")
                    assert f"[PASS] {case}" in result.stdout + result.stderr, result
    print("Scoped pool calls passed transfer, incremental, ABI, overlap, cleanup and shutdown tests")


if __name__ == "__main__":
    main()
