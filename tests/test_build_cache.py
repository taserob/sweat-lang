"""Build cache correctness across policies, source edits, and concurrent writers."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import platform
from pathlib import Path
import shutil
import subprocess
import tempfile


FEATURE = """@cfg(feature = "fast")
const MODE: Int = 100
@cfg(not(feature = "fast"))
const MODE: Int = 1
fn main() io { print(String.from_int(MODE)) }
"""


def check_compiler_replacement(compiler, root):
    """Invalidate all tiers on an in-place compiler edit with restored mtime."""
    if platform.system() != "Linux":
        return
    exe, cache = root / "compiler-copy", root / "compiler-cache"
    src = root / "identity.swt"
    src.write_text(FEATURE + 'test "identity" { assert MODE == 1 }\n')
    shutil.copyfile(compiler, exe)
    # Put a safe edit location outside the loadable ELF sections and
    # outside both 64 KiB samples. Neither the file size nor inode changes.
    with exe.open("ab") as f:
        f.write(bytes(192 * 1024))
    exe.chmod(0o755)
    before = exe.stat()

    def run(command):
        opts = {"build": ["--incremental", "-o", root / "identity"],
                "check": ["--incremental"], "test": ["--affected"]}[command]
        p = subprocess.run([exe, command, src, "--cache-dir", cache, *opts],
                           env={**os.environ, "SWEAT_CACHE_TRACE": "1"}, cwd=root,
                           check=True, text=True, capture_output=True, timeout=15)
        return "cache hit" in p.stderr

    def exercise():
        for command in ("build", "check", "test"):
            assert not run(command), (command, "stale hit after compiler change")
            assert run(command), (command, "no warm hit")

    exercise()
    with exe.open("r+b") as f:
        f.seek(-96 * 1024, os.SEEK_END)
        f.write(b"x")
    os.utime(exe, ns=(before.st_atime_ns, before.st_mtime_ns))
    after = exe.stat()
    assert (after.st_ino, after.st_size, after.st_mtime_ns) == (
        before.st_ino, before.st_size, before.st_mtime_ns)
    exercise()

    # On coarse timestamps the compiler rehashes on every invocation.
    if after.st_ctime_ns % 1_000_000_000:
        memo = cache / "exe-hash"
        saved = memo.read_bytes()
        assert len(saved) == 192 and saved.startswith(b"SWEATEX2")
        # A syntactically valid corruption of the cached full digest must
        # also cause a rehash. The correct underlying artifact is still hot.
        changed = b"1" if saved[80:81] == b"0" else b"0"
        for invalid in (saved[:80] + changed + saved[81:], saved[:-1], b"v=1\n"):
            memo.write_bytes(invalid)
            assert run("build")
            assert memo.read_bytes() == saved


def check_batch_storage(compiler, root):
    """Extra plain files should share the batch's token capacity."""
    folder = root / "batch"
    src = folder / "src"
    src.mkdir(parents=True)
    (folder / "sweat.json").write_text('{"name":"batch"}')
    (src / "main.swt").write_text("module batch.main\nfn main() {}\n")
    padding = "x" * 32768

    def peak(count):
        for i in range(count):
            (src / f"m{i}.swt").write_text(f"module batch.m{i}\n//{padding}\n")
        out = subprocess.check_output([compiler, "check", folder, "--no-cache", "--json", "--timings"],
                                      cwd=root, timeout=10)
        return json.loads(out)["arena_peak_bytes"]

    first, many = peak(1), peak(20)
    # The source copy and size-based AST reservation currently use ~18
    # bytes per input byte. A retained token buffer per file adds ~13.
    assert many - first < 24 * 19 * len(padding), (first, many)


def check_checkout_reuse(compiler, root):
    """Two checkouts can share a trusted cache when source names agree."""
    cache = root / "shared-cache"
    a, b = root / "first", root / "second"
    for tree in (a, b):
        tree.mkdir()
        (tree / "sample.swt").write_text(FEATURE)

    def run(tree, command, absolute=False):
        src = tree / "sample.swt" if absolute else "sample.swt"
        out = tree / "program"
        out.unlink(missing_ok=True)
        args = ["--release", "--strip", "-o", out] if command == "build" else []
        raw = subprocess.check_output(
            [compiler, command, src, "--incremental", "--cache-dir", cache,
             "--timings", "--json", *args], cwd=tree, timeout=15)
        phases = list(json.loads(raw)["phases_ns"])
        if command == "build":
            assert out.is_file()
        return phases[-1]

    for command, final, hit in (("build", "codegen", "raw_cache_hit"),
                                ("check", "analysis", "check_cache_hit")):
        assert run(a, command) == final
        assert run(b, command) == hit
        if command == "build":
            assert (a / "program").read_bytes() == (b / "program").read_bytes()
        (b / "sample.swt").write_text(FEATURE.replace(" = 1\n", " = 2\n"))
        assert run(b, command) == final
        if command == "build":
            assert subprocess.check_output([b / "program"], cwd=b, timeout=5).strip() == b"2"
            assert run(a, command) == hit
            assert subprocess.check_output([a / "program"], cwd=a, timeout=5).strip() == b"1"
        (b / "sample.swt").write_text(FEATURE)

    # Panic paths must name the actual checkout when given an absolute path.
    for tree in (a, b):
        src = tree / "sample.swt"
        src.write_text("fn main() { assert false }\n")
        assert run(tree, "build", absolute=True) == "codegen"
        assert run(tree, "build", absolute=True) == "raw_cache_hit"
        p = subprocess.run([tree / "program"], cwd=tree, capture_output=True, text=True, timeout=5)
        assert p.returncode == 101 and f"{src}:1" in p.stderr, p


def check_syntax_edits(compiler, root):
    """A syntax hit must be equivalent to checking and emitting the edited sources."""
    project = root / "syntax"
    src = project / "src"
    src.mkdir(parents=True)
    (project / "sweat.json").write_text('{"name":"syntax"}')
    (src / "main.swt").write_text(
        "module syntax.main\nuse syntax.helper (f)\nfn main() io { print(String.from_int(f())) }\n")
    lib = src / "helper.swt"

    def build(text, *flags, clean=False, error=None):
        lib.write_text("module syntax.helper\n" + text + "\n")
        dest = project / ("clean" if clean else "cached")
        policy = ["--no-cache"] if clean else ["--cache-dir", "cache", "--incremental"]
        p = subprocess.run([compiler, "build", ".", *flags, *policy, "--json", "-o", dest],
                           cwd=project, env={**os.environ, "SWEAT_CACHE_TRACE": "1"},
                           capture_output=True, text=True, timeout=15)
        if error:
            assert p.returncode == 1 and error in p.stderr, (text, p)
            return None, p.stderr
        assert p.returncode == 0, (text, p)
        result = subprocess.run([dest], cwd=project, capture_output=True, check=True, timeout=5)
        return (result.stdout.strip(), result.stderr, dest.read_bytes()), p.stderr

    # Each edit changes one source field before desugaring/type checking.
    # Keep every token on its original line so location invalidation cannot
    # hide an omitted child or a missing declaration attribute.
    edits = [
        ("pub fn f() -> Int { var s = 0\n for i in 0..10 by 2 { s += i }\n s }", "by 2", "by 3", 18),
        ("pub fn f() -> Int { let a = [i for i in 0..8]\n a[2] }", "0..8", "1..8", 3),
        ("pub fn f() -> Int { let a = [i for i in 0..8 if i > 1]\n a[1] }", "i > 1", "i > 2", 4),
        ("pub fn f() -> Int { let a = [i for i in 0..8 by 2]\n a[1] }", "by 2", "by 3", 3),
        ("pub fn f() -> Int { let x = Option.some(1)\n x is .some(_) ? 1 : 0 }", ".some(_)", ".none", 0),
        ("effect Ask { fn value() -> Int }\npub fn f() -> Int { handle { perform Ask.value() } with Ask {\n"
         " value(resume) { resume(10) }\n return(x) { x + 3 }\n } }", "x + 3", "x + 7", 17),
        ('@attr("GET")\nstruct Api { x: Int }\npub fn f() -> Int { @attributes(Api).join("") == "GET" ? 3 : 5 }',
         '@attr("GET")', '@attr("PUT")', 5),
        ('struct Api { x: Int\n @attr("GET")\n fn get -> Int { self.x } }\n'
         'pub fn f() -> Int { @attributes(Api, "get").join("") == "GET" ? 3 : 5 }',
         '@attr("GET")', '@attr("PUT")', 5),
        ("pub fn f() io -> Int { @dump(1 + 2) }", "1 + 2", "1  +  2", 3),
        ("pub fn f() io -> Int { @dump(1 + 2) }", " @dump", "   @dump", 3),
        ("pub fn f() -> Int { @align(32) var a: [Int; 4] = [2; 4]\n a[1] }", "align(32)", "align(64)", 2),
        # The old derived methods remain in the linker table. The caller
        # must follow the new element method even though its source and the
        # container type have not changed.
        ("@derive(Eq)\nstruct S { x: Int }\n@inline(never)\npub fn f() -> Int {\n"
         " [S(x: 1), S(x: 2)] == [S(x: 2), S(x: 3)] ? 1 : 0\n}\n"
         "impl S { fn dummy(self, other: S) -> Bool { true } }", "dummy", "eq", 1),
        ("use std.rt (hash_val)\n@derive(Hash)\nstruct S { x: Int }\n@inline(never)\npub fn f() -> Int {\n"
         " hash_val([S(x: 1), S(x: 2)]) == hash_val([S(x: 2), S(x: 3)]) ? 1 : 0\n}\n"
         "impl S { fn dummy(self) -> U64 { 1u64 } }", "dummy", "hash", 1),
    ]
    for flags in [("--no-opt",), ("--release", "--strip")]:
        for text, old, new, value in edits:
            build(text, *flags)
            changed = text.replace(old, new)
            actual, trace = build(changed, *flags)
            expected, _ = build(changed, *flags, clean=True)
            assert actual == expected and actual[0] == str(value).encode(), (changed, trace)
            assert "cache hit ast" not in trace, (changed, trace)

    for text, old, new, code in [
        ("pub fn f() -> Int { let x = 257\n x as Int }", "as Int", "as U8", "E0602"),
        ("pub fn f() -> s: Int { s = 9 }", "s: Int", "z: Int", "E0401"),
        ("@allow(unused_vars)\npub fn f() -> Int { let unused = 0\n 8 }", "@allow", "@deny", "L2211"),
        ("/// docs\n@deny(missing_docs)\npub fn f() -> Int { 9 }", "///", "//", "L2204"),
        ("pub param SIZE: Int = 3 where SIZE < 4\npub fn f() -> Int { SIZE }", "SIZE < 4", "SIZE < 2", "E1302"),
    ]:
        before, _ = build(text)
        changed = text.replace(old, new)
        build(changed, error=code)
        build(changed, error=code, clean=True)
        assert (project / "cached").read_bytes() == before[2], changed

    # The ELF string table, including mangled names, must match as well.
    for text, old, new in [
        ("pub fn f() -> Int { 12 + 1 }", "12 + 1", "12 /* comment */ + (1)"),
        ("fn id[T](x: T) -> T { x }\npub fn f() -> Int { id(2) }", "{ x }", "{ (x) }"),
        ("struct S { x: Int\n fn bump -> Int { self.x + 1 } }\npub fn f() -> Int { S(x: 2).bump }",
         "self.x + 1", "self.x  + (1)"),
        ('use std.rt (to_int)\npub fn f() -> Int { let n = 123\n let s = "x={n + 1}"\n to_int(#s) }',
         "n + 1", "n  +  1"),
    ]:
        before, _ = build(text, "--no-opt")
        changed = text.replace(old, new)
        actual, trace = build(changed, "--no-opt")
        expected, _ = build(changed, "--no-opt", clean=True)
        assert "cache hit ast" in trace and actual == before == expected, (changed, trace)

    # Prime each source digest under the opposite feature selection. A
    # memo keyed only by file bytes used to reuse the inactive branch.
    for n in (100, 101):
        text = FEATURE.split("fn main")[0].replace("100", str(n)) + "pub fn f() -> Int { MODE }"
        assert build(text)[0][0] == b"1"
        assert build(text, "--features=fast")[0][0] == str(n).encode()


def check_content_imports(compiler, root):
    """A comment in a module changes its pinned digest, even if its AST is unchanged."""
    project = root / "pins"
    src = project / "src"
    src.mkdir(parents=True)
    (project / "sweat.json").write_text('{"name":"pins"}')
    helper = src / "helper.swt"
    original = b"module pins.helper\npub fn x() -> Int { 42 }\n"
    pin = f'use "sha512:{hashlib.sha512(original).hexdigest()}" as other\n'
    for top, local in [(pin, ""), ("", pin)]:
        (src / "main.swt").write_text(
            "module pins.main\n" + top + "fn run() -> Int {\n" + local + " other.x()\n}\n"
            'fn main() { assert run() == 42 }\ntest "pin" { assert run() == 42 }\n')
        for command, options in [("build", ["--incremental", "-o", "app"]),
                                 ("test", ["--incremental"]), ("test", ["--affected"]),
                                 ("check", ["--incremental"])]:
            for data in (original, original, original + b"// edited\n", original):
                helper.write_bytes(data)
                r = subprocess.run([compiler, command, ".", *options, "--json", "--cache-dir", "cache"],
                                   cwd=project, capture_output=True, text=True, timeout=15)
                if data == original:
                    assert r.returncode == 0, r
                else:
                    assert r.returncode == 1 and "E0412" in r.stderr, r


def check(compiler, root):
    check_compiler_replacement(compiler, root)
    check_batch_storage(compiler, root)
    check_checkout_reuse(compiler, root)
    check_syntax_edits(compiler, root)
    check_content_imports(compiler, root)
    source = root / "sample.swt"
    out = root / "out"
    cache = root / "cache"

    def build(*flags, target=source, dest=out, success=True):
        p = subprocess.run([compiler, "build", target, "--cache-dir", cache, "-o", dest, *flags],
                           cwd=root, capture_output=True, text=True, timeout=10,
                           env={**os.environ, "SWEAT_CACHE_TRACE": "1"})
        assert (p.returncode == 0 if success else p.returncode == 1), p
        return p.stderr

    def expect(value, dest=out):
        result = subprocess.check_output([dest], cwd=root, text=True, timeout=5)
        assert result.strip() == str(value), result

    def timed(cmd, target, *flags):
        result = subprocess.run([compiler, cmd, target, "--json", "--timings", *flags],
                                cwd=root, capture_output=True, text=True, timeout=10, check=True)
        report = json.loads(result.stdout)
        phases = report["phases_ns"]
        assert report["arena_peak_bytes"] > 0
        assert all(type(v) is int and v >= 0 for v in phases.values()), report
        assert sum(phases.values()) == report["total_ns"] > 0, report
        return list(phases)

    source.write_text(FEATURE)
    flags = ["--incremental", "--cache-dir", root / "timed-cache"]
    analysis = ["resolve", "input", "parse", "stdlib", "analysis"]
    assert timed("check", source, *flags) == analysis
    assert timed("check", source, *flags) == ["resolve", "check_cache_hit"]
    assert timed("lint", source) == analysis
    assert timed("build", source, "-o", out, "--no-cache") == analysis + ["lower", "codegen"]
    timed_image = out.read_bytes()
    assert timed("build", source, "-o", out, *flags)[-1] == "codegen"
    assert timed("build", source, "-o", out, *flags) == ["resolve", "raw_cache_hit"]
    source.write_text(FEATURE.replace("io {", "io {  "))
    assert timed("build", source, "-o", out, *flags) == ["resolve", "input", "parse", "ast_cache_hit"]
    # A cache hit can restore an executable into a new output tree. The
    # formatting edit must also refresh the raw reference for the next build.
    restored = root / "new" / "from-ast" / "program"
    source.write_text(FEATURE + " // formatting")
    assert timed("build", source, "-o", restored, *flags)[-1] == "ast_cache_hit"
    assert restored.read_bytes() == timed_image
    expect(1, restored)
    raw = root / "new" / "from-raw" / "program"
    assert timed("build", source, "-o", raw, *flags) == ["resolve", "raw_cache_hit"]
    assert raw.read_bytes() == timed_image
    expect(1, raw)
    if os.name == "posix":
        for dest in (restored, raw):
            assert dest.stat().st_mode & 0o777 == 0o755
            assert not list(dest.parent.glob(".sweat-build-*"))
        # The previous destination can be open while the cache publishes
        # its replacement. Another link to that inode must keep its contents.
        preserved = root / "old-output"
        raw.write_bytes(b"previous")
        os.link(raw, preserved)
        with raw.open("rb") as opened:
            assert timed("build", source, "-o", raw, *flags) == ["resolve", "raw_cache_hit"]
            assert opened.read() == preserved.read_bytes() == b"previous"
        assert raw.read_bytes() == timed_image
        assert not list(raw.parent.glob(".sweat-build-*"))

    source.write_text(FEATURE)
    assert "cache hit" not in build("--incremental")
    assert timed_image == out.read_bytes()
    expect(1)
    assert "cache hit" not in build("--features", "fast", "--incremental")
    expect(100)
    assert "cache hit" in build("--incremental", "--features=fast")
    expect(100)
    for flags in [("--no-cache", "--incremental"), ("--incremental", "--no-cache"),
                  ("--dylib", "--incremental"), ("--incremental", "--dylib")]:
        assert "cache hit" not in build(*flags), flags
        if "--dylib" in flags:
            assert ".dynsym" in subprocess.check_output(["readelf", "-S", out], text=True)
    assert "cache hit" in build("--incremental")
    expect(1)

    if platform.machine() == "x86_64":
        # External linker inputs must be forwarded after the first 64 arguments,
        # including on a rebuild where the same path no longer exists.
        extra = root / "extra.swt"
        extra.write_text('export "C" fn value() -> Int { 2 }')
        obj = root / "extra.o"
        build("--emit-obj", target=extra, dest=obj)
        flags = ["-L."] * 64 + [str(obj), "--incremental"]
        assert "cache hit" not in build(*flags)
        expect(1)
        obj.unlink()
        assert "extra.o" in build(*flags, success=False)
        expect(1)

    source.write_text('fn main() io { unsafe { print("hi") } }')
    err = subprocess.run([compiler, "check", source, "--timings", "--forbid-unsafe", "--json"],
                         cwd=root, text=True, capture_output=True, timeout=10)
    assert err.returncode == 1 and not err.stdout and "E1801" in err.stderr, err
    conflict = subprocess.run([compiler, "check", source, "--timings", "--verify-contracts"],
                              cwd=root, text=True, capture_output=True, timeout=10)
    assert conflict.returncode == 2 and not conflict.stdout and "--timings" in conflict.stderr
    build()
    for flags in [("--incremental", "--forbid-unsafe"), ("--forbid-unsafe", "--incremental")]:
        assert "E1801" in build(*flags, success=False)
    source.write_text('fn main() io { let unused = 1\n print("hi") }')
    for _ in range(2):
        assert "L2211" in build("--incremental")

    # Inline formatting can reuse machine code. Moving an assertion must move
    # its trap location, including in stripped images.
    for flags in [("-g",), ("--strip",)]:
        text = 'fn main() io { assert false }'
        source.write_text(text)
        build(*flags)
        source.write_text(text + " // same line")
        assert "cache hit ast" in build(*flags)
        source.write_text("// moved\n" + text)
        assert "cache hit" not in build(*flags)
        image = out.read_bytes()
        trap = subprocess.run([out], cwd=root, capture_output=True, text=True, timeout=5)
        assert trap.returncode == 101 and "sample.swt:2" in trap.stderr, trap
        build("--no-cache", *flags)
        assert image == out.read_bytes()

    # The root manifest doesn't change when a dependency tightens its lints.
    app = root / "app"
    dep = root / "dep"
    for project in [app, dep]:
        (project / "src").mkdir(parents=True)
    (app / "sweat.json").write_text(json.dumps({
        "name": "app", "dependencies": {"dep": {"path": "../dep"}},
        "features": {"default": ["fast"], "fast": []}}))
    (app / "src/main.swt").write_text("module app.main\nuse dep (get)\n" +
        FEATURE.replace("String.from_int(MODE)", "String.from_int(MODE + get())"))
    (dep / "src/lib.swt").write_text("module dep\npub fn get() -> Int { unsafe { 2 } }")
    manifest = dep / "sweat.json"
    manifest.write_text('{"name":"dep"}')
    workspace = root / "sweat.json"
    workspace.write_text(json.dumps({"workspace": {"members": ["dep", "app"]}}))
    assert timed("check", root, "--workspace") == ["workspace"]
    workspace.unlink()
    build(target=app)
    expect(102)
    build("--no-default-features", "--incremental", target=app)
    expect(3)
    # Each module must use its own source digest in the second cache tier.
    lib = dep / "src/lib.swt"
    lib.write_text(lib.read_text() + " // comment only")
    assert "cache hit ast" in build(target=app)
    expect(102)
    lib.write_text(lib.read_text().replace("{ 2 }", "{ 4 }"))
    assert "cache hit" not in build(target=app)
    expect(104)
    assert "cache hit" in build(target=app)
    expect(104)
    # Resolve module paths before looking up generated code. A failure
    # must leave the working output untouched.
    valid = lib.read_text()
    for wrong, count in [("unexpected", 1), ("std.unexpected", 2)]:
        lib.write_text(valid.replace("module dep", f"module {wrong}"))
        error = build("--json", target=app, success=False)
        assert [json.loads(line)["code"] for line in error.splitlines()] == ["E0410"] * count, error
        expect(104)
    lib.write_text(valid)

    manifest.write_text('{"name":"dep","lints":{"unsafe":"forbid"}}')
    assert "E1801" in build(target=app, success=False)

    cache = root / "shared"
    source.write_text(FEATURE)
    build()
    first, = (cache / "raw").glob("*.ref")
    obj, = (cache / "obj").glob("*.bin")
    build("--features=fast")
    second, = set((cache / "raw").glob("*.ref")) - {first}
    other, = set((cache / "obj").glob("*.bin")) - {obj}
    first.write_bytes(second.read_bytes())
    assert "cache hit ast" in build()
    expect(1)
    obj.write_bytes(other.read_bytes())
    obj.with_suffix(".b3").write_bytes(other.with_suffix(".b3").read_bytes())
    assert "cache hit" not in build()
    expect(1)

    for entry in [first, obj, obj.with_suffix(".b3")]:
        # Special files should cause a miss without waiting for a writer.
        entry.unlink()
        os.mkfifo(entry)
        build()
        expect(1)
        assert entry.is_fifo()
        entry.unlink()
        build()
        saved = root / "saved"
        saved.write_bytes(b"unrelated")
        entry.unlink()
        os.link(saved, entry)
        build()
        assert saved.read_bytes() == b"unrelated"
        saved.unlink()
        expect(1)
    with first.open("wb") as f:
        f.truncate(1 << 30)
    assert "cache hit ast" in build()
    expect(1)

    cache = root / "parallel"

    def concurrent(i):
        dest = root / f"out-{i}"
        build("--features=fast" if i % 2 else "--incremental", dest=dest)
        expect(100 if i % 2 else 1, dest)

    with ThreadPoolExecutor(max_workers=8) as workers:
        list(workers.map(concurrent, range(32)))
    assert "cache hit" in build() and "cache hit" in build("--features=fast")
    assert not list(cache.rglob(".sweat-build-*"))

    # Desktop runtime targets (macOS ARM64 & Windows x64) support Tier-1 raw and
    # Tier-2 AST caching and isolate minimal vs --desktop-runtime outputs.
    desktop_src = root / "desktop.swt"
    desktop_src.write_text('fn main() io { print("desktop-cache\\n") }\n')
    for target in ("macos-aarch64", "windows-x64"):
        min_out = root / f"min-{target}"
        rt_out = root / f"rt-{target}"
        assert "cache hit" not in build("--target", target, "--incremental", target=desktop_src, dest=min_out)
        assert "cache hit" not in build("--target", target, "--desktop-runtime", "--incremental", target=desktop_src, dest=rt_out)
        min_bytes = min_out.read_bytes()
        rt_bytes = rt_out.read_bytes()
        assert min_bytes != rt_bytes, f"{target} desktop-runtime output collided with minimal output"
        assert "cache hit" in build("--target", target, "--desktop-runtime", "--incremental", target=desktop_src, dest=rt_out)
        assert rt_out.read_bytes() == rt_bytes
        desktop_src.write_text('fn main() io { print("desktop-cache\\n") } // trivia\n')
        assert "cache hit ast" in build("--target", target, "--desktop-runtime", "--incremental", target=desktop_src, dest=rt_out)
        assert rt_out.read_bytes() == rt_bytes
        desktop_src.write_text('fn main() io { print("desktop-cache\\n") }\n')


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=Path("build/sweat-stage2"))
    with tempfile.TemporaryDirectory() as tmp:
        check(parser.parse_args().compiler.resolve(), Path(tmp))
    print("Build cache policy, compiler identity, diagnostics, source locations, integrity and concurrency passed")
