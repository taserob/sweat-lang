"""Build cache correctness across policies, source edits, and concurrent writers."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
import platform
from pathlib import Path
import subprocess
import tempfile


FEATURE = """@cfg(feature = "fast")
const MODE: Int = 100
@cfg(not(feature = "fast"))
const MODE: Int = 1
fn main() io { print(String.from_int(MODE)) }
"""


def check(compiler, root):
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

    source.write_text(FEATURE)
    assert "cache hit" not in build("--incremental")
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
    print("Build cache policy, diagnostics, source locations, integrity and concurrency passed")
