"""Check the local preview archive and rehearse a first install outside the repository."""
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def run(*cmd, cwd, stdin=None):
    result = subprocess.run(cmd, cwd=cwd, text=True, input=stdin, capture_output=True, timeout=120)
    if result.returncode:
        raise RuntimeError((cmd, result.returncode, result.stdout, result.stderr))
    return result.stdout


def verify(archive, temp):
    version = json.loads((ROOT / "compiler/sweat.json").read_text())["version"]
    arm = archive.name.endswith("-aarch64.tar.gz")
    arch = "aarch64" if arm else "x86_64"
    name = f"sweat-{version}-linux-{arch}"
    runner = []
    if arm:
        qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        assert qemu, "ARM64 package checks need qemu-aarch64"
        runner = [qemu]

    def native(*cmd, **kwargs):
        return run(*runner, *cmd, **kwargs)

    assert archive.name == name + ".tar.gz"
    expected = sha256(archive.read_bytes()).hexdigest() + "  " + archive.name + "\n"
    assert Path(str(archive) + ".sha256").read_text() == expected
    suffix = "-aarch64" if arm else ""
    files = {"bin/sweat": "build/sweat" + suffix, "bin/sweat-install": "build/sweat-install" + suffix,
             "README.md": "docs/PREVIEW.md", "packages/README.md": "packages/README.md"}
    inputs = [ROOT / "Makefile", ROOT / "compiler/sweat.json", *sorted((ROOT / "compiler/src").glob("*.swt")),
              ROOT / "tools/sweat-install.swt"]
    receipt = "".join(f"{sha256(f.read_bytes()).hexdigest()}  {f.relative_to(ROOT)}\n" for f in inputs)
    packages = sorted((ROOT / "packages").glob("*/sweat.json"))
    files["packages/fibers/README.md"] = "packages/fibers/README.md"
    files["packages/property/README.md"] = "packages/property/README.md"
    files["packages/simulation/README.md"] = "packages/simulation/README.md"
    for path in ("simulation/PROGRESS.md", "simulation/VIRTUAL_TIME.md", "simulation/SERVICE_TESTING.md"):
        files["packages/" + path] = "packages/" + path
    for pattern in (
        "packages/sweat-ui/*.md", "packages/sweat-ui/bench/sweat.json",
        "packages/sweat-ui/bench/src/*.swt", "packages/sweat-ui/examples/keyed-rows/sweat.json",
        "packages/sweat-ui/examples/keyed-rows/src/*.swt",
        "packages/sweat-ui/tests/cocoa_ime_smoke/sweat.json",
        "packages/sweat-ui/tests/cocoa_ime_smoke/src/*.swt",
        "packages/sweat-ui/tests/cocoa_ime_smoke/README.md",
        "packages/sweat-ui/tests/native_window_smoke/sweat.json",
        "packages/sweat-ui/tests/native_window_smoke/src/*.swt",
        "packages/sweat-ui/tests/native_window_smoke/README.md",
        "examples/ui-settings/sweat.json",
        "examples/ui-settings/src/*.swt", "examples/ui-settings/README.md",
        "examples/ui-studio/sweat.json", "examples/ui-studio/src/*.swt", "examples/ui-studio/README.md",
        "packages/sweat-motion/shaders/*.comp", "packages/sweat-motion/shaders/*.glsl",
        "packages/sweat-motion/assets/tase_wordmark_sdf.png", "packages/sweat-motion/README.md",
        "packages/sweat-motion/COMPOSING.md", "packages/sweat-motion/ROADMAP.md",
        "apps/smotion/sweat.json", "apps/smotion/src/*.swt", "apps/smotion/README.md",
        "examples/sweat-motion/orbit.json", "examples/sweat-motion/orbit.svg",
        "examples/sweat-motion/ember.json", "examples/sweat-motion/weave.json",
        "examples/sweat-motion/weave.obj", "examples/sweat-motion/scene.json",
    ):
        matches = sorted(ROOT.glob(pattern))
        assert matches, pattern
        for source in matches:
            assert source.is_file() and not source.is_symlink()
            rel = str(source.relative_to(ROOT))
            files[rel] = rel
    for model in ("pool", "counter", "sqlite-tx", "quic-conn"):
        for source in ("sweat.json", "src/main.swt"):
            path = f"examples/sim-{model}/{source}"
            files[path] = path
    for manifest in packages:
        pkg = manifest.parent
        for f in [manifest, *pkg.glob("src/**/*.swt")]:
            assert not f.is_symlink() and f.resolve().is_relative_to(pkg.resolve())
            rel = str(f.relative_to(ROOT))
            files[rel] = rel
    for file in ("LICENSE", "LICENSE-UNICODE.txt", "TRADEMARK.md", "SECURITY.md", "CHANGELOG.md"):
        files[file] = file
    for file in ("llms.txt", "llms-full.txt", "dictionary.json"):
        files["docs/" + file] = "docs/agent/" + file
    for source_rel in files.values():
        source = ROOT / source_rel
        assert source.is_file() and not source.is_symlink(), source_rel
        assert source.resolve().is_relative_to(ROOT), source_rel
    bundle = temp / name
    with tarfile.open(archive, "r:gz") as tar:
        members = tar.getmembers()
        paths = {name + "/" + k for k in [*files, "SOURCE.sha256"]}
        dirs = {str(p) for f in paths for p in Path(f).parents if p != Path(".")}
        assert len(members) == len(paths | dirs) and set(tar.getnames()) == paths | dirs
        for member in members:
            assert member.uid == member.gid == member.mtime == 0
            assert member.mode == (0o755 if member.name in dirs or member.name.startswith(name + "/bin/") else 0o644)
            if member.name in dirs:
                assert member.isdir()
                continue
            assert member.isfile() and member.name.startswith(name + "/")
            rel = member.name[len(name) + 1:]
            if rel == "SOURCE.sha256":
                assert member.size == len(receipt) and tar.extractfile(member).read() == receipt.encode()
                continue
            source = ROOT / files[rel]
            assert source.stat().st_size == member.size
            data = tar.extractfile(member).read()
            assert data == source.read_bytes(), rel
            dest = bundle / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            dest.chmod(member.mode)
    assert json.loads((bundle / "docs/dictionary.json").read_text())["language"]["version"] == version
    compiler = bundle / "bin/sweat"
    assert os.access(compiler, os.X_OK)
    headers = run("readelf", "-lW", compiler, cwd=temp)
    assert "INTERP" not in headers and "RWE" not in headers and "GNU_STACK" in headers
    assert native(compiler, "--version", cwd=temp).split()[1] == version
    request = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    response = json.loads(native(compiler, "mcp", cwd=temp, stdin=request + "\n"))
    assert response["result"]["serverInfo"]["version"] == version
    message = f"Content-Length: {len(request.encode())}\r\n\r\n{request}"
    response = native(compiler, "lsp", cwd=temp, stdin=message)
    assert json.loads(response.split("\n\n", 1)[1])["result"]["serverInfo"]["version"] == version
    native(compiler, "init", "reports", "--template", "cli", cwd=temp)
    native(compiler, "check", "reports", cwd=temp)
    native(compiler, "test", "reports", cwd=temp)
    native(compiler, "build", "reports", "--release", "--strip", "-o", "reports-cli", cwd=temp)
    assert native("./reports-cli", "3", cwd=temp).strip() == "14"
    assert native("./reports-cli", cwd=temp).strip() == "333383335000"
    native(compiler, "build", "reports", "-g", "--no-cache", "-o", "reports-debug", cwd=temp)
    assert "sweatc " + version in run("readelf", "--debug-dump=info", "reports-debug", cwd=temp)
    assert native("./reports-debug", cwd=temp).strip() == "333383335000"
    native(compiler, "build", "reports", "-g", "--target", "aarch64", "--no-cache",
        "-o", "reports-arm64", cwd=temp)
    assert "sweatc " + version in run("readelf", "--debug-dump=info", "reports-arm64", cwd=temp)
    # Exercise the documented offline dependency, including its lock.
    catalog = (bundle / "packages/README.md").read_text()
    for manifest in packages:
        pkg = bundle / "packages" / manifest.parent.name
        mod = json.loads((pkg / "sweat.json").read_text())["name"]
        assert f"| `{mod}` | [{pkg.name}]({pkg.name}/)" in catalog
        native(compiler, "check", pkg, cwd=temp)
    native(compiler, "check", "apps/smotion", cwd=bundle)
    native(compiler, "check", "examples/ui-settings", cwd=bundle)
    native(compiler, "check", "examples/ui-studio", cwd=bundle)
    # Nested sweat-ui consumers shipped with the docs that build them
    # (CACHE.md bench, LAYOUT.md keyed-rows, cocoa_ime_smoke README).
    # Their sweat_ui -> pool dependency closure is in the archive.
    for nested in ("bench", "examples/keyed-rows", "tests/cocoa_ime_smoke", "tests/native_window_smoke"):
        native(compiler, "check", f"packages/sweat-ui/{nested}", cwd=bundle)
    native(compiler, "build", "packages/sweat-ui/examples/keyed-rows", "--no-cache",
           "-o", "keyed-rows", cwd=bundle)
    assert native("./keyed-rows", cwd=bundle).strip() == "KEYED_ROWS_EXAMPLE_OK"
    native(compiler, "build", "packages/sweat-ui/tests/cocoa_ime_smoke", "--no-cache",
           "-o", "cocoa-ime-smoke", cwd=bundle)
    assert '"ok":true' in native("./cocoa-ime-smoke", cwd=bundle)
    native(compiler, "build", "examples/sim-counter", "--release", "-o", "counter", cwd=bundle)
    report = json.loads(native("./counter", "--exhaustive", "--json", cwd=bundle))
    assert (report["status"], report["runs"], report["totalSteps"]) == ("pass", 6, 24)
    native(compiler, "init", "totals", cwd=bundle)
    totals = bundle / "totals"
    sample = catalog.split("```sweat\n", 1)[1].split("```", 1)[0]
    (totals / "src/main.swt").write_text(sample)
    native(compiler, "add", "numeric", "--path", "../packages/numeric", cwd=totals)
    native(compiler, "lock", "--check", cwd=totals)
    native(compiler, "build", "--release", "--strip", "-o", "receipt", cwd=totals)
    assert native("./receipt", cwd=totals).strip() == "59.85"
    # Install twice, then refuse removal or replacement of someone else's link or file.
    prefix = temp / "user install"
    installer = bundle / "bin/sweat-install"
    link = prefix / "bin/sweat"
    for action in ("install", "install", "status", "remove"):
        native(installer, action, "--prefix", prefix, cwd=temp)
        if action != "remove":
            assert link.is_symlink() and link.resolve() == compiler
            assert native(link, "--version", cwd=temp) == native(compiler, "--version", cwd=temp)
    assert not link.is_symlink() and not link.exists()
    for other in (False, True):
        if other:
            link.symlink_to(temp / "another compiler")
        else:
            link.write_text("preserve")
        for action in ("install", "remove"):
            result = subprocess.run([*runner, installer, action, "--prefix", prefix], cwd=temp,
                                    capture_output=True, timeout=15)
            assert result.returncode == 1
            if other:
                assert link.readlink() == temp / "another compiler"
            else:
                assert link.read_text() == "preserve"
        link.unlink()
    print(f"Verified {name}, {len(packages)} packages, CLI, installer and debug metadata")
    if arm:
        return
    # Staging must not touch the real user prefix, including on replacement.
    staging = temp / "staged install"
    installed = staging / "usr/local/bin/sweat"
    installed.parent.mkdir(parents=True)
    target = temp / "preserve me"
    target.write_text("old")
    installed.symlink_to(target)
    run("make", "install", "PREFIX=/usr/local", f"DESTDIR={staging}", cwd=ROOT)
    assert not installed.is_symlink() and target.read_text() == "old"
    assert installed.read_bytes() == compiler.read_bytes()
    assert run(installed, "--version", cwd=temp) == native(compiler, "--version", cwd=temp)
    run(installed, "test", "reports", cwd=temp)
    print(f"Verified {name}, offline docs, fresh CLI project and staged installation")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="sweat-preview-") as tmp:
        verify(Path(sys.argv[1]).resolve(), Path(tmp))
