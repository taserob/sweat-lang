#!/usr/bin/env python3
"""Local package registry integration with real ML-DSA-87 signing and lockfiles."""

import argparse
import concurrent.futures
import json
import os
import signal
import time
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=Path(__file__).resolve().parents[1] / "build/sweat-stage2")
    compiler = parser.parse_args().compiler.resolve()
    with TemporaryDirectory() as td:
        root = Path(td)
        store = root / "registry with spaces"
        store.mkdir(mode=0o700)
        pub = root / "keys" / "sweat.pub"
        key = pub.with_name("sweat.key")
        reg = ["--registry", store, "--pubkey", pub]
        count = 0

        # Default containment must not depend on the caller's environment:
        # strip the outside-workspace opt-in unless a call sets it explicitly.
        # (Only `audit` enforces containment; build/lock/run keep resolving
        # sibling and registry-store paths as before.)
        def run(*args, status=0, env=None):
            nonlocal count
            child_env = dict(os.environ)
            child_env.pop("SWEAT_ALLOW_OUTSIDE_WORKSPACE", None)
            if env:
                child_env.update(env)
            r = subprocess.run([compiler, *args], capture_output=True, text=True, cwd=root, timeout=30, env=child_env)
            assert r.returncode == status, (args, status, r.returncode, r.stderr, r.stdout)
            if status and args[0] != "audit":
                assert r.stderr and not r.stdout, (args, r.stderr, r.stdout)
            count += 1
            return r.stdout

        def package(name, version, source=None):
            path = root / name
            (path / "src").mkdir(parents=True, exist_ok=True)
            manifest = {"name": name, "version": version, "lints": {"unsafe": "forbid"}, "features": {"default": []}}
            (path / "sweat.json").write_text(json.dumps(manifest))
            (path / "src" / "lib.swt").write_text(source or f"module {name}\npub fn answer() -> Int {{ 42 }}\n")
            return path

        def publish(path):
            run("sign", path, "--key", key)
            out = json.loads(run("publish", path, *reg, "--json"))
            assert out["verified"] and len(out["blake3"]) == 64
            assert out["path"] == str(store / out["name"] / out["version"])
            return out

        def resolve(version, expected, name="sample"):
            out = json.loads(run("resolve", name, "--version", version, *reg, "--json"))
            assert out["version"] == expected and out["verified"], out

        run("keygen", "--out", "keys")
        run("keygen", "--out", "wrong")
        pkg = package("sample", "0.1.2")
        (pkg / "secret.key").write_text("excluded")
        run("publish", pkg, *reg, status=1)
        assert not list(store.iterdir())
        run("publish", pkg, "--registry", store, status=2)
        for v in ["0.1.2", "0.1.9", "0.2.0", "1.0.0", "1.2.9", "1.2.10", "1.3.0", "2.0.0", "3.0.0-rc.2"]:
            publish(package("sample", v))
        release = store / "sample" / "0.1.2"
        assert not (release / "secret.key").exists()
        run("verify", release, "--pubkey", pub)
        run("publish", pkg, *reg, status=1)
        assert not list(store.rglob(".sweat-build-*"))
        assert json.loads(run("search", "unrelated", "--registry", store, "--json")) == []
        rows = json.loads(run("search", "amp", "--registry", store, "--json"))
        assert rows == [{"name": "sample", "version": "2.0.0", "verified": False, "path": str(store / "sample" / "2.0.0")}]
        for req, expected in [
            ("^0.1.2", "0.1.9"), ("~1.2.0", "1.2.10"), ("^1.0.0", "1.3.0"),
            (">=1.2.9,<1.3.0", "1.2.10"), ("<=1.2.9", "1.2.9"), ("1.0.0", "1.0.0"),
            ("=1.2.10", "1.2.10"), ("*", "2.0.0"), (">=3.0.0-rc.1", "3.0.0-rc.2"),
        ]:
            resolve(req, expected)
        for req in [">2.0.0", "^0.0.1", ">=2.0.0,<2.0.0"]:
            run("resolve", "sample", "--version", req, *reg, status=1)
        for req in ["^", "1.0", "01.0.0", "1.0.0,", ">=1.0.0,,<2.0.0", "1.0.0+"]:
            run("resolve", "sample", "--version", req, *reg, status=2)
        run("resolve", "../sample", "--version", "*", *reg, status=2)
        run("resolve", "sample", "--version", "*", "--registry", store, "--pubkey", "wrong/sweat.pub", status=1)
        run("resolve", "sample", "--version", "*", "--registry", store, status=2)
        run("add", "sample", "--version", "*", *reg, "--path", release, status=2)

        # A signed dependency chain built by the compiler and audited as-is.
        facade = package("facade", "1.0.0", "module facade\nuse sample (answer)\npub fn value() -> Int { answer() }\n")
        run("add", "sample", "-C", facade, "--version", "~1.2.0", *reg)
        run("lock", facade, "--check")
        publish(facade)
        resolve("*", "1.0.0", "facade")
        run("add", "facade", "-C", release, "--version", "*", *reg, status=1)
        run("verify", release, "--pubkey", pub)
        app = package("app", "0.1.0")
        (app / "src" / "lib.swt").unlink()
        (app / "src" / "main.swt").write_text("module app.main\nuse facade (value)\nfn main() { assert value() == 42 }\n")
        info = json.loads(run("add", "facade", *reg, "--version", "^1.0.0", "-C", app, "--json"))
        assert info["verified"] and info["version"] == "1.0.0"
        manifest = app / "sweat.json"
        lock = app / "sweat.lock"
        attrs = json.loads(manifest.read_bytes())
        assert attrs["lints"] == {"unsafe": "forbid"} and attrs["features"] == {"default": []}
        assert attrs["dependencies"]["facade"] == {"version": "^1.0.0", "path": info["path"]}
        assert len(json.loads(lock.read_bytes())["dependencies"]["facade"]["sha512"]) == 128
        run("lock", app, "--check")
        run("run", app, "--human")
        (root / "feed").write_text("sweat-advisories-v1 1\nTEST-1 high sample * 1.2.11\n")
        # `add` records registry dependencies as absolute paths into the
        # store, outside the consumer package. Default audit containment
        # rejects that escape; the operator opts in explicitly for this
        # intentional layout, and only for this call.
        run("audit", app, "--advisories", "feed", "--json", status=2)
        audit = json.loads(run("audit", app, "--advisories", "feed", "--json", status=1,
                               env={"SWEAT_ALLOW_OUTSIDE_WORKSPACE": "1"}))
        assert audit["dependencies"] == 2 and audit["findings"][0]["package"] == "sample"

        before = (manifest.read_bytes(), lock.read_bytes())
        run("add", "sample", "-C", app, "--version", "^2.0.0", *reg, status=1)
        assert (manifest.read_bytes(), lock.read_bytes()) == before
        pinned = store / "sample" / "1.2.10" / "src" / "lib.swt"
        original = pinned.read_bytes()
        pinned.write_bytes(original + b"\n")
        run("resolve", "facade", *reg, "--version", "*", status=1)
        run("add", "facade", "-C", app, *reg, "--version", "*", status=1)
        assert (manifest.read_bytes(), lock.read_bytes()) == before
        pinned.write_bytes(original)
        run("run", app, "--human")

        # Refuse wrong identities, symlinked entries, hidden source injection
        # and replacement of an existing version even in concurrent publishers.
        shutil.copytree(release, store / "sample" / "7.0.0")
        run("resolve", "sample", "--version", "7.0.0", *reg, status=1)
        (release / ".hidden.swt").write_text("module hidden\n")
        run("resolve", "sample", "--version", "0.1.2", *reg, status=1)
        (release / ".hidden.swt").unlink()
        (store / "sample" / "8.0.0").symlink_to(release, target_is_directory=True)
        run("resolve", "sample", "--version", "*", *reg, status=1)
        (store / "sample" / "8.0.0").unlink()
        (root / "link").symlink_to(store, target_is_directory=True)
        run("publish", pkg, "--registry", "link", "--pubkey", pub, status=1)
        run("search", "--registry", "link", status=1)
        bad = package("unsafe_pkg", "0.1.0")
        run("sign", bad, "--key", key)
        (bad / "src" / "other.swt").symlink_to(bad / "src" / "lib.swt")
        run("publish", bad, *reg, status=1)
        assert not (store / "unsafe_pkg" / "0.1.0").exists()
        race = package("concurrent", "1.0.0")
        run("sign", race, "--key", key)

        def try_publish(_):
            return subprocess.run([compiler, "publish", race, *reg], cwd=root, capture_output=True, timeout=30).returncode

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            assert sorted(pool.map(try_publish, [1, 2])) == [0, 1]
        resolve("*", "1.0.0", "concurrent")
        assert not list(store.rglob(".sweat-build-*"))
        # A consumer may have several independent CI tasks adding packages
        # together. They must never report success while losing another pin.
        consumer = package("consumer", "1.0.0")
        manifest = consumer / "sweat.json"
        manifest.chmod(0o600)
        lock = consumer / "sweat.lock"
        padding = consumer / "src" / "more.swt"
        padding.write_text("module consumer.more\n" + "// bulk source for lockfile hashing\n" * 40000)
        additions = ["concurrent", "facade", "sample"]

        def try_add(name):
            req = "~1.2.0" if name == "sample" else "*"
            cmd = [compiler, "add", name, "--version", req, *reg, "-C", consumer]
            return subprocess.run(cmd, cwd=root, capture_output=True, timeout=45)

        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            for proc in pool.map(try_add, additions):
                assert proc.returncode == 0, proc.stderr
        for path in (manifest, lock):
            assert sorted(json.loads(path.read_bytes())["dependencies"]) == additions
        assert manifest.stat().st_mode & 0o777 == 0o600
        run("lock", consumer, "--check")

        def wait_for_stage(proc, parent):
            deadline = time.monotonic() + 15
            while not list(parent.glob(".sweat-build-*")):
                assert proc.poll() is None, proc.communicate()
                if time.monotonic() >= deadline:
                    proc.kill()
                    raise AssertionError(("timeout waiting for staging", proc.communicate()))
                time.sleep(0.0002)

        # A cancellation after staging has begun must discard private work.
        cancel = package("cancel", "1.0.0")
        for idx in range(120):
            (cancel / "src" / f"p{idx:03d}.swt").write_text(f"module cancel.p{idx:03d}\n" + "// bulk source for publish staging\n" * 1000)
        run("sign", cancel, "--key", key)
        proc = subprocess.Popen([compiler, "publish", cancel, *reg], cwd=root,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        wait_for_stage(proc, store)
        proc.terminate()
        output = proc.communicate(timeout=30)
        assert proc.returncode == -signal.SIGTERM, (proc.returncode, output)
        assert not (store / "cancel").exists()
        assert not list(store.glob(".sweat-build-*"))

        # Rotate the supplied public key after staging starts. The entire
        # operation must continue to use its initial trust root.
        proc = subprocess.Popen([compiler, "publish", cancel, *reg], cwd=root,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        wait_for_stage(proc, store)
        original_key = pub.read_bytes()
        try:
            pub.write_bytes((root / "wrong/sweat.pub").read_bytes())
            output = proc.communicate(timeout=30)
            assert proc.returncode == 0, (proc.returncode, output)
            run("resolve", "cancel", "--version", "*", *reg, status=1)
        finally:
            pub.write_bytes(original_key)
        resolve("*", "1.0.0", "cancel")

        before = (manifest.read_bytes(), lock.read_bytes())
        padding.write_text("module consumer.more\n" + "// long source for cancellation\n" * 220000)
        cmd = [compiler, "add", "cancel", "--version", "*", *reg, "-C", consumer]
        proc = subprocess.Popen(cmd, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        wait_for_stage(proc, consumer)
        proc.terminate()
        output = proc.communicate(timeout=30)
        assert proc.returncode == -signal.SIGTERM, (proc.returncode, output)
        assert before == (manifest.read_bytes(), lock.read_bytes())
        assert not list(consumer.glob(".sweat-build-*"))
        run("add", "cancel", "--version", "*", *reg, "-C", consumer)
        run("lock", consumer, "--check")
        print(f"registry passed {count} CLI checks plus concurrent writers, key rotation and cancellation")


if __name__ == "__main__":
    main()
