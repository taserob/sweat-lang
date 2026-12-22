#!/usr/bin/env python3
"""Offline dependency advisory matching and fail-closed input handling."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    compiler = parser.parse_args().compiler.resolve()
    with TemporaryDirectory() as td:
        root = Path(td)
        feed = root / "advisories"
        runs = 0

        # Default containment must not depend on the caller's environment:
        # strip the outside-workspace opt-in unless a call sets it explicitly.
        def audit(status, *args, with_feed=True, env=None):
            nonlocal runs
            cmd = [compiler, "audit", *args]
            if with_feed:
                cmd.extend(["--advisories", feed])
            child_env = dict(os.environ)
            child_env.pop("SWEAT_ALLOW_OUTSIDE_WORKSPACE", None)
            if env:
                child_env.update(env)
            r = subprocess.run(cmd, cwd=root, capture_output=True, text=True, timeout=5, env=child_env)
            assert r.returncode == status, (cmd, r.returncode, r.stdout, r.stderr)
            if status == 2:
                assert r.stderr and not r.stdout, (cmd, r.stdout, r.stderr)
            else:
                assert not r.stderr, (cmd, r.stderr)
            runs += 1
            return r.stdout

        def manifest(path, **data):
            path.mkdir(exist_ok=True)
            (path / "sweat.json").write_text(json.dumps(data))

        def records(*items):
            feed.write_text(f"sweat-advisories-v1 {len(items)}\n" + "".join(i + "\n" for i in items))

        # Two names for the same transitive library. Match the actual package
        # exactly once, even through an alias or an optional dependency.
        # Path dependencies must stay inside the audited package by default
        # (see the outside-root regression block below); nested siblings are
        # the contained layout, so a/b/lib live under app/ here. Their own
        # "../lib" edges then resolve to app/lib, still inside the root.
        app = root / "app"
        a = app / "a"
        b = app / "b"
        lib = app / "lib"
        manifest(root, name="independent")
        manifest(app, name="app", dependencies={"a": "a", "b": {"path": "b"}})
        manifest(a, name="a", version="0.1.3", deps={"alias": "../lib"})
        manifest(b, name="b", version="1.0.0", dependencies={"lib": {"path": "../lib", "optional": True}})
        manifest(lib, name="lib", version="1.2.10+local.01")
        records("TEST-1 high lib 1.2.9 1.3.0", "TEST-2 critical b * *", "TEST-3 low a 0.1.4 *")
        pin = hashlib.sha512(feed.read_bytes()).hexdigest()
        assert json.loads(audit(0, "--json"))["dependencies"] == 0
        output = audit(1, app, "--json", "--sha512", pin.upper())
        assert output == audit(1, "app", "--json")
        assert json.loads(output) == {
            "feed_sha512": pin,
            "dependencies": 3,
            "advisories": 3,
            "findings": [
                {"id": "TEST-1", "package": "lib", "severity": "high", "version": "1.2.10+local.01", "fixed": "1.3.0"},
                {"id": "TEST-2", "package": "b", "severity": "critical", "version": "1.0.0", "fixed": None},
            ],
        }
        assert "fixed in 1.3.0" in audit(1, app, "--human")
        audit(2, app, "--sha512", "0" * 128)
        audit(2, app, "--sha512", pin[:-1])
        audit(2, app, "--advisories", feed)
        audit(2, app, "--json", "--human")
        audit(2, app, "--unknown")
        audit(2, app, with_feed=False)

        # An enclosing workspace resolves inherited declarations before
        # sibling names. Directly auditing a member visits only its closure.
        work = root / "work"
        members = work / "members"
        members.mkdir(parents=True)
        base, client, worker = (members / name for name in ("base", "client", "worker"))
        external = work / "vendor"
        config = {
            "members": ["members/base", "members/*"],
            "exclude": ["members/skip"],
            "dependencies": {"alias": {"path": "vendor"}},
        }
        manifest(work, workspace=config)
        manifest(external, name="external", version="1.2.1")
        # The shared library is inside the workspace root so the default
        # containment accepts worker's "../../lib" edge (work/lib).
        shared = work / "lib"
        manifest(shared, name="lib", version="1.0.0")
        manifest(base, name="base", version="2.0.0", dependencies={"alias": {"workspace": True}})
        manifest(client, name="client", deps={"base": "workspace"})
        manifest(worker, name="worker", deps={"lib": "../../lib", "base": True})
        manifest(members / "skip", name="bad", deps={"broken": "does-not-exist"})
        records("TEST-1 high external 1.0.0 *", "TEST-2 low lib * *", "TEST-3 high base * *")

        def names(path, *flags):
            r = json.loads(audit(1, path, "--json", *flags))
            assert len(r["findings"]) == r["dependencies"]
            return sorted(match["package"] for match in r["findings"])

        assert names(client) == ["base", "external"]
        assert names(base) == ["external"]
        assert names(work) == names(client, "--workspace") == ["base", "external", "lib"]
        assert names(work, "--workspace") == ["base", "external", "lib"]
        audit(2, app, "--workspace")
        manifest(external, name="external", version="1.0.0", deps={"base": True})
        audit(2, work)
        manifest(external, name="external", version="1.0.0")
        manifest(base, name="base")
        audit(2, work)
        manifest(base, name="base", version="2.0.0")
        manifest(client, name="base")
        audit(2, work)
        manifest(client, name="client", deps={"unknown": {"workspace": True}})
        audit(2, work)
        manifest(client, name="client", deps={"base": {"workspace": True, "path": "../worker"}})
        audit(2, work)
        (work / "linked").symlink_to(base, target_is_directory=True)
        for pattern in ("linked", "../app", "missing"):
            manifest(work, workspace={"members": [pattern]})
            audit(2, work)
        manifest(work, workspace={"members": ["members/base"]})
        manifest(client, name="client", deps={"base": "workspace"})
        audit(2, client)

        # Outside-root path dependencies are rejected by default, for both a
        # lone package (containment root = the package) and a workspace
        # (containment root = the workspace). A prefix-sharing sibling is
        # still outside. The same graphs resolve only with the explicit
        # SWEAT_ALLOW_OUTSIDE_WORKSPACE=1 opt-in; an absolute path *inside*
        # the audited root needs no opt-in.
        opt_in = {"SWEAT_ALLOW_OUTSIDE_WORKSPACE": "1"}
        escape_app = root / "escape-app"
        escape_lib = root / "escape-lib"
        manifest(escape_lib, name="lib", version="1.2.3")
        manifest(escape_app, name="escape-app", deps={"lib": "../escape-lib"})
        records("TEST high lib * *")
        audit(2, escape_app)
        out = json.loads(audit(1, escape_app, "--json", env=opt_in))
        assert out["dependencies"] == 1 and out["findings"][0]["package"] == "lib"
        manifest(escape_app, name="escape-app", deps={"lib": str(escape_lib)})
        audit(2, escape_app)
        inner = escape_app / "inner"
        manifest(inner, name="lib", version="1.2.3")
        manifest(escape_app, name="escape-app", deps={"lib": str(inner)})
        out = json.loads(audit(1, escape_app, "--json"))
        assert out["dependencies"] == 1 and out["findings"][0]["package"] == "lib"
        prefix_lib = root / "escape-app-evil"
        manifest(prefix_lib, name="lib", version="1.2.3")
        manifest(escape_app, name="escape-app", deps={"lib": "../escape-app-evil"})
        audit(2, escape_app)
        escape_ws = root / "escape-ws"
        ws_member = escape_ws / "member"
        manifest(escape_ws, workspace={"members": ["member"]})
        manifest(ws_member, name="member", deps={"lib": "../../escape-lib"})
        audit(2, escape_ws)
        audit(2, ws_member)
        out = json.loads(audit(1, escape_ws, "--json", env=opt_in))
        assert out["dependencies"] == 1 and out["findings"][0]["package"] == "lib"

        # Numeric ordering, prerelease identifiers, bounds and build metadata.
        ordered = [
            "1.2.9", "1.2.10-alpha", "1.2.10-alpha.1", "1.2.10-alpha.2",
            "1.2.10-alpha.10", "1.2.10-alpha.beta", "1.2.10-rc.1", "1.2.10",
            "1.2.11", "1.3.0", "100000000000000000000000.0.0",
        ]
        for i, version in enumerate(ordered):
            manifest(lib, name="lib", version=version + "+build.01")
            records(f"TEST moderate lib * {version}")
            audit(0, app)
            records(f"TEST moderate lib {version} *")
            audit(1, app)
            if i:
                records(f"TEST moderate lib {ordered[i - 1]} *")
                audit(1, app)
            if i + 1 < len(ordered):
                records(f"TEST moderate lib {ordered[i + 1]} *")
                audit(0, app)

        for bad in ["", "1", "1.2", "01.0.0", "1.0.0-01", "1.0.0-a..b", "1.0.0+", "1.2.3+build+2", "1.0.0\x00"]:
            records(f"TEST high lib {bad} *")
            audit(2, app)
            records("TEST high lib * *")
            manifest(lib, name="lib", version=bad)
            audit(2, app)

        manifest(lib, name="lib", version="1.2.3")
        for row in [
            "TEST unknown lib * *", "TEST high lib 1.2.3 1.2.3", "TEST high lib 2.0.0 1.0.0",
            "TEST high lib *", "TEST high lib * * trailing", "TEST high lib * * ",
            "TEST high lib * *\nTEST high lib * *", "TEST high \x1b[2J * *",
        ]:
            records(*row.splitlines())
            audit(2, app)
        for data in [b"", b"\xff", b"sweat-advisories-v1 0\n", b"sweat-advisories-v1 1\nA high lib * *",
                     b"sweat-advisories-v1 2\nA high lib * *\n", b"sweat-advisories-v2 1\nA high lib * *\n"]:
            feed.write_bytes(data)
            audit(2, app)
        with feed.open("wb") as f:
            f.truncate(8388609)
        audit(2, app)

        # Growth across interner and vector capacity boundaries.
        records(*(f"ID-{i} low pkg{i} * *" for i in range(17000)), "LAST critical lib * *")
        assert json.loads(audit(1, app, "--json"))["findings"][0]["id"] == "LAST"
        records("TEST high lib * *")
        feed.write_bytes(feed.read_bytes().replace(b"\n", b"\r\n"))
        audit(1, app)
        for bad in [
            '{"name":"lib","version":"1.0.0","version":"9.0.0"}',
            '{"name":"lib","version":"1.0.0","deps":{},"dependencies":{}}',
            '{"name":"lib","version":"1.0.0","dependencies":null}',
            '{"name":"lib","version":"1.0.0","dependencies":{"evil":{"path":""}}}',
            '{"name":"lib","version":"1.0.0","dependencies":{"evil":{"path":"x","path":"y"}}}',
            '{"name":"lib","version":"1.0.0","dependencies":{"evil":"nonexistent"}}',
            '{"name":"lib","version":"1.0.0","dependencies":{"evil":"../app"}}',
            '{"name":"lib","version":"1.0.0",}',
            '{"name":"lib","version":"1.0.0"} []',
            '{"name":"lib","version":"1.0.0","x":' + "[" * 1000 + "]" * 1000 + "}",
            '{"name":"lib","version":"1.0.0","x":"\\q"}',
            '{"name":"lib","version":"1.0.0","x":"unterminated}',
            '{"name":"lib","version":"1.0.0","d\\u0065pendencies":{}}',
        ]:
            (lib / "sweat.json").write_text(bad)
            audit(2, app, "--json")

        manifest(lib, name="lib", version="1.2.3")
        (app / "link").symlink_to(lib, target_is_directory=True)
        manifest(b, name="b", version="1.0.0", dependencies={"lib": "../link"})
        audit(2, app)
        manifest(b, name="b", version="1.0.0")
        manifest_path = lib / "sweat.json"
        manifest_path.rename(lib / "other")
        manifest_path.symlink_to(lib / "other")
        audit(2, app)
        manifest_path.unlink()
        os.mkfifo(manifest_path)
        audit(2, app)
        feed.rename(root / "other-feed")
        feed.symlink_to(root / "other-feed")
        audit(2)
        feed.unlink()
        os.mkfifo(feed)
        audit(2)
        print(f"audit passed {runs} offline CLI checks")


if __name__ == "__main__":
    main()
