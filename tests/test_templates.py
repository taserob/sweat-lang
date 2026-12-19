#!/usr/bin/env python3
"""Generated project smoke tests and descriptor-relative creation regressions."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import re
import select
import subprocess
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]


def check_service(binary):
    server = subprocess.Popen([binary, "0"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        assert select.select([server.stdout], [], [], 10)[0], "HTTP service startup timeout"
        url = server.stdout.readline().strip()
        if not url:
            raise RuntimeError(server.stderr.read(512))
        match = re.fullmatch(r"http://127\.0\.0\.1:(\d+)/health", url)
        assert match, url
        port = int(match[1])
        assert 0 < port < 65536

        def health(_):
            conn = HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request("GET", "/health")
                resp = conn.getresponse()
                assert resp.status == 200 and json.loads(resp.read()) == {"status": "ok"}
                assert "application/json" in resp.getheader("Content-Type")
            finally:
                conn.close()

        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(health, range(12)))
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("GET", "/unknown")
            response = conn.getresponse()
            assert response.status == 404
            response.read()
            conn.request("POST", "/health")
            response = conn.getresponse()
            assert response.status == 405 and response.getheader("Allow") == "GET"
            response.read()
        finally:
            conn.close()
    finally:
        server.terminate()
        server.wait(timeout=5)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    p.add_argument("--skip-listener", action="store_true", help="omit live socket test in isolated environments")
    opts = p.parse_args()
    compiler = opts.compiler.resolve()
    with TemporaryDirectory() as td:
        root = Path(td)
        count = 0

        def run(*args, cwd=root, binary=compiler, status=0):
            nonlocal count
            result = subprocess.run([binary, *args], cwd=cwd, text=True, capture_output=True, timeout=30)
            assert result.returncode == status, (args, result.returncode, result.stderr, result.stdout)
            count += 1
            return result.stdout

        names = run("init", "--list-templates")
        assert [line.split()[0] for line in names.splitlines()] == [
            "hello", "cli", "lib", "service", "api-sqlite", "cli-stream", "verified-model"
        ]
        assert names in run("init", "--help")
        assert not list(root.iterdir())
        for invalid in [
            ["--template"], ["--template", "unknown"], ["--template="],
            ["--template=cli", "--template", "lib"], ["--list-templates", "nested"],
            ["--template", "../outside"], ["--template", "cli", "duplicate"],
        ]:
            run("init", "bad", *invalid, status=2)
            assert not (root / "bad").exists()

        plain = root / "hello-world"
        plain.mkdir()
        run("init", cwd=plain)
        assert "Hello from hello_world!" in run("run", plain)
        assert (plain / ".gitignore").read_text() == ".sweat/\nbuild/\n*.o\n"
        run("fmt", plain, "--check")
        run("init", plain, status=2)
        built = {}
        for template in ("hello", "cli", "lib", "service", "api-sqlite", "cli-stream", "verified-model"):
            name = "demo-" + template
            path = root / "nested" / name
            run("init", "--template=" + template, path)
            config = json.loads((path / "sweat.json").read_text())
            assert config["name"] == name.replace("-", "_")
            assert config["lints"] == {"unsafe": "forbid", "unused_must_use": "deny"}
            assert config["dependencies"] == {}
            assert list((path / "src").iterdir()) == [path / "src" / ("lib.swt" if template == "lib" else "main.swt")]
            run("fmt", path, "--check")
            run("check", path, "--forbid-unsafe", "--deny-unused-must-use")
            run("lint", path, "--strict-security", "--deny-warnings")
            run("test", path, "--check-leaks", "--human")
            if template != "lib":
                built[template] = root / ("run-" + template)
                run("build", path, "--release", "--strip", "-o", built[template])

        cli = built["cli"]
        assert run(binary=cli).strip() == "333383335000"
        for n in [0, 1, 11, 4095, 4096, 10000, 1000000]:
            assert int(run(str(n), binary=cli)) == n * (n + 1) * (2 * n + 1) // 6
        for bad in ["-1", "1000001", "999999999999999999999", "not-a-number"]:
            run(bad, binary=cli, status=2)
        run("1", "2", binary=cli, status=2)
        service = built["service"]
        for bad in ["-1", "65536", "invalid"]:
            run(bad, binary=service, status=2)
        if not opts.skip_listener:
            check_service(service)

        # Exercise cli-stream and verified-model binaries
        stream_res = subprocess.run([built["cli-stream"], "--match", "ok"], input="ok 1\nskip\nok 2\n",
                                    capture_output=True, text=True, check=True, timeout=15)
        assert json.loads(stream_res.stdout) == {"lines": 3, "matched": 2, "bytes": 12}
        vm_ok = json.loads(run(binary=built["verified-model"]))
        assert vm_ok["ok"] is True and vm_ok["states_visited"] > 0
        vm_bug = json.loads(run("--plant-bug", binary=built["verified-model"], status=1))
        assert vm_bug["ok"] is False and vm_bug["violation"]

        # Compile a real consumer of the generated library.
        dst = root / "consumer"
        run("init", dst)
        run("add", "demo_lib", "--path", "../nested/demo-lib", "-C", dst)
        (dst / "src/main.swt").write_text("""module consumer.main
use demo_lib (bounds)
fn main() {
  var values: List[Int] = List.empty()
  (inout values).push(14)
  let (x, y) = bounds(values).unwrap_or((0, 0))
  assert x == 14 && y == 14
}
""")
        run("run", dst)

        # Names are sanitized into a single module identifier.
        for name in ["module", "std", "if", "1 sample", 'odd"quote']:
            run("init", name, "--template", "lib")
            run("test", name)
        run("init", "child/../escape", "--template", "lib", status=2)
        assert not (root / "child").exists() and not (root / "escape").exists()
        safe = root / "safe"
        safe.mkdir()
        (safe / ".gitignore").write_text("keep\n")
        run("init", safe, "--template", "service")
        assert (safe / ".gitignore").read_text() == "keep\n"

        outside = root / "outside"
        outside.mkdir()
        sentinel = outside / "data"
        sentinel.write_text("keep")
        (root / "link").symlink_to(outside, target_is_directory=True)
        run("init", "link/new", "--template", "lib", status=2)
        run("init", "link", status=2)
        for leaf in ["src", "src/main.swt", "src/lib.swt", "sweat.json", ".gitignore"]:
            project = root / ("linked-" + leaf.replace("/", "-"))
            node = project / leaf
            node.parent.mkdir(parents=True)
            node.symlink_to(outside if leaf == "src" else sentinel)
            run("init", project, "--template", "cli", status=2)
            assert node.is_symlink() and sentinel.read_text() == "keep"
            assert not (project / "sweat.json").exists() or leaf == "sweat.json"
        assert list(outside.iterdir()) == [sentinel]
        for mode in ["regular", "hardlink", "fifo"]:
            project = root / mode
            (project / "src").mkdir(parents=True)
            target = project / "src/main.swt"
            if mode == "fifo":
                os.mkfifo(target)
            elif mode == "regular":
                target.write_text("keep")
            else:
                os.link(sentinel, target)
            run("init", project, status=2)
            assert not (project / "sweat.json").exists()
            if mode != "fifo":
                assert target.read_text() == "keep"

        def create(template):
            return subprocess.run([compiler, "init", "race", "--template", template], cwd=root,
                                  capture_output=True, timeout=10).returncode

        with ThreadPoolExecutor(max_workers=4) as pool:
            assert sorted(pool.map(create, ["lib", "service", "hello", "cli"])) == [0, 2, 2, 2]
        run("check", "race")
        assert len(list((root / "race/src").iterdir())) == 1
        live = "skipped" if opts.skip_listener else "passed"
        print(f"templates passed {count} CLI checks and concurrent creation, HTTP listener {live}")


if __name__ == "__main__":
    main()
