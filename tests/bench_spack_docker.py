#!/usr/bin/env python3
"""Paired Linux/amd64 OCI exports. Preload pins with spack pull or pass --pull."""
import argparse
from datetime import datetime, timezone
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import secrets
import statistics
import subprocess
import tarfile
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]
SPACK = ROOT / "build/spack"
RECIPES = {
    "alpine": '''FROM alpine:3.22@sha256:9db2934886712d877c932e07249c75a59e6ca27adfbccc05261987a17bef2d63
COPY payload /test.sh
RUN sh -n /test.sh
CMD ["sh","/test.sh"]
''',
    "busybox": '''FROM busybox:1.37@sha256:aa0fa572d0630601cc88d8f42cd617c4703cef2448bef4a1dbfdcd7c64c39e8a
COPY payload /test.sh
RUN sh -n /test.sh
CMD ["sh","/test.sh"]
''',
    "caddy": '''FROM caddy:2-alpine@sha256:fc9cbc100585871d18d4e451cca7021785c90a7006087427ae5ceb3e4efe6424
RUN --network=none caddy version
COPY payload /usr/share/caddy/index.html
''',
    "httpd": '''FROM httpd:2.4-alpine@sha256:2fa9a1c520a1ac027b0d1b7fa643adf1a0e379377707380edddecc5c00e02ac6
RUN --network=none httpd -t
COPY payload /usr/local/apache2/htdocs/index.html
''',
    "nginx": '''FROM nginx:stable-alpine@sha256:e34b30a4e3653605a212b827a52133b54fb40b187547e5899ecd5f0cbe5f9e90
RUN --network=none nginx -t
COPY payload /usr/share/nginx/html/index.html
''',
    "node": '''FROM node:22-alpine@sha256:b68355f52e69a1401b0dfa53f8655f4fe906cf92729e6a5a4b25966de109c975
WORKDIR /app
COPY payload main.js
RUN node --check main.js
CMD ["node","main.js"]
''',
    "postgres": '''FROM postgres:17-alpine@sha256:a14efa697bb582f59212a4f2005ba9429e8d5d1211c0473420c5355b81413006
RUN postgres --version
COPY payload /docker-entrypoint-initdb.d/bench.sql
''',
    "python": '''FROM python:3.13-slim@sha256:e123d49d13f666b842ae2b925bf30703910481c67c89edc0a6b42e09d2b2168d
WORKDIR /app
COPY payload main.py
RUN python -m py_compile main.py
CMD ["python","main.py"]
''',
    "redis": '''FROM redis:7-alpine@sha256:e4ee3e03ce8f75471f40937a7c6b2b0e500390b6812fcdf5cb32c01295ded446
RUN redis-server --version
COPY payload /usr/local/etc/redis/bench.conf
CMD ["redis-server","/usr/local/etc/redis/bench.conf"]
''',
    "ubuntu": '''FROM ubuntu:24.04@sha256:2cdbdced2e493da98397988c0b9d4da21e8d4e4294a9bda51ee17d2df95e246a
COPY payload /test.sh
RUN sh -n /test.sh
CMD ["sh","/test.sh"]
''',
}


def payload(name, key):
    path = {
        "redis": "usr/local/etc/redis/bench.conf", "postgres": "docker-entrypoint-initdb.d/bench.sql",
        "python": "app/main.py", "node": "app/main.js", "httpd": "usr/local/apache2/htdocs/index.html",
        "caddy": "usr/share/caddy/index.html", "nginx": "usr/share/nginx/html/index.html",
    }.get(name, "test.sh")
    text = {
        "redis": f'dbfilename {key}.rdb\nsave ""', "postgres": f"SELECT '{key}';",
        "node": f'console.log("{key}")', "python": f'print("{key}")',
        "alpine": f"echo {key}", "ubuntu": f"echo {key}", "busybox": f"echo {key}",
    }.get(name, key)
    return path, (text + "\n").encode()


MAPPED = {"nginx"}
NGINX_DIRS = {f"var/cache/nginx/{kind}_temp" for kind in ("client", "fastcgi", "proxy", "scgi", "uwsgi")}


def check(layout, path, expected, known, name):
    def read(d):
        algo, sha = d["digest"].split(":")
        assert algo == "sha256" and len(sha) == 64 and sha.isalnum()
        raw = (layout / "blobs/sha256" / sha).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == sha and len(raw) == d["size"]
        return raw

    assert json.loads((layout / "oci-layout").read_bytes())["imageLayoutVersion"] == "1.0.0"
    index = json.loads((layout / "index.json").read_bytes())
    manifest = json.loads(read(index["manifests"][0]))
    config = json.loads(read(manifest["config"]))
    assert (config["architecture"], config["os"]) == ("amd64", "linux")
    diffs = config["rootfs"]["diff_ids"]
    assert len(diffs) == len(manifest["layers"])
    content = None
    cache_dirs = {}
    for d, diff in zip(manifest["layers"], diffs):
        blob = layout / "blobs" / d["digest"].replace(":", "/")
        stat = blob.stat()
        key = (d["digest"], diff, stat.st_ino, stat.st_ctime_ns, stat.st_size)
        if key not in known:
            raw = read(d)
            if raw[:2] == b"\x1f\x8b":
                raw = gzip.decompress(raw)
            assert diff == "sha256:" + hashlib.sha256(raw).hexdigest()
            found, owners = None, {}
            with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
                for item in archive:
                    filename = item.name.removeprefix("./")
                    if name == "nginx" and filename in NGINX_DIRS:
                        owners[filename] = (item.isdir(), item.uid, item.gid, item.mode)
                    if filename == path:
                        found = archive.extractfile(item).read()
            known[key] = found, owners
        found, owners = known[key]
        cache_dirs.update(owners)
        if found is not None:
            content = found
    if name == "nginx":
        assert cache_dirs == {d: (True, 101, 0, 0o700) for d in NGINX_DIRS}, cache_dirs
    assert content == expected, (path, content, expected)
    return [config["config"].get(k) or None for k in ("Cmd", "Entrypoint", "WorkingDir", "User", "Env")]


def run_case(root, name, rounds, index, env):
    ctx = root / "context"
    ctx.mkdir(parents=True)
    (ctx / "Dockerfile").write_text(RECIPES[name])
    runner = "bwrap-mapped" if name in MAPPED else "bwrap"
    commands = {
        "spack": [SPACK, "build", f"--runner={runner}", "-o", root / "spack"],
        "docker": ["docker", "buildx", "build", "--network=none", "--provenance=false",
                   "--output", f"type=oci,tar=false,dest={root / 'docker'}"],
    }
    known, results = {}, {}
    for phase in ("warmup", "unchanged", "edit", "no_cache"):
        pairs = []
        for i in range(1 if phase == "warmup" else rounds):
            if phase != "unchanged":
                path, data = payload(name, phase + secrets.token_hex(i + 16))
                (ctx / "payload").write_bytes(data)
            order = list(commands)[::1 if (index + i) % 2 else -1]
            sample = {"first": order[0]}
            flags = ["--no-cache"] if phase == "no_cache" else []
            for tool in order:
                cmd = commands[tool] + flags + ["--platform", "linux/amd64", "-t", f"spack-bench:{name}", ctx]
                start = time.perf_counter_ns()
                proc = subprocess.run(cmd, env=env, capture_output=True, timeout=300)
                sample[tool] = round((time.perf_counter_ns() - start) / 1e6, 3)
                if proc.returncode:
                    raise RuntimeError(f"{tool} {name} {phase}: {proc.stderr.decode()[-600:]}")
                if tool == "spack":
                    hit = b"cached RUN" in proc.stderr
                    sample["run_cached"] = hit
                    if phase != "warmup":
                        assert hit == (phase == "unchanged" or (phase == "edit" and
                                       RECIPES[name].index("RUN ") < RECIPES[name].index("COPY ")))
            a, b = [check(root / tool, path, data, known, name) for tool in commands]
            assert a == b, (name, a, b)
            pairs.append(sample)
        if phase != "warmup":
            results[phase] = pairs
            print(name, phase, *(round(statistics.median(s[k] for s in pairs), 3)
                                 for k in commands), flush=True)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rounds", type=int, default=6)
    parser.add_argument("--pull", action="store_true")
    parser.add_argument("--output", type=Path, default=ROOT / "build/spack-docker.json")
    parser.add_argument("--case", action="append", choices=RECIPES)
    args = parser.parse_args()
    if not __debug__:
        parser.error("enable assertions for output verification")
    if not 1 <= args.rounds <= 100:
        parser.error("rounds must be between 1 and 100")
    env = dict(os.environ, OTEL_TRACES_EXPORTER="none")
    report = {
        "commit": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
        "measured": datetime.now(timezone.utc).isoformat(), "kernel": platform.release(),
        "docker": subprocess.check_output(["docker", "version", "--format", "{{.Server.Version}}"], text=True).strip(),
        "buildx": subprocess.check_output(["docker", "buildx", "version"], text=True).strip(),
        "spack_sha256": hashlib.sha256(SPACK.read_bytes()).hexdigest(),
        "rounds": args.rounds, "mapped": sorted(MAPPED), "recipes": RECIPES, "cases": {}, "failed": [],
    }
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as tmp:
        for i, name in enumerate(args.case or RECIPES):
            if args.pull:
                subprocess.run([SPACK, "pull", RECIPES[name].split()[1]], check=True, env=env)
            try:
                report["cases"][name] = run_case(Path(tmp) / name, name, args.rounds, i, env)
            except RuntimeError as exc:
                print(exc, flush=True)
                report["failed"].append(name)
            args.output.write_text(json.dumps(report, indent=2) + "\n")
    if report["failed"]:
        raise SystemExit("Incomplete cases: " + ", ".join(report["failed"]))


if __name__ == "__main__":
    main()
