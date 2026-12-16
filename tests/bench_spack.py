#!/usr/bin/env python3
"""Measure process launch through OCI tar creation using a preloaded Alpine layout."""

import argparse
from datetime import datetime, timezone
import hashlib
import io
import json
import math
import os
from pathlib import Path
import platform
import random
import statistics
import subprocess
import tarfile
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build"
SPACK = BUILD / "spack"
WARMUPS = 2
SEED = 2026
RECIPE = """FROM alpine AS builder
WORKDIR /work
COPY source .
RUN mkdir -p /out && cat source > /out/result
RUN cat source >> /out/result
FROM scratch
COPY --from=builder /out/ /site/
"""


def digest(data):
    return hashlib.sha256(data).hexdigest()


def checked_layer(blob):
    """Independently verify one manifest and all its referenced OCI blobs."""
    with tarfile.open(fileobj=io.BytesIO(blob)) as archive:
        def read(desc):
            name = "blobs/" + desc["digest"].replace(":", "/")
            raw = archive.extractfile(name).read()
            assert len(raw) == desc["size"] and "sha256:" + digest(raw) == desc["digest"]
            return raw

        index = json.load(archive.extractfile("index.json"))
        assert len(index["manifests"]) == 1
        manifest = json.loads(read(index["manifests"][0]))
        config = json.loads(read(manifest["config"]))
        assert len(manifest["layers"]) == 1
        layer = read(manifest["layers"][0])
        assert config["rootfs"]["diff_ids"] == ["sha256:" + digest(layer)]
    with tarfile.open(fileobj=io.BytesIO(layer)) as fs:
        return {t.name.lstrip("/"): fs.extractfile(t).read() for t in fs if t.isfile()}


def fixtures(tmp):
    for folder in ("small", "many", "single", "large", "alpine"):
        (tmp / folder).mkdir()
    hello = tmp / "small/hello"
    subprocess.run([BUILD / "sweat-stage2", "build", "examples/hello", "--release", "--strip",
                    "-o", hello], cwd=ROOT, check=True)
    recipe = (ROOT / "apps/spack/examples/Dockerfile").read_bytes()
    (tmp / "small/Dockerfile").write_bytes(recipe)
    files = tmp / "many/files"
    files.mkdir()
    with (tmp / "single/asset").open("wb") as combined:
        for i in range(1000):
            block = i.to_bytes(4, "little") * 1024
            (files / f"{i:04d}").write_bytes(block)
            combined.write(block)
    (tmp / "many/Dockerfile").write_text("FROM scratch\nCOPY files/ /files/\n")
    (tmp / "large/asset").write_bytes(bytes(range(256)) * 65536)
    for folder in ("single", "large"):
        (tmp / folder / "Dockerfile").write_text("FROM scratch\nCOPY asset /asset\n")
    (tmp / "alpine/source").write_text("benchmark\n")
    (tmp / "alpine/Dockerfile").write_text(RECIPE)


def verify(tmp, name, folder, blob):
    files = checked_layer(blob)
    if folder == "alpine":
        assert files == {"site/result": b"benchmark\nbenchmark\n"}
    elif folder == "small":
        expected = {"hello": (tmp / "small/hello").read_bytes()}
        if name == "scratch":
            expected["etc/greeting"] = b"Hello\n"
        assert files == expected
    elif folder == "many":
        assert files == {f"files/{i:04d}": i.to_bytes(4, "little") * 1024 for i in range(1000)}
    else:
        assert files == {"asset": (tmp / folder / "asset").read_bytes()}


def benchmark(tmp, base, runs):
    fixtures(tmp)
    env = dict(os.environ, SPACK_STORE=str(tmp / "store"))
    alpine = ["build", "--runner=bwrap", "--base", f"alpine={base}"]
    # All cases write a new archive on every iteration. Only the two isolated
    # commands in the last workload may use a cached filesystem change.
    cases = {
        "pack": ("small", ["pack", "hello"], 0),
        "scratch": ("small", ["build"], 0),
        "single": ("single", ["build"], 0),
        "many": ("many", ["build"], 0),
        "large": ("large", ["build"], 0),
        "uncached": ("alpine", alpine + ["--no-cache"], 0),
        "cached": ("alpine", alpine, 2),
    }
    results = {name: {"times_ms": []} for name in cases}
    rng = random.Random(SEED)
    artifact = tmp / "image.tar"
    for run in range(-WARMUPS, runs):
        order = list(cases)
        rng.shuffle(order)
        for name in order:
            folder, opts, hits = cases[name]
            cmd = [SPACK, *opts, "-o", artifact]
            if opts[0] == "build":
                cmd.append(".")
            start = time.perf_counter_ns()
            proc = subprocess.run(cmd, cwd=tmp / folder, env=env, capture_output=True, timeout=60)
            elapsed = (time.perf_counter_ns() - start) / 1e6
            if proc.returncode:
                raise SystemExit(f"{name} failed: {proc.stderr.decode(errors='replace')}")
            if run >= 0:
                assert proc.stderr.count(b"cached RUN") == hits, (name, proc.stderr)
            blob = artifact.read_bytes()
            artifact.unlink()
            result = results[name]
            sha = digest(blob)
            if "sha256" not in result:
                verify(tmp, name, folder, blob)
                result.update(sha256=sha, archive_bytes=len(blob))
            assert sha == result["sha256"], f"{name} changed between runs"
            if run >= 0:
                result["times_ms"].append(elapsed)
    assert results["uncached"]["sha256"] == results["cached"]["sha256"]
    for name, result in results.items():
        values = sorted(result["times_ms"])
        result.update(median_ms=statistics.median(values), p95_ms=values[math.ceil(.95 * runs) - 1])
        print(f"{name:10s}  {result['median_ms']:8.3f} ms median  {result['p95_ms']:8.3f} ms p95"
              f"  {result['archive_bytes']:10,d} bytes")
    return results, (tmp / "small/hello").stat().st_size


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--alpine", type=Path, default=os.getenv("SPACK_TEST_ALPINE"),
                        help="local native Alpine layout, or set SPACK_TEST_ALPINE")
    parser.add_argument("--runs", type=int, default=21)
    parser.add_argument("--output", type=Path, default=BUILD / "spack-benchmark.json")
    args = parser.parse_args()
    if not __debug__ or args.runs < 1:
        parser.error("enable assertions and specify at least one measured run")
    if not args.alpine or not (args.alpine / "index.json").is_file():
        parser.error('provide a local layout, e.g. --alpine "$(build/spack pull alpine:3.22)"')
    index = json.loads((args.alpine / "index.json").read_text())
    if len(index["manifests"]) != 1:
        parser.error("use a single-platform native Alpine layout")
    rev = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, capture_output=True)
    cpu = next((s.split(":", 1)[1].strip() for s in Path("/proc/cpuinfo").read_text().splitlines()
                if s.startswith("model name")), platform.machine())
    with tempfile.TemporaryDirectory(dir=BUILD) as work:
        results, hello = benchmark(Path(work), args.alpine.resolve(), args.runs)
    report = dict(schema="sweat.spack/1", date=datetime.now(timezone.utc).date().isoformat(),
                  cpu=cpu, arch=platform.machine(), kernel=platform.release(), commit=rev.stdout.strip(),
                  executable_sha256=digest(SPACK.read_bytes()), executable_bytes=SPACK.stat().st_size,
                  hello_bytes=hello, rounds=args.runs, warmup=WARMUPS, seed=SEED,
                  alpine_manifest=index["manifests"][0]["digest"], cases=results)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(f"Saved verified results to {args.output}")


if __name__ == "__main__":
    main()
