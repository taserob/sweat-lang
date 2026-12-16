#!/usr/bin/env python3
"""Build and verify offline OCI fixtures with independent Python readers."""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile

OCI = "application/vnd.oci.image."
TAR = OCI + "layer.v1.tar"
DOCKER_GZIP = "application/vnd.docker.image.rootfs.diff.tar.gzip"
RUNTIME = {
    "WorkingDir": "/app",
    "Entrypoint": ["/bin/start"],
    "Env": ["EXAMPLE=base"],
    "Labels": {"inherited": "yes"},
}


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def put(layout, media, data):
    if not isinstance(data, bytes):
        data = json.dumps(data).encode()
    spec = {"digest": sha(data), "size": len(data), "mediaType": media}
    (layout / "blobs" / "sha256" / spec["digest"][7:]).write_bytes(data)
    return spec


def read(layout, spec):
    data = (layout / "blobs" / "sha256" / spec["digest"][7:]).read_bytes()
    assert sha(data) == spec["digest"] and len(data) == spec["size"]
    return data


def archive(*entries, uid=42, gid=81, fmt=tarfile.PAX_FORMAT):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=fmt) as tar:
        for path, data in entries:
            item = tarfile.TarInfo(path)
            item.uid, item.gid = uid, gid
            if isinstance(data, tuple):
                item.type, item.linkname = data
                tar.addfile(item)
            else:
                item.size = len(data)
                tar.addfile(item, io.BytesIO(data))
    return out.getvalue()


def zstd(raw):
    # One uncompressed block in a single-segment Zstandard frame.
    assert 256 <= len(raw) < 65536
    return (b"\x28\xb5\x2f\xfd\x60" + (len(raw) - 256).to_bytes(2, "little")
            + (len(raw) * 8 + 1).to_bytes(3, "little") + raw)


def fixture(layout, layers, arch="amd64", diffs=None):
    (layout / "blobs" / "sha256").mkdir(parents=True, exist_ok=True)
    (layout / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
    if diffs is None:
        diffs = [sha(raw) for raw, _, _ in layers]
    config = put(layout, OCI + "config.v1+json", {
        "architecture": arch, "os": "linux", "config": RUNTIME,
        "rootfs": {"type": "layers", "diff_ids": diffs},
    })
    manifest = put(layout, OCI + "manifest.v1+json", {
        "schemaVersion": 2, "config": config,
        "layers": [put(layout, media, data) for _, media, data in layers],
    })
    platform = {"os": "linux", "architecture": "amd64"}
    wrong = dict(manifest, platform=dict(platform, architecture="arm64"), digest=sha(b"other"))
    index = {"schemaVersion": 2, "manifests": [wrong, dict(manifest, platform=platform)]}
    (layout / "index.json").write_text(json.dumps(index))
    return index


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path, nargs="?", default=Path("build/spack"))
    binary = parser.parse_args().binary.resolve()
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        base = root / "base"
        context = root / "project"
        context.mkdir()
        (context / "input").write_bytes(b"payload")
        env = dict(os.environ, SPACK_STORE=str(root / "store"), PATH="")

        def run(*args, error=""):
            result = subprocess.run([binary, *args, "--platform", "linux/amd64"],
                                    env=env, cwd=root, capture_output=True, timeout=10)
            if error:
                assert result.returncode == 2 and error.encode() in result.stderr, (args, result)
            else:
                assert result.returncode == 0, (args, result)

        def build(name, dockerfile):
            out = root / name
            (context / "Dockerfile").write_text(dockerfile)
            run("build", "-o", out, "--base", f"local={base}", context)
            ref = json.loads((out / "index.json").read_text())["manifests"][0]
            manifest = json.loads(read(out, ref))
            config = json.loads(read(out, manifest["config"]))
            return config, [read(out, layer) for layer in manifest["layers"]]

        first = archive(("./app/lower", b"keep"), ("app/dir/file", b"delete"),
                        ("app/opaque/hidden", b"delete"), ("app/old", b"delete"),
                        ("bin/start", b"executable"), ("app/hard", (tarfile.LNKTYPE, "bin/start")),
                        ("app/sym", (tarfile.SYMTYPE, "../bin/start")))
        second = archive(("app/opaque/new", b"added"), ("app/opaque/.wh..wh..opq", b""),
                         ("app/.wh.dir", b""), ("app/.wh.old", b""), uid=4_194_304, gid=456)
        third = archive(("app/last", b"top"), uid=55, gid=4_194_304, fmt=tarfile.GNU_FORMAT)
        layers = [(first, DOCKER_GZIP, gzip.compress(first)), (second, TAR + "+zstd", zstd(second)),
                  (third, TAR, third)]
        index = fixture(base, layers)
        run("inspect", base)
        config, blobs = build("child", "FROM local\nCOPY input .\n")
        assert config["config"] == RUNTIME
        assert blobs[:-1] == [payload for _, _, payload in layers]
        assert config["rootfs"]["diff_ids"] == [sha(first), sha(second), sha(third), sha(blobs[-1])]
        with tarfile.open(fileobj=io.BytesIO(blobs[-1])) as delta:
            assert delta.extractfile("app/input").read() == b"payload"

        _, copied = build("copied", "FROM local AS source\nFROM scratch\nCOPY --from=source /app /snapshot/\n")
        assert len(copied) == 1
        with tarfile.open(fileobj=io.BytesIO(copied[0])) as merged:
            files = {item.name: merged.extractfile(item).read() for item in merged if item.isfile()}
            assert files == {"snapshot/lower": b"keep", "snapshot/last": b"top",
                             "snapshot/opaque/new": b"added", "snapshot/hard": b"executable"}, files
            assert merged.getmember("snapshot/sym").linkname == "../bin/start"
            for path, owner in [("hard", (42, 81)), ("opaque/new", (4_194_304, 456)),
                                ("last", (55, 4_194_304))]:
                item = merged.getmember("snapshot/" + path)
                assert (item.uid, item.gid) == owner, (path, item.uid, item.gid)

        # Even correctly hashed blobs must match the selected platform, tar
        # paths and ordered list of uncompressed layer IDs.
        fixture(base, layers, arch="arm64")
        run("inspect", base, error="linux/amd64")
        fixture(base, layers, diffs=[sha(first), sha(first), sha(third)])
        run("inspect", base, error="diff ID")
        fixture(base, layers, diffs=[])
        run("inspect", base, error="layer count")
        for bad, error in [
            (archive(("../outside", b"no")), "path"),
            (archive(("file", b"one"), ("./file", b"two")), "duplicate"),
            (archive(("link", (tarfile.SYMTYPE, "/")), ("link/file", b"no")), "directory"),
            (archive((".wh.foo", b"not empty")), "whiteout"),
            (third[:-1], "truncated"),
            (third + first, "trailing data"),
        ]:
            fixture(base, [(bad, TAR, bad)])
            run("inspect", base, error=error)

        fixture(base, layers)
        layer = base / "blobs" / "sha256" / sha(third)[7:]
        layer.write_bytes(bytes(len(third)))
        run("inspect", base, error="digest")
        layer.unlink()
        outside = root / "outside"
        outside.write_bytes(third)
        layer.symlink_to(outside)
        run("inspect", base, error="regular base file")
        index["manifests"][1]["size"] += 1
        (base / "index.json").write_text(json.dumps(index))
        run("inspect", base, error="size")
        index["manifests"][1]["digest"] = "sha256:" + "../" + "a" * 61
        (base / "index.json").write_text(json.dumps(index))
        run("inspect", base, error="SHA-256")
    print("spack base verification, inheritance and merged layers passed")


if __name__ == "__main__":
    main()
