#!/usr/bin/env python3
"""Check spack's deterministic OCI layouts and archives without a runtime."""

import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile


OCI = "application/vnd.oci.image."
TAG = "example.org/team/example:local"
PLATFORM = {"os": "linux", "architecture": "arm64"}


def verify(files, tag):
    """Follow every descriptor and check sizes, digests and layer order."""
    def read(ref, kind):
        assert ref["mediaType"] == OCI + kind
        data = files["blobs/" + ref["digest"].replace(":", "/")]
        assert len(data) == ref["size"]
        assert ref["digest"] == "sha256:" + hashlib.sha256(data).hexdigest()
        return data

    assert json.loads(files["oci-layout"]) == {"imageLayoutVersion": "1.0.0"}
    index = json.loads(files["index.json"])
    assert index["schemaVersion"] == 2 and index["mediaType"] == OCI + "index.v1+json"
    ref, = index["manifests"]
    assert ref["platform"] == PLATFORM
    manifest = json.loads(read(ref, "manifest.v1+json"))
    assert manifest["schemaVersion"] == 2 and ref["mediaType"] == manifest["mediaType"]
    config = json.loads(read(manifest["config"], "config.v1+json"))
    assert ref["annotations"]["org.opencontainers.image.ref.name"] == (tag or manifest["config"]["digest"])
    assert all(config[k] == v for k, v in PLATFORM.items())
    ids = [item["digest"] for item in manifest["layers"]]
    assert config["rootfs"] == {"type": "layers", "diff_ids": ids}
    return [read(item, "layer.v1.tar") for item in manifest["layers"]]


def unpack(raw):
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        assert len(set(archive.getnames())) == len(archive.getnames())
        assert all(m.mtime == m.uid == m.gid == 0 for m in archive)
        return {m.name: archive.extractfile(m).read() for m in archive if m.isfile()}


def check(exe, root):
    context = root / "project"
    context.mkdir()
    store = root / "store"
    layout = root / "output" / "layout"
    archive = root / "output" / "image.tar"
    recipe = context / "Dockerfile"
    data = bytes(range(256)) * 1513
    (context / "payload").write_bytes(data)
    filename = "π" + "x" * 115
    recipe.write_text(f"""FROM scratch
COPY --chown=65535:16002300 --chmod=0000 payload /opt/{filename}
COPY --chown=42:8 payload /tmp/old/file
COPY payload /tmp/file
""")

    def build(*args, fail=False):
        proc = subprocess.run([exe, "build", "--platform", "linux/arm64", *args, context],
                              env={"SPACK_STORE": str(store), "PATH": ""}, cwd=root,
                              capture_output=True, timeout=15)
        if fail:
            assert proc.returncode > 0 and not proc.stdout, (args, proc)
        else:
            assert proc.returncode == 0, (args, proc.stderr)
        return proc.stdout

    raw = build("-t", TAG, "-o", "type=oci,dest=-")
    build("-t", TAG, "-o", archive)
    assert raw == archive.read_bytes()
    files = unpack(raw)
    layer, = verify(files, TAG)
    with tarfile.open(fileobj=io.BytesIO(layer)) as entries:
        info = entries.getmember("opt/" + filename)
        assert (info.uid, info.gid, info.mode) == (65535, 16002300, 0)
        assert entries.extractfile(info).read() == data
        assert all(m.mtime == 0 and not m.name.startswith("/") for m in entries)
        assert entries.getnames() == sorted(set(entries.getnames()))

    def cached(*extra):
        build("-t", TAG, "-o", layout, *extra)
        assert all((layout / name).read_bytes() == content for name, content in files.items())
        return {name: (layout / name).stat().st_ino for name in files}

    before = cached()
    assert cached() == before
    name = "blobs/sha256/" + hashlib.sha256(layer).hexdigest()
    (layout / name).write_bytes(layer[:-1] + b"!")
    repaired = cached()
    assert repaired[name] != before[name]
    assert cached("--no-cache")[name] != repaired[name]

    # Loading our own output and copying a PAX path must preserve large IDs.
    recipe.write_text(f"FROM base AS src\nFROM scratch\nCOPY --from=src /opt/{filename} /copy\n")
    copied, = verify(unpack(build("--base", f"base={layout}", "-o", "-")), "")
    with tarfile.open(fileobj=io.BytesIO(copied)) as entries:
        info = entries.getmember("copy")
        assert (info.uid, info.gid, info.mode) == (65535, 16002300, 0)
        assert entries.extractfile(info).read() == data

    recipe.write_text("FROM base\nRUN rm -rf /tmp/old && rm /tmp/file\n")
    derived = unpack(build("--base", f"base={layout}", "-o", "-"))
    inherited, removed = verify(derived, "")
    assert inherited == layer
    with tarfile.open(fileobj=io.BytesIO(removed)) as entries:
        assert sorted(entries.getnames()) == ["tmp/.wh.file", "tmp/.wh.old"]
        assert all(m.isfile() and m.size == 0 for m in entries)

    recipe.write_text("FROM scratch\n")
    assert verify(unpack(build("-o", "-")), "") == []
    build("-t", TAG)
    assert (store / "images" / TAG / "index.json").is_file()
    for invalid in ("../escape", "bad/../escape", "/absolute", "invalid tag"):
        build("-t", invalid, fail=True)

    # Refuse to traverse output symlinks or publish through a symlink leaf.
    outside = root / "outside"
    outside.mkdir()
    (root / "pointer").symlink_to(outside)
    build("-o", "pointer/layout", fail=True)
    layout_link = root / "layout-link"
    layout_link.mkdir()
    (layout_link / "blobs").symlink_to(outside)
    build("-o", layout_link, fail=True)
    assert not list(outside.iterdir())
    sentinel = outside / "marker"
    sentinel.write_bytes(b"untouched")
    (root / "link.tar").symlink_to(sentinel)
    build("-o", "link.tar", fail=True)
    assert sentinel.read_bytes() == b"untouched"
    for name in ("index.json", "oci-layout"):
        (outside / name).write_bytes(b"unrelated")
        build("-o", outside, fail=True)
        assert (outside / name).read_bytes() == b"unrelated"


if __name__ == "__main__":
    binary = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("build/spack")
    with tempfile.TemporaryDirectory() as tmpdir:
        check(binary.resolve(), Path(tmpdir))
    print("spack OCI output checks passed")
