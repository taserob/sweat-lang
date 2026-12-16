"""Functional and optional timing checks for build/star against GNU tar."""
import argparse
import io
from pathlib import Path
import statistics
import subprocess
import tarfile
import tempfile
import time

STAR = str(Path(__file__).resolve().parents[1] / "build/star")


def run(root, *args, data=b"", fail=False, tool=STAR):
    result = subprocess.run([tool, *args], cwd=root, input=data,
                            capture_output=True, timeout=30)
    assert result.returncode == (2 if fail else 0), (args, result.returncode, result.stderr)
    if fail:
        assert result.stderr
    return result.stdout


def snapshot(root):
    return {str(path.relative_to(root)): None if path.is_dir() else path.read_bytes()
            for path in root.rglob("*")}


def member(name, kind=tarfile.REGTYPE):
    blob = io.BytesIO()
    with tarfile.open(fileobj=blob, mode="w") as archive:
        record = tarfile.TarInfo(name)
        record.type = kind
        record.linkname = "elsewhere" if kind != tarfile.REGTYPE else ""
        archive.addfile(record)
    return blob.getvalue()


def checks(root):
    assert b"Usage:" in run(root, "--help")
    assert b"star " in run(root, "--version")
    src = root / "src"
    (src / "sub dir/empty").mkdir(parents=True)
    (src / "sub dir/binary").write_bytes(bytes(range(256)) * 259)
    (src / ".dot").touch()
    (src / "run").write_bytes(b"#!/bin/sh\n")
    (src / "run").chmod(0o755)
    (src / ("x" * 105 + "é")).write_bytes(b"long")
    expected = snapshot(src)
    run(root, "-cf", "out.tar", "src")
    archive = (root / "out.tar").read_bytes()
    assert archive == run(root, "-c", "-f", "-", "src")
    assert run(root, "-tf", "out.tar") == run(root, "-tf", "out.tar", tool="tar")
    external = run(root, "-cf", "-", "src", tool="tar")
    assert run(root, "-t", data=external) == run(root, "-tf", "-", data=external, tool="tar")
    for index, (tool, data) in enumerate([("tar", archive), (STAR, external), (STAR, archive)]):
        dest = root / str(index)
        dest.mkdir()
        run(root, "-xf", "-", "-C", dest, data=data, tool=tool)
        assert snapshot(dest / "src") == expected
        assert (dest / "src/run").stat().st_mode & 0o100
    dest = root / "flat"
    dest.mkdir()
    run(root, "-x", "-C", dest, data=run(root, "-c", "-C", "src", "."))
    assert snapshot(dest) == expected

    empty = root / "out"
    empty.mkdir()
    for option in ("--max-bytes", "--max-entries"):
        run(root, "-x", "-C", empty, option, "1", data=archive, fail=True)
        assert not list(empty.iterdir())
    for bad in (archive[:-512], b"", b"x" + archive[1:], member("../escape"),
                member(str(root / "escape")), member("sym", tarfile.SYMTYPE),
                member("hard", tarfile.LNKTYPE), member("dev", tarfile.FIFOTYPE)):
        run(root, "-x", "-C", empty, data=bad, fail=True)
        assert not list(empty.iterdir())
    assert not (root / "escape").exists()
    (empty / "link").symlink_to(root)
    run(root, "-x", "-C", empty, data=member("link/escape"), fail=True)
    assert not (root / "escape").exists()
    run(root, "-c", "out/link", fail=True)
    (empty / "same").write_bytes(b"keep")
    run(root, "-x", "-C", empty, data=member("same"), fail=True)
    assert (empty / "same").read_bytes() == b"keep"
    for args in (["-cf", "out.tar", "src"], ["-c", "missing"], ["-cf"], ["-ct"], ["-x", "extra"]):
        run(root, *args, fail=True)
    assert (root / "out.tar").read_bytes() == archive
    for tool in ("tar", STAR):
        run(root, "-tf", "-", data=b"damaged", tool=tool, fail=True)


def bench(root):
    src = root / "project"
    for i in range(256):
        group = src / str(i % 16)
        group.mkdir(parents=True, exist_ok=True)
        (group / f"{i}.swt").write_bytes(b"// code\n" * 512)
    expected = snapshot(src)
    for tool in (STAR, "tar"):
        times = []
        for i in range(5):
            target = root / f"{Path(tool).name}-{i}"
            target.mkdir()
            start = time.perf_counter()
            run(root, "-cf", target / "data.tar", "project", tool=tool)
            run(root, "-xf", target / "data.tar", "-C", target, tool=tool)
            times.append((time.perf_counter() - start) * 1000)
            assert snapshot(target / "project") == expected
        print(f"{Path(tool).name} median create + extract {statistics.median(times):.2f} ms")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bench", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        checks(Path(tmp))
        print("star CLI checks passed")
        if args.bench:
            bench(Path(tmp))
