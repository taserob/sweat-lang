"""Replace only the binaries in the normalized SDK after native ad-hoc signing."""
import gzip
import os
from pathlib import Path
import sys
import tarfile
import tempfile

from sdk_parity import _safe_relative


def repack(source, binaries, output):
    if source.name != output.name or not source.name.endswith("-macos-aarch64.tar.gz"):
        raise ValueError("expected matching macOS SDK archive names")
    root = source.name.removesuffix(".tar.gz")
    prefix = root + "/bin/"
    pending = {prefix + p.name: p for p in binaries.iterdir()}
    if binaries.is_symlink() or not pending or any(p.is_symlink() or not p.is_file() for p in pending.values()):
        raise ValueError("expected a directory of signed executables")
    with tempfile.TemporaryDirectory(dir=output.parent) as staging:
        staged = Path(staging) / output.name
        _write_archive(source, root, prefix, pending, staged)
        # Publish only a complete archive, without replacing an existing one.
        os.link(staged, output)


def _write_archive(source, root, prefix, pending, staged):
    seen = set()
    with tarfile.open(source, "r:gz") as src, staged.open("xb") as raw, \
            gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as compressed, \
            tarfile.open(fileobj=compressed, mode="w|") as dst:
        for member in src:
            _safe_relative(member.name, member.name)
            if member.name in seen or member.name.split("/", 1)[0] != root:
                raise ValueError(f"duplicate or unexpected entry: {member.name}")
            seen.add(member.name)
            if member.isdir():
                dst.addfile(member)
            elif not member.isfile():
                raise ValueError(f"invalid archive entry: {member.name}")
            elif member.name.startswith(prefix):
                signed = pending.pop(member.name, None)
                if signed is None or not member.mode & 0o111:
                    raise ValueError(f"missing signed binary or invalid mode: {member.name}")
                member.size = signed.stat().st_size
                with signed.open("rb") as data:
                    dst.addfile(member, data)
            else:
                with src.extractfile(member) as data:
                    dst.addfile(member, data)
        if pending:
            raise ValueError(f"extra signed binaries: {sorted(pending)}")


if __name__ == "__main__":
    repack(*(Path(arg) for arg in sys.argv[1:]))
