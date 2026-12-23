#!/usr/bin/env python3
"""SWT fast92: streaming `star -t` over uncompressed tar files.

List mode over a regular uncompressed .tar must stream 512-byte headers
and skip payloads by offset instead of reading the whole archive into
memory. Compressed archives, stdin, and extraction keep the buffered
path. Output (plain and -tv verbose) must match GNU tar exactly, and
validation (checksum, truncation, end markers, PAX/GNU long names)
must reject the same archives the buffered reader rejected.
"""
import io
import os
import shutil
import statistics
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STAR = str(ROOT / "build/star")
UTC = dict(os.environ, TZ="UTC")


def run(root, *args, data=b"", fail=False, tool=STAR, env=None):
    result = subprocess.run([tool, *args], cwd=root, input=data,
                            capture_output=True, timeout=60,
                            env=env or os.environ)
    status = 2 if fail else 0
    assert result.returncode == status, (args, result.returncode, result.stderr[:400])
    if fail:
        assert result.stderr, args
    return result


def gnu_list(root, archive, verbose=False, extra=()):
    args = ["-tv" if verbose else "-t", *extra]
    return run(root, *args, "-f", str(archive), tool="tar", env=UTC).stdout


def fix_header_checksum(block: bytearray) -> bytes:
    block[148:156] = b"        "
    total = sum(block[:512])
    block[148:156] = ("%06o\0 " % total).encode()
    return bytes(block[:512])


def craft(root, name, entries, fmt=tarfile.USTAR_FORMAT):
    """entries: (TarInfo, bytes|None) written with python tarfile."""
    path = root / name
    with tarfile.open(path, "w", format=fmt) as archive:
        for info, data in entries:
            archive.addfile(info, io.BytesIO(data) if data is not None else None)
    return path


def info(name, size=0, mode=0o644, mtime=1577934245, typ=tarfile.REGTYPE,
         uid=0, gid=0, uname="root", gname="wheel", linkname=""):
    record = tarfile.TarInfo(name)
    record.size = size
    record.mode = mode
    record.mtime = mtime
    record.type = typ
    record.uid, record.gid = uid, gid
    record.uname, record.gname = uname, gname
    record.linkname = linkname
    return record


def checks(root):
    assert Path(STAR).exists(), "build/star missing"

    # --- regular files, nested dirs, empty file, binary content ---
    src = root / "tree"
    (src / "a/b/c").mkdir(parents=True)
    (src / "a/b/c/deep.txt").write_bytes(b"deep\n")
    (src / "a/top.bin").write_bytes(bytes(range(256)) * 40)
    (src / "empty").touch()
    (src / ".hidden").write_bytes(b"h")
    run(root, "-cf", "tree.tar", "tree")
    archive = root / "tree.tar"
    expected = run(root, "-tf", "tree.tar", tool="tar").stdout
    assert run(root, "-tf", "tree.tar").stdout == expected
    # verbose file listing matches GNU exactly (TZ=UTC for both)
    assert run(root, "-tvf", "tree.tar", env=UTC).stdout == gnu_list(root, archive, verbose=True)
    # stdin (buffered path) plain + verbose agree with GNU
    blob = archive.read_bytes()
    assert run(root, "-tf", "-", data=blob).stdout == expected
    assert run(root, "-tvf", "-", data=blob, env=UTC).stdout == \
        run(root, "-tvf", "-", data=blob, tool="tar", env=UTC).stdout
    # verbose dates honor TZ like GNU tar (named zone and POSIX fixed form)
    for tz in ("America/New_York", "EST5"):
        env = dict(os.environ, TZ=tz)
        assert run(root, "-tvf", "tree.tar", env=env).stdout == \
            run(root, "-tvf", "tree.tar", tool="tar", env=env).stdout, tz
    # extraction from a regular file still round-trips
    dest = root / "out"
    dest.mkdir()
    run(root, "-xf", "tree.tar", "-C", "out")
    assert (dest / "tree/a/b/c/deep.txt").read_bytes() == b"deep\n"
    assert (dest / "tree/a/top.bin").read_bytes() == bytes(range(256)) * 40
    assert (dest / "tree/empty").read_bytes() == b""

    # --- empty archive (zero blocks only) ---
    empty = craft(root, "empty.tar", [])
    assert run(root, "-tf", "empty.tar").stdout == b""

    # --- symlinks: unsupported, rejected before any output (file + stdin) ---
    sym = craft(root, "sym.tar", [
        (info("target.txt", 2), b"hi"),
        (info("link", typ=tarfile.SYMTYPE, linkname="target.txt"), None),
    ])
    assert run(root, "-tf", "sym.tar", fail=True).stdout == b""
    assert run(root, "-tf", "-", data=sym.read_bytes(), fail=True).stdout == b""

    # --- PAX and GNU long names (>100 chars), ustar prefix name ---
    long_name = "pax/" + "x" * 120 + "/file.txt"
    pax = craft(root, "pax.tar", [(info(long_name, 3), b"pax")], fmt=tarfile.PAX_FORMAT)
    assert run(root, "-tf", "pax.tar").stdout == \
        run(root, "-tf", "pax.tar", tool="tar").stdout
    gnu_long = "gnu/" + "y" * 180 + ".txt"
    gnu = craft(root, "gnu.tar", [(info(gnu_long, 3), b"gnu")], fmt=tarfile.GNU_FORMAT)
    assert run(root, "-tf", "gnu.tar").stdout == \
        run(root, "-tf", "gnu.tar", tool="tar").stdout
    dest = root / "paxout"
    dest.mkdir()
    run(root, "-xf", "pax.tar", "-C", "paxout")
    assert (dest / long_name).read_bytes() == b"pax"
    ustar_name = "u" * 60 + "/" + "v" * 80 + ".txt"
    ust = craft(root, "ustar.tar", [(info(ustar_name, 1), b"u")], fmt=tarfile.USTAR_FORMAT)
    assert run(root, "-tf", "ustar.tar").stdout == \
        run(root, "-tf", "ustar.tar", tool="tar").stdout

    # --- truncated archives ---
    full = archive.read_bytes()
    for label, cut in [("cut_last_block", full[:-512]),
                       ("cut_mid", full[:700]),
                       ("no_end_blocks", full[:1024]),
                       ("empty_input", b"")]:
        target = root / f"{label}.tar"
        target.write_bytes(cut)
        assert run(root, "-tf", f"{label}.tar", fail=True).stdout == b"", label
        assert run(root, "-tf", "-", data=cut, fail=True).stdout == b"", label
    # header claims more payload than the file holds (checksum repaired)
    patched = bytearray(full)
    patched[124:136] = b"00007777777\0"  # size field: huge octal size
    patched = fix_header_checksum(patched) + full[512:]
    target = root / "oversized_entry.tar"
    target.write_bytes(patched)
    assert b"truncated entry" in run(root, "-tf", "oversized_entry.tar", fail=True).stderr

    # --- bad checksum (name byte flipped, checksum field corrupted) ---
    bad_name = bytearray(full)
    bad_name[10] ^= 0xFF
    (root / "badname.tar").write_bytes(bytes(bad_name))
    assert b"checksum" in run(root, "-tf", "badname.tar", fail=True).stderr
    bad_sum = bytearray(full)
    bad_sum[148:156] = b"000000\0 "
    (root / "badsum.tar").write_bytes(bytes(bad_sum))
    assert b"checksum" in run(root, "-tf", "badsum.tar", fail=True).stderr
    assert b"checksum" in run(root, "-tf", "-", data=bytes(bad_sum), fail=True).stderr

    # --- duplicate and parent-traversal members rejected ---
    dup = craft(root, "dup.tar", [(info("a.txt", 1), b"a"), (info("a.txt", 1), b"b")])
    assert run(root, "-tf", "dup.tar", fail=True).stdout == b""
    esc = craft(root, "esc.tar", [(info("../escape", 1), b"x")])
    assert run(root, "-tf", "esc.tar", fail=True).stdout == b""
    assert not (root / "escape").exists()

    # --- compressed: gzip/zstd keep the buffered path and need their flags ---
    run(root, "-czf", "tree.tar.gz", "tree")
    gz = root / "tree.tar.gz"
    assert run(root, "-tzf", "tree.tar.gz").stdout == expected
    assert run(root, "-t", "-z", "-f", "-", data=gz.read_bytes()).stdout == expected
    assert run(root, "-tf", "tree.tar.gz", fail=True).stdout == b""  # no -z: not a plain tar
    run(root, "-c", "--zstd", "-f", "tree.tar.zst", "tree")
    assert run(root, "-t", "--zstd", "-f", "tree.tar.zst").stdout == expected
    assert run(root, "-tf", "tree.tar.zst", fail=True).stdout == b""
    if shutil.which("zstd"):
        assert run(root, "-tf", "tree.tar.zst", tool="tar").stdout == expected

    # --- budgets still enforced in streaming list mode ---
    assert run(root, "-tf", "tree.tar", "--max-entries", "1", fail=True).stdout == b""
    assert run(root, "-tf", "tree.tar", "--max-bytes", "1", fail=True).stdout == b""


def bench(root):
    big = root / "big"
    (big / "sub").mkdir(parents=True)
    chunk = bytes(range(256)) * 1024  # 256 KiB
    with open(big / "sub/big.bin", "wb") as handle:
        for _ in range(72):  # ~18 MiB
            handle.write(chunk)
    (big / "sub/small.txt").write_bytes(b"small\n")
    (big / "top.txt").write_bytes(b"top\n")
    run(root, "-cf", "big.tar", "big")
    archive = root / "big.tar"
    assert archive.stat().st_size > 18 * 1024 * 1024
    expected = gnu_list(root, archive)
    assert run(root, "-tf", "big.tar").stdout == expected
    medians = {}
    for label, tool in [("star", STAR), ("gnu tar", "tar")]:
        times = []
        for _ in range(9):
            start = time.perf_counter_ns()
            run(root, "-tf", "big.tar", tool=tool)
            times.append((time.perf_counter_ns() - start) / 1e6)
        medians[label] = statistics.median(times)
        print(f"{label} -tf median {medians[label]:.3f} ms (min {min(times):.3f})")
    assert medians["star"] < 10.0, medians
    assert medians["star"] <= max(2.0, medians["gnu tar"] * 2), medians


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        checks(Path(tmp))
        print("star fast92 checks passed")
        bench(Path(tmp))
        print("star fast92 bench passed")
