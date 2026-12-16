"""Opt-in Linux atomic replacement tests. Requires strace with child tracing permission."""
import argparse
import errno
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

FIXTURE = """
@forbid(unsafe)
module atomic_recovery

use std.fs (atomic_write, atomic_write_bytes)
use std.io (println)
use std.rt (heap_live_count)

fn replace() io -> Int {
  let payload = "new contents"
  match CALL {
    .ok(_) { 0 }
    .err(e) { e.code }
  }
}

fn main() io {
  let code = replace()
  assert heap_live_count() == 0u64
  println("{code}")
}
"""


def exercise(exe, directory, syscall, error):
    target = directory / "data"
    target.write_bytes(b"previous")
    original = target.stat().st_ino
    # Trace the fixture only. No mount changes, resource consumption or
    # injected faults in the compiler or the Python runner.
    trace = subprocess.run(
        ["strace", "-qq", "-e", f"trace={syscall}", "-e",
         f"inject={syscall}:error={error}:when=1", exe],
        cwd=directory, text=True, capture_output=True, timeout=10, check=True)
    assert any(error in line and "INJECTED" in line for line in trace.stderr.splitlines()), trace
    if syscall == "write" and error == "EINTR":
        # The write loop retries internally.
        assert trace.stdout == "0\n", trace
        assert trace.stderr.count("write(") >= 3, trace  # fault, retry, stdout
    else:
        assert trace.stdout == f"{getattr(errno, error)}\n", trace
        assert target.stat().st_ino == original and target.read_bytes() == b"previous", trace
        assert list(directory.iterdir()) == [target], trace
        retry = subprocess.run([exe], cwd=directory, capture_output=True, text=True,
                               timeout=10, check=True)
        assert retry.stdout == "0\n", retry
    assert target.stat().st_ino != original and target.read_bytes() == b"new contents", trace
    assert list(directory.iterdir()) == [target], trace


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat")
    compiler = parser.parse_args().compiler.resolve()
    with tempfile.TemporaryDirectory(prefix="sweat-atomic-recovery-") as td:
        tmp = Path(td)
        directory = tmp / "files"
        directory.mkdir()
        src, exe = tmp / "case.swt", tmp / "case"
        for call in ('atomic_write("data", payload)', 'atomic_write_bytes("data", payload.as_bytes())'):
            src.write_text(FIXTURE.replace("CALL", call))
            subprocess.run([compiler, "build", src, "--release", "--no-cache", "--human",
                            "-o", exe], check=True, timeout=60)
            for syscall in ("openat", "write", "fsync", "renameat"):
                for error in ("ENOSPC", "EINTR"):
                    exercise(exe, directory, syscall, error)
            print(f"{call.split('(')[0]} passed 8 disk-full and interruption checks")


if __name__ == "__main__":
    main()
