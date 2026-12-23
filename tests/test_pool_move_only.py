#!/usr/bin/env python3
"""Move-only pool payloads: take/restore, preserved refusal, drop counts.

The Sweat-level lifecycle checks live in packages/pool/src/lib.swt
(`sweat test packages/pool`). This harness adds the compile-time
side: reading a move-only payload back by value with get is a
type error, while insert_or_return, take, restore_or_return,
recycle and remove move it without copying.
"""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
POOL = ROOT / "packages" / "pool"

HEADER = """module poolmove.main
@forbid(unsafe)
use pool (Pool)
resource struct Lease { id: Int }
"""

POSITIVE = HEADER + """
var drops: Int = 0
impl Drop for Lease {
  fn drop(inout self) { drops += 1 }
}

fn main() io {
  var p: Pool[Lease] = Pool.new(1usize)
  var other: Pool[Lease] = Pool.new(1usize)
  // Refusal preserves the resource; it drops only when we drop it.
  let (h, returned) = p.insert_or_return(Lease(id: 1))
  assert returned.is_none()
  var handle = h else panic("insert")
  if true {
    let (refused_h, refused) = p.insert_or_return(Lease(id: 2))
    assert refused_h.is_none() && drops == 0
    let lease = refused else panic("refusal lost the lease")
    assert lease.id == 2 && drops == 0
  }
  assert drops == 1
  // Cross-pool and already-out takes move nothing.
  let foreign = other.insert(Lease(id: 3)) else panic("insert other")
  assert p.take(foreign).is_none() && drops == 1
  if true {
    var taken = p.take(handle) else panic("take")
    assert taken.id == 1 && p.is_out(handle)
    taken.id = 10
    assert p.restore_or_return(handle, taken).is_none()
  }
  assert !p.is_out(handle) && drops == 1
  // Recycle moves the previous lease out exactly once.
  if true {
    let previous = p.recycle(inout handle, Lease(id: 4)) else panic("recycle")
    assert previous.id == 10 && drops == 1
  }
  assert drops == 2
  // Remove while checked out frees the slot and keeps the lease ours.
  if true {
    let taken = p.take(handle) else panic("take for remove")
    assert p.remove(handle).is_none() && p.len() == 0usize
    let kept = p.restore_or_return(handle, taken) else panic("stale restore")
    assert kept.id == 4 && drops == 2
  }
  assert drops == 3
  let fresh = p.insert(Lease(id: 5)) else panic("reuse")
  assert !p.contains(handle) && p.contains(fresh)
  other.clear()
  assert drops == 4
  p.clear()
  assert drops == 5
}
"""

GET_NEGATIVE = HEADER + """
fn main() io {
  var p: Pool[Lease] = Pool.new(1usize)
  let h = p.insert(Lease(id: 1)) else panic("insert")
  let g = p.get(h) else panic("get")
  assert g.id == 1
}
"""


def package(directory: Path, source: str) -> Path:
    (directory / "src").mkdir(parents=True)
    (directory / "src" / "main.swt").write_text(source)
    (directory / "sweat.json").write_text(json.dumps({
        "name": "poolmove",
        "src": "src",
        "dependencies": {"pool": {"path": str(POOL)}},
        "lints": {"unsafe": "forbid", "unused_must_use": "deny"},
    }))
    return directory


def check_errors(compiler: Path, directory: Path) -> list:
    run = subprocess.run([compiler, "check", directory, "--no-cache", "--json"],
                         text=True, capture_output=True, timeout=60)
    errors = []
    for line in run.stderr.splitlines():
        try:
            errors.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return run.returncode, errors


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    compiler = parser.parse_args().compiler.resolve()
    with tempfile.TemporaryDirectory() as temp:
        base = Path(temp)
        positive = package(base / "positive", POSITIVE)
        binary = base / "poolmove"
        run = subprocess.run([compiler, "build", positive, "--no-cache", "--forbid-unsafe",
                              "-o", binary], text=True, capture_output=True, timeout=120)
        assert run.returncode == 0, run
        ran = subprocess.run([binary], text=True, capture_output=True, timeout=30)
        assert ran.returncode == 0, ran

        negative = package(base / "negative", GET_NEGATIVE)
        code, errors = check_errors(compiler, negative)
        matches = [e for e in errors if e.get("code") == "E1044" and e.get("severity") == "error"
                   and e["primary"]["file"].endswith("packages/pool/src/lib.swt")]
        assert code != 0 and matches, (code, errors)
        print("Pool move-only take/restore, preserved refusal, drop counts and get rejection passed")


if __name__ == "__main__":
    main()
