#!/usr/bin/env python3
"""SWT-096 std.rt fiber intrinsics: async_park/async_unpark/async_ready.

Frontend contract (INTR_ASYNC_PARK=275, INTR_ASYNC_UNPARK=276,
INTR_ASYNC_READY=277): each is `unsafe async -> Bool`; park/unpark take one
aligned RawPtr cell, ready takes no arguments. Runtime contract: park
suspends the current task until another task unparks it (false on an
occupied slot, with no active scheduler, or with no other runnable task),
unpark consumes the parked pointer from the cell and makes it runnable
(false when empty), and ready is true iff any other task is ready.
"""

import argparse
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# A call-shape probe that must type-check on the supported targets. The
# unsafe-block form proves an `unsafe { }` block satisfies the unsafe
# effect just like the fn-level effect.
OK_SRC = """module ok
use std.rt (async_park, async_unpark, async_ready, async_task)
fn probe(slot: RawPtr) unsafe async -> Bool {
  let token: USize = async_task()
  let a = async_ready()
  let b = async_park(slot)
  let c = async_unpark(slot)
  a && b && c && token == async_task()
}
fn probe2(slot: RawPtr) async -> Bool {
  unsafe { async_park(slot) }
}
fn main() -> Unit {}
"""

NO_ASYNC_SRC = """module noasync
use std.rt (async_park)
fn probe(slot: RawPtr) unsafe -> Bool { async_park(slot) }
fn main() -> Unit {}
"""

NO_UNSAFE_SRC = """module nounsafe
use std.rt (async_park)
fn probe(slot: RawPtr) async -> Bool { async_park(slot) }
fn main() -> Unit {}
"""

BAD_ARGS_SRC = """module badargs
use std.rt (async_park, async_unpark, async_ready)
fn probe(slot: RawPtr) unsafe async -> Bool {
  let a = async_ready(1)
  let b = async_park()
  let c = async_unpark(slot, slot)
  let d = async_park("nope")
  let e = async_unpark(true)
  let f = async_park(42)
  a && b && c && d && e && f
}
fn main() -> Unit {}
"""

STAGE0_SRC = """module s0min
use std.rt (async_park, async_ready)
fn probe(slot: RawPtr) unsafe async -> Bool { let r = async_ready(); let p = async_park(slot); r && p }
fn main() -> Unit {}
"""

# Low-level runtime harness. One 8-byte heap cell per slot/flag/counter,
# each freed exactly once at the end (heap_live_count 6 -> 0).
#
# Layout of the interleaving:
# - before any scope, and alone inside a scope, park/ready/unpark all
#   refuse (no scheduler / no other runnable task / empty cell), and a
#   pre-filled (occupied) cell refuses to park;
# - main spawns the outer sibling, which spawns the inner sibling in a
#   nested scope: each sibling parks twice on its own cell (with an
#   interleaved async_yield), and its parent -- never the sibling --
#   observes the flag cell, tries to park on the occupied cell (refused),
#   unparks exactly once (a second unpark is refused), then joins;
# - an unjoined noop sibling bumped exactly once is cleaned up by the
#   enclosing scope exit.
RUNTIME_SRC = """module fiber_harness
use std.io (println)
use std.rt (async_yield, async_park, async_unpark, async_ready, heap_alloc, heap_free, heap_live_count, load_u64, store_u64)

fn get(p: RawPtr) -> U64 { unsafe { load_u64(p, 0usize) } }
fn put(p: RawPtr, v: U64) -> Unit { unsafe { store_u64(p, 0usize, v) } }
fn bump(p: RawPtr) -> Unit { put(p, get(p) + 1u64) }

fn wait_flag(p: RawPtr, want: U64) async -> Unit {
  var spins = 0
  while get(p) != want {
    async_yield()
    spins += 1
    assert spins < 100000
  }
}

fn inner_worker(slot: RawPtr, flag: RawPtr, hits: RawPtr) unsafe async -> Int {
  assert async_ready()
  put(flag, 1u64)
  assert async_park(slot)
  bump(hits)
  async_yield()
  put(flag, 2u64)
  assert async_park(slot)
  bump(hits)
  42
}

fn outer_worker(slot_a: RawPtr, flag_a: RawPtr, slot_b: RawPtr, flag_b: RawPtr, hits: RawPtr) unsafe async -> Int {
  assert async_ready()
  var inner_r = 0
  scope {
    let t = spawn inner_worker(slot_b, flag_b, hits)
    assert async_ready()
    assert !async_unpark(slot_b)
    wait_flag(flag_b, 1u64)
    assert !async_park(slot_b)
    assert async_unpark(slot_b)
    assert !async_unpark(slot_b)
    wait_flag(flag_b, 2u64)
    assert !async_park(slot_b)
    assert async_unpark(slot_b)
    assert !async_unpark(slot_b)
    inner_r = t.join()
  }
  assert inner_r == 42
  put(flag_a, 1u64)
  assert async_park(slot_a)
  bump(hits)
  async_yield()
  put(flag_a, 2u64)
  assert async_park(slot_a)
  bump(hits)
  inner_r + 1
}

fn noop_tick(hits: RawPtr) async -> Int {
  async_yield()
  bump(hits)
  7
}

fn main() unsafe async io -> Unit {
  let slot0 = unsafe { heap_alloc(8usize) }
  let slot_a = unsafe { heap_alloc(8usize) }
  let flag_a = unsafe { heap_alloc(8usize) }
  let slot_b = unsafe { heap_alloc(8usize) }
  let flag_b = unsafe { heap_alloc(8usize) }
  let hits = unsafe { heap_alloc(8usize) }
  put(slot0, 0u64)
  put(slot_a, 0u64)
  put(flag_a, 0u64)
  put(slot_b, 0u64)
  put(flag_b, 0u64)
  put(hits, 0u64)
  assert !async_ready()
  assert !async_park(slot0)
  assert !async_unpark(slot0)
  put(slot0, 0x1230u64)
  assert !async_park(slot0)
  put(slot0, 0u64)
  assert !async_unpark(slot0)
  scope {
    assert !async_ready()
    assert !async_park(slot0)
    assert !async_unpark(slot0)
  }
  var outer_r = 0
  scope {
    let t = spawn outer_worker(slot_a, flag_a, slot_b, flag_b, hits)
    assert async_ready()
    assert !async_unpark(slot_a)
    wait_flag(flag_a, 1u64)
    assert !async_park(slot_a)
    assert async_unpark(slot_a)
    assert !async_unpark(slot_a)
    wait_flag(flag_a, 2u64)
    assert !async_park(slot_a)
    assert async_unpark(slot_a)
    assert !async_unpark(slot_a)
    outer_r = t.join()
    assert outer_r == 43
    spawn noop_tick(hits)
  }
  let parks = get(hits)
  assert parks == 5u64
  assert heap_live_count() == 6u64
  unsafe { heap_free(slot0) }
  unsafe { heap_free(slot_a) }
  unsafe { heap_free(flag_a) }
  unsafe { heap_free(slot_b) }
  unsafe { heap_free(flag_b) }
  unsafe { heap_free(hits) }
  let live = heap_live_count()
  assert live == 0u64
  println("fiber-parks={parks}:{live}")
}
"""

EXPECTED_STDOUT = "fiber-parks=5:0\n"


def run_cmd(args, timeout=60):
    try:
        return subprocess.run(args, text=True, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise AssertionError(f"timed out after {timeout}s: {args[0]} {args[1:3]}") from exc


def check_diag(compiler, root, name, src, fragments, *extra):
    path = root / f"{name}.swt"
    path.write_text(src)
    p = run_cmd([str(compiler), "check", str(path), "--human", *extra])
    out = p.stdout + p.stderr
    assert p.returncode == 1, (name, extra, p.returncode, out)
    for fragment in fragments:
        assert fragment in out, (name, fragment, out)
    print(f"fiber intrinsics: {name} rejected cleanly with {extra or 'default target'}")


def check_ok(compiler, root, name, src, *extra):
    path = root / f"{name}.swt"
    path.write_text(src)
    p = run_cmd([str(compiler), "check", str(path), "--human", *extra])
    assert p.returncode == 0, (name, extra, p.returncode, p.stdout + p.stderr)
    print(f"fiber intrinsics: {name} accepted with {extra or 'default target'}")


def check(compiler, root):
    assert compiler.is_file(), f"compiler not found: {compiler} (run `make bootstrap` first)"

    # --- frontend diagnostics -------------------------------------------
    for target in ((), ("--target", "x86_64-linux"), ("--target", "aarch64-linux")):
        check_ok(compiler, root, "ok", OK_SRC, *target)
    check_ok(compiler, root, "runtime", RUNTIME_SRC)
    check_ok(compiler, root, "runtime_a64", RUNTIME_SRC, "--target", "aarch64-linux")

    check_diag(compiler, root, "noasync", NO_ASYNC_SRC,
               ["E0801", "`async_park` requires the `async` effect"])
    check_diag(compiler, root, "nounsafe", NO_UNSAFE_SRC,
               ["E0801", "calling `unsafe` intrinsic requires `unsafe` effect or block"])
    check_diag(compiler, root, "ok_forbid", OK_SRC,
               ["E1801", "forbid(unsafe)"], "--forbid-unsafe")
    check_diag(compiler, root, "badargs", BAD_ARGS_SRC,
               ["`async_ready` takes 0 arguments",
                "`async_park` takes 1 argument (slot: RawPtr)",
                "`async_unpark` takes 1 argument (slot: RawPtr)",
                "expects an aligned `RawPtr` cell"])
    check_diag(compiler, root, "stage0", STAGE0_SRC,
               ["E1601", "`async_park` is outside the Stage 0 subset",
                "`async_ready` is outside the Stage 0 subset"], "--stage0")
    for target in ("wasm32", "macos-aarch64", "windows-x64", "uefi-x64"):
        check_diag(compiler, root, "ok_target", OK_SRC,
                   ["E1401", "only supported on Linux x86-64/AArch64 targets"],
                   "--target", target)

    # The build path rejects unsupported targets before emitting anything.
    ok_path = root / "ok.swt"
    wasm_bin = root / "ok_wasm.bin"
    p = run_cmd([str(compiler), "build", str(ok_path), "-o", str(wasm_bin),
                 "--target", "wasm32", "--human"])
    assert p.returncode == 1 and "E1401" in (p.stdout + p.stderr), (p.returncode, p.stdout, p.stderr)
    assert not wasm_bin.exists(), "wasm32 build emitted a binary for a Linux-only intrinsic"
    print("fiber intrinsics: wasm32 build rejected cleanly (no binary emitted)")

    # --- runtime, native x86-64 Linux -----------------------------------
    if platform.system() != "Linux":
        print("fiber intrinsics: runtime cases skipped (Linux only)")
        return
    src = root / "fiber_harness.swt"
    src.write_text(RUNTIME_SRC)
    exe = root / "fiber_harness"
    p = run_cmd([str(compiler), "build", str(src), "-o", str(exe), "--no-cache"], timeout=120)
    assert p.returncode == 0, (p.returncode, p.stdout, p.stderr)
    out = run_cmd([str(exe)], timeout=30)
    assert out.returncode == 0, (out.returncode, out.stdout, out.stderr)
    assert out.stdout == EXPECTED_STDOUT, repr(out.stdout)
    print("fiber intrinsics: native runtime (nested sibling scopes, "
          "interleaved yields/parks, empty/no-scheduler refusals, exact-once cleanup)")

    # --- runtime, AArch64 Linux under QEMU when available ----------------
    a64_exe = root / "fiber_harness_a64"
    p = run_cmd([str(compiler), "build", str(src), "-o", str(a64_exe), "--no-cache",
                 "--target", "aarch64-linux"], timeout=120)
    assert p.returncode == 0, (p.returncode, p.stdout, p.stderr)
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    if qemu and platform.machine() in ("x86_64", "AMD64"):
        out = run_cmd([qemu, str(a64_exe)], timeout=60)
        assert out.returncode == 0, (out.returncode, out.stdout, out.stderr)
        assert out.stdout == EXPECTED_STDOUT, repr(out.stdout)
        print("fiber intrinsics: AArch64 runtime under QEMU passed")
    else:
        print("fiber intrinsics: AArch64 QEMU runtime skipped (no qemu-aarch64)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    with tempfile.TemporaryDirectory(prefix="sweat-fiber-intrinsics-") as tmp:
        check(parser.parse_args().compiler.resolve(), Path(tmp))
    print("Fiber intrinsics: shapes, effects, targets, stage0 and runtime park/unpark passed")
