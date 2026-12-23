#!/usr/bin/env python3
"""SWT-044 storage replay tests for the phased `std.caps` Storage effect.

The Sweat program exercises the deterministic `ReplayFs` model: a fault
(short write or phase failure) is injected at every step of
`durable_replace`, a restart is simulated, and both the returned typed
error and the recovered destination contents are asserted. Running the
binary twice must print the identical trace (deterministic replay).

Where `strace` is available on Linux, the same phase boundaries are then
checked against the real production `std.fs.atomic_write_mode` by
injecting ENOSPC at individual syscalls -- including the directory
fsync after rename, whose error must report "already published" with
the new contents in place. This compares the model with reality; it does
not change the production filesystem code.
"""
import argparse
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWEAT = os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2"))
STRACE = shutil.which("strace")

PASS = 0
FAIL = 0


def check(cond, name, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}: {detail}")


def run_cmd(cmd, timeout=60, cwd=None):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, timeout=timeout, cwd=cwd)


def build(cc, src_path, out_path):
    return run_cmd([cc, "build", src_path, "--no-cache", "--human",
                    "--forbid-unsafe", "-o", out_path], timeout=120)


REPLAY_SRC = r"""@forbid(unsafe)
@deny(unused_must_use)
module storage_replay_test

use std.caps (Storage, StorageError, StoragePhase, ReplayFs, with_replay_storage, durable_replace)
use std.io (println)

fn txt(b: Bytes) -> String { String.from_bytes(b) }

/* Contents of `path`, or "" when absent (test payloads are never empty). */
fn expect(ref fs: ReplayFs, path: String, want: String) -> Bool {
  match fs.live_bytes(path) {
    .some(b) { txt(b) == want }
    .none { want == "" }
  }
}

fn err_is(e: StorageError, phase: StoragePhase) -> Bool {
  match e {
    .failed(phase: p, message: _) { p == phase }
    _ { false }
  }
}

fn seeded() -> ReplayFs {
  let fs = ReplayFs.new()
  fs.seed_file("data.txt", b"previous")
  fs
}

fn scenario_happy() -> Bool {
  let fs = seeded()
  let r = with_replay_storage(fs, fn() { durable_replace("data.txt.tmp", "data.txt", b"new-contents") })
  if !r.is_ok() || !expect(fs, "data.txt", "new-contents") { return false }
  fs.restart()
  expect(fs, "data.txt", "new-contents") && expect(fs, "data.txt.tmp", "")
}

fn scenario_fail_writing() -> Bool {
  let fs = seeded()
  fs.fail_next(StoragePhase.writing)
  let r = with_replay_storage(fs, fn() { durable_replace("data.txt.tmp", "data.txt", b"new-contents") })
  match r {
    .ok(_) { return false }
    .err(e) { if !err_is(e, StoragePhase.writing) { return false } }
  }
  fs.restart()
  expect(fs, "data.txt", "previous")
}

fn scenario_short_write() -> Bool {
  let fs = seeded()
  fs.short_write_next(3usize)
  let r = with_replay_storage(fs, fn() { durable_replace("data.txt.tmp", "data.txt", b"new-contents") })
  match r {
    .ok(_) { return false }
    .err(e) {
      match e {
        .short_write(written: w, expected: ex) { if w != 3usize || ex != 12usize { return false } }
        _ { return false }
      }
    }
  }
  /* The 3-byte prefix is live but must never be synced or published. */
  if !expect(fs, "data.txt", "previous") || !expect(fs, "data.txt.tmp", "new") { return false }
  fs.restart()
  expect(fs, "data.txt", "previous") && expect(fs, "data.txt.tmp", "")
}

fn scenario_fail_sync_file() -> Bool {
  let fs = seeded()
  fs.fail_next(StoragePhase.syncing_file)
  let r = with_replay_storage(fs, fn() { durable_replace("data.txt.tmp", "data.txt", b"new-contents") })
  match r {
    .ok(_) { return false }
    .err(e) { if !err_is(e, StoragePhase.syncing_file) { return false } }
  }
  fs.restart()
  expect(fs, "data.txt", "previous") && expect(fs, "data.txt.tmp", "")
}

fn scenario_fail_publishing() -> Bool {
  let fs = seeded()
  fs.fail_next(StoragePhase.publishing)
  let r = with_replay_storage(fs, fn() { durable_replace("data.txt.tmp", "data.txt", b"new-contents") })
  match r {
    .ok(_) { return false }
    .err(e) { if !err_is(e, StoragePhase.publishing) { return false } }
  }
  if !expect(fs, "data.txt", "previous") { return false }
  fs.restart()
  expect(fs, "data.txt", "previous") && expect(fs, "data.txt.tmp", "")
}

fn scenario_fail_dir_sync() -> Bool {
  /* The distinguishing case: publication already happened, so the live
     view shows the new bytes, yet a restart before a successful
     directory sync must revert to the previous destination. */
  let fs = seeded()
  fs.fail_next(StoragePhase.syncing_dir)
  let r = with_replay_storage(fs, fn() { durable_replace("data.txt.tmp", "data.txt", b"new-contents") })
  match r {
    .ok(_) { return false }
    .err(e) { if !err_is(e, StoragePhase.syncing_dir) { return false } }
  }
  if !expect(fs, "data.txt", "new-contents") { return false }
  fs.restart()
  expect(fs, "data.txt", "previous")
}

fn scenario_direct_write_synced_restart() -> Bool {
  /* Overwriting an already directory-synced name needs no new directory
     sync once the file data itself is synced. */
  let fs = seeded()
  let r = with_replay_storage(fs, fn() {
    let w = perform Storage.write_file("data.txt", b"direct")
    match w {
      .ok(_) { perform Storage.sync_file("data.txt") }
      .err(e) { Result.err(e) }
    }
  })
  if !r.is_ok() { return false }
  fs.restart()
  expect(fs, "data.txt", "direct")
}

fn scenario_direct_write_unsynced_restart() -> Bool {
  let fs = seeded()
  let r = with_replay_storage(fs, fn() { perform Storage.write_file("data.txt", b"direct") })
  if !r.is_ok() { return false }
  fs.restart()
  expect(fs, "data.txt", "previous")
}

fn scenario_new_file_no_dir_sync_restart() -> Bool {
  /* Synced data under a never-synced name does not survive a restart. */
  let fs = ReplayFs.new()
  let r = with_replay_storage(fs, fn() {
    let w = perform Storage.write_file("fresh.txt", b"fresh-data")
    match w {
      .ok(_) { perform Storage.sync_file("fresh.txt") }
      .err(e) { Result.err(e) }
    }
  })
  if !r.is_ok() { return false }
  fs.restart()
  expect(fs, "fresh.txt", "")
}

fn scenario_remove_then_restart() -> Bool {
  let fs = seeded()
  let r1 = with_replay_storage(fs, fn() { perform Storage.remove_file("data.txt") })
  if !r1.is_ok() || !expect(fs, "data.txt", "") { return false }
  fs.restart()
  if !expect(fs, "data.txt", "previous") { return false }
  let r2 = with_replay_storage(fs, fn() {
    let rm = perform Storage.remove_file("data.txt")
    match rm {
      .ok(_) { perform Storage.sync_dir(".") }
      .err(e) { Result.err(e) }
    }
  })
  if !r2.is_ok() { return false }
  fs.restart()
  expect(fs, "data.txt", "")
}

fn scenario_missing_read() -> Bool {
  let fs = seeded()
  let r = with_replay_storage(fs, fn() { perform Storage.read_file("absent.txt") })
  match r {
    .ok(_) { false }
    .err(e) {
      match e {
        .not_found(path: p) { p == "absent.txt" }
        _ { false }
      }
    }
  }
}

fn scenario_sync_dir_isolated() -> Bool {
  /* sync_dir("d2") must not make d1's new name durable. */
  let fs = ReplayFs.new()
  fs.seed_file("d1/data.txt", b"one")
  fs.seed_file("d2/data.txt", b"two")
  let r = with_replay_storage(fs, fn() {
    let w1 = perform Storage.write_file("d1/fresh.txt", b"fresh1")
    match w1 {
      .ok(_) {
        let s1 = perform Storage.sync_file("d1/fresh.txt")
        match s1 {
          .ok(_) {
            let w2 = perform Storage.write_file("d2/fresh.txt", b"fresh2")
            match w2 {
              .ok(_) {
                let s2 = perform Storage.sync_file("d2/fresh.txt")
                match s2 {
                  .ok(_) { perform Storage.sync_dir("d2") }
                  .err(e) { Result.err(e) }
                }
              }
              .err(e) { Result.err(e) }
            }
          }
          .err(e) { Result.err(e) }
        }
      }
      .err(e) { Result.err(e) }
    }
  })
  if !r.is_ok() { return false }
  fs.restart()
  expect(fs, "d1/data.txt", "one") && expect(fs, "d2/data.txt", "two")
    && expect(fs, "d1/fresh.txt", "") && expect(fs, "d2/fresh.txt", "fresh2")
}

fn scenario_root_parent() -> Bool {
  let fs = ReplayFs.new()
  fs.seed_file("/data.txt", b"previous")
  let r = with_replay_storage(fs, fn() { durable_replace("/data.txt.tmp", "/data.txt", b"new-contents") })
  if !r.is_ok() { return false }
  fs.restart()
  expect(fs, "/data.txt", "new-contents")
}

fn scenario_replace_requires_same_parent() -> Bool {
  let fs = seeded()
  let r1 = with_replay_storage(fs, fn() { durable_replace("data.txt", "data.txt", b"new-contents") })
  let r2 = with_replay_storage(fs, fn() { durable_replace("other/data.txt.tmp", "data.txt", b"new-contents") })
  var rejected = 0
  match r1 { .err(e) { if err_is(e, StoragePhase.writing) { rejected += 1 } } .ok(_) {} }
  match r2 { .err(e) { if err_is(e, StoragePhase.writing) { rejected += 1 } } .ok(_) {} }
  rejected == 2 && fs.trace().len() == 0usize
    && expect(fs, "data.txt", "previous") && expect(fs, "other/data.txt.tmp", "")
}

fn scenario_reseed_replaces() -> Bool {
  let fs = ReplayFs.new()
  fs.seed_file("data.txt", b"first")
  fs.seed_file("data.txt", b"second")
  fs.restart()
  expect(fs, "data.txt", "second")
}

fn scenario_synced_overwrite_then_remove() -> Bool {
  /* Latest synced bytes win: an unsynced remove must restart to the
     synced overwrite, not to the older seeded bytes. */
  let fs = seeded()
  let r = with_replay_storage(fs, fn() {
    let w = perform Storage.write_file("data.txt", b"direct")
    match w {
      .ok(_) {
        let s = perform Storage.sync_file("data.txt")
        match s {
          .ok(_) { perform Storage.remove_file("data.txt") }
          .err(e) { Result.err(e) }
        }
      }
      .err(e) { Result.err(e) }
    }
  })
  if !r.is_ok() { return false }
  fs.restart()
  expect(fs, "data.txt", "direct")
}

fn scenario_synced_overwrite_then_rename_over() -> Bool {
  let fs = seeded()
  let r1 = with_replay_storage(fs, fn() {
    let w = perform Storage.write_file("data.txt", b"direct")
    match w {
      .ok(_) { perform Storage.sync_file("data.txt") }
      .err(e) { Result.err(e) }
    }
  })
  if !r1.is_ok() { return false }
  let r2 = with_replay_storage(fs, fn() {
    let w = perform Storage.write_file("new.tmp", b"renamed")
    match w {
      .ok(_) {
        let s = perform Storage.sync_file("new.tmp")
        match s {
          .ok(_) { perform Storage.publish_file("new.tmp", "data.txt") }
          .err(e) { Result.err(e) }
        }
      }
      .err(e) { Result.err(e) }
    }
  })
  if !r2.is_ok() || !expect(fs, "data.txt", "renamed") { return false }
  fs.restart()
  expect(fs, "data.txt", "direct")
}

fn scenario_short_limit_covers_input() -> Bool {
  let fs = seeded()
  fs.short_write_next(100usize)
  let r1 = with_replay_storage(fs, fn() { perform Storage.write_file("data.txt.tmp", b"new-contents") })
  match r1 {
    .ok(w) { if w != 12usize { return false } }
    .err(_) { return false }
  }
  if !expect(fs, "data.txt.tmp", "new-contents") { return false }
  fs.short_write_next(12usize)
  let r2 = with_replay_storage(fs, fn() { perform Storage.write_file("data.txt.tmp", b"new-contents") })
  match r2 {
    .ok(w) { w == 12usize }
    .err(_) { false }
  }
}

fn traced_dir_sync_failure() -> List[String] {
  let fs = seeded()
  fs.fail_next(StoragePhase.syncing_dir)
  let r = with_replay_storage(fs, fn() { durable_replace("data.txt.tmp", "data.txt", b"new-contents") })
  match r {
    .ok(_) { panic("expected syncing_dir failure") }
    .err(e) { if !err_is(e, StoragePhase.syncing_dir) { panic("wrong phase") } }
  }
  fs.restart()
  fs.trace()
}

fn scenario_deterministic_replay() -> Bool {
  let a = traced_dir_sync_failure()
  let b = traced_dir_sync_failure()
  if a.len() != b.len() { return false }
  var i: USize = 0usize
  var same = true
  while i < a.len() {
    if a[i] != b[i] { same = false }
    i += 1usize
  }
  same
}

// Model a single-page DELETE journal. A durable before-image is required
// before touching the database; committing requires a durable unlink.
fn journal_restart(stop: Int, inject: Bool) -> List[String] {
  let fs = ReplayFs.new()
  fs.seed_file("db", b"old")
  if inject && stop == 0 { fs.short_write_next(1usize) }
  let saved = with_replay_storage(fs, fn() { durable_replace("tmp", "journal", b"old") })
  assert saved.is_ok() == !(inject && stop == 0)
  if stop >= 1 {
    if inject && stop == 1 { fs.short_write_next(1usize) }
    let wrote = with_replay_storage(fs, fn() { perform Storage.write_file("db", b"new") })
    match wrote {
      .ok(count) { assert !(inject && stop == 1) && count == 3usize }
      .err(.short_write(written: n, expected: size)) {
        assert inject && stop == 1 && n == 1usize && size == 3usize
      }
      .err(_) { assert false }
    }
  }
  if stop >= 2 {
    if inject && stop == 2 { fs.fail_next(StoragePhase.syncing_file) }
    let synced = with_replay_storage(fs, fn() { perform Storage.sync_file("db") })
    assert synced.is_ok() == !(inject && stop == 2)
  }
  if stop >= 3 {
    if inject && stop == 3 { fs.fail_next(StoragePhase.removing) }
    let removed = with_replay_storage(fs, fn() { perform Storage.remove_file("journal") })
    assert removed.is_ok() == !(inject && stop == 3)
  }
  if stop >= 4 {
    if inject { fs.fail_next(StoragePhase.syncing_dir) }
    let synced = with_replay_storage(fs, fn() { perform Storage.sync_dir(".") })
    assert synced.is_ok() == !inject
  }
  fs.restart()
  match fs.live_bytes("journal") {
    .some(before) {
      assert txt(before) == "old"
      let restored = with_replay_storage(fs, fn() { durable_replace("tmp", "db", before) })
      assert restored.is_ok()
    }
    .none { assert (inject && stop == 0) || (!inject && stop == 4) }
  }
  fs.restart()
  let want = if !inject && stop == 4 { "new" } else { "old" }
  assert expect(fs, "db", want)
  fs.trace()
}

test "DELETE journal restart and fault at each boundary" {
  for stop in 0..5 {
    for inject in [false, true] {
      let first = journal_restart(stop, inject)
      let second = journal_restart(stop, inject)
      assert first.len() > 0usize && first.len() == second.len()
      for i in 0usize..first.len() { assert first[i] == second[i] }
    }
  }
}

test "storage replay scenarios" {
  assert scenario_happy()
  assert scenario_fail_writing()
  assert scenario_short_write()
  assert scenario_fail_sync_file()
  assert scenario_fail_publishing()
  assert scenario_fail_dir_sync()
  assert scenario_direct_write_synced_restart()
  assert scenario_direct_write_unsynced_restart()
  assert scenario_new_file_no_dir_sync_restart()
  assert scenario_remove_then_restart()
  assert scenario_missing_read()
  assert scenario_sync_dir_isolated()
  assert scenario_root_parent()
  assert scenario_replace_requires_same_parent()
  assert scenario_reseed_replaces()
  assert scenario_synced_overwrite_then_remove()
  assert scenario_synced_overwrite_then_rename_over()
  assert scenario_short_limit_covers_input()
  assert scenario_deterministic_replay()
}

fn main() io {
  assert scenario_happy()
  assert scenario_fail_writing()
  assert scenario_short_write()
  assert scenario_fail_sync_file()
  assert scenario_fail_publishing()
  assert scenario_fail_dir_sync()
  assert scenario_direct_write_synced_restart()
  assert scenario_direct_write_unsynced_restart()
  assert scenario_new_file_no_dir_sync_restart()
  assert scenario_remove_then_restart()
  assert scenario_missing_read()
  assert scenario_sync_dir_isolated()
  assert scenario_root_parent()
  assert scenario_replace_requires_same_parent()
  assert scenario_reseed_replaces()
  assert scenario_synced_overwrite_then_remove()
  assert scenario_synced_overwrite_then_rename_over()
  assert scenario_short_limit_covers_input()
  assert scenario_deterministic_replay()
  let fs = seeded()
  let r = with_replay_storage(fs, fn() { durable_replace("data.txt.tmp", "data.txt", b"new-contents") })
  assert r.is_ok()
  fs.restart()
  let tr = fs.trace()
  var i: USize = 0usize
  while i < tr.len() {
    println("trace:{tr[i]}")
    i += 1usize
  }
  println("storage-replay-ok")
}
"""

EXPECTED_TRACE = [
    "trace:write:data.txt.tmp",
    "trace:sync_file:data.txt.tmp",
    "trace:publish:data.txt.tmp->data.txt",
    "trace:sync_dir:.",
    "trace:restart",
    "storage-replay-ok",
]

REAL_SRC = r"""@forbid(unsafe)
module storage_replay_real

use std.fs (atomic_write_mode)
use std.io (println)

fn main() io {
  let data = "new-contents".as_bytes()
  match atomic_write_mode("data.txt", data, 384u32) {
    .ok(_) { println("ok:0") }
    .err(e) { println("err:{e.code}:{e.message}") }
  }
}
"""


def real_linux_checks(cc, td):
    """Compare phase boundaries with production atomic_write_mode under strace."""
    if sys.platform != "linux" or not STRACE:
        print("  [SKIP] real Linux strace comparison (needs Linux + strace)")
        return
    src = os.path.join(td, "real.swt")
    exe = os.path.join(td, "real.bin")
    with open(src, "w") as f:
        f.write(REAL_SRC)
    br = build(cc, src, exe)
    check(br.returncode == 0, "real atomic_write_mode probe builds", br.stderr[-400:])
    if br.returncode != 0:
        return
    case = os.path.join(td, "case")
    os.mkdir(case)
    dest = os.path.join(case, "data.txt")
    trace = os.path.join(td, "trace.txt")

    def exercise(name, inject, want_stdout, want_dest):
        with open(dest, "wb") as f:
            f.write(b"previous")
        cmd = [STRACE, "-qq", "-e", "trace=write,fsync,renameat"]
        if inject:
            cmd += ["-e", f"inject={inject}:error=ENOSPC"]
        cmd += ["-o", trace, exe]
        rr = run_cmd(cmd, cwd=case)
        leftovers = sorted(os.listdir(case))
        wants = (rr.returncode == 0 and rr.stdout.strip() == want_stdout
                 and open(dest, "rb").read() == want_dest and leftovers == ["data.txt"])
        check(wants, f"real Linux: {name}",
              f"out={rr.stdout!r} err={rr.stderr[-300:]!r} dest={open(dest, 'rb').read()!r} files={leftovers}")
        # A clean retry always lands the new contents.
        retry = run_cmd([exe], cwd=case)
        check(retry.stdout.strip() == "ok:0" and open(dest, "rb").read() == b"new-contents",
              f"real Linux: {name} -- clean retry replaces", f"out={retry.stdout!r}")

    exercise("write ENOSPC -> previous kept, no transient left",
             "write:when=1", "err:28:file write failed", b"previous")
    exercise("file fsync ENOSPC -> previous kept, no transient left",
             "fsync:when=1", "err:28:atomic_write_mode publish failed: data.txt", b"previous")
    exercise("rename ENOSPC -> previous kept, no transient left",
             "renameat:when=1", "err:28:atomic_write_mode rename failed: data.txt", b"previous")
    exercise("directory fsync after rename ENOSPC -> already published",
             "fsync:when=2", "err:28:atomic_write_mode parent sync failed (already published): data.txt", b"new-contents")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", default=SWEAT)
    args = ap.parse_args()
    cc = args.compiler
    if not os.path.exists(cc):
        print(f"ERROR: compiler not found at {cc}", file=sys.stderr)
        sys.exit(2)

    with tempfile.TemporaryDirectory(prefix="sweat-storage-replay-") as td:
        print("=== 1. Deterministic ReplayFs scenarios (Sweat) ===")
        src = os.path.join(td, "storage_replay_test.swt")
        exe = os.path.join(td, "storage_replay_test.bin")
        with open(src, "w") as f:
            f.write(REPLAY_SRC)
        br = build(cc, src, exe)
        check(br.returncode == 0, "replay program builds (--forbid-unsafe)", br.stderr[-800:])
        if br.returncode == 0:
            rr = run_cmd([exe])
            lines = rr.stdout.strip().splitlines()
            check(rr.returncode == 0 and lines == EXPECTED_TRACE,
                  "phase failures, short write, restart-before/after publication vs dir sync",
                  f"rc={rr.returncode} out={rr.stdout!r} err={rr.stderr[-400:]!r}")
            rr2 = run_cmd([exe])
            check(rr2.stdout == rr.stdout, "deterministic replay: second run byte-identical",
                  f"second={rr2.stdout!r}")
            lr = run_cmd([cc, "test", src, "--check-leaks", "--forbid-unsafe", "--no-cache"], timeout=120)
            check(lr.returncode == 0, "inline tests pass with --check-leaks",
                  (lr.stdout + lr.stderr)[-600:])

        print("\n=== 2. Real Linux comparison (atomic_write_mode, strace injection) ===")
        real_linux_checks(cc, td)

    print(f"\nSummary: {PASS} passed, {FAIL} failed")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
