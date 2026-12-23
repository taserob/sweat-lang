# Replaying storage failures with `std.caps`

Use `std.caps.Storage` to simulate a short write or a failure during a
write, file sync, rename or directory sync. Check the live and recovered
contents separately. A directory sync can fail after publication.

## Runnable example

Save as `replay_example.swt`, then
`sweat build replay_example.swt -o replay_example && ./replay_example`:

```sweat
@forbid(unsafe)
@deny(unused_must_use)
module replay_example

use std.caps (StoragePhase, ReplayFs, with_replay_storage, durable_replace)
use std.io (println)

fn main() io {
  let fs = ReplayFs.new()
  fs.seed_file("data.txt", b"previous")
  fs.fail_next(StoragePhase.syncing_dir)
  let r = with_replay_storage(fs, fn() {
    durable_replace("data.txt.tmp", "data.txt", b"new-contents")
  })
  match r {
    .ok(_) { println("result: ok") }
    .err(e) {
      match e {
        .failed(phase: p, message: m) { println("result: failed at {p}: {m}") }
        .short_write(written: w, expected: ex) { println("result: short write {w} of {ex}") }
        .not_found(path: pth) { println("result: not found {pth}") }
      }
    }
  }
  match fs.live_bytes("data.txt") {
    .some(b) { println("live before restart: {String.from_bytes(b)}") }
    .none { println("live before restart: <absent>") }
  }
  fs.restart()
  match fs.live_bytes("data.txt") {
    .some(b) { println("live after restart: {String.from_bytes(b)}") }
    .none { println("live after restart: <absent>") }
  }
  let tr = fs.trace()
  var i: USize = 0usize
  while i < tr.len() {
    println("trace: {tr[i]}")
    i += 1usize
  }
}
```

Output:

```text
result: failed at StoragePhase.syncing_dir: injected failure
live before restart: new-contents
live after restart: previous
trace: write:data.txt.tmp
trace: sync_file:data.txt.tmp
trace: publish:data.txt.tmp->data.txt
trace: sync_dir:.
trace: restart
```

The rename already happened, so the live view shows the new bytes — but
the directory was never synced, so the restart reverts to `previous`.

## API

`Storage` operations: `read_file`, `write_file(path, data) -> Result[USize, …]`,
`sync_file`, `publish_file(tmp, path)` (rename), `sync_dir(dir)`,
`remove_file`. Errors are typed:

```sweat
enum StoragePhase {
  writing
  syncing_file
  publishing
  syncing_dir
  reading
  removing
}
enum StorageError {
  not_found(path: String)
  short_write(written: USize, expected: USize)
  failed(phase: StoragePhase, message: String)
}
```

`durable_replace(tmp_path, path, data)` runs write → sync file → publish →
sync parent directory and returns the failing phase. The two names must
be distinct and in the same parent; this is checked before anything runs.
A short write comes back as `short_write` and is never synced or published.

`ReplayFs` (via `with_replay_storage`) is the deterministic in-memory
model. `seed_file` installs a pre-existing durable file.
`fail_next(phase)` fails the next matching operation once;
`short_write_next(limit)` shortens the next write only when
`limit < len(data)`. `restart()` simulates power loss. `trace()` records
every operation, so identical scenarios replay identically.

## What a restart recovers

- Data is durable only after `sync_file`; a name (create/rename/remove)
  is durable only after `sync_dir` of its **exact parent** — other
  directories are unaffected (root-level names use `"/"`).
- Overwriting a synced name and syncing the file updates its durable
  bytes immediately, even before any new directory sync: a later
  unsynced remove or rename-over restarts to those latest synced bytes.
- Failing at write, file sync, or publish leaves the previous
  destination intact; failing at the final directory sync reports
  `failed(syncing_dir, …)` with the new bytes already live, and a restart
  reverts them.

The regression also models one page protected by a DELETE rollback
journal. It saves the old page, writes and syncs the new page, unlinks
the journal and syncs the directory. At each boundary it restarts with
and without an injected fault, restores any durable before-image and
checks the recovered page and repeatability of the trace. This models
the commit protocol; the SQLite suite exercises real database files.

## Real Linux check

`tests/test_storage_replay.py` repeats the phase check against the
production `std.fs.atomic_write_mode` under `strace` fault injection
(`ENOSPC` at write, file fsync, rename, and the post-rename directory
fsync). Results agree, including the last one: it returns
`parent sync failed (already published)` with the new contents in place.
`atomic_write_mode` syncs the parent directory. `atomic_write_bytes` omits
that step. The Linux tests inject errors into a running process. After a
real power loss, an unsynced rename might survive. `ReplayFs` chooses one
possible outcome: the rename reverts. It compares path spellings literally,
without resolving aliases or links. Use distinct, canonical paths. For
production writes use the descriptor-based operations in `std.fs`.

Run everything with:

```sh
python3 tests/test_storage_replay.py --compiler build/sweat-stage2
```
