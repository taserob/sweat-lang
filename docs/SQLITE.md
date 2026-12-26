# SQLite journaling, revisions and secure deletion

`std.sqlite` reads and writes SQLite Format 3 databases using rollback
journals or a write-ahead log (WAL). To switch a writable file outside a
transaction, query `PRAGMA journal_mode=WAL` or `PRAGMA journal_mode=DELETE`
and check the returned mode. `Db.journal_mode()` reports the last observed
mode or `""` after close. Refresh it with `PRAGMA journal_mode`. In-memory
databases use separate journaling. Writes to files with auto-vacuum or
reserved page data are unsupported.

## Compare committed snapshots

Read `PRAGMA sweat_change_counter` inside the same read transaction as the
data you cache. It returns one integer named `sweat_change_counter`. The
first read after a deferred `BEGIN` pins a snapshot. Other WAL writers can
commit while the reader continues to see that revision and its rows.

```sql
BEGIN;
PRAGMA sweat_change_counter;
SELECT id, title FROM items ORDER BY id;
COMMIT;
```

Compare the token for equality across connections to the same database.
In rollback mode the token is the file change counter. In WAL mode Sweat
uses the rolling checksum through the last committed frame. This detects
stock SQLite updates that leave page one unchanged. The live WAL index
retains that checksum through a restart or truncation. A writer can spill
uncommitted pages into a new WAL and roll back without changing the token.

When no commit checksum is available, the first request for a revision
hashes the committed main file in 64 KiB chunks, skipping SQLite's locking
page. This detects changes even when a checkpoint preserves the header and
file timestamps repeat. An open connection reuses the result while the same
shared index and snapshot remain valid. Without a live index, each new read
transaction that requests a revision must scan the file again.

After the last connection closes or an empty index is rebuilt, the switch
to a main-file hash can invalidate a cache even when the rows are unchanged.
The token can wrap or recur. Use it for cache invalidation only; ordering,
persistent IDs and conflict resolution require application-level versions.
Track file replacement separately.

Watch the parent directory for the database and its `-wal` file. Recheck
the revision after arming the watch and after a wakeup. A filesystem event
can precede publication of the commit. End the read transaction before
waiting for another change.

## Clear deleted content

Set `PRAGMA secure_delete=ON` before deleting data. Query the pragma to
check the mode on each connection that writes to the database.

| Mode | Result | Behavior |
| --- | ---: | --- |
| `OFF` (default) | 0 | Freed pages can retain their previous contents. |
| `ON` | 1 | Clears deleted cells and freed pages, including overflow pages. Rollback can still restore the original contents. |
| `FAST` | 2 | Clears content on pages already being written. Freelist pages can retain old data. |

An unqualified setting applies to all databases currently attached to the
connection. New attachments inherit the main setting. Qualify the pragma
to target one database, for example `PRAGMA aux.secure_delete=ON`.

In WAL mode the main file can retain old pages until checkpoint, and the
WAL can retain earlier versions until truncation. Secure deletion cannot
erase retained journals, backups, filesystem snapshots or copies on the
underlying storage device.

## Checkpoint a WAL

`Db.wal_checkpoint(mode)` supports `.passive`, `.full`, `.restart` and
`.truncate`. It returns the log and checkpointed frame counts, or `(-1, -1)`
without WAL. `PRAGMA wal_checkpoint(TRUNCATE)` also reports a busy flag:
check for `(0, 0, 0)` before assuming the log was truncated. A reader that
still needs WAL frames prevents a restart or truncation. Once all committed
frames have been copied to the main file, readers that use only that file
can stay open during either operation. They still block later checkpoints
that would overwrite their snapshot. Use `Db.backup_to` for a consistent
copy. Truncation keeps the shared index file large enough for other
connections' mapped views.

After a crash, the first writable connection rebuilds the shared index
from the WAL. If a read-only connection opens first, it reads committed
frames directly and leaves the abandoned index untouched. This can block
a writer or checkpoint until the read transaction ends.

Keep standalone copies without a shared-memory index offline. A read-only
handle that starts without `-shm` cannot initially block an explicit
checkpoint. If an index appears, the reader tries to lock and verify the
original main file before using newly read pages. If it cannot confirm the
snapshot, it returns `SQLITE_BUSY`; roll back and retry the whole transaction.
Never delete a live `-wal` or `-shm` file.

## Back up a snapshot

Call `db.backup_to(path)` from a read transaction to copy its pinned
snapshot, including pages still in the WAL. Choose a fresh path in a
writable directory. Sweat syncs a temporary file there before publishing
the copy. If another process creates the destination during the copy,
publication returns `SQLITE_BUSY` and leaves that destination intact.
Android uses `renameat2` with `RENAME_NOREPLACE` so this works in
directories that prohibit hard links.

If the destination already holds a rollback-mode database, Sweat needs
an exclusive lock and updates it in place under a rollback journal.
An existing WAL-mode database cannot be a backup destination.
