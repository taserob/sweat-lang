# `sweat-vcs` (`sgit`) Architecture

Zero-libc, `@forbid(unsafe)` native version control system for **Sweat** and
**TaseOS**—Git-style CLI on the outside, `jj`-grade immutable engine underneath,
architected for **100,000+ concurrent agents**, **offline-first** workflows,
**lossless GitHub bidirectional sync**, and **full TaseOS Cortex visibility**.

## Design Pillars

1. **Security First**
   - 100% `@forbid(unsafe)` + `@deny(unused_must_use)` + zero libc.
   - Domain-separated BLAKE3-256 object IDs (`sgit-blob\0`, `sgit-chunk\0`,
     `sgit-tree\0`, `sgit-commit\0`, `sgit-conflict\0`, `sgit-op\0`,
     `sgit-epoch\0`) prevent cross-type hash confusion.
   - Strict path & ref validation rejects absolute paths, `..`/`.` segments,
     NUL/control bytes, `.git`/`.sgit` case/symlink injection (CVE-2024-32002
     class), and `@{`/`.lock` ref traversal.
   - **Post-quantum dual signatures** (`Ed25519 + ML-DSA-65` via
     `std.pqc.dual_sign_ed25519_mldsa65`) on commits and agent pushes.
   - **Capability-scoped Agent ACLs** enforced server-side before storing
     objects (allowed ref prefixes, allowed path prefixes, byte & object caps).
   - Hard ceilings on inflated sizes, pack object counts, delta chain depth
     (`<= 50`), tree entries, and duplicate-key JSON (`parse_unique_bounded`).
   - Secret tokens read with `std.env.take_and_scrub` and scrubbed from Cortex
     events before persistence or emission.

2. **Performance & Efficiency**
   - **Append-only sharded pack store (`.sgit/objects/packs/`):** immutable
     Zstd-compressed `.spak` segments paired with binary `.sidx` indexes
     (256-entry first-byte fanout table + sorted 32-byte BLAKE3 OIDs + 8-byte
     offsets), read via `File.pread_at` in O(log N) with zero full-file rewrites.
   - **FastCDC content-defined chunking** (gear-hash rolling window, 16 KiB min /
     64 KiB avg / 256 KiB max) for files > 128 KiB so large binaries deduplicate.
   - **256-bit Path Bloom Filters** embedded on every tree & commit for O(1)
     disjoint-change detection in merge trains.
   - **Stat-cached binary index (`.sgit/index.sbin`)** skips hashing unchanged
     files on `sgit status`.
   - **Lightweight overlay worktrees (`.sgit/worktrees/<name>/`)** store only
     dirty files + base OID instead of duplicating full checkouts.

3. **100,000+ Agent Scalability**
   - **256-Shard Refstore (`.sgit/refs/shards/XX.sref`):** refs are partitioned
     across 256 independent shards keyed by BLAKE3(refname)[0], eliminating
     global `packed-refs.lock` contention. Agents write to isolated namespaces
     (`refs/agents/<agent_id>/<branch>`) instead of racing on `main`.
   - **`jj`-style Append-Only Operation Log (`.sgit/ops/`):** every repo
     mutation appends an immutable hash-chained `OpEntry`—enabling instant
     `sgit undo`, concurrent writer safety, and complete auditability.
   - **First-class Conflict Objects:** merges never wedge a workspace; conflicts
     materialize as structured `Conflict` objects (with base/ours/theirs hunks)
     and optional Git-style working-tree markers.
   - **Hierarchical Parallel AST-Aware Merge Train:** `O(log N)` batch tree
     reduction—disjoint paths do O(1) Merkle tree splices, same-file `.swt`
     edits run Sweat declaration-level 3-way semantic merge, and true conflicts
     route cleanly without blocking non-conflicting agents.
   - **O(1)-CPU Pull Fan-Out via Immutable Sealed Epoch Bundles (`.sgit/epochs/`):**
     finalized `main` batches seal into immutable, signed, BLAKE3-addressed
     `.sepk` bundles served statically with zero per-client repacking.

4. **Offline-First + Lossless GitHub Bidirectional Sync**
   - Pure-Sweat FIPS 180-4 SHA-1 + Git Packfile v2 (`OBJ_COMMIT`/`TREE`/`BLOB`/
     `TAG`/`OFS_DELTA`/`REF_DELTA`) + Git Smart HTTP v2 (`ls-refs`, `fetch`,
     `git-receive-pack`) over `std.tls` / `std.net` / `std.compress`.
   - Bidirectional `b3_oid <-> git_sha1` mapping table preserves exact Git
     commit hashes across round-trips while encoding Sweat provenance in
     standard commit trailers (`Sweat-Change-Id`, `Sweat-B3-Root`,
     `Sweat-Dual-Sig`).
   - Offline sync queue (`.sgit/sync_queue/`) buffers pushes and `land` intents
     while disconnected and reconciles cleanly on `sgit sync`.

5. **Native TaseOS Cortex Visibility**
   - Local and server VCS events emit Ed25519-signed, BLAKE3 hash-chained
     `CortexEvent` records matching `tase-cortex-proto` (`TCRX` v1 40-byte
     BLAKE3-framed wire format + `.sgit/cortex_events.jsonl` offline journal +
     `GET /v1/cortex/events?since=<seq>` live server feed) with provenance URIs
     (`tase://repo/<repo>/commit/<oid>`).

## On-Disk Layout (`.sgit/`)

```text
.sgit/
  HEAD                      # "ref: refs/heads/main\n" or 64-hex detached OID
  config.json               # repo name, remotes, org_did, cortex endpoint, GitHub bridge
  identity.key              # local Ed25519 + ML-DSA-65 identity (0600)
  index.sbin                # sorted binary stat-cached staging index
  objects/
    packs/
      seg-<ts>-<rand>.spak  # immutable Zstd-compressed object segment
      seg-<ts>-<rand>.sidx  # 256-fanout sorted BLAKE3 -> offset index
  refs/
    shards/00..ff.sref      # 256 independent sharded ref files + per-shard locks
  ops/
    head                    # current op-log head OID
    <op_oid>.sop            # immutable hash-chained operation log entries
  epochs/
    latest                  # latest sealed epoch number + OID
    epoch-<N>.sepk          # immutable O(1)-CPU pull fan-out bundle
  worktrees/
    <name>/                 # lightweight overlay worktree metadata + dirty delta dir
  gitmap/
    b3_to_git.map           # lossless BLAKE3 <-> Git SHA-1 index
    git_meta/               # preserved Git commit header metadata for exact round-trip
  sync_queue/               # offline queued pushes & merge-train intents
  acl/
    grants.json             # server-side capability-scoped agent ACL grants
  cortex_events.jsonl       # signed, hash-chained, secret-scrubbed Cortex event log
```
