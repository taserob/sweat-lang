# `packages/kv` — Zero-Libc Crash-Safe Embedded WAL + LSM-Tree KV & Time-Series Store

100% `@forbid(unsafe)`, zero-libc embedded key-value and time-series storage engine for Sweat.

## Features
- **Append-Only BLAKE3-Checksummed WAL (`wal_*.swwal`)**:
  - Length-prefixed records with per-record `BLAKE3-256` checksums over `(record_len || payload)`, monotonic sequence numbers, and configurable `SyncMode` (`Always`, `Batch`, `None`).
  - **Crash-Safe Recovery**: replays all committed records on open, automatically detects and atomically truncates torn tail writes (partial records or corrupted checksums at EOF), and cleanly rejects mid-file corruption without mutating the log.
- **Immutable `SWKV\x01` SSTables (`sst_*.swkv`)**:
  - Sorted 4 KiB data blocks with intra-block offset tables (O(log N) binary search) and hardware-accelerated per-block `CRC32C` checksums.
  - Binary-search index block + built-in double-hashed **Bloom filter** for fast O(1) negative lookups.
  - 88-byte footer with whole-file `BLAKE3-256` checksum; uses Linux zero-copy `mmap` verification (`std.pqc.blake3_file_mapped`) for large tables (`>= 64 KiB`) with safe streaming `pread64` fallback.
- **Leveled L0 → L1 Compaction & Atomic Manifest (`MANIFEST`)**:
  - Merges SSTables, drops tombstones and expired TTL entries, and publishes `MANIFEST` atomically via temp file + `fsync` + `rename` + directory `fsync`.
- **Full KV & Time-Series API**:
  - `put`, `put_with_ttl_ms`, `get`, `delete`, `exists`, atomic `WriteBatch`, isolated point-in-time `Snapshot`, `scan_prefix`, `scan_range`, `ts_key` / `ts_decode` big-endian time-series helpers, `verify_integrity`, and `stats`.
- **Strict Path Confinement**:
  - Refuses symlinks and `..` traversal across the database directory, ancestors, WAL, `MANIFEST`, and SSTable files via `openat2(RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH | RESOLVE_NO_XDEV)`.
