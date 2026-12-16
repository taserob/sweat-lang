# Batched file I/O on Linux

`BatchFile` submits multiple positional requests through one
[io_uring](https://man7.org/linux/man-pages/man7/io_uring.7.html) and
lets a caller do other work before collecting the results. A batch covers
one file. Submit several batches on different handles to overlap work across
files. The package targets Linux x86-64 and AArch64 and uses native Sweat
syscalls. It has no dependency on liburing or libc.

Add a path dependency to your application's `sweat.json`, adjusting the
path for the project directory.

```json
{
  "name": "sample",
  "dependencies": { "uring": { "path": "../../packages/uring" } },
  "lints": { "unsafe": "forbid", "unused_must_use": "deny" }
}
```

```sweat
module sample.main

use uring (BatchFile, Mode)
use std.env (args)
use std.io (println)

fn main() io fails IoError {
  var file = BatchFile.open(args()[1], 2usize, 4096usize, Mode.automatic)?
  var page: Bytes = Bytes.empty()
  for _ in 0usize..file.capacity() { (inout page).push(0u8) }
  (inout file).submit_read(0u64, page.len())?
  let ready = (inout file).poll()?
  let count = (inout file).wait_read(inout page)?
  println("ring={file.uses_ring()} ready_on_first_poll={ready} bytes={count}")
}
```

## Selecting a backend

* `Mode.automatic` tries a ring and registered buffer at open time. When
  initialization fails it uses blocking `pread64` and `pwrite64`. Check
  `uses_ring()` and `fallback_errno()` to see the selected backend and any
  setup error. Many containers restrict io_uring and processes can run out
  of locked memory. An automatic fallback can block inside submission.
* `Mode.required` fails if ring setup or buffer registration fails. This
  happens before opening or creating the target file. The kernel can still
  perform some work synchronously during submission.
* `Mode.blocking` skips all ring syscalls. This is useful for comparing
  the cost of small cached batches on a deployment host. All modes require
  Linux 5.6 or later with `openat2`.

## Batch operations

* `open(path, depth, block, mode)` opens a regular file for reads.
  `create(path, depth, block, mode)` exclusively creates a file for writes
  with mode 0600 subject to umask. It fails if the path already exists.
  The file is visible immediately. For durable contents call `sync()`
  after collecting writes. Applications that require atomic publication
  should use `std.fs.NewFile`.
* Use depth 1–128 and block sizes 1 byte–1 MiB. The batch capacity,
  `depth * block`, cannot exceed 4 MiB. Each handle owns one reusable
  private mapping of this size. The ring pins the mapping with
  [buffer registration](https://man7.org/linux/man-pages/man2/io_uring_register.2.html)
  and uses fixed-buffer reads and writes. It also registers the file when
  supported. Account for aggregate memory and locked-page limits across handles.
* `submit_read(offset, size)` and `submit_write(offset, data)` divide a
  contiguous range into up to `depth` requests, including a partial last
  block. A read returns the available prefix through EOF. A write snapshots
  the bytes before returning, so a producer can reuse its input immediately.
* `submit_reads(offsets)` gathers one full block per `List[U64]` offset,
  in list order. Read offsets may repeat. A short block at EOF fails the
  batch with error 61 and leaves the destination unchanged.
  `submit_writes(offsets, data)` scatters one full block per offset from
  packed data. Write offsets must be sorted and non-overlapping.
* Only one batch can be active per handle. `poll()` collects available
  completions without waiting and reports whether all requests have
  completed. Always call `wait_write()` or `wait_read(inout destination)`
  to collect the byte count and finish the batch. The destination must
  hold the full requested size. A too-small buffer can be retried. Only
  the returned prefix is written. Use an unshared buffer to avoid a
  copy-on-write allocation.
* Waiting can perform positional I/O for a known short transfer. Submission,
  completion or transfer errors disable the handle. Requests with uncertain
  completion are never replayed. A failed write may have modified part of
  the file. Dropping the handle drains a healthy pending batch and closes
  mappings and descriptors. Explicitly wait to observe errors.

## Boundaries

Paths reject embedded NUL bytes and symlinks in all components. The opened
descriptor is checked for a regular file. Select paths under trusted
directories and constrain user-controlled offsets to the application's
file size limits. The API permits absolute paths, parent components and
sparse files. It enforces signed 64-bit file ranges. It provides no snapshot
isolation if another process modifies a file. Never share a live ring with
a forked process. This API provides no hard deadline for storage operations.

## Verification and timing

```sh
python3 tests/test_uring.py
python3 tests/test_uring.py --require-ring --benchmark
python3 tests/test_uring.py --aarch64
```

The required-ring run fails on a host where the kernel path cannot be
exercised. Tests cover queue wraparound at non-power-of-two depths, sparse
and contiguous transfers, EOF, duplicate reads, write conflicts, files
exceeding a process limit, short destinations, caller buffer reuse, file
descriptor cleanup and fallback under restricted environments. The
AArch64 check uses QEMU user emulation, which may select the blocking backend.

The benchmark alternates backend order and reports medians of seven runs
after one warmup. Each direction transfers 64 MiB as 512 batches of 32
discontiguous 4 KiB blocks over warm files. Timings include packing or
copying and waiting, and exclude file creation, registration and final
`fsync`. It checks read data, sparse output and zero additional Sweat
heap allocations during the timed loops. These page-cache measurements
do not predict storage device throughput. Compare both modes on your
workload, especially when writes dominate.
