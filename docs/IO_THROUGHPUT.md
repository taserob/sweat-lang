# Buffered and vectored I/O

Use `std.io` for sequential input and output. A `BufReader` or `BufWriter`
belongs to one stream. Give each worker its own stream or coordinate access
with a lock. Copying the wrapper shares the underlying file descriptor and
file position. It does not duplicate a file or synchronize concurrent users.

For numeric columns, use [`write_int` and `write_u64`](COLLECTIONS.md#write-decimal-numbers-to-a-stream)
to format decimal values without temporary strings. The `_line` methods
also write the newline. Measure both paths with
`python3 tests/test_io_throughput.py --benchmark`.

## Reuse one buffer

For a blocking transfer, allocate once and write only the prefix filled
by the last read. Both operations accept safe Sweat values.

```sweat
@forbid(unsafe)
module copy_stream

use std.io (BufReader, BufWriter)
use std.rt (zeroed_bytes)

fn main() io fails IoError -> Unit {
  var input = BufReader.new(0)
  var output = BufWriter.new(1)
  var data = zeroed_bytes(65536usize)
  loop {
    let n = (inout input).read_into(inout data)?
    if n == 0usize { break }
    (inout output).write_prefix(data, n)?
  }
  (inout output).flush()?
}
```

`read_into` consumes pending buffered bytes first. If there are none, it
reads directly into `data`. A short read can occur before EOF. A zero count
indicates EOF when the destination has nonzero length. The unread suffix
retains its old contents. A shared destination detaches on mutation, so
keep a unique owner when reusing storage. `write_prefix` rejects counts
larger than the buffer.

The default 4 KiB staging buffer is allocated on the first refill.
A reader used only for direct reads can skip this allocation entirely.
Use `BufReader.with_capacity(fd, n)` to allocate staging space up front.

Use `read_bytes(n)` to fill a newly owned buffer up to `n` bytes or EOF.
The reader uses direct reads for requests from its staging buffer size up
to 64 KiB when no input is pending. Larger requests grow with actual
input. `read_line()` scans whole input blocks for LF and handles CRLF
even when the terminator crosses block boundaries. Both `read_line()`
and `read_all()` can allocate in proportion to the input. Use bounded
buffers for untrusted streams. A final CR without an LF is data.

## Reuse storage for binary records

`reader.read_until_into(delimiter, inout dst)` copies through the first
matching byte, including the delimiter. A successful zero count means EOF
before any data. An unterminated final record succeeds if it fits. The reader
leaves bytes after the record buffered for the next call. Use only the first
`n` bytes of the destination since the rest can contain previous data.

```sweat
@forbid(unsafe)
module binary_records

use std.io (BufReader, BufWriter)
use std.rt (zeroed_bytes)

fn main() io fails IoError -> Unit {
  var input = BufReader.with_capacity(0, 65536usize)
  var output = BufWriter.new(1)
  var record = zeroed_bytes(8192usize)
  loop {
    let n = input.read_until_into(0u8, inout record)?
    if n == 0usize { break }
    output.write_prefix(record, n)?
  }
  output.flush()?
}
```

The byte limit is the destination length, including the delimiter. The
reader never grows this buffer. A shared destination detaches before the
first write. A zero-length destination accepts EOF only. On error 27 the
destination contains the full prefix and the first excess byte is still
pending. Call `reader.skip_until(delimiter)?` to discard the remainder
through that delimiter or EOF. For other I/O errors, discard any partial
record. The reader may have advanced during earlier successful refills.

If a record exactly fills the destination without a delimiter, the reader
needs another byte or EOF to decide if it fits. Both this check and skipping
can block. For untrusted peers, enforce a deadline separately or disconnect
on overflow. No character decoding or CRLF conversion is performed.

### Binary record throughput

Run `python3 tests/test_records.py --compiler build/sweat` for correctness
and `taskset -c 7 python3 tests/bench_records.py --compiler build/sweat`
for a local comparison with Rust. Pick an available CPU. The harness writes
two deterministic, approximately 32 MiB files with NUL-terminated records
and reads them from the warm file cache. Each side reuses an 8 KiB record
buffer and a 64 KiB reader. Rust uses `BufRead::read_until` with
`Read::take(8193)` to detect overflow. Both runs check the count, total
length and a checksum sampling the first, middle and last byte of each
record. The timer covers reading and checking, excluding setup and reporting.

| Record lengths including NUL | Records | Sweat release | Rust 1.100.1 native release |
|---|---:|---:|---:|
| 1–127 bytes | 523,798 | 21.941 ms (1.42 GiB/s) | 15.024 ms (2.08 GiB/s) |
| 1–8,192 bytes | 8,281 | 5.317 ms (5.88 GiB/s) | 6.216 ms (5.03 GiB/s) |

Both implementations recorded zero heap allocations inside the measured
loop. The figures are medians of nine alternating runs after one warmup on
Linux x86-64, AMD Ryzen 9 8945HX. Rust used `-O -C target-cpu=native`.
Rust led on short records and Sweat led on the longer mix. These results
measure cached file reads and parsing on this machine.

## Input limits and exact reads

| Operation | Behavior |
|---|---|
| `std.fs.read_bounded(path, n)` | Opens without following a final symlink. Reads at most one byte past the limit to distinguish exact EOF from overflow. |
| `reader.read_all_bounded(n)` | Returns the remaining input as a string if it fits. |
| `reader.read_line_bounded(n)` | Returns the next line without LF or CRLF. The terminator is excluded from the byte count. EOF before any input returns `Option.none`. |
| `reader.read_exact_into(inout dst)` | Fills an existing buffer across short reads. Early EOF returns error 5 and keeps the prefix already read. |
| `child.read_stdout_bounded(n)` and `child.read_stderr_bounded(n)` | Read text through EOF and close the selected pipe on success or error. |

The bounded operations return `IoError` code 27 on overflow. A zero limit
allows only empty payloads. Buffered readers can read ahead by a block.
An oversized line can span blocks, so the reader may have consumed part of
it when the error arrives. Call `reader.skip_line()` to discard the rest
through LF or EOF before resuming. Skipping uses the existing buffer and
can block until the sender ends the line.

Call `child.wait()` to reap a subprocess even after a read failure. Drain
both output streams concurrently if the child may fill both pipes.
Byte limits do not impose a time limit.

## Closing files

Close each file explicitly, including on error paths. For a fallible read,
save the result, close the file, then propagate the error.

```sweat
use std.io (BufReader)

fn load(path: String) io fails IoError -> String {
  var reader = BufReader.open_regular(path)?
  let result = reader.read_all_bounded(1048576usize)
  reader.close()
  result?
}
```

Streams opened by path own the descriptor even if it is 0, 1 or 2.
`new` and `with_capacity` borrow these three standard descriptors and
take ownership of higher descriptors. Closing invalidates that wrapper.
Repeated closes of the same wrapper are safe. Avoid using or closing
other copies after one copy closes the descriptor.

`BufWriter.close()` attempts a final flush, releases the owned descriptor
even on failure, and returns the first error. For retryable writes,
call `flush()` before closing and handle a pending suffix there.

On WASI Preview 1, use `new` or `with_capacity` with a descriptor supplied
by the host. The same ownership rules apply. A reachable `close()` needs
the `fd_close` import, even when a call borrows a standard stream and skips
the host close. Buffered reads and writes use `fd_read` and `fd_write`.
Path-based opening and creation remain unavailable on this target.

## Scatter and gather on Linux

```sweat
use std.io (write_vectored)

fn send_frame(fd: Int, ref parts: List[Bytes]) io fails IoError -> Unit {
  var offset = 0usize
  loop {
    let n = write_vectored(fd, parts, offset)?
    if n == 0usize { break }
    offset += n
  }
}
```

`write_vectored(fd, parts, offset)` gathers separate byte buffers into one
write. `read_vectored(fd, inout parts, offset)` scatters input across
pre-sized byte buffers. Both borrow the descriptor, skip empty buffers,
and issue one Linux syscall for up to 64 nonempty buffers, retrying
interruptions. The offset counts bytes across all buffers. An offset at
the end returns zero, and an offset beyond it returns an invalid-argument
error. Each call returns the number of bytes transferred. A zero-byte read
with space remaining means EOF. The caller must handle a final partially
filled batch. Writing that entire batch could disclose stale bytes.

Keep batches small for long streams. Each call walks from the beginning
of the list to resolve its offset. For nonblocking descriptors keep the
offset across readiness events and resume at `offset + n` after each
successful transfer. An `IoError` with code 11 means the operation would
block. Avoid mixing these raw descriptor operations with buffered readers
or writers on the same stream. Flush buffered output before switching.

`BufWriter.flush()` retains the unsent suffix on failure. Its `buffered()`
count tracks only bytes still pending. Large writes that bypass the internal
buffer can make partial progress before returning an error. Use
`write_vectored` for resumable nonblocking output.

## Verification and local measurements

```sh
python3 tests/test_io_throughput.py --compiler ./build/sweat-stage2
python3 tests/test_io_throughput.py --compiler ./build/sweat-stage2 \
  --benchmark --baseline-compiler /path/to/previous/sweat
```

The tests run native x86-64 Linux binaries and also run AArch64 Linux
binaries when QEMU is available. They include overlapping ownership,
buffer boundaries, EOF, invalid offsets, and forced short writes on a
nonblocking pipe. The optional benchmark transfers a 16 MiB file, checks
every output byte, and reports the median of five timed transfers after
one warmup. It includes process startup and excludes the output check.
The measurement depends on the file cache and temporary filesystem.
