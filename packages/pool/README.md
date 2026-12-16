# pool

Bounded reusable storage for objects and I/O buffers. Both containers are
single-owner resources. Construct one per worker before entering a hot loop.
Moving the owner transfers its storage. Mutations take `inout`, with no shared
allocator lock in the package. Both manifests forbid unsafe code.

Add a local dependency using `sweat add pool --path /path/to/sweat/packages/pool`.

## Records

```swt
use pool (Pool)

fn main() io -> Unit {
  var records: Pool[Int] = Pool.new(64usize)
  var id = (inout records).insert(42) else panic("full")
  let saved = id
  let previous = (inout records).recycle(inout id, 99) else panic("stale")
  assert previous == 42
  assert !records.contains(saved)
  assert ((inout records).remove(id) else -1) == 99
}
```

- `Pool[T].new(capacity)` initializes a free list in O(capacity) time.
  Choose copyable or reference-counted records that can be returned by
  value. Use `len()` and `capacity()` to monitor occupancy.
- `insert` returns an optional `Handle`. A full pool returns `none`, including
  the zero-capacity case. Callers can defer work or apply backpressure.
- `contains`, `get`, `set`, `remove` and `recycle` validate the pool UUID, slot
  and generation. A stale handle or one from another pool returns `false`
  or `none`. These operations and insertion take O(1) time in the number of
  slots. Copying or dropping the payload can add work.
- `set` keeps the handle valid. `recycle` returns the previous value, updates
  the handle in place and invalidates its older copies. `remove` returns
  the previous value and frees its slot.
- `clear()` drops stored records and invalidates their handles in O(capacity)
  time while retaining storage. The 64-bit generation counter never wraps.
  After its last value, insertion and recycling return `none`.

## I/O frames

```swt
use pool (FrameBuffers)
use std.io (BufReader, BufWriter)
use std.rt (zeroed_bytes)

fn main() io fails IoError -> Unit {
  var frame = FrameBuffers.new(8usize, 4096usize)
  var scratch = zeroed_bytes(frame.block_size())
  var reader = BufReader.new(0)
  var writer = BufWriter.new(1)
  loop {
    let n = (inout reader).read_into(inout scratch)?
    if n == 0usize { break }
    let h = (inout frame).save(inout scratch, n) else panic("full frame")
    let packet = frame.get(h) else panic("stale packet")
    (inout writer).write_prefix(packet.data, packet.used)?
    if frame.len() == frame.capacity() { (inout frame).reset() }
  }
  (inout writer).flush()?
}
```

`FrameBuffers.new(count, block_size)` prepares `count` fixed-length byte
buffers. Budget for these plus the caller's scratch buffer, handles and
metadata. `save` swaps scratch with a slot in O(1) and returns a handle.
It leaves both unchanged on a full frame, a mismatched scratch length or
a valid byte count exceeding the block size. `get` returns a `Block` value.
**Only the first `used` bytes are valid.** Reused buffers may still contain
bytes from earlier packets. Overwrite the prefix before saving and never
send the unused tail. `reset()` invalidates all handles in O(1) without
wiping storage. A frame retires after its last 64-bit epoch.

Use `frame.payload(handle)` to pass the valid data to an API that accepts
only `Bytes`. A full packet shares the backing buffer until mutation.
A partial packet copies just its `used` bytes. An empty packet returns
`some` with zero bytes. Invalid handles return `none`. For checksumming
without a copy, [Dispatch.update_crc32c_prefix](../dispatch/) accepts
`packet.data` and `packet.used` directly.

Keep the scratch buffer uniquely owned and finish using each returned
`Block` before reusing its storage. Retaining a copy is safe but subsequent
writes can trigger copy-on-write allocations. Initialization uses
`std.uuid.v4` and allocates memory. The zero-allocation checks cover the
steady-state workloads below. These APIs have no `@realtime` guarantee.

## Verification

```sh
./build/sweat-stage2 test packages/pool
python3 tests/test_memory_pool.py --benchmark
python3 tests/test_memory_pool.py --aarch64
```

The harness checks ownership, handles, failure paths, non-power-of-two
capacity and 100,000 operations across four independent worker pools.
It runs debug and release binaries. The optional AArch64 run needs QEMU.

The benchmark measures 200,000 replacements in 1,024 slots, then 512
batches of 64 packets with full 4 KiB writes. Setup and printing are
outside each timed region. All variants must return matching checksums.
The reported allocation count comes from `std.rt.heap_alloc_count`.
Seven runs follow one warmup. Timing is informational.

Plain boxes are a useful baseline when stale references are impossible.
Compare weak box references with `recycle` when records need expiring handles.
Separate removal and insertion can cost more than either. The packet
baseline allocates a new zeroed buffer for each packet. A reused frame
overwrites the entire buffer and skips that initialization. Relative costs
depend on the allocator and packet size.
