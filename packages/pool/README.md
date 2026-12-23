# pool

Bounded reusable storage for objects and I/O buffers. Both containers are
single-owner resources. Construct one per worker before entering a hot loop.
Moving the owner transfers its storage. Mutations take `inout`, with no shared
allocator lock in the package. Both manifests forbid unsafe code.

Add a local dependency using `sweat add pool --path /path/to/sweat/packages/pool`.

## Cancellable deadlines

`pool.deadlines.Deadlines[T]` orders copyable messages by absolute time,
then by insertion order. Supply a monotonic clock or a simulation time in
the same units to both `schedule` and `pop_due`. A rescheduled ticket
moves to the back of its new time group. `next_at()` returns the next wake
time without consuming a message.

`schedule` returns `none` at capacity or on counter exhaustion. A ticket
belongs to one queue and expires on cancellation, delivery or `clear`.
Cancelling returns the payload immediately. The heap keeps only keys and
tickets, with at most twice the queue capacity in entries. Rebuilding it
takes linear time; this queue has no hard real-time guarantee.

```sweat
use pool.deadlines (Deadlines)

fn main() io {
  var timers: Deadlines[String] = Deadlines.new(2usize)
  let h = timers.schedule(10u64, "refresh") else panic("full")
  assert timers.reschedule(h, 20u64)
  assert timers.pop_due(10u64).is_none()
  assert (timers.pop_due(20u64) else "") == "refresh"
  assert timers.cancel(h).is_none()
}
```

## Session slots

The separate `pool.sessions` module supports shared, bounded session pools.
Redis and PostgreSQL use it for admission, deadlines and closing idle
sessions. Each client owns its connections, validates protocol state and
decides whether a returned session can be reused.

* `SessionSlots.new(capacity)` accepts 1 through 64 slots. Supply unique
  nonnegative IDs with `put(id, false)`. Never share an ID between leases.
* `acquire(wait_ms)` returns an idle ID or an error. A zero wait polls once.
  A wait above one hour is invalid. If all sessions have been retired,
  callers get `closed` until the owner replenishes the pool.
* Pair each successful acquisition with one `put(id, true)` or retire the
  lease with `put(-1, true)`. Dispose of a live ID yourself if `put` rejects it.
* `close(dispose)` permanently stops admission. The first caller disposes
  of idle IDs outside the lock. Outstanding leases still belong to callers.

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

## Move-only payloads

`Pool[T]` also stores `resource` payloads that cannot be copied. `get`
reads a payload by value, so instantiating it for a move-only `T` is a
compile error (`E1044`); `insert`, `set`, `recycle` and `remove` move
payloads with `std.mem.replace` and never copy them.

* `insert_or_return(item)` returns `(some(handle), none)` on success and
  `(none, some(item))` when the pool is full or retired, so a refusal
  preserves ownership of the resource instead of dropping it. The plain
  `insert` keeps its older contract and drops the item on refusal.
* Scoped access goes through checkout, since closures cannot take an
  `inout` payload: `take(handle)` moves the payload out and leaves the
  slot occupied but empty, the handle still valid. While checked out,
  `get` returns `none`, `set` and `recycle` refuse (dropping only the
  incoming item), and `is_out(handle)` reports the state.
  `restore_or_return(handle, item)` puts a payload back into the same
  slot and generation, returning `none` on success or the original item
  when the handle is stale, foreign, or the slot is not checked out.
* Removing a checked-out handle frees its slot and returns `none`; the
  taken payload remains the caller's. `clear()` and dropping the pool
  drop each live payload exactly once, and a payload sampled out with
  `take` is dropped only by its new owner.

```swt
use pool (Pool)
resource struct Lease { id: Int }

fn main() io {
  var leases: Pool[Lease] = Pool.new(1usize)
  let (h, returned) = leases.insert_or_return(Lease(id: 1))
  assert returned.is_none()
  var handle = h else panic("insert")
  let (refused_h, refused) = leases.insert_or_return(Lease(id: 2))
  assert refused_h.is_none() && refused.is_some()
  var lease = leases.take(handle) else panic("take")
  lease.id = 2
  // Either restore it here or drop it; the pool never drops it twice.
  assert leases.restore_or_return(handle, lease).is_none()
  let previous = leases.recycle(inout handle, Lease(id: 3)) else panic("recycle")
  assert previous.id == 2
}
```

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
writes can trigger copy-on-write allocations. Initialization allocates
slot and buffer storage. The zero-allocation checks cover the steady-state
workloads below. These APIs have no `@realtime` guarantee.

`Pool` and `FrameBuffers` use `std.uuid.v4` to identify their owner. UUID
generation uses stack storage and requires OS randomness. WASI Preview 1
hosts must supply `random_get`. On Windows and macOS, build with
`--desktop-runtime`. Construction panics if the host fails to provide
random bytes.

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
