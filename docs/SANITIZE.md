# Memory sanitizer

Run a native test suite with checked raw memory operations on x86-64 Linux.

```sh
sweat test ./my-package --sanitize
sweat test ./my-package --sanitize --filter parser --json
sweat test ./my-workspace --workspace --sanitize --coverage
```

The compiler emits checks directly into the test executable. Normal builds
and ordinary tests retain their existing allocator and instruction paths.

## Example

Save this deliberately failing regression test as `memory.swt`.

```swt
use std.rt (heap_alloc, heap_free, load_u32)

test "partial read" {
  unsafe {
    let p = heap_alloc(7usize)
    let _ = load_u32(p, 4usize)
    heap_free(p)
  }
}
```

Run `sweat test memory.swt --sanitize`. Reading four bytes at offset four
requires an eight-byte allocation. The sanitizer stops this test before the
load and reports the source location, even when the allocator would have had
space in a larger size class. Subsequent tests run in separate child processes.

```text
sweat sanitizer: out of bounds at memory.swt:6:13
[FAIL] partial read
```

With `--json`, the failing entry in `tests` includes a `sanitizer` field
containing the diagnostic. A finding fails the command.

## Checked operations

- `heap_alloc` and `buf_alloc` track requested lengths and allocation class.
  A free requires the original base address and the matching allocator.
  A buffer free also checks the capacity. Releasing an already freed object
  reports a double free.
- Raw byte, 32-bit and 64-bit loads and stores check the entire access.
  This includes unaligned operations, partial tails and aliases into the
  middle of an allocation. Null-page accesses and arithmetic wrap fail.
- Raw volatile reads and writes, 64-bit atomic operations, byte copies,
  memory scans, pixel fills, red/blue channel swaps, indexed word stores,
  word fills, string construction from raw parts and the AES/GHASH block
  intrinsics check their spans. Copies check both ends.
- A freed allocation keeps its old address for the rest of the test.
  Access through a remaining raw pointer reports use after free, even
  after an allocation of the same size.

## Cost and limits

The Linux runner reserves 9 GiB of private virtual address space. The 8 GiB
allocation area and its 1 GiB lookup table use demand paging. Each 32-byte
granule has a four-byte entry identifying its owner. A lookup takes constant
time. Freed addresses remain reserved, so the per-test limit applies to
cumulative allocations including headers, alignment and red zones. Use
`--filter` to isolate a failing test. A host address-space limit below the
reservation can prevent startup.

Checks cover executed operations in this instrumented test run. The mode
uses the unoptimized lowering path to retain checks. It does not track the
lifetime or extent of stack, static, externally allocated or manually mapped
storage. Direct system calls, assembly and memory access inside external
libraries can bypass checks. Converting an address to an integer and back
can lose pointer provenance, particularly if it lands inside another live
object. Use `--race` separately to investigate concurrent accesses.
`--affected`, `--race`, `--fuzz`, `--stage0` and cross-target builds are
incompatible with `--sanitize`.
