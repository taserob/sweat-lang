# CPU dispatch

Use one `Dispatch` per application to select CPU implementations of CRC32C
and binary Hamming distance. This package targets Linux x86-64 and AArch64.
It uses native Sweat assembly internally. Callers can use the API with
`"unsafe": "forbid"`.

Add `"dispatch": { "path": "../../packages/dispatch" }` to the application's
`dependencies` in `sweat.json`. Adjust the path to the application.

```sweat
module dispatch_demo.main

use dispatch (Dispatch)

fn main() io {
  let cpu = Dispatch.detect()
  let prefix = cpu.crc32c(b"123")
  assert cpu.update_crc32c(prefix, b"456789") == 0xe3069283u32
  let distance = cpu.hamming(b"abc", b"abd") else panic("different lengths")
  assert distance == 3usize
}
```

* Detect once outside hot loops. The returned value can be copied to
  worker threads. There is no global cache or environment override.
  `capabilities()` returns an independent snapshot. Changing the snapshot
  leaves the dispatcher's private selection unchanged.
* On x86-64 the probe uses CPUID. It checks OSXSAVE and XCR0 before reporting
  usable vector state for AVX2, AVX-512F and FMA. The CRC32C and Hamming
  paths check SSE4.2 and POPCNT independently.
* On AArch64 the probe reads up to 4096 bytes of `/proc/self/auxv` and
  uses the [Linux hardware capability flags](https://docs.kernel.org/arch/arm64/elf_hwcaps.html)
  for NEON and CRC32. It chooses the fallback paths if the file cannot be
  read or lacks AT_HWCAP. Deploy with a trusted procfs mount.
* `crc32c(data)` and `update_crc32c(previous, data)` use the Castagnoli
  polynomial. Supply zero for an initial checksum. The accelerated loop
  processes 32 bytes per iteration and reads only complete words and the
  remaining individual bytes. Use a cryptographic authenticator for
  tamper detection.
* `update_crc32c_prefix(previous, data, used)` checksums the first `used`
  bytes without copying a slice. It returns `none` for lengths beyond the
  buffer and preserves the previous checksum for an empty prefix. Pass
  the actual byte count from a short read or the `used` field of a
  [pooled block](../pool/) to leave old data in the unused tail out of
  the checksum.
* `hamming(left, right)` counts differing bits in equal-length byte
  sequences and returns `none` for a length mismatch.
* `Dispatch.baseline()` forces the standard library CRC32C and a software
  bit-count implementation. The compiler's automatic vectorization and
  built-in string operations remain independent of this package.

## Verification

```sh
python3 tests/test_dispatch.py --benchmark
python3 tests/test_dispatch.py --qemu
```

The suite checks short inputs, 32-byte block boundaries, larger vectors,
seeded updates, partial buffers, concurrent calls and private field enforcement. The optional
QEMU run checks reduced x86 instruction sets and emulated AArch64. It needs
both x86-64 and AArch64 user-mode QEMU.

Timing uses 32 passes over 1 MiB of input per run, one warmup and seven
measured runs, alternating order. Hamming reads two 1 MiB arrays. The
reported rate counts logical bytes compared. Inputs are reused, so this
measures hot buffers and excludes CPU detection and data generation.
