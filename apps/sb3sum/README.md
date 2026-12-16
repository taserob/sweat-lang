# sb3sum

Print BLAKE3-256 checksums or verify a manifest. Build from the repository root.

```sh
build/sweat-stage2 build apps/sb3sum --release --strip --no-cache --human -o build/sb3sum
printf abc | build/sb3sum
build/sb3sum -- README.md SPEC.md > sums
build/sb3sum -c sums
build/sb3sum --check --quiet < sums
```

Use `-` or omit filenames to read stdin. Use `--` before names starting
with a dash. Checksums cover the raw bytes of each input in 64 KiB blocks.
The manifest format is 64 hex digits, one space, a space or asterisk,
then the filename relative to the working directory or an absolute path.
Use trusted manifests since paths are opened as supplied.

Check mode accepts LF or CRLF and skips empty lines and lines starting
with `#`. It rejects malformed records, manifests without checksums, and
lines longer than 8192 bytes. A manifest on stdin cannot also reference
stdin. Paths containing backslashes, CR, LF or NUL are unsupported.
Status lines print filenames literally. `--quiet` hides successful checks.
Exit codes are 0 for success, 1 for verification or I/O errors and 2 for
invalid options. `--help` and `--version` are available.

## Verification and timings

Build both `ssha256sum` and `sb3sum`, then run
`python3 tests/test_hash_cli.py --bench`. Omit `--bench` for tests only.
The suite compares installed reference commands and checks a 32 MiB
plus 17 byte file under a 16 MiB address-space limit.

On an AMD Ryzen 9 8945HX, `std.pqc.Blake3Hasher` uses CPUID-guarded x86-64
AVX2 8-way SIMD chunk hashing (1.99 GiB/s single-threaded, 7.36× speedup) and
`sb3sum -j N` adds bounded multi-threaded chunk hashing (`16.5 ms` on a 32 MiB
file under a 16 MiB `RLIMIT_AS`). Keyed hashing, extended output and raw
digests are outside this subset. The suite validates against published test
vectors, the repository's independent Python reference, and libblake3 1.8.7.
