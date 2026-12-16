# ssha256sum

Print SHA-256 checksums or verify a manifest. Build from the repository root.

```sh
build/sweat-stage2 build apps/ssha256sum --release --strip --no-cache --human -o build/ssha256sum
printf abc | build/ssha256sum
build/ssha256sum -- README.md SPEC.md > sums
build/ssha256sum -c sums
build/ssha256sum --check --quiet < sums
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

On an AMD Ryzen 9 8945HX, median wall time across five release runs
including process startup was 0.231 ms for empty stdin and 450.332 ms
for the cached test file. The streaming compression routine is adapted from Sweat's one-shot
`std.pqc.sha256_bytes`. It uses scalar arithmetic. GNU coreutils 9.12
`sha256sum` took 2.267 ms and 21.615 ms respectively on the same host.
