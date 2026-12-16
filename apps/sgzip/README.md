# sgzip

Compress or decompress one gzip stream with Sweat’s `std.compress`.
Build and run from the repository root.

```sh
build/sweat-stage2 build apps/sgzip --release --strip --no-cache --human -o build/sgzip
build/sgzip events.log > events.log.gz
build/sgzip -dc --max-output 16777216 events.log.gz > restored.log
cmp events.log restored.log
```

Omit the input or use `-` to read stdin. Use `--` before filenames beginning
with a dash. Output always goes to stdout (`-c`, `--stdout`). Compression
uses level 3. Select `-d` or `--decompress` to decode concatenated streams.
There is no automatic file naming, metadata restoration or in-place update.
Exit codes are 0 for success, 1 for data or I/O errors and 2 for invalid usage.

`--max-input N` bounds input in either mode. `--max-output N` bounds total
decoded bytes across all members. Both limits are optional and take positive
byte counts. Set both explicitly for untrusted files. The CLI streams its
output and a late error can leave partial data on stdout. Check the exit
code before using the result.

The decoder reads up to 48 KiB of compressed input per batch. It retains
32 KiB of history for back-references and resets that history for each gzip
member. The workspace grows with the decoded size of a batch. The fast path
decodes a complete length and distance pair from a 64-bit window. The
incremental decoder handles partial codes at input boundaries. Both paths
check output limits and verify each member’s CRC-32 and uncompressed size.

## Local comparison

Build both sgzip and szstd, then run `python3 tests/test_codec_cli.py --bench`
with gzip and zstd on PATH. The script verifies interoperability before
timing a 9,577,890-byte generated HTTP log on Linux. On an AMD Ryzen 9
8945HX pinned to CPU 9 with `taskset -c 9`, these results show median wall
time over five runs with regular files on stdin and stdout,
including startup. Each tool decodes its own output. The reference uses
its default level. RSS is sampled from Linux VmHWM in a separate run.

| Tool | Encoded bytes | Encode ms | Decode ms | Encode / decode RSS (MiB) |
| --- | ---: | ---: | ---: | ---: |
| sgzip | 1,014,328 | 43.9 | 8.3 | 1.1 / 1.2 |
| gzip 1.15 | 1,004,364 | 27.0 | 6.9 | 2.7 / 2.5 |
