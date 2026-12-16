# szstd

Compress or decompress one Zstandard stream with Sweat’s `std.compress`.
Build and run from the repository root.

```sh
build/sweat-stage2 build apps/szstd --release --strip --no-cache --human -o build/szstd
build/szstd events.log > events.log.zst
build/szstd -dc --max-output 16777216 events.log.zst > restored.log
cmp events.log restored.log
```

Omit the input or use `-` to read stdin. Use `--` before filenames beginning
with a dash. Output always goes to stdout (`-c`, `--stdout`). Compression
uses level 3. Select `-d` or `--decompress` to decode concatenated streams.
There is no automatic file naming, metadata restoration or in-place update.
Exit codes are 0 for success, 1 for data or I/O errors and 2 for invalid usage.

`--max-input N` bounds input in either mode. `--max-output N` bounds total
decoded bytes. Each takes a positive byte count and defaults to 268435456
(256 MiB). Compression streams bounded 1 MiB multi-frame Zstandard chunks and
decompression streams frame-by-frame (~2.4 MiB peak RSS vs GNU `zstd` 14.4 MiB).
The decoder supports independent frames. External dictionaries are unsupported.

## Local comparison

Build both sgzip and szstd, then run `python3 tests/test_codec_cli.py --bench`
with gzip and zstd on PATH. The script verifies interoperability before
timing a 9,577,890-byte generated HTTP log on Linux. These x86-64 results
show median wall time over five runs with regular files on stdin and stdout,
including startup. Each tool decodes its own output. The reference uses
its default level. RSS is sampled from Linux VmHWM in a separate run.

| Tool | Encoded bytes | Encode ms | Decode ms | Encode / decode RSS (MiB) |
| --- | ---: | ---: | ---: | ---: |
| szstd | 1,481,991 | 73.5 | 59.3 | 33.0 / 30.4 |
| zstd 1.6.0 | 421,116 | 16.5 | 6.7 | 14.5 / 5.9 |
