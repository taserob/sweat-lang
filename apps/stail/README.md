# stail

```sh
build/stail -n 20 server.log
build/stail -F -n 0 server.log
```

Print the last ten records by default. Use `-n N` for a nonnegative count,
`-z` for NUL-delimited records or `-` for stdin. Partial final records are
preserved. Sized regular files are scanned backwards in 32 KiB blocks.
Pipes keep the last N records plus a read buffer in memory.

`-F` follows one existing regular file by name. Every 100 ms it reads new
bytes, resets the offset after visible truncation and checks for a replacement.
Use a direct path. Reopening refuses symbolic links. Changes between polls,
including truncation followed by rapid regrowth, may be missed. Writes to
the old inode after the switch are outside the stream. See
[measurements](../ROADMAP.md#pipeline-measurements).
