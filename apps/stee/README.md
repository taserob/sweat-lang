# stee

```sh
build/sweat-stage2 build apps/stee --release --strip --no-cache --human -o build/stee
build/stee copy-a copy-b < input.bin | build/spv > copy-c
```

`stee [--] [FILE ...]` copies stdin to stdout and overwrites every named file.
Use `--` before filenames starting with a dash. A lone `-` names a file.
`--help` and `--version` print command information.

One 128 KiB buffer feeds all outputs in order, starting with stdout. Each
file has a 4 KiB writer flushed after each chunk. A slow reader stalls the
producer and other readers. Use blocking descriptors. Opening a FIFO waits
for its reader. Avoid naming the input as a destination because opening
each file truncates it. Append mode and signal control flags are unsupported.

A failed open, write (including broken pipes), or close sets status 1 while
healthy outputs continue. Reading stops on EOF, read error, or loss of all
outputs. Usage errors return 2 and success returns 0.

## Local measurement

Build both commands and run `python3 tests/test_fanout_cli.py --bench` from
the repository root. After checking slow readers and output failures, the
harness times five runs per command and verifies every copy. On Linux x86-64
(Ryzen 9 8945HX), median elapsed time for 16 MiB piped through stdin and
stdout with two additional temporary files was 27.88 ms for stee and
32.44 ms for tee. Empty input took 0.31 ms and 2.05 ms respectively.
These times include process startup, Python pipe handling and cached writes
without a disk sync.
