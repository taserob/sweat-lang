# spv

```sh
build/sweat-stage2 build apps/spv --release --strip --no-cache --human -o build/spv
build/spv input.bin > output.bin
build/spv -q < input.bin > output.bin
```

`spv [-q|--quiet] [--] [FILE]` streams one file or stdin (`-`, the default)
to stdout through a reusable 128 KiB buffer. `--help` and `--version` print
command information.

By default stderr shows cumulative bytes written and elapsed milliseconds,
even when redirected. Updates follow successful writes at least one second
after the last report, with a final line marked `(done)` on success.
A blocked read or write pauses updates. Quiet mode suppresses progress
and preserves errors. Use blocking streams. Rate limits, percentage
estimates and multiple input files are unsupported. Exit status is 0 on
success, 1 on I/O failure and 2 on usage errors.

## Local measurement

Build both spv and stee and run `python3 tests/test_fanout_cli.py --bench`.
The harness verifies output and reports median wall time over five runs
including startup and Python pipe handling. On Linux x86-64 (Ryzen 9
8945HX), copying 16 MiB between pipes took 29.67 ms with progress,
22.94 ms with `-q` and 31.10 ms with cat. Empty input took 0.28 ms,
0.27 ms and 2.10 ms respectively. The harness also checks and times
`pv -q` when available. This machine lacked pv.
