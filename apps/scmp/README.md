# scmp

`build/scmp [-s] [--] FILE [FILE]` compares arbitrary bytes. Use `-` for
stdin or omit the second file. The first mismatch goes to stdout with
one-based byte and LF-based line numbers. A shorter input produces an EOF
diagnostic on stderr. Use `-s` to suppress differences and open errors.
Exit status is 0 for equal files, 1 for differences and 2 for errors.

Two reusable 64 KiB buffers allow uneven reads from pipes. Complete blocks
are compared directly. Short blocks and the first unequal block use a byte
loop. Skip offsets and lists of all differences are unsupported.

Build from the repository root with
`build/sweat-stage2 build apps/scmp --release --strip --no-cache --human -o build/scmp`.
Build [sdiff](../sdiff/) and [scomm](../scomm/) too, then run
`python3 tests/test_compare_cli.py --bench` for checks and local timings.

On Linux x86-64, nine warm runs with startup and captured output gave
median times of 0.21 ms for scmp and 0.50 ms for GNU cmp on empty files.
For two 16 MiB files differing at the last byte the medians were 15.78 ms
and 8.40 ms respectively.
