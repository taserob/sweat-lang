# sdiff

`build/sdiff [-q] [-u|-U N|--unified[=N]] [--] LEFT RIGHT` reports changes in
normal `diff` format or unified (`-u` / `-U N`) format.
Use `-` for stdin. The final LF matters. With `-q` the first unequal line
ends the comparison and only the filenames are reported. Exit status is
0 for equal files, 1 for differences and 2 for errors.

This tool treats all input as text and supports neither side-by-side display
nor directory traversal. It trims identical prefixes and suffixes using SIMD
`mem_first_diff`, hashes lines with 64-bit FNV-1a, and runs a linear-space
divide-and-conquer Myers O(ND) diff algorithm.

Build from the repository root with
`build/sweat-stage2 build apps/sdiff --release --strip --no-cache --human -o build/sdiff`.
Build [scmp](../scmp/) and [scomm](../scomm/) too, then run
`python3 tests/test_compare_cli.py --bench` for checks and local timings.

On Linux x86-64, warm runs with startup and captured output gave median times
of 1.93 ms for `sdiff` vs 2.65 ms for GNU `diff` (1.37× faster) on 150,000 lines
with a change on the last line, and byte-exact parity on scattered 5,000-line
normal and unified diffs.
