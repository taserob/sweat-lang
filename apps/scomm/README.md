# scomm

`build/scomm [-123z] [--] LEFT RIGHT` merges two byte-sorted files.
Use `-` for one stdin input. Output columns contain left-only, right-only
and common records, separated by tabs. Flags `-1`, `-2` and `-3` suppress
the corresponding columns. For example, `build/scomm -12 old new` prints
the intersection, pairing duplicate records one at a time. Use `-z` for
NUL-delimited records.

The merge streams both files with buffers that grow for long records.
Comparison always uses byte order, independent of locale. Each input is
checked for descending records, even if both files are identical. Disordered
input can produce output before the diagnostic. Status is 0 on success
and 1 for invalid options, unsorted input or I/O errors.

Build from the repository root with
`build/sweat-stage2 build apps/scomm --release --strip --no-cache --human -o build/scomm`.
Build [sdiff](../sdiff/) and [scmp](../scmp/) too, then run
`python3 tests/test_compare_cli.py --bench` for checks and local timings.

On Linux x86-64, nine warm runs with startup and captured output gave
median times of 0.20 ms for scomm and 1.47 ms for GNU comm on empty files.
Merging 75,000 and 50,000 sorted records with 25,000 common entries took
13.00 ms and 5.29 ms respectively.
