# sls

`build/sls [-1aAdprU] [--zero] [PATH ...]` lists one name per line,
defaulting to the current directory. Names are literal and sorted by byte.
Use `-r` to reverse, `-U` to skip sorting, `-A` to include hidden names
or `-a` to also include `.` and `..`. Use `-d` to list directories
themselves and `-p` to append a slash to directories. Use `--` before
paths starting with a dash. `-1` is accepted for compatibility.

For arbitrary names, use `build/sls --zero -A PATH` on one directory.
Multiple directories have newline-delimited headers even with `--zero`.
Directory symlink operands are printed as links. The walker buffers each
listing and uses directory entry types where available. With `-aU`,
the two synthetic dot entries always come first. Operand errors return
2, and output errors return 1.

Run `python3 tests/test_directory_cli.py --bench` after building all three
directory tools. On Linux x86-64 with 10,000 empty files, median elapsed
time across 11 warm runs including startup and writing to /dev/null was
6.080 ms sorted and 5.186 ms unsorted. GNU ls 9.12 took 7.533 ms and
5.364 ms respectively in the C locale.
