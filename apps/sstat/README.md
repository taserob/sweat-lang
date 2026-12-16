# sstat

`build/sstat [-L] [-c FORMAT] PATH ...` prints one line per operand.
Use `-L` to follow symlinks and `--` before dash-prefixed paths.
The default gives name, size, inode, hard link count and modification time.

```sh
build/sstat -c '%n %s %i %h %b %Y %%' README.md
```

The fields above print the literal name, byte size, inode, link count,
allocated 512-byte blocks, Unix modification time in whole seconds and
a percent sign. Each operand uses one statx call. The template is parsed
once. No width modifiers, escape sequences or filesystem formats are
supported. Invalid usage returns 2. Metadata errors skip the affected
operand and return 1 after processing the rest. Output errors return 1.

Run `python3 tests/test_directory_cli.py --bench` with all three directory
tools built. Formatting six fields and a percent sign for 10,000 empty
files on Linux x86-64 took 24.900 ms versus 21.264 ms for GNU stat 9.12.
These are medians of 11 warm runs including startup and output to /dev/null.
