# stree

`build/stree [-a] [-d] [-f] [-L DEPTH] [PATH]` prints a depth-first
listing of one root, defaulting to the current directory. Each level
adds two spaces. Use `-f` for unindented paths including the root prefix,
`-d` for directories only, and `-a` to show hidden entries. The root
is depth zero. Use separate flags and `--` before a dash-prefixed path.

The iterative walker sorts siblings by byte, retains pending siblings
in memory and uses directory entry types where available. It does not
descend into discovered symlinks. Names are literal, so embedded newlines
are ambiguous. There are no connector graphics, link targets or totals.
Invalid usage or missing root returns 2. Listing and output failures return 1.

Run `python3 tests/test_directory_cli.py --bench` with all three directory
tools built. On Linux x86-64, `stree -f` took 8.289 ms for one directory
with 10,000 empty files, median of 11 warm runs including startup and
output to /dev/null. The test checked output against a Python traversal.
The optional tree comparison was unavailable on the timing host.
