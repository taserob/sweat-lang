# Sweat command-line tools

Build 57 native Linux executables with `make cli-tools`, or use a single
target such as `make sjq`, `make sgit` or `make seval`. These binaries in
`build/` run without libc. API inspection uses a Sweat compiler supplied
by the caller. See [sgrep](sgrep/README.md) for the line search interface.

Build the other four applications with `make spack sgpu smotion sreq`. The
Vulkan builds of `sgpu` and `smotion` use the system C linker. The
[full SDK](../tools/README.md#sdk-command-index) includes all 61 applications,
the compiler and nine developer tools.

The [32-command index](ROADMAP.md) covers field projection, sorting,
streaming, filesystem inspection, comparison, process management, archives,
HTTP downloads, hashes and structured data. It includes per-command
examples and local benchmark results. This page covers the remaining core tools,
and the 18 additional standalone tools live in their own directories:
[sbat](sbat/README.md), [sfzf](sfzf/README.md), [sloc](sloc/README.md),
[ssd](ssd/README.md), [smd](smd/README.md), [sproto](sproto/README.md),
[stoml](stoml/README.md), [ssqlite](ssqlite/README.md), [sterm](sterm/README.md),
[sweat-tools](sweat-tools/README.md), [senv](senv/README.md), [shex](shex/README.md),
[sbase](sbase/README.md), [sjwt](sjwt/README.md), [sgit](sgit/README.md),
[sgpu](sgpu/README.md), [seval](seval/README.md) and [sreq](sreq/README.md).

```sh
make test-pipeline-tools
make bench-pipeline-tools
```

The tests use local files, pipes, child processes and a loopback HTTP server.
See [requirements and optional references](ROADMAP.md#local-verification).

## Benchmark directory

[Browse Sweat tool timings](https://sweat.sh/benchmarks/).
To reproduce the measurements on x86-64 Linux, build the applications with
`make cli-tools spack smotion dev-tools`, then run
`python3 tests/bench_tools.py --ucd /path/to/extracted/ucd16`. The suite
uses a Vulkan GPU, local loopback HTTP and the Unicode 16.0.0 database.
It records two warmups and 21 timed runs per tool in `build/tools-bench.json`.

## spack

The standalone [spack image builder](spack/README.md) can package a static
binary or process a Dockerfile. The following builds an OCI layout offline.

```sh
make spack
./build/sweat-stage2 build examples/hello --release --strip -o build/hello
build/spack pack build/hello -t hello:local -o build/hello.oci
build/spack inspect build/hello.oci
make test-spack
```

## swc and scat

```sh
make swc scat
build/swc -lw compiler/src/*.swt
build/scat README.md - < SPEC.md | build/swc
python3 tests/test_stream_tools.py --bench
```

`swc` counts LF bytes (`-l`), words (`-w`) and bytes (`-c`). The default
prints all three in that order with single spaces. A word is a run of bytes
outside ASCII whitespace (9 through 13 and 32). Word state survives short
reads and resets for each file. Multiple inputs get a total. Locale-dependent
Unicode whitespace and display-width counting are outside this interface.

`scat` concatenates binary inputs to stdout. Linux sendfile transfers data
directly when supported. Otherwise a reusable 128 KiB buffer handles short
reads and writes. It refuses to read from the same regular file as stdout,
including through a hard link. As with cat, shell redirection with `>`
can truncate a destination before the command starts.

Both commands read stdin for `-` or an empty file list. Use `--` before
filenames starting with a dash. Both report failed files and exit nonzero.

### Local comparison

On Linux x86-64 (Ryzen 9 8945HX), run
`taskset -c 7 python3 tests/test_stream_tools.py --bench`. The harness
verifies the output separately, then times a warm-cache 70,400,000-byte
text file with stdout redirected to /dev/null. It alternates the programs
and reports 15-run medians after one warmup. GNU coreutils 9.12 runs with
`LC_ALL=C POSIXLY_CORRECT=1` for ASCII word boundaries.

| Task | Sweat ms | GNU ms |
|---|---:|---:|
| Lines, words and bytes | 33.827 | 61.794 |
| Lines only | 13.450 | 12.298 |
| Concatenation | 3.252 | 3.600 |

GNU wc led the line-only test. Copy times vary with the destination.
The null-device measurement does not predict disk or pipe throughput.

## sapi

```sh
build/sapi snapshot packages/charts --compiler ./build/sweat-stage2 -o build/charts.api.json
build/sapi check packages/charts --compiler ./build/sweat-stage2 --baseline build/charts.api.json
```

[sapi](sapi/README.md) compares public package signatures with a saved
baseline. Its offline diff mode works with two existing snapshots.

## sprof

```sh
build/sprof -w 2 -n 15 -- build/sgrep -c 'fn ' compiler/src/stdlib_src.swt
```

[sprof](sprof/README.md) measures wall time, CPU usage, peak resident memory,
I/O and scheduling counters. Use `--compare` for paired runs and `--json`
to save individual samples.

## sfd

```sh
build/sfd -j 8 -t f -e swt '' compiler
build/sfd -H -I -t l '' .
build/sfd -g '*.md' docs
build/sfd -t f -t e '' .
build/sfd -S +1ki --changed-within 7d -e swt '' apps
build/sfd -e swt '' apps -X printf '%s\n' '{}'
```

Search names with a Sweat regex, `-F` substring, or `-g` glob. The first
positional argument is the pattern. Use an empty pattern to specify roots
without filtering names. With no arguments, search the current directory.
Matching uses ASCII smart case, overridden by `-i` or `-s`. Use `-p` to match
the full path and `-a` for absolute output. Directories end in a slash and
`-0` selects NUL termination. Output order depends on worker scheduling.
Use `-c auto|always|never` or `--color=always` to colorize results using
`LS_COLORS` (falling back to match highlighting when unset). Auto mode requires
a terminal and honors `NO_COLOR`. Command arguments always receive plain paths.

Use `-t` for type, `-e` for extension, `-E` to exclude names, `-d` for maximum
depth, or `--min-depth` and `--exact-depth`. The default pool uses at most
eight workers. Explicit `-j` accepts 1 through 32, with 0 choosing the default.

Use `-S` for exact file sizes, `+N` for a minimum or `-N` for a maximum.
Suffixes include `b`, decimal `k` and `m`, and binary `ki` and `mi`.
Use `--changed-within` and `--changed-before` with durations like `2h`
or `7d`, UTC dates or RFC 3339 timestamps. Use `-x` to run a command per
match or `-X` to pass all matches in a single invocation. Both use serial
traversal and pass arguments directly, with no shell expansion. The placeholders
`{}`, `{/}`, `{//}`, `{.}`, and `{/.}` expand to the path, basename, parent,
path without its extension and basename without its extension. With no
placeholder, paths are appended. The system command-line size limit applies.

`--tracked` searches names in a Git index (versions 2 through 4), including
tracked files missing from disk. Metadata filters need the working copy.
Split indexes are unsupported. Use `-H` to include tracked dotfiles.

Hidden entries and ignored paths are skipped unless `-H` and `-I` respectively
are set. `-u` enables both. The walker reads ancestor and local `.gitignore`
files in Git trees, `.git/info/exclude`, global Git excludes, `.ignore`, and
`.fdignore` files up to 1 MiB. It supports comments, negation, directory rules,
`*`, `?`, `**`, `[a-z]`/`[!a-z]` character classes, and `\` escapes. Following
symlinks during traversal is outside this version.

## sdu

```sh
build/sdu -sh compiler
build/sdu -d 1 .
build/sdu --json . | build/sjq .total_bytes
build/sdu -sb build
build/sdu --by-ext --top 10 apps
build/sdu -a --paths-only --min-bytes 1.5M -E '*.tmp' build
build/sdu -o scan.json apps
build/sdu -f scan.json --by-ext
build/sdu --tui apps
build/sdu --tui -f scan.json
```

Report allocated KiB in postorder, with `--all` to include files. Use `-s` or
`--no-tui` for summaries, `-d N` to limit printed depth, `-h` for human-readable
sizes, and `-x` to stay on one filesystem. `-a` selects apparent size as in
bdu. `-b` selects apparent bytes. Apparent totals include file and link sizes
and omit directory metadata. `--json` emits one object per input path with
`root`, `total_bytes`, `disk_bytes`, `apparent_bytes`, `file_count`,
`dir_count`, `symlink_count`, `hardlink_dedup_count`, and
`hardlink_dedup_bytes`. Counts include each name. A directory root
counts toward the directory count. A scan error sets a nonzero exit status.

Run `sdu` without arguments in a terminal, or use `--tui` with one path or
saved scan, to browse the completed scan. Use the arrows or `j` and `k` to
move, Enter or `l` to open a directory and Backspace or `h` to go up.
Press `s` to cycle through size, name and count, `a` to toggle apparent
size, and `q` to quit. The browser escapes controls and non-ASCII bytes in
file names. It keeps the tree in memory and displays it after scanning.

Use `--flat` for ranked entries, `--tree` for indentation, `--by-ext` for
extension totals, or `--paths-only` and `-0` for paths. Ranked views use bytes
unless `-h` is set. `--top N`, `--sort size|name|count` and `--min-bytes SIZE`
control display. The default is 20 entries, unlimited for trees and paths.
With `--top N`, the scan retains at most N display rows per root. Extension
totals still track each distinct extension. JSON `total_entries` counts all
matching entries before truncation.
`-E GLOB`, `--exclude-caches` and `--exclude-kernfs` prune the scan itself.
Save a single scan as ncdu JSON v1 with `-o FILE` or report a saved scan with
`-f FILE`. Both accept `-` for standard I/O. Imports keep the input bytes in
memory and parse one metadata record at a time. Duplicate decoded JSON keys
and NUL bytes in names are rejected. The default input limit is 256 MiB.
Use `--snapshot-limit 1GiB` for a larger trusted scan. The entire document
may contain one JSON value per four bytes of the configured limit, with a
minimum allowance of 1,024 values. Containers count as values. Each header
field and each metadata record may contain up to 65,536 values, and nesting
is limited to 128 levels. Hard-link tracking, detailed reports and exports
need additional memory. Plain listings validate the scan before printing.

A single directory summary without exclusions uses up to 32 workers.
Use `-j N` to set the limit. The coordinator counts
hard links once by device and inode unless `-l` is set. In detailed output,
the first encountered path gets the space. Both filesystem tools use
[walk](../packages/walk/src/lib.swt) for Linux directory records and metadata.
This module isolates the unsafe syscall and buffer operations. Walks skip
symlink traversal and limit recursion to 256 levels.

## sjq

```sh
build/sjq -r .user.name access.ndjson
build/sjq -c . events.json
build/sjq -c 'select(.status >= 400) | {id: .user.id, path, ms}' access.ndjson
build/sjq -sc 'group_by(.status) | map(length)' access.ndjson
printf '%s\n' '{"ms":3}' | build/sjq -c '.ms |= . + 1'
build/sjq --argjson min 400 'select(.status >= $min)' access.ndjson
build/sjq -s 'reduce .[] as $row (0; . + $row.ms)' access.ndjson
build/sjq -r '.path | select(test("^/api/";"i"))' access.ndjson
```

Read whitespace-separated JSON values from stdin or named files. The
filter defaults to identity. Use `-c` for compact output, `-r` for raw
strings, `-j` to join raw outputs, `-S` for sorted keys, `-n` for null input,
and `-e` for status based on the final value. `-s` collects all values into
an array. The special case `-s length` validates and counts one value at a time.
Use `-R` for raw lines or `-Rs` for a single input string. `--raw-output0`
terminates results with NUL and rejects embedded NULs. `--unbuffered` flushes
after each result. Load filters with `-f` and bind data with `--arg`, `--argjson`,
`--rawfile`, `--slurpfile`, `--args` and `--jsonargs`. Access bindings by name
or through `$ARGS`.

With `-s 'group_by(.key) | map(length)'`, sjq keeps the distinct scalar
keys and their counts. For compact records with the same structure, it
counts repeated keys in each input block before updating the totals.
The output follows jq key order. Equivalent numbers such as `1` and
`1.0` share a count, while the string `"1"` has its own group.

For a compact, single-line array of objects, `sjq -c .` can validate the
input and copy it directly without building a JSON tree. It checks every
element before writing the array. Inputs that need reformatting, including
duplicate keys and escaped strings, go through the full JSON parser.

The supported jq subset includes paths, negative array indices, iteration,
pipes, comma, `//`, object and array construction, comparisons, `and`/`or`/`not`,
`select`, `map`, `length`, `keys`, `type`, `empty`, `add`, `to_entries`,
`from_entries`, `"\(...)"` string interpolation, and scalar-key `group_by`,
`unique_by` and `sort_by`. Arithmetic supports checked integers and F64
floating-point (`+`, `-`, `*`, `/`, `%`, unary `-`, plus `std.math` helpers),
array/object `+`/`-`/`*`, and string concatenation. Use `=`, `|=`, `+=`, `-=`,
`*=`, `/=`, `//=` or `del` with static paths such as `.user.tags[1]`. Format
values using `@csv`, `@tsv`, `@json`, `@text`, `@base64`, `@base64d`, `@uri`
or `@html`. Object fields and comparison operands expect a single result.

Bind values with `as $name` and use `if … then … elif … else … end`, `reduce`,
`foreach`, `walk`, `transpose`, `combinations`, `while`/`until`, `limit`,
`try`/`catch`/`?`/`error`, `paths`/`getpath`/`setpath`/`delpaths`, `$ENV`/`env`,
and `@sh`. Definitions support both value parameters and filter parameters,
e.g. `def scale($n): . * $n; def twice(f): f | f; map(twice(scale(2)))`.

`test`, `match`, `capture`, `scan`, `sub` and `gsub` use `std.regex`. Flags are
`g` and ASCII `i`. Use independent capture groups with unambiguous boundaries,
such as `capture("(?<key>[A-Z]+)=(?<id>[0-9]+)")`. `sub`/`gsub` accept both
literal replacements and capture-evaluating replacement filters.

## sawk

```sh
build/sawk -F, '{ s += $3 } END { print s }' data.csv
build/sawk '$2 >= 400 { print $1, $2 }' access.log
build/sawk '{ n[$1]++ } END { for (k in n) print k, n[k] }' access.log
build/sawk 'BEGIN {getline header} {print NR, $1}' table.txt
build/sawk -v 'RS=[,;]+' '{print NR, $0}' values.txt
```

Pass the program inline or via one or more `-f FILE` options. Input defaults
to stdin. Set variables with `-v NAME=VALUE` or between filenames. Choose a
single-byte or regex field separator with `-F`. `RS` accepts a single byte,
a regex or an empty string for paragraphs. The default space separator collapses whitespace.
Commas split fields literally, including commas inside quotes.

The AWK subset includes `BEGIN`, record and range patterns, `END`, `if/else`,
ternary expressions, `next`, `nextfile`, `exit`, `for`, `while`, `do/while`,
`break`, `continue`, functions with scalar and array parameters, associative
arrays, `in`, `delete`, field assignment, arithmetic,
string concatenation, regex matching, `print`, `>`/`>>` output redirection
with `close()`, and POSIX `printf`/`sprintf` (width, precision, `-`/`+`/` `/`0`/`#`
flags, `%s`, `%d`/`%i`/`%u`/`%o`/`%x`/`%X`, `%c`, `%f`/`%e`/`%E`/`%g`/`%G`). Built-ins include
`NR`, `FNR`, `NF`, `FILENAME`, `FS`, `OFS`, `ORS`, `length`, `substr`,
`index`, `tolower`, `toupper`, `int`, `split`, `match`, `sprintf`, `sub` and `gsub`.
Numeric loops and arithmetic over one input column can use a small register
interpreter. Rules with a known set of inputs can also scan buffered field
ranges directly. Other supported programs use the general evaluator.

For grouped sums and counts, `sawk` first caches up to 256 keys from the
current input block. After overflow it can retain up to 16,384 keys across
blocks, with a 4 MiB limit on cached key bytes. Further keys go into the
ordinary array, so total memory can still grow with the number of groups.
The 32,768 slots in the cache hold 16-bit group indices. Zero marks an
empty slot. The scanner compares group fields in place and probes at most
12 slots before falling back to the ordinary array.

If the rest of the program reads only a few literal subscripts, the scanner
can skip unrelated keys after overflow. Iteration, membership tests and
dynamic subscripts keep all groups. For read-only subscripts on the last
input, the scanner can look up cached totals directly. Keys of up to 16
bytes fit in two words plus a length. Longer keys use a full byte comparison.
Writes, aliases and iteration retain the ordinary array representation.
Simple numeric loops such as `for (k in a) total += a[k]` read the array
values in key order and leave the final key available after the loop.

Plain `getline` replaces the record and `getline variable` preserves it.
Both advance `NR` and `FNR` across input files. Use `getline variable < path`
to read an independent file, `print ... | cmd` or `cmd | getline [var]` for
shell pipelines (disabled under `--safe`), and `close(path_or_cmd)` to release
the cursor or reap the child process. Numeric literals support scientific
notation (`1e-5`, `2.5E+3`, `.5e2`). Regex or paragraph separators and changes
to a separator mid-buffer can buffer the remainder of one input file.
Redirected reads keep each file in memory until closed, and `>`/`>>` output
files stay open until `close(path)` or exit. Text offsets are byte-based.
Numeric output, coercions, paragraph splitting and regex behavior can differ
from POSIX awk. Coprocesses (`|&`) are unsupported.

Both streaming tools use [records](../packages/records/src/lib.swt) for
buffered Linux I/O. The applications forbid unsafe code. The package owns
the syscall buffers and checks ranges before exposing data to either tool.

## Checks and benchmarks

The [local CLI measurements](BENCHMARKS.md) record an earlier comparison
of five tools with the versions listed there. To test the current SDK on
Blood's published inputs, use the [20-command comparison](../tests/cli_comparison/README.md).
It checks the input files against published digests, checks each output
against a reference program and records paired timings. The two suites use
different inputs and tool versions, so their totals are separate.

```sh
make test-cli-tools
python3 tests/test_cli_tools.py --benchmark
```

To run all 39 workloads and the separate scaling tests, supply a Rust
source tree, archives and the comparison binaries. The following commands
also produce two interactive [Sweat Charts](../examples/analytics/README.md#cli-scaling-tests)
reports. Open the HTML files locally.

```sh
make cli-tools analytics
python3 tests/test_cli_tools.py --benchmark --large --awk-suite --runs 5 \
    --grep-tree /path/to/rust/tree --grep-archives /path/to/archives \
    --blood-dir /path/to/blood/bin --output build/cli-measurements.json
build/analytics build/cli-measurements.json > build/cli-measurements.html
python3 tests/test_cli_tools.py --scaling --runs 41 \
    --blood-dir /path/to/blood/bin --output build/scaling.json
build/analytics build/scaling.json > build/scaling.html
```

The tests require Python 3, Git, readelf, ripgrep, fd, GNU du, jq and GNU
awk. The optional binary directory supplies local `bfd`, `bdu`, `bjq`, `bawk`
and `bgrep` executables. The harness never downloads tools or source data.
Repeat `--only APP` to time a subset. For `--scaling`, choose `sawk` or
`sgrep`. Correctness checks always run first.

* The default fixtures contain 16,384 files and links across 256 directories,
  20,000 NDJSON records, 5,000 key/value pairs and 100,000 CSV rows.
* `--large` uses 373,824 files and links, 150,000 NDJSON records (22.7 MB)
  and 8 million CSV rows (279.2 MB). Allow at least 2 GiB free on the
  temporary filesystem.
* `--awk-suite` adds 12 programs to the first six text cases and one
  additional field-count check. These are locally written programs for the
  18 categories in the [bawk charts](https://blood-lang.org/bawk). The
  extra programs use 10,000 rows or 100,000 with `--large`. The two
  `BEGIN` programs perform no file reads.
* `--grep-tree` runs five search and listing workloads on a supplied Rust tree.
  `--grep-archives` adds a `-z` search on a directory of gzip and Zstandard
  files. Both inputs need lines containing `fn `. Install `gzip` and `zstd`
  for ripgrep's compressed search.
* `--scaling` runs five separate tests. Three process 100,000 rows with
  10,000 warehouse keys, reading literal keys, a variable subscript or
  every total. Two search one 31 MB log for a single literal or three
  alternatives. These tests require byte-for-byte output in order.

Both modes accept `--runs N` (default 5) and `--output FILE`. Each case
rotates execution order and discards two warmups before measuring N runs
per program. Timings include startup and piped output. The terminal shows
medians in milliseconds. The JSON contains the individual timed samples
in nanoseconds and a divisor for displaying milliseconds.

The harness checks every result against the reference program. For
`sfd` and `sgrep` tree searches, file order can vary. The checks preserve
duplicate lines and the order of matches within each file. For `sdu` and
`bdu`, the harness checks allocated bytes against GNU du and verifies
the JSON metadata against the fixture. The other comparisons require
identical stdout, including line order.
