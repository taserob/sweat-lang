# sgrep

A native, zero-libc Sweat line-search executable. It does not invoke `rg`, a
shell, or another search program. `rg` is only the test oracle.

```sh
./build/sweat-stage2 build apps/sgrep --no-cache --release --strip -o build/sgrep
./build/sgrep -n 'error|warning' src
./build/sgrep -j 4 -F -i -g '*.swt' 'hello' .
./build/sgrep -F --count-matches --include-zero 'TODO' src
printf 'hello\nworld\n' | ./build/sgrep hello
python3 tests/test_sgrep.py --compiler ./build/sweat-stage2
python3 tests/test_sgrep.py --compiler ./build/sweat-stage2 --benchmark --bgrep /path/to/bgrep
```

## Supported interface

`sgrep [OPTIONS] PATTERN [PATH ...]`, or repeated `-e PATTERN` / `-f FILE`.
Patterns are ORed; `-f -` reads newline-delimited patterns from stdin.
Explicit paths bypass ignore and hidden-file filters. `-` searches stdin.
Without paths, a pipe/redirected file is searched; otherwise the current
directory is walked recursively.

* `-F` / `--fixed-strings`: literal substring search, including UTF-8 literals.
* `-i`, `-s`, `-S`: ASCII ignore-case, case-sensitive, smart-case.
* `-v`, `-x`: invert selected lines, require a whole-line match.
* `-n`, `--no-line-number`: line numbers.
* `-H`, `-I`, `--no-filename`: force/suppress filename prefixes.
* `-l`, `--files-without-match`, `-c`, `-q`: matching paths, nonmatching paths,
  selected-line counts, quiet success. Counts omit files with zero selected lines.
* `-m NUM` / `--max-count NUM`: maximum selected lines per file.
* `-j NUM` / `--threads NUM`: bounded parallel directory walking and file search.
  The default and `0` use the CPU count capped at 10 for matching lines,
  12 for count, list or quiet output and 16 with `-z`. Explicit counts
  above 32 fail. `-j4` and `--threads=4` work.
* `--files`: list eligible files without searching their content.
* `--hidden`, `--no-ignore`, `--no-require-git`: traversal controls.
* Repeated `-g GLOB`: inclusion/exclusion (`!pattern`) overrides; `*`, `?`,
  `**` and `**/` wildcards. Basename patterns apply at every depth.
* `-0` / `--null`: NUL-terminate paths or separate filename prefixes.
* `-a` / `--text`: search NUL-containing files as text.
* `-w` / `--word-regexp`: matches must be surrounded by non-word bytes or
  line edges (word bytes are `[0-9A-Za-z_]` plus every non-ASCII byte).
* `-o` / `--only-matching`: print each non-overlapping match on its own line,
  using the original bytes even with `-i`. Empty matches advance at UTF-8
  character boundaries and skip positions touching the previous match.
* `-A`, `-B`, `-C NUM` (`--after-context`, `--before-context`, `--context`):
  context lines use `-` separators and non-adjacent groups (including across
  files) are separated by `--`. `-A`/`-B` override `-C` regardless of order.
* `--count-matches`: per-file count of every non-overlapping match.
* `--include-zero` prints zero for searched files without matches in `-c`
  and `--count-matches` output. The exit status is still 1 when no file
  matched. Skipped binary files remain absent. `--no-include-zero` resets it.
* `--vimgrep`: `path:line:column:text` once per match (1-based byte column).
* `-t TYPE` / `--type`, `-T TYPE` / `--type-not`, `--type-list`: built-in
  basename glob table (c, cmake, cpp, css, csv, go, html, java, js, json, lua,
  make, md/markdown, py/python, rust, sh, sql, sweat (`*.swt`), toml, ts, txt,
  xml, yaml, zig; globs copied from rg). Filters
  apply only to walked files; explicitly named files are always searched.
* `-z` / `--search-zip`: decompress `.gz`/`.tgz` and `.zst`/`.zstd` files with
  `std.compress` (1 GiB output cap) before searching. Corrupt input reports an
  error for that file (exit status 2) while other files are still searched.
  With multiple workers, `-z` gathers paths before searching so workers can
  decompress files from the same directory concurrently.
* `--json`: NDJSON event stream (`begin`, `match`, `context`, `end`, `summary`)
  matching `rg --json` schema with UTF-8/base64 payloads and match submatches.
* `-r TEXT` / `--replace TEXT`: replace each match with `TEXT`, supporting
  `$0..$9`, `${0}..${9}`, and `$$` escapes.
* `--no-heading`, `--color never`, `--sort path|none`, `--help`, `--version`.

Long equivalents of the core search/output flags are accepted. Boolean short
flags can be grouped (`-Hni`). Value-taking options accept `--name value`,
`--name=value`, attached short values (`-A2`, `-tpy`, `-j4`) and a trailing
value-taking flag in a short cluster (`-nC2`).

With `-o`, `--vimgrep` and `--count-matches`, nonempty fixed strings use
the literal scanner directly. The first pattern supplied wins a tie at the
same byte offset. Word boundaries and empty patterns use the regex engine.
For repeated regex matches, the search resumes at a byte offset in the
original line so anchors stay relative to the line and the remaining text
doesn't need to be copied for each match.

Output is uncolored and unheaded. Directory results are deterministic; explicit
files retain argument order unless `--sort path` is requested. `--sort none`
skips directory/component sorting; it does not guarantee result order. Exit status is
`0` when the selected output mode finds a result, `1` for none, and `2` for
invalid arguments, invalid regexes, or I/O errors. Quiet success overrides
previous I/O errors.

## Regex and ignore behavior

Regexes use Sweat's byte-oriented `std.regex.RegexMatcher`: ASCII literals,
`.`, `^`, `$`, groups, alternation, character classes/ranges, `*`, `+`, `?`,
bounded repetition, and `\d`, `\w`, `\s`, `\n`, `\r`, `\t`. Whole-line mode
wraps the regex with anchors. The standard engine caps pattern length at 4096
bytes, repetition bounds at 256, nesting, and compiled states. Non-ASCII regex
patterns, unsupported alphabetic escapes, inline/special groups, and lazy
quantifiers are rejected rather than silently advertised as compatible.

Matchers reuse bounded NFA scratch and a lazy DFA cache per worker. The cache
holds at most 128 subsets, 128 terminal states per subset, and 16,384 terminal
IDs, with 256 byte transitions per subset. Exceeding a cache budget falls back
to the bounded NFA without changing results. Case-sensitive regexes read a
validated borrowed buffer range without copying each line; no input pointer is
retained. ASCII ignore-case still folds candidate regex lines into strings.

Fixed-string searches operate on byte ranges, with sampled rare-byte anchors.
For regular files over 1 MiB, eligible count, path and quiet searches use
256 KiB reads and retain only unfinished lines. Matches spanning reads,
final unterminated lines, multi-pattern line deduplication, and maximum
counts are preserved. Binary checks continue before publishing a result,
even after a match or count limit.
An individual unfinished line can still grow without a fixed memory cap.

For unlimited `--count-matches` searches with nonempty fixed strings, the
scanner only needs the last `longest pattern length - 1` bytes between
reads. This applies to regular files over 1 MiB and streams such as stdin,
including multi-pattern and ASCII ignore-case searches. It keeps memory
bounded even when the input contains no newline. Using `-w`, `-x`, `-v`,
`-m` or compressed input selects a different path that can buffer a whole
file. With `-m` the limit applies to matching lines, including all matches
on the final selected line.

For a single regular file over 1 MiB, plain line output without filename
prefixes can use positional reads for one to three case-sensitive literals.
At 4 MiB or more, the search can split the file at line breaks, allowing
at least 2 MiB per worker. Workers buffer matching lines until the binary
check finishes and publish them in file order. If a boundary cannot be
found or a read is short, the serial path can restart at the beginning.

Walking skips hidden entries and symlinks by default, searches regular files
only, and prunes ignored directories. Each visited directory loads
`.gitignore` (when a Git ancestor exists, or with `--no-require-git`), `.ignore`,
and `.rgignore`. Rules support blank lines/comments, `!` negation, anchored
paths, directory-only trailing `/`, and the wildcard dialect above. Later
matching rules override earlier ones; children inherit parent rules.

Only a dash passed as an input argument reads stdin. A file named `-` in
a directory is searched like any other file. Workers open ignore files
relative to their directory and skip symlinks and special files. When
opening a discovered file, the walker refuses a replacement symlink at
the final component and checks that the opened file is still regular.
Explicit file arguments can be symlinks or FIFOs. Queued paths can be
reopened by name, so use a stable tree if ancestor directories may change.

## Concurrency and cleanup

For a single directory with multiple workers, the first worker can start
scanning the root while the others start up. Workers search files as they
walk and share a bounded queue of subdirectories. When the queue fills,
workers descend into subdirectories themselves. The coordinator assembles
stdout in depth-first order, holding completed results until earlier paths
finish. With `--sort=none` it can print results as they arrive. The last
worker to send a result closes both queues, allowing idle workers to
release their buffers while the coordinator finishes writing.

Multiple input paths and `-z` content searches use a separate scheduling
strategy. Workers discover directories in batches, then search individual
files. Each worker has a capacity-one job queue. A shared completion queue
lets the coordinator assign the next file to any idle worker. At most
twice the worker count in file jobs can be outstanding, including completed
files waiting for their turn in the output. This limit applies only to
individual file jobs. The file list, whole-file buffers and pending
directory output can still consume substantial memory.

Each worker reuses its own input buffer and regex caches. Quiet success
still drains submitted results and joins the workers before returning.
Inputs containing `-` use the serial path so workers never compete for stdin.

The tests compare serial/parallel output and diagnostics, exercise many more
jobs than workers, and require two independent FIFO reads to be active
simultaneously while `/proc` shows exactly the requested worker count. A freed
worker must open a third FIFO while the first job remains blocked. A
fifth job must wait until the four-job reorder frontier advances. A
`--features leak-check` test build verifies zero live heap allocations after
normal, error, quiet, stdin, and parallel shutdown.

## Performance design

* Fixed strings: a rare-byte pair (static byte ranks) drives CPU-checked
  AVX2/SSE2 scan intrinsics from `std.rt`; dense counts compare 8–16 byte
  literals as two 64-bit words.
* Plain ASCII alternatives such as `fn |struct |enum ` can use the fixed-string
  scanner when only matching lines are needed.
* Regexes: the required literal anywhere in a single pattern (not just its
  prefix) is the prefilter. The pattern is cut around it, and each hit is
  verified in place by a reversed anchored matcher for the part before and an
  anchored matcher for the part after, after a 256-entry first-byte table has
  rejected most hits. Patterns without a usable literal run the `std.regex` DFA
  across the buffer, skipping to the next line once a line's state is dead.
  The DFA reads each cached byte transition once from a compact `U32` table.
  Raw loads are bounded by the input length and the complete 256-entry row
  for each cached state.
* Repeated positive character-class runs are recognized from the compiled NFA.
  SIMD range scans find candidate bytes, then bounded scalar checks verify
  each unanchored run. Tests with `$` inspect only the line suffix; `^...$`
  rules out lines of the wrong length before reading any class bytes.
  For large regular files, eligible `-o`/`--vimgrep` misses are
  preflighted with overlapping `pread` windows, avoiding full-file buffering;
  hits fall through to the normal buffered search.
* A single directory walk opens files relative to their directory with
  `openat`. At levels with at least 128 visible subdirectories, no other
  entries and no active ignore rules or globs, the walker can sort names
  directly and reuse the path prefix. On wide trees, one job can cover up
  to eight adjacent directories for ordered line output or 16 otherwise.
* The coordinator normally flushes buffered output at 64 KiB. Terminal
  output and large result chunks can bypass the buffer. See the
  [threaded allocation measurements](../../docs/PERFORMANCE.md#threaded-allocation-measurements)
  for the costs and benefits of reusing memory across workers on x86-64.

## Deliberate limitations

This is **not full ripgrep parity**:

* Linux only (x86-64 and AArch64; syscall numbers are selected per target).
* Large count/list/quiet searches stream the input. The positional reads
  described above use 256 KiB chunks. Other searches can buffer whole files.
  Eligible large rich-output misses use bounded preflight reads. Matching
  lines and parallel file results can still use memory proportional to output.
* Multiline, PCRE2, non-UTF-8 encodings, and symlink following (`-L`) are
  unsupported. `std.regex` supports Unicode `(?i)`/`(?-i)`/`(?:...)`/`(?i:...)`
  case folding with a 512-state flush-and-rebuild lazy DFA.
* `std.regex` uses leftmost-longest alternation, unlike rg's leftmost-first, so
  `-o`, `--vimgrep` and `--count-matches` can report a longer match for
  patterns such as `a|ab`. Empty match counts on multibyte text can differ
  from byte-oriented searches. Columns are always byte offsets.
* `-w` treats all non-ASCII bytes as word characters; rg uses Unicode word
  classes, so non-ASCII non-letters (e.g. `«`) differ.
* `-z` handles gzip and Zstandard only (no bzip2/xz/lz4/brotli, no external
  preprocessors); compressed files are fully buffered in memory.
* The type table is a subset of rg's and cannot be extended (`--type-add`);
  `sweat` is an sgrep-only type. Context with `-v`/`-m` follows rg, but
  passthrough (`--passthru`) and custom separators are not supported.
* NUL-containing files are skipped unless `-a` is used; rg's binary match
  notifications and partial binary-file output are not reproduced.
* Ignore files above explicitly supplied search roots, global Git excludes,
  `.git/info/exclude`, escaped ignore syntax, trailing-space normalization,
  glob character classes, and Git's cross-file rule-priority details are not
  implemented. Positive globs do not override hidden filtering.
* A directory depth above 256 is an error. Sorting uses the standard stable
  merge sort; path comparisons do not allocate component strings. Configuration files
  and environment-based rg configuration are not read.

Unknown options fail with status 2. The Python suite checks supported results
and exit statuses against installed `rg`, separately checks deliberate
rejections/binary policy, and uses subprocess timeouts and checkout-local
fixtures with guaranteed cleanup.

## Benchmarks

In the [local CLI suite](../BENCHMARKS.md#sgrep), `sgrep` took over 5% less
time than `bgrep` on four of six cases. Both line-output searches on 2,530
Rust files were within 5%. Printing matches for `'fn '` took 8.11 ms against
8.01 ms for `bgrep`. Three alternatives took 8.87 ms against 8.64 ms.
On 40 compressed files, `rg` led at 14.29 ms, followed by `sgrep` at 28.59 ms
and `bgrep` at 55.60 ms. These are five-run medians after two warmups,
including startup and piped output.

The [scaling tests](../BENCHMARKS.md#additional-scaling-tests) instead
search one 31 MB log and require identical ordered output. Over 41 timed
runs, the median for `ERROR` was 3.00 ms for `sgrep` and 4.65 ms for
`bgrep`. For `ERROR|WARN|FATAL` the medians were 5.23 ms and 7.28 ms.
Both suites ran on one x86-64 Linux machine with tmpfs. Open the
[recorded scaling samples in Sweat Charts](../../examples/analytics/README.md#cli-scaling-tests)
or rerun just the searches from the repository root.

```sh
make cli-tools analytics
python3 tests/test_cli_tools.py --scaling --only sgrep --runs 41 \
    --blood-dir /path/to/blood/bin --output build/sgrep.json
build/analytics build/sgrep.json > build/sgrep.html
```

The separate `tests/test_sgrep.py --benchmark` compares sgrep and `rg`, and
also `bgrep` when `--bgrep` is provided. It checks sorted output and exit
codes before timing warm-cache runs over a 48 MB file, compiler sources
with fixed-string and regex searches,
and an ignore-aware 2,048-file tree at one and eight workers, including explicit
unsorted modes. Class-only workloads measure anchored and unanchored patterns,
dense counts, and misses in both count and span modes.
Two more cases count 20,000 occurrences of `abc` in one line, once as a
fixed string and once with the regex `a.c`.
