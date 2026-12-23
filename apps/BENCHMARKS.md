# Historical Linux CLI measurements

These runs predate the 1.1.7 SDK. See the
[reproducible CLI comparison](../tests/cli_comparison/README.md) for
commands that use Blood's published data and Blood 0.0.19 release builds.
For Sweat 1.2.0 measurements against Blood 0.0.19 built from source, see
the [1.2.0 section of the Blood comparison](../docs/BLOOD_COMPARISON.md#sweat-12-cli-measurements-22-december-2026).
The tables below are historical and unchanged.

Sweat took **over 5% less time on 34 of 39 workloads** in this comparison
with the Linux binaries from [Blood](https://blood-lang.org/). The other
five medians were within 5%. Sweat had the lower median on 37 workloads.
Blood had a small lead on both searches that printed matches from the
Rust source tree.

The [five scaling tests](#additional-scaling-tests) used different fixtures,
more repetitions and a newer `sawk` build. Sweat took over 5% less time
on four tests. The variable-key case was within 5%.

| Tool | Faster by over 5% | Within 5% | Slower by over 5% |
|---|---:|---:|---:|
| sfd | 4 | 1 | 0 |
| sdu | 0 | 1 | 0 |
| sjq | 8 | 0 | 0 |
| sawk | 18 | 1 | 0 |
| sgrep | 4 | 2 | 0 |
| **Total** | **34** | **5** | **0** |

## How to read the results

All times are median milliseconds on an AMD Ryzen 9 8945HX with 32 logical
CPUs, x86-64 Linux and temporary files on tmpfs. Lower is faster. The
[runner](../tests/test_cli_tools.py) rotated execution order, discarded two
warmups and timed five runs per program and workload. Timings include
process startup and piped output. The runner checked each result outside
the timed interval. See the [commands and output checks](README.md#checks-and-benchmarks).

The 5% band uses Blood's unrounded median as its denominator. It is a
reporting convention. Five samples give limited evidence about variability.
Sweat also had the lower median against the reference tools in 38 cases.
Ripgrep led on compressed files.

These locally generated fixtures measure the [supported CLI subsets](README.md).
Results can
change with hardware, filesystems, cache state, paths and output volume.
The tests cover neither peak memory use nor unimplemented features such as
PCRE searches.

| Sweat build | Bytes | Blood release | Bytes | Reference |
|---|---:|---|---:|---|
| sfd | 263,568 | bfd 0.1.2 | 1,743,888 | fd 10.5.2 |
| sdu | 219,656 | bdu 0.1.1 | 1,596,640 | GNU du 9.12 |
| sjq | 451,200 | bjq 0.1.1 | 2,411,472 | jq 1.8.2 |
| sawk | 528,352 | bawk 0.1.1 | 1,596,336 | GNU awk 5.4.1 |
| sgrep | 472,344 | bgrep 0.1.7 | 3,116,040 | ripgrep 16.0.0 |

## sfd

The root contains 5,841 directories, each with 63 files and one symlink.
Only the first case uses eight workers. The other four use a single worker.

| Workload | sfd | bfd | fd |
|---|---:|---:|---:|
| `-j 8` | 25.20 | 27.52 | 55.82 |
| `-j 1` | 122.12 | 135.86 | 245.67 |
| `-j 1 -u` | 121.91 | 126.56 | 205.40 |
| `-j 1 -e jpg` | 119.05 | 130.13 | 234.73 |
| `-j 1 -t l` | 115.36 | 123.96 | 212.41 |

## sdu

The same tree was scanned for allocated bytes. Both JSON summaries agreed
with GNU du. The programs compute different amounts of additional metadata.

| Workload | sdu | bdu | du |
|---|---:|---:|---:|
| `--json` | 29.84 | 31.29 | 428.91 |

## sjq

The 150,000 compact NDJSON records have a consistent structure. The
from_entries input is a separate array of 5,000 key/value pairs. Irregular
records can require a full parse and have different performance.

| Workload | sjq | bjq | jq |
|---|---:|---:|---:|
| `-r .user.name` | 15.08 | 17.66 | 222.20 |
| `-Sr .user.name` | 14.48 | 17.18 | 217.22 |
| `-c select(.status >= 400) \| {id: .user.id, path, ms}` | 19.70 | 21.57 | 278.85 |
| `-c .` | 21.07 | 30.16 | 408.27 |
| `-s length` | 11.92 | 13.29 | 345.02 |
| `-sc group_by(.status) \| map(length)` | 26.19 | 823.98 | 644.62 |
| `-c .ms \|= . + 1` | 37.11 | 133.45 | 734.60 |
| `-c from_entries` | 2.53 | 3.33 | 10.90 |

## sawk

The first seven programs process 8 million rows. The next ten process
100,000 rows. The last two perform computation in BEGIN. The programs
cover the [18 bawk categories](https://blood-lang.org/bawk) plus a field
count. The AWK sources are in the test harness.

| Workload | sawk | bawk | awk |
|---|---:|---:|---:|
| `sum column` | 174.01 | 174.40 | 809.06 |
| `print first` | 181.84 | 207.84 | 653.84 |
| `count by key` | 144.14 | 167.94 | 610.67 |
| `regex filter` | 202.00 | 814.13 | 1292.35 |
| `literal filter` | 75.33 | 137.59 | 1726.72 |
| `field projection` | 246.12 | 339.96 | 1091.38 |
| `sum NF` | 148.73 | 480.93 | 748.55 |
| `formatted printf` | 4.10 | 5.49 | 28.80 |
| `word frequency` | 5.90 | 7.89 | 55.81 |
| `global substitution` | 3.21 | 3.59 | 40.37 |
| `CSV sum and filter` | 2.54 | 3.31 | 14.66 |
| `sum2` | 4.25 | 7.15 | 16.27 |
| `filter` | 2.75 | 3.08 | 12.07 |
| `select` | 2.60 | 4.10 | 14.36 |
| `groupby` | 3.46 | 3.79 | 14.71 |
| `complex_sum` | 5.70 | 8.30 | 19.32 |
| `stat_2` | 4.90 | 8.78 | 21.03 |
| `sum_loop` | 0.68 | 0.73 | 1.35 |
| `mandelbrot` | 1.56 | 2.36 | 2.82 |

## sgrep

The local input was a sample of 2,530 Rust source files from the Cargo
registry cache, retaining crate and directory names. The archive test
uses the same text distributed over 20 gzip and 20 Zstandard files.
Path lengths and directory layout affect the amount of output and work.
The line-output patterns are `'fn '` and `'fn |struct |enum '`, including
the trailing spaces. The compressed search also uses `'fn '`.

| Workload | sgrep | bgrep | rg |
|---|---:|---:|---:|
| `literal fn + space` | 8.11 | 8.01 | 16.30 |
| `-l fn` | 4.64 | 5.81 | 17.64 |
| `-c fn` | 4.86 | 6.66 | 19.20 |
| `three alternatives` | 8.87 | 8.64 | 17.01 |
| `--files` | 2.78 | 4.89 | 9.85 |
| `-z mixed gzip and Zstandard` | 28.59 | 55.60 | 14.29 |

## Additional scaling tests

These five tests used **41 timed runs after two warmups** and compared
stdout byte for byte in order. Sweat had the lower median in all five
cases. The margin over Blood exceeded 5% in four cases and was 4.4%
when the program read a key through a variable.

The 39-case suite and binary sizes above predate the latest `sawk`
grouping change. The scaling tests used a 528,344-byte build that stores
16-bit indices in the group table and compares cached fields in place
when accumulating totals. The two suites use different inputs, so their
times cannot isolate the effect of this change.

The first three cases group 100,000 rows by warehouse and sum the third
column for each of 10,000 keys. Literal subscripts let the scanner skip
unneeded groups. The variable subscript and iteration preserve all groups.
The last two cases search the same 31 MB log file for `ERROR` or
`ERROR|WARN|FATAL`.

| Workload | Sweat | Blood | GNU awk or ripgrep |
|---|---:|---:|---:|
| sawk, two literal keys | 3.87 | 5.88 | 20.59 |
| sawk, variable and literal keys | 5.64 | 5.90 | 20.87 |
| sawk, sum all groups | 8.07 | 8.73 | 21.44 |
| sgrep, one literal | 3.00 | 4.65 | 6.76 |
| sgrep, three alternatives | 5.23 | 7.28 | 12.04 |

[Open the recorded samples in Sweat Charts](../examples/analytics/README.md#cli-scaling-tests)
to compare medians and p95. To collect a fresh sample from the repository
root, point `--blood-dir` at the directory containing `bawk` and `bgrep`.

```sh
make cli-tools analytics
python3 tests/test_cli_tools.py --scaling --runs 41 \
    --blood-dir /path/to/blood/bin --output build/scaling.json
build/analytics build/scaling.json > build/scaling.html
```
