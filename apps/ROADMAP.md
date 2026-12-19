# Native CLI roadmap

The 14 groups below contain 32 Linux commands written in Sweat. Each link
covers the implemented options, limits and examples. The reference names
identify the workloads used for comparison. These commands each implement
a subset of the corresponding interface. For the other nine utilities,
see the [main CLI guide](README.md).

```sh
make cli-tools
printf 'east\t18\nwest\t42\neast\t51\n' | build/scut -f1 | build/ssort | build/suniq -c
```

The example prints two occurrences of east and one of west. Use one Make
target, such as `make ssort`, to build just that executable. Build outputs
are in `build/`.

| Group | Reference commands | Sweat commands | First supported workload |
|---|---|---|---|
| 1 | cut, paste | [scut](scut/README.md), [spaste](spaste/README.md) | Project TSV columns and join streams with uneven row counts |
| 2 | sort, uniq | [ssort](ssort/README.md), [suniq](suniq/README.md) | Count duplicate log keys, including inputs larger than RAM |
| 3 | head, tail | [shead](shead/README.md), [stail](stail/README.md) | Read the first or last N lines from a file or pipe, then follow rotated logs |
| 4 | sed, tr | [ssed](ssed/README.md), [stranslate](stranslate/README.md) | Replace literals, translate byte ranges and delete characters in a stream |
| 5 | xargs, parallel | [sxargs](sxargs/README.md) | Consume NUL-separated filenames with bounded workers and child status reporting |
| 6 | diff, cmp, comm | [sdiff](sdiff/README.md), [scmp](scmp/README.md), [scomm](scomm/README.md) | Compare snapshots, identify the first different byte and merge sorted inventories |
| 7 | ls, tree, stat | [sls](sls/README.md), [stree](stree/README.md), [sstat](sstat/README.md) | List large directories and inspect metadata without redundant system calls |
| 8 | tee, pv | [stee](stee/README.md), [spv](spv/README.md) | Fan out a pipe with bounded buffering, progress and slow readers |
| 9 | gzip, tar, zstd | [sgzip](sgzip/README.md), [star](star/README.md), [szstd](szstd/README.md) | Round-trip source trees and large logs with explicit extraction limits |
| 10 | curl, wget | [scurl](scurl/README.md), [sget](sget/README.md) | Stream HTTP responses with timeouts, redirect limits and resumable downloads |
| 11 | sha256sum, b3sum | [ssha256sum](ssha256sum/README.md), [sb3sum](sb3sum/README.md) | Verify manifests against published vectors and large files |
| 12 | ps, top, free | [sps](sps/README.md), [stopmon](stopmon/README.md), [sfree](sfree/README.md) | Sample process CPU and memory while processes start and exit |
| 13 | yq, csvkit | [syq](syq/README.md), [scsv](scsv/README.md) | Filter structured records with quoted fields and embedded newlines |
| 14 | watch, time, timeout | [swatch](swatch/README.md), [stime](stime/README.md), [stimeout](stimeout/README.md) | Repeat and time commands, propagate exit status and enforce deadlines |

## Local verification

Run from the repository root on Linux x86-64.

```sh
make test-pipeline-tools
python3 tests/test_external_sort.py --large
make bench-pipeline-tools
```

The first target checks the 32 command names against this index, their
ELF permissions, help and version output, and the individual workload
suites. It also runs the `swc` and `scat` tests. The large sort check runs
3.6 million rows through `ssort -S1M | suniq -c` with a 16 MiB address-space
limit per child, checks scratch cleanup, then compares counts with GNU.
The benchmark target includes startup and checks output before measuring.

Use Python 3, readelf, GNU coreutils, GNU diffutils, sed, xargs, procps,
gzip, tar, zstd and curl. HTTP tests bind only to loopback. Python yq with
jq, tree, pv, wget and b3sum enable additional comparisons where available.
Tests include reference outputs or independent expected values when an
optional tool is missing. The CSV comparison uses the Python csv module.
No external CLI is required to implement the workload in a Sweat binary.
The commands that start jobs run the program supplied by the caller.

## Pipeline measurements

For this subset, run `taskset -c 7 python3 tests/test_pipeline_tools.py --bench`
on a machine with CPU 7 available. The table reports medians of nine timed
runs after a warmup on Linux x86-64 with a Ryzen 9 8945HX. Execution order
alternates, the locale is C, and timed stdout goes to /dev/null. The TSV
input contains 250,000 identical four-field rows. The sort input contains
150,000 seeded keys drawn from 10,000 possible strings.

| Workload | Sweat ms | GNU ms |
|---|---:|---:|
| scut, columns 1 and 3 | 18.318 | 25.182 |
| spaste, two files | 20.006 | 28.683 |
| shead, first 10,000 rows | 1.642 | 2.015 |
| stail, last 10,000 rows | 1.773 | 1.921 |
| suniq, adjacent count | 8.892 | 12.851 |
| ssed, replace every value with large | 5.420 | 78.009 |
| ssort, unique keys in memory | 32.593 | 41.395 |
| stranslate, ASCII lowercase to uppercase | 1.647 | 3.777 |
| stranslate, delete a through e | 2.529 | 4.121 |

The command READMEs cover other input shapes and results. Following the
SIMD, crypto and algorithmic optimizations, `stranslate` (SWAR range detection
with static `.rodata` compaction tables and x86-64 SSSE3 `pshufb` / AArch64
NEON `tbl` in `packages/records/filter_prefix`, 2.53 ms vs 4.12 ms GNU `tr -d`
and 1.65 ms vs 3.78 ms GNU `tr a-z A-Z`), `scmp` (AVX2/SSE2 diff scan + 256 KiB
buffers, 4.63 ms vs 7.80 ms GNU `cmp`), `sdiff` (SIMD prefix/suffix trim +
hashed-line linear-space Myers O(ND), 1.93 ms vs 2.65 ms GNU `diff` on 150k lines),
`ssort` (parallel chunk sort/merge, 26.69 ms vs 31.48 ms GNU `sort`; `ssort -u`
25.16 ms vs 32.68 ms), `ssha256sum` (CPUID-guarded SHA-NI, 18.63 ms vs 19.64 ms
GNU `sha256sum`), and `sb3sum` (AVX2 8-way BLAKE3 at 1.99 GiB/s + `-j N` parallel
chunk hashing, 16.5 ms on 32 MiB under 16 MiB `RLIMIT_AS`) lead the reference
tools on this host, while bounded-window streaming `sgzip` (1.1 MiB RSS vs GNU
2.8 MiB), `szstd` (2.4 MiB RSS vs GNU 14.4 MiB, 1,080 MB/s in-library decode) and
`star` (`-z`/`--gzip`/`--zstd` integrated compression + 64 KiB `BufWriter`) were
substantially accelerated. Timing varies with CPU load, output destination and
data distribution.

## Scope

* [scurl](scurl/README.md) and [sget](sget/README.md) support HTTP/1.0,
  HTTP/1.1 with keep-alive connection reuse, RFC 9113/7541 HTTP/2 (`--http2`
  ALPN `h2` & `--http2-prior-knowledge` `h2c` with HPACK), `--compressed` gzip
  streaming decompression, `-I`/`-i`/`-fsSL`, zero-libc TLS 1.3 HTTPS over IPv4
  and IPv6 (`-4`/`-6`), custom headers/methods/bodies (`-H`/`-X`/`-d`),
  `--cacert`/`-k`, and scheme-preserving redirects. Resume requires a matching
  local prefix.
* [sgzip](sgzip/README.md), [szstd](szstd/README.md), and [star](star/README.md)
  stream through bounded sliding windows (`Deflater`/`Inflater`, 1 MiB Zstd
  frames) with explicit extraction limits.
* [syq](syq/README.md) supports multi-document YAML streams (`---`/`...`,
  `-s`), anchors, aliases, merge keys (`<<:`), multiline flow collections,
  explicit block scalar indentation, and a recursive-descent query AST.
  [scsv](scsv/README.md) handles quoted and multiline fields.
* [stimeout](stimeout/README.md) limits its direct child. [stopmon](stopmon/README.md)
  reports samples in batch mode.
