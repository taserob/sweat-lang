# sprof

Profile a Linux command or compare two versions of a workload. This zero-libc
Sweat program runs on x86-64 and AArch64. It collects per-process measurements
without requiring root privileges or access to hardware performance counters.

## Quick start

From the repository root after `make bootstrap`, build and test with

```sh
./build/sweat-stage2 build apps/sprof --no-cache --release --strip -o build/sprof
python3 tests/test_sprof.py --compiler ./build/sweat-stage2
```

Measure a command once or replay the same input across multiple runs.

```sh
build/sprof -- wc -l compiler/src/stdlib_src.swt
build/sprof -w 2 -n 20 -i compiler/src/stdlib_src.swt --json -o build/report.json -- wc -c
```

For a comparison, check that both commands do equivalent work and produce
the expected output first. For example, with sgrep and ripgrep installed,

```sh
build/sprof --compare -w 2 -n 10 -- \
  build/sgrep -c 'fn ' compiler/src/stdlib_src.swt ::: \
  rg -c 'fn ' compiler/src/stdlib_src.swt >/dev/null
```

The first command is A and the second is B. Rounds alternate between A then B
and B then A, including warmups. A median wall time ratio of 1.25 means that B
took 80% of A's time. The ratio is null if B's median is zero.

## Options and streams

| Option | Behavior |
| --- | --- |
| `-n N`, `--runs N` | Measure 1 to 10,000 runs per command. Default 1. |
| `-w N`, `--warmup N` | Discard the first 0 to 10,000 runs per command. Default 0. |
| `--compare` | Split the commands at the first literal `:::` argument. |
| `-i FILE`, `--input FILE` | Reopen a regular file on standard input before every run. |
| `--json` | Include raw samples and summaries as a single JSON document. |
| `-o FILE`, `--output FILE` | Atomically replace a regular report file. Default stderr. |

Use `--` to end option parsing. sprof resolves each executable once using PATH
or a supplied path, then launches it directly. It passes arguments through
without shell interpretation. The child inherits the working directory,
environment, stdout and stderr. By default all invocations share stdin,
including the current file offset. Use `-i` for replay and `-o` to isolate
JSON from child diagnostics. Choose a separate report path from any files
the workloads use. Warmup runs also write output and perform side effects.

## Reading the results

* Wall time uses a monotonic clock from just before process launch until
  `wait4` reaps that child. It includes startup, scheduling and output.
  For short operations, run a batch inside the target to amortize startup.
  Percentiles describe complete invocations. Frame latency needs timestamps
  inside the frame loop.
* The JSON `commands` array contains a `label`, `summary` and ordered
  `samples` for each command. Wall time is in nanoseconds in JSON and
  milliseconds in text. The p95 and p99 values use nearest rank. With
  fewer than 100 samples, p99 is the maximum. Use enough runs to characterize
  variation and repeat tests under comparable system load.
* CPU times are in microseconds. Total CPU sums user and system time per
  sample and can exceed wall time on a multithreaded workload. Peak RSS is
  the largest resident set size in KiB across measured runs. Other counters
  are medians, with even-sized medians rounded down to whole units.
* The kernel supplies CPU time, peak RSS, minor and major page faults, block
  I/O and voluntary and involuntary context switches for the child. Block I/O
  counts use Linux `ru_inblock` and `ru_oublock` units. A cached read can
  register zero. Accounting can include descendants the child waited for.
  Detached work can outlive the measurement.

sprof stops on the first failure, including during warmup. An unsuccessful
child's JSON report gives its label, phase, one-based attempt and sample.
Launch or profiling errors include `error` and `errno`. The process returns
the child's exit code or 128 plus the terminating signal. Usage errors return
2, profiler errors 125, permission or executable format errors 126, and
missing commands 127. A failed report write preserves a failing child status.
