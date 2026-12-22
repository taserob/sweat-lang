# Measuring concurrent Sweat workloads

Run these commands from the repository root on Linux after `make bootstrap`.
The [runner](../tests/bench_workloads.py) uses only the Python standard library.
It builds the [Sweat fixture](../tests/workloads/src/main.swt) once per compiler
with `--release --strip --no-cache`. The binary and generated inputs live in a
temporary directory.

```sh
# Quick correctness check
python3 tests/bench_workloads.py --workers 1,4 --runs 1 --warmup 0

# Compare parser latency and allocations as document width grows
python3 tests/bench_json.py --baseline-compiler /path/to/old/sweat --runs 15

# Alternate old and new executables on identical input in one session
python3 tests/bench_workloads.py --baseline-compiler /path/to/old/sweat \
    --workers 1,2,4,8 --runs 31 --paired-interval --output /tmp/paired.json

# Save measurements before a compiler or runtime change
python3 tests/bench_workloads.py --workers 1,2,4,8 --runs 7 --output /tmp/before.json

# Compare a candidate binary and fail on a median slowdown over 15%
python3 tests/bench_workloads.py --compiler ./build/sweat-stage2 \
    --workers 1,2,4,8 --runs 7 --baseline /tmp/before.json \
    --output /tmp/after.json --max-regression-pct 15

# Run 100 mixed batches in a single process with minimal queue space
python3 tests/bench_workloads.py --case mixed --workers 4 --capacity 1 \
    --warmup 0 --runs 1 --cycles 100 --timeout 120

# Compare stream queue layouts and transfer sizes on identical file contents
for kib in 4 16 64; do
  python3 tests/bench_workloads.py --case stream --case paired --case mixed \
      --workers 1,2,4,8 --scale 2 --chunk-kib "$kib" --runs 7
done
```

## What each case measures

The total input stays fixed as worker counts increase. `--workers` gives
the thread count **per stage**. Each invocation also uses one coordinator.
`--scale` multiplies the default data sizes by a factor of 1 through 8.

| Case | Threads at setting N | Default workload | Throughput |
|---|---:|---|---|
| `particles` | N | 131,072 independent 2D trajectories with acceleration and reflecting walls over 96 steps | Million particle steps/s |
| `memory` | N | Eight read-modify-write passes over 32 MiB of private integer arrays, then a checksum read | Logical GiB/s |
| `json` | N | 16,384 nested NDJSON records in 64 files with multibyte UTF-8, escaped strings and final lines with and without a newline | Records/s |
| `stream` | 2N | N file readers send blocks through a shared bounded channel to N CRC32 workers | MiB/s |
| `paired` | 2N | The same stream split into independent reader and CRC32 worker pairs | MiB/s |
| `mixed` | 5N | Particles, memory, JSON and shared stream run simultaneously | Complete batches/s |

The stream contains 64 files totaling 4 MiB plus 2,080 bytes of short final
blocks. `--chunk-kib` sets the read size (4 by default). `--capacity` sets
the maximum blocks buffered per queue (8 by default). The paired layout
has N queues, so it can buffer N times as much as the shared layout.
The input is freshly generated and generally cached by the OS. Memory
traffic counts 17 element transfers per integer and includes cache hits.
These rates describe the application workload, including allocation,
synchronization and checksum costs. They cannot establish the physical
limits of a disk or DRAM.

## JSON document width

[bench_json.py](../tests/bench_json.py) isolates parsing from file I/O.
It generates arrays of integers and objects with unique keys at widths
128, 1,024 and 4,096, then checks every key and integer in insertion order.
It reports median parse time and allocation count after one warmup. The
threaded `json` case above includes reading, field lookup and thread joins.

The parser copies plain ASCII strings directly. Escapes and non-ASCII text
go through decoding and UTF-8 validation. Object parsing creates a temporary
key index when another member follows 16 distinct keys. A repeated key keeps
its first position and takes its final value. The index is released when
the object finishes parsing. Subsequent `obj_get` calls scan the stored
keys. Array appends and object updates preserve copy-on-write isolation.

## Interpreting results

The default run uses 1, 2 and 4 workers per stage, one warmup and five
measured runs. The runner rotates case order and launches each run in a
fresh process. Use `--cycles` to repeat batches inside that process.
The timer starts after thread creation and memory initialization, when the
coordinator releases the workers. It stops after all threads have joined.
Each cycle contributes one batch latency sample. The p95 uses nearest rank
and equals the maximum with fewer than 20 samples. Throughput divides the
work per batch by the median duration. Speedup uses the same case at one
worker per stage when that measurement is present.

Python checks each cycle, including warmups, against independent expected
values for particle state, memory transformations, log fields, input byte
counts and position-weighted CRC32 sums. Sweat checks its live heap count
after each cycle. The default timeout is 60 seconds for compilation and for
each process, including all cycles in that process. A timeout, failed process
or incorrect result fails the run.

JSON reports include raw samples in nanoseconds, settings, fixture and binary
hashes, CPU count, checksums and summary statistics. Positive latency changes
mean slower runs. With `--baseline-compiler`, the runner alternates which
executable goes first each round and saves both sets of samples. Use
`--baseline` instead to compare against saved results from another run.
Comparisons require matching fixture source, scale, channel
capacity, chunk size, cycle count and checksums for every selected case and
worker count. A baseline may contain extra cases. Performance failures are
opt-in through `--max-regression-pct`. Compare on the same host under similar
load and repeat suspect results before drawing conclusions. More threads can
reduce throughput when workers compete for CPU time or memory bandwidth.

With `--baseline-compiler` and at least ten measured runs, add
`--paired-interval` to estimate how much the latency change varies.
The runner resamples matched pairs of processes 2,000 times with a fixed
seed. All cycles from a process stay together. It recomputes the ratio
of median latencies for each resample and saves the 2.5th and 97.5th
percentiles of the percentage change in `latency_change_ci95_pct`.
An interval that includes zero leaves the direction uncertain. The
interval cannot account for a systematic difference in conditions.
The regression threshold still uses the observed median change.

For example, on a machine with 32 logical CPUs, `--case mixed --workers 8`
creates 40 worker threads plus the coordinator. Try 4 and 6 workers per
stage as well. Compare the p95 column at the required throughput. A setting
that minimizes the median on its own can still miss the frame deadline
when other stages are active. Try 16 and 64 KiB chunks separately since a
larger transfer can change both queue pressure and memory usage.
