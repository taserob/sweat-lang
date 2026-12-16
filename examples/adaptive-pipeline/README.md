# Adaptive file pipeline

A reader thread feeds a four-slot queue. Each batch holds up to sixteen
16 KiB blocks. The consumer computes a CRC32 per block and adds the results
with wrapping integer arithmetic. This sum is a workload check. It differs
from a whole-file CRC and provides no authentication.

Build the example on Linux and compare adaptive and fixed worker counts on
the same input. The arguments are a file path, minimum workers and maximum
workers. Choose bounds from 1 to 16.

```sh
./build/sweat-stage2 build examples/adaptive-pipeline --release -o build/adaptive
build/adaptive build/sweat-stage2 1 4
build/adaptive build/sweat-stage2 4 4
```

Each `window` row reports the current worker limit, next limit, p95 batch
duration in nanoseconds and blocks per second. The target is 2 ms per batch.
The first decision takes 20 batches, about 5 MiB of input. The final
`result` row gives the block count, sum and elapsed nanoseconds from pool
creation through reader join. The elapsed time includes file I/O and printing
the window rows, and excludes final helper shutdown.

Run `python3 tests/test_adaptive_pipeline.py --benchmark` to compare a
50 MiB fixture plus one short block at fixed counts of 1, 2 and 4 and an
adaptive range of 1 to 4. The test checks every result against Python zlib
and rotates run order after each pass. It reports median duration over
seven passes after one warmup and the median of the per-window p95 values.

See the [pool documentation](../../packages/pipeline/README.md#adaptive-batch-processing)
for the tuning policy and concurrency requirements.
