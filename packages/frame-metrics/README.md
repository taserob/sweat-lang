# Frame metrics

Measure a stream of frame durations with fixed memory. `FrameMetrics.record`
has a compiler-checked `@realtime` contract, so a rendering, simulation or
audio thread can update its own metrics without allocating or locking.
The caller supplies elapsed nanoseconds.

Add a path dependency on `frame_metrics` in `sweat.json`, as in
[the Vulkan example](../../examples/vk-triangle/sweat.json).

```sweat
use frame_metrics (FrameMetrics)
use std.io (println)

fn main() io {
  var frames = FrameMetrics.new(8333334u64)
  frames.record(7900000u64)
  frames.record(9200000u64)
  let stats = frames.stats()
  println("frames={stats.count} over_budget={frames.over_budget()}")
  println("mean_ns={stats.mean_ns()} p99_ns<={frames.percentile_ns(990u64)}")
}
```

## Recording and reading

- Set the frame budget in nanoseconds. For a positive rate `hz`, use
  `1u64 + 999999999u64 / hz` to round the frame period up. A duration
  strictly greater than the budget increments `over_budget()` once.
  A zero budget disables that counter.
- `stats()` returns a `std.time.JitterStats` snapshot with the sample
  count, total, minimum, maximum, mean and population standard deviation.
  All counters are `U64`. Start a new measurement window before the
  accumulated time or number of samples exceeds that range.
- `try_record(elapsed_ns)` returns false and leaves the metrics unchanged
  if the count or total would overflow. `reset()` starts a fresh window
  with the same budget. Both operations are `@realtime`. Reset clears
  the occupied histogram range, at most 2,048 counters.
- `percentile_ns(permille)` returns an upper bound for the nearest-rank
  percentile. Use 500 for p50, 990 for p99 and 999 for p99.9. Zero selects
  the minimum and values of 1000 or more select the maximum. Empty streams
  return zero. Queries skip bins outside the observed range and scan from
  the minimum for lower ranks or the maximum for upper ranks. Each query
  scans at most 2,047 bins, so query between runs or during reporting.
- The 2,048 counters use 16 KiB. Keep one instance per stream and pass it
  by `ref` or `inout`. The first 256 bins cover one microsecond apiece.
  Subsequent groups of 128 double the bin width. Below 4.177920 seconds,
  the bound exceeds the observed percentile by at most 999 ns or 1/128
  of the duration, whichever is larger. The final bin covers longer
  stalls and uses the observed maximum as its bound.

## Verification

From the repository root, run `python3 tests/test_frame_metrics.py --benchmark`.
The test compares percentile bounds against sorted samples, including
budget and bucket boundaries, and checks the Sweat heap allocation counter.
It runs native debug and release builds and an AArch64 build under QEMU
when available. The optional benchmark measures the loop generating and
recording one million synthetic durations and a separate loop of 10,000
p99 through p99.9 queries. Each uses one warmup and a median of five runs.
See [vk-triangle](../../examples/vk-triangle/README.md) for
the end-to-end window test.
