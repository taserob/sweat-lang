# Joins and streaming analytics

Use `dataframe.join` to match typed rows and `dataframe.stream` to retain statistics across batches. See [DataFrame setup](README.md) for the package dependency.

This example enriches orders with region names, emits closed event-time windows and computes the trailing mean order value for each region. All timestamps use the same unit.

```sweat
module operations.main

use dataframe (DataFrame, Kind)
use dataframe.join (hash_join, Join)
use dataframe.stream (TimeWindows, Rolling, window_frame)
use std.io (println, eprintln)

fn report() io fails String -> Unit {
  var orders_schema: List[Kind] = List.empty()
  orders_schema.push(Kind.integer)
  orders_schema.push(Kind.integer)
  orders_schema.push(Kind.integer)
  var stores_schema: List[Kind] = List.empty()
  stores_schema.push(Kind.integer)
  stores_schema.push(Kind.text)
  let orders = DataFrame.parse_csv("store,ts,cents\n2,3,400\n1,12,600\n2,9,800", orders_schema)?
  let stores = DataFrame.parse_csv("id,region\n1,South\n2,North", stores_schema)?
  let enriched = hash_join(orders, stores, "store", "id", Join.inner, 1000usize)?

  var stream = TimeWindows.new(10, 5, 128usize)?
  let late = stream.ingest(enriched, "right.region", "ts", "cents")?
  let closed = stream.advance(15)?
  let output = window_frame(closed)?
  let total = output.real("sum", 0usize)?
  assert late == 0usize && total.unwrap_or(0.0) == 1200.0
  let remaining = stream.finish()
  assert remaining.len() == 1usize

  var rolling = Rolling.new(2usize, 64usize)?
  let trailing = rolling.ingest(enriched, "right.region", "cents")?
  let north = trailing[2usize] else { fail "no measurements" }
  println("Mean for the last two North orders: {north.mean} cents")
}

fn main() io {
  match report() {
    .ok(_) {}
    .err(message) { eprintln(message) }
  }
}
```

## Hash joins

`hash_join(left, right, left_key, right_key, mode, max_rows)` resolves both key names once. Keys must have the same text, integer or boolean type. Text comparisons are exact. Null keys never match, including two nulls. All operations respect filtered views and preserve native column types.

| Mode | Output |
| --- | --- |
| `Join.inner` | All matching pairs |
| `Join.left` | Matching pairs plus unmatched left rows |
| `Join.right` | Matching pairs plus unmatched right rows |
| `Join.full` | Matching pairs plus unmatched rows from both sides |
| `Join.semi` | Each left row with at least one match, once |
| `Join.anti` | Each left row with no matches, once |

The join scans left rows in input order. Each row emits its matching right rows in their original order, or its null-extended row when requested. Unmatched right rows follow in original order. Duplicate keys produce every pair. Semi and anti share the original left columns. The other modes materialize all left columns, then all right columns with a `right.` prefix, including the right key. An existing left name that collides with a prefixed right name causes an error.

The right side supplies the lookup index. For text keys the join compares up to eight distinct values directly, then switches to a hash table on the ninth. Integer and boolean joins always use a hash table. Expected work is linear in input keys and output cells. Prefer a smaller right side when output order and semantics permit. Space includes one index entry per distinct right key and, for paired output, a row link per right row. Row limits are checked during matching, before materializing columns. A result exceeding `max_rows`, 1,024 columns or 8,388,608 cells fails without returning a partial result. A zero row limit only allows an empty result.

## Event-time windows

`TimeWindows.new(width, lateness, capacity)` creates aligned, non-overlapping windows. Choose a positive integer width, a nonnegative lateness allowance and space for 1–262,144 open (window, key) pairs. An event at time 19 with width 10 belongs to [10, 20). Progress is explicit. An out-of-order event cannot advance the stream on its own.

- `push(key, timestamp, value)` accepts a text key up to 256 bytes, a nonnegative signed integer timestamp and an `Option[F64]`. It returns true for an accepted event and false if the event's window has already closed. Invalid inputs, a timestamp causing window end overflow, an overflowing sum or a new group over capacity cause an error. Existing groups can still receive events at capacity.
- `advance(progress)` emits and removes every window ending at or before `progress - lateness`. Progress cannot decrease. With width 10 and lateness 5, the first window closes at progress 15. Records arriving later for that window are counted as late, even for a previously unseen key. Choose progress from the source's event-time watermark. With multiple partitions, wait for the slowest relevant partition.
- `open_groups()` reports remaining state. `finish()` flushes all remaining groups once and ends the stream. No empty time periods are generated. Results follow increasing start time and then the order in which keys appeared in each window.
- `ingest(frame, key, timestamp, measurement)` processes selected rows transactionally and returns the late count. The key must be text, the timestamp integer, and the measurement integer or real. Null keys and timestamps fail the batch. Progress remains unchanged until explicitly advanced.
- `window_frame(results)` returns a typed frame with `key`, `start`, `end`, `count`, `sum`, `mean`, `min` and `max`. A group containing only null values reports zero count and null statistics. Feed the result into a query, chart, join or Arrow export.

The stream stores aggregate state per open group. A min-heap orders nonempty periods and skips gaps in time. Updating an existing group takes constant expected time. Opening or closing a period costs logarithmic work in the number of open periods, plus the rows emitted when closing.

## Trailing aggregates

`Rolling.new(width, max_keys)` tracks the most recent `width` observations per key in arrival order. Both arguments must be positive, with at most 262,144 keys and `width * max_keys` at most 1,048,576. A new key allocates a fixed segment tree with two summary slots per observation. Budget approximately 80 bytes per configured observation plus container and key overhead. Each push replaces a leaf and recomputes its ancestors in logarithmic time. Previously evicted values cannot accumulate rounding drift.

`push(key, value)` returns an optional `Metric` containing count, compensated sum, mean, minimum and maximum. Nulls occupy a position but contribute no measurement. A window with no non-null values returns none. `ingest(frame, key, measurement)` returns one optional result per selected row. A new key at capacity fails explicitly. Use `forget(key)` to reclaim an inactive key or `clear()` to start over. Use one mutable owner per stream and partition by key for parallel workers.

Both stream types check aggregate finiteness and reject integer measurements beyond ±9,007,199,254,740,991 in frame batches. Floating-point rounding still applies. Use `Groups.sum_int` for exact currency totals. Single pushes validate before committing. Batches stage changes with copy-on-write storage, so a failing batch leaves the stream unchanged. For small frequent updates use single pushes to avoid copying touched state. Batch methods require temporary space for the staged state and any output.

## Verification

Run `python3 tests/test_dataframe_ops.py --bench`. Add `--aarch64` to include QEMU. The test independently reconstructs six join modes and stream results in Python from seeded inputs with nulls, duplicate keys and out-of-order events. It checks frame selection, precision limits, failed updates, bounded state, key reclamation, empty frames and leak detection. The benchmark times native computation after parsing. It checks that 100,000 combined pushes on initialized, unshared windows make no new heap allocations. Reported times use seven release samples following a warmup.
