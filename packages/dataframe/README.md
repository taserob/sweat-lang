# Sweat DataFrame

Load a typed CSV or TSV table, select rows, compute group totals and trailing windows, and publish an offline [Sweat Charts](../charts/README.md) dashboard. The package stores values in native Sweat columns and shares them across filtered views. It requires no external database or browser service.

See [joins and streaming windows](OPERATIONS.md) for keyed operations and [Parquet](PARQUET.md) for columnar files.

Add a path dependency on `packages/dataframe`. For example, a project in `examples/sales` can use this `sweat.json`.

```json
{
  "name": "sales",
  "lints": { "unsafe": "forbid", "unused_must_use": "deny" },
  "dependencies": { "dataframe": { "path": "../../packages/dataframe" } }
}
```

This complete program prints a standalone HTML document. In the resulting dashboard choose **Sum** for total sales in cents or **Count** for paid orders.

```sweat
module sales.main

use dataframe (DataFrame, Kind, Predicate, Query)
use std.io (eprintln, println)
use std.proc (exit)

fn report() fails String -> String {
  let csv = "region,cents,paid\nNorth,2100,true\nSouth,3500,true\nNorth,900,false\nNorth,1800,true"
  var schema: List[Kind] = List.empty()
  (inout schema).push(Kind.text)
  (inout schema).push(Kind.integer)
  (inout schema).push(Kind.boolean)
  let orders = DataFrame.parse_csv(csv, schema)?
  var query = Query.new(orders)
  (inout query).filter("paid", Predicate.boolean(true))?
  (inout query).filter("cents", Predicate.integer(1, 100000))?
  let paid = query.collect()
  let regions = paid.group_by("region")?
  let totals = regions.sum_int("cents")?
  assert totals[0usize].unwrap_or(0) == 3900
  let board = regions.dashboard("cents", "Regional sales", "cents")?
  board.html()
}

fn main() io {
  match report() {
    .ok(page) { println(page) }
    .err(message) { eprintln(message); exit(1) }
  }
}
```

## Loading data

Pass column types in header order. Use `DataFrame.parse_csv(data, schema)?` for comma-separated fields or `DataFrame.parse_tsv(data, schema)?` for tab-separated fields. Both read numbers and booleans directly from the input string. The table owns its text. Short repeated fields can share a decoded string within one parse.

On Linux 5.6+ an `io fails String` function can call `DataFrame.read_csv(path, schema)?` or `DataFrame.read_tsv(path, schema)?` to open a regular file through `BufReader.open_regular`. This rejects symlinks throughout the path and bounds the read. All entry points build an in-memory table.

- Input must be UTF-8 with a unique, nonempty name for each column. An initial UTF-8 BOM is optional. The parser accepts LF or CRLF, an optional final newline, quoted newlines, quoted delimiters and doubled quotes. It rejects NUL bytes, unexpected quotes and inconsistent field counts.
- An unquoted empty field means null. A quoted empty string is a text value. Whitespace is significant.
- `Kind.text` preserves the decoded field. `Kind.boolean` accepts `true` or `false`. `Kind.integer` accepts signed 64-bit decimal integers. `Kind.real` uses `std.toml.parse_f64_range` for finite binary64 values, including scientific notation.
- The parser accepts up to 64 MiB of input, 1 MiB per encoded field excluding surrounding quotes, 1,024 columns and 8,388,608 data cells. These bounds limit input expansion. Budget additional memory for strings, column buffers, row indices and windows.

## Selecting columns

`frame.select_columns(List.from(["paid", "region"]))?` returns a view with exactly those columns in the requested order. It shares their storage and the current row selection, including any slice offset or gaps. The names must be distinct, exact and present in the source. An empty request fails. Selecting columns preserves the order of the rows, their nulls and the native column types.

For binary inputs, `dataframe.arrow.decode_columns` and [`dataframe.parquet.decode_columns`](PARQUET.md#read-selected-columns) accept the same names. They check the entire input and avoid constructing output columns for omitted fields.

## Selecting rows

Use `len()`, `names()` and `kind(name)?` to inspect a frame. The `text`, `integer`, `real` and `boolean` accessors accept a name and zero-based row index. They return an `Option` for a valid cell and fail on a type mismatch, unknown column or invalid index.

For an immediate view use `filter_text` or `filter_bool` for equality, `filter_int` or `filter_real` for an inclusive interval and `filter_null(name, true)` for missing values. Nulls fail ordinary comparisons.

`frame.slice(offset, count)` selects up to `count` rows starting at a zero-based position in the current view. For example, `paid.slice(10usize, 5usize)` skips the first ten paid orders and returns up to five more. An offset at or beyond the end yields an empty frame with the same schema. Slicing takes constant time and shares the columns and any existing row index, so a small slice can keep a large table alive.

A `Query` resolves names and checks predicates when you add them. Rules run in order on blocks of up to 256 rows. Each rule sees only the rows that passed the previous ones. The predicate variants are `text`, `boolean`, `integer`, `real` and `missing`.

| Method | Result |
|---|---|
| `collect()` | All matching rows in input order. Reuses the original view when all rows match. |
| `position()` | The zero-based position of the first match in the input view, or `Option.none` if no row matches. |
| `take(n)` | The first n matches, stopping as soon as the nth row qualifies. |
| `count()` | The number of matching rows. |
| `count_up_to(n)` | The number of matches, capped at n. Stops at the nth match. |
| `any()` | Whether at least one row matches. Returns false for an empty frame. |
| `all()` | Whether every row matches. Returns true for an empty frame. |

Use `query.count_up_to(10usize) == 10usize` to check whether at least ten rows qualify. A zero limit returns zero without scanning. Short requests with one rule can stop directly in the column loop.

`position()`, `count()`, `count_up_to(n)`, `any()` and `all()` allocate no result list. `take(1)` and unfiltered `take(n)` share storage without allocating an index. Block scans share one 2 KiB stack buffer across all rules. With one rule, `any()` stops at the first matching row. With multiple rules, it stops at the first block containing a match. `all()` stops at the first block containing a rejection. A query with no filters matches every row. Each method evaluates the query anew, so use `collect()` once and read the resulting view if you also need the rows.

## Ordering rows

`frame.order_by(List.from([Order.ascending("region"), Order.descending("cents")]))?` returns a view ordered by the listed keys in priority order. Import `Order` with the rest of the package API. Every key supports text, integer, real and boolean columns. The sort is stable: rows with equal keys keep their current view order, including duplicates and views created by slicing, filtering or `select_columns`. Missing values sort last in both ascending and descending order; a quoted empty string is present and sorts before non-empty text. Real columns contain only finite values, and `-0.0` compares equal to `0.0`.

The result shares the input's columns and allocates only row-index scratch space. An empty key list returns the input view unchanged. Unknown column names fail without changing the frame. Ordering composes with the other view operations: call `slice`, `filter_*` or `select_columns` before or after `order_by`.

```sweat
use dataframe (DataFrame, Order)

fn by_region(ref frame: DataFrame) fails String -> DataFrame {
  frame.order_by(List.from([Order.ascending("region"), Order.descending("cents")]))?
}
```

## Grouping and windows

`group_by(name)?` partitions by a text, integer or boolean column. It skips null keys and preserves first appearance and input order within each group. Integer and boolean keys use their native values for lookup. The frame formats a text label only when it creates a group. Grouping compares up to eight distinct keys directly and switches to a hash table on the ninth. `group_all()` creates a single partition. Results align with `keys()`, with up to 262,144 groups.

| Method | Result per group |
| --- | --- |
| `counts()` | Number of rows including null measurements |
| `sum_int(name)?` | Exact signed integer total with overflow checks on every addition |
| `aggregate(name)?` | Count of valid samples, compensated sum, mean, minimum and maximum |
| `rolling(name, width)?` | One count, compensated sum and mean for each trailing window of up to `width` rows |
| `dashboard(name, title, unit)?` | An interactive report over all groups using the original measurements for median and p95 |

Null measurements occupy a position in a window but do not contribute to statistics. A group or window with no valid measurements produces `Option.none`. The dashboard omits such groups and requires at least one observation, nonempty category labels and at most 4,096 groups. Its HTML contains group summaries, with floating point values displayed to six decimal places.

Use `sum_int` for exact totals in minor currency units. The other numerical methods use floating point and reject individual integers outside ±9,007,199,254,740,991. Floating point totals can round even when each input is exact.

## Apache Arrow interoperability

Import `encode_stream` and `decode_stream` from `dataframe.arrow` to exchange [Arrow IPC streams](https://arrow.apache.org/docs/format/Columnar.html#ipc-streaming-format). Use `encode_file` and `decode_file` for [Arrow IPC files](https://arrow.apache.org/docs/format/Columnar.html#ipc-file-format) with a footer and batch index. All four functions are native Sweat and operate directly on columns, preserving nulls and signed 64-bit integers without passing through CSV or JSON.

```sweat
use dataframe (DataFrame)
use dataframe.arrow (encode_stream, decode_stream)
use std.fs (atomic_write_bytes)

fn export_orders(ref frame: DataFrame, path: String) io fails String -> Unit {
  let bytes = encode_stream(frame)?
  atomic_write_bytes(path, bytes) else { fail "cannot write orders" }
}

fn import_orders(ref bytes: Bytes) fails String -> DataFrame {
  decode_stream(bytes)?
}
```

For example, Python can read this output with `pyarrow.ipc.open_stream(path).read_all()`. To send data back, use `pyarrow.ipc.new_stream` with the table schema and write one or more batches. The corresponding file APIs are `pyarrow.ipc.open_file` and `pyarrow.ipc.new_file`.

Use `decode_columns(bytes, names)?` for either a V5 file or a V5 stream. It reads the whole input, including every batch. The same schema, type, value and size checks apply to fields you leave out. Use `decode_file` or `decode_stream` for all columns when you require a particular format.

```sweat
module columns.main

use dataframe (DataFrame, Kind)
use dataframe.arrow (encode_file, encode_stream, decode_columns)

fn check_orders() fails String -> Unit {
  let schema = List.from([Kind.text, Kind.integer, Kind.boolean])
  let orders = DataFrame.parse_csv("region,cents,paid\nNorth,2100,true\nSouth,900,false", schema)?
  let names = List.from(["paid", "cents"])
  let view = orders.select_columns(names)?
  let file = encode_file(orders)?
  let stream = encode_stream(orders)?
  for source in [file, stream] {
    let frame = decode_columns(source, names)?
    assert frame.names().join(",") == view.names().join(",")
    let paid = frame.filter_bool("paid", true)?
    let totals = paid.group_all().sum_int("cents")?
    assert totals[0usize].unwrap_or(0) == 2100
  }
}

fn main() {
  match check_orders() {
    .ok(_) {}
    .err(message) { panic(message) }
  }
}
```

| Sweat kind | Arrow type |
| --- | --- |
| `text` | Utf8 with 32-bit offsets |
| `integer` | Int64 |
| `real` | Float64 with finite values |
| `boolean` | Bool with packed bits |

The writer emits the selected rows as one uncompressed, little-endian V5 record batch with nullable fields. The reader accepts a V5 stream with a schema, up to 65,536 record batches and an explicit end marker. It validates FlatBuffer references, buffer alignment and bounds, row and null counts, offsets and UTF-8. Names must be unique and nonempty. For files, the reader also cross-checks the footer schema, batch offsets and lengths against the stream. Legacy streams, compression, custom metadata, dictionary encoding and nested types are unsupported.

All operations materialize data in memory. The size limit is 128 MiB per stream or file, including alignment and metadata. The encoder calculates the complete layout before allocating the output and omits validity bitmaps for columns without nulls. The decoder also caps columns at 1,024, data cells at 8,388,608, individual text values at 1 MiB and total field names at 64 MiB.

## Verification

Run `python3 tests/test_dataframe.py` from the repository root. It checks debug builds with leak detection and release builds, including scalar allocation counts and a 10,000-row CSV and TSV comparison with Python's CSV and statistics libraries. Add `--bench` to time reading and parsing 500,000 CSV rows containing text, integers, real numbers and booleans. The benchmark also measures time and allocations for grouping by four integer keys, applying three filters and computing trailing windows of width 32. It reports release medians over ten runs after two warmups and verifies results outside the timed sections.

Run `python3 tests/test_dataframe_arrow.py` for stream and file checks including every truncation of a sample stream, individual byte mutations, malformed offsets and invalid bitmaps. With PyArrow installed, add `--require-pyarrow` to require an independent exchange of empty, sliced and multi-batch tables in both build modes.
