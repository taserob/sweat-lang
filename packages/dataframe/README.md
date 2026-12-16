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

Pass column types in header order. Use `DataFrame.parse_csv(data, schema)?` for comma-separated fields or `DataFrame.parse_tsv(data, schema)?` for tab-separated fields. Both read numbers and booleans directly from the input string. Headers and text fields are copied into the table.

On Linux 5.6+ an `io fails String` function can call `DataFrame.read_csv(path, schema)?` or `DataFrame.read_tsv(path, schema)?` to open a regular file through `BufReader.open_regular`. This rejects symlinks throughout the path and bounds the read. All entry points build an in-memory table.

- Input must be UTF-8 with a unique, nonempty name for each column. An initial UTF-8 BOM is optional. The parser accepts LF or CRLF, an optional final newline, quoted newlines, quoted delimiters and doubled quotes. It rejects NUL bytes, unexpected quotes and inconsistent field counts.
- An unquoted empty field means null. A quoted empty string is a text value. Whitespace is significant.
- `Kind.text` preserves the decoded field. `Kind.boolean` accepts `true` or `false`. `Kind.integer` accepts signed 64-bit decimal integers. `Kind.real` accepts finite binary64 values using the decimal parser from `std.sqlite`, including scientific notation.
- The parser accepts up to 64 MiB of input, 1 MiB per encoded field excluding surrounding quotes, 1,024 columns and 8,388,608 data cells. These bounds limit input expansion. Budget additional memory for strings, column buffers, row indices and windows.

## Selecting rows

Use `len()`, `names()` and `kind(name)?` to inspect a frame. The `text`, `integer`, `real` and `boolean` accessors accept a name and zero-based row index. They return an `Option` for a valid cell and fail on a type mismatch, unknown column or invalid index.

For an immediate view use `filter_text` or `filter_bool` for equality, `filter_int` or `filter_real` for an inclusive interval and `filter_null(name, true)` for missing values. Nulls fail ordinary comparisons.

A `Query` resolves names and checks predicates when you add them. Each `collect()` applies the rules in order in a single pass and stops testing a row at its first failed predicate. `take(n)` stops the scan after the first n matches. The predicate variants are `text`, `boolean`, `integer`, `real` and `missing`.

## Grouping and windows

`group_by(name)?` partitions by a text, integer or boolean column. It skips null keys and preserves first appearance and input order within each group. `group_all()` creates a single partition. Results align with `keys()`, with up to 262,144 groups.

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

| Sweat kind | Arrow type |
| --- | --- |
| `text` | Utf8 with 32-bit offsets |
| `integer` | Int64 |
| `real` | Float64 with finite values |
| `boolean` | Bool with packed bits |

The writer emits the selected rows as one uncompressed, little-endian V5 record batch with nullable fields. The reader accepts a V5 stream with a schema, up to 65,536 record batches and an explicit end marker. It validates FlatBuffer references, buffer alignment and bounds, row and null counts, offsets and UTF-8. Names must be unique and nonempty. For files, the reader also cross-checks the footer schema, batch offsets and lengths against the stream. Legacy streams, compression, custom metadata, dictionary encoding and nested types are unsupported.

All operations materialize data in memory. The size limit is 128 MiB per stream or file, including alignment and metadata. The encoder calculates the complete layout before allocating the output and omits validity bitmaps for columns without nulls. The decoder also caps columns at 1,024, data cells at 8,388,608, individual text values at 1 MiB and total field names at 64 MiB.

## Verification

Run `python3 tests/test_dataframe.py` from the repository root. It checks debug builds with leak detection and release builds, including scalar allocation counts and a 10,000-row CSV and TSV comparison with Python's CSV and statistics libraries. Add `--bench` to time reading and parsing 500,000 CSV rows containing text, integers, real numbers and booleans. The benchmark reports the release median over ten runs after two warmups and verifies results outside the timed section.

Run `python3 tests/test_dataframe_arrow.py` for stream and file checks including every truncation of a sample stream, individual byte mutations, malformed offsets and invalid bitmaps. With PyArrow installed, add `--require-pyarrow` to require an independent exchange of empty, sliced and multi-batch tables in both build modes.
