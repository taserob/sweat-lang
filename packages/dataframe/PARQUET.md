# Parquet for Sweat DataFrame

Use `dataframe.parquet` to exchange flat, typed tables with other [Apache Parquet](https://parquet.apache.org/docs/file-format/) readers and writers. The implementation uses native Sweat for the file layout, metadata, page codecs and column conversion. PyArrow is only used for interoperability tests.

## Filter and save

Add the [DataFrame package](README.md) as a path dependency. This Linux example reads a regular file, selects paid orders and writes the selected rows atomically.

```sweat
module sales.main

use dataframe.parquet (decode_file, encode_file)
use std.fs (atomic_write_bytes)
use std.io (BufReader, eprintln)
use std.proc (exit)

fn export_paid() io fails String -> Unit {
  var reader = BufReader.open_regular("orders.parquet") else { fail "open orders" }
  let raw = (inout reader).read_bytes(134217729usize) else {
    (inout reader).close()
    fail "read orders"
  }
  (inout reader).close()
  let orders = decode_file(raw)?
  let paid = orders.filter_bool("paid", true)?
  let bytes = encode_file(paid)?
  atomic_write_bytes("paid.parquet", bytes) else { fail "save orders" }
}

fn main() io {
  match export_paid() {
    .ok(_) {}
    .err(message) { eprintln(message); exit(1) }
  }
}
```

To convert Parquet to Arrow IPC, pass the frame to `dataframe.arrow.encode_stream`.

## Read selected columns

When a dashboard uses only three fields from a wide file, import `decode_columns` from `dataframe.parquet` and pass the names in the desired output order.

```sweat
module sales

use dataframe.parquet (decode_columns)

pub fn paid_sales(ref raw: Bytes) fails String -> String {
  let orders = decode_columns(raw, List.from(["region", "net", "paid"]))?
  let paid = orders.filter_bool("paid", true)?
  let groups = paid.group_by("region")?
  let board = groups.dashboard("net", "Paid sales", "USD")?
  board.html()
}
```

The list must be nonempty and contain distinct, exact column names. Unknown names fail. The returned frame preserves all rows across row groups, including nulls.

Projection avoids building output values and validity buffers for omitted columns. The reader still consumes the whole file, decompresses pages and validates every column. Input limits apply to the complete source table. Temporary dictionaries and decoding buffers can still use memory for omitted columns.

## Interoperability

| Sweat column | Parquet representation |
| --- | --- |
| `Kind.text` | `BYTE_ARRAY` with UTF8 converted type or STRING logical type |
| `Kind.integer` | Signed `INT64` without a logical annotation |
| `Kind.real` | Finite `DOUBLE` |
| `Kind.boolean` | `BOOLEAN` |

The reader accepts required and optional columns, multiple row groups and data pages, v1 and v2 data pages, PLAIN values, dictionary indices and RLE booleans. It supports uncompressed, Snappy, GZIP and Zstandard pages. Before decompressing each page it checks the encoding against the column metadata, verifies that dictionary references have a preceding dictionary and checks page CRCs when present. It expects ordered Compact Protocol fields and column chunks in schema order.

The writer preserves column names, order, nulls, empty strings and the current selection. It emits optional columns in a single row group, with up to 65,536 rows per page. A table without rows uses a schema and an empty row group list. It writes uncompressed v1 pages with PLAIN data. Uniform definition levels use a single RLE run. Mixed pages use [bit-packed levels](https://parquet.apache.org/docs/file-format/data-pages/encodings/).

Tables are materialized in memory. Indexes, statistics, custom metadata and required-field constraints are not retained on re-encoding. Unsupported inputs include nested columns, repeated fields, raw binary, dates and timestamps, decimals, encrypted or external column chunks and delta encodings.

## Input limits

| Resource | Limit |
| --- | ---: |
| Encoded file | 128 MiB |
| Total decoded column chunk bytes | 128 MiB |
| Expanded dictionary text | 128 MiB |
| Metadata footer | 16 MiB |
| Compressed or decoded page | 16 MiB |
| Page header or individual string | 1 MiB |
| Columns | 1,024 |
| Cells | 8,388,608 |
| Row groups | 65,536 |
| Dictionary entries per column chunk | 1,048,576 |

The reader checks those bounds independently. Peak memory also includes the caller's file, materialized columns, row indices, temporary decoding buffers and any output. A read should request at most one byte beyond the file limit to let the decoder distinguish an oversized file from an exact-length input.

## Verification and benchmarks

```sh
python3 tests/test_dataframe_parquet.py
python3 tests/test_dataframe_parquet.py --require-pyarrow --bench
```

The native tests run release and leak-check builds, exercise every truncation of a sample file and mutate each byte. With PyArrow installed, the suite exchanges multi-page tables across all four compression modes, v1 and v2 data pages, and plain and dictionary encodings. It also checks corrupted checksums and unsupported types.

The benchmark times encoding and decoding 500,000 rows of text, integer and boolean columns. It verifies the decoded row count and sum outside the timed region and reports the median of three runs after one warmup. CSV loading and file I/O are excluded from those times.
