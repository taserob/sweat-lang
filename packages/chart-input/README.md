# Chart input

Read observations into a [Sweat Charts](../charts/) dashboard. Use
the [analytics CLI](../../examples/analytics/) or import this package
from another Sweat application. The path below assumes your project
is a direct child of `examples/`.

```json
{
  "name": "report",
  "src": "src",
  "dependencies": { "chart_input": { "path": "../../packages/chart-input" } }
}
```

```sweat
module report.main

use chart_input (Source, read_report)
use std.io (println)

fn main() io fails String {
  let board = read_report(Source.csv, "-")?
  println(board.html())
}
```

`read_report` returns a dashboard or fails with a diagnostic. Pass a
file path or `"-"` to read standard input. PostgreSQL needs a configuration
file and reserves standard input for authentication. Use `parse_report(text)`
for an existing grouped JSON string. It returns `Option[Dashboard]`. The
64 MiB JSON limit also applies to this in-memory API. JSON, NDJSON and
PostgreSQL configuration reject duplicate keys after decoding escapes.

| Source | CLI flag | Input |
|---|---|---|
| `Source.json` | default | [Grouped samples or workload timings](../../examples/analytics/README.md#custom-data), up to 64 MiB |
| `Source.csv` | `--csv` | Three comma-separated fields per record |
| `Source.tsv` | `--tsv` | Three tab-separated fields per record |
| `Source.ndjson` | `--ndjson` | One JSON object per line |
| `Source.arrow` | `--arrow` | Arrow IPC file |
| `Source.arrow_stream` | `--arrow-stream` | Arrow IPC stream |
| `Source.parquet` | `--parquet` | [Supported flat Parquet files](../dataframe/PARQUET.md) |
| `Source.postgres` | `--postgres` | [Local PostgreSQL](#postgresql) query configuration |

## Row formats

Supply `category` and `series` as nonempty UTF-8 text and `value` as a
finite number. Each observation contributes to its category and series
pair. The initial order follows first appearance. Nulls fail the import.

```csv
category,series,value
Jan,Online,41.25
Jan,Online,37
Jan,"Store, west",65.95
```

CSV and TSV take fields in this order. The exact header is optional.
Double a quote inside a quoted field. Quoted fields may contain delimiters
and newlines. The reader accepts LF, CRLF and a final line without a newline.

```json
{"category":"Jan","series":"Online","value":41.25}
```

NDJSON expects exactly these three fields and accepts any field order.
Compact rows in the order above skip the JSON document allocation. Escaped
labels and other layouts use the general JSON decoder. Empty lines are ignored.

The text readers use 64 KiB blocks with a 64 KiB record limit and a 1 GiB
input limit. Repeated label pairs can reuse an index after both labels
match byte for byte. The Arrow and Parquet readers materialize a DataFrame
with exactly three named columns in any order. They accept up to 128 MiB
of input and 8,388,608 decoded cells. Integer values must fit the range
−9,007,199,254,740,991 through 9,007,199,254,740,991 in these columnar formats.

All formats cap observations at 16,777,216 and groups at 65,536.
Each label is limited to 16 KiB and cannot include a NUL character. The
total label budget across distinct pairs is 16 MiB. Grouped JSON titles,
subtitles and units must also be strings without NUL, up to 16 KiB each.
Workload reports count baseline and current samples as separate groups.
The grouped JSON parser permits up to 17,039,366 nodes, counting the root,
containers and each value. It keeps the parsed document in memory. For
large datasets, use CSV, TSV or NDJSON to read rows incrementally.
Exact median and p95 require retaining numeric samples until each group
is summarized. For row imports budget at least eight bytes per observation,
plus group storage and a working copy of the largest unordered group.

## PostgreSQL

Use the native [PostgreSQL client](../postgres/) with a trusted local
Linux Unix socket and SCRAM-SHA-256. Configure a least-privilege account
and verify the expected server process UID independently. Replace the
sample UID and paths with values for your own server.

Save this configuration as `report.json` alongside a trusted `sales.sql`.

```json
{
  "socket": "/run/postgresql/.s.PGSQL.5432",
  "peer_uid": 123,
  "user": "reporter",
  "database": "shop",
  "sql": "sales.sql",
  "params": ["east", "2025-01-01"],
  "max_rows": 1000000
}
```

```sql
SELECT day::text AS category, region AS series, amount AS value
FROM public.sales
WHERE region = $1 AND day >= $2::date
ORDER BY day
```

The statement must start with `SELECT` or `WITH` and return exactly three
columns named `category`, `series` and `value` in any order. Give each
column a distinct alias. Qualify table names. The local search path
contains `pg_catalog` and `pg_temp`. Bind data through `params`, an optional
list of up to 256 strings or nulls. Both files must be trusted and no larger
than 64 KiB each. The SQL path is relative to the configuration directory
unless absolute. Review the query and any functions it calls before use.

```sh
make analytics
build/analytics --postgres report.json < /run/secrets/report-password > build/sales.html
```

Use noninteractive stdin with 1–256 printable ASCII password bytes and an
optional final LF or CRLF. The importer clears its password buffers after
authentication. Direct connections use a local socket. For a remote source,
use a trusted database client to stream the three columns as CSV to
`build/analytics --csv -`.

The client opens a read-only transaction, fetches up to 4,096 rows at a
time and rolls back at completion. A reply is limited to 8 MiB. The
statement timeout is 4.5 seconds, the I/O budget is 5 seconds per exchange,
and the fetch loop checks a 60-second deadline between batches. Exceeding
`max_rows` fails the entire import. The default is 16,777,216.

## Measure the whole import

```sh
make analytics
python3 tests/bench_chart_inputs.py --analytics build/analytics --rows 100000 --runs 7 --warmups 2 --output build/chart-inputs.json
build/analytics build/chart-inputs.json > build/chart-inputs.html
python3 tests/test_chart_postgres.py --bindir /path/to/postgres/bin --bench
```

The file benchmark checks each result against an independent summary,
then times process startup, input, grouping, statistics and interactive
HTML output. The browser runs separately. Here are local release medians on
a Ryzen 9 8945HX using 100,000 integer observations in 256 groups. Grouped
JSON encodes labels once per group. The other formats repeat them per row.

| Input | Grouped order | Shuffled order | Shuffled observations/s |
|---|---:|---:|---:|
| Grouped JSON | 37.65 ms | 37.13 ms | 2.69 million |
| CSV | 36.15 ms | 36.73 ms | 2.72 million |
| TSV | 36.06 ms | 36.96 ms | 2.71 million |
| NDJSON | 55.09 ms | 56.57 ms | 1.77 million |

A separate local PostgreSQL 18.7 run processed 1.24 million rows/s using
`generate_series` with one million rows and 100 groups. This is the median
of three runs after one warmup, including authentication and HTML output.
Query cost, group sizes, storage and machine load affect the results.
