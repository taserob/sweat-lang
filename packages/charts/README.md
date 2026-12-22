# Sweat Charts

Sweat computes summaries in memory and generates standalone HTML reports.
Choose an interactive chart or a script-free table. Both work offline.

## Try it without writing code

From the repository root, run `make analytics` and open `build/analytics.html`.
It compares release builds on a [recorded workload sample](../../examples/analytics/sample.json).
To try business data, run

```sh
build/analytics examples/analytics/orders.json > build/orders.html
```

Open the file in a browser. Switch from **Median** to **Sum** for total
sales, or **Count** for order volume. Select the line icon to see the
monthly trend. Hover, tap or use the arrow keys to inspect a category.
The side panel shows its sample count, range and selected measure.

* Click a column heading to sort the plot and table together. Click again to reverse.
* Drag a row by its dotted handle to rearrange categories. Drag a legend
  handle to move a series and its table column. A focused handle also
  accepts the corresponding arrow keys. Press Escape to cancel a drag.
* Click a series name to hide or restore it. Search by category, then
  rearrange matches without moving hidden categories. **Reset order**
  restores the original category and series order.
* Large reports show up to 24 categories and eight series at a time.
  **Export CSV** includes all matching category pages in the current order
  for the visible series and selected measure.

With two series, Change is the difference
divided by the absolute first value, expressed as a percentage. Zero or
missing reference values give a dash.

## Generate a report without JavaScript

```sh
build/analytics --static examples/analytics/orders.json > build/orders-static.html
```

The same command accepts workload reports. Sweat writes one HTML file to
standard output with the styles and table already in place. Each row shows
the count, sum, mean, median, p95, minimum and maximum for one category and
series. Scroll the table horizontally on a phone or print it for a light
background. The file contains escaped labels and summaries, with no script,
external assets or embedded dataset.

## Use the package

Add a local dependency named `charts` pointing to this directory, as in
[the analytics manifest](../../examples/analytics/sweat.json).

```sweat
module sales.main

use charts (Dashboard)
use std.io (println)

fn main() io {
  var board = Dashboard.new("Weekly orders", "Orders by channel", "orders")
  assert board.add("Week 1", "Online", 180.0)
  assert board.add("Week 1", "Store", 120.0)
  assert board.add("Week 2", "Online", 220.0)
  assert board.add("Week 2", "Store", 155.0)
  println(board.html())
}
```

Redirect standard output to a file. For multiple observations, call
`board.add_samples(category, series, values)` once per pair with a
`List[F64]`. Both methods return false on empty labels, duplicate groups,
empty samples, nonfinite observations or a nonfinite sum. The chart follows
insertion order and cycles through six series colors.

Use `board.static_html()` for the script-free table. The default
`board.html()` includes a browser script for SVG rendering and interaction.
Its content security policy permits only the script matching the SHA-256
hash that Sweat computes when generating the file.

`charts.summarize(values)` returns an optional `Summary` with count, sum,
mean, median, nearest-rank p95, min and max. Neumaier compensation preserves
small terms in sums such as `[1e16, 1, -1e16]`, which yields `1`. Results can
still round. Ascending, descending and
constant samples take one pass and constant extra space. Other groups use
exact rank selection on a private copy. A partition budget triggers a heap
sort of the remaining range, bounding the worst case at O(n log n).

If the input order can change, `summarize_in_place(inout values)` and
`board.add_samples_in_place(category, series, inout values)` can reuse a
uniquely owned list for rank selection. Both validate and sum in the original
order. A successful call can reorder the list. Rejected inputs keep their
order. Use `summarize` and `add_samples` to preserve the input order on success.

Only aggregate values and labels are included in the
report. Filtering hides values visually and does not remove data from the
file. Use appropriate units for the six fractional digits in Sweat's numeric
output. For financial reporting, keep the authoritative amounts in integer
minor units and use the floating-point summaries for visualization.

To read CSV, TSV, grouped JSON, NDJSON, Arrow, Parquet or a PostgreSQL
query, see [chart input](../chart-input/README.md). Run `make test-charts`
to verify the native readers. For the mouse, touch and keyboard tests,
run `make test-chart-browser` with Node and Chromium installed.

For sites that disallow inline scripts or styles, use `board.page()` and
save `charts.view.styles()` and `charts.view.script()` alongside it as
`chart.css` and `chart.js`. The [example CLI](../../examples/analytics/README.md)
can produce all three files. The hosted version uses Sweat's local fonts.
The portable file uses installed fonts and system fallbacks.
