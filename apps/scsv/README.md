# scsv

Select columns and filter records in comma-separated data. The first
nonblank record supplies the header and always appears in the output.
Omit the file or pass `-` to read standard input.

```sh
./build/sweat-stage2 build apps/scsv --release --strip --no-cache --human -o build/scsv
build/scsv -c id,name --where status=active people.csv
printf '1,"a,b",yes\n2,c,no\n' | build/scsv --no-header -c 2,1 --where 3=yes
python3 tests/test_scsv_cli.py
python3 tests/test_scsv_cli.py --bench
```

- `-c LIST` or `--columns LIST` selects comma-separated names or one-based
  positions in the requested order. Repetitions are allowed. Omit this
  option to keep all columns.
- `--where COL=VALUE` keeps rows whose original column exactly equals the
  literal value, including spaces or additional equals signs. Only one
  condition is supported.
- `--no-header` treats the first row as data and requires numeric selectors.
  Numeric selectors always denote positions. Duplicate header names resolve
  to the first match. Use positions for names containing selector punctuation.
- `-d DELIM`, `-dDELIM` or `--delimiter DELIM` reads a single-byte field
  delimiter other than comma (default). `\t` denotes a tab. Quote, CR, LF
  and NUL delimiters are rejected. Output is always comma-separated.
- `--` ends options. `--help` and `--version` print command information.

## Format and limits

Use a single file with one field delimiter (comma unless `-d` is given).
Quote fields with double quotes and double any literal quotes inside
them. Embedded line breaks are preserved. Outside quotes, CR, LF and
CRLF end records. Empty physical records are skipped. Output uses
minimal quoting and CRLF. There is no dialect detection, encoding
conversion, BOM removal or type inference.

The reader processes 256 KiB blocks, retaining one logical record at a
time with a 16 MiB limit before its terminator and at most 65,536
columns. Unquoted records are projected directly from buffered spans
without per-field allocations; records containing quotes use the full
RFC 4180 parser.
All records must have the same width. Empty input succeeds without resolving
column names. Invalid options exit 2. Malformed records, unresolved columns
and I/O errors exit 1. Earlier output may already have been written.

## Local measurement

On Linux x86-64, the opt-in benchmark filtered 200,000 rows and projected
two columns from 2,600,013 bytes containing embedded newlines and escaped
quotes. It checked byte equality before timing five runs to `/dev/null`
including startup. Median elapsed time was 71.07 ms for scsv and 102.81 ms
for Python 3.14.10 using the standard `csv` module. csvkit was unavailable.
In a separate pipe run repeating the same data for two million rows, Linux
reported a peak resident size of 228 KiB via `/proc/PID/status` at the
last sample. Larger individual records increase memory use.
