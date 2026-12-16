# scut

```sh
printf 'id\tname\tms\n7\tworker\t18\n' | build/scut -f1,3
build/scut -d: -s -f2-4,7- input.txt
```

Select one-based columns in input order. Ranges can omit either endpoint.
Overlapping selections emit each field once. Empty columns count. With no
delimiter in a row, the whole row passes through unless `-s` is set.

The default delimiter is TAB. Use `-d BYTE` to change it or `-d ''` for NUL.
Use `-z` for NUL-terminated input and output. Output records always have
a terminator. Omit files or use `-` for stdin and `--` before option-like
names. Use [scsv](../scsv/) for quoted fields or embedded line breaks.

The reader batches complete records and can grow to fit a long record.
See [pipeline checks and measurements](../ROADMAP.md#pipeline-measurements).
