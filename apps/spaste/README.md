# spaste

```sh
printf 'a\nb\nc\nd\n' | build/spaste -d, - -
build/spaste -s -d ':,' left.txt right.txt
```

Merge inputs side by side, padding exhausted columns with empty fields
until every input is exhausted. Repeated `-` operands share one stdin
cursor. With `-s`, produce a single row for each input in turn. Use `-z`
to read and write NUL-terminated records. Use `--` before option-like names.

The separator list defaults to TAB and cycles within each output row.
`-d` accepts bytes and the escapes `\t`, `\n`, `\r`, `\\` and `\0` (no
separator). Parallel mode holds one reader per input stream, each with
a 256 KiB initial buffer that grows for long records. Serial mode opens
one input at a time. See [measurements](../ROADMAP.md#pipeline-measurements).
