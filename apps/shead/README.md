# shead

```sh
build/shead -n 12 README.md
printf 'abcdef' | build/shead -q -c 2 - -
```

Print up to ten LF-terminated records by default. Use `-n N` for a nonnegative
record count, `-c N` for a byte count or `-z` to switch the record separator
to NUL. No delimiter is added to a partial final record. Use `-q` to hide
multi-file headers, `-` for stdin and `--` before option-like names.

The buffer holds up to 32 KiB. Record mode can read beyond the last
displayed delimiter on a pipe. Byte mode limits each read to the remaining
count. See [measurements](../ROADMAP.md#pipeline-measurements).
