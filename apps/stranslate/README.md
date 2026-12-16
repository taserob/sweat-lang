# stranslate

```sh
printf 'hello\n' | build/stranslate a-z A-Z
printf 'a\rb\n' | build/stranslate -d '\r'
```

Translate bytes from the first set to the corresponding bytes in the second,
repeating the final replacement if needed. Use `-d SET` to delete matching
bytes. Sets support literal bytes, inclusive ascending ranges, one to three
octal digits after a backslash, `\n`, `\r`, `\t` and `\\`. The command reads
stdin and writes stdout. It does not apply locale rules or Unicode folding.

A single 128 KiB buffer handles arbitrary binary input. A contiguous ASCII
range that flips one bit, such as uppercasing English letters, uses an
eight-byte lookup shortcut. Other translations use the same 256-entry
table for every byte. See [measurements](../ROADMAP.md#pipeline-measurements).
