# suniq

Collapse adjacent byte-identical records. Read one file, `-` or stdin.
The output includes a terminator for the final group even if the input
lacks one. To count occurrences across the whole input, sort it first.

```sh
build/ssort log.keys | build/suniq -c
build/suniq -cd ordered.keys
build/suniq -zu names.nul
```

- `-c` prefixes each group with its count in a right-aligned field of at least seven characters followed by a space.
- `-d` selects groups of two or more. `-u` selects singletons. Together they select nothing.
- `-z` uses NUL for input and output record boundaries. The default is LF.

Comparison covers the complete record, including CR. Case folding, skipping
fields and an output file argument are unsupported. The reader compares
records in its buffer and copies only the last record across refills.
Memory scales with the longest record, independent of the number of repeats.

## Local measurements

Linux x86-64 release build, C locale, median of three timed runs after
a warmup with output discarded. Output was checked against GNU uniq.
The mixed input uses the [ssort benchmark keys](../ssort/README.md)
in their original order.

| Input | suniq -c | GNU uniq -c |
| --- | ---: | ---: |
| 250,000 copies of `key\tvalue\tother\tstatus\n` | 4.2 ms | 6.8 ms |
| 150,000 mixed keys | 6.6 ms | 4.8 ms |

Sampled peak resident memory was 584 KiB on 3.6 million mixed keys.
Run `python3 tests/test_external_sort.py --large` after building both tools
to check group boundaries and the constrained-memory counting pipeline.
