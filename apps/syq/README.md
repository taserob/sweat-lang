# syq

Read one or more YAML documents and emit compact JSON values per result.
The native Sweat executable uses the local records package and std.json.
It runs without Python, jq or yq.

```sh
build/sweat-stage2 build apps/syq --release --strip --no-cache --human -o build/syq
build/syq -r '.items[] | select(.active == true) | .name' inventory.yaml
printf 'users:\n- name: "A: #1"\n  bio: |-\n    hello\n    world\n' | build/syq '.users[0]'
# {"name":"A: #1","bio":"hello\nworld"}
```

## Interface

`syq [-cres] FILTER [FILE|-]` reads stdin if the file is omitted or `-`.
Use `--` to end option parsing. `--help` and `--version` exit successfully.

* `-c` requests the default compact JSON output, equivalent to Python yq's
  compact mode. `-r` emits decoded strings followed by a newline, including
  any newlines already in the string. Other values remain JSON. `-s` slurps
  all YAML documents in a stream into a JSON array.
* Input is loaded whole and bounded at 256 MiB; larger inputs fail with an error.
* `-e` returns 1 for a final false or null, 4 for no results and 0 otherwise.
  Without it a successful query returns 0. YAML errors return 1. Option,
  filter, type and I/O errors return 2.
* The recursive-descent query AST supports `.`, `.name`, `.["odd.key"]`,
  zero-based `.[0]`, `.[]`, slices, pipes (`|`), comma (`,`), parenthesized
  expressions, arithmetic/comparisons/boolean operators, `select(...)`,
  `keys`, `length`, `type`, `map(...)`, `sort`, `unique`, `sort_by(...)`, and
  object/array constructors. Missing keys and indices produce null. Empty or
  comment-only input produces no results.
* `sort`, `unique` and `sort_by(expr)` use jq's total value order: null,
  booleans, numbers, strings, arrays, then objects. Numbers compare exactly
  without F64 rounding, arrays compare element-wise, and objects compare
  sorted keys then values so structural equality ignores map insertion order.
  Sorting is stable, so equal keys keep input order, and a missing sort key is
  null. Each sort key is cached once per element instead of being reparsed on
  every comparison. A `sort_by` key expression must produce one value per
  element.

## YAML subset

Use LF or CRLF, spaces for indentation, and multi-document `---` and `...`
markers. Supported structures include nested mappings, dash sequences
(including compact mapping entries and indentless sequences under keys),
single- and multiline flow collections with trailing commas, anchors (`&a`),
aliases (`*a`), merge keys (`<<:`), and explicit block scalar indentation
indicators (`|2`, `>2-`). Separate plain mapping keys from values with a
colon and a space or line break. Keys are strings and must be unique.
Whitespace before an unquoted `#` starts a comment.

Values may be plain single-line text, single-quoted strings with doubled
apostrophes, double-quoted strings with JSON escapes, or literal and folded
blocks (`|`, `>`, with optional explicit indent and `-` or `+` chomping).
Ordinary line breaks in quoted strings fold to spaces. Use block scalars for
paragraphs. JSON numbers, lowercase true/false/null, `~` and omitted values
have JSON types. Other plain values, including dates and YAML 1.1 booleans,
stay text.

This is a subset parser. Directives, custom tags, and complex non-string keys
are unsupported. Alias expansion is bounded against billion-laughs bombs,
nesting is capped at 64, and each input document is capped at 1,000,000
JSON nodes. Slurping several documents uses their combined node counts
plus the enclosing array. Quoted keys and scalar literals use a one-node
limit. Duplicate input keys are rejected. In an object constructed by a
filter, a later assignment to the same key takes precedence.

## Verification and local timing

Run `python3 tests/test_syq_cli.py` after building. The script checks fixed
expectations and additionally compares stdout and status against Python
`yq` when that module and `jq` are installed. Cases include malformed YAML,
CRLF, file and pipe reads, nested collections, quoted punctuation and a
300,000-byte block scalar. Add `--bench` for timing after validation.

Local x86-64 Linux medians of five subprocess runs, including startup,
stdin delivery and stdout capture, using Python yq 4.4.5 and jq 1.8.2.

| Workload | syq | Python yq |
| --- | ---: | ---: |
| 5-byte mapping, query `.x` | 0.63 ms | 74.68 ms |
| 590,000-byte pipe, 10,000 mappings with quoted names and block strings, select active names | 123.75 ms | 392.75 ms |

A separate run of the pipe workload reported child peak RSS of 16,232 KiB
for syq and 46,428 KiB for Python yq via Linux `RUSAGE_CHILDREN`. This
metric reports the largest child peak, not concurrent process totals.
