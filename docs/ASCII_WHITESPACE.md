# Splitting ASCII whitespace

Use `std.strings.split_ascii_whitespace` to parse fields separated by one or
more spaces, horizontal tabs, line feeds, form feeds or carriage returns.
The delimiters match [Rust's split_ascii_whitespace](https://doc.rust-lang.org/std/primitive.str.html#method.split_ascii_whitespace).
Vertical tab, NUL, nonbreaking spaces and other Unicode whitespace stay in
the field. Leading and trailing delimiters produce no empty fields.

```sweat
use std.strings (split_ascii_whitespace)

fn main() {
  let row = "  id\t 42  blue\r\n"
  var fields = split_ascii_whitespace(row)
  assert fields.next().unwrap_or("") == "id"
  let (lo, hi) = fields.next_range() else panic("missing value")
  assert row.parse_int_range(lo, hi).unwrap_or(-1) == 42
  assert fields.count() == 1usize
  assert fields.next().is_none()
}
```

The cursor retains the input string. Copying the cursor creates an independent
position. Its three operations share the same position.

- `next_range()` returns a half-open pair of byte offsets without allocating.
- `next()` returns an owned string. A `for` loop uses this copying operation.
- `count()` consumes the remaining fields without allocating. It counts
  transitions from separators to field bytes eight bytes at a time.

The scanner bounds each word load by the input length and processes the final
partial word byte by byte. The tests exercise all 128 ASCII values at all
eight byte positions, multi-byte UTF-8, NUL, long separator runs, temporary
strings, copied cursors, partial consumption and repeated exhaustion.

## Verification

Run the [test harness](../tests/test_ascii_whitespace.py) from the repository
root. It uses QEMU for Linux AArch64 and Node for WASI. With `--rust` it also
checks every field boundary against Rust. With `--benchmark` it adds paired
timings. The default checks use a Python byte-pattern reference.

```sh
python3 tests/test_ascii_whitespace.py --compiler build/sweat-stage2 --rust
python3 tests/test_ascii_whitespace.py --compiler build/sweat-stage2 --benchmark
```

All 1,640 inputs matched in Linux x86-64 debug with leak checking, release,
release with SIMD disabled, emulated Linux AArch64 release and WASI release.

## Local results

Median milliseconds per roughly 8 MiB input on one logical CPU of a Ryzen 9
8945HX, using Sweat release and Rust 1.100.1 with `rustc -O`. Each pair ran
nine times in alternating order after one warmup pair. Timing excludes file
input and output. Both programs checked the same field counts. Range scans
also summed the byte lengths of the fields. Both languages recorded zero
allocations in the measured operations. The test repeats the Rust work with
a separate instrumented allocator build to keep the timing build unchanged.

| Input | Sweat count | Rust count | Sweat ranges | Rust slices |
|---|---:|---:|---:|---:|
| Four words and CRLF | 2.311 | 3.095 | 12.906 | 3.633 |
| One-byte fields | 1.953 | 5.193 | 43.146 | 6.154 |
| 130-byte fields | 1.228 | 2.127 | 1.431 | 2.117 |
| Whitespace only | 3.109 | 7.055 | 5.287 | 5.337 |
| Mixed field lengths | 1.740 | 2.710 | 5.199 | 2.892 |
| NUL and vertical tab | 3.101 | 4.499 | 20.762 | 5.567 |
| Variable UTF-8 fields | 2.114 | 3.386 | 9.838 | 3.490 |

Use `count()` when only the number of fields matters. It was faster on
these seven inputs. Rust led individual field iteration on short fields,
especially when a field contained just one byte. The range comparison
excludes the extra cost of creating owned strings with `next()`.
