# POSIX path compatibility

Use `std.path` to check relative names and compare entire components. The
functions operate on strings and never access the filesystem.

```sweat
use std.path (has_prefix, is_local, normalize, strip_prefix)

fn main() {
  assert is_local("audio/../theme.wav")
  assert !is_local("audio/../../theme.wav")
  assert !has_prefix("assets-old/file", "assets")
  assert strip_prefix("assets//./icons/drop.svg", "assets").unwrap_or("") == "icons/drop.svg"
  assert normalize("/assets/../images/./drop.svg") == "/images/drop.svg"
}
```

- `is_local` follows [Go's filepath.IsLocal](https://pkg.go.dev/path/filepath#IsLocal)
  on Unix and also rejects embedded NUL. Empty, absolute and escaping names
  fail. A single dot and balanced parent steps are local.
- `has_prefix` and `strip_prefix` compare POSIX components like Rust's
  [Path::starts_with](https://doc.rust-lang.org/std/path/struct.Path.html#method.starts_with)
  and [Path::strip_prefix](https://doc.rust-lang.org/std/path/struct.Path.html#method.strip_prefix).
  Repeated slashes and interior dots do not affect the comparison. Leading
  dots in `./file` and all parent components count. An exact match returns
  `Option.some("")`. A mismatch returns `Option.none`. Interior separators
  within the remaining suffix keep their original spelling.
- `normalize` follows [Go's filepath.Clean](https://pkg.go.dev/path/filepath#Clean)
  on Unix. A reverse scan counts surviving bytes while cancelling each
  parent step against an earlier ordinary component. Already clean inputs
  reuse the original string. A changed path needs at most two heap allocations
  regardless of component count, one for the exact-sized buffer and one for
  its string conversion.

These are lexical operations. For example, `assets/../secret` has prefix
`assets`. A symlink inside a directory can also lead elsewhere. Filesystem
access under a trusted root needs separate enforcement when opening files.
Backslashes and drive letters have no special meaning here.

## Reproduce the comparison

On Linux, put Go 1.20 or newer and Rust with `rustc` on PATH. The optional
baseline argument accepts an earlier Sweat compiler. No external packages
are downloaded.

```sh
python3 tests/test_path_compat.py --compiler build/sweat-stage2
python3 tests/test_path_compat.py --compiler build/sweat-stage2 --benchmark --baseline-compiler /path/to/previous/sweat
```

The [test harness](../tests/test_path_compat.py) checks 12,199 path and prefix
pairs against Go 1.27.1 and Rust 1.100.1 on Linux x86-64. The corpus includes
empty strings, partial component matches, repeated separators, Unicode,
relative parents and paths up to 60,000 bytes. A separate assertion covers
embedded NUL. Debug with leak checking, release and QEMU AArch64 release
passed. The AArch64 run is conditional on QEMU availability.

## Local normalization costs

These are medians of seven alternating paired runs after warmup, each
normalizing a runtime argument 100,000 times in release mode. The baseline
uses Sweat `a308702`. The reference languages check behavior only.

| Input | Baseline ns/op | Updated ns/op | Baseline allocations/op | Updated allocations/op |
|---|---:|---:|---:|---:|
| `/usr/local/share/assets/audio/theme.wav` | 615.0 | 141.4 | 10 | 0 |
| `/usr//local/./share/../assets/audio/theme.wav` | 785.3 | 443.2 | 13 | 2 |
