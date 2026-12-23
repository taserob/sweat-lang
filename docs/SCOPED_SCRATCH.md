# Scoped scratch storage (SWT-051)

Use `std.arena` to copy short-lived parser tokens into a bounded buffer.
Copy out the few values you want to keep before rolling the buffer back.

## API

```sweat
use std.arena (scratch_scope)

fn main() {
  with scratch_scope(8192usize) as s {
    let mark = s.mark()
    let view = s.copy_str("token") else { return }
    let owned = s.text(view) else ""
    assert s.rollback(mark)
    assert !s.valid(view)
    assert owned == "token"
    assert s.used() == 0usize && s.high_water() == 5usize
  }
}
```

`Arena` also gains `checkpoint() -> USize` and `rollback_to(mark) -> Bool`
for callers already holding an arena.

`Scratch` methods: `new`, `from_arena`, `mark`, `rollback`, `reset`,
`alloc`, `copy_str`, `copy_bytes`, `write_str`, `valid`, `view_len`,
`byte_at`, `set_byte`, `eq_str`, `bytes`, `text`, `used`, `capacity`,
`high_water`. The only ways bytes leave the scratch are `text`/`bytes`,
which materialize ordinary owned `String`/`Bytes` copies.

## Borrowing model

`Scratch` is a resource (it owns an `Arena`, which has `Drop`). The
intended use is a local handle borrowed `inout` down the parser call
chain for the duration of one parse; views are valid only while that
handle is alive and their generation is current.

A callback form (`with_scratch(cap, body)`) was designed first and
dropped: Sweat fn *types* carry no borrow kinds (`fn(inout Scratch)`
does not parse), and closures used as values may not declare `ref`/
`inout` parameters (`E0601`). The `with scratch_scope(...) as s` guard
is the callback-shaped entry point instead: `Scratch` drops at block
exit on every path.

Escape of the borrowed handle is rejected by the existing checker
(probed against the real API, and encoded in `tests/test_scoped_scratch.py`):

| Escape attempt | Result |
|---|---|
| `fn esc(inout s: Scratch) -> Scratch { s }` | `E1042` cannot be returned |
| storing `inout s` in a struct field | `E1042` bound type in struct |
| capturing `inout s` in a `dyn fn` closure | `E1044` resource capture |
| capturing `inout s` in `Thread.start` closure | `E1044` resource capture |
| `spawn worker(s)` with `inout s` | `E0601` type mismatch |
| handler `resume(s)` out of the scope | `E0601` resume type mismatch |
| reading `s.arena` / forging `ScratchView(...)` | `E0401` private field |

Views and marks retain a one-byte identity allocation, separate from
the buffer. This keeps an old token distinguishable from a new owner's
token even if the allocator reuses the buffer address. Each accessor
checks the owner, generation and range. A successful `rollback` or
`reset` invalidates **all** views and marks, including earlier ones.
Reusing a byte range cannot revive a token. Invalid tokens return
`Option.none` or `false`; the generation increment uses checked arithmetic.

Cleanup: dropping the handle frees the buffer. `heap_live_count()`
returns to baseline after normal scope exit, after an early `return`
inside a `with` block, and after `fail` — all verified in the test.

## Benchmark (large-workspace parser simulation)

3000 files × 96 tokens, token text regenerated per file. The scratch
version copies each token in, checksums one byte, materializes the
first token per file as the survivor, and rolls back; the naive
version retains every token string in a `List[String]`. Both compute
the same checksum (`28279995`). One x86-64 `--release --strip` run:

| Metric | Scratch | Naive |
|---|---|---|
| Peak scratch `high_water` | 3,744 B | — |
| Retained bytes at end | 115,839 B | 11,120,890 B |
| Child peak RSS | 12,184 KB | 30,996 KB |
| Wall | 0.035 s | 0.049 s |

Compiler workspace (`check compiler` on HEAD sources, `--no-cache`,
single runs): stock binary 1.69 s / 320,064 KB vs patched binary
1.51 s / 320,128 KB; full `--release` builds of the compiler took
3.9–5.0 s either way. Differences are within run noise: the added
stdlib is only loaded by programs that import `std.arena`, and the
patched compiler still satisfies the fixpoint (stage2 == stage3,
byte-identical). Treat these as single-run measurements, not bounds.

## Tests and integration

`python3 tests/test_scoped_scratch.py --compiler build/sweat-stage2`
runs the positive matrix (x86-64/AArch64/Wasm via `tests/sweat_cases.py`,
all built `--forbid-unsafe`), the rejection table above, cleanup
counts, and the benchmark with fresh-process RSS wrappers.

The same regression runs in `make test-regressions`.
