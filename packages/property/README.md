# property — typed generated tests with replay and shrinking

Ordinary tests draw bounded integers, enum variants and sequence lengths;
every choice is recorded in a versioned replay record; a failing case is
deterministically shrunk while preserving the failing property's identity.
The package is safe Sweat only (`"unsafe": "forbid"`).

Add the package from an application directory:

```sh
sweat add property --path ../../packages/property
```

## Write a property

Implement the `Property` trait. Draw every choice from the `Source` in a
fixed order, return `""` to pass, or a stable slug naming the failure.
The slug is the failure identity: shrinking and replay only accept cases
that reproduce exactly that slug.

```swt
use property (Property, Source, Outcome, run, combine_id, int_id)
use std.io (println)
use std.rt (to_usize)

struct Pagination {
  planted: Bool
}

fn paginate(rows: Int, page_size: Int, planted: Bool) -> List[List[Int]] {
  var pages: List[List[Int]] = List.empty()
  var start = 0
  while start < rows {
    var page: List[Int] = List.empty()
    var i = start
    while i < start + page_size && i < rows {
      (inout page).push(i)
      i += 1
    }
    if planted && page_size >= 1 && page.len() == to_usize(page_size) {
      page.truncate(page.len() - 1usize) // planted: drop a row
    }
    (inout pages).push(page)
    start += page_size
  }
  pages
}

impl Property for Pagination {
  fn check(inout self, inout src: Source) -> String {
    let page_size = (inout src).int_in(1, 5)
    let rows = (inout src).int_in(0, 9)
    let pages = paginate(rows, page_size, self.planted)
    var next = 0
    for page in pages {
      for row in page {
        if row != next { return "pagination-missing-row" }
        next += 1
      }
    }
    if next != rows { return "pagination-missing-row" }
    ""
  }
}

fn main() io {
  let gen = combine_id("pagination", int_id("page-size", 1, 5), int_id("rows", 0, 9))
  var prop = Pagination(planted: true)
  match run(inout prop, "pagination-pages", gen, 42u64, 50usize, 1000usize) {
    .passed(cases: _) { println("ok") }
    .failed(info: info) {
      println("failure={info.name} record={info.record}")
      println("original={info.original} trials={info.trials}")
    }
    .replay_rejected(error: _) { println("replay rejected") }
    .bad_setup(error: _) { println("bad setup") }
  }
}
```

With `planted: false` the same property passes all 50 cases. With the
planted bug the first failure shrinks deterministically to page size 1
and **one row** (the smallest case whose full page loses its only row),
and the shrunk record replays the same `"pagination-missing-row"`
assertion through `replay`. Replaying the record against the fixed
property (`planted: false`) returns `passed(1)`: the case no longer
fails, which is exactly the regression check you want after a fix. This
example also runs as an ordinary test case in this package.

## Choices

| Call | Draws |
|---|---|
| `src.pick(width)` | Index in `[0, width)`, width in `[1, 16777216]` |
| `src.int_in(lo, hi)` | Integer in `[lo, hi)`; span at most `MAX_WIDTH`, endpoints within ±1,000,000,000 |
| `src.enum_index(variants)` | Variant index in `[0, variants)` |
| `src.bool_choice()` | `pick(2)` |
| `src.seq_len(max_len)` | Length in `[0, max_len]`; draw that many elements next |

Draws are unbiased (rejection sampling over splitmix64). An invalid bound
sticks a `ReplayError` on the source
instead of trapping; `run` reports it as `bad_setup`, replay as
`replay_rejected`.

## Generator ids bind the bounds

A record carries a generator id. Build ids from the actual bounds with
`int_id(name, lo, hi)`, `choice_id(name, width)`,
`seq_id(name, max_len, elem_id)`, and `combine_id(name, first, second)`
for draw order. Ids are slugs (`[A-Za-z0-9_-]`, at most 64 chars) with a
CRC suffix over the bound preimage. Replay against a different generator
id is `generator_mismatch` before any pick is consumed; a tape whose
recorded width disagrees with the bound the code now asks for is
`bound_mismatch`, even if the id was left unchanged by mistake.

## Replay records

Canonical token (version 1):

```text
swpr1:<crc32c-hex>:<test>:<gen>:<failure>:<seed>:<picks>
```

`picks` is `-` for none or comma-joined `indexxwidth` pairs. Decoding is
strict: exact field count, slug ids, lowercase CRC over the payload,
canonical decimal spelling (checked by re-encoding), per-pick bounds,
and size limits (`MAX_PICKS` 4096, `MAX_WIDTH` 16777216, token at most
131072 bytes). A `swprN` token with N ≠ 1 is `unsupported_version`. The
CRC is a checksum: it catches accidental corruption and editing mistakes,
but it is not authentication — anyone can recompute it. Replay still
checks shape, bounds, test/generator identity and consumption, but treat
records as evidence for debugging, not as trusted input.

`replay(prop, record, test_id, gen_id)` rejects, in order:
`test_mismatch`, `generator_mismatch`, then during evaluation
`exhausted` (tape too short), `bound_mismatch` (width changed), then
`trailing` (tape not fully consumed), then `failure_mismatch` (the
replayed failure slug differs from the recorded one). Only then does it
return `failed` with `trials: 0`. `replay_source(...)` exposes the same
strict binding for hand-written replay loops. `shrink(prop, record, …)`
replays strictly and then shrinks the recorded failure.

Outcome is one of `passed(cases)`, `failed(info)`, `replay_rejected(error)`,
`bad_setup(error)` (invalid ids, budgets, bounds, or a non-slug failure
name — programming errors, never silent clamping).

## Replayable test reports (`sweat test` and MCP)

When a property test runs under `sweat test`, its failure report can carry
everything needed to replay the shrunk case in a clean process. The test
announces the shrunk record on its own line before failing, and evaluates
through `run_or_replay_with` so the same test body serves both modes:

```swt
use property (Property, Source, int_id, run_or_replay_with, replay_token_from_env, announce_record, error_name)
use std.io (println)

struct Threshold {
  limit: Int
}

impl Property for Threshold {
  fn check(inout self, inout src: Source) -> String {
    let value = (inout src).int_in(0, 10)
    if value >= self.limit { return "high" }
    ""
  }
}

test "threshold" {
  var prop = Threshold(limit: 5)
  let outcome = run_or_replay_with(inout prop, replay_token_from_env(),
    "threshold", int_id("value", 0, 10), 4u64, 50usize, 1000usize)
  match outcome {
    .failed(info: info) {
      println(announce_record(info.record))
      panic("planted threshold failure")
    }
    .passed(cases: _) { panic("expected the planted failure") }
    .replay_rejected(error: e) {
      println("replay-rejected " + error_name(e))
      panic("replay rejected")
    }
    .bad_setup(error: e) {
      println("bad-setup " + error_name(e))
      panic("bad setup")
    }
  }
}
```

The runner lifts the last complete `sweat-property-record: swpr1:...` line
from the failing test's output and mints a bounded envelope token (JSON
`tests[].replay`, plus `  replay: ...` lines in human/TAP/JUnit reports):

```text
swtr1:<fnv1a64-hex>:<schedule-hex>:<test-name-hex>:<swpr1 record>
```

The envelope binds the test identity, the embedded record (generator id,
seed, picks, failure slug) and a fingerprint of the selected-test schedule
— the ordered test names after `--filter`/`--skip`/`--shuffle`. Tokens are
at most 132096 bytes and decode strictly (canonical re-encoding, checksum,
bounded fields); the checksum catches edits and stale reports but is not
authentication.

Replay the same way from the CLI or the MCP `sweat_test` tool:

```sh
sweat test . --replay swtr1:...            # repeat the original filter/shuffle flags
```

```json
{"path":".","replay":"swtr1:..."}
```

Replay validates the envelope against the current schedule and test list
**before any test executes**: a reordered task list, and a renamed or
missing selected test, are `schedule_mismatch` (the schedule fingerprint is
checked first), even when choice counts still match; `test_mismatch` is
reported only when a checksum-valid token names a test absent from an
otherwise matching schedule.
Only then does it run the one recorded test in a fresh process with the
record injected as `SWEAT_TEST_REPLAY`; the property package revalidates
generator identity (`generator_mismatch` for stale bounds), bounds, exact
consumption and the failure slug there. If the bug is fixed, the replayed
case passes — the regression check. `--replay` requires a single-package
run (no `--workspace`, `--list`, `--doc`, `--affected`, coverage, `--race`,
`--sanitize`, `--stress` or `--fuzz`); MCP replay requires
`SWEAT_MCP_EXEC=1` and is rejected with `list:true`, so discovery stays
execution-free. Workspace member runs never mint tokens, because their
reports do not bind a replayable schedule.

## Shrinking

Deterministic greedy shrinking over the recorded picks, in fixed scan
order, bounded by a trial budget (at most 100000):

1. Lower each pick toward zero (try 0, then half, then one-down; repeat
   per position until no lowering is accepted).
2. Try deleting each pick (restarting the scan after each acceptance).
3. Repeat to a fixpoint or until the budget runs out.

A candidate is accepted only if it fails with the **identical failure
slug** under a tolerant search evaluation (widths coerced, surplus picks
allowed, so tape realignment during search does not abort it) *and* under
a strict replay of its consumed prefix. The kept tape is that strict
prefix, so the emitted record always replays exactly (no trailing picks).
`Failure.trials` counts candidate evaluations; the result is a local
minimum within the budget, not a proof of global minimality.

## Limits and requirements on properties

- A property must be deterministic, draw only through its `Source`, and
  draw in the same order and bounds on every evaluation of a case. Hidden
  randomness, clocks, I/O or draw counts that depend on unrecorded state
  make replay reject (or, worse, silently test a different case) — keep
  `check` pure apart from the source.
- Test ids, generator ids and failure names are slugs of 1–64 chars from
  `[A-Za-z0-9_-]`.
- `int_in` endpoints within ±1,000,000,000 and span at most 16,777,216;
  at most 4096 picks per case; at most 100000 runs or shrink trials.
- The record proves that one recorded tape reproduces one failure slug
  under one test/generator identity. It does not prove the property, and
  a passing run covers only the seeds and bounds exercised.

## Structure-aware fuzzing (`FuzzInput` & `Arbitrary`)

`FuzzInput` wraps raw `Bytes` into a total, never-panicking byte-stream
cursor (padding deterministically with `0` once exhausted) with typed
primitives: `u8`, `u16`, `u32`, `u64`, `int_range` (inclusive `[lo, hi]`,
overflow-safe across full 64-bit bounds), `bool`, `f64_finite` (never NaN
or ±Inf), `bytes_bounded`, `ascii_string`, `choose_index`, and
`remaining_len`.

Implement `Arbitrary[T]` and compose typed combinators (`ArbOption`,
`ArbList`, `ArbMap`, `ArbPair`, `ArbEither`, `ArbTreeGen` / `ArbTree[T]`,
and `arb_option` / `arb_list` / `arb_map` / `arb_pair` / `arb_either` /
`arb_tree`) to fuzz structs, enums, collections, and depth-bounded nested
trees directly from `fn fuzz_*(input: Bytes) -> Bool` or through
`FuzzProperty` + `run_fuzz_property` / `replay_fuzz_property` /
`shrink_fuzz_property` (bridged to `Source` shrinking and `swpr1:` replay).

## Run the tests

```sh
build/sweat-stage2 test packages/property --check-leaks
python3 tests/test_property.py --compiler build/sweat-stage2
```
