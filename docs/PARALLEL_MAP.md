# Disjoint chunk outputs with `parallel_map`

`std.thread.parallel_map(workers, count, body)` evaluates a pure body once
per index in `[0, count)` and returns the results in index order:

```sweat
module hashes

use std.rt (wrapping_add, wrapping_mul, to_u64)
use std.thread (parallel_map)

fn main() io {
  let n = 1000usize
  let values = parallel_map(4usize, n, fn(i: USize) -> U64 {
    var v = wrapping_add(to_u64(i), 1469598103934665603u64)
    for _ in 0..48 {
      v = wrapping_mul(v, 1099511628211u64)
      v = v ^ (v >> 13u64)
    }
    v
  })
  assert values.len() == n
}
```

## Serial by default; parallel only by proof

The public `parallel_map` always runs serially on the caller, in index
order, in every build mode — `--no-opt`, `--race`, `--sanitize`, debug
and release alike. Semantics therefore never depend on whether an
optimizer pass ran: results, effects (the body type is pure), and the
first failing trap are exactly the scalar ones, on every target.

In optimized builds the compiler may retarget a *direct* call to the
real `std.thread.parallel_map` to a private, package-private worker
variant (`parallel_map_workers`) when it proves the closure body cannot
trap. The variant splits the range into disjoint chunks, each worker
builds only its own chunk list through the existing ordered
`parallel_collect`, and the caller concatenates the chunks in order, so
results are identical to the serial call. Arguments are never rewritten;
only the callee symbol of a verified direct call changes. There is no
speculative execution: every index is evaluated exactly once, by the
serial entry point or by the one worker that owns its chunk.

Identity is established against the `std.thread` module itself — the
callee must be a monomorphization of that module's `parallel_map`
generic, found through the module symbol table. A user-defined
`parallel_map`, an indirect call (a function reference, a forwarded
parameter, a closure variable), a method or dynamic call, and any call
whose shape is not exactly that direct form are never retargeted. The
private variant is package-private: user code naming
`parallel_map_workers` fails with `E0401`.

## What counts as trap-free

Recognition (`--opt-notes` pass `parallel-map`) is a closed whitelist,
walked with bounded total nodes (512) and nesting depth (24):

- literals and reads of scalar locals, parameters and constants;
- explicit total operators on scalars: comparisons, bitwise and logical
  ops; shifts by a literal below 64 on 64-bit values;
- `wrapping_*` / `saturating_*` integer intrinsics and wrapping integer
  conversions — no other calls of any kind: no helper functions, no
  methods, no closures, no dynamic dispatch, nothing that can observe
  allocation counters or other shared state;
- bounded `for` loops over ranges with literal or plain-identifier
  bounds and no step; iterator loops decline;
- scalar `let`/`var`/assignment with trap-free right-hand sides;
- closure captures only when there are at most eight and every capture
  is a scalar local, parameter or constant — no lists, structs,
  resources, globals or other potentially shared mutable values.

Everything else declines and keeps the serial public call: checked
arithmetic, division and remainder, indexing and slicing, float
arithmetic, `while`, `match`, stepped ranges, asserts and contracts
(their checks can trap), string formatting, overloaded operators, and
every unrecognized node. A declined call is not an error; it is simply
serial. `--opt-notes` shows `applied` (retargeted) or `declined` (serial
call kept) per candidate.

Recognized bodies are also terminating: the only loops are bounded
`for` loops and there are no user calls at all.

## Contract and limits

`body` is typed `fn(USize) -> T`: it must be pure.

- **Effects are rejected.** An `io` (or otherwise effectful) body does not
  match `fn(USize) -> T` and fails with `E0601`. Shared mutable captures
  fail with `E0660`. If an effect must run per element, keep the loop
  serial or use `parallel_for` / `TaskPool` directly and accept unordered
  effects there.
- **Unrecognized bodies run serially, exactly.** Indexing a source list,
  dividing, calling a helper, or using checked arithmetic keeps scalar
  semantics including trap order and first-failure location, in optimized
  and unoptimized builds alike. A trap fails the whole call; no partial
  result is returned.
- **No in-place output.** `parallel_map` allocates a fresh result list.
  Writing elementwise into an existing list stays a serial loop, or an
  explicit `parallel_chunks` body using atomics; the checker forbids
  capturing the list for direct writes.
- **No direct SIMD lowering.** Chunk bodies are ordinary scalar code.
  Vectorization remains the job of the existing classifier loop optimizer
  (`docs/LOOP_SIMD.md`); `parallel_map` does not vectorize across
  elements.
- **Overhead is real.** Threads are started per call and chunk lists are
  copied once into the result. Short ranges and memory-bound bodies can
  be slower than a serial loop.

## Measured example

`tests/concurrency/parmap.swt` applies the recognized wrapping kernel
above (48 steps per element, inlined in each closure) to 2,000,000
elements and prints elapsed nanoseconds and checksum for scalar,
one-worker and four-worker runs over identical work. All six
`parallel_map` call sites in the program are recognized (`applied` in
`--opt-notes`, pass `parallel-map`); the `--no-opt` build runs the same
program through the public serial entry point and produces the same
checksum.

On an AMD Ryzen 9 8945HX host (Linux x86_64, release build):

```
Milliseconds over 7 runs (median): scalar 81.806  par1 81.477  par4 38.180
four workers are repeatable faster: 2.14x over scalar
```

All modes produce the same checksum. The same binary built for
AArch64 and run under QEMU user-mode emulation also matches the scalar
checksum exactly; timings there reflect emulation, not native speed.

## Validation

`python3 tests/test_parallel_map.py --compiler build/sweat-stage2`
checks:

- elementwise equality with scalar execution on tail sizes 0, 1, 2, 3,
  4, 5, 17, 63, 64, 65, 255, 1024 and 4097 plus a 100,000-element
  comparison, at worker counts 0, 1, 2, 4 and 7, and the same checksum
  from a `--no-opt` build;
- recognition notes: the inline kernel `applied`; function references,
  helper calls (including a helper with a `requires` contract), checked
  addition, indexing and `while` bodies `declined`;
- a user-defined `parallel_map` is left completely untouched (no note,
  exact results, exact first trap), and an indirectly forwarded body
  declines and stays serial;
- rejection of effectful (`E0601`), captured-write (`E0660`) and
  private-variant (`E0401`) programs;
- exact traps at four workers for panicking, dividing and overflowing
  bodies: the first failing index in order is reported and no later
  trap appears, in optimized and `--no-opt` builds and on AArch64 under
  QEMU;
- `--race`/`--sanitize` cleanliness (these build modes always take the
  public serial entry point).

Add `--bench` to require the four-worker win above (par4 median below
75% of scalar on the host running the test).

The concurrency suite exercises the same workload on every run:
`python3 tests/test_concurrency.py --compiler build/sweat-stage2`.
