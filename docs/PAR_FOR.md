# `par for` and `par simd for` over fixed arrays

Sweat 1.1.7 can lower `par for` and `par simd for` loops over fixed
`F32` arrays onto real OS threads on x86-64 Linux, with exact scalar
semantics in every other case:

```sweat
module kernels

fn transform(n: USize, limit: F32) io -> F32 {
  let src = [1.0f32; 16384]
  var dst = [0.0f32; 16384]
  par simd for i in 0usize..n {
    var x = src[i]
    while x < limit {
      x = x * 1.5f32 + 1.0f32
    }
    dst[i] = x
  }
  dst[0usize]
}
```

Annotated loops must first pass the sema independence proof
([loop independence](LOOP_INDEPENDENCE.md)); anything outside that subset — user
calls, division, in-place reads of the output, `F64`, offset indices —
fails with `E0661` and never runs at all. `--opt-notes` pass `par-for`
then records `applied` (parallel_for / parallel_simd_for) or
`declined` with the reason the (proved) scalar loop was kept.

## How dispatch works

- The range is split into up to four disjoint chunks (the caller runs
  chunk 0, three workers are spawned through the existing sized thread
  runtime). Every index is evaluated exactly once, by the one worker
  that owns its chunk; results are therefore identical to the scalar
  loop.
- Dispatch only happens for ranges of at least 8192 elements on a
  machine reporting at least two CPUs (`sched_getaffinity`); smaller
  ranges and single-CPU machines run on the caller without spawning workers.
- `par simd for` workers use packed masked kernels (AVX2 eight-lane
  when available, SSE2 four-lane otherwise) with a scalar tail per
  chunk; `par for` workers use the per-element scalar kernel. Floating
  point operation order is preserved exactly — no reassociation and no
  FMA contraction — and masked `while` lanes freeze via blending, so a
  converged lane cannot overshoot.
- If a thread cannot be spawned, the caller runs that chunk itself.
  There is no speculative execution and no partial-result state.
- Non-x86-64-Linux targets, `--no-opt`, dwarf/coverage builds, race /
  sanitize / trace modes and inlined contexts always use the scalar
  loop.

## What must be proven

The compiler re-proves independence at codegen; anything it cannot
prove keeps the scalar loop. The supported shapes are:

- `src`/`dst` are fixed `F32` arrays whose stack ranges are disjoint
  (sema additionally requires distinct input/output arrays and a plain
  local output, so in-place annotated loops are refused with `E0661`);
- the index is exactly the loop variable in the single load
  `src[i]` (when present) and the single store `dst[i]`;
- the bound is a literal within both array lengths, or an identifier
  guarded at runtime against the shorter length; the range starts at
  literal `0`;
- expressions are pure `F32` arithmetic (`+ - *`, unary `-`) over
  literals, at most four invariant `F32` locals/parameters, and derived
  `let`/`var` locals — no calls, indexing, fields or effects;
- an inner `while` can update up to four independent scalar locals under
  a comparison (`< <= > >= == !=`). Reading an updated value later in the
  same body falls back to scalar execution.

Everything else the sema proof admits but this narrower pattern does
not match (for example integer kernels or two inputs) uses the
ordinary loop; everything the proof
refuses (user calls in the body, `i + 1` stores, `F64` or list
buffers, stepped ranges, in-place loops) is an `E0661` compile error.

Measured on an AMD Ryzen 9 8945HX host (Linux x86_64, release+strip),
the masked `while` kernel in `tests/test_par_for.py --bench` took
0.270 s with parallel SIMD versus 5.417 s for the ordinary loop.
Each process ran 200 passes over 262,144 elements, including worker
startup and joins. Both printed the same sample bits. This workload
has many arithmetic steps per element; short loops can benefit less.

## Validation

```sh
python3 tests/test_par_for.py --compiler build/sweat-stage2
```

checks bit-exact results against the in-program scalar loops across
sizes 0, 1, 3, 17, 100, 8191…20005, branch forms, an
invariant limit, `--no-opt` agreement, packed compare/move-mask
instructions in the release binary, and rejection of annotated calls.
Add `--bench` to require the wall-clock win above.
On Linux x86-64 with `strace`, `taskset` and at least two available CPUs,
add `--exercise-dispatch` to count worker starts, verify single-CPU
fallback and check the results after one or all worker launches fail.

Run `python3 tests/test_par_simd_cross.py --strict` on Linux x86-64
with QEMU AArch64 and Node.js to compare scalar and packed results
across native, ARM64 and WebAssembly builds. For out-of-bounds loops
the Linux checks require exit 101 and the first failing source line and
function, including a shorter second input and a conditional store.
WebAssembly checks for `unreachable` after the expected output prefix.
