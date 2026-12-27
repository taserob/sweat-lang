# `par for` and `par simd for` over fixed arrays

Sweat can lower `par for` and `par simd for` loops over fixed
`F32` arrays onto real OS threads on x86-64 Linux, with exact scalar
semantics in every other case:

```sweat
module kernels

fn transform(n: USize, limit: F32) io -> F32 {
  let src = [1.0f32; 131072]
  var dst = [0.0f32; 131072]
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
`declined` with the reason the caller kept the work. If the bound or
array capacity is too small to split, `below_parallel_grain` leaves the
thread runtime out of this loop. `par simd for` can still use serial SIMD.

## How dispatch works

- The caller runs chunk 0. For an eligible range of `N` elements, the
  number of chunks is the smallest of 16, the number of CPUs in the
  caller's affinity mask, and `floor(N / grain)`, with a minimum of one.
  Ranges shorter than two grains skip the affinity query. A failed
  `sched_getaffinity` or a single available CPU keeps the whole range on
  the caller. The compiler never changes a thread's affinity.
- A grain is the minimum number of elements assigned to each participant.
  An inner `while` uses 8,192 elements for scalar workers or 32,768
  for SIMD workers. A straight-line map or branch uses 65,536 or 262,144
  respectively. These thresholds reflect the cost of starting OS threads.
  `--no-simd` selects scalar workers. Ordinary `for` loops never spawn.
- Each of the first `W-1` chunks has `floor(N / W)` elements rounded
  down to a multiple of eight. The last chunk owns the rest. Each
  index is evaluated exactly once, including when `W` is odd.
- `par simd for` workers use packed masked kernels (AVX2 eight-lane
  when available, SSE2 four-lane otherwise) with a scalar tail per
  chunk; `par for` workers use the per-element scalar kernel. Floating
  point operation order is preserved exactly — no reassociation and no
  FMA contraction — and masked `while` lanes freeze via blending, so a
  converged lane cannot overshoot.
- The caller gives the runtime an owned copy of the chunk descriptor.
  If a thread cannot start, the runtime frees that copy and the caller
  runs the same kernel with its original stack descriptor. All started
  workers join before the next statement.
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

## Scaling and the Zed review

The [Zed feature overview](https://github.com/ZedPL/zedc/wiki/Features),
[minimum work size](https://github.com/ZedPL/zedc/blob/2a09216335af1e35bccbc22cb9cc531c374ef37b/zed/selfhost/rt/heartbeat_clock.zed)
and [worker loop](https://github.com/ZedPL/zedc/blob/2a09216335af1e35bccbc22cb9cc531c374ef37b/zed/selfhost/rt/heartbeat_par.zed)
motivated testing a per-worker minimum, a cap and exact results across
CPU counts. Zed uses cooperative splitting and a default minimum of 4,096
elements. Sweat partitions once after proving independence, uses the same
machine code for the caller and each worker, and reuses the 128-byte CPU
mask for join handles. A loop that reads previous output elements still
needs a separate dependence proof. Changing its execution order can change
both results and the first failing operation.

On a single-node AMD Ryzen 9 8945HX running Linux x86-64, the same stripped
release executable produced the following medians. Each process ran 64
passes over 524,299 elements with an arithmetic `while` in each lane.
The test times process launch, thread creation, joins and an output
checksum. After a warmup at each width it shuffles widths for five rounds.

| Allowed CPUs | Seconds | Speedup over one CPU with SIMD |
|---:|---:|---:|
| 1 | 0.3892 | 1.00× |
| 2 | 0.2167 | 1.80× |
| 4 | 0.2241 | 1.74× |
| 8 | 0.1426 | 2.73× |
| 16 | 0.0786 | 4.95× |

Four-CPU times varied from 0.1152 to 0.2382 seconds. Short inner loops
can still spend more time starting workers than they save. These numbers
describe one compute-heavy kernel. [Zed's report](https://github.com/ZedPL/zed-benchmarks/blob/2d5c2caf9255660a2cc2cff19acfd8d4325e8bc5/SCALING_1TO16_REPORT.md)
uses its own workloads and machine. This test provides no evidence about
NUMA placement or the single-CPU Language Index replay.

## Validation

```sh
python3 tests/test_par_for.py --compiler build/sweat-stage2
```

checks bit-exact results against the in-program scalar loops across
sizes 0, 1, 3, 17, 100, 8191…20005, branch forms, an
invariant limit, `--no-opt` agreement, packed compare/move-mask
instructions in the release binary, and rejection of annotated calls.
Add `--bench` to compare parallel SIMD to an ordinary scalar loop,
or `--scaling` to repeat the affinity measurements above.
On Linux x86-64 with `strace`, `taskset` and at least two available CPUs,
add `--exercise-dispatch` to count worker starts, exercise sparse CPU masks
and grain boundaries, force affinity-query failure, and check every result
and untouched suffix after one, alternating or all worker launches fail.

Run `python3 tests/test_par_simd_cross.py --strict` on Linux x86-64
with QEMU AArch64 and Node.js to compare scalar and packed results
across native, ARM64 and WebAssembly builds. For out-of-bounds loops
the Linux checks require exit 101 and the first failing source line and
function, including a shorter second input and a conditional store.
WebAssembly checks for `unreachable` after the expected output prefix.
