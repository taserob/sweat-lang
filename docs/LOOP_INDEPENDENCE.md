# Independence proof for annotated `simd for` / `par for` loops

Sweat 1.1.7 adds a conservative *typed* proof for annotated range
loops. The parser marks `NK_EX_FOR` nodes with flag bits (`4u32` =
`simd`, `8u32` = `par`, `12u32` = both); semantic analysis
type-checks the loop exactly as a plain `for`, then runs the proof in
`compiler/src/loop_indep.swt` over the typed tree. A loop that is not
proved independent fails with `E0661` (`sweat explain E0661`) and is
never silently downgraded.

Proved loops keep ordinary scalar semantics in every mode. The shared
lowering (`compiler/src/masked_simd.swt` for serial `simd for`,
`compiler/src/par_loop.swt` for `par for` / `par simd for`) consumes
the proof and re-checks its own narrower F32 pattern before emitting
packed masked batches or thread dispatch; proved shapes it does not
accelerate still run the exact scalar loop. Variable bounds are
runtime-guarded against the array lengths by the lowering.

```sweat
module kernels

use std.rt (wrapping_add)

fn scale() -> [I64; 4] {
  let inp: [I64; 4] = [1i64, 2i64, 3i64, 4i64]
  var out: [I64; 4] = [0i64; 4]
  simd for i in 0usize..4usize {
    out[i] = wrapping_add(inp[i], 1i64)
  }
  out
}
```

## Proved subset

Everything outside this list is rejected, even where a cleverer proof
could accept it:

- **Range.** A plain unsigned half-open range starting at zero:
  `0usize..N`. No `..=`, no `by` step, no counted form, no indexed
  tuple pattern (`for i, x in xs`), no iterator or list iterable.
  `N` is an integer literal or a plain identifier typed `USize`
  (a local, parameter, or constant). The loop variable is a simple
  binding typed `USize`.
- **Output.** Writes have the primitive form `out[i] = <expr>` where
  `out` is one unique non-escaping *local* fixed array of scalars and
  `i` is exactly the loop variable. At most one such write may execute
  per iteration: `if`/`else` arms may each store to the same `out[i]`,
  but a second reachable write on the same path is rejected. The
  write may not sit inside an inner `while`.
- **Inputs.** Reads have the form `inp[i]` at exactly the same index,
  where each `inp` is a distinct fixed array of scalars declared
  outside the loop (local, `ref`/owned parameter, or constant) —
  never the output, never `inout`, never captured. Reading the output
  array is an aliasing dependence and is rejected.
- **Locals.** `let`/`var` scalar locals declared in the body, plain
  `=` updates of those `var` locals, `if`/`else`, and inner `while`
  loops that only update those locals.
- **Expressions.** Pure scalar total operations: comparisons, bitwise
  and logical operators, `!`, shifts by a literal amount in range for
  the operand, and the total intrinsics (integer conversions such as
  `to_u64`/`to_usize`, `wrapping_*`, `saturating_*`). Checked integer
  `+`/`-`/`*`, integer unary `-`, `/`, and `%` are excluded because they
  can trap, and reordering iterations could change which iteration
  traps first; integer arithmetic that can trap must use the
  wrapping/saturating intrinsics.
- **`F32` values.** `F32` inputs, outputs, locals, and constants are
  scalars: `+`/`-`/`*` (and compound `+=`/`-=`/`*=`) on two `F32`
  operands, `F32` comparisons, unary `-` on `F32`, `if` arms over
  `F32`, and per-lane varying inner-`while` trajectories over `F32`
  locals are proved (all three modifiers). Float `+`/`-`/`*` are total
  IEEE operations — overflow yields infinity, never a trap — so they
  are lane-independent exactly like the serial code. `F64`, `/`/`%`,
  mixed integer/`F32` arithmetic or stores, and every conversion to
  or from a float are refused, as are overloaded operators (the
  resolved-operator check is unchanged).
- **Nothing else.** No nonlocal writes, user or method calls, closures,
  effects, address-taking, field/tuple access, `match`, nested
  `for`/`loop`, or control exits (`break`, `continue`, `return`,
  `fail`, `assert`).

Identity is the resolved symbol recorded during type checking, never
the source spelling: shadowing `i`, `out`, or an input name inside the
body creates a different symbol and cannot spoof the proof, and a
shadowed index or output fails the exact-symbol checks above.

## `par` requires `io`

`par for` and `par simd for` additionally require the enclosing
function to declare the `io` effect, because thread dispatch is `io`.
A `par` loop in a pure function fails with `E0661` naming the missing
effect. `simd for` alone needs no effect.

## Limitations

- A **variable upper bound** (`0usize..n`) is accepted as a plain
  `USize` identifier, but its size is *not* proved against the array
  lengths; a literal bound *is* proved (`0usize..9usize` over a
  length-4 array is rejected). Callers using a variable bound must
  keep it within every input and the output.
- **`F64`, strings, lists, structs, and resources** are outside the
  subset, as are reductions, multiple output arrays, and
  any body needing a helper function. Keep those loops plain `for`
  (serial, current semantics) or extend the proof deliberately.
- The proof is a **closed whitelist over the typed tree** with a node
  budget; anything unrecognized declines with `E0661` rather than
  being half-proved. Recovery still type-checks the body once, so
  ordinary diagnostics (type, borrow, resolution) keep their usual
  codes and positions alongside `E0661`.

## Validation

```
python3 tests/test_loop_indep.py --compiler build/sweat-stage2
```

checks proved kernels (SIMD elementwise, `par simd` with an inner
`while` and `if`/`else` stores, `par` with a variable bound,
conversions, a `ref` parameter input, and the `F32` samples
`while x < 10.0f32 { x = x + 1.0f32 }` and
`dst[i] = if x < 2.0f32 { x + 3.0f32 } else { x * 2.0f32 }` under all
three modifiers, including `F32` compound updates, negation, and a
masked store) by building and running them, checks that an
unannotated `for` keeps plain checked semantics, and rejects 39
bodies outside the subset (nonlocal accumulation, two outputs,
reading the output, offset index, division, checked addition,
user/effect calls, `break`/`assert`/`return`, missing `io`,
signed/nonzero/inclusive/stepped/indexed/counted ranges, list input,
oversized literal bound, variable shift, closure escape, index and
output shadowing, nested `for`, output inside `while`, double write
on one path, compound output assignment, `F64`, negation, `F32`
division, mixed integer/`F32` arithmetic, stores and indexing,
float conversions, `F32` closure escape, integer compound update on
a local). See `docs/PAR_FOR.md` for the parallel dispatch contract.
