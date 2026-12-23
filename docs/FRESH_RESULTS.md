# Fresh results at their destination (SWT-050 / SWT-073)

Sweat 1.1.7 · Native x86-64 and AArch64 · No ABI change

## What changed

A fixed-size aggregate that is *freshly constructed* in a `return` can
now be built directly in the caller's result buffer (the SysV/AAPCS64
`sret` slot) instead of being built in a temporary frame slot and
copied out. The plan (`opt_fresh_sret_leaf` / `opt_fresh_sret_expr` in
`compiler/src/opt.swt`) admits only:

- array literals, array repeats, tuples and struct constructors whose
  every element/field is a drop-free scalar (`Int`, `Float`, `Bool`,
  `Char`, …) built from literals, direct owned bindings, checked
  scalar arithmetic on those, and reads of a direct *local* fixed
  array;
- effect-free returns reached through blocks and `if` branches
  (the return is distributed into the branches first, reusing the
  existing tail-call distribution);
- a direct call returned as-is, forwarded into the caller's buffer.
  Non-inlined callees already forwarded when their inline flag was 0;
  for results of at least 64 bytes the call now forwards instead of
  inlining into a temporary, so the copy disappears there too.

SWT-073 extends the first bullet to *nested* aggregates: an element or
field may itself be an array literal, tuple or struct constructor,
recursively (e.g. a layout `Rect { origin: Point { … }, size: Size {
… }, tag }`, a codec `Packet { header: Header { … }, … }`, an array of
structs, a tuple of tuples, or a struct with an array field). Both
native emitters (`gen_fresh_sret_at` in `compiler/src/codegen.swt` and
`a64_gen_fresh_sret_at` in `compiler/src/codegen_a64.swt`) recurse to
the scalar leaves and store each leaf at its absolute offset in the
result buffer, depth-first in source order. The recursion is
depth-bounded (16) and every level re-checks the same conditions as
the scalar plan: drop-free fixed-size types only, naturally aligned
element offsets, no calls/borrows/places in any leaf, and — for array
repeats, whose element stays scalar — a total size that is a multiple
of 8 bytes so the AArch64 pattern fill can never overlap the preceding
field with its tail store.

Each element is evaluated in source order and stored as soon as it is
computed (the sret pointer is reloaded after every element, since
evaluation may clobber caller-saved registers). Backends additionally
require a plain optimized, non-unwinding (`!cur_fn_can_unwind`),
contract-free, non-`fails` memory return on x86-64
(`x64_plain_optimized`, no coverage/trace/race/sanitize) and
AArch64 (`opt_enabled`, no coverage, not freestanding).

## What deliberately keeps the old lowering

The receiving slot could be observed too early, so the temporary
lowering is retained whenever the plan cannot prove otherwise:

- any element that calls a function, uses a closure, borrows, reads
  through `ref`/`inout`/box places, slices, or needs a drop (including
  owned strings and drop structs in elements), at any nesting depth;
- an aggregate-valued identifier or index read used as an element
  (only scalar leaves may read a direct owned binding or a direct
  local fixed array), enum elements, and array repeats whose element
  is an aggregate — these keep the one-evaluation temporary lowering;
- array repeats whose total size is not a multiple of 8 bytes (the
  AArch64 fill would need an overlapping tail store);
- `match` returns, enum constructors, `fails` results, `ensures`
  contracts, effect-handler bodies and unwinding functions;
- register returns of 16 bytes or less (no sret buffer exists);
- the WebAssembly backend (unchanged).

The negative controls in `tests/test_fresh_results.py` assert the
release asm still copies on both targets for each of: nested call
elements, `inout`/`ref` reads inside nested literals, reads through a
mutated `inout` struct, a local aggregate identifier element, a
drop-type (and a string) field, `fails` and `ensures` nested returns,
an enum field, an aggregate repeat, and an odd-sized (`[U8; 3]`)
nested repeat.

## Copied bytes removed

For a 64-byte `[Int; 8]` result the old lowering emitted, per return
branch, four 16-byte copy chunks (x86-64 `movdqu` stores to `[rdi]`;
AArch64 `ldp`/`stp` pairs through the copy registers) — 64 copied
bytes per return, in `tests/test_fresh_results.py`'s `make`,
`tailish` and `wrap` functions. After this change the release asm for
those functions contains **0** copied bytes on both targets, while
the `--no-opt` asm still shows the temporary copy, so the count
distinguishes the two lowerings. A 32-byte struct and a 24-byte tuple
lose their whole-result copy the same way.

### SWT-073 measured example (layout / codec)

Measured with the pre-change `build/sweat-stage2` against the rebuilt
compiler, counting the same 16-byte bulk-copy chunks (`movdqu … [rdi`
on x86-64, `stp x11, x16, [x10` on AArch64) in the `--release` asm of
`NESTED_CORE` in `tests/test_fresh_results.py` — a layout function
(`make_rect`: `Rect` of `Point` + `Size` + tag, 40 bytes), a codec
function (`make_packet`: `Header` inside `Packet`, 40 bytes), an
array of structs, a nested tuple, nested arrays, a three-level
struct, a struct field that is a scalar repeat, and a distributed
tail-`if`. Before the change each function body contained, on **both**
targets: `make_rect` 6 chunks (96 chunk-bytes — the intermediate
`Point`/`Size` temporaries copied into the `Rect` temporary, then the
whole `Rect` copied out), `make_packet` 2, `make_rect_shuffled` 2,
`make_rect_if` 2 (one shared copy after the branch), `make_row` 4,
`make_row_zero` 2, `make_points` 3 (48 bytes for the 48-byte result),
`make_pair` 2, `make_grid` 4 (64 bytes), `make_outer` 2, `make_mixed`
2, `rect_from_local` 2, `make_frect` 2 (nested `F64` leaves),
`make_misc` 1 (nested `Bool`/`U8`/`F32` leaves) and `make_short` 2
(short-circuit leaf). After the change every one of those functions
contains **0** counted chunk-bytes in release asm on both targets;
the `--no-opt` asm still shows the temporary copy. The whole-program
stripped binary for that test source shrank from 17448 to 17192 bytes
on x86-64 (−256) and from 25096 to 22504 bytes on AArch64 (−2592).

## Equivalence tests

`tests/test_fresh_results.py` runs every program under `--no-opt`
and `--release` on x86-64-linux and aarch64-linux (wasm32 where a
runner is available) and compares against one expected output:

- branches, tail-`if`, direct calls, repeats, struct/tuple literals
  and local-array element reads;
- exactly-once drops: a `Drop` local is dropped on both the early
  `return` edge and the fall-through edge, drop-typed array elements
  keep working, and call-element evaluation order is unchanged;
- aliasing: an `inout` buffer read element-by-element falls back and
  observes the caller's mutations in source order;
- a trapping fresh literal (out-of-bounds index) prints the same
  output before the trap and panics identically under both flags;
- `fails` and `ensures` returns keep their ordinary lowering and
  behaviour;
- SWT-073 nested returns: layout/codec literals, shuffled struct
  fields, deep nesting, arrays of structs, tuples in structs and
  structs in tuples, a scalar repeat field at a nonzero offset
  (`[base; 4]` and `[0; 4]`), nested `F64` and mixed-width
  (`Bool`/`U8`/`F32`/`U64`) leaves, and a distributed nested tail-`if`
  all produce identical output under `--no-opt` and `--release`;
- SWT-073 aliasing: mutations through `inout` buffers/structs read
  back element-by-element inside nested literals, and `ref` reads,
  observe the caller's values in source order (ordinary lowering);
- SWT-073 drops/order: a `Drop` local drops exactly once on early and
  fall-through nested returns, a nested `Drop` field drops exactly
  once, and call elements evaluate in source order (ordinary
  lowering);
- SWT-073 traps: an out-of-bounds index, a division by zero and a
  checked-arithmetic overflow inside nested elements trap identically
  under both flags; when index and division faults are both present
  the *first in source order* is the one reported, and a
  short-circuited `&&` leaf does not evaluate its trapping operand —
  evaluation order and checks are preserved, not hoisted or elided;
- SWT-073 `fails`/`ensures`: nested `fails` and postcondition returns
  keep their ordinary lowering and behaviour, with the release copy
  still present (negative control).

## Limits

SWT-050 was the conservative first step from `LANGUAGE_COMPARISON.md`:
fixed-size, drop-free, scalar-element aggregates only, and only where
the destination provably cannot be observed before the return
completes. SWT-073 widens the element shape to nested aggregate
*literals* under the same proof: no admitted leaf can call, borrow or
mutate, so no leaf can observe a partially built result, and a trap
aborts before the caller resumes. Widening further — to call elements
(including forwarding a nested call directly into a sub-slot),
aggregate identifier/index copies, aggregate repeats evaluated once,
`match` arms or drop-typed elements — needs the aliasing/drop
argument revisited per case; the current lowering remains the
fallback for all of them. Padding bytes between fields are not
written (same as SWT-050 for flat literals); they are never read back
through safe Sweat field accesses. Zero-size element types and `Char`
leaves are outside the scalar plan and keep the ordinary lowering, as
before. The Windows PE / Mach-O and WebAssembly emitters do not
consult this plan and are unchanged.
