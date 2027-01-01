# Sweat Language Index adapter tests

This directory holds the proposed standalone Sweat adapter for the
[Language Index](https://github.com/ParkerrDev/language-index) shared-tree
study, plus its generic proof/validation tests and independent verification
harness.

This proposal uses the `dispatch` declarations, stream scans, folds, and
checked reductions in
[Sweat 1.3.1](https://github.com/taserob/sweat-lang/releases/tag/v1.3.1).
The [Edition 17 entry](https://github.com/ParkerrDev/language-index/pull/17)
uses Sweat 1.2.8. Keep that entry intact until the edition is frozen.
Only the Language Index's next full measurement can give the proposal an
official rank or score.

## Attribution and licence

- The 96 shared tree programs and the catalogue harness are from Language
  Index (`ParkerrDev/language-index`). No upstream file is vendored or
  modified here; the harness loads the adapter under the upstream package
  context with bytecode writes disabled.
- Sweat is licensed under the MIT License; see the Sweat repository `LICENSE`.
- The adapter follows the community-port submission rules assigned by
  `evaluation/matched/edition9.md` and `CONTRIBUTING.md` and records its
  choices in its opening docstring. It uses the shared tree names and
  formatter-accepted one-line arms. `VERSION` is the release number,
  `REVISION` is the public commit reached by the signed tag, and `DIGEST`
  is the SHA-256 of the extracted Linux x86-64 `bin/sweat` executable.

## Files

- `sweat.py` — standalone catalogue adapter proposal (`kernels()`, `files()`,
  `build(folder, tools)`); the published upstream baseline it would replace
  is the Sweat 1.2.8 community port. It uses only
  upstream relative imports (`..cases`, `..emit`, `.step`). Its opening
  docstring explains its rewrites and the accounting of complete arm lines.
- `test_sweat.py` — the generic
  proof/validation tests cover inclusive-loop bounds and overflow proofs,
  the `x - x/k` correlation, offsets, liveness, checked traps, the
  `Int.min` literal (valid as a value, trapping as a table index), signed
  table indices, scalar and table compounds, separators and
  single-statement bodies, hoisting across removed loop declarations and
  hoisting through rewritten ranges, full byte scans, byte/indexed and
  strided loops, `min=`/`max=`, `#s`, named results, `for pat = iter`,
  reductions (`sum`, `product`, `count`, `min`, `max`, `find`, `streak`,
  `chain`, `any`, `all`) including SPEC 12.4 guard shielding, extremum seeds, prefix-search `all`
  tests and their rejections, `.abs()` trap proofs, byte-element fallbacks when an
  element outlives its loop or is stored to, reduction
  substitution-versus-materialization trap order, nonzero count seeds, and
  nested loop bindings/mutations. Validation tests reject invalid and
  reserved names, unbound reads, task mismatches and `Bool`/`Int`
  mismatches. Shared-tree tests pin metadata, release-pin handling, the
  exact source and structure, and the rule counts; replay tests cover the
  harness snapshot, the read-only tokenizer cache, the synthetic schedule
  and raw observations, and scoring with diagnostic controls. Compiled
  probes run only when a compiler is supplied (`--compiler` or
  `SWEAT_COMPILER`): the generic probe then replays the checks below,
  and the `min=`/`max=`/`var`-list, strided-loop and outside-guard
  `max`/prefix-search tests additionally compile their small probes.
- `verify.py` — independent verification harness. It checks the interface
  and release pins, attribution, exact canonical source bytes
  (by length/SHA-256 and byte-for-byte against an optional
  reference), the 96-kernel/driver structure (22 numeric, 74 text),
  `fmt --check --no-cache`, warning-free `check --forbid-unsafe --no-cache --human`,
  `adapter.build()`, and generic probe launches: it compiles synthetic cases
  as original and rewritten short functions and as dispatch arms and
  checks all three against independent expected values and trap reasons
  in both `--release` and `--no-opt` builds.
  It then locally replays the pinned Edition 17 base and
  base+extra batches (288 launches, 33,940 answers), a zero-allocation
  replay of the same 288 launches with a positive control, and a
  differential edge suite against a locally built unmodified upstream
  (published Sweat 1.2.8) baseline: 5,675 kernel inputs and 15 driver
  cases (11,380 launches across both binaries; 304 candidate traps), plus
  3 multi-input buffered-panic checks recorded in the edge fingerprint.
  The verifier pins the upstream translator, oracle and extra-case files,
  the 48 C source trees, the emitted source and baseline source, and both
  complete sequences of inputs and expected answers. Passing it locally
  is evidence for this proposal only; it is not an official Edition 17
  entry, timing run or score.
- `compare.py` — local replay of the two timed sessions against Metal,
  Omega, BuildLang, H0, published Sweat, the C anchor and
  optional additional entries. `--preflight-only` stops after the pinned
  batch checks below and writes `preflight.json` instead of timing.
  `test_compare_extra.py` checks extra entries,
  trial ordering and scoring against the pinned checkout.
  Run the independent validity checks above before comparing performance.

## Verify the compiler

Use Linux x86-64 with OpenSSH 8.2 or later. Compare the release identity
with a trusted copy of the [signing policy](https://github.com/taserob/sweat-lang/blob/v1.3.1/docs/RELEASE.md#release-signer-for-120).
In an empty directory, verify the signer file and the archive signature
before extracting the compiler:

```sh
(
  set -eu
  url=https://github.com/taserob/sweat-lang/releases/download/v1.3.1
  sdk=sweat-1.3.1-linux-x86_64
  signer=sweat-allowed-signers.txt
  for file in "$signer" "$sdk.tar.gz" "$sdk.tar.gz.sig"; do
    curl -fsSL --proto '=https' --proto-redir '=https' "$url/$file" -o "$file"
  done
  echo "591d9cddaed03508b18eecc5b578ba052969f508bf88289181cc13ca49aa8ca0  $signer" | sha256sum -c -
  ssh-keygen -Y verify -f "$signer" -I taserob -n sweat-release \
    -s "$sdk.tar.gz.sig" < "$sdk.tar.gz"
  tar -xzf "$sdk.tar.gz"
  echo "588b81d1c4b6d40b0b847e7b8297ebd7c4665c3c29a890ffb40f73f0a9e5df69  $sdk/bin/sweat" | sha256sum -c -
  "$sdk/bin/sweat" --version
)
```

The signed `v1.3.1` tag points to
[`6c2b2ff6d97fc54d09b0c57659579966dcb3ebcd`](https://github.com/taserob/sweat-lang/commit/6c2b2ff6d97fc54d09b0c57659579966dcb3ebcd).
Set `SWEAT_COMPILER` to the absolute path of the verified executable
before changing directories:

```sh
export SWEAT_COMPILER="$PWD/sweat-1.3.1-linux-x86_64/bin/sweat"
```

For a fresh copy of the harness, use the checkout that contains the
published Edition 17 data and scorer:

```sh
git clone --no-checkout https://github.com/ParkerrDev/language-index.git language-index
export LANGUAGE_INDEX="$PWD/language-index"
git -C "$LANGUAGE_INDEX" checkout --detach db622b8d79cb8557375ca3aa87dbea9e282f6bd0
```

## Run

From the Sweat repository root, with both environment variables set:

```sh
python3 -B tests/language_index/verify.py \
  --index "$LANGUAGE_INDEX" \
  --compiler "$SWEAT_COMPILER"

python3 -B tests/language_index/test_sweat.py \
  --index "$LANGUAGE_INDEX" \
  --compiler "$SWEAT_COMPILER"

python3 -B tests/language_index/test_compare_extra.py \
  --index "$LANGUAGE_INDEX"
```

For `verify.py`, `--archive` is optional; it accepts a canonical `.swt` file,
a directory containing `tree-ranges.swt` or `adapters/tree-ranges.swt`, or a tar/tar.gz archive containing
`adapters/tree-ranges.swt`. Without it,
the harness still checks the canonical source by length and SHA-256 and
verifies all structural counts. The optional `--baseline` adds a second
edge comparison with the hash-pinned Edition 16 executable. `--work-dir PATH` can pin a
private work directory used for HOME, `TMPDIR`, `XDG_CACHE_HOME`,
`SWEAT_CACHE_DIR`, builds and temporary files; it must be outside the
Language Index checkout and empty if it already exists. Otherwise a fresh
temporary directory is created. For `test_sweat.py`, `LANGUAGE_INDEX` and
`SWEAT_COMPILER` can be set instead of its flags; without a compiler the
compiled-probe tests skip.

The compiler must support the emitted syntax and APIs: short functions
with inferred unannotated parameters (there is no `ArgView as Arg` alias),
zero-initialized `var name` and `var table[257]` declarations including
merged `var` lists, named results (`->name=` and `->name=init:`),
single-statement bodies including nested loop controls and tail-of-scope
`:` bodies, checked postfix updates, `v min=`/`v max=`, ternary
conditionals, checked `E.abs()` and `E.square()`, containment (`E in LO..=HI`, `LO..HI`
or a list of distinct literals), the `#s` prefix
length (exactly `s.size` on an `ArgView`), `for pat = iter` counted
ranges (`..`/`..=`, `by 2` strides), mutable `while` counters, `steps` and
`bisect` expressions, `bits`, `digits` and `quotients` clauses, `pack`,
byte and indexed iteration
(`for x=s` / `for i,x=s`), reductions (`sum`, `product`, `count`,
`min`, `max`, `find`, `streak`, `chain`, `any`, `all` with chained clauses), `s[i]` indexing, `StackBufWriter`,
and `dispatch` declarations with range groups, `each` bindings, checked
views and named spans. Builds use
`--release --strip --forbid-unsafe --no-cache`; Sweat's `--strip` omits
DWARF and retains the ELF symbol table. The verifier's ELF check
requires both local builds (candidate and upstream baseline) to be
static x86-64 PIEs with no interpreter or dynamic segment, no writable
executable segments, and a non-executable stack.

## Dispatch and source accounting

`run_num` and `run_txt` share their signatures and declarations across
consecutive groups of arms. Each invocation gets fresh locals. The generator
can share a first-use initializer only if it recurs in the group and is a
signed `Int` literal, a copy of `n`, or the fresh 257-element table. An earlier read,
assignment, conflicting loop binding or declaration hoist blocks the move.
The result `v` starts at zero. A nonzero result initialization or a later reset
remains in the arm.

The generator names a positive literal modulus of at least four digits if it
appears in three or more distinct arms. `const MOD: Int = 1000003` is shared
by seven arms. Each `%`, `%=` or `mod` remains at its original evaluation point.
The compiler resolves the declaration before applying its range proofs.
A counted statement loop that never reads or writes its position uses `_`;
this rule does not apply to a `find` that returns its position.

When two implicit ranges have matching strides, `before` visits the earlier
positions and `after` the later ones. A named span supplies both bounds and
the stride. Other ranges retain explicit headers. `sum.square` and `sum.abs`
apply a method to each contribution after the guard. `sum exclusive sum`
replaces two private, initially zero counters only when the old prefix is
added to the total before each checked prefix update.

`argmax` and `argmin` retain the first equal score. An index initially zero
and updated on strict comparisons from one can scan from zero when all
scores read the same unchanged table or input and the initial score is
safe to read. The index stays zero for an empty input.

An arithmetic update chain can replace a left-associated expression ending
in a division or remainder. For example, `h*=base +=x %=m` reads `h` once,
checks the multiply before evaluating `x`, then stores the final result.
The leftmost operand must be the destination name or the same table cell
with an identical atomic index. In `table[j]+=table[k] %=m`, even if `j`
and `k` are equal, the second read sees the original cell. The compiler
saves the index before the first read and writes only the final result.

A final `P?1:0` may use `flag P`. In `flag ready&&all:...` the final
reduction extends to the end of the arm. Earlier reductions keep their
parentheses, and a leading `(`, `[` or `-` keeps the ternary syntax to
avoid changing the interpretation of a name or call.

The generator can share a byte comparison across three or more arms,
including its logical complement. `i > 0` may become `!first` only when
`i` stays nonnegative. To use `rising` for `prev < x`, it also needs proof
that reading the current byte first cannot trap. Guards stay in the arms.

A `while` counter retains its live test, updates of the counter in the body
and the checked final step. For example, `while 2..=:` can still overflow
on leaving an iteration at `Int.max`. Only a private first-use declaration
initialized by a literal, `n` or `len(s)` can move to the loop header.
The counter must be dead after the loop. If the two branches of a final
conditional add different positive constants to that counter, the smaller
step is common to both paths. The extra addition stays at the end of the
larger branch, immediately before the common step. Either both additions
fit or the original addition would have overflowed.

A loop with just `acc = (acc * E) // D` and a final `return acc` can
use `product ... over D:E` when `acc` starts at one. Addition uses `sum`
with a zero seed; remainder uses `mod`. The accumulator must have no
other uses, including in the bound, `E`, or `D`. The checked update
precedes evaluation of `D` on each iteration. A counted range requires
the existing step proof; otherwise the reduction keeps the counter
`while`, including its final checked increment.

`pack 17 mod 101:x-1` represents a byte traversal with the single update
`h = (h * 17 + (x - 1)) % 101` and a final `return h`. The accumulator
must start at zero and cannot appear in the contribution. The multiplier
and optional modulus must be positive literals, with the multiplier at
least two. Parentheses matter: `h * 17 + x - 1` keeps its original order
because adding `x` before the subtraction could overflow.

When the final `while` ends in an increment by one of the scalar returned
immediately afterward, `steps` can return that scalar. It keeps the live
condition and every operation before the increment. The seed must be a
first-use invariant and still appears in the arm when nonzero. For example,
`steps(1) divisions(128)` starts at one. A counter used in the condition
or body needs its own local name. An earlier increment stays in place,
since its overflow must precede any trap in a following statement.

The adapter can turn a private, unit-step search into `find`, `all` or
`any` with a live `while` test. A descending search must decrement by
one and stop at an exclusive lower bound. A shared initializer must
match exactly before the arm can use `inout`. In a counted search,
`find:predicate -> value` preserves evaluation of `value` only on a hit.
For `steps .. while` the written condition remains the only loop test:
no extra length check can hide an out-of-bounds trap.

All prefix scans use the same check before replacing a mutable counter
with a reduction binding. Only the initialization and increment may write
the counter, and only the scan and completion tests may read it. This
includes checking enclosing loop headers. For example, if `k` starts at
`j` on each outer iteration, `k` must see the `j` left by the last scan.

`bisect` requires a complete two-bound search that returns the lower bound.
Its test must be `lo < hi` with advancement to `mid + 1`, or `lo + 1 < hi`
with advancement to `mid`. Both set the upper bound to `mid` on false.
The midpoint assignment must be exactly `(lo + hi) // 2` and the lower
bound must start at a nonnegative literal. Every sum that reaches division
is therefore nonnegative, so rounding down gives the same result. The
predicate may still trap, and must not refer to either hidden endpoint.

The generator recognizes a top-level traversal of a private integer when
the last statement divides it by 2 or 10 and every other body access is
the corresponding remainder. The value must be dead after the loop. A
strict positive test gives `bits` or `digits`; an exact zero-based count
with an unused index gives a fixed width, including for negative inputs.
The digit binding is fresh. An isolated addition of that digit into the
zero-initialized final result becomes `sum`. An update that multiplies
the zero-initialized accumulator by the base before adding the item
becomes `pack`. A loop that divides before adding the new value can use
`sum quotients`. Other updates, branches and early returns stay in order
in the loop body.

`steps divisions(d)` requires division by a constant `d >= 2` followed by
an increment of the returned variable while the source is at least `d`.
`steps exact divisions(d)` requires a zero remainder and increments
before the division. This preserves signed division and the checked
increment even when the source stays zero. If three or more numeric arms
use the same scalar for these operations, `digits of` names the shared
source. Each operation takes its own snapshot at the original loop entry.

For a scalar `x` and a scalar or integer literal `d`, `d divides x`
tests `x % d == 0`. Only plain reads can change order. A loop whose
entire body divides that same `x` by the same `d` can use `while x/=d
exactly`. This retains the updated value and reads the divisor on every
test and update. Any guard, counter or other surrounding operation
remains in the arm.

The approach follows the shared short blocks of
[Metal](https://github.com/ParkerrDev/language-index/blob/f1d21eb503db18444c5b8205741a082271b0510b/evaluation/matched/edition12.md#metal)
and [Omega](https://github.com/ParkerrDev/language-index/blob/f1d21eb503db18444c5b8205741a082271b0510b/evaluation/matched/edition13.md#omega).
The complete source includes both dispatch headers, the common declarations
(including `var table[257]`), `each`, `view`, `span`, range labels, fallback arms and driver.
`kernels()` counts every full arm line without indentation, including the
selector on a standalone arm. All task-specific statements, including
table reads and writes, are in those lines. `verify.py` recovers the lines
independently, checks range lengths and selector ownership, and requires
every measured string to occur exactly once in the source.

The parameter views `length = #s` and `middle = #s / 2` expand at the
point of use. A quotient requires a direct length or an eligible alias and
a literal divisor greater than one. After naming quotients that occur in
three or more distinct arms, the generator counts the remaining length
reads separately. It names the length only if at least three arms still use
it. Direct uses occur in 13 arms and the half-length occurs in three. A
cached length or half-length with several reads can stay in a local.

An adjacent run can use `chain` when a single unfiltered increasing loop
starts at zero, the private run counter resets to one, and `i > 0` is
the first conjunct. An empty sequence gives zero and the first item starts
a run of one without evaluating the body. All later items evaluate the
remaining comparisons in order, including checked neighbor reads.

Within an implicit iteration, the centered `each` window gives `i`
the position and names only the constant-offset byte reads used by
the group. For example, `prev` is `s[i-1]`. The generator also names a
byte offset (`view decimal = x - 48`) or index boundary test
(`view first = i == 0`) when the identical operation occurs in at least
three different arms. A view is a single operation on the original
binding at its point of use. The generator never reassociates `a+x-48`
to `a+(x-48)`, which could remove an overflow. Guards and early exits
still shield neighbor reads. Index-only `each i = n` abbreviates the numeric loop. For
example, `for 1..=` includes `n` when the ordinary inclusive-loop
proof allows it. Aliases stay
explicit when a binding or another use of the name would conflict. When
`i` already denotes a byte after loop rewriting, it becomes `x` in the
implicit body, including inside an index such as `s[x]`.

The generator uses a second window if at least three arms can share
that level without capturing any names. With `each j, [back, y, z] = s`,
`count for ..i:y<x` counts earlier, smaller bytes. The suffix `i+1..`
starts immediately after the outer position. A written endpoint replaces
the default extent, even when a later use of the byte could trap.
Explicit clauses keep their bindings and leave the next default available.
For each clause, the generator checks the remaining headers, filter and
body for conflicts. Nested searches returning the byte retain their explicit
binding so they cannot return the position by mistake.

For a cluster of at least three distinct fixed byte positions, `at` can
place one window at the midpoint when every offset fits. For example,
`at 5:prev+x-next` reads bytes 4, 5 and 6 in that order. Each index
calculation produces the original nonnegative `Int` literal, even at
the ends of the integer range. The window makes no eager reads.
Inside an iteration a fresh local position can bind the next window
with `at j=expr:` when at least two accesses use it. The initializer
stays in its original scope and runs once; writes to `j` still affect
subsequent byte and table accesses. Conflicting names or a position
needed outside the block keep the explicit declaration.

An indexed view uses the same three-arm minimum. `view bucket = table[decimal]`
refers to the current checked table entry. For example, `max:bucket++ bucket`
increments the entry, then reads its new value for the maximum. Another
byte offset or a position index cannot use this view. `slot` and `column`
denote `table[i]` and `table[j]` in their own windows. The verifier expands
indexed views when counting table reads and updates, and checks that the
complete original arm lines are the ones returned for scoring.

After checking loop eligibility, the generator counts equal ranges across
distinct arms. It names a range only when at least three arms share the
start, endpoint, any trailing subtraction and step. For example,
`span pairs = 0..#s by 2` supplies the range in `sum pairs:decimal*paired`.
The loop still visits an unmatched final position for an odd length. Its
checked `paired` read traps if reached. A named span never introduces
padding, prefetches a byte or shortens the input.

Loop and index semantics are proof-gated, not a blanket keep-or-drop of
`i`. A counted-loop index still denotes its position in a counted range
and in indexed byte iteration (`for i,x=s`). It is dropped as an index
when a counted `len(s)` loop begins with `x = s[i]`, the element `x` is
not read after the loop, is never stored to in the remaining body and
`i` is not read again there (`for x=s`; a still-used index becomes
`for i,x=s`), or when `i` is read solely inside `s[i]`, in which case
every such read is replaced by the byte value itself and the loop is
`for i=s` with `i` denoting the byte, not the position. An element read
after its loop or stored to stays a counted loop (`for i=#s`, `x:=s[i]`).
Private byte aliases can use the common element name only when no other
index, element or neighbor binding would be captured. In a nested search,
`any j=s` requires every read of the original position to be `s[j]`.
A failing guard before an `any` that rejects a match can become a
short-circuit conjunction with `all` of the negated test.
The same proof permits adding or subtracting a literal from 0 to 255
at each use of the byte. Those operations fit in signed `Int`. A zero
store immediately after table initialization is redundant only when its
index is a literal within the freshly zeroed table.
An alias used to prove a full byte scan must have a single top-level
`len(s)` assignment before the loop. An earlier read of a removed index
still sees its zero-initialized local, even if other arms share a nonzero
initializer. If the dispatch result `v` itself is an inlined length, the
last read stays explicit so that fallthrough returns the length.

Strided `by 2` loops require both the last `+2` and any offset in the
following comparison to fit. For `i + D < B`, the next comparison can
reach `B + 1`. For an inclusive loop, an exit at `Int.max` cannot rule
out a step from `Int.max - 1`.

Reductions preserve evaluation and trap order: a guard is
emitted only when the original `if` wrapped the pre-statements and the
update together (SPEC 12.4 shields the whole body); an outside-prefix
predicate folds into the tail for `count`/`sum`/`product`, and for `min` or `max` folds to
`G ? E : seed` only when the seed is entry-safe (a literal, `n`, `#s`, or
`-literal`), so the fallback re-evaluates to the same trapless value and
is a no-op against an accumulator that starts at the seed and is
monotone. A product needs an initial factor of one and still evaluates
later factors after a zero. `find` preserves the first matching binding
and requires a trap-free invariant miss value. When a unit-step loop from
positive literal `D` up to `#s` only tests a predicate and returns `i-D`
on success, `find` uses the position relative to that start. The upper
bound becomes `#s-D` and the original index is `i+D`. Neither expression
can overflow, and the accesses stay in their original order. A private
`t=E; a=b; b=t` becomes `a, b=b, E` only for two existing scalar
destinations and a pure expression: the old `b` is safe to read before
`E`, and the writes still wait until `E` succeeds. Braces close an
implicit `for`, shared digit loop or `steps` header before the first
comma of a parallel assignment, including one in a trailing branch.
`streak` replaces the
increment/reset and maximum only for an otherwise private, zero-initialized
run counter. It preserves the entire predicate, including the guard before
the first neighbor read. Decrement accumulators and nonzero `sum` seeds are never
folded into a reduction. A descending search keeps its original order
and early exit (its inner prefix condition may become an `all` test),
and an accumulator update is never hoisted ahead of
trailing body statements. A reduction is substituted into the return
expression only when the single accumulator load is unconditional and
precedes any possible trap or read of a variable the loop writes. Otherwise
it is materialized at the loop's original position. A reduction feeding
a table or byte index also stays in a local: the 1.2.8 formatter treats
a colon inside brackets as a slice separator. Clause variables
bound by a byte/indexed/reduction clause do not outlive it. A prefix
search `j = INIT; while j < B && P { j++ }; if j == B { return A }`
becomes `if (all j=INIT..B: P) return A` only when `INIT <= B` is
structurally proved (identical bounds, signed-literal bounds, a zero
start against `len(s)`, the enclosing counted-loop variable against
its own bound, or a literal start against a `name > lit`/`name >= lit`
conjunct of the enclosing `while` test) with no store to the compared
names since that loop was entered -- entering a loop body replaces the
proof context, so a fact from before the loop can never be used inside
it after a backedge assignment -- and `j` has no other store or load,
the returned value does not read `j`, and no reduction occurs in
INIT/bound/`P`. The parenthesized `all` test evaluates INIT then the
bound snapshot and `P` for the same indices in the same order as the
`while` did. A scan folded into a `sum` or `count` must also have no uses
of `j` outside the pattern anywhere in the tree, including after an outer
reduction. Otherwise the loop keeps its final counter value. A reduction
tail beginning with `-`, `(` or `[` after an unbraced statement uses
the same separator as a function tail. Subtraction before a negative
operand keeps the formatter's space, as in `n- -1`.

The emitter closes a branch with braces when its final nested control
or ternary could consume the outer `else`. It also keeps braces around
a loop body starting with a variable named `by`, which would otherwise
introduce a stride. Braces around a single assignment to a local named
`min` or `max` distinguish it from an update of a header operand, as in
`if d divides n {max=n}`. Reads of contextual names keep their spelling in
parentheses: `v=(sum) for ...` reads the local `sum` before the loop.
The `exactly` form requires a single divisor name or literal after
substituting byte aliases and length expressions.

The emitter can substitute a single-use arithmetic temporary into the
next compound update of a simple name. The load must be unconditional
and precede any other expression that could trap. In a return of
`x<0?-x:x`, `x.abs()` preserves the checked negation's overflow at
`Int.min`. Folding `v-=x` into `v+=x.abs()` still requires proof that
`x` cannot be `Int.min`: subtracting that value can succeed.
For `d=E` followed by a reduction of `d*d`, `E.square()` evaluates `E`
once and checks the same product. A sum of two such squares requires
the same order of private initializers and a bound on the first value:
its square must fit before the generator can move that multiplication
ahead of the second initializer. A failing subscript in the latter must
still win over a possible multiplication overflow.

Hoisting is the generic tree-scoping mechanism the verifier constrains
for the shared trees: tree variables are function-scoped while Sweat
blocks are lexically scoped, so the emitter predeclares assigned names
read outside a visible declaration (including `++`/`--` and `min=`/`max=`
targets) as zero-initialized top-level `var` names. Loop and clause
pattern bindings do not hoist out of their loop, which is why the
byte-element and clause-variable fallbacks above exist. For all 96
shared trees the verifier and `SharedTreeTests` require
`emitter.hoisted` to be empty, so the canonical source contains no
hoisted row; the generic tests exercise hoisted forms such as
`var i` and `var i,x` on synthetic trees.

A top-level `name = len(s)` cache read at most three times, stored to
exactly once, never hoisted and never read before its definition, is
inlined as direct `#s` reads (the `ArgView` parameter is immutable and a
counted loop snapshots its bound once). The verifier and
`SharedTreeTests` count 34 such tasks; `rotation` is not among them, so
its `size` name remains (`size:=length`), while `period` reads `length` directly.
The verifier pins counts of loop constructs, local declarations, table
users, and updates separately from the rules applied to the input AST.
Loop-candidate rules over the 96 trees are `simple` 83, `offset` 5,
`inclusive_body_dominates_exit` 4, `inclusive_bound_lt_intmax` 3 and
`inclusive_literal` 1. A leading integer literal in a
table index gets an `i64` suffix when needed to keep intermediate
arithmetic signed.

**Buffered output on panic.** The candidate flushes its writer when full and
at successful completion. If a later input panics, earlier lines still in
the buffer are lost. The Edition 16 driver has the same behavior.
The verifier checks this explicitly for `root`, `coins` and `edit`,
using the dispatch name and source line to identify the failing kernel.
It requires the same checked panic reason and the same buffered output.
The pinned official batches require byte-identical output and empty stderr.

**Allocation check.** `verify.py` builds a separate executable that reads
`std.rt.heap_alloc_count()` after the driver returns. All 288 launches in
the pinned official batches must give the same answers with zero calls
to the Sweat heap allocator. A
control launch copies the program name into an owned string and must trip the
same check. The count includes freed temporaries. It excludes the stack, direct
memory mappings and foreign allocators. The timed executable has no counter
probe; its memory score uses the upstream peak resident memory observer.

## Comparing suites locally

Use Linux x86-64. The Edition 16 archive records revision
`ff1e78f8976e5ca0c4b537b6796f5aa3f8b316b9`. For replay use the later
checkout `f1d21eb503db18444c5b8205741a082271b0510b` containing the
Edition 16 collector, published data and scorer. Keep the
checkout, observer binaries, reference suites and archive read-only. This
command imports upstream Python and executes native programs. Run it in an
isolated environment with no network, a minimal environment, readable
`/proc`, and writable temporary and output directories. The script checks
identities and outputs; it does not provide a sandbox.

- `--archive` here is the original **compressed trial JSON**
  (`data/runs/20261226T213004594206Z.json.gz`), SHA-256
  `104730f27897c5b0f1bc05e0ffa82212826034a1fb48ec37dadd3367896cd27d`.
- `--bin-dir` must contain executable files named `meter`, `peak`, `C`,
  `Metal`, `BuildLang`, `Omega`, `H0` and `Sweat`. The last six are the
  standalone **suite executables**. Build or recover them using the
  [upstream replay instructions](https://github.com/ParkerrDev/language-index/tree/f1d21eb503db18444c5b8205741a082271b0510b/evaluation/matched).
  The archive records the required observer and artifact hashes. Even a
  correct build with different bytes fails the comparison.
- Install `tiktoken==0.14.0` and populate `TIKTOKEN_CACHE_DIR` in advance
  for `o200k_base`, `cl100k_base` and `p50k_base`. Missing or mismatched
  cache entries stop the run before the tokenizer is loaded.
  The script verifies the collector protocol, scorer, generated sources
  and published token counts, then counts each candidate kernel separately.
- Choose a quiet logical CPU in your affinity mask, and a fresh output path
  outside the checkout. Keep the path length and environment constant across
  runs: argument and environment bytes can shift the stack by a page.

```sh
python3 -B tests/language_index/compare.py \
  --index "$LANGUAGE_INDEX" --archive "$LANGUAGE_INDEX/data/runs/20261226T213004594206Z.json.gz" \
  --bin-dir /path/to/reference-suites --compiler "$SWEAT_COMPILER" \
  --out /path/to/local-run-01 --cpu 2 --recompile --observe
```

`--observe` enables the upstream host sampler. Allow another physical core
in the parent affinity mask so the sampler can avoid the measured CPU.
The harness checks the sampler sources, replays the host report and matches
its trial windows to `rows.jsonl`. Keep the raw `conditions.json.processes.jsonl.gz`
private: it includes names and resource counters for visible processes.
Use a private PID namespace to limit visibility. Restricted `/sys` access
can leave gaps in the device and clock readings. The `host` field records
sampling risks and gaps, or is `null` if you omit `--observe`.
The default sampling interval is the upstream 1,000 ms. To measure sampler
overhead separately, use `--observe --observe-ms MS` with an integer from
250 to 60,000. The harness checks the trace interval against the requested
period and records it in `host.interval_ms`.
Report any non-default interval alongside its results; less frequent sampling
can miss short periods of contention.

`--recompile` adds an eighth entry: the unchanged published Sweat source
built with this compiler. It also runs the edge and driver checks on both
local builds before timing. Compare the recompilation with `Sweat` to isolate compiler and
standard library changes. Candidate timings also include the effects of
the generated dispatch declarations. Source
scores measure the emitted kernels, including their formatting, and exclude
the driver. All entries run with equal-length executable paths, the same
shuffled inputs and exactly the collector's `run.ENV` base environment.
Only builds receive the private work directories. Each program has one warmup and
four timed launches per session, in reversed pairs. Each launch checks 160
answers and has a separate peak-memory observation. With `--recompile`,
expect 271,520 preliminary correctness answers, 7,680 rows including warmups
and 983,040 timed answers excluding warmups.

### Widening the field with `--extra`

Add `--extra NAME` (repeatable, exact Edition 16 archive name; quote names
with spaces or parentheses) to measure further entries in the same run. The
default field, candidate/recompiled distinction and report are unchanged when
`--extra` is absent; with extras, `ranks`, `index.rankRange`, sensitivity
margins and the paired statistics grow dynamically (comparisons against C:
one per measured entry except C; exploratory pairs: every unordered pair),
each extra adds 960 rows including warmups, and `report.json` gains an
`extras` list. Published Sweat and the recompiled source remain diagnostic
controls and are never ranked; extras are ranked.

Provide the reference executables in advance. The script builds only the
local Sweat entries and never downloads tools. It retains the published
relative order of all selected references, including the extras, and inserts
the local builds at reproducible positions in each pair.

- **Native suites** (`artifact == tool`, single `./` run path in the archive,
  e.g. `./suite` or Rust's `./target/release/suite`): put the exact suite
  binary in `--bin-dir` under its archive name (for example file `Alien`,
  file `C++`, file `Rattle`). Its SHA-256 must equal the archive artifact.
  Extracting a verified binary from the kit is one source, e.g. `Alien`,
  `Fire` and `ZeroLang` from `native/{aln,fire,0}` in
  `kit/bench-linux.zip`. The kit's stripped Gig and `-trimpath` Go builds do
  **not** match the archive and are refused, as are wrong-version rebuilds
  (e.g. Rust or Go from a different compiler release): collect the exact
  archived bytes (for example `Gig`, `Go`, `Rust`, `Pascal`, `Truss` or
  `Sigil`) or omit the entry. For multi-file builds, each generated file
  must match its archived hash. The upstream tokenizer measures either one
  file (Rust) or all files joined in generator order with a newline between
  them (Truss and Omega (CathedralOS)). Both the complete text hash and
  every kernel's token counts must match the published token records.
  Ultraviolet also needs the five files listed in `ULTRAVIOLET_RUNTIME`
  from the 0.4.0-alpha release's `linux/lib/` under
  `--bin-dir/artifacts/Ultraviolet/`. The harness checks these separate
  release pins and copies the files next to the suite for its `$ORIGIN`
  library lookup. The archive itself pins only the executable.
- **Single-file interpreters** (archive artifact is the one generated source
  file, archive run is a bare tool name plus literal flags, e.g.
  `gawk -f Suite.awk --`, `lua Suite.lua`): the tool's SHA-256 must equal the
  archive tool. Find it on `PATH`, or place the exact tool binary in
  `--bin-dir` under the tool token (for example `gawk` for
  `--extra AWK`, or an exact-version `node` for JavaScript).
  A `--bin-dir/<tool>` file, when present, must match — there is no fallback.
  The generated source is written into the private `work/NNN/` folder and the
  tool is launched there through a same-length `suite` symlink, preserving
  the upstream argument order.
- **Catalogue runtimes** with a `{tools}/…` launcher: put the pinned
  executable and any required installation tree under
  `--bin-dir/tools/NAME/`, keeping the catalogue `TOOL` path. For example,
  `--extra Kujo` uses `tools/Kujo/kujo`. The archive tool digest and
  catalogue `DIGEST` must agree. The harness regenerates all flat source
  files. If `ARTIFACT` is a separate compiled file, supply it at
  `--bin-dir/artifacts/NAME/ARTIFACT` (e.g. `artifacts/Agentica/suite.agcb`
  or `artifacts/Vera/suite.wasm`).
- **Compiled scripts**: VibeLang uses the archived `node` launcher and
  `artifacts/VibeLang/suite.js`. Scheme uses `guile` and
  `artifacts/Scheme/suite.go`. Supply the runtime as for single-file
  interpreters. Only the exact archived Guile command is accepted, with
  `(load-compiled "./suite.go")` as a single argument. The harness checks
  both the generated source and the compiled payload.
- **JVM suites**: provide the archived `java` launcher with its working JDK,
  either via `PATH` or a `--bin-dir/java` symlink. Under `--bin-dir/artifacts/`
  provide `Java/Suite.class`, `Kotlin/suite.jar` or `Scala/Suite$.class`.
  Scala also requires `Scala/scala-library.jar` and `Scala/Suite.class`.
  The archive pins the object and library. The harness separately pins
  `Suite.class`, the static entry point reproduced by compiling the archived
  `Suite.scala` twice with `scalac` 3.10.1. The report labels the origin of
  each companion hash. Only the exact upstream JVM commands are accepted.

Input delivery follows the pinned catalogue `deliver()` function in the
official checks and both timed and resident-memory launches. Each extra's
`channel` is `argv`, `stdin` (e.g. Lumen or Tacit), or `env` (Hot).
`env_bytes` measures the common base environment before adding the per-launch
`MATCHED_ARGS` value for `env`. `RUN_ENV` overrides are rejected. Provide
runtime libraries through the isolated filesystem; the archive does not
identify every transitive library. Keep runtime trees read-only.

```sh
python3 -B tests/language_index/compare.py \
  --index "$LANGUAGE_INDEX" --archive "$LANGUAGE_INDEX/data/runs/20261226T213004594206Z.json.gz" \
  --bin-dir /path/to/reference-suites --compiler "$SWEAT_COMPILER" \
  --out /path/to/local-run-wide --cpu 2 --recompile --observe \
  --extra Alien --extra Fire --extra Lua --extra ZeroLang
```

Refused before timing: unknown, duplicate, reference, candidate or unsafe
names; source, artifact, companion or tool SHA mismatches; arbitrary launch
commands, classpaths and environment overrides; unsupported layouts such as
.NET DLL trees and Idris's runtime
bundle; and fields over 105 entries (103 references plus two local builds).
The harness checks the regenerated sources, tokens and launch commands
against Edition 16. Native extras are copied to
equal-length `work/NNN/suite` paths like the references; interpreter argv0s
are equal-length through the tool symlink, while generated source filenames
keep their upstream lengths. Every staged source, compiled payload and
companion file is checked before and after collection. Interpreter launches use the same 20-second
timed-launch timeout as the collector, so run `--preflight-only` (below)
before a timed run.

### Preflight-only validation (`--preflight-only`)

`--preflight-only` proves that a selected field is runnable before paying
for timed sessions. Use it for newly recovered overlays — for example Ada
or Pascal native suites and single-file Node (JavaScript/TypeScript) or Tcl
interpreter entries, when their archive tool hashes match — as well as for
the default field. It runs the same pre-timing path as a timed run:
archive and scorer identities, reference source/tool checks,
`classify_extras` for every `--extra`, the candidate source check, token
counts, the local builds, staging of every suite at an equal-length
`work/NNN/suite` path, and `verify_official` for each staged suite,
followed by re-hashing the staged files and observers. It then writes
`preflight.json` and exits successfully without entering timed collection:
no `meter`/`peak` launches, `rows.jsonl`, timed `report.json`, scoring,
host sampler or CPU pinning. On any source, token, tool, staging or
official-answer mismatch it fails non-zero before writing
`preflight.json`, and the fresh `--out` directory requirement is unchanged.

Flag semantics in preflight mode are explicit:

- `--observe` combined with `--preflight-only` is rejected (exit 2,
  `preflight_conflict`, before any file I/O), and `--observe-ms` without
  `--observe`, or outside 250..60,000, is also rejected (exit 2): the
  sampler brackets timed launches only, and preflight never enters timed
  collection. Omit both for preflight.
- `--recompile` is allowed and well-defined: the baseline is built and
  edge-checked, staged as `Sweat-recompiled`, put through
  `verify_official`, and recorded as `differential`.
- `--cpu` is accepted and validated against the affinity mask for symmetry
  with the timed command, but unused; no affinity is changed
  (`cpu_affinity_changed: false`).

```sh
python3 -B tests/language_index/compare.py \
  --index "$LANGUAGE_INDEX" --archive "$LANGUAGE_INDEX/data/runs/20261226T213004594206Z.json.gz" \
  --bin-dir /path/to/reference-suites --compiler "$SWEAT_COMPILER" \
  --out /path/to/local-preflight --preflight-only --recompile \
  --extra Ada --extra Pascal --extra JavaScript --extra TypeScript --extra Tcl
```

`preflight.json` is distinct from the timed report and contains no
timed measurements, ranks, rows or row hashes (its token records are
source measurements, not timed costs). It records
`preflight_only: true`, `timed: false`,
the staged `field` (including diagnostic entries) and `ranked_field`, the
`recompile` flag and `differential`, an `extras` list when `--extra` was
used, per-suite `artifacts` (staged `argv0`/`cwd`, executable and source
SHA-256, and interpreter tool details), `equal_length_argv0: true` with
`argv0_bytes`, token records, `checked` launch/answer totals with
`mismatches: 0`, `measured: {rows: 0, measured_answers: 0}`, and the
compiler, archive, protocol, tokenizer and harness identities. A timed
run with the same selection and output path length can then reuse the
verified staging layout.

In a timed run, `rows.jsonl` contains the raw observations in trial order.
The collector checks every trial key, output digest and cost, including warmups.
`harness/` preserves the compiler executable and exact Python sources.
`report.json` records compiler identity and flags, suite hashes, relative and original
launch paths, host details, tokenizer version and asset hashes, costs,
per-program measurements, token counts, paired tests and scores. With
`--recompile`, `differential` includes counts and a fingerprint of the edge
arguments, outputs and normalized panic signatures. The verifier checks this
fingerprint against a pinned value previously cross-checked with the published
Sweat 1.2.7 executable, so two local builds cannot silently agree on a changed
answer.
The verifier checks the compiler by SHA-256. A binary with a different digest
fails even if its version banner matches.

The six costs are elapsed time (ms), CPU time (ms), peak resident memory
(KiB) and three token counts. The overall cost summaries report the median
of the 24 family geometric means. To calculate the [Index score](https://github.com/ParkerrDev/language-index/blob/f1d21eb503db18444c5b8205741a082271b0510b/evaluation/matched/score.py),
each program earns `100 * c / (c + x)` points for cost `x` when C costs `c`.
The two time scores are averaged for speed and the three token scores for
source. Speed, memory and source have equal weight. The scorer averages the
program scores within each family, then averages the 24 family scores.

The reported rank range omits one family at a time. It measures sensitivity to
program selection. `ranks` and `index.rankRange` cover the candidate, C and
the four other native references, plus any extras. Historical Sweat and its optional recompilation appear
as diagnostic controls with their own scores in `index.overall`.
`sensitivity` reports each session separately and the range of unrounded
candidate-minus-reference score margins when omitting each family in turn.

The statistical tests use **all locally measured executables** and compare
elapsed times across 24 families. In the default field without `--recompile` this gives 6 tests
against C and 21 exploratory pairs. With it there are 7 and 28. The upstream
analysis computes separate Holm adjustments and simultaneous intervals for
these two groups. For each `[a, b, test]` in `pairs`, the ratio is `a/b`,
`wins` counts families where `a` is faster, and `higher` means that `a`
takes **more** time. Edition 16 used 102 and 5,253 comparisons respectively.
Repeat close results on a quiet host. The local ranks and statistical tests
apply only to this subset; publishing a ranking requires fresh measurements
of the full field.

## Installing the adapter

The active `evaluation/matched/catalogue/sweat.py` is part of the measured
Edition 17 protocol. Changing it early breaks archive validation and stops
`edition open`. Use the disposable checkout and verified compiler above.
From the Sweat repository root, stage the proposal without changing the
registry. The script behind `make try` accepts SDK paths containing spaces:

```sh
cp tests/language_index/sweat.py "$LANGUAGE_INDEX/evaluation/matched/catalogue/sweat_next.py"
cd "$LANGUAGE_INDEX"
TOOLS=$(dirname "$(dirname "$SWEAT_COMPILER")")
python3 -B tools/try.py sweat_next --tools "$TOOLS"
python3 -B tools/try.py sweat_next --tools "$TOOLS" --extra
make check
```

The normal run checks 15,360 answers. The extra run checks 18,580, including
the normal inputs. Both should report zero failing launches. The generated
`suite.swt` has 4,491 bytes and SHA-256
`62e7f232a63d1fc3c71d35040ed4fd2ae6db2c0e10b5ac2653d0df70bfb5dba0`.
The executable has 22,616 bytes and SHA-256
`71c6b4928d6557f31f20f9a5f7d6455b62b9859a38ba86308e4aaf58d118757e`.

For the next edition, the maintainer first freezes Edition 17 and lets the
stock updater install Sweat 1.3.1. The updater changes only the release pins.
In the harness checkout, move `sweat_next.py` over `sweat.py` **before**
regenerating tokens and building the new entries. Keep these tests in
Sweat's `tests/language_index/`.
