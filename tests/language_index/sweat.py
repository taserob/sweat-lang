"""Sweat adapter for Language Index: shared trees as one-line dispatch arms.

The generated source requires Sweat's dispatch declarations. The two
declarations group consecutive numeric and text entries by manifest index.
Each kernel is its complete arm line, including a key on standalone arms.
No algorithm is selected by task name or index. Common parameter and local
declarations, default iteration bindings, group ranges and the argv driver
are included in the complete source, as with Metal's shared short header.
The header declares the fresh 257-element table once per dispatch; every
access and update is in the corresponding counted arm.

Attribution: the 96 shared tree programs and catalogue harness come from
Language Index (https://github.com/ParkerrDev/language-index); no upstream
file is vendored or modified here.  Sweat is MIT-licensed (see the Sweat
repository's LICENSE).

Per CONTRIBUTING.md (edition 9 assigns the submission rules to both community
ports), kernels are generated mechanically from ``emit.body``, keep the
original tree names, and preserve checked signed 64-bit ``Int`` arithmetic,
short-circuit ``&&``/``||``, truncating ``/``/``%``, safe ``s[i]``, O(1)
``s.size``, fresh zeroed ``table`` arrays, and no unsafe/FFI/libc/network.
Only generic, rule-checked rewrites are applied (counted loops, compound
assignments, ``else if``). Counted loops keep every index denoting its
position. Loops may use a single nested control as their body. A fresh
integer initialized with literal zero uses ``var name``.
Single-statement bodies and ``++``/``--`` use the same checked operations and
canonical formatting as their longer forms. A top-level ``name = len(s)``
cache read at most three times is inlined as direct ``s.size`` reads (the
``ArgView`` parameter is immutable, so the reads are identical and a counted
loop still snapshots its bound once); caches read more often stay.

Canonical rewrites (each is generic and rule-checked):

* A dispatch arm has the statement syntax of a short function. The text
  parameter ``s`` has type ``ArgView`` and the number ``n`` is an ``Int``.
  Each arm has its own zero-initialized result ``v``. Identical initial
  bindings repeated across arms can use a common declaration: only a
  signed literal, a fresh zero-filled table or the immutable numeric argument.
  An assignment after any earlier mention of its target remains in place.
  A positive modulus of four or more digits used in at least three arms
  can have a module constant. Each remainder operation stays in its arm.
  A counted loop that never uses its position can discard it with ``_``.
* A parameter view can name ``#s`` or its quotient by a positive
  literal. Each operation must recur in at least three different arms
  after the other rewrites. The written expression expands at its use;
  a retained local length cache is still initialized at the same point.
* A top-level loop consuming a private integer by division can use
  ``bits`` or ``digits`` when every other use is the matching remainder.
  The condition must be strict positivity or an exact fixed count. Only
  the latter visits negative inputs, with ordinary signed remainders.
  For a zero-initialized result, ``sum`` adds each remainder and
  ``pack`` multiplies by the matching base before adding it. A positive
  loop dividing first and adding the new value uses ``sum quotients``.
  Each is a checked loop, with the complete operation in the arm.
  ``steps divisions`` counts a division followed by an increment while
  the source is at least the divisor. ``steps exact divisions`` counts
  before dividing while its signed remainder is zero, even at zero.
  Three or more numeric arms using the same scalar may share a
  ``digits of`` default. It names only the source, read at loop entry.
* A zero remainder on a scalar name and a name or literal can use
  ``d divides x``. Only plain reads change order. A single-update loop
  can use ``while x/=d exactly`` when its test and update use the same
  operands. The updated variable remains available after the loop.
* A private counter with a positive literal increment at every normal
  exit from the body can use a counter ``while``. Its initializer must
  be an invariant, nontrapping first use. A live test is reevaluated and
  the final increment is checked, including at the maximum signed value.
  A pair of positive terminal increments can share their smaller step:
  the remaining positive difference is added in the larger branch.
  Both parts are monotone, adjacent, and trap exactly on overflow.
  A final ``while`` whose last statement increments the returned scalar
  by one may use ``steps``, also at the end of a reduction body. Its seed
  stays in the arm. An unused counter is anonymous. ``steps .. while``
  uses the matching window index without adding a length test.
* ``bisect`` replaces a two-bound loop only with the same probe, predicate,
  updates and result. A nonnegative lower bound proves every evaluated
  midpoint sum is nonnegative, so rounding down agrees with truncating
  division. The addition, predicate and sentinel test remain checked.
* The header's centered ``each`` windows supply ``i=#s`` and, when
  used across arms, a nested ``j=#s``. A written endpoint replaces
  the extent: ``for ..i`` visits just the prefix preceding ``i``.
  Aliases for constant-offset byte reads expand at the point of use.
  Only referenced positions get a name. A ``view`` names an index
  boundary test, byte comparison or byte offset used by at least three
  different arms. A threshold and its complement share one predicate.
  An index test ``i > 0`` can use ``!first`` only when the counter stays
  nonnegative. Reversing ``prev < x`` to share ``x > prev`` requires a
  proven in-bounds current byte; neither read moves outside its guard.
  A repeated ``table[index]`` can have an indexed view when both the
  array and the exact index binding are shared. Reads and updates use
  the same checked place at the same point. None of these forms reads
  a neighbor before a guard. A ``span`` names a range
  shared by at least three different arms. Each loop evaluates its own
  original lower bound, upper subtraction and step. A capture, conflicting
  loop binding or nonmatching bound keeps the explicit clause. A numeric
  ``each i = n`` likewise abbreviates ``i=n`` or an explicit range
  ending at ``n``. An inclusive endpoint is kept inclusive, subject to
  the same final-increment overflow proof as any other counted loop.
* ``at`` opens one window without iteration. A local index declaration
  keeps its initializer and mutable binding. A group of literal byte
  accesses can instead use their midpoint: all reconstructed indices
  equal the original in-range Int literals, and each byte is still
  read only at its original use. Neither form tests the source length.
* ``find`` replaces a terminating conditional return of the loop's
  first binding or a checked projection evaluated only on success.
  The miss value must be safe to read before the loop
  and invariant. A byte search returning a byte keeps its explicit
  binding: implicit iteration would return the position instead.
  A search from a positive literal D to ``len(s)`` returning ``i-D``
  can count from zero to ``len(s)-D``; the original index is then
  ``i+D`` and the original ``i-D`` is just ``i``. Both fit in Int.
  A private unit counter with a live test can search upward with
  ``while`` or downward with ``down`` (exclusive). The seed stays at
  its declaration and a hit always precedes the checked step.
* ``before`` and ``after`` pair two implicit clauses over the same
  range. The inner loop starts at the range start or exactly one stride
  past the outer position. A reduction method applies only to the tail.
* ``exclusive sum`` consumes the old private prefix before adding the
  next term, including the last one. Both updates stay checked.
* ``argmax``/``argmin`` retain the first equal score. A private index
  initially zero can seed a strict search from one over unchanged
  bytes or a table. A first read of slot zero must be in bounds whenever
  the new loop runs. An empty range keeps the original index, and later
  scores agree with the original repeated reads.
* A full scan using its index only in ``s[index]`` can iterate the
  bytes directly, including the inner test of a nested quantifier.
  A private byte binding can use the common element alias if neither
  it nor the index or window names would be captured.
* A failing guard followed by a search for a counterexample can use
  short-circuit conjunction and ``all``. Negation flips comparisons
  and exchanges conjunction and disjunction without reordering tests.
* A final ``P ? 1 : 0`` can use ``flag P``. Only the last operand of
  a logical chain can drop its reduction parentheses: its colon body
  then ends with the arm. Leading calls, subtraction and other possible
  continuations of a variable named ``flag`` retain the ternary.
* ``streak`` tracks a private zero-initialized counter incremented on
  true and reset on false, with a zero-seeded maximum after each step.
  Only an invariant, trap-free reset can move to the head. The guard
  and the complete short-circuit predicate retain their evaluation order.
  A single unfiltered zero-based scan resetting to one can use ``chain``
  when the first test is exactly ``index > 0 and ...``. Only the first
  item skips the remaining predicate, just as in the original.
* A zero-seeded byte scan returning only ``acc * base + term`` at each
  step, optionally followed by remainder, can use ``pack``. The base
  and modulus must be literals and the term cannot read the accumulator.
* A named accumulator with a left-associated arithmetic update ending
  in division or remainder uses a single update chain. For example,
  ``h *= base += byte %= m`` stores ``((h * base) + byte) % m`` once.
  Only the left spine is split. Each right operand keeps its own tree,
  including reads of the original accumulator, and intermediate checked
  operations precede later operands. A fixed-array cell also qualifies
  when the first read has the same array and identical atomic subscript.
  No tree expression can modify the index or array before the store.
  Inclusive progressions retain their
  checked final increment, including when the bound is Int.max.
* A unit-seeded product keeps its checked multiply on every iteration.
  A minimum uses the same seed and guard restrictions as a maximum.
* A private identity-seeded sum or product followed by division or
  remainder in the same assignment can use ``over`` or ``mod``. Both
  operands must be independent of the accumulator. The divisor is read
  after the checked update, once per iteration. A live counter remains
  a ``while`` with a checked step even after the last contribution.
* A private rotation temporary can become a parallel assignment. Both
  destination names must already be bound. Reading the second one
  before the arithmetic is safe: it cannot trap, and the right-hand
  side cannot modify it. Both writes still follow the calculation.
  Braces separate the assignment's comma from an implicit loop header.
* A private reduction temporary used only in its own square becomes
  ``E.square()``. For a sum of two squares, the first multiplication
  must be proved safe before it can precede the second initializer.
  The initializers themselves retain their order and run exactly once.
* An ordered membership test may use a string of literal printable ASCII
  bytes when none needs escaping or interpolation.
* ``var table[257]``: the validated top-level ``table = [0] * 257``
  declaration (fresh, all zero, on every call) is emitted as Sweat's
  zero-filled fixed-array declaration ``var table[257]``. The length,
  zero initialisation, per-call freshness and checked indexing are
  unchanged.
* Trap-exact ``v min= E`` / ``v max= E``: an unguarded
  ``if E < v: v = E`` (also ``E <= v``, ``v > E``, ``v >= E``) becomes
  ``v min= E``, and the mirrored ``max`` comparisons become
  ``v max= E``; equality makes the guarded assignment a no-op in value,
  exactly as ``min``/``max`` of equal values is. The guarded form
  ``if <guards> and <comparison>: v = E`` becomes
  ``if <guards> v min= E`` (or ``max=``), keeping the comparison's
  evaluation last, after the remaining ``&&`` conjuncts, so ``E`` is
  still evaluated only when every earlier conjunct holds and its
  traps are preserved exactly (`E` is never evaluated early).
  ``E`` is a pure expression (no calls other than ``len(s)``, no
  assignments), so evaluating it once in ``min=``/``max=`` traps exactly
  when the original first evaluation trapped, and the comparison
  itself cannot trap. The rewrite fires only when ``v`` is a plain
  name other than ``table``/``n``/``s``, is already declared before the
  ``if``, and the compared expression is AST-identical to ``E``.
* Semicolon-free short bodies: ``;`` is dropped after ``return``,
  ``++``/``--`` and bare ``if``/``for``/``while`` statements when the
  next statement does not start with ``-``, ``(`` or ``[``. It is kept
  whenever the next statement starts with one of those after a
  non-``}`` statement, because e.g. ``return 1 -n`` would reparse as
  one binary expression and ``x-- -y`` at a bare-body boundary would
  be rejected or misread; a separated ``x-- y`` is the postfix update
  followed by the next statement. The same rule separates a reduction
  tail from its preceding statements. Subtraction before a negative
  operand keeps a space to distinguish it from postfix ``--``.
* Consecutive zero-initialized ``var a`` / ``var b`` declarations in
  the same statement list (including hoisted declarations at the top
  of a kernel) merge into the formatter's ``var a, b`` form. Each name
  stays declared in the same scope, initialized to zero ``Int``.

V2 canonical rewrites (each generic and rule-checked):

* Direct byte iteration ``for x in s``: a counted loop over ``len(s)``
  whose first statement binds ``x = s[i]`` and which never reads ``i``
  again becomes ``for x in s`` over the remaining body (the tree name
  ``x`` is kept), only when ``x`` is not read after the loop and is
  never stored to in the remaining body (pattern bindings are
  loop-scoped and immutable, unlike tree variables). When the index
  is used again it becomes indexed iteration ``for i,x in s``
  (compact comma, as in short functions).
  And when a counted loop reads ``i`` solely inside ``s[i]``, every
  ``s[i]`` is replaced by ``i`` itself and the loop becomes
  ``for i in s`` with ``i`` as the byte value (not the index): this is
  value-preserving because each replaced read denoted exactly that
  byte. A length alias needs one top-level definition before the loop.
  The byte loop snapshots the view's length once and never bounds-checks,
  matching the checked ``s[i]`` reads it replaces. An earlier read of an
  eliminated index still needs its original zero-initialized local.
* Strided counted loops: a ``while`` loop whose only update is a final
  ``i += 2`` becomes ``for i in B by 2`` (or the offset form
  ``for j in init..B by 2``), under the same declaration, purity,
  liveness and dominance proofs as the step-1 rewrite, plus bounds
  proving the ``+2`` step and any offset in the following comparison
  cannot overflow ``Int``.
* Mixed zero-init declarations merge too: ``var table[257]`` joins an
  adjacent ``var best`` row as ``var table[257],best`` (or the reverse
  order), and inside one-line short functions every ``var`` list and
  ``for i,x`` comma is compact (``var i,v``, ``for i,x in s``).

V3 canonical rewrites (each generic and rule-checked):

* Prefix length ``#s``: ``len(s)`` and an inlined ``len(s)`` cache read
  emit as ``#s`` -- on ``ArgView`` this is exactly ``s.size`` (``Int``),
  with the same counted-loop snapshot and bounds-elision proofs.
* A final ``return v`` can fall through to the dispatch's named result.
  A nonzero initializer stays in the arm, in its original position.
  When a length initializer is inlined, the final length read stays explicit.

V6 canonical rewrites (each generic and rule-checked):

* Reduction expressions: a top-level accumulator declaration (zero, or
  an entry-safe initializer for ``max``) immediately followed by one
  loop whose body ends in the accumulator update (``v++``/``v += 1``
  under an optional guard for ``count``, ``v += E`` for ``sum``,
  ``v max= E`` for ``max(seed)``), nested loops flattened into chained
  clauses, and a final ``return v``, becomes the single reduction
  expression ``sum``/``count``/``max(seed)`` with the pre-update body
  statements kept verbatim and the update operand as the tail. The
  accumulator name must have no other store or load anywhere in the
  kernel, clause variables must not be read after the loop, a
  materialized inner accumulator must not be loaded inside its own
  loop, and a nonzero ``count`` seed of at most one moves to a final
  add only over one clause with at most ``Int.max`` visits, so no iteration, evaluation order, or
  trap changes: the parser desugars reductions to the same checked
  loops, compound assignments, and bounds checks. Substituting a
  reduction into the return expression is used only when the single
  accumulator load is evaluated first and unconditionally there;
  otherwise (multiple reads, or a load behind earlier trapping
  subexpressions, short-circuit guards, or ternary branches) the
  reduction is materialized into the accumulator at the loop's own
  position, where its traps precede the return expression's. Per SPEC 12.4 a reduction guard
  shields the entire body (preceding statements included), so a guard
  is emitted only when the original ``if`` wrapped the pre-statements
  and the update together. When the pre-statements sit outside the
  update's ``if`` they run every iteration and the predicate folds into
  the tail instead (``count`` tail = predicate, ``sum`` tail =
  ``G ? E : 0``); a ``max`` update in that shape folds to ``G ? E : seed``
  only with an entry-safe seed (V7 below), and any decrement
  accumulator (``v -= E``: ``init - sum(...)`` reorders the checked
  subtractions and can miss an overflow trap), stays an ordinary loop.
  Descending searches keep their original order and early exit: the
  border kernel's descending search is not reversed into an ascending
  ``max`` scan (its inner prefix condition becomes an ``all`` test, V7),
  and an accumulator update
  followed by trailing body statements is never hoisted ahead of them
  (that would reorder traps).
* Ternary conditional: a block ending ``if G { return A } return B``
  (or the ``else`` form) becomes ``return G?A:B``, and
  ``if G { v = A } else { v = B }`` becomes ``v = G?A:B``. The
  condition and branches evaluate in exactly the original order.
* Checked absolute value: ``if E < 0 { v -= E } else { v += E }``
  (and the mirrored ``>`` form) becomes ``v += E.abs()`` only when
  ``E`` is AST-identical in all three places, evaluates once exactly
  as the checked comparison evaluated it first, and is provably
  greater than ``Int.min`` over byte/literal arithmetic (``v -=
  Int.min`` is in range for ``v < 0``, so ``.abs()`` would otherwise
  add a trap). For a return of ``x<0?-x:x``, the checked negation
  itself traps at ``Int.min``, so ``x.abs()`` preserves that trap.
  Both forms exclude aliases emitted as ``#s``.
* In an adjacent pair ``x:=E; v+=F(x)`` (also other compound updates),
  inline an arithmetic temporary with exactly one store and one load
  only when that load is unconditional and precedes every potentially
  trapping part of ``F``. The update target must be a simple name.
* Containment: ``E >= LO && E <= HI`` becomes ``E in LO to HI`` (and
  ``E >= LO && E < HI`` becomes ``E in LO..HI``) when both comparisons
  share the identical left operand ``E``. The desugaring binds ``E``
  once, so evaluation order, short-circuiting, and every trap are
  preserved. ``to`` is the existing inclusive-range spelling (the
  identical range node as ``..=``); it is used only in containment,
  where the parser takes a range-end operand after it, and only when
  no rendered operand is the bare contextual name ``to``. A
  disjunction of equality tests of one name against three or more
  distinct integer literals becomes ``x in [a, b, c]``.
* Driver dispatch: ``main`` chooses the argument type with one
  ``match`` on the manifest index. One loop calls the appropriate
  dispatch (``run_num`` or ``run_txt``) once per argument.
* Tail-of-scope ``:`` bodies: a control statement (``if``/``while``/
  ``for``) that is the final statement of its enclosing short-function,
  ``:`` or ``{}`` scope and has a multi-statement body emits
  ``header:stmt stmt`` instead of ``header {stmt stmt}``. The colon
  body runs to the end of the enclosing scope (the closing brace or
  the end of the kernel line), which is exactly the braced statements;
  an ``if`` then-body stops before ``else`` as the grammar requires.

V7 canonical rewrites (each generic and rule-checked):

* Outside-guard ``max`` tail fold: an accumulator update under a trailing
  ``if G`` whose pre-statements sit outside the ``if`` (the V6 shape that
  stayed an ordinary loop for ``max``) becomes the tail ``G ? E : seed``
  once the caller supplies the reduction seed and it is entry-safe (an
  in-range literal, ``n``, ``#s``, or ``-literal``; parameters are never
  assigned in a tree, so the fallback re-evaluates to the same value and
  cannot trap). The accumulator starts at the seed and ``max`` only
  raises it, so folding the seed in on guard-false iterations is a no-op;
  ``E`` is still evaluated only when ``G`` holds, after the
  pre-statements, exactly as the ``if`` did.
* Prefix search as ``all`` test: ``j = INIT; while j < B && P { j++ };
  if j == B { return A }`` in one statement list becomes
  ``if (all j=INIT..B: P) return A`` when ``INIT <= B`` is structurally
  proved (identical bounds, signed-literal bounds, a zero start against
  ``len(s)``, the enclosing counted-loop variable against its own bound,
  or a literal start against a ``name > lit``/``name >= lit`` conjunct of
  the enclosing ``while`` test) with no store to the compared names since
  that loop was entered -- entering a loop body replaces the proof
  context, so facts from before the loop can never go stale at a
  backedge. ``j`` is stored only by the declaration and the increment
  and read only by the two tests. The same whole-tree privacy check
  applies to a prefix folded into a sum, count or nested ``all``/``any``:
  an enclosing loop's initializer can read the previous scan's final
  counter. No reduction occurs in INIT/bound/``P``. The
  ``all`` clause evaluates INIT then the bound snapshot, exactly the
  declaration then the first ``while`` test, and evaluates ``P`` for the
  same indices in the same order until it first fails or the bound is
  reached; the empty range (``INIT == B``) matches the ``while`` exiting
  immediately with ``j == B``. The parenthesized reduction test stops
  the colon tail before the ``return``.

V4 canonical rewrites (each generic and rule-checked):

* Explicit loops emit the ``for pat = iter`` spelling (``for i=#s``,
  ``for x=s``, ``for i,x=s``, ``for i=1..=n``), the same AST node as
  ``for pat in iter``. Standalone short functions are also supported
  for differential checks of the original and rewritten trees.
* When the default dispatch iteration is used, a single statement
  like ``for total+=x`` can follow ``for`` directly. Keep a delimiter
  for ordinary assignments, which resemble bindings, and for any
  possible named clause. Counter ``while`` retains its separator.
  A single nested control (``if``/``while``/``for``) can likewise
  follow an explicit implicit suffix (a range or a named span)
  directly: a keyword-led body cannot be mistaken for a clause
  binding, and ``block`` has already excluded dangling-``else``
  capture. A subscript assignment/update can follow a suffix ending
  in an omitted-bound ``..``/``..=`` directly, with no space (the
  formatter's spelling); after an explicit bound the parser reads a
  following statement as part of the header, so those bodies keep
  braces.

Further checks for stores, byte loads and reductions:

* Adjacent zero-fill store: ``table[K] = 0`` (literal ``0 <= K <= 256``)
  immediately after the ``var table[257]`` declaration is dropped. The
  declaration zero-fills every cell on every call and there is no
  intervening statement at all -- no rebind, store, or aliasing write
  can have changed ``table[K]`` -- and a literal in-range index cannot
  trap. Stores after any intervening statement are kept.
* Biased byte temp: a counted loop whose first statement binds
  ``x := s[i] - C`` (or ``+ C``, literal ``0 <= C <= 255``) converts to
  the indexed/direct byte loop with every remaining load of ``x``
  replaced by ``elem - C`` (resp. ``elem + C``), under the same gates
  as the exact ``x := s[i]`` form: ``x`` must never be read after the
  loop and never stored to/bound/``min=``/``max=``-assigned in the
  remaining body. The bias on a byte value (0..255) cannot trap, so
  moving it from the definition point to each use point preserves
  every trap outcome.
* A reduction can replace a single, unconditional accumulator load in
  the following ``return``. Earlier operands must be unable to trap or
  observe any store made by the loop. Later operands can read the final
  values of the loop's other variables, except clause bindings. Keep
  the result in a local when it contributes to a subscript.

The driver borrows argv through ``ArgView`` to avoid copying text. An invalid
or missing selector exits without output. A ``match`` before the argument
loop chooses which inputs to parse. Only numbers are parsed, once per input
(defaulting to zero on a parse error). A 1024-byte ``StackBufWriter`` batches
output to reduce write calls. It flushes when full and on successful exit;
a panic can discard earlier lines still in the buffer.

Build with the documented ``sweat build --release --strip`` mode. The
additional ``--forbid-unsafe`` enforces safe source, ``--no-cache``
ensures a fresh build, and ``--human`` selects human-readable compiler
diagnostics. None of these selects a code generation optimization.

The supported trees have integer variables and Boolean conditions. Invalid
bindings and reads of undeclared names are rejected.
"""
from __future__ import annotations

import ast
import collections
import copy
import itertools
import re

from ..cases import NUMERIC, TASKS
from ..emit import body
from . import step

NOTE = "Self-hosted zero-libc native compiler (`--release --strip`, static PIE). Checked 64-bit Int, zero unsafe."
SOURCE, LICENSE, TOOL = "https://github.com/taserob/sweat-lang", "MIT", "bin/sweat"
NAME, KEY, VERSION, REVISION, DIGEST = "Sweat", "sweat", "1.3.0", "3a7aed332f208891ebef89d23f962d6785de5083", "ae680904ca340a1e9a3148eb68fc230b734c081f7568c155761c053a59244ee6"
ARTIFACT, LAUNCH, RUN_ENV = "suite", ["./suite"], {}
INT_MIN, INT_MAX = -(2**63), 2**63 - 1
INT_MIN_LITERAL = 2**63
# A bare read next to another statement (e.g. `v=sum for ...`) can
# introduce a reduction or operator. Keep these names as ordinary values.
CONTEXTUAL_NAMES = frozenset("""
sum product count min max argmin argmax all any find streak chain steps
bisect pack at by to divides flag handle comptime perform
""".split())
# Sweat keywords, the discard pattern and the tree's only builtin.
RESERVED_BINDINGS = frozenset("""
as assert async break const continue default defer dyn effect else ensures enum
example export extern fail fails fn for if impl in inout io let loop match
module pass pkg pub ref requires resource return scope select self Self spawn
struct test trait type unsafe use var where while with true false _ len
""".split())
OPS = {
    ast.Add: "+", ast.Sub: "-", ast.Mult: "*", ast.FloorDiv: "/", ast.Mod: "%",
    ast.Eq: "==", ast.NotEq: "!=", ast.Lt: "<", ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">=",
    ast.And: "&&", ast.Or: "||",
}
LEVEL = {
    ast.Or: 1, ast.And: 2,
    ast.Eq: 3, ast.NotEq: 3, ast.Lt: 3, ast.LtE: 3, ast.Gt: 3, ast.GtE: 3,
    ast.Add: 4, ast.Sub: 4, ast.Mult: 5, ast.FloorDiv: 5, ast.Mod: 5,
}
UNARY, ATOM = 6, 7
BIN_OPS = (ast.Add, ast.Sub, ast.Mult, ast.FloorDiv, ast.Mod)
CMP_OPS = (ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE)


def _is_int(v):
    return type(v) is int


def _in_range(v):
    return INT_MIN <= v <= INT_MAX


def _lit(n, value=None):
    return (isinstance(n, ast.Constant) and _is_int(n.value) and _in_range(n.value)
            and (value is None or n.value == value))


def _is_int_min_literal(n):
    """True for the literal ``-9223372036854775808`` (USub of out-of-range 2**63)."""
    return (isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.USub)
            and isinstance(n.operand, ast.Constant) and _is_int(n.operand.value)
            and n.operand.value == INT_MIN_LITERAL)


def _is_len_s(n):
    return (isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "len"
            and len(n.args) == 1 and not n.keywords and isinstance(n.args[0], ast.Name)
            and n.args[0].id == "s")


# --- validation: accept only the documented shared-tree language ---

def validate_tree(nodes, task=None):
    """Reject unsupported shapes; when ``task`` is given, enforce its input."""
    numeric = task in NUMERIC if task is not None else None
    table_declared = False
    assigned = _assigned_names(nodes)
    for name in assigned:
        if not (name.isascii() and name.isidentifier()) or name in RESERVED_BINDINGS:
            raise ValueError(f"unsupported variable name: {name}")

    def check_expr(e, *, condition=False):
        if e is None:
            raise ValueError("missing expression")
        if isinstance(e, (ast.BoolOp, ast.Compare)) != condition:
            raise ValueError("expected Bool condition" if condition else "expected Int value")
        if isinstance(e, ast.Constant):
            if not _is_int(e.value):
                raise ValueError("non-integer constant")
            if not _in_range(e.value):
                raise ValueError("integer constant out of range")
            return
        if isinstance(e, ast.Name):
            if e.id == "table":
                raise ValueError("table must be indexed")
            if e.id == "s":
                raise ValueError("s must be indexed or passed to len")
            if numeric is False and e.id == "n":
                raise ValueError("numeric input in text task")
            if e.id != "n" and e.id not in assigned:
                raise ValueError(f"unbound name: {e.id}")
            return
        if isinstance(e, ast.Call):
            if not _is_len_s(e):
                raise ValueError("unsupported call")
            if numeric:
                raise ValueError("len(s) in numeric task")
            return
        if isinstance(e, ast.Subscript):
            if not (isinstance(e.value, ast.Name) and e.value.id in ("s", "table")):
                raise ValueError("unsupported subscript")
            if e.value.id == "s":
                if numeric:
                    raise ValueError("s[...] in numeric task")
            elif not table_declared:
                raise ValueError("table used before declaration")
            check_expr(e.slice)
            return
        if isinstance(e, ast.UnaryOp):
            if not isinstance(e.op, ast.USub):
                raise ValueError("unsupported unary")
            if _is_int_min_literal(e):
                return
            check_expr(e.operand)
            return
        if isinstance(e, ast.BinOp):
            if type(e.op) not in BIN_OPS:
                raise ValueError("unsupported binary")
            check_expr(e.left)
            check_expr(e.right)
            return
        if isinstance(e, ast.BoolOp):
            if type(e.op) not in (ast.And, ast.Or):
                raise ValueError("unsupported bool")
            for value in e.values:
                check_expr(value, condition=True)
            return
        if isinstance(e, ast.Compare):
            if len(e.ops) != 1 or type(e.ops[0]) not in CMP_OPS:
                raise ValueError("unsupported compare")
            check_expr(e.left)
            check_expr(e.comparators[0])
            return
        raise ValueError("unsupported expression")

    def check_place(t):
        if not (isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name)
                and t.value.id == "table"):
            raise ValueError("only table elements are mutable")
        if not table_declared:
            raise ValueError("table used before declaration")
        check_expr(t.slice)

    def check_stmt(n, top):
        nonlocal table_declared
        if isinstance(n, ast.Assign):
            if len(n.targets) != 1:
                raise ValueError("multiple targets")
            t = n.targets[0]
            if isinstance(t, ast.Name):
                if t.id == "table":
                    if not top:
                        raise ValueError("table declaration must be top-level")
                    if table_declared:
                        raise ValueError("multiple table declarations")
                    if not (isinstance(n.value, ast.BinOp) and isinstance(n.value.op, ast.Mult)
                            and isinstance(n.value.left, ast.List)
                            and len(n.value.left.elts) == 1
                            and _lit(n.value.left.elts[0], 0) and _lit(n.value.right, 257)):
                        raise ValueError("bad table declaration")
                    table_declared = True
                elif t.id in ("n", "s"):
                    raise ValueError("cannot assign to input parameter")
                else:
                    check_expr(n.value)
            elif isinstance(t, ast.Subscript):
                check_place(t)
                check_expr(n.value)
            else:
                raise ValueError("unsupported assignment target")
        elif isinstance(n, ast.AugAssign):
            if type(n.op) not in BIN_OPS:
                raise ValueError("unsupported augmented operator")
            if isinstance(n.target, ast.Name):
                if n.target.id == "table":
                    raise ValueError("table augmented")
                if n.target.id in ("n", "s"):
                    raise ValueError("cannot assign to input parameter")
            elif isinstance(n.target, ast.Subscript):
                check_place(n.target)
            else:
                raise ValueError("unsupported augmented target")
            check_expr(n.value)
        elif isinstance(n, ast.If):
            check_expr(n.test, condition=True)
            for child in n.body:
                check_stmt(child, False)
            for child in n.orelse:
                check_stmt(child, False)
        elif isinstance(n, ast.While):
            if n.orelse:
                raise ValueError("while-else is not supported")
            check_expr(n.test, condition=True)
            for child in n.body:
                check_stmt(child, False)
        elif isinstance(n, ast.Return):
            if n.value is None:
                raise ValueError("bare return")
            check_expr(n.value)
        else:
            raise ValueError("unsupported statement")

    for node in nodes:
        check_stmt(node, True)


# --- AST helpers ---

def _children(node):
    """Walk both Python AST fields and our rewritten namedtuple fields.

    ast.iter_child_nodes silently skips a rewritten statement in a body
    list, and a rewritten expression in an otherwise ordinary AST node.
    """
    if isinstance(node, ast.AST):
        fields = (value for _, value in ast.iter_fields(node))
    elif isinstance(node, tuple) and hasattr(node, "_fields"):
        fields = node
    else:
        return
    for field in fields:
        for item in field if isinstance(field, list) else (field,):
            if isinstance(item, ast.AST) or (isinstance(item, tuple) and hasattr(item, "_fields")):
                yield item


def _walk_nodes(node):
    yield node
    for child in _children(node):
        yield from _walk_nodes(child)


def _names(n, ctx=None):
    return set() if n is None else {
        x.id for x in _walk_nodes(n)
        if isinstance(x, ast.Name) and (ctx is None or isinstance(x.ctx, ctx))
    }


def _assigned_names(ns):
    return _names(ast.Module(body=ns, type_ignores=[]), ast.Store)


def _is_pure(e, assigned, var):
    if isinstance(e, ast.Constant):
        return _is_int(e.value) and _in_range(e.value)
    if isinstance(e, ast.Name):
        return e.id != var and e.id not in assigned
    if isinstance(e, ast.Call):
        return _is_len_s(e) and "s" not in assigned
    if isinstance(e, ast.UnaryOp):
        if _is_int_min_literal(e):
            return True
        return isinstance(e.op, ast.USub) and _is_pure(e.operand, assigned, var)
    if isinstance(e, ast.BinOp):
        return _is_pure(e.left, assigned, var) and _is_pure(e.right, assigned, var)
    if isinstance(e, ast.BoolOp):
        return all(_is_pure(x, assigned, var) for x in e.values)
    if isinstance(e, ast.Compare):
        return _is_pure(e.left, assigned, var) and all(
            _is_pure(x, assigned, var) for x in e.comparators)
    return False


def _is_atom(e):
    return _lit(e) or isinstance(e, ast.Name) or _is_len_s(e)


# --- structured liveness: old loop value must be dead after the loop ---

def _live_after_loop(nodes, target, var):
    reads = lambda e: _names(e, ast.Load)

    def before_list(ss, live):
        for st in reversed(ss):
            live = before(st, live)
        return live

    def before(st, live):
        if isinstance(st, ast.Return):
            return reads(st.value)
        if isinstance(st, ast.Assign):
            r, d = reads(st.value), set()
            for t in st.targets:
                r |= reads(t)
                d |= _names(t, ast.Store)
            return (live - d) | r
        if isinstance(st, ast.AugAssign):
            return ((live - _names(st.target, ast.Store)) | reads(st.value)
                    | reads(st.target)
                    | ({st.target.id} if isinstance(st.target, ast.Name) else set()))
        if isinstance(st, ast.If):
            return reads(st.test) | before_list(st.body, live) | before_list(st.orelse, live)
        if isinstance(st, ast.While):
            exit_live = before_list(st.orelse, live) if st.orelse else live
            head = reads(st.test) | exit_live
            while (new := head | before_list(st.body, head)) != head:
                head = new
            if st is target:
                result[0] = exit_live
            return head
        names = _names(st)
        return (live - names) | names

    result = [set()]
    before_list(nodes, set())
    return var in result[0]


# --- definitions, checked-trap evaluator, integer bounds, definite exits ---

def _top_level_definitions(nodes):
    uses = collections.defaultdict(list)
    for st in ast.walk(ast.Module(body=nodes, type_ignores=[])):
        if isinstance(st, ast.Assign):
            for t in st.targets:
                if isinstance(t, ast.Name):
                    uses[t.id].append(("assign", st))
        elif isinstance(st, ast.AugAssign) and isinstance(st.target, ast.Name):
            uses[st.target.id].append(("aug", st))
    top = {id(st): i for i, st in enumerate(nodes)}
    return {
        n: (top[id(e[0][1])], e[0][1].value) for n, e in uses.items()
        if len(e) == 1 and e[0][0] == "assign" and id(e[0][1]) in top
        and isinstance(e[0][1], ast.Assign) and len(e[0][1].targets) == 1
        and isinstance(e[0][1].targets[0], ast.Name) and e[0][1].targets[0].id == n
    }


def _trunc_div(a, b):
    if b == 0 or (a == INT_MIN and b == -1):
        return None
    return -(abs(a) // abs(b)) if (a < 0) != (b < 0) else abs(a) // abs(b)


def _trunc_mod(a, b):
    q = _trunc_div(a, b)
    return None if q is None else a - q * b


_BIN_EVAL = {
    ast.Add: lambda a, b: a + b, ast.Sub: lambda a, b: a - b,
    ast.Mult: lambda a, b: a * b, ast.FloorDiv: _trunc_div, ast.Mod: _trunc_mod,
}
_CMP_EVAL = {
    ast.Eq: lambda a, b: a == b, ast.NotEq: lambda a, b: a != b,
    ast.Lt: lambda a, b: a < b, ast.LtE: lambda a, b: a <= b,
    ast.Gt: lambda a, b: a > b, ast.GtE: lambda a, b: a >= b,
}
TRAP = object()


def _evaluate_expression(e, env):
    if _is_int_min_literal(e):
        return INT_MIN
    if isinstance(e, ast.Constant):
        return (e.value if _in_range(e.value) else TRAP) if _is_int(e.value) else None
    if isinstance(e, ast.Name):
        return env.get(e.id)
    if isinstance(e, ast.UnaryOp):
        v = _evaluate_expression(e.operand, env) if isinstance(e.op, ast.USub) else None
        return TRAP if v is TRAP else ((TRAP if v == INT_MIN else -v) if _is_int(v) else None)
    if isinstance(e, ast.BinOp):
        a, b = _evaluate_expression(e.left, env), _evaluate_expression(e.right, env)
        op = _BIN_EVAL.get(type(e.op))
        if a is TRAP or b is TRAP:
            return TRAP
        if op is None or not (_is_int(a) and _is_int(b)):
            return None
        r = op(a, b)
        return TRAP if r is None or not _in_range(r) else r
    if isinstance(e, ast.Compare):
        a, b = _evaluate_expression(e.left, env), _evaluate_expression(e.comparators[0], env)
        op = _CMP_EVAL.get(type(e.ops[0])) if len(e.ops) == 1 else None
        return TRAP if a is TRAP or b is TRAP else (
            op(a, b) if op and _is_int(a) and _is_int(b) else None)
    if isinstance(e, ast.Subscript):
        i = _evaluate_expression(e.slice, env)
        if i is TRAP:
            return TRAP
        if (_is_int(i) and isinstance(e.value, ast.Name) and e.value.id == "table"
                and not 0 <= i < 257):
            return TRAP
    return None


def _sequence_exits(ss, env, structural_ids):
    for st in ss:
        if isinstance(st, ast.Return):
            return True
        if isinstance(st, ast.Assign):
            v = _evaluate_expression(st.value, env)
            if v is TRAP or any(
                isinstance(t, ast.Subscript) and _evaluate_expression(t, env) is TRAP
                for t in st.targets
            ):
                return True
            if len(st.targets) == 1 and isinstance(st.targets[0], ast.Name):
                if _is_int(v):
                    env[st.targets[0].id] = v
                else:
                    env.pop(st.targets[0].id, None)
            else:
                env.clear()
        elif isinstance(st, ast.While):
            c = _evaluate_expression(st.test, env)
            if c is TRAP or (
                c is True and _sequence_exits(
                    st.body[:-1] if id(st) in structural_ids else st.body,
                    dict(env), structural_ids)
            ):
                return True
            env.clear()
        else:
            env.clear()
    return False


def _body_dominates_exit(body, var, bound, structural_ids):
    env = {var: INT_MAX}
    if isinstance(bound, ast.Name):
        env[bound.id] = INT_MAX
    return _sequence_exits(body, env, structural_ids)


def _upper_bound(e, definitions, limit, seen=()):
    if _lit(e):
        return e.value
    if isinstance(e, ast.Name):
        if e.id in definitions and e.id not in seen and definitions[e.id][0] < limit:
            i, rhs = definitions[e.id]
            return _upper_bound(rhs, definitions, i, seen + (e.id,))
        return INT_MAX
    if isinstance(e, ast.BinOp):
        if isinstance(e.op, ast.FloorDiv) and _lit(e.right) and e.right.value > 0:
            return (_upper_bound(e.left, definitions, limit, seen)
                    if e.right.value == 1 else INT_MAX // e.right.value)
        if isinstance(e.op, ast.Sub):
            if _lit(e.right) and e.right.value >= 0:
                return max(INT_MIN, _upper_bound(e.left, definitions, limit, seen)
                           - e.right.value)
            r, r_def = e.right, None
            if isinstance(r, ast.Name) and r.id in definitions and r.id not in seen:
                i, rhs = definitions[r.id]
                if i < limit:
                    r, r_def = rhs, i
            if (r_def is not None and isinstance(e.left, ast.Name)
                    and e.left.id in definitions and definitions[e.left.id][0] < r_def
                    and isinstance(r, ast.BinOp) and isinstance(r.op, ast.FloorDiv)
                    and _lit(r.right) and r.right.value > 1
                    and _same_ast(e.left, r.left)):
                u = _upper_bound(e.left, definitions, limit, seen)
                q = _trunc_div(u, r.right.value)
                if q is not None:
                    return max(INT_MIN, u - q)
    return INT_MAX


# --- AST equality and compound assignment ---

def _same_ast(a, b):
    return ast.unparse(a) == ast.unparse(b)


def _compound_assign(st):
    if not (isinstance(st, ast.Assign) and len(st.targets) == 1):
        return None
    t, v = st.targets[0], st.value
    if not (isinstance(t, ast.Name) or
            (isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name)
             and t.value.id == "table" and _is_atom(t.slice))):
        return None
    if not (isinstance(v, ast.BinOp) and type(v.op) in BIN_OPS
            and _same_ast(t, v.left) and _is_pure(v.right, set(), None)):
        return None
    return ast.AugAssign(target=t, op=v.op, value=v.right)


# --- trap-exact `v min= E` / `v max= E` rewrite ---

MinMaxAssign = collections.namedtuple("MinMaxAssign", "target value is_min")


def _min_max_cmp(cmp_node, name, value):
    """``"min"``/``"max"`` if ``cmp_node`` compares ``value`` against ``name``
    so that assigning ``value`` under it is exactly ``name min=/max= value``."""
    if not (isinstance(cmp_node, ast.Compare) and len(cmp_node.ops) == 1):
        return None
    if isinstance(value, ast.Name) and value.id == name:
        return None
    op = type(cmp_node.ops[0])
    left, right = cmp_node.left, cmp_node.comparators[0]
    target_left = isinstance(left, ast.Name) and left.id == name
    target_right = isinstance(right, ast.Name) and right.id == name
    if _same_ast(left, value) and target_right:
        if op in (ast.Lt, ast.LtE):
            return "min"
        if op in (ast.Gt, ast.GtE):
            return "max"
    if target_left and _same_ast(right, value):
        if op in (ast.Gt, ast.GtE):
            return "min"
        if op in (ast.Lt, ast.LtE):
            return "max"
    return None


def _minmax_rewrite(st, declared):
    """Rewrite a single-assignment ``if`` to ``MinMaxAssign`` when exact.

    Unguarded comparisons drop the ``if`` entirely. For a guarded
    ``and`` test only the last conjunct (the min/max comparison) is
    absorbed, leaving the remaining conjuncts as the ``if`` test so
    ``value`` is evaluated only after they all hold, as before.
    """
    if st.orelse or len(st.body) != 1:
        return None
    stmt = st.body[0]
    if not (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)):
        return None
    name = stmt.targets[0].id
    if name in ("table", "n", "s") or name in CONTEXTUAL_NAMES or name not in declared:
        return None
    kind = _min_max_cmp(st.test, name, stmt.value)
    if kind is not None:
        return MinMaxAssign(stmt.targets[0], stmt.value, kind == "min")
    if (isinstance(st.test, ast.BoolOp) and isinstance(st.test.op, ast.And)
            and len(st.test.values) >= 2):
        kind = _min_max_cmp(st.test.values[-1], name, stmt.value)
        if kind is not None:
            rest = st.test.values[:-1]
            test = rest[0] if len(rest) == 1 else ast.BoolOp(op=ast.And(), values=rest)
            return ast.If(test=test,
                          body=[MinMaxAssign(stmt.targets[0], stmt.value,
                                             kind == "min")],
                          orelse=[])
    return None


# --- loop analysis and rewrite ---

ForRange = collections.namedtuple("ForRange", "var init bound inclusive body step",
                                   defaults=[1])
ByteFor = collections.namedtuple("ByteFor", "var body")
IndexedFor = collections.namedtuple("IndexedFor", "index elem body")
Reduction = collections.namedtuple("Reduction", "kind clauses guard pre tail seed")
Tern = collections.namedtuple("Tern", "test then els")
AbsE = collections.namedtuple("AbsE", "inner")
LoopCandidate = collections.namedtuple(
    "LoopCandidate",
    "var init bound inclusive body decl_node while_node loop_top offset rule step",
    defaults=["", 1],
)
Analysis = collections.namedtuple("Analysis", "candidates skipped_declarations")


def _statement_lists(nodes, top=None):
    for i, n in enumerate(nodes):
        t = i if top is None else top
        yield nodes, i, n, t
        if isinstance(n, ast.If):
            yield from _statement_lists(n.body, t)
            yield from _statement_lists(n.orelse, t)
        elif isinstance(n, ast.While):
            yield from _statement_lists(n.body, t)


def _find_declaration(parent, i, var):
    for j in range(i - 1, -1, -1):
        st = parent[j]
        if var in _names(st):
            return ((j, st) if (isinstance(st, ast.Assign) and len(st.targets) == 1
                                and isinstance(st.targets[0], ast.Name)
                                and st.targets[0].id == var and var not in _names(st.value))
                    else (None, None))
    return None, None


def _parse_offset(c):
    if not (isinstance(c, ast.Compare) and len(c.ops) == 1
            and isinstance(c.ops[0], ast.Lt) and isinstance(c.left, ast.BinOp)
            and isinstance(c.left.op, ast.Add)):
        return None
    l, r = c.left.left, c.left.right
    if isinstance(l, ast.Name) and _lit(r):
        return l.id, r, c.comparators[0]
    if isinstance(r, ast.Name) and _lit(l):
        return r.id, l, c.comparators[0]
    return None


def _offset_bound_safe(bound, inc, init, step, defs, loop_top):
    if not (0 < inc.value <= INT_MAX and _lit(init) and _in_range(init.value + inc.value)):
        return False
    if _lit(bound):
        # The last successful test has i + inc <= bound - 1. Even when
        # i + step fits, the next i + inc can overshoot bound by step - 1.
        return _in_range(bound.value - inc.value) and bound.value - 1 + step <= INT_MAX
    return _bound_is_len_s(bound, defs, loop_top)


def analyze_tree(nodes):
    defs = _top_level_definitions(nodes)
    structural = []
    for parent, i, n, loop_top in _statement_lists(nodes):
        if not isinstance(n, ast.While) or n.orelse:
            continue
        off = _parse_offset(n.test)
        if off:
            var, inc, bound, inclusive = *off, False
        elif (isinstance(n.test, ast.Compare) and len(n.test.ops) == 1
              and isinstance(n.test.left, ast.Name)
              and isinstance(n.test.ops[0], (ast.Lt, ast.LtE))):
            var, bound, inc, inclusive = (
                n.test.left.id, n.test.comparators[0], None,
                isinstance(n.test.ops[0], ast.LtE))
        else:
            continue
        body = n.body
        if not body or not (
            isinstance(body[-1], ast.AugAssign)
            and isinstance(body[-1].target, ast.Name)
            and body[-1].target.id == var
            and isinstance(body[-1].op, ast.Add)
            and (_lit(body[-1].value, 1) or _lit(body[-1].value, 2))
        ):
            continue
        step = body[-1].value.value
        if any(
            isinstance(x, (ast.Break, ast.Continue))
            or (isinstance(x, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == var for t in x.targets))
            or (isinstance(x, ast.AugAssign) and isinstance(x.target, ast.Name)
                and x.target.id == var)
            or isinstance(x, ast.For)
            for st in body[:-1] for x in ast.walk(st)
        ):
            continue
        di, decl = _find_declaration(parent, i, var)
        if di is None:
            continue
        assigned = _assigned_names(body)
        if (var in _names(bound) or not _is_pure(bound, assigned, var)
                or var in _names(decl.value) or not _is_pure(decl.value, set(), var)):
            continue
        between = parent[di + 1:i]
        if between and (not _is_atom(decl.value)
                        or _names(decl.value) & _assigned_names(between)):
            continue
        if off is not None:
            if not _offset_bound_safe(bound, inc, decl.value, step, defs, loop_top):
                continue
            bound = ast.BinOp(left=bound, op=ast.Sub(), right=ast.Constant(inc.value))
        if _live_after_loop(nodes, n, var):
            continue
        structural.append(LoopCandidate(
            var, decl.value, bound, inclusive, body[:-1], decl, n, loop_top,
            off is not None, "", step))
    structural_ids = {id(c.while_node) for c in structural}
    candidates, skipped = [], set()
    for c in structural:
        if c.inclusive:
            b = c.bound
            rule = (
                "inclusive_literal" if _lit(b) and b.value < INT_MAX else
                "inclusive_bound_lt_intmax" if _upper_bound(b, defs, c.loop_top) < INT_MAX else
                "inclusive_body_dominates_exit"
                if _body_dominates_exit(c.body, c.var, b, structural_ids) else None
            )
            if rule is None:
                continue
        else:
            rule = "offset" if c.offset else "simple"
        if c.step == 2 and not c.offset:
            # The stepped induction must never overflow: an exclusive
            # loop steps from i < B, an inclusive one from i <= B.
            # A `len(s)` bound is the byte length of an actual string,
            # bounded by the same in-range size the counted-loop proofs
            # already rely on, so the +2 step stays in range there too.
            # An exit proof for i == Int.max alone says nothing about
            # an inclusive +2 step from Int.max - 1.
            threshold = INT_MAX - 1 if c.inclusive else INT_MAX
            if (_upper_bound(c.bound, defs, c.loop_top) >= threshold
                    and not _bound_is_len_s(c.bound, defs, c.loop_top)):
                continue
        c = c._replace(rule=rule)
        candidates.append(c)
        skipped.add(id(c.decl_node))
    return Analysis(candidates, skipped)


def _bound_is_len_s(bound, defs, before=None):
    if _is_len_s(bound):
        return True
    return (isinstance(bound, ast.Name) and bound.id in defs
            and (before is None or defs[bound.id][0] < before)
            and _is_len_s(defs[bound.id][1]))


def _binds_name(node, name):
    if isinstance(node, ForRange) and node.var == name:
        return True
    if isinstance(node, ByteFor) and node.var == name:
        return True
    if isinstance(node, IndexedFor) and name in (node.index, node.elem):
        return True
    return False


def _subst_byte(node, var):
    """Replace every ``s[var]`` subscript with the byte binding ``var``."""
    if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) \
            and node.value.id == "s" and isinstance(node.slice, ast.Name) \
            and node.slice.id == var:
        return ast.Name(id=var, ctx=ast.Load())
    if isinstance(node, tuple) and hasattr(node, "_fields"):
        return node._replace(**{
            f: _subst_byte(getattr(node, f), var) for f in node._fields})
    if isinstance(node, ast.AST):
        return type(node)(**{
            f: _subst_byte(v, var) for f, v in ast.iter_fields(node)})
    if isinstance(node, list):
        return [_subst_byte(x, var) for x in node]
    return node


def _byte_rewrite(var, init, bound, body, defs, root=None, while_node=None, loop_top=None):
    """Counted ``len(s)`` loop -> direct byte / indexed loop, when exact.

    The elem-binding form is rejected when ``elem`` is read after the
    loop (a Sweat pattern binding does not outlive the loop, unlike the
    tree's function-scoped variable) or stored to anywhere in the
    remaining body (pattern bindings are immutable, ``E0660``); the
    counted form is the conservative fallback in both cases."""
    if not (_lit(init, 0) and _bound_is_len_s(bound, defs, loop_top)):
        return None
    first = body[0] if body else None
    # Biased first load ``x := s[var] - C`` / ``+ C`` (literal
    # ``0 <= C <= 255``): treat as the exact load plus a bias. A byte
    # (0..255) +/- C with |C| <= 255 cannot trap, so substituting
    # ``elem - C`` (resp. ``+ C``) at the remaining loads preserves
    # every trap. Only with a root loop to prove ``elem`` is dead
    # after the loop (the gates below prove it is never stored to).
    bias = None
    if (isinstance(first, ast.Assign) and isinstance(first.value, ast.BinOp)
            and isinstance(first.value.op, (ast.Sub, ast.Add))
            and isinstance(first.value.left, ast.Subscript)
            and _lit(first.value.right) and 0 <= first.value.right.value <= 255
            and root is not None and while_node is not None):
        bias = (type(first.value.op), first.value.right.value)
        first = copy.copy(first)
        first.value = first.value.left
    if (isinstance(first, ast.Assign) and len(first.targets) == 1
            and isinstance(first.targets[0], ast.Name)
            and first.targets[0].id not in ("s", "table", "n", var)
            and isinstance(first.value, ast.Subscript)
            and isinstance(first.value.value, ast.Name)
            and first.value.value.id == "s"
            and isinstance(first.value.slice, ast.Name)
            and first.value.slice.id == var):
        elem = first.targets[0].id
        rest = body[1:]
        if root is not None and while_node is not None \
                and _live_after_loop(root, while_node, elem):
            return None
        for st in rest:
            for x in _walk_nodes(st):
                if _binds_name(x, elem) \
                        or (isinstance(x, Reduction)
                            and elem in {v for c in x.clauses
                                         for v in _clause_vars(c)}) \
                        or (isinstance(x, MinMaxAssign)
                            and isinstance(x.target, ast.Name)
                            and x.target.id == elem) \
                        or (isinstance(x, ast.Name) and x.id == elem
                            and isinstance(x.ctx, ast.Store)):
                    return None
        if bias is not None:
            bop, cval = bias
            biased = ast.BinOp(left=ast.Name(id=elem, ctx=ast.Load()),
                               op=bop(), right=ast.Constant(value=cval))
            rest = [_subst(st, elem, copy.deepcopy(biased)) for st in rest]
        used = any(isinstance(x, ast.Name) and x.id == var
                   and isinstance(x.ctx, ast.Load)
                   for st in rest for x in _walk_nodes(st))
        used = used or any(isinstance(x, MinMaxAssign)
                           and isinstance(x.target, ast.Name)
                           and x.target.id == var
                           for st in rest for x in _walk_nodes(st))
        if used:
            return IndexedFor(var, elem, rest)
        return ByteFor(elem, rest)
    # `i` read solely as `s[i]`: substitute the byte value for the index.
    bad = False
    for st in body:
        for x in _walk_nodes(st):
            if _binds_name(x, var):
                bad = True
            elif isinstance(x, MinMaxAssign) and isinstance(x.target, ast.Name) \
                    and x.target.id == var:
                bad = True
            elif isinstance(x, ast.Name) and x.id == var \
                    and isinstance(x.ctx, ast.Store):
                bad = True
    if bad:
        return None

    def loads_ok(node):
        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) \
                and node.value.id == "s" and isinstance(node.slice, ast.Name) \
                and node.slice.id == var:
            return True
        if isinstance(node, ast.Name) and node.id == var \
                and isinstance(node.ctx, ast.Load):
            return False
        return all(loads_ok(c) for c in _children(node))

    if all(loads_ok(st) for st in body):
        return ByteFor(var, _subst_byte(body, var))
    return None


# --- V6 canonical rewrites: ternary, abs, reductions ---

def _abs_interval(e):
    """``(lo, hi)`` for ``e`` over byte/literal arithmetic, else ``None``.

    Only expressions whose values stay away from the extremes are
    bounded: literals, ``s[...]`` bytes, and ``+``/``-``/``*`` of those.
    Names, ``len(s)`` (``#s`` has no ``.abs()`` method), and ``table``
    reads are unbounded for this proof."""
    if _lit(e):
        return e.value, e.value
    if isinstance(e, ast.Subscript) and isinstance(e.value, ast.Name) \
            and e.value.id == "s":
        return 0, 255
    if isinstance(e, ast.UnaryOp) and isinstance(e.op, ast.USub):
        iv = _abs_interval(e.operand)
        return None if iv is None else -iv[1], -iv[0]
    if isinstance(e, ast.BinOp) and isinstance(e.op, (ast.Add, ast.Sub, ast.Mult)):
        x, y = _abs_interval(e.left), _abs_interval(e.right)
        if x is None or y is None:
            return None
        if isinstance(e.op, ast.Add):
            return x[0] + y[0], x[1] + y[1]
        if isinstance(e.op, ast.Sub):
            return x[0] - y[1], x[1] - y[0]
        products = (x[0] * y[0], x[0] * y[1], x[1] * y[0], x[1] * y[1])
        return min(products), max(products)
    return None


def _name_abs_interval(name, root):
    """Interval for a name whose only store in the whole tree is one
    assignment with a bounded value: every runtime value is then the
    hoisted zero or that assignment's value."""
    values = []
    for node in ast.walk(ast.Module(body=root, type_ignores=[])):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 \
                and isinstance(node.targets[0], ast.Name) \
                and node.targets[0].id == name:
            values.append(node.value)
        elif isinstance(node, ast.AugAssign) \
                and isinstance(node.target, ast.Name) \
                and node.target.id == name:
            return None
    if len(values) != 1:
        return None
    return _abs_interval(values[0])


def _abs_rewrite(test, body, orelse, root=None):
    """``if E < 0 { v -= E } else { v += E }`` (or the mirrored ``>``)
    becomes ``v += E.abs()``, only when ``E`` is AST-identical in all
    three places and provably greater than ``Int.min`` (``v -= INT_MIN``
    is in range for ``v < 0``, so an unconditional ``.abs()`` would add
    a trap the original does not have)."""
    if len(body) != 1 or len(orelse) != 1:
        return None
    if not (isinstance(test, ast.Compare) and len(test.ops) == 1
            and _lit(test.comparators[0], 0)):
        return None
    e = test.left
    sub, add = body[0], orelse[0]
    if isinstance(test.ops[0], ast.Gt):
        sub, add = orelse[0], body[0]
    elif not isinstance(test.ops[0], ast.Lt):
        return None
    if not (isinstance(sub, ast.AugAssign) and isinstance(sub.op, ast.Sub)
            and isinstance(add, ast.AugAssign) and isinstance(add.op, ast.Add)
            and isinstance(sub.target, ast.Name)
            and isinstance(add.target, ast.Name)
            and sub.target.id == add.target.id
            and _same_ast(e, sub.value) and _same_ast(e, add.value)):
        return None
    iv = _abs_interval(e)
    if iv is None and root is not None and isinstance(e, ast.Name):
        iv = _name_abs_interval(e.id, root)
    if iv is None or iv[0] <= INT_MIN:
        return None
    return ast.AugAssign(target=sub.target, op=ast.Add(), value=AbsE(e))


def _ternary_rewrite(ss):
    """``if``/``return`` and if-assignment shapes become ``Tern``,
    wherever they appear in the block (evaluation order unchanged)."""
    out = list(ss)
    changed = True
    while changed:
        changed = False
        for i, st in enumerate(out):
            if not isinstance(st, ast.If):
                continue
            if len(st.body) == 1 and len(st.orelse) == 1:
                a, b = st.body[0], st.orelse[0]
                if isinstance(a, ast.Return) and isinstance(b, ast.Return):
                    out[i] = ast.Return(Tern(st.test, a.value, b.value))
                    changed = True
                    break
                if isinstance(a, ast.Assign) and isinstance(b, ast.Assign) \
                        and len(a.targets) == 1 and len(b.targets) == 1 \
                        and isinstance(a.targets[0], ast.Name) \
                        and isinstance(b.targets[0], ast.Name) \
                        and a.targets[0].id == b.targets[0].id:
                    out[i] = ast.Assign(targets=a.targets,
                                         value=Tern(st.test, a.value, b.value))
                    changed = True
                    break
                if isinstance(a, ast.AugAssign) and isinstance(b, ast.AugAssign) \
                        and type(a.op) is type(b.op) \
                        and isinstance(a.target, ast.Name) \
                        and isinstance(b.target, ast.Name) \
                        and a.target.id == b.target.id:
                    out[i] = ast.AugAssign(target=a.target, op=a.op,
                                            value=Tern(st.test, a.value, b.value))
                    changed = True
                    break
            if not st.orelse and len(st.body) == 1 and isinstance(st.body[0], ast.Return) \
                    and i + 1 < len(out) and isinstance(out[i + 1], ast.Return):
                out[i:i + 2] = [ast.Return(Tern(st.test, st.body[0].value,
                                                 out[i + 1].value))]
                changed = True
                break
    return out


def _entry_safe(e):
    """Initializer that may move to function entry / a `max` seed."""
    if _lit(e):
        return True
    if isinstance(e, ast.Name) and e.id == "n":
        return True
    if _is_len_s(e):
        return True
    return (isinstance(e, ast.UnaryOp) and isinstance(e.op, ast.USub)
            and _lit(e.operand))


def _match_update(body, name):
    """Innermost loop body -> (kind, guard, pre, tail) or None.

    A guard taken from an ``if`` wrapping the whole body (pre-statements
    included) stays the reduction guard: under SPEC 12.4 a false guard
    shields the entire body, exactly as the wrapping ``if`` did. A guard
    taken from a trailing ``if`` whose preceding statements sit OUTSIDE
    the ``if`` must not become the reduction guard, because those
    statements run on every iteration in the original loop while a
    reduction guard would skip them. Those forms drop the guard and fold
    the predicate into the tail (``count`` tail = predicate, ``sum`` tail
    = ``G ? E : 0``, both evaluated after the pre-statements, ``E`` only
    when ``G`` holds); a ``max`` update returns the ``max-guard`` marker
    and ``_loop_match`` folds it to ``G ? E : seed`` only with an
    entry-safe seed supplied by the caller. Decrement accumulators
    (``v -= E``) are
    never folded: ``init - sum(...)`` reorders the checked subtractions
    and can miss an overflow trap the sequential form raises."""
    guard = None
    outside = False
    if len(body) == 1 and isinstance(body[0], ast.If) and not body[0].orelse:
        guard, body = body[0].test, body[0].body
    elif body and isinstance(body[-1], ast.If) and not body[-1].orelse \
            and len(body[-1].body) == 1:
        outside = True
        guard = body[-1].test
        body = body[:-1] + body[-1].body
    if not body:
        return None
    last = body[-1]
    pre = body[:-1]
    if isinstance(last, ast.AugAssign) and isinstance(last.target, ast.Name) \
            and last.target.id == name and isinstance(last.op, ast.Add):
        if _lit(last.value, 1):
            if outside:
                return ("count", None, pre, guard)
            if guard is not None and not pre:
                # `if G v++` with no pre-statements is `count ...: G`.
                return ("count", None, [], guard)
            return ("count", guard, pre, ast.Constant(True))
        if name in _names(last.value):
            return None
        if outside:
            return ("sum", None, pre, Tern(guard, last.value, ast.Constant(0)))
        return ("sum", guard, pre, last.value)
    if (isinstance(last, ast.AugAssign) and isinstance(last.target, ast.Name)
            and last.target.id == name and isinstance(last.op, ast.Mult)
            and name not in _names(last.value)):
        if outside:
            return ("product", None, pre, Tern(guard, last.value, ast.Constant(1)))
        return ("product", guard, pre, last.value)
    if isinstance(last, MinMaxAssign) and isinstance(last.target, ast.Name) \
            and last.target.id == name:
        if name in _names(last.value):
            return None
        kind = "min" if last.is_min else "max"
        if outside:
            return (kind + "-guard", guard, pre, last.value)
        return (kind, guard, pre, last.value)
    return None


_NEG_OPS = {ast.Eq: ast.NotEq, ast.NotEq: ast.Eq, ast.Lt: ast.GtE,
            ast.LtE: ast.Gt, ast.Gt: ast.LtE, ast.GtE: ast.Lt}


def _negate(e):
    """Logical negation pushed to comparisons (De Morgan, op flips)."""
    if isinstance(e, ast.Compare) and len(e.ops) == 1:
        return ast.Compare(left=e.left, ops=[_NEG_OPS[type(e.ops[0])]()],
                           comparators=e.comparators)
    if isinstance(e, ast.BoolOp):
        dual = ast.Or if isinstance(e.op, ast.And) else ast.And
        return ast.BoolOp(op=dual(), values=[_negate(v) for v in e.values])
    if isinstance(e, ast.UnaryOp) and isinstance(e.op, ast.Not):
        return e.operand
    return ast.UnaryOp(op=ast.Not(), operand=e)


def _private_scan(body, root):
    """Match ``j = INIT; while j < B && P { j++ }; if j == B { action }``.

    All three prefix rewrites replace the mutable counter with a clause
    binding. Even an earlier loop header may read its value on re-entry.
    The caller must separately prove INIT <= B and check the action.
    """
    if len(body) != 3:
        return None
    decl, wh, ifst = body
    if not (isinstance(decl, ast.Assign) and len(decl.targets) == 1
            and isinstance(decl.targets[0], ast.Name)
            and isinstance(wh, ast.While) and not wh.orelse
            and isinstance(ifst, ast.If) and not ifst.orelse
            and len(ifst.body) == 1):
        return None
    j = decl.targets[0].id
    init = decl.value
    if j in ("n", "s", "table") or j in _names(init):
        return None
    test = wh.test
    if not (isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And)
            and len(test.values) >= 2):
        return None
    head = test.values[0]
    if not (isinstance(head, ast.Compare) and len(head.ops) == 1
            and isinstance(head.ops[0], ast.Lt)
            and isinstance(head.left, ast.Name) and head.left.id == j):
        return None
    bound = head.comparators[0]
    rest = test.values[1:]
    p_expr = rest[0] if len(rest) == 1 else ast.BoolOp(op=ast.And(), values=rest)
    if not (len(wh.body) == 1 and isinstance(wh.body[0], ast.AugAssign)
            and isinstance(wh.body[0].target, ast.Name)
            and wh.body[0].target.id == j
            and isinstance(wh.body[0].op, ast.Add) and _lit(wh.body[0].value, 1)):
        return None
    itest = ifst.test
    if not (isinstance(itest, ast.Compare) and len(itest.ops) == 1
            and isinstance(itest.ops[0], ast.Eq)
            and isinstance(itest.left, ast.Name) and itest.left.id == j
            and _same_expr(itest.comparators[0], bound)):
        return None
    if j in _names(bound) or any(isinstance(x, Reduction)
                                 for e in (init, bound, p_expr) for x in _walk_nodes(e)):
        return None
    loads = _load_count(wh.test, j) + _load_count(ifst.test, j)
    if _name_uses(root, j) != (2, loads):
        return None
    return j, init, bound, p_expr, ifst.body[0]


def _prefix_match(loop, body, name, root):
    """Fold an update that fires exactly when the whole prefix matches."""
    scan = _private_scan(body, root)
    if scan is None:
        return None
    j, init, bound, p_expr, upd = scan
    # INIT <= BOUND must be provable, or an empty range would disagree
    # with the while loop when INIT > BOUND.
    proved = _same_expr(init, bound)
    if _lit(init) and _lit(bound):
        proved = proved or init.value <= bound.value
    if isinstance(loop, ForRange) and _lit(loop.init) and _lit(init) \
            and isinstance(bound, ast.Name) and bound.id == loop.var:
        proved = proved or init.value <= loop.init.value
    if not proved:
        return None
    if not (isinstance(upd, ast.AugAssign) and isinstance(upd.target, ast.Name)
            and upd.target.id == name and isinstance(upd.op, ast.Add)):
        return None
    inner = ForRange(j, init, bound, False, [], 1)
    allred = Reduction("all", [inner], None, [], p_expr, None)
    if _lit(upd.value, 1):
        return ("count", [loop], None, [], allred)
    if j not in _names(upd.value):
        return ("sum", [loop], None, [], Tern(allred, upd.value, ast.Constant(0)))
    return None


def _count_seed_ok(value, clauses):
    """Preserve checked overflow timing when moving a seed outside `count`.

    Zero keeps the same partial sums. Otherwise the unseeded count must
    fit, even for a negative seed. With at most INT_MAX visits and a seed
    of at most one, any positive overflow can only occur on the last visit.
    Nested ranges can multiply those bounds; a negative start can enlarge
    even a single range beyond INT_MAX.
    """
    if _lit(value, 0):
        return True
    if _lit(value):
        seed = value.value
    elif isinstance(value, ast.UnaryOp) and isinstance(value.op, ast.USub) \
            and _lit(value.operand):
        seed = -value.operand.value
    else:
        return False
    if not INT_MIN <= seed <= 1 or len(clauses) != 1:
        return False
    clause, = clauses
    if isinstance(clause, (ByteFor, IndexedFor)):
        return True
    if not (isinstance(clause, ForRange) and clause.step >= 1 and _is_len_s(clause.bound)):
        return False
    return (_is_len_s(clause.init) or
            (_lit(clause.init) and clause.init.value >= int(clause.inclusive)))


def _materialize(stmts, guard, tail, root):
    """Replace ``acc2 = INIT; LOOP(acc2 += ...)`` pairs inside a reduction
    body prefix with ``acc2 = INIT + (reduction)``, the seeded ``max``,
    or a plain ``sum`` for a literal zero INIT (a nonzero sum seed
    reorders the checked partial sums and can miss an overflow trap; a
    nonzero count seed is gated by ``_count_seed_ok`` because the final
    add would otherwise move the crossing trap behind later body
    traps). INIT is evaluated at the declaration's original position,
    so it needs no entry-safety proof. The pair is left as an ordinary
    loop when the accumulator is loaded inside its own loop (prefix,
    guard, tail, or clause bounds read the running value, which a
    reduction accumulator cannot reproduce) or when inner clause
    variables are read after the pair."""
    out = []
    i = 0
    while i < len(stmts):
        replaced = None
        if i + 1 < len(stmts):
            decl, loop = stmts[i], stmts[i + 1]
            if (isinstance(decl, ast.Assign) and len(decl.targets) == 1
                    and isinstance(decl.targets[0], ast.Name)):
                name = decl.targets[0].id
                if name not in ("n", "s", "table") and isinstance(
                        loop, (ForRange, ByteFor, IndexedFor)):
                    matched = _loop_match(loop, name, decl.value, root)
                    if matched is not None:
                        kind2, clauses2, guard2, pre2, tail2 = matched
                        loads_in_loop = any(
                            isinstance(node, ast.Name) and node.id == name
                            and isinstance(node.ctx, ast.Load)
                            for node in _walk_nodes(loop))
                        clause_vars2 = {v for c in clauses2
                                        for v in _clause_vars(c)}
                        reads_after = any(
                            _names(x) & clause_vars2
                            for x in list(stmts[i + 2:])
                            + ([guard] if guard is not None else []) + [tail])
                        if not (kind2 == "sum" and not _lit(decl.value, 0)) \
                                and not loads_in_loop and not reads_after \
                                and not (kind2 == "count"
                                         and not _count_seed_ok(decl.value,
                                                              clauses2)):
                            allowed = {id(decl.targets[0])}
                            update_id = _update_target_id(clauses2)
                            if update_id is None:
                                allowed = set()
                            else:
                                allowed.add(update_id)
                            uses_before = any(
                                isinstance(node, ast.Name) and node.id == name
                                for st in stmts[:i] for node in _walk_nodes(st))
                            stores_ok = True
                            for st in list(stmts) + ([guard] if guard is not None else []) + [tail]:
                                if st is None:
                                    continue
                                for node in _walk_nodes(st):
                                    if isinstance(node, (ast.AugAssign, MinMaxAssign)) \
                                            and isinstance(node.target, ast.Name) \
                                            and node.target.id == name \
                                            and id(node.target) not in allowed:
                                        stores_ok = False
                                    elif isinstance(node, ast.Name) and node.id == name \
                                            and isinstance(node.ctx, ast.Store) \
                                            and id(node) not in allowed:
                                        stores_ok = False
                            if not uses_before and stores_ok:
                                seed2 = decl.value if kind2 in ("max", "min") else None
                                red2 = Reduction(kind2, clauses2, guard2, pre2, tail2, seed2)
                                if kind2 == "count" and not _lit(decl.value, 0):
                                    value2 = ast.BinOp(left=decl.value, op=ast.Add(), right=red2)
                                else:
                                    value2 = red2
                                replaced = (ast.Assign(
                                    targets=[ast.Name(id=name, ctx=ast.Store())], value=value2), 2)
        if replaced is not None:
            out.append(replaced[0])
            i += replaced[1]
        else:
            out.append(stmts[i])
            i += 1
    return out


def _update_target_id(clauses):
    """``id()`` of the matched accumulator-update target node in the
    innermost clause body (``_match_update``/``_prefix_match`` shapes),
    or ``None``. Only this store may be whitelisted for an accumulator;
    any other store to the same name (e.g. a prefix ``v += E``) makes
    the reduction reject, since the reduction accumulator cannot
    reproduce interleaved stores."""
    body = clauses[-1].body
    if len(body) == 3 and isinstance(body[0], ast.Assign) \
            and isinstance(body[1], ast.While) \
            and isinstance(body[2], ast.If) and len(body[2].body) == 1 \
            and isinstance(body[2].body[0], ast.AugAssign):
        return id(body[2].body[0].target)
    if len(body) == 1 and isinstance(body[0], ast.If) and not body[0].orelse:
        body = body[0].body
    elif body and isinstance(body[-1], ast.If) and not body[-1].orelse \
            and len(body[-1].body) == 1:
        body = body[:-1] + body[-1].body
    if body and isinstance(body[-1], (ast.AugAssign, MinMaxAssign)) \
            and isinstance(body[-1].target, ast.Name):
        return id(body[-1].target)
    return None


def _loop_match(loop, name, seed_expr, root):
    clauses, body = [loop], loop.body
    while len(body) == 1 and isinstance(body[0], (ForRange, ByteFor, IndexedFor)):
        clauses.append(body[0])
        body = body[0].body
    if len(clauses) == 1:
        prefixed = _prefix_match(loop, body, name, root)
        if prefixed is not None:
            return prefixed
    matched = _match_update(body, name)
    if matched is None:
        return None
    kind, guard, pre, tail = matched
    if kind == "product" and not _lit(seed_expr, 1):
        return None  # Moving a different initial factor can change overflow.
    if kind in ("max-guard", "min-guard"):
        # The guard wraps only the update, so it cannot become the
        # reduction guard (that would skip the pre-statements). Fold it
        # into the tail with the seed as the guard-false value: the
        # accumulator starts at the seed and is monotone, so the fallback
        # is a no-op, and an entry-safe seed re-evaluates to the same
        # trapless value on every iteration.
        if seed_expr is None or not _entry_safe(seed_expr):
            return None
        tail = Tern(guard, tail, copy.deepcopy(seed_expr))
        kind, guard = kind.split("-")[0], None
    return kind, clauses, guard, _materialize(pre, guard, tail, root), tail


def _acc_allowed(tree, name, allowed_ids):
    """True when every use of ``name`` is one of the allowed nodes."""
    for st in tree:
        for node in _walk_nodes(st):
            if isinstance(node, ast.Name) and node.id == name \
                    and id(node) not in allowed_ids:
                return False
    return True


def _clause_vars(loop):
    if isinstance(loop, IndexedFor):
        return {loop.index, loop.elem}
    return {loop.var}


def _any_prefix(clauses, body, ret, root):
    """``var j; while j < B && P { j++ } if j == B { return A }`` fused
    with the enclosing loop into ``all`` over ``any`` of ``NEG(P)``:
    reaching ``B`` means no ``j`` satisfied ``NEG(P)``. Returns the
    replacement Return statement's Tern, or None."""
    scan = _private_scan(body, root)
    if scan is None:
        return None
    j, init, bound, p_expr, action = scan
    if not isinstance(action, ast.Return) or not _init_le_bound(init, bound, None):
        return None
    a_value, b_value = action.value, ret.value
    if a_value is None or b_value is None:
        return None
    clause_vars = set()
    for clause in clauses:
        clause_vars.update(_clause_vars(clause))
    clause_vars.add(j)
    if _names(a_value) & clause_vars or _names(b_value) & clause_vars:
        return None
    predicate = _negate(p_expr)
    scan = _byte_rewrite(j, init, bound, [predicate], {})
    if isinstance(scan, ByteFor):
        inner, predicate = ByteFor(j, []), scan.body[0]
    else:
        inner = ForRange(j, init, bound, False, [], 1)
    anyred = Reduction("any", [inner], None, [], predicate, None)
    allred = Reduction("all", clauses, None, [], anyred, None)
    return ast.Return(Tern(allred, b_value, a_value))


def _any_rewrite_once(ss):
    """``for ... if G { return A }`` + ``return B`` ->
    ``return any ...: G?A:B`` (A/B must not read clause variables)."""
    for i in range(len(ss) - 1):
        loop, ret = ss[i], ss[i + 1]
        if not isinstance(loop, (ForRange, ByteFor, IndexedFor)):
            continue
        if not isinstance(ret, ast.Return):
            continue
        clauses, body = [loop], loop.body
        while len(body) == 1 and isinstance(body[0], (ForRange, ByteFor, IndexedFor)):
            clauses.append(body[0])
            body = body[0].body
        if len(body) == 3:
            prefixed = _any_prefix(clauses, body, ret, ss)
            if prefixed is not None:
                return ss[:i] + [prefixed] + ss[i + 2:]
        if len(body) != 1 or not isinstance(body[0], ast.If) or body[0].orelse:
            continue
        inner = body[0]
        if len(inner.body) != 1 or not isinstance(inner.body[0], ast.Return):
            continue
        a_value = inner.body[0].value
        b_value = ret.value
        if a_value is None or b_value is None:
            continue
        clause_vars = set()
        for clause in clauses:
            clause_vars.update(_clause_vars(clause))
        if _names(a_value) & clause_vars or _names(b_value) & clause_vars:
            continue
        red = Reduction("any", clauses, None, [], inner.test, None)
        return ss[:i] + [ast.Return(Tern(red, a_value, b_value))] + ss[i + 2:]
    return None


def _subst(n, name, repl):
    """Replace Load uses of ``name`` in a copy of the expression tree."""
    return _subst_mut(copy.deepcopy(n), name, repl)


def _subst_mut(n, name, repl):
    if isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, ast.Load):
        return repl
    if isinstance(n, ast.AST):
        for f in n._fields:
            v = getattr(n, f)
            if isinstance(v, list):
                setattr(n, f, [_subst_mut(x, name, repl)
                               if isinstance(x, (ast.AST, tuple)) else x for x in v])
            elif isinstance(v, (ast.AST, tuple)):
                setattr(n, f, _subst_mut(v, name, repl))
        return n
    if isinstance(n, tuple) and hasattr(n, "_fields"):
        parts = []
        for f in n._fields:
            v = getattr(n, f)
            if isinstance(v, list):
                parts.append([_subst_mut(x, name, repl)
                              if isinstance(x, (ast.AST, tuple)) else x for x in v])
            elif isinstance(v, (ast.AST, tuple)):
                parts.append(_subst_mut(v, name, repl))
            else:
                parts.append(v)
        return type(n)(*parts)
    return n


def _absolute_return(t, defs):
    """Checked negation, unlike `v -= x`, traps precisely when `abs` does."""
    test = t.test
    if (isinstance(test, ast.Compare) and isinstance(test.ops[0], ast.Lt)
            and _lit(test.comparators[0], 0) and isinstance(test.left, ast.Name)
            and not _bound_is_len_s(test.left, defs)
            and isinstance(t.then, ast.UnaryOp) and isinstance(t.then.op, ast.USub)
            and isinstance(t.then.operand, ast.Name) and isinstance(t.els, ast.Name)
            and test.left.id == t.then.operand.id == t.els.id):
        return AbsE(test.left)
    return t


def _inline_update(decl, update, root):
    """Keep the original operation order, including traps on either side."""
    if not (isinstance(decl, ast.Assign) and isinstance(decl.targets[0], ast.Name)
            and isinstance(decl.value, (ast.BinOp, ast.Subscript))
            and isinstance(update, (ast.AugAssign, MinMaxAssign))
            and isinstance(update.target, ast.Name)):
        return None
    name = decl.targets[0].id
    if (name == "table" or _name_uses(root, name) != (1, 1)
            or not _subst_first(update.value, name)):
        return None
    value = _subst(update.value, name, decl.value)
    if isinstance(update, MinMaxAssign):
        return update._replace(value=value)
    return ast.AugAssign(target=update.target, op=update.op, value=value)


def _same_expr(a, b):
    """Structural AST equality (ignoring ``ctx``), exact for our custom
    nodes too: ``ast.unparse`` can collapse distinct custom nodes (and
    ``1``/``True``-style spellings), so proofs compare trees directly."""
    if hasattr(a, "_fields") or hasattr(b, "_fields"):
        if type(a) is not type(b):
            return False
        return all(f == "ctx" or _same_expr(getattr(a, f), getattr(b, f))
                   for f in a._fields)
    if isinstance(a, list) or isinstance(b, list):
        return isinstance(a, list) and isinstance(b, list) \
            and len(a) == len(b) \
            and all(_same_expr(x, y) for x, y in zip(a, b))
    return type(a) is type(b) and a == b


def _signed_lit(e):
    """Signed integer value of a literal expression, else ``None``."""
    if _is_int_min_literal(e):
        return INT_MIN
    if _lit(e):
        return e.value
    if isinstance(e, ast.UnaryOp) and isinstance(e.op, ast.USub) \
            and _lit(e.operand):
        return -e.operand.value
    return None


def _stmt_stored_names(st):
    names = set(_names(st, ast.Store))
    for node in _walk_nodes(st):
        if isinstance(node, (ForRange, ByteFor)):
            names.add(node.var)
        elif isinstance(node, IndexedFor):
            names.update((node.index, node.elem))
        elif isinstance(node, (ast.AugAssign, MinMaxAssign)) \
                and isinstance(node.target, ast.Name):
            names.add(node.target.id)
        if isinstance(node, ast.Assign) \
                and any(isinstance(t, ast.Subscript) for t in node.targets):
            names.add("table")
        elif isinstance(node, (ast.AugAssign, MinMaxAssign)) \
                and isinstance(node.target, ast.Subscript):
            names.add("table")
    return names


# Proof context for `_prefix_ifall`, deliberately narrow: only facts
# re-established every time the enclosing loop body is entered, so they
# cannot go stale at a backedge. Entering a loop body *replaces* the
# context (an outer fact may mention a name the body assigns later, and
# would be wrong on the next iteration); entering an ``if`` keeps it
# (no backedge is crossed, and sequential store filtering applies).
#   ("clause", var, bound_expr, step)  from a ForRange header
#   ("while", ((name, "Gt"|"GtE", literal), ...))  from a While test
def _while_facts(test):
    """``name > lit`` / ``name >= lit`` conjuncts of a ``while`` test."""
    values = test.values if isinstance(test, ast.BoolOp) \
        and isinstance(test.op, ast.And) else [test]
    facts = []
    for v in values:
        if not (isinstance(v, ast.Compare) and len(v.ops) == 1):
            continue
        op, left, right = type(v.ops[0]), v.left, v.comparators[0]
        lval, rval = _signed_lit(left), _signed_lit(right)
        if isinstance(left, ast.Name) and rval is not None:
            if op is ast.Gt:
                facts.append((left.id, "Gt", rval))
            elif op is ast.GtE:
                facts.append((left.id, "GtE", rval))
        elif isinstance(right, ast.Name) and lval is not None:
            if op is ast.Lt:  # lit < name
                facts.append((right.id, "Gt", lval))
            elif op is ast.LtE:  # lit <= name
                facts.append((right.id, "GtE", lval))
    return tuple(dict.fromkeys(facts))


def _ctx_names(ctx):
    if ctx is None:
        return frozenset()
    if ctx[0] == "clause":
        return frozenset({ctx[1]} | _names(ctx[2]))
    return frozenset(name for name, _op, _litval in ctx[1])


def _drop_ctx(ctx, stored):
    """Drop proof context invalidated by stores to ``stored`` names."""
    if ctx is None or not stored:
        return ctx
    if ctx[0] == "clause":
        return None if _ctx_names(ctx) & stored else ctx
    kept = tuple(f for f in ctx[1] if f[0] not in stored)
    return ("while", kept)


def _init_le_bound(init, bound, ctx):
    """``init <= bound`` from identical/signed-literal bounds, a zero
    start against a literal or ``len(s)`` bound, the enclosing counted
    clause variable against its own bound, or a literal start against
    an enclosing ``while``-test lower bound on the bound name. All
    comparisons are structural (``_same_expr``), never textual."""
    if _same_expr(init, bound):
        return True
    ival, bval = _signed_lit(init), _signed_lit(bound)
    if ival is not None and bval is not None:
        return ival <= bval
    if ival == 0 and _is_len_s(bound):
        return True
    if ctx is None:
        return False
    if ctx[0] == "clause":
        _tag, var, cbound, step = ctx
        return isinstance(init, ast.Name) and init.id == var \
            and type(step) is int and step >= 1 \
            and _same_expr(bound, cbound)
    if ival is not None and isinstance(bound, ast.Name):
        return any(name == bound.id and litval >= ival
                   for name, _op, litval in ctx[1])
    return False


def _load_count(node, name):
    return sum(1 for x in _walk_nodes(node)
               if isinstance(x, ast.Name) and x.id == name
               and isinstance(x.ctx, ast.Load))


def _prefix_ifall(ss, i, root, ctx):
    """``j = INIT; while j < B && P { j++ }; if j == B { return A }`` ->
    ``if (all j=INIT..B: P) return A`` at ``ss[i]``, or ``(None, None)``.

    The ``all`` clause evaluates INIT then a snapshot of the bound,
    exactly the order of the declaration then the first ``while`` test;
    the bound cannot change during the scan (the only store is ``j++``
    and ``j`` is excluded from the bound, ``P`` is a pure tree
    expression, and reductions -- whose pre-statements store -- are
    rejected in INIT/bound/``P``), so the snapshot matches every
    re-evaluation. ``P`` is evaluated for the same indices in the same
    order until it first fails or the bound is reached, and
    ``INIT <= B`` is proved (see ``_init_le_bound``) so the empty range
    (``all`` true) is exactly the ``while`` exiting at once with
    ``j == B``. ``j`` must have no store or load outside the three
    pattern statements and the returned value must not read it, since
    the clause binding does not outlive the test.
    """
    scan = _private_scan(ss[i:i + 3], root)
    if scan is None:
        return None, None
    j, init, bound, p_expr, action = scan
    if not (isinstance(action, ast.Return) and action.value is not None
            and _init_le_bound(init, bound, ctx)):
        return None, None
    clause = ForRange(j, init, bound, False, [], 1)
    red = Reduction("all", [clause], None, [], p_expr, None)
    return ast.If(test=red, body=[action], orelse=[]), j


def _rewrite_values(ss, root, defs):
    """Rewrite after loop analysis, before materializing reductions."""
    ss = _ternary_rewrite(ss)
    out = []
    for st in ss:
        if isinstance(st, (ast.If, ast.While)):
            st = type(st)(test=st.test, body=_rewrite_values(st.body, root, defs),
                          orelse=_rewrite_values(st.orelse, root, defs))
        elif isinstance(st, (ForRange, ByteFor, IndexedFor)):
            st = st._replace(body=_rewrite_values(st.body, root, defs))
        elif isinstance(st, ast.Return) and isinstance(st.value, Tern):
            st = ast.Return(_absolute_return(st.value, defs))
        if out:
            merged = _inline_update(out[-1], st, root)
            if merged is not None:
                out[-1] = merged
                continue
        out.append(st)
    return out


def _prefix_ifall_pass(ss, root, ctx=None):
    """Apply ``_prefix_ifall`` in every statement list after reductions.

    Running after ``_reduction_rewrite`` lets the existing fused forms
    (``_any_prefix``/``_prefix_match``) win where they apply; the
    standalone ``if (all ...)`` form only remains for patterns those
    fusions reject (a returned value reading a clause variable, or a
    pattern inside an ordinary ``while``). ``ctx`` is the narrow proof
    context described above ``_while_facts``: entering a ``while`` body
    replaces it with that loop's own test facts and entering a counted
    loop body replaces it with the clause fact, so a fact established
    *before* a loop is never used inside it (a store later in the body
    would make it stale at the backedge). Entering an ``if`` keeps the
    context. Within each list the context is dropped as soon as a
    preceding statement stores to a name it mentions, index variables
    included. Reduction interiors are not entered: their clause lists
    were already matched as wholes by the reduction rewrites.
    """
    out = []
    live = ctx
    idx = 0
    while idx < len(ss):
        pat, pj = _prefix_ifall(ss, idx, root, live)
        if pat is not None:
            out.append(pat)
            live = _drop_ctx(live, {pj})
            idx += 3
            continue
        st = ss[idx]
        if isinstance(st, ast.If):
            st = type(st)(test=st.test,
                          body=_prefix_ifall_pass(st.body, root, live),
                          orelse=_prefix_ifall_pass(st.orelse, root, live))
        elif isinstance(st, ast.While):
            st = type(st)(test=st.test,
                          body=_prefix_ifall_pass(
                              st.body, root, ("while", _while_facts(st.test))),
                          orelse=_prefix_ifall_pass(st.orelse, root, None))
        elif isinstance(st, ForRange):
            body_ctx = ("clause", st.var, st.bound, st.step) \
                if type(st.step) is int and st.step >= 1 else None
            st = st._replace(body=_prefix_ifall_pass(st.body, root, body_ctx))
        elif isinstance(st, (ByteFor, IndexedFor)):
            st = st._replace(body=_prefix_ifall_pass(st.body, root, None))
        out.append(st)
        live = _drop_ctx(live, _stmt_stored_names(st))
        idx += 1
    return out


def _table_zero_drop(ss):
    """Drop ``for i in A..B { table[i] = 0 }`` after the
    ``table = [0] * 257`` declaration when no intervening statement
    stores into ``table[A..B)``: ``var table[257]`` is already
    zero-filled, so the loop only rewrites zeros with zeros."""
    out = []
    for i, st in enumerate(ss):
        # Adjacent literal zero store: the declaration immediately
        # before it zero-filled ``table[K]`` and no statement intervenes
        # (no rebind/store/alias), so the store only rewrites 0 with 0.
        if (i > 0 and _is_table_zero_decl(ss[i - 1])
                and isinstance(st, ast.Assign) and len(st.targets) == 1
                and isinstance(st.targets[0], ast.Subscript)
                and isinstance(st.targets[0].value, ast.Name)
                and st.targets[0].value.id == "table"
                and _lit(st.targets[0].slice)
                and 0 <= st.targets[0].slice.value <= 256
                and _lit(st.value, 0)):
            continue
        if _is_table_zero_loop(st) and _var_reads_bound(ss, i + 1, st.var):
            decl_at = -1
            for d in range(i - 1, -1, -1):
                if _is_table_zero_decl(ss[d]):
                    decl_at = d
                    break
            if decl_at >= 0:
                lo, hi = st.init.value, st.bound.value
                disjoint = True
                for mid in ss[decl_at + 1:i]:
                    for node in _walk_nodes(mid):
                        if isinstance(node, (ast.Assign, ast.AugAssign, MinMaxAssign)):
                            tgt = node.targets[0] if isinstance(node, ast.Assign) else node.target
                            if isinstance(tgt, ast.Subscript) \
                                    and isinstance(tgt.value, ast.Name) \
                                    and tgt.value.id == "table":
                                idx = tgt.slice
                                if not (_lit(idx) and not (lo <= idx.value < hi)):
                                    disjoint = False
                if disjoint:
                    continue
        out.append(st)
    return out


def _safe_before(e):
    """True when evaluating ``e`` cannot trap: a name, an in-range
    literal, ``len(s)``, or a constant-foldable expression."""
    if isinstance(e, ast.Name) or _is_len_s(e):
        return True
    if isinstance(e, ast.Constant) and _is_int(e.value) and _in_range(e.value):
        return True
    return type(_evaluate_expression(e, {})) is int


def _subst_first(e, name, written=frozenset()):
    """Can a computation move to this unconditional load of ``name``?

    The path to the load may cross only nontrapping operands that do
    not read a name written by the computation. Short-circuit and
    ternary branches can skip a load, so only their tests qualify.
    """
    if isinstance(e, ast.Name):
        return e.id == name and isinstance(e.ctx, ast.Load)
    if isinstance(e, (ast.Constant, ast.Call)):
        return False
    if isinstance(e, ast.UnaryOp):
        return isinstance(e.op, (ast.USub, ast.Not)) \
            and _subst_first(e.operand, name, written)
    if isinstance(e, AbsE):
        return _subst_first(e.inner, name, written)
    if isinstance(e, ast.Subscript):
        return _subst_first(e.slice, name, written)
    if isinstance(e, Tern):
        return _subst_first(e.test, name, written)
    if isinstance(e, ast.BoolOp):
        return bool(e.values) and _subst_first(e.values[0], name, written)
    if isinstance(e, (ast.BinOp, ast.Compare)):
        left = e.left
        right = e.right if isinstance(e, ast.BinOp) else e.comparators[0]
        return _subst_first(left, name, written) or (
            _safe_before(left) and _names(left).isdisjoint(written | {name})
            and _subst_first(right, name, written))
    return False


def _reduction_rewrite_once(ss, parameter):
    for i in range(len(ss) - 1):
        loop, ret = ss[i], ss[i + 1]
        if not isinstance(loop, (ForRange, ByteFor, IndexedFor)):
            continue
        if not isinstance(ret, ast.Return) or ret.value is None:
            continue
        if isinstance(ret.value, ast.Name):
            candidates = [ret.value.id]
        else:
            candidates = []
            seen = set()
            for node in _walk_nodes(loop):
                if isinstance(node, (ast.AugAssign, MinMaxAssign)) \
                        and isinstance(node.target, ast.Name) \
                        and node.target.id not in seen:
                    seen.add(node.target.id)
                    candidates.append(node.target.id)
        for name in candidates:
            if name in (parameter, "table", "n", "s"):
                continue
            decl, decl_idx = None, -1
            for d in range(i):
                st = ss[d]
                if isinstance(st, ast.Assign) and len(st.targets) == 1 \
                        and isinstance(st.targets[0], ast.Name) \
                        and st.targets[0].id == name:
                    decl, decl_idx = st, d
                    break
            seed_expr = decl.value if decl is not None else ast.Constant(0)
            matched = _loop_match(loop, name, seed_expr, ss)
            if matched is None:
                continue
            kind, clauses, guard, pre, tail = matched
            if decl is not None and not _entry_safe(decl.value):
                continue
            if kind == "sum" and decl is not None and not _lit(decl.value, 0):
                # A nonzero sum seed reorders the checked partial sums
                # (`seed + sum(...)` vs sequential adds can differ on
                # overflow); leave the ordinary loop.
                continue
            if kind == "count" and decl is not None \
                    and not _count_seed_ok(decl.value, clauses):
                # `seed + count(...)` would move the crossing overflow
                # to a final add behind later body/guard traps.
                continue
            allowed_ret = {id(node) for node in _walk_nodes(ret.value)
                           if isinstance(node, ast.Name) and node.id == name}
            allowed = set(allowed_ret)
            update_id = _update_target_id(clauses)
            if update_id is None:
                continue
            allowed.add(update_id)
            if decl is not None:
                allowed.add(id(decl.targets[0]))
            if not _acc_allowed(ss, name, allowed):
                continue
            clause_vars = {v for c in clauses for v in _clause_vars(c)}
            if _names(ret.value) & clause_vars:
                # Clause bindings do not outlive the reduction; the
                # tree's loop variables would (index by liveness, elem
                # variables by no check at all before this point).
                continue
            seed = None
            if kind in ("max", "min"):
                seed = decl.value if decl is not None else ast.Constant(0)
            red = Reduction(kind, clauses, guard, pre, tail, seed)
            if kind == "count" and decl is not None \
                    and not _lit(decl.value, 0):
                repl = ast.BinOp(left=decl.value, op=ast.Add(), right=red)
            else:
                repl = red
            # A prefix assignment may feed another operand of the return.
            # That operand must still be evaluated after the reduction.
            written = _names(loop, ast.Store) | clause_vars
            # Inside brackets the short-line formatter treats a colon as
            # a slice separator, even in a parenthesized reduction.
            indexed = any(isinstance(node, ast.Subscript) and name in _names(node.slice)
                          for node in _walk_nodes(ret.value))
            if (not indexed and _name_uses([ret], name) == (0, 1)
                    and _subst_first(ret.value, name, written)):
                new_ret = ast.Return(_subst(ret.value, name, repl))
                out = ss[:i] + [new_ret] + ss[i + 2:]
            else:
                # Compute once at the original loop position, before
                # any potentially trapping or conditional operands.
                assign = ast.Assign(
                    targets=[ast.Name(id=name, ctx=ast.Store())], value=repl)
                out = ss[:i] + [assign, ret] + ss[i + 2:]
            if decl_idx >= 0:
                del out[decl_idx]
            return out
    return None


def _reduction_rewrite(ss, parameter):
    while True:
        rewritten = (_reduction_rewrite_once(ss, parameter)
                     or _any_rewrite_once(ss))
        if rewritten is None:
            return ss
        ss = rewritten


def _offset_search(loop, hit, test):
    """Reindex a pure search returning the distance from its start.

    For D>0 and D<=old<#s, both new=old-D and old=new+D are in
    [0, Int.max). #s-D is representable even on an empty input. Keep
    every other operation, including any trapping subscript, in place.
    """
    if not (isinstance(loop, ForRange) and not loop.inclusive and loop.step == 1
            and len(loop.body) == 1 and _is_len_s(loop.bound)
            and _lit(loop.init) and loop.init.value > 0
            and isinstance(hit, ast.BinOp) and isinstance(hit.op, ast.Sub)
            and isinstance(hit.left, ast.Name) and hit.left.id == loop.var
            and _lit(hit.right, loop.init.value)):
        return None
    if any(not isinstance(node, ast.AST) for node in _walk_nodes(test)):
        return None

    class Shift(ast.NodeTransformer):
        def visit_BinOp(self, n):
            if (isinstance(n.op, ast.Sub) and isinstance(n.left, ast.Name)
                    and n.left.id == loop.var and _lit(n.right, loop.init.value)):
                return n.left
            return self.generic_visit(n)

        def visit_Name(self, n):
            return ast.BinOp(n, ast.Add(), loop.init) if n.id == loop.var else n

    bound = ast.BinOp(loop.bound, ast.Sub(), loop.init)
    return (loop._replace(init=ast.Constant(0), bound=bound, body=[]),
            Shift().visit(copy.deepcopy(test)))


def _linked_run(red):
    """Recognize a first-iteration guard on a strictly increasing position."""
    if (not _lit(red.seed, 1) or len(red.clauses) != 1 or red.guard is not None
            or red.pre or not isinstance(red.tail, ast.BoolOp)
            or not isinstance(red.tail.op, ast.And)):
        return red
    clause = red.clauses[0]
    if isinstance(clause, IndexedFor):
        index = clause.index
    elif isinstance(clause, ForRange) and _lit(clause.init, 0) and clause.step > 0:
        index = clause.var
    else:
        return red
    head, *terms = red.tail.values
    if not (isinstance(head, ast.Compare) and len(head.ops) == 1
            and isinstance(head.ops[0], ast.Gt) and isinstance(head.left, ast.Name)
            and head.left.id == index and _lit(head.comparators[0], 0)):
        return red
    tail = terms[0] if len(terms) == 1 else ast.BoolOp(ast.And(), terms)
    return red._replace(kind="chain", tail=tail, seed=None)


def _terminal_reduction(ss):
    """Fold an early return or a private run counter at function exit."""
    if len(ss) < 2 or not isinstance(ss[-1], ast.Return):
        return ss
    loop, result = ss[-2], ss[-1].value
    if isinstance(loop, (ForRange, ByteFor, IndexedFor)) and loop.body:
        last = loop.body[-1]
        first = loop.index if isinstance(loop, IndexedFor) else loop.var
        if not (isinstance(last, ast.If) and not last.orelse and len(last.body) == 1
                and isinstance(last.body[0], ast.Return)):
            return ss
        # A miss used to be evaluated only after the last iteration.
        # A scalar load is safe to move only when both its binding and
        # value are unchanged, including by any nested loop clauses.
        if not (_entry_safe(result) or (isinstance(result, ast.Name)
                and _name_uses([loop], result.id)[0] == 0)):
            return ss
        if _name_uses(loop.body, first)[0]:
            return ss
        hit = last.body[0].value
        if isinstance(hit, ast.Name) and hit.id == first:
            clause, test = loop._replace(body=[]), last.test
        elif shifted := _offset_search(loop, hit, last.test):
            clause, test = shifted
        else:
            return ss
        red = Reduction("find", [clause], None, loop.body[:-1], test, result)
        return [*ss[:-2], ast.Return(red)]
    if not (isinstance(result, Reduction) and result.kind == "max"
            and _lit(result.seed, 0) and len(result.pre) == 1
            and isinstance(result.tail, ast.Name)):
        return ss
    run = result.tail.id
    step = result.pre[0]
    if not (isinstance(step, ast.If) and len(step.body) == len(step.orelse) == 1):
        return ss
    inc, reset = step.body[0], step.orelse[0]
    if not (isinstance(inc, ast.AugAssign) and isinstance(inc.op, ast.Add)
            and _lit(inc.value, 1) and isinstance(inc.target, ast.Name)
            and inc.target.id == run and isinstance(reset, ast.Assign)
            and isinstance(reset.targets[0], ast.Name) and reset.targets[0].id == run
            and _entry_safe(reset.value)):
        return ss
    # The declaration and two stores, plus the read in the max update,
    # must be the only occurrences (including guards, iterables, tests
    # and loop bindings). AugAssign targets have Store context in the AST.
    if _name_uses(ss, run) != (3, 1):
        return ss
    for i, stmt in enumerate(ss[:-1]):
        if (isinstance(stmt, ast.Assign) and isinstance(stmt.targets[0], ast.Name)
                and stmt.targets[0].id == run and _lit(stmt.value, 0)):
            clauses = [c._replace(body=[]) for c in result.clauses]
            red = Reduction("streak", clauses, result.guard, [], step.test, reset.value)
            return [*ss[:i], *ss[i + 1:-1], ast.Return(_linked_run(red))]
    return ss


def _is_table_zero_decl(st):
    return (isinstance(st, ast.Assign) and len(st.targets) == 1
            and isinstance(st.targets[0], ast.Name)
            and st.targets[0].id == "table"
            and isinstance(st.value, ast.BinOp) and isinstance(st.value.op, ast.Mult)
            and isinstance(st.value.left, ast.List) and len(st.value.left.elts) == 1
            and _lit(st.value.left.elts[0], 0) and _lit(st.value.right, 257))


def _is_table_zero_loop(node):
    """``for i in A..B { table[i] = 0 }`` with ``0 <= A <= B <= 257``."""
    if not (isinstance(node, ForRange) and node.step == 1 and not node.inclusive
            and _lit(node.init) and _lit(node.bound)
            and 0 <= node.init.value <= node.bound.value <= 257
            and len(node.body) == 1):
        return False
    st = node.body[0]
    return (isinstance(st, ast.Assign) and len(st.targets) == 1
            and isinstance(st.targets[0], ast.Subscript)
            and isinstance(st.targets[0].value, ast.Name)
            and st.targets[0].value.id == "table"
            and isinstance(st.targets[0].slice, ast.Name)
            and st.targets[0].slice.id == node.var
            and _lit(st.value, 0))


def _var_reads_bound(ss, idx, var):
    """True when every later read of ``var`` is bound by a redeclaration
    or a loop header binding the same name."""
    bound = False

    def scan_expr(e, bound_now):
        return not any(isinstance(n, ast.Name) and n.id == var
                       and isinstance(n.ctx, ast.Load) and not bound_now
                       for n in _walk_nodes(e) if not isinstance(n, tuple))

    def scan_stmts(stmts, bound_now):
        ok = True
        for st in stmts:
            ok = scan_stmt(st, bound_now) and ok
            if isinstance(st, ast.Assign) and len(st.targets) == 1 \
                    and isinstance(st.targets[0], ast.Name) \
                    and st.targets[0].id == var:
                bound_now = True
        return ok

    def scan_stmt(st, bound_now):
        if isinstance(st, (ForRange, ByteFor, IndexedFor)):
            inner = True
            if isinstance(st, ForRange):
                inner = scan_expr(st.init, bound_now) and inner
                inner = scan_expr(st.bound, bound_now) and inner
                bound_inner = st.var == var or bound_now
            elif isinstance(st, ByteFor):
                bound_inner = st.var == var or bound_now
            else:
                bound_inner = var in (st.index, st.elem) or bound_now
            return scan_stmts(st.body, bound_inner) and inner
        if isinstance(st, ast.If):
            return (scan_expr(st.test, bound_now)
                    and scan_stmts(st.body, bound_now)
                    and scan_stmts(st.orelse, bound_now))
        if isinstance(st, ast.While):
            return (scan_expr(st.test, bound_now)
                    and scan_stmts(st.body, bound_now)
                    and scan_stmts(st.orelse, bound_now))
        if isinstance(st, Reduction):
            return (scan_stmts(st.pre, bound_now)
                    and (st.guard is None or scan_expr(st.guard, bound_now))
                    and scan_expr(st.tail, bound_now))
        return scan_expr(st, bound_now)

    return scan_stmts(ss[idx:], bound)


def rewrite_tree(nodes, task=None):
    validate_tree(nodes, task)
    analysis = analyze_tree(nodes)
    by_while = {id(c.while_node): c for c in analysis.candidates}
    skipped = analysis.skipped_declarations

    # ``declared`` tracks names with a visible Sweat declaration before the
    # current statement (assignments in a branch or loop body do not leak
    # out of it, conservatively). `min=`/`max=` requires its target here.
    initial = {"n", "s"} if task is None else {"n"} if task in NUMERIC else {"s"}

    defs = _top_level_definitions(nodes)

    def walk(ss, declared):
        declared = set(declared)
        out = []
        for stmt_index, st in enumerate(ss):
            if id(st) in skipped:
                continue
            c = by_while.get(id(st))
            if c is not None:
                bound, inclusive = c.bound, c.inclusive
                if (inclusive and _lit(c.init, 0)
                        and c.rule in ("inclusive_literal", "inclusive_bound_lt_intmax")):
                    bound = ast.BinOp(left=bound, op=ast.Add(), right=ast.Constant(1))
                    inclusive = False
                walked = walk(c.body, declared | {c.var})
                byte = (_byte_rewrite(c.var, c.init, bound, walked, defs,
                                      nodes, c.while_node, c.loop_top)
                        if c.step == 1 and not c.offset else None)
                if byte is not None:
                    out.append(byte)
                else:
                    out.append(ForRange(c.var, c.init, bound, inclusive,
                                        walked, c.step))
            elif isinstance(st, ast.If):
                rewritten = _minmax_rewrite(st, declared)
                if rewritten is not None:
                    out.append(rewritten)
                else:
                    walked_body = walk(st.body, declared)
                    walked_orelse = walk(st.orelse, declared)
                    out.append(_abs_rewrite(st.test, walked_body, walked_orelse,
                                            nodes)
                               or ast.If(test=st.test, body=walked_body,
                                         orelse=walked_orelse))
            elif isinstance(st, ast.While):
                out.append(type(st)(test=st.test, body=walk(st.body, declared),
                                    orelse=walk(st.orelse, declared)))
            else:
                out.append(_compound_assign(st) or st)
                if isinstance(st, ast.Assign) and len(st.targets) == 1 \
                        and isinstance(st.targets[0], ast.Name):
                    declared.add(st.targets[0].id)
                elif isinstance(st, ast.AugAssign) and isinstance(st.target, ast.Name):
                    declared.add(st.target.id)
        return out

    walked = walk(nodes, initial)
    walked = _rewrite_values(walked, walked, defs)
    walked = _table_zero_drop(walked)
    parameter = "n" if task is None or task in NUMERIC else "s"
    if task is None:
        parameter = "n"
    reduced = _reduction_rewrite(walked, parameter)
    return _terminal_reduction(_prefix_ifall_pass(reduced, reduced))


# --- lexical scope analysis for generic tree variables ---

def _hoisted_names(nodes, parameter):
    """Variables that need a ``var name`` declaration in the outer block.

    Tree variables are function-scoped while Sweat blocks are lexically scoped.
    Assigned names read outside a visible Sweat declaration are predeclared
    at the top and initialized to zero. ``for`` loop variables only live in
    the loop body, matching the emitted code.  The 96 shared trees need no
    hoists, so their canonical output is unchanged.
    """
    # Validation already required every local to have an assignment in
    # the original tree. Byte iteration or zero-fill elimination can drop
    # the last store to an index while a pre-read still needs its zero.
    unbound = set()
    scopes = [{parameter, "table", "len"}]

    def visible(name):
        return any(name in scope for scope in scopes)

    def read(e):
        # Loads under a nested reduction are walked with that
        # reduction's own scopes (its pre-statements and clause
        # bindings assign names that later reads outside the
        # reduction may need hoisted); loads elsewhere are plain.
        def rec(n):
            if isinstance(n, Reduction):
                walk([n])
            elif isinstance(n, Walrus):
                rec(n.value)
                if n.op is None:
                    scopes[-1].add(n.name)
                elif not visible(n.name):
                    unbound.add(n.name)
            elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
                if not visible(n.id):
                    unbound.add(n.id)
            else:
                for c in _children(n):
                    rec(c)
        if e is not None:
            rec(e)

    def nested(ss, *bindings):
        scopes.append(set(bindings))
        walk(ss)
        scopes.pop()

    def walk(ss):
        for st in ss:
            if isinstance(st, ast.Assign):
                read(st.value)
                target, = st.targets
                if isinstance(target, ast.Name):
                    scopes[-1].add(target.id)
                else:
                    read(target)
            elif isinstance(st, ast.AugAssign):
                read(st.target)
                read(st.value)
                if isinstance(st.target, ast.Name):
                    if not visible(st.target.id):
                        unbound.add(st.target.id)
                    scopes[-1].add(st.target.id)
            elif isinstance(st, MinMaxAssign):
                # `v min= E` reads both `v` and `E` and writes `v`.
                read(st.value)
                if isinstance(st.target, ast.Name):
                    if not visible(st.target.id):
                        unbound.add(st.target.id)
                    scopes[-1].add(st.target.id)
            elif isinstance(st, (ast.If, ast.While)):
                read(st.test)
                nested(st.body)
                nested(st.orelse)
            elif isinstance(st, ForRange):
                read(st.init)
                read(st.bound)
                nested(st.body, st.var)
            elif isinstance(st, ByteFor):
                nested(st.body, st.var)
            elif isinstance(st, IndexedFor):
                nested(st.body, st.index, st.elem)
            elif isinstance(st, Reduction):
                if st.seed is not None:
                    read(st.seed)
                scopes.append(set())
                for clause in st.clauses:
                    if isinstance(clause, ForRange):
                        read(clause.init)
                        read(clause.bound)
                    scopes[-1].update(_clause_vars(clause))
                read(st.guard)
                walk(st.pre)
                read(st.tail)
                scopes.pop()
            elif isinstance(st, ast.Return):
                if isinstance(st.value, Reduction):
                    walk([st.value])
                else:
                    read(st.value)
            else:
                read(st)

    walk(nodes)
    return unbound


# --- canonical one-line Sweat emitter ---

_VAR_LIST_ROW = re.compile(
    r"var (?:table\[257\]|[A-Za-z_][A-Za-z0-9_]*)(?:,(?:table\[257\]|[A-Za-z_][A-Za-z0-9_]*))*\Z")
_SINGLE_VAR_ROW = re.compile(r"var ([A-Za-z_][A-Za-z0-9_]*)\Z")


def _name_uses(nodes, name):
    """(stores, loads) of ``name`` in rewritten nodes, counting loop variables."""
    stores = loads = 0

    def walk(n):
        nonlocal stores, loads
        if isinstance(n, MinMaxAssign):
            if isinstance(n.target, ast.Name) and n.target.id == name:
                stores += 1
                loads += 1
            walk(n.value)
        elif isinstance(n, ForRange):
            if n.var == name:
                stores += 1
            walk(n.init)
            walk(n.bound)
            for stmt in n.body:
                walk(stmt)
        elif isinstance(n, ByteFor):
            if n.var == name:
                stores += 1
            for stmt in n.body:
                walk(stmt)
        elif isinstance(n, IndexedFor):
            if name in (n.index, n.elem):
                stores += 1
            for stmt in n.body:
                walk(stmt)
        elif isinstance(n, Reduction):
            for clause in n.clauses:
                if isinstance(clause, ForRange):
                    if clause.var == name:
                        stores += 1
                    walk(clause.init)
                    walk(clause.bound)
                elif isinstance(clause, ByteFor):
                    if clause.var == name:
                        stores += 1
                elif isinstance(clause, IndexedFor):
                    if name in (clause.index, clause.elem):
                        stores += 1
            if n.seed is not None:
                walk(n.seed)
            if n.guard is not None:
                walk(n.guard)
            for stmt in n.pre:
                walk(stmt)
            walk(n.tail)
        elif isinstance(n, ast.Name) and n.id == name:
            if isinstance(n.ctx, ast.Store):
                stores += 1
            elif isinstance(n.ctx, ast.Load):
                loads += 1
        else:
            for child in _children(n):
                walk(child)

    for stmt in nodes:
        walk(stmt)
    return stores, loads


def _inline_len_alias(nodes, hoisted):
    """Find a ``name = len(s)`` cache worth emitting as direct ``s.size`` reads.

    The cache declaration costs more tokens than the extra ``.size`` on each
    read when the name is read at most three times; ``s`` is an immutable
    parameter and a counted loop snapshots its bound once, so every read
    still denotes the same value.  Only a single top-level definition read
    afterwards qualifies, exactly once stored and never hoisted.
    """
    for index, stmt in enumerate(nodes):
        if not (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                and isinstance(stmt.targets[0], ast.Name)
                and _is_len_s(stmt.value)):
            continue
        name = stmt.targets[0].id
        if name in ("s", "table") or name in hoisted:
            continue
        if _name_uses(nodes, name)[0] != 1:
            continue
        if _name_uses(nodes[:index], name)[1] or _name_uses([stmt], name)[1]:
            continue
        if _name_uses(nodes[index + 1:], name)[1] <= 3:
            return name, stmt
    return None, None


def _contains_pattern(values):
    """``E >= LO && E <= HI`` (or ``< HI``) -> (E, LO, HI, inclusive)."""
    left_c, right_c = values
    if not (isinstance(left_c, ast.Compare) and len(left_c.ops) == 1
            and isinstance(left_c.ops[0], ast.GtE)
            and isinstance(right_c, ast.Compare) and len(right_c.ops) == 1):
        return None
    if isinstance(right_c.ops[0], ast.LtE):
        inclusive = True
    elif isinstance(right_c.ops[0], ast.Lt):
        inclusive = False
    else:
        return None
    if not _same_ast(left_c.left, right_c.left):
        return None
    return left_c.left, left_c.comparators[0], right_c.comparators[0], inclusive


def _membership_pattern(values):
    """An ordered list of distinct literals tested against the same name."""
    if len(values) < 3:
        return None
    members = []
    for item in values:
        if not (isinstance(item, ast.Compare) and isinstance(item.ops[0], ast.Eq)
                and isinstance(item.left, ast.Name) and _lit(item.comparators[0])
                and item.left.id == values[0].left.id):
            return None
        members.append(item.comparators[0].value)
    return members if len(set(members)) == len(members) else None


def _read_name(name):
    return f"({name})" if name in CONTEXTUAL_NAMES else name


def _word_operand(word, operand):
    """The short-line formatter treats `down`, `over` and `mod` as names."""
    sep = "" if operand.startswith(("(", "-")) else " "
    return word + sep + operand


class Emitter:
    def __init__(self, task, nodes):
        self.nodes, self.numeric = nodes, task in NUMERIC
        parameter = "n" if self.numeric else "s"
        self.scopes = [{parameter}]
        self.hoisted = _hoisted_names(nodes, parameter)
        self.inline_len, self.inline_stmt = (
            (None, None) if self.numeric
            else _inline_len_alias(nodes, self.hoisted))
        self.named_ret, self.named_decl, self.named_init = self._named_result(parameter)

    def _named_result(self, parameter):
        """A top-level ``var name`` returned last becomes the named
        result ``->name=`` (literal zero) or ``->name=init:`` (simple
        entry-safe initializer). Conservative: the name is not the
        parameter, ``table``, a hoisted/pre-read variable, or any loop
        variable, its first top-level binding is that declaration,
        and at least one real statement remains besides the final
        ``return`` so the short body is never empty."""
        nodes = self.nodes
        if not nodes or not isinstance(nodes[-1], ast.Return):
            return None, None, None
        if not isinstance(nodes[-1].value, ast.Name):
            return None, None, None
        name = nodes[-1].value.id
        # Avoid forming the `min=` and `max=` update tokens in a header.
        if name in (parameter, "table", "min", "max") or name in self.hoisted or name[0].isupper():
            return None, None, None
        for st in nodes:
            if isinstance(st, ForRange) and st.var == name:
                return None, None, None
            if isinstance(st, ByteFor) and st.var == name:
                return None, None, None
            if isinstance(st, IndexedFor) and name in (st.index, st.elem):
                return None, None, None
        decl = None
        init_text = None
        for index, st in enumerate(nodes[:-1]):
            if isinstance(st, ast.Assign) and len(st.targets) == 1 \
                    and isinstance(st.targets[0], ast.Name) \
                    and st.targets[0].id == name:
                # Hoisting a reset across a nested assignment would let
                # the preceding block overwrite the final result.
                if _name_uses(nodes[:index], name) != (0, 0):
                    break
                if _lit(st.value, 0):
                    decl = st
                else:
                    # Entry-safe initializer: integer literal, the
                    # numeric parameter, or the length `#s` (a len(s)
                    # call or its inlined cache alias). Parameters are
                    # never assigned in a kernel tree, so evaluating
                    # the initializer at entry is exact.
                    value = st.value
                    if isinstance(value, ast.Constant) \
                            and type(value.value) is int:
                        decl, init_text = st, str(value.value)
                    elif isinstance(value, ast.Name) and value.id == "n":
                        decl, init_text = st, "n"
                    elif isinstance(value, ast.Name) \
                            and value.id == self.inline_len:
                        decl, init_text = st, "#s"
                    elif _is_len_s(value):
                        decl, init_text = st, "#s"
                break
            if isinstance(st, (ast.AugAssign, MinMaxAssign)):
                tgt = st.target
                if isinstance(tgt, ast.Name) and tgt.id == name:
                    break
        if decl is None:
            return None, None, None
        if not any(st is not decl and st is not self.inline_stmt for st in nodes[:-1]):
            return None, None, None
        return name, decl, init_text

    def declared(self, name):
        return any(name in s for s in self.scopes)

    def operand(self, n, parent, tight, signed_head=False):
        text, level = self.expr(n, signed_head), self.level(n)
        return f"({text})" if level < parent or (tight and level == parent) else text

    @staticmethod
    def level(n):
        if isinstance(n, (Tern, Reduction)):
            return 0
        if isinstance(n, (ast.BoolOp, ast.BinOp)):
            return LEVEL[type(n.op)]
        if isinstance(n, ast.Compare):
            return LEVEL[type(n.ops[0])]
        return UNARY if isinstance(n, ast.UnaryOp) else ATOM

    def expr(self, n, signed_head=False):
        if isinstance(n, AbsE):
            return self.operand(n.inner, ATOM, False) + ".abs()"
        if isinstance(n, Tern):
            if isinstance(n.test, Reduction) and n.test.kind in ("all", "any"):
                # An all/any colon tail stops before `?`, so it binds as
                # the ternary condition without parentheses.
                cond = self.expr(n.test)
            else:
                cond = self.operand(n.test, 1, False)
            # A reduction's colon tail would swallow the ``:``/``?``
            # separators, so parenthesize reductions in branch
            # position (the condition form stops before ``?``).
            then = self.expr(n.then)
            els = self.expr(n.els)
            if isinstance(n.then, Reduction):
                then = "(" + then + ")"
            if isinstance(n.els, Reduction):
                els = "(" + els + ")"
            return cond + "?" + then + ":" + els
        if isinstance(n, Reduction):
            return self._reduction_text(n)
        if _is_int_min_literal(n):
            return str(INT_MIN) + ("i64" if signed_head else "")
        if isinstance(n, ast.Constant):
            if type(n.value) is bool:
                return "true" if n.value else "false"
            return str(n.value) + ("i64" if signed_head else "")
        if isinstance(n, ast.Name):
            if n.id == self.inline_len:
                return "#s"
            return _read_name(n.id) if isinstance(n.ctx, ast.Load) else n.id
        if isinstance(n, ast.Call) and _is_len_s(n):
            return "#s"
        if isinstance(n, ast.Subscript) and isinstance(n.value, ast.Name):
            # An array index expects USize. Preserve signed arithmetic by
            # typing the first operand if it is a literal; its type carries
            # through subsequent operations. A bare nonnegative index is fine.
            signed = n.value.id == "table" and not (_lit(n.slice) and n.slice.value >= 0)
            return f"{n.value.id}[{self.expr(n.slice, signed)}]"
        if isinstance(n, ast.Subscript):
            raise ValueError("unsupported subscript")
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.USub):
            return "-" + self.operand(n.operand, UNARY, True, signed_head)
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.Not):
            return "!" + self.operand(n.operand, UNARY, True)
        if isinstance(n, ast.BoolOp) and isinstance(n.op, ast.And) and len(n.values) == 2:
            contained = _contains_pattern(n.values)
            if contained is not None:
                e_node, lo, hi, inclusive = contained
                own = LEVEL[ast.GtE]
                head = self.operand(e_node, own, True)
                lo_text = self.operand(lo, own, True)
                hi_text = self.operand(hi, own, True)
                # `to` is contextual: a bare operand spelled `to` would
                # be re-read as the range operator, so keep `..=` there.
                # Spacing after `to` follows the formatter's word-operand
                # rule (no space before a parenthesized or negated end).
                if inclusive and "to" not in (head, lo_text, hi_text):
                    return head + " in " + lo_text + " " + _word_operand("to", hi_text)
                return (head + " in " + lo_text
                        + ("..=" if inclusive else "..") + hi_text)
        if isinstance(n, ast.BoolOp) and isinstance(n.op, ast.Or):
            members = _membership_pattern(n.values)
            if members is not None:
                sep = "," if getattr(self, "stream", False) else ", "
                return self.expr(n.values[0].left) + " in [" + sep.join(map(str, members)) + "]"
        if isinstance(n, ast.BoolOp):
            return OPS[type(n.op)].join(
                self.operand(v, self.level(n), True) for v in n.values)
        if isinstance(n, ast.Compare) and len(n.ops) == 1:
            left, op, right = n.left, n.ops[0], n.comparators[0]
        elif isinstance(n, ast.BinOp):
            left, op, right = n.left, n.op, n.right
        else:
            raise ValueError("unsupported expression")
        own = self.level(n)
        lhs = self.operand(left, own, isinstance(n, ast.Compare), signed_head)
        rhs = self.operand(right, own, True)
        # Keep subtraction followed by negation distinct from postfix `--`.
        sep = "- " if isinstance(op, ast.Sub) and rhs.startswith("-") else OPS[type(op)]
        return lhs + sep + rhs

    def block(self, ss, top=False, *, loop=False, tail=False, before_else=False):
        rows = self._rows(ss, top, tail)
        bindings = self.scopes.pop()
        # A colon body ending in a nested control can give the outer
        # `else` to an inner `if`. A ternary's last operand can also
        # consume `else` as a fallback. Close either body explicitly.
        if before_else and ss and (isinstance(ss[-1], (ast.If, ast.While, *LOOPS))
                                   or isinstance(getattr(ss[-1], "value", None), Tern)):
            return " {" + " ".join(rows) + "}"
        if not top and len(ss) == 1 and not bindings:
            # Only loops can take an unbraced nested control. A leading
            # `by` would be parsed as the stride of the loop header.
            simple = isinstance(ss[0], (ast.Assign, ast.AugAssign, ast.Return, MinMaxAssign))
            nested = loop and isinstance(ss[0], (ast.If, ast.While, *LOOPS))
            # In `if d divides n max=x` or `if n in 0..hi min=x`,
            # the assignment can look like an update to the preceding
            # operand. Close the header before assigning a local min/max.
            if ((simple or nested) and not rows[0].startswith(("min=", "max="))
                    and not (loop and re.match(r"by\b", rows[0]))):
                return " " + rows[0]
        if not top and tail and len(ss) > 1 and rows:
            # Tail-of-scope `:` body: runs to the end of the enclosing
            # scope, which is exactly this block's statements.
            return ":" + " ".join(rows)
        if not top:
            return " {" + " ".join(rows) + "}"
        # An initialized named result already has its '=' in the header.
        sep = "" if self.named_init is not None else "=" if self.named_ret else " = "
        return sep + " ".join(rows)

    @staticmethod
    def _append_row(rows, row):
        # After an unbraced statement these tokens can continue the
        # previous RHS (or be misread after ++/--). A reduction's final
        # expression has exactly the same boundary as a function tail.
        if rows and row.startswith(("-", "(", "[")) and not rows[-1].endswith("}"):
            rows[-1] += ";"
        rows.append(row)

    def _rows(self, ss, top, tail=False):
        self.scopes.append(set())
        if top and self.named_ret:
            self.scopes[-1].add(self.named_ret)
        rows = []
        if top and self.hoisted:
            for name in sorted(self.hoisted):
                self.scopes[-1].add(name)
            rows.append("var " + ",".join(sorted(self.hoisted)))
        last = len(ss) - 1
        if top and self.named_ret:
            last -= 1
        for i, st in enumerate(ss):
            if top and self.named_ret and (st is self.named_decl or i == len(ss) - 1):
                continue
            # Only the top-level final `return` drops its keyword; a
            # `return` in a nested tail block keeps it.
            if isinstance(st, ast.Return):
                row = self.stmt(st, top and i == len(ss) - 1)
            else:
                # The last statement of a scope-terminated block is in
                # tail position: a multi-statement control body there
                # emits a `:` body running to the end of the enclosing
                # scope (the closing `}` for a braced block, the line
                # end otherwise), which is exactly its braced
                # statements. A block is scope-terminated when it is
                # the top level, already in tail context, or has more
                # than one statement (so it emits braces or a colon
                # body, either way ending at this block's end); a
                # bare single-statement body is not, since a colon
                # there would swallow what follows the outer control.
                row = self.stmt(st, (top or tail or len(ss) > 1) and i == last)
            if row is None:  # an inlined len(s) cache emits no declaration
                continue
            # Consecutive zero-initialized `var name` rows in this list
            # merge into the formatter's `var a, b` form. The scope add
            # already happened in stmt()/hoisting, so both names bind.
            single_var = _SINGLE_VAR_ROW.match(row)
            if row == "var table[257]" and rows and _VAR_LIST_ROW.match(rows[-1]):
                rows[-1] += ",table[257]"
                continue
            if single_var and rows and _VAR_LIST_ROW.match(rows[-1]):
                rows[-1] += "," + single_var.group(1)
                continue
            self._append_row(rows, row)
        return rows

    def _loop_head(self, n):
        if isinstance(n, ByteFor):
            return f"{n.var}=s"
        if isinstance(n, IndexedFor):
            return f"{n.index},{n.elem}=s"
        hi = self.expr(n.bound)
        span = (hi if not n.inclusive and _lit(n.init, 0)
                else self.expr(n.init) + ("..=" if n.inclusive else "..") + hi)
        step = "" if n.step == 1 else f" by {n.step}"
        return f"{n.var}={span}{step}"

    def _reduction_head(self, n):
        if n.seed is None:
            return n.kind
        value = self.expr(n.seed)
        if value == ("-1" if n.kind in ("find", "argmax", "argmin") else "0"):
            return n.kind
        return f"{n.kind}({value})"

    def _reduction_text(self, n):
        return self._reduction_body(n, self._reduction_head(n) + " " + self._loop_head(n.clauses[0]))

    def _reduction_body(self, n, text):
        for c in n.clauses[1:]:
            text += " for " + self._loop_head(c)
        return self._reduction_tail(n, text)

    def _reduction_tail(self, n, text, *, stream=False):
        if n.guard is not None:
            text += " if " + self.expr(n.guard)
        clause_vars = set().union(*map(_clause_vars, n.clauses))
        self.scopes.append(clause_vars)
        rows = []
        for stmt in n.pre:
            row = self.stmt(stmt, False)
            if row is not None:
                self._append_row(rows, row)
        self._append_row(rows, self.expr(n.tail))
        self.scopes.pop()
        sep = " " if stream and not n.pre and self._bare_term(rows[0]) else ":"
        return text + sep + " ".join(rows)

    def stmt(self, n, tail):
        if isinstance(n, ast.Return):
            return ("" if tail else "return ") + self.expr(n.value)
        if isinstance(n, ast.While) and n.orelse:
            raise ValueError("while-else cannot be emitted")
        if isinstance(n, ast.If):
            # A reduction test needs parentheses: its colon tail would
            # otherwise swallow the following statement (`return ...`).
            branches = []
            while True:
                test = self.expr(n.test)
                if isinstance(n.test, Reduction):
                    test = "(" + test + ")"
                rest = n.orelse
                branches.append("if " + test + self.block(n.body, tail=tail, before_else=bool(rest)))
                if len(rest) != 1 or not isinstance(rest[0], ast.If):
                    break
                n = rest[0]
            return " else ".join(branches) + (" else" + self.block(rest, tail=tail) if rest else "")
        if isinstance(n, ast.While):
            test = self.expr(n.test)
            if isinstance(n.test, Reduction):
                test = "(" + test + ")"
            return "while " + test + self.block(n.body, loop=True, tail=tail)
        if isinstance(n, (ForRange, ByteFor, IndexedFor)):
            return "for " + self._loop_head(n) + self.block(n.body, loop=True, tail=tail)
        if isinstance(n, MinMaxAssign):
            if not (isinstance(n.target, ast.Name) and self.declared(n.target.id)):
                raise ValueError("min/max assignment to undeclared name")
            # Formatter-canonical short form: `v min=E` (space before
            # `min`, none after `=`), like `v+=1` with no spaces.
            return f"{self.expr(n.target)} {'min' if n.is_min else 'max'}={self.expr(n.value)}"
        if isinstance(n, ast.AugAssign):
            op = OPS[type(n.op)]
            # `comptime++ x` can start a compile-time expression.
            if (op in ("+", "-") and _lit(n.value, 1)
                    and not (isinstance(n.target, ast.Name) and n.target.id == "comptime")):
                return self.expr(n.target) + op * 2
            return self.expr(n.target) + op + "=" + self.expr(n.value)
        if isinstance(n, ast.Assign):
            if n is self.inline_stmt:
                return None
            if len(n.targets) != 1:
                raise ValueError("multiple targets")
            t = n.targets[0]
            name = self.expr(t)
            if isinstance(t, ast.Subscript):
                return name + "=" + self.expr(n.value)
            if not isinstance(t, ast.Name):
                raise ValueError("unsupported target")
            if t.id == "table" and not self.declared(t.id):
                self.scopes[-1].add(t.id)
                return "var table[257]"
            value = "[0;257]" if t.id == "table" else self.expr(n.value)
            if isinstance(n.value, Reduction):
                value = "(" + value + ")"
            if self.declared(t.id):
                return name + "=" + value
            self.scopes[-1].add(t.id)
            if _lit(n.value, 0):
                return "var " + name
            return name + ":=" + value
        raise ValueError("unsupported statement")

    def render(self, index):
        if not self.nodes or not isinstance(self.nodes[-1], ast.Return):
            raise ValueError("kernel must end with return")
        head = f"q{index} {'n' if self.numeric else 's'}"
        if self.named_ret:
            head += f"->{self.named_ret}"
            if self.named_init is not None:
                head += f"={self.named_init}:"
        return head + self.block(self.nodes, True)


def render_kernel(task, nodes, index):
    """Validate, rewrite and render one generic tree with sound hoists."""
    return Emitter(task, rewrite_tree(nodes, task)).render(index)


# --- Dispatch arms: common declarations and checked point-of-use aliases ---

LOOPS = (ForRange, ByteFor, IndexedFor)
WINDOW = {**{-d: f"prev{d}" for d in range(3, 16)},
          -2: "prior", -1: "prev", 0: "x", 1: "next", 2: "ahead",
          **{d: f"next{d}" for d in range(3, 16)}}
WINDOWS = {
    "i": WINDOW,
    "j": {**{-d: f"back{d}" for d in range(2, 16)},
          -1: "back", 0: "y", 1: "z",
          **{d: f"forward{d}" for d in range(2, 16)}},
}
# Centered 1-token English window slot names for shared mapped streams
# (`s - C` and `table[s - C]`), assigned strictly when >= 3 distinct arms
# use that transform.
SHIFT_SLOTS = (
    {-2: "two", -1: "one", 0: "num", 1: "sec", 2: "far"},
    {-3: "past", -2: "prev2m", -1: "lag", 0: "mid", 1: "lead"},
)
TABLE_SHIFT_SLOTS = (
    {-1: "pre", 0: "bin", 1: "peer"},
)
STREAM_KEYWORDS = frozenset("""
by before after prefix suffix wrap to and or divides bits digits quotients
mod over down exclusive diff peaks mins ratio memo grid fold split toggle
runs skip fill replace insert ends fit when every primes power rev lex
abs sq flag lag it diag up left
""".split())
POSITIONS = tuple(WINDOWS)
ITER_NAMES = {key for pos, slots in WINDOWS.items() for key in (pos, *slots.values())}
Iteration = collections.namedtuple("Iteration", "pos clause")

# Dispatch-only AST nodes (used only inside DispatchArm, leaving Emitter untouched).
WhenE = collections.namedtuple("WhenE", "value cond")
SqE = collections.namedtuple("SqE", "value")
PrefixAbsE = collections.namedtuple("PrefixAbsE", "value")
EucMod = collections.namedtuple("EucMod", "left right")
Walrus = collections.namedtuple("Walrus", "name value op", defaults=[None])
PostfixExpr = collections.namedtuple("PostfixExpr", "target op pre", defaults=[False])
ChainCmp = collections.namedtuple("ChainCmp", "operands ops")
MinMaxCall = collections.namedtuple("MinMaxCall", "kind args")
MinMaxTargetAug = collections.namedtuple("MinMaxTargetAug", "kind a b op value")
FlagE = collections.namedtuple("FlagE", "cond")
SliceRange = collections.namedtuple("SliceRange", "start end inclusive rev", defaults=[False, False])
SliceEq = collections.namedtuple("SliceEq", "left right steps", defaults=[False])
InSlice = collections.namedtuple("InSlice", "elem target")
CharClass = collections.namedtuple("CharClass", "elem spec")
FillStmt = collections.namedtuple("FillStmt", "count")
ReplaceExpr = collections.namedtuple("ReplaceExpr", "count old new")
InsertStmt = collections.namedtuple("InsertStmt", "value")
MemoExpr = collections.namedtuple("MemoExpr", "value")
RawExpr = collections.namedtuple("RawExpr", "text prec", defaults=[ATOM])


def _initial_bindings(nodes):
    """Only pure, first-use initializers can move to a dispatch header."""
    for i, st in enumerate(nodes):
        if not isinstance(st, ast.Assign) or not isinstance(st.targets[0], ast.Name):
            continue
        name = st.targets[0].id
        if _name_uses(nodes[:i], name) != (0, 0):
            continue
        if _is_table_zero_decl(st):
            yield st, name, "[257]"
        elif (value := _signed_lit(st.value)) is not None and _in_range(value):
            yield st, name, f" = {value}" if value else ""
        elif isinstance(st.value, ast.Name) and st.value.id == "n":
            yield st, name, " = n"


def _common_locals(arms):
    counts = collections.Counter()
    blocked = set(POSITIONS) if arms[0].numeric else ITER_NAMES.copy()
    blocked.update(("min", "max"))  # `var min = ...` formats as an update.
    for arm in arms:
        blocked.update(arm.hoisted)
        for stmt in arm.nodes:
            for node in _walk_nodes(stmt):
                if isinstance(node, LOOPS):
                    blocked.update(_clause_vars(node))
        counts.update((name, init) for _, name, init in _initial_bindings(arm.nodes))
    if "v" in blocked:
        raise ValueError("dispatch result conflicts with a loop binding")
    shared = {"v": ""}
    for (name, init), count in counts.most_common():
        if count > 1 and name not in blocked:
            shared.setdefault(name, init)
    return shared


def _moduli(arms):
    """Name long literal divisors repeated in distinct arms of the module."""
    occupied = set()
    counts = collections.Counter()
    for arm in arms:
        used = set()
        tree = ast.Module(body=arm.nodes, type_ignores=[])
        occupied.update(_names(tree))
        for node in _walk_nodes(tree):
            if isinstance(node, LOOPS):
                occupied.update(_clause_vars(node))
            if isinstance(node, (ast.AugAssign, ast.BinOp)) and isinstance(node.op, ast.Mod):
                rhs = node.value if isinstance(node, ast.AugAssign) else node.right
                if _lit(rhs) and rhs.value >= 1000:
                    used.add(rhs.value)
        counts.update(sorted(used))
    result = {}
    suffix = 1
    for number, arms_using in counts.most_common():
        if arms_using < 3:
            break
        name = "MOD"
        while name in occupied:
            suffix += 1
            name = f"MOD{suffix}"
        result[number] = name
        occupied.add(name)
    return result


def _constants(moduli):
    return [f"const {name}: Int = {number}" for number, name in moduli.items()]


def _neighbor_offset(index, pos):
    if isinstance(index, ast.Name) and index.id == pos:
        return 0
    if (isinstance(index, ast.BinOp) and isinstance(index.left, ast.Name)
            and index.left.id == pos and _lit(index.right)
            and 1 <= index.right.value <= 15):
        if isinstance(index.op, ast.Add):
            return index.right.value
        if isinstance(index.op, ast.Sub):
            return -index.right.value
    return None


def _neighbor(index, pos):
    off = _neighbor_offset(index, pos)
    return None if off is None else WINDOWS[pos].get(off)


Span = collections.namedtuple("Span", "start inclusive trim step")


def _span_text(shape, extent=""):
    """Write the same range explicitly in the header or relative to `each`."""
    start, inclusive, trim, step = shape
    text = ""
    if extent or start or inclusive or trim >= 0:
        text = (str(start) if extent or start or inclusive else "") + ("..=" if inclusive else "..") + extent
        if trim >= 0:
            text += (" - " if extent else "-") + str(trim)
    if step != 1:
        text += (" " if text else "") + f"by {step}"
    return text


def _shared_iteration(entries, shared):
    """Count distinct arms using each operation, mapped window or range."""
    counts = collections.Counter()
    polarities = collections.defaultdict(collections.Counter)
    accesses = collections.Counter()
    ranges = collections.Counter()
    divisors = collections.Counter()
    shift_arms = collections.Counter()
    shift_offsets = collections.defaultdict(set)
    tshift_arms = collections.Counter()
    tshift_offsets = collections.defaultdict(set)
    lengths = []
    numeric = entries[0][1].numeric
    occupied = set(shared) | ITER_NAMES | {"s", "n", "selector"} | (
        STREAM_KEYWORDS - ({"sq"} if numeric else {"lag"})
    )
    # A nested default is shared only if it works in three distinct
    # arms. Recount the actual emitted operations after any fallback.
    for _, arm in entries:
        arm.arm(shared, levels=len(POSITIONS))
    levels = 2 if (not numeric and sum(arm.depth >= 2 for _, arm in entries) >= 3) else 1
    for _, arm in entries:
        if levels != len(POSITIONS):
            arm.arm(shared, levels=levels)
        counts.update(sorted(arm.normalizations))
        for pkey, pol in arm.polarities.items():
            polarities[pkey][pol] += 1
        accesses.update(sorted(arm.subscripts))
        ranges.update(sorted(arm.ranges))
        for skey, offs in arm.shift_uses.items():
            shift_arms[skey] += 1
            shift_offsets[skey].update(offs)
        for tskey, offs in arm.table_shift_uses.items():
            tshift_arms[tskey] += 1
            tshift_offsets[tskey].update(offs)
        lengths.append(arm.lengths.copy())
        divisors.update(d for d in arm.lengths if d > 1)
        tree = ast.Module(body=arm.nodes, type_ignores=[])
        occupied.update(_names(tree) - {"len"})
        for node in _walk_nodes(tree):
            if isinstance(node, LOOPS):
                occupied.update(_clause_vars(node))

    def fresh(stem):
        name = stem
        suffix = 1
        while name in occupied:
            suffix += 1
            name = f"{stem}{suffix}"
        occupied.add(name)
        return name

    # Promote mapped byte-shift windows `s - C` when >= 3 distinct arms use
    # that shift across multiple offsets (radius > 0).
    shift_windows = {}
    if not numeric:
        slot_idx = 0
        for (pos, bias), uses in shift_arms.most_common():
            if uses < 3 or pos != POSITIONS[0]:
                continue
            offs = shift_offsets[pos, bias]
            if not any(o != 0 for o in offs):
                continue
            table_map = SHIFT_SLOTS[slot_idx] if slot_idx < len(SHIFT_SLOTS) else {}
            slot_idx += 1
            mapping = {}
            for off in sorted(offs):
                stem = table_map.get(off)
                if stem is None:
                    stem = "num" if off == 0 else (f"m{-off}" if off < 0 else f"p{off}")
                mapping[off] = fresh(stem)
            shift_windows[pos, bias] = mapping

    # Promote mapped table windows `table[s - C]` when >= 3 distinct arms use
    # that transform across multiple offsets (radius > 0).
    table_windows = {}
    if not numeric and shared.get("table") == "[257]":
        tslot_idx = 0
        for (pos, bias), uses in tshift_arms.most_common():
            if uses < 3 or pos != POSITIONS[0]:
                continue
            offs = tshift_offsets[pos, bias]
            if not any(o != 0 for o in offs):
                continue
            table_map = TABLE_SHIFT_SLOTS[tslot_idx] if tslot_idx < len(TABLE_SHIFT_SLOTS) else {}
            tslot_idx += 1
            mapping = {}
            for off in sorted(offs):
                stem = table_map.get(off)
                if stem is None:
                    stem = "bin" if off == 0 else (f"bm{-off}" if off < 0 else f"bp{off}")
                mapping[off] = fresh(stem)
            table_windows[pos, bias] = mapping

    # Reserve `len`/`half` before views so extent names never collide.
    named = [d for d, uses in divisors.most_common() if uses >= 3][:31]
    extents = {}
    if not numeric:
        if len(named) < 31 and sum(c[1] > sum(c[d] for d in named) for c in lengths) >= 3:
            extents[1] = fresh("len")
        for d in named:
            extents[d] = fresh("half" if d == 2 else "groups")

    views = {}
    # Order views so base views (`sq`) precede dependent views (`within`).
    ordered_keys = sorted(counts.most_common(), key=lambda kv: (kv[0][0] == "sq", -kv[1], kv[0]))
    for key, uses in ordered_keys:
        if uses < 3 or len(views) == 31:
            break
        left, op, bias = key
        # Skip scalar byte-shift views already covered by a mapped stream window.
        if (not numeric and op == "-" and isinstance(bias, int)
                and (POSITIONS[0], bias) in shift_windows
                and left in WINDOWS[POSITIONS[0]].values()):
            continue
        if numeric:
            if (left, op, bias) == ("i", "*", "i"):
                views[key] = fresh("sq")
            elif (left, op, bias) == ("sq", "<=", "n") and ("i", "*", "i") in views:
                views[key] = fresh("within")
            continue
        if left in POSITIONS:
            stem = "first" if op == "==" else "later"
        elif op == "<":
            # Majority polarity: choose `high = x >= C` when >= strictly beats <.
            ge_cnt = polarities[key].get(">=", 0)
            lt_cnt = polarities[key].get("<", 0)
            if ge_cnt > lt_cnt:
                key = (left, ">=", bias)
                stem = "high"
            else:
                stem = "below"
        elif op == ">":
            stem = "rising"
        elif bias == ord("0"):
            stem = "num" if left == "x" else "sec"
        else:
            stem = "mid"
        views[key] = fresh(stem)

    places = {}
    for key, uses in accesses.most_common():
        if uses < 3 or len(views) + len(places) == 31 or shared.get("table") != "[257]":
            break
        # Skip table accesses already covered by a mapped table window.
        if (not numeric and key[1] == "-" and isinstance(key[2], int)
                and (POSITIONS[0], key[2]) in table_windows
                and key[0] in WINDOWS[POSITIONS[0]].values()):
            continue
        if not key[1] or key in views:
            places[key] = fresh({"i": "slot", "j": "col"}.get(key[0], "bin"))

    spans = {}
    for (pos, shape), uses in ranges.most_common():
        if uses < 3 or len(spans) == 31:
            break
        if numeric and shape == Span(1, True, -1, 1):
            stem = "full"
        elif shape.step == 2 and shape.start == 0 and shape.trim == -1 and not shape.inclusive:
            stem = "pair"
        elif shape.step != 1:
            stem = "strided"
        elif shape.start and shape.trim > 0:
            stem = "inside"
        elif shape.trim > 0:
            stem = "prefix"
        else:
            stem = "tail"
        spans[pos, shape] = fresh(stem)
    return views, spans, places, extents, levels, shift_windows, table_windows


Rotation = collections.namedtuple("Rotation", "left right value")
Square = collections.namedtuple("Square", "value")


def _private_squares(red, root):
    """Inline `d=E; d*d` and two independent squares in statement order."""
    if len(red.pre) == 1:
        terms = [red.tail]
    elif (len(red.pre) == 2 and isinstance(red.tail, ast.BinOp)
          and isinstance(red.tail.op, ast.Add)):
        terms = [red.tail.left, red.tail.right]
    else:
        return red
    squares = []
    for decl, term in zip(red.pre, terms):
        if not (isinstance(decl, ast.Assign) and len(decl.targets) == 1
                and isinstance(decl.targets[0], ast.Name) and isinstance(decl.value, ast.BinOp)
                and isinstance(term, ast.BinOp) and isinstance(term.op, ast.Mult)
                and isinstance(term.left, ast.Name) and isinstance(term.right, ast.Name)
                and decl.targets[0].id == term.left.id == term.right.id
                and _name_uses(root, term.left.id) == (1, 2)):
            return red
        if not squares and len(terms) == 2:
            bounds = _abs_interval(decl.value)
            if bounds is None or max(map(abs, bounds)) ** 2 > INT_MAX:
                return red
        squares.append(Square(decl.value))
    tail = squares[0] if len(squares) == 1 else ast.BinOp(squares[0], ast.Add(), squares[1])
    return red._replace(pre=[], tail=tail)


def _rotation(ss, root):
    """Match a private t=E; a=b; b=t at the end of a nested block."""
    if len(ss) < 3 or not all(isinstance(s, ast.Assign) and len(s.targets) == 1
                              and isinstance(s.targets[0], ast.Name) for s in ss[-3:]):
        return None
    tmp, first, last = ss[-3:]
    t, a, b = (s.targets[0].id for s in ss[-3:])
    if (len({t, a, b}) != 3 or not isinstance(first.value, ast.Name) or first.value.id != b
            or not isinstance(last.value, ast.Name) or last.value.id != t
            or not _is_pure(tmp.value, set(), t) or _name_uses(root, t) != (1, 1)):
        return None
    return Rotation(a, b, tmp.value)


def _rotation_tail(body, root):
    """Can this tail emit a parallel assignment before a closing brace?

    After a `for` or `steps` colon the formatter can still treat the
    first comma as part of an indexed loop binding. Follow nested tail
    blocks because a conditional can share the same closing delimiter.
    """
    if not body:
        return False
    last = body[-1]
    if isinstance(last, (ast.If, ast.While, *LOOPS)):
        return (_rotation_tail(last.body, root) or
                isinstance(last, ast.If) and _rotation_tail(last.orelse, root))
    return _rotation(body, root) is not None


def _guarded_truth(nodes):
    """Keep a rejecting guard ahead of a short-circuit all-test."""
    if len(nodes) < 2 or not isinstance(nodes[-1], ast.Return):
        return nodes
    guard, test = nodes[-2], nodes[-1].value
    if not (isinstance(guard, ast.If) and not guard.orelse and len(guard.body) == 1
            and isinstance(guard.body[0], ast.Return) and _lit(guard.body[0].value, 0)
            and isinstance(test, Tern) and _lit(test.then, 0) and _lit(test.els, 1)
            and isinstance(test.test, Reduction) and test.test.kind == "any"
            and not test.test.pre and test.test.guard is None):
        return nodes
    all_test = test.test._replace(kind="all", tail=_negate(test.test.tail))
    cond = ast.BoolOp(op=ast.And(), values=[_negate(guard.test), all_test])
    return [*nodes[:-2], ast.Return(Tern(cond, test.els, test.then))]


def _digit_iteration(nodes, index):
    """Prove that advancing a private copy instead of the original is unobservable."""
    loop = nodes[index]
    if not isinstance(loop, (ForRange, ast.While)) or len(loop.body) < 2:
        return None
    step = loop.body[-1]
    if not (isinstance(step, ast.AugAssign) and isinstance(step.op, ast.FloorDiv)
            and isinstance(step.target, ast.Name) and _lit(step.value)
            and step.value.value in (2, 10)):
        return None
    name, base = step.target.id, step.value.value
    if _name_uses(nodes[index + 1:], name) != (0, 0):
        return None
    width = ""
    if isinstance(loop, ForRange):
        if (loop.inclusive or loop.step != 1 or not _lit(loop.init, 0)
                or not _lit(loop.bound) or loop.bound.value < 0
                or _name_uses(loop.body, loop.var) != (0, 0)):
            return None
        width = f"({loop.bound.value})"
    else:
        cond = loop.test
        if not (not loop.orelse and isinstance(cond, ast.Compare) and len(cond.ops) == 1
                and isinstance(cond.ops[0], ast.Gt) and isinstance(cond.left, ast.Name)
                and cond.left.id == name and _lit(cond.comparators[0], 0)):
            return None
    body = loop.body[:-1]
    stores, reads = _name_uses(body, name)
    if stores or not reads:
        return None
    uses = set()
    for st in body:
        for node in _walk_nodes(st):
            # A nested clause can rebind the source, and its saved original
            # body may contain copies of expressions no longer emitted.
            if isinstance(node, (*LOOPS, Reduction, ast.While)):
                return None
            if (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod)
                    and isinstance(node.left, ast.Name) and node.left.id == name and _lit(node.right, base)):
                uses.add(node)
    if len(uses) != reads:
        return None
    return ("bit" if base == 2 else "digit"), width, name, uses


def _quotient_sum(loop):
    """A private positive loop dividing before the sole contribution."""
    if not (isinstance(loop, ast.While) and not loop.orelse and len(loop.body) == 2):
        return None
    step, update = loop.body
    test = loop.test
    if (isinstance(step, ast.AugAssign) and isinstance(step.op, ast.FloorDiv)
            and isinstance(step.target, ast.Name) and step.target.id != "v"
            and _lit(step.value) and 2 <= step.value.value <= INT_MAX
            and isinstance(test, ast.Compare) and len(test.ops) == 1
            and isinstance(test.ops[0], ast.Gt) and _lit(test.comparators[0], 0)
            and isinstance(test.left, ast.Name) and test.left.id == step.target.id
            and isinstance(update, ast.AugAssign) and isinstance(update.op, ast.Add)
            and isinstance(update.target, ast.Name) and update.target.id == "v"
            and isinstance(update.value, ast.Name) and update.value.id == step.target.id):
        return f"sum quotients({step.value.value})", step.target.id
    return None


def _digit_result(loop, plan):
    stem, width, source, reads = plan
    if len(loop.body) != 2:
        return None
    update = loop.body[0]
    if (isinstance(update, ast.AugAssign) and isinstance(update.op, ast.Add)
            and isinstance(update.target, ast.Name) and update.target.id == "v"
            and isinstance(update.value, ast.BinOp) and update.value in reads):
        return f"sum {stem}s{width}", source
    if (isinstance(update, ast.Assign) and len(update.targets) == 1
            and isinstance(update.targets[0], ast.Name) and update.targets[0].id == "v"
            and isinstance(update.value, ast.BinOp) and isinstance(update.value.op, ast.Add)
            and isinstance(update.value.right, ast.BinOp) and update.value.right in reads):
        scale = update.value.left
        if (isinstance(scale, ast.BinOp) and isinstance(scale.op, ast.Mult)
                and isinstance(scale.left, ast.Name) and scale.left.id == "v"
                and _lit(scale.right, 2 if stem == "bit" else 10)):
            return f"pack {stem}s{width}", source
    return None


def _divisibility(test, *, allow_expr=False):
    # In a short body, `divides (name)` is a call to `divides`.
    if not (isinstance(test, ast.Compare) and len(test.ops) == 1
            and isinstance(test.ops[0], ast.Eq) and _lit(test.comparators[0], 0)
            and isinstance(test.left, ast.BinOp) and isinstance(test.left.op, ast.Mod)):
        return None
    lhs = test.left.left
    if isinstance(lhs, ast.Name):
        if lhs.id in CONTEXTUAL_NAMES:
            return None
    elif not (allow_expr and isinstance(lhs, ast.BinOp) and isinstance(lhs.op, (ast.Add, ast.Sub))):
        return None
    d = test.left.right
    if isinstance(d, ast.Name) or (_lit(d) and d.value >= 0):
        return lhs, d


def _division_result(nodes):
    """Require the exact predicate, divisor and order of both updates."""
    if len(nodes) < 3:
        return None
    loop, ret = nodes[-2:]
    if not (isinstance(loop, ast.While) and not loop.orelse and len(loop.body) == 2
            and isinstance(loop.test, ast.Compare) and len(loop.test.ops) == 1
            and isinstance(ret, ast.Return) and isinstance(ret.value, ast.Name)):
        return None
    name = ret.value.id
    start, decl = _find_declaration(nodes, len(nodes) - 2, name)
    if (decl is None or not _lit(decl.value) or _name_uses(nodes[:start], name) != (0, 0)
            or _name_uses(nodes[start + 1:-2], name) != (0, 0)):
        return None
    test = loop.test
    exact = isinstance(test.ops[0], ast.Eq)
    step, inc = reversed(loop.body) if exact else loop.body
    if not (isinstance(step, ast.AugAssign) and isinstance(step.op, ast.FloorDiv)
            and isinstance(step.target, ast.Name) and step.target.id != name
            and _lit(step.value) and 2 <= step.value.value <= INT_MAX
            and _positive_step(inc) == (name, 1)):
        return None
    source, base = step.target.id, step.value.value
    left, bound = test.left, test.comparators[0]
    if exact:
        if not (isinstance(left, ast.BinOp) and isinstance(left.op, ast.Mod)
                and _lit(left.right, base) and _lit(bound, 0)):
            return None
        left = left.left
    elif not ((isinstance(test.ops[0], ast.Gt) and _lit(bound, base - 1))
              or (isinstance(test.ops[0], ast.GtE) and _lit(bound, base))):
        return None
    if not isinstance(left, ast.Name) or left.id != source:
        return None
    seed = "" if _lit(decl.value, 0) else f"({decl.value.value})"
    return decl, f"steps{seed}{' exact' if exact else ''} divisions({base})", source


def _positive_step(st):
    if (isinstance(st, ast.AugAssign) and isinstance(st.op, ast.Add)
            and isinstance(st.target, ast.Name) and _lit(st.value)
            and 0 < st.value.value <= INT_MAX):
        return st.target.id, st.value.value
    return None


def _trailing_step(body):
    """Factor a common, checked step without crossing another operation."""
    if not body:
        return None
    last = body[-1]
    if update := _positive_step(last):
        return (*update, body[:-1])
    if not (isinstance(last, ast.If) and last.body and last.orelse):
        return None
    left, right = _positive_step(last.body[-1]), _positive_step(last.orelse[-1])
    if not left or not right or left[0] != right[0]:
        return None
    step = min(left[1], right[1])

    def residual(branch, amount):
        if amount == step:
            return branch[:-1]
        diff = ast.AugAssign(target=branch[-1].target, op=ast.Add(),
                             value=ast.Constant(amount - step))
        return [*branch[:-1], diff]

    yes, no = residual(last.body, left[1]), residual(last.orelse, right[1])
    if not yes:  # Never discard a potentially trapping predicate.
        return None
    return left[0], step, [*body[:-1], ast.If(test=last.test, body=yes, orelse=no)]


def _progression(nodes, index, shared):
    """A mutable while counter is local; its final value must be dead."""
    loop = nodes[index]
    if not isinstance(loop, ast.While) or loop.orelse:
        return None
    update = _trailing_step(loop.body)
    if not update:
        return None
    name, step, body = update
    if (name in shared or name not in _names(loop.test, ast.Load)
            or _name_uses(nodes[index + 1:], name) != (0, 0)):
        return None
    start, decl = _find_declaration(nodes, index, name)
    if (decl is None or _name_uses(nodes[:start], name) != (0, 0)
            or _name_uses(nodes[start + 1:index], name) != (0, 0)):
        return None
    init = decl.value
    if not (_signed_lit(init) is not None or _is_len_s(init)
            or isinstance(init, ast.Name) and init.id == "n"):
        return None
    for st in body:
        for n in _walk_nodes(st):
            if (isinstance(n, (ast.Continue, ast.Break))
                    or isinstance(n, LOOPS) and name in _clause_vars(n)):
                return None
    return decl, name, step, body


def _scaled_result(nodes, progress, *, stream=False):
    """One private accumulator, one counter and no other statements."""
    if len(nodes) not in (3, 4):
        return None
    loop, ret = nodes[-2:]
    if not isinstance(ret, ast.Return) or not isinstance(ret.value, ast.Name):
        return None
    if len(nodes) == 3 and isinstance(loop, ForRange):
        seed, clause, live = nodes[0], loop, False
    elif len(nodes) == 4 and id(loop) in progress:
        decl, counter, step, body = progress[id(loop)]
        test = loop.test
        if not (isinstance(test, ast.Compare) and isinstance(test.left, ast.Name)
                and test.left.id == counter and isinstance(test.ops[0], (ast.Lt, ast.LtE))):
            return None
        seed = nodes[1] if nodes[0] is decl else nodes[0]
        clause = ForRange(counter, decl.value, test.comparators[0],
                          isinstance(test.ops[0], ast.LtE), body, step)
        live = True
    else:
        return None
    name = ret.value.id
    if (len(clause.body) != 1 or _name_uses(nodes, name) != (2, 2)
            or not all(isinstance(st, ast.Assign) and isinstance(st.targets[0], ast.Name)
                       and st.targets[0].id == name for st in (seed, clause.body[0]))):
        return None
    expr = clause.body[0].value
    if not (isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Mod, ast.FloorDiv))
            and isinstance(expr.left, ast.BinOp) and isinstance(expr.left.left, ast.Name)
            and expr.left.left.id == name and isinstance(expr.left.op, (ast.Add, ast.Mult))):
        return None
    product = isinstance(expr.left.op, ast.Mult)
    if not _lit(seed.value, int(product)):
        return None
    # Identity-prefix proof (`2..=n` -> `1..=n`):
    # - `sum while 2..=n mod i K`: at i=1, `(0 + K) % 1 == 0` for any pure literal K.
    # - `product while 2..=n mod M` (term=i): at i=1, `(1 * 1) % M == 1` for literal M >= 2.
    if (stream and live and clause.inclusive and clause.step == 1 and _lit(clause.init, 2)
            and isinstance(clause.bound, ast.Name) and clause.bound.id == "n"
            and isinstance(expr.op, ast.Mod)):
        if (not product and _reads(expr.right, clause.var)
                and _signed_lit(expr.left.right) is not None):
            clause = clause._replace(init=ast.Constant(1))
        elif (product and _reads(expr.left.right, clause.var)
              and _lit(expr.right) and expr.right.value >= 2):
            clause = clause._replace(init=ast.Constant(1))
    # Trap-exact `1..=K -> 0..K` index shift (`K >= 2`) for `product 1..=K over i (n + 1 - i)`:
    # At n=INT_MAX original overflows on n+1 (i=1) and shifted overflows on INT_MAX*(INT_MAX-1) (i=1);
    # at n=INT_MIN both overflow on INT_MIN-1; for all in-range n the partial products match identically.
    if (stream and not live and product and clause.inclusive and clause.step == 1
            and _lit(clause.init, 1) and _lit(clause.bound) and clause.bound.value >= 2
            and isinstance(expr.op, ast.FloorDiv) and _reads(expr.right, clause.var)):
        fac = expr.left.right
        if (isinstance(fac, ast.BinOp) and isinstance(fac.op, ast.Sub)
                and _reads(fac.right, clause.var)
                and isinstance(fac.left, ast.BinOp) and isinstance(fac.left.op, ast.Add)
                and isinstance(fac.left.left, ast.Name) and fac.left.left.id == "n"
                and _lit(fac.left.right, 1)):
            new_fac = ast.BinOp(left=fac.left.left, op=ast.Sub(),
                                right=ast.Name(id=clause.var, ctx=ast.Load()))
            new_div = ast.BinOp(left=ast.Name(id=clause.var, ctx=ast.Load()),
                                op=ast.Add(), right=ast.Constant(1))
            expr = ast.BinOp(left=ast.BinOp(left=expr.left.left, op=ast.Mult(), right=new_fac),
                             op=ast.FloorDiv(), right=new_div)
            clause = clause._replace(init=ast.Constant(0), inclusive=False)
    return clause, live, "product" if product else "sum", expr


def _step_result(nodes, shared):
    """Return a private counter directly; never move an earlier increment."""
    if len(nodes) < 3:
        return None
    loop, ret = nodes[-2:]
    if not (isinstance(loop, ast.While) and not loop.orelse and loop.body
            and isinstance(ret, ast.Return) and isinstance(ret.value, ast.Name)):
        return None
    name = ret.value.id
    if _positive_step(loop.body[-1]) != (name, 1):
        return None
    start, decl = _find_declaration(nodes, len(nodes) - 2, name)
    if (decl is None or not _entry_safe(decl.value)
            or _name_uses(nodes[:start], name) != (0, 0)
            or _name_uses(nodes[start + 1:-2], name) != (0, 0)):
        return None
    body = loop.body[:-1]
    if any(isinstance(n, (ast.Break, ast.Continue, Reduction))
           or isinstance(n, LOOPS) and name in _clause_vars(n)
           for n in _walk_nodes(loop)):
        return None
    named = not body or _name_uses([loop.test, *body], name) != (0, 0)
    if named and name in shared:
        return None
    return decl, name if named else None


def _live_search(nodes):
    """A private counter, a single exit test, then a checked unit step."""
    if len(nodes) < 3:
        return None
    decl, loop, miss = nodes[-3:]
    if not (isinstance(decl, ast.Assign) and isinstance(decl.targets[0], ast.Name)
            and isinstance(loop, ast.While) and not loop.orelse and len(loop.body) == 2
            and isinstance(miss, ast.Return) and _entry_safe(miss.value)):
        return None
    name = decl.targets[0].id
    hit, update = loop.body
    if not (isinstance(hit, ast.If) and not hit.orelse and len(hit.body) == 1
            and isinstance(hit.body[0], ast.Return) and isinstance(update, ast.AugAssign)
            and isinstance(update.target, ast.Name) and update.target.id == name
            and _lit(update.value, 1) and name not in ("n", "s", "v", "table")
            and _is_pure(decl.value, set(), name)
            and _name_uses(nodes[:-3], name) == (0, 0)
            and not _name_uses([loop.test, hit], name)[0]):
        return None
    if isinstance(update.op, ast.Add):
        direction, bound = "while", loop.test
    elif (isinstance(update.op, ast.Sub) and isinstance(loop.test, ast.Compare)
          and len(loop.test.ops) == 1 and isinstance(loop.test.ops[0], ast.Gt)
          and isinstance(loop.test.left, ast.Name) and loop.test.left.id == name):
        direction, bound = "down", loop.test.comparators[0]
    else:
        return None
    value = hit.body[0].value
    if isinstance(value, ast.Name) and value.id == name:
        return 3, "find", direction, bound, hit.test, None
    if (_lit(value, 0) and _lit(miss.value, 1)) or (_lit(value, 1) and _lit(miss.value, 0)):
        kind = "all" if _lit(value, 0) else "any"
        test = _negate(hit.test) if kind == "all" else hit.test
        if len(nodes) >= 4:
            guard = nodes[-4]
            if (isinstance(guard, ast.If) and not guard.orelse and len(guard.body) == 1
                    and isinstance(guard.body[0], ast.Return) and _lit(guard.body[0].value, 0)):
                return 4, kind, direction, bound, test, _negate(guard.test)
        return 3, kind, direction, bound, test, None
    return None


def _projected_find(nodes):
    """Keep the hit expression behind the predicate, including its traps."""
    if len(nodes) < 2:
        return None
    loop, miss = nodes[-2:]
    if not (isinstance(loop, LOOPS) and loop.body and isinstance(miss, ast.Return)
            and _entry_safe(miss.value)):
        return None
    hit = loop.body[-1]
    if not (isinstance(hit, ast.If) and not hit.orelse and len(hit.body) == 1
            and isinstance(hit.body[0], ast.Return)
            and isinstance(hit.body[0].value, ast.BinOp)
            and not isinstance(hit.test, Reduction)
            and not any(_name_uses(loop.body, v)[0] for v in _clause_vars(loop))):
        return None
    return (Reduction("find", [loop._replace(body=[])], None, loop.body[:-1],
                      hit.test, miss.value), hit.body[0].value)


def _bisection(nodes, shared):
    """Match an entire first-false or last-true loop with private bounds."""
    if len(nodes) != 4:
        return None
    lower, upper, loop, result = nodes
    if not (isinstance(loop, ast.While) and not loop.orelse and len(loop.body) == 2
            and isinstance(result, ast.Return) and isinstance(result.value, ast.Name)
            and isinstance(loop.test, ast.Compare) and len(loop.test.ops) == 1
            and isinstance(loop.test.ops[0], ast.Lt)):
        return None
    probe, branch = loop.body
    if not (isinstance(branch, ast.If) and len(branch.body) == len(branch.orelse) == 1):
        return None
    yes, no = branch.body[0], branch.orelse[0]
    assignments = (lower, upper, probe, yes, no)
    if not all(isinstance(s, ast.Assign) and len(s.targets) == 1
               and isinstance(s.targets[0], ast.Name) for s in assignments):
        return None
    lo, hi, mid, advance, stop = (s.targets[0].id for s in assignments)
    if (len({lo, hi, mid}) != 3 or mid in shared or result.value.id != lo
            or (advance, stop) != (lo, hi) or not _lit(lower.value) or lower.value.value < 0
            or _names(upper.value) & {lo, hi, mid} or _names(branch.test) & {lo, hi}
            or any(isinstance(n, Reduction) for expr in (upper.value, branch.test)
                   for n in _walk_nodes(expr))):
        return None

    def reads(node, name):
        return isinstance(node, ast.Name) and node.id == name

    def successor(node, name):
        return (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add)
                and reads(node.left, name) and _lit(node.right, 1))

    # At every probe, 0 <= lo < hi. If lo+hi fits it is nonnegative,
    # so the arithmetic right shift is exactly signed division by two.
    expr = probe.value
    if not (isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.FloorDiv)
            and _lit(expr.right, 2) and isinstance(expr.left, ast.BinOp)
            and isinstance(expr.left.op, ast.Add) and reads(expr.left.left, lo)
            and reads(expr.left.right, hi) and reads(loop.test.comparators[0], hi)
            and reads(no.value, mid)):
        return None
    last = successor(loop.test.left, lo) and reads(yes.value, mid)
    if last or reads(loop.test.left, lo) and successor(yes.value, mid):
        return last, mid, lower.value, upper.value, branch.test
    return None


def _relative_pair(outer, inner):
    """Both headers already passed the default binding and capture checks."""
    if not isinstance(inner, ForRange) or outer.step != inner.step:
        return None
    if (not inner.inclusive and _same_ast(outer.init, inner.init)
            and isinstance(inner.bound, ast.Name) and inner.bound.id == outer.var):
        return "before"
    start = inner.init
    if (outer.inclusive == inner.inclusive and _same_ast(outer.bound, inner.bound)
            and isinstance(start, ast.BinOp) and isinstance(start.op, ast.Add)
            and isinstance(start.left, ast.Name) and start.left.id == outer.var
            and _lit(start.right, outer.step)):
        return "after"
    return None


def _reads(expr, name):
    return isinstance(expr, ast.Name) and expr.id == name


def _starts(st, value=0):
    """A private scalar initializer, with a known constant seed."""
    if (isinstance(st, ast.Assign) and len(st.targets) == 1
            and isinstance(st.targets[0], ast.Name) and _lit(st.value, value)
            and st.targets[0].id not in {"n", "s", "table"}):
        return st.targets[0].id


def _changes(st, name, op, value=None):
    return (isinstance(st, ast.AugAssign) and _reads(st.target, name)
            and isinstance(st.op, op) and (value is None or _lit(st.value, value)))


def _one_test(st):
    return (isinstance(st, ast.If) and not st.orelse and len(st.body) == 1
            and isinstance(st.test, ast.Compare) and len(st.test.ops) == 1
            and _lit(st.test.comparators[0]))


def _balance_plan(st, name):
    """Match two opposite unit steps. Test each bound before that step."""
    if (not isinstance(st, ast.If) or len(st.body) != 1 or len(st.orelse) != 1
            or name in _names(st.test) or not isinstance(st.test, ast.Compare)
            or len(st.test.ops) != 1 or any(isinstance(n, Reduction) for n in _walk_nodes(st.test))):
        return None
    yes, no = st.body[0], st.orelse[0]
    for up, down, test in ((yes, no, st.test), (no, yes, _negate(st.test))):
        bounds = ""
        if _one_test(up) and _one_test(down):
            if not (_reads(up.test.left, name) and _reads(down.test.left, name)
                    and isinstance(up.test.ops[0], ast.Lt) and isinstance(down.test.ops[0], ast.Gt)
                    and _lit(down.test.comparators[0], 0) and up.test.comparators[0].value >= 0):
                continue
            bounds = f" ..={up.test.comparators[0].value}"
            up, down = up.body[0], down.body[0]
        if _changes(up, name, ast.Add, 1) and _changes(down, name, ast.Sub, 1):
            return bounds, test
    return None


def _rolling_plan(n, name):
    """Prove add-current, then conditional subtract-past, then full windows."""
    c = n.clauses[0]
    if (not isinstance(c, ForRange) or n.kind not in ("max", "min")
            or not _lit(n.seed, 0) or len(n.pre) != 2 or not isinstance(n.tail, Tern)):
        return None
    add, expire = n.pre
    tail = n.tail
    if not (_changes(add, name, ast.Add) and _one_test(expire)
            and _reads(expire.test.left, c.var) and isinstance(expire.test.ops[0], ast.GtE)
            and _changes(expire.body[0], name, ast.Sub) and _reads(tail.then, name)
            and _lit(tail.els, 0) and isinstance(tail.test, ast.Compare)
            and len(tail.test.ops) == 1 and isinstance(tail.test.ops[0], ast.GtE)
            and _reads(tail.test.left, c.var)):
        return None
    width = expire.test.comparators[0].value
    if width <= 0 or not _lit(tail.test.comparators[0], width - 1):
        return None
    now, old = add.value, expire.body[0].value
    if isinstance(now, ast.BinOp):
        if not (isinstance(now.op, ast.Sub) and _lit(now.right)
                and isinstance(old, ast.BinOp) and isinstance(old.op, ast.Sub)
                and _lit(old.right, now.right.value)):
            return None
        now, old = now.left, old.left
    if (isinstance(now, ast.Subscript) and _reads(now.value, "s") and _reads(now.slice, c.var)
            and isinstance(old, ast.Subscript) and _reads(old.value, "s")
            and isinstance(old.slice, ast.BinOp) and isinstance(old.slice.op, ast.Sub)
            and _reads(old.slice.left, c.var) and _lit(old.slice.right, width)):
        return width, add.value


def _computed_result(nodes):
    """Recognize private scans and extrema whose only output is the return."""
    if len(nodes) < 3 or not isinstance(nodes[-1], ast.Return) or not isinstance(nodes[-1].value, ast.Name):
        return nodes
    name = nodes[-1].value.id
    loop = nodes[-2]
    if not isinstance(loop, LOOPS):
        return nodes

    def zero(st):
        if (isinstance(st, ast.Assign) and len(st.targets) == 1
                and isinstance(st.targets[0], ast.Name) and _lit(st.value, 0)):
            return st.targets[0].id

    if len(nodes) >= 4 and len(loop.body) == 2:
        take, add = loop.body
        if not all(isinstance(st, ast.AugAssign) and isinstance(st.op, ast.Add)
                   and isinstance(st.target, ast.Name) for st in (take, add)):
            return nodes
        prefix = add.target.id
        if (name != prefix and take.target.id == name and isinstance(take.value, ast.Name)
                and take.value.id == prefix and {zero(st) for st in nodes[-4:-2]} == {name, prefix}
                and _name_uses(nodes, name) == _name_uses(nodes, prefix) == (2, 1)):
            red = Reduction("sum exclusive sum", [loop._replace(body=[])], None, [], add.value, None)
            return [*nodes[:-4], ast.Return(red)]

    if not (zero(nodes[-3]) == name and isinstance(loop, ForRange)
            and _lit(loop.init, 1) and not loop.inclusive and loop.step == 1
            and len(loop.body) == 1 and _name_uses(nodes, name) == (2, 2)):
        return nodes
    pick = loop.body[0]
    if not (isinstance(pick, ast.If) and not pick.orelse and len(pick.body) == 1
            and isinstance(pick.test, ast.Compare) and len(pick.test.ops) == 1
            and isinstance(pick.test.ops[0], (ast.Gt, ast.Lt))):
        return nodes
    store = pick.body[0]
    if not (isinstance(store, ast.Assign) and len(store.targets) == 1
            and isinstance(store.targets[0], ast.Name) and store.targets[0].id == name
            and isinstance(store.value, ast.Name) and store.value.id == loop.var):
        return nodes
    left, right = pick.test.left, pick.test.comparators[0]
    if not all(isinstance(e, ast.Subscript) and isinstance(e.value, ast.Name)
               and isinstance(e.slice, ast.Name) for e in (left, right)):
        return nodes
    if left.value.id != right.value.id:
        return nodes
    if left.value.id == "table":
        if not any(_is_table_zero_decl(st) for st in nodes[:-3]):
            return nodes
    elif left.value.id != "s" or not _is_len_s(loop.bound):
        return nodes
    maximize = isinstance(pick.test.ops[0], ast.Gt)
    if right.slice.id == loop.var:
        left, right = right, left
        maximize = not maximize
    if left.slice.id != loop.var or right.slice.id != name:
        return nodes
    kind = "argmax" if maximize else "argmin"
    miss = None if _lit(loop.bound) and loop.bound.value > 0 else ast.Constant(0)
    clause = loop._replace(init=ast.Constant(0), body=[])
    return [*nodes[:-3], ast.Return(Reduction(kind, [clause], None, [], left, miss))]


# --- Wave-1 / Wave-2 general dispatch normalizers and mechanical arm matchers ---


def _byte_interval(e, byte_vars=frozenset()):
    """Interval `(lo, hi)` over byte values (`s[...]` or `byte_vars`) and literals."""
    if _lit(e):
        return e.value, e.value
    if isinstance(e, ast.Name) and e.id in byte_vars:
        return 0, 255
    if isinstance(e, ast.Subscript) and isinstance(e.value, ast.Name) and e.value.id == "s":
        return 0, 255
    if isinstance(e, ast.UnaryOp) and isinstance(e.op, ast.USub):
        iv = _byte_interval(e.operand, byte_vars)
        return None if iv is None else (-iv[1], -iv[0])
    if isinstance(e, ast.BinOp) and isinstance(e.op, (ast.Add, ast.Sub, ast.Mult)):
        x = _byte_interval(e.left, byte_vars)
        y = _byte_interval(e.right, byte_vars)
        if x is None or y is None:
            return None
        if isinstance(e.op, ast.Add):
            return x[0] + y[0], x[1] + y[1]
        if isinstance(e.op, ast.Sub):
            return x[0] - y[1], x[1] - y[0]
        prods = (x[0] * y[0], x[0] * y[1], x[1] * y[0], x[1] * y[1])
        return min(prods), max(prods)
    return None


def _is_byte_expr(e, byte_vars):
    return ((isinstance(e, ast.Subscript) and isinstance(e.value, ast.Name) and e.value.id == "s")
            or (isinstance(e, ast.Name) and e.id in byte_vars))


def _expr_bounded_le_intmax_minus_255(e, byte_vars, bounded_limits):
    """Prove `|e| <= INT_MAX - 255` so `(e + byte) - C` has identical overflow to `e + (byte - C)`."""
    iv = _byte_interval(e, byte_vars)
    if iv is not None and iv[1] <= INT_MAX - 255 and iv[0] >= INT_MIN + 255:
        return True
    if isinstance(e, ast.Name) and e.id in bounded_limits:
        return bounded_limits[e.id] <= INT_MAX - 255
    if isinstance(e, ast.BinOp) and isinstance(e.op, ast.Mult):
        if isinstance(e.left, ast.Name) and e.left.id in bounded_limits and _lit(e.right):
            return bounded_limits[e.left.id] * abs(e.right.value) <= INT_MAX - 255
        if isinstance(e.right, ast.Name) and e.right.id in bounded_limits and _lit(e.left):
            return bounded_limits[e.right.id] * abs(e.left.value) <= INT_MAX - 255
    return False


def _find_bounded_vars(nodes, numeric):
    """Whole-function all-stores magnitude proof (`|v| <= limit`) for scalar locals."""
    if numeric:
        return {}
    tree = ast.Module(body=nodes, type_ignores=[])
    stores = collections.defaultdict(list)
    bad = {"s", "n", "table"}
    for node in _walk_nodes(tree):
        if isinstance(node, LOOPS):
            bad.update(_clause_vars(node))
        elif isinstance(node, ast.Assign):
            if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                stores[node.targets[0].id].append(("assign", node.value))
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
            stores[node.target.id].append(("aug", node.op, node.value))
        elif isinstance(node, MinMaxAssign) and isinstance(node.target, ast.Name):
            stores[node.target.id].append(("mm", node.is_min, node.value))
    limits = {}
    # 1. Modularly-bounded scalars: every store is either a bounded literal or `(...) % M`.
    for name, st_list in stores.items():
        if name in bad or not st_list:
            continue
        cap = 0
        ok = True
        for st in st_list:
            if st[0] == "assign":
                val = st[1]
                if (lit := _signed_lit(val)) is not None and abs(lit) <= 10**9:
                    cap = max(cap, abs(lit))
                elif (isinstance(val, ast.BinOp) and isinstance(val.op, ast.Mod)
                      and _lit(val.right) and 0 < val.right.value <= 10**9):
                    cap = max(cap, val.right.value - 1)
                else:
                    ok = False
                    break
            elif st[0] == "aug" and isinstance(st[1], ast.Mod) and _lit(st[2]) and 0 < st[2].value <= 10**9:
                cap = max(cap, st[2].value - 1)
            else:
                ok = False
                break
        if ok:
            limits[name] = cap
    # 2. Two-state byte-bounded DP accumulators over `s`: `a = 0; b = 0; for x in s { t = a + byte - C; a = b; b max= t }`.
    for st in nodes:
        if isinstance(st, (ByteFor, IndexedFor, ForRange)) and len(st.body) == 3:
            if isinstance(st, ForRange) and not _is_len_s(st.bound):
                continue
            s0, s1, s2 = st.body
            if (isinstance(s0, ast.Assign) and len(s0.targets) == 1 and isinstance(s0.targets[0], ast.Name)
                    and isinstance(s1, ast.Assign) and len(s1.targets) == 1 and isinstance(s1.targets[0], ast.Name)
                    and isinstance(s1.value, ast.Name)
                    and isinstance(s2, MinMaxAssign) and not s2.is_min
                    and isinstance(s2.target, ast.Name) and s2.target.id == s1.value.id
                    and _reads(s2.value, s0.targets[0].id)):
                a_name, b_name, t_name = s1.targets[0].id, s1.value.id, s0.targets[0].id
                if (len({a_name, b_name, t_name}) == 3
                        and len(stores[a_name]) == 2 and len(stores[b_name]) == 2
                        and len(stores[t_name]) == 1
                        and any(k == "assign" and _lit(v, 0) for k, v in stores[a_name])
                        and any(k == "assign" and _lit(v, 0) for k, v in stores[b_name])):
                    bvs = _loop_byte_vars(st)
                    val = s0.value
                    if (isinstance(val, ast.BinOp) and isinstance(val.op, ast.Sub)
                            and _lit(val.right) and 0 <= val.right.value <= 255
                            and isinstance(val.left, ast.BinOp) and isinstance(val.left.op, ast.Add)
                            and _reads(val.left.left, a_name) and _is_byte_expr(val.left.right, bvs)):
                        # `#s <= 2^47`, each step adds `<= 255`, so `|a|, |b| <= 255 * 2^47 << INT_MAX - 255`.
                        limits[a_name] = 255 << 47
                        limits[b_name] = 255 << 47
    return limits


def _loop_bounded_index(c):
    """Lexical index bound (`0 <= var < #s <= 2^47`) valid ONLY inside `c`'s own body."""
    if isinstance(c, IndexedFor) and not _name_uses(c.body, c.index)[0]:
        return {c.index: 1 << 47}
    if (isinstance(c, ForRange) and not c.inclusive and c.step > 0
            and _lit(c.init) and c.init.value >= 0
            and not _name_uses(c.body, c.var)[0]
            and (_is_len_s(c.bound) or (isinstance(c.bound, ast.BinOp)
                                        and isinstance(c.bound.op, ast.Sub)
                                        and _is_len_s(c.bound.left)
                                        and _lit(c.bound.right) and c.bound.right.value >= 0))):
        return {c.var: 1 << 47}
    return {}


def _inline_dispatch_extents(nodes, numeric):
    """In DispatchArm, inline single-def top-level `size = len(s)` and `half = len(s) // 2`."""
    if numeric:
        return nodes
    out = list(nodes)
    changed = True
    while changed:
        changed = False
        for i, st in enumerate(out):
            if not (isinstance(st, ast.Assign) and len(st.targets) == 1
                    and isinstance(st.targets[0], ast.Name)):
                continue
            name = st.targets[0].id
            if name in ("s", "table", "v"):
                continue
            val = st.value
            is_len = _is_len_s(val)
            is_half = (isinstance(val, ast.BinOp) and isinstance(val.op, ast.FloorDiv)
                       and _is_len_s(val.left) and _lit(val.right, 2))
            if not (is_len or is_half):
                continue
            if _name_uses(out, name)[0] != 1 or _name_uses(out[:i], name)[1]:
                continue
            if any(isinstance(n, LOOPS) and name in _clause_vars(n)
                   for s2 in out for n in _walk_nodes(s2)):
                continue
            rest = [_subst(s2, name, copy.deepcopy(val)) for s2 in out[i + 1:]]
            out = out[:i] + rest
            changed = True
            break
    return out


def _drop_symbolic_zero_fill(nodes):
    """Drop `for i in 1..=n { table[i] = 0 }` after fresh `table = [0]*257` when
    immediately followed by a loop over `1..=n` touching `table[1..=n]` unconditionally."""
    out = list(nodes)
    for i in range(len(out) - 1):
        st, nxt = out[i], out[i + 1]
        if not (isinstance(st, ForRange) and st.inclusive and st.step == 1
                and _lit(st.init, 1) and isinstance(st.bound, ast.Name)
                and len(st.body) == 1 and isinstance(st.body[0], ast.Assign)
                and len(st.body[0].targets) == 1
                and isinstance(st.body[0].targets[0], ast.Subscript)
                and _reads(st.body[0].targets[0].value, "table")
                and _reads(st.body[0].targets[0].slice, st.var)
                and _lit(st.body[0].value, 0)):
            continue
        # Confirm fresh table declaration earlier with only literal-0 writes in between.
        decl_at = -1
        for d in range(i - 1, -1, -1):
            if _is_table_zero_decl(out[d]):
                decl_at = d
                break
        if decl_at < 0:
            continue
        ok_mid = True
        for mid in out[decl_at + 1:i]:
            if not (isinstance(mid, ast.Assign) and len(mid.targets) == 1
                    and isinstance(mid.targets[0], ast.Subscript)
                    and _reads(mid.targets[0].value, "table")
                    and _lit(mid.targets[0].slice, 0)):
                ok_mid = False
                break
        if not ok_mid:
            continue
        # Next statement must unconditionally iterate up to `st.bound` accessing `table[j]`.
        if not (isinstance(nxt, ForRange) and nxt.inclusive and nxt.step == 1
                and _lit(nxt.init, 1) and _same_expr(nxt.bound, st.bound)
                and len(nxt.body) == 1 and isinstance(nxt.body[0], ForRange)
                and nxt.body[0].inclusive and nxt.body[0].step == 1
                and _reads(nxt.body[0].init, nxt.var)
                and _same_expr(nxt.body[0].bound, st.bound)
                and len(nxt.body[0].body) == 1):
            continue
        inner_st = nxt.body[0].body[0]
        if (isinstance(inner_st, ast.Assign) and len(inner_st.targets) == 1
                and isinstance(inner_st.targets[0], ast.Subscript)
                and _reads(inner_st.targets[0].value, "table")
                and _reads(inner_st.targets[0].slice, nxt.body[0].var)
                and _var_reads_bound(out, i + 1, st.var)):
            return out[:i] + out[i + 1:]
    return out


def _flatten_or(node):
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
        res = []
        for v in node.values:
            res.extend(_flatten_or(v))
        return res
    return [node]


def _char_spec_from_disjuncts(items):
    """Merge printable ASCII equality / inclusive-range tests on one byte into `in "_a-z"`."""
    if not items:
        return None
    target = None
    pieces = []
    for item in items:
        if isinstance(item, CharClass):
            if target is None:
                target = item.elem
            elif not _same_expr(target, item.elem):
                return None
            pieces.append(item.spec)
        elif (isinstance(item, ast.Compare) and len(item.ops) == 1
                and isinstance(item.ops[0], ast.Eq) and _lit(item.comparators[0])):
            ch = item.comparators[0].value
            if not (32 <= ch < 127 and ch not in (34, 45, 92, 123, 125)):
                return None
            if target is None:
                target = item.left
            elif not _same_expr(target, item.left):
                return None
            pieces.append((ch, ch))
        elif isinstance(item, ast.BoolOp) and isinstance(item.op, ast.And) and len(item.values) == 2:
            span = _contains_pattern(item.values)
            if span is None or not span[3]:
                return None
            elem, lo, hi, _ = span
            if not (_lit(lo) and _lit(hi) and 32 <= lo.value < hi.value < 127):
                return None
            if any(c in (34, 45, 92, 123, 125) for c in (lo.value, hi.value)):
                return None
            if target is None:
                target = elem
            elif not _same_expr(target, elem):
                return None
            pieces.append((lo.value, hi.value))
        else:
            return None
    if target is None:
        return None
    if not any(isinstance(p, str) or p[1] - p[0] >= 2 for p in pieces):
        return None
    spec = "".join(p if isinstance(p, str) else (chr(p[0]) if p[0] == p[1] else f"{chr(p[0])}-{chr(p[1])}") for p in pieces)
    return CharClass(target, spec)


def _compress_char_classes(e):
    """Compress printable ASCII range tests (`x == 95 || x in 97..=122`, `x in 48..=57`)."""
    if isinstance(e, ast.BoolOp) and isinstance(e.op, ast.Or):
        items = _flatten_or(e)
        # Group adjacent disjuncts sharing a char-class target.
        out = []
        i = 0
        while i < len(items):
            best = None
            best_j = i
            for j in range(len(items), i, -1):
                cc = _char_spec_from_disjuncts(items[i:j])
                if cc is not None:
                    best = cc
                    best_j = j
                    break
            if best is not None:
                out.append(best)
                i = best_j
            else:
                out.append(_compress_char_classes(items[i]))
                i += 1
        return out[0] if len(out) == 1 else ast.BoolOp(op=ast.Or(), values=out)
    if isinstance(e, ast.BoolOp) and isinstance(e.op, ast.And):
        # Look for an inclusive ASCII range in the tail or whole conjunction.
        vals = list(e.values)
        if len(vals) >= 2:
            cc = _char_spec_from_disjuncts([ast.BoolOp(op=ast.And(), values=vals[-2:])])
            if cc is not None:
                rest = [_compress_char_classes(v) for v in vals[:-2]]
                return cc if not rest else ast.BoolOp(op=ast.And(), values=[*rest, cc])
        return ast.BoolOp(op=ast.And(), values=[_compress_char_classes(v) for v in vals])
    return e


def _normalize_dispatch_expr(e, byte_vars, bounded_vars):
    """Trap-proved bounded arithmetic and stream-expression normalizations for DispatchArm."""
    if isinstance(e, ast.BinOp):
        left = _normalize_dispatch_expr(e.left, byte_vars, bounded_vars)
        right = _normalize_dispatch_expr(e.right, byte_vars, bounded_vars)
        # 1. Constant fold `(byte - C1) + C2 -> byte - (C1 - C2)` (byte in 0..255).
        if (isinstance(e.op, ast.Add) and _lit(right)
                and isinstance(left, ast.BinOp) and isinstance(left.op, ast.Sub)
                and _is_byte_expr(left.left, byte_vars) and _lit(left.right)
                and 0 <= left.right.value <= 255 and -255 <= right.value <= 255):
            delta = left.right.value - right.value
            if delta > 0:
                return ast.BinOp(left=left.left, op=ast.Sub(), right=ast.Constant(delta))
            if delta < 0:
                return ast.BinOp(left=left.left, op=ast.Add(), right=ast.Constant(-delta))
            return left.left
        # 2. Distribute `-(4*C)` over `(b1 + 2*b2 + b3) - 4*C` (all byte-bounded!).
        if (isinstance(e.op, ast.Sub) and _lit(right) and right.value > 0
                and right.value % 4 == 0 and right.value // 4 <= 255
                and isinstance(left, ast.BinOp) and isinstance(left.op, ast.Add)
                and _is_byte_expr(left.right, byte_vars)
                and isinstance(left.left, ast.BinOp) and isinstance(left.left.op, ast.Add)
                and _is_byte_expr(left.left.left, byte_vars)
                and isinstance(left.left.right, ast.BinOp) and isinstance(left.left.right.op, ast.Mult)
                and _lit(left.left.right.left, 2)
                and _is_byte_expr(left.left.right.right, byte_vars)):
            c = ast.Constant(right.value // 4)
            b1 = ast.BinOp(left=left.left.left, op=ast.Sub(), right=c)
            b2 = ast.BinOp(left=ast.Constant(2), op=ast.Mult(),
                           right=ast.BinOp(left=left.left.right.right, op=ast.Sub(), right=c))
            b3 = ast.BinOp(left=left.right, op=ast.Sub(), right=c)
            return ast.BinOp(left=ast.BinOp(left=b1, op=ast.Add(), right=b2),
                             op=ast.Add(), right=b3)
        # 3. Bounded reassociation `(E + byte) - C -> E + (byte - C)`.
        if (isinstance(e.op, ast.Sub) and _lit(right) and 0 < right.value <= 255
                and isinstance(left, ast.BinOp) and isinstance(left.op, ast.Add)
                and _is_byte_expr(left.right, byte_vars)
                and _expr_bounded_le_intmax_minus_255(left.left, byte_vars, bounded_vars)):
            shifted = ast.BinOp(left=left.right, op=ast.Sub(), right=right)
            return ast.BinOp(left=left.left, op=ast.Add(), right=shifted)
        # 4. Commute `K * (E % M)` -> `(E % M) * K` (drops parens at same precedence).
        if (isinstance(e.op, ast.Mult) and _lit(left)
                and isinstance(right, ast.BinOp) and isinstance(right.op, ast.Mod)):
            return ast.BinOp(left=right, op=ast.Mult(), right=left)
        # 5. Euclidean modulo `(M - (E % M)) % M -> (-E) %% M` when E > INT_MIN is proved.
        if (isinstance(e.op, ast.Mod) and _lit(right) and right.value > 0
                and isinstance(left, ast.BinOp) and isinstance(left.op, ast.Sub)
                and _lit(left.left, right.value)
                and isinstance(left.right, ast.BinOp) and isinstance(left.right.op, ast.Mod)
                and _lit(left.right.right, right.value)):
            inner = left.right.left
            if (isinstance(inner, Reduction) and inner.kind == "sum"
                    and len(inner.clauses) == 1 and not inner.pre
                    and isinstance(inner.clauses[0], (ByteFor, IndexedFor, ForRange))):
                c0 = inner.clauses[0]
                if not isinstance(c0, ForRange) or _is_len_s(c0.bound):
                    return EucMod(ast.UnaryOp(op=ast.USub(), operand=inner), right)
        return ast.BinOp(left=left, op=e.op, right=right)
    if isinstance(e, ast.BoolOp):
        vals = [_normalize_dispatch_expr(v, byte_vars, bounded_vars) for v in e.values]
        # `len(s) != 0 && all ...` -> `every ...`
        if (isinstance(e.op, ast.And) and len(vals) == 2
                and isinstance(vals[0], ast.Compare) and len(vals[0].ops) == 1
                and _is_len_s(vals[0].left) and _lit(vals[0].comparators[0], 0)
                and isinstance(vals[0].ops[0], (ast.NotEq, ast.Gt))
                and isinstance(vals[1], Reduction) and vals[1].kind == "all"
                and len(vals[1].clauses) == 1):
            c0 = vals[1].clauses[0]
            if (isinstance(c0, (ByteFor, IndexedFor))
                    or (isinstance(c0, ForRange) and _lit(c0.init, 0)
                        and _is_len_s(c0.bound) and not c0.inclusive and c0.step == 1)):
                return vals[1]._replace(kind="every")
        return _compress_char_classes(ast.BoolOp(op=e.op, values=vals))
    if isinstance(e, ast.Compare):
        return ast.Compare(
            left=_normalize_dispatch_expr(e.left, byte_vars, bounded_vars),
            ops=e.ops,
            comparators=[_normalize_dispatch_expr(c, byte_vars, bounded_vars) for c in e.comparators],
        )
    if isinstance(e, ast.UnaryOp):
        return ast.UnaryOp(op=e.op, operand=_normalize_dispatch_expr(e.operand, byte_vars, bounded_vars))
    if isinstance(e, Tern):
        # `a > b ? a : b` -> `max(a, b)` (or `min(a, b)`)
        if (isinstance(e.test, ast.Compare) and len(e.test.ops) == 1
                and isinstance(e.then, ast.Name) and isinstance(e.els, ast.Name)
                and _reads(e.test.left, e.then.id) and _reads(e.test.comparators[0], e.els.id)):
            if isinstance(e.test.ops[0], (ast.Gt, ast.GtE)):
                return MinMaxCall("max", [e.then, e.els])
            if isinstance(e.test.ops[0], (ast.Lt, ast.LtE)):
                return MinMaxCall("min", [e.then, e.els])
        return Tern(_normalize_dispatch_expr(e.test, byte_vars, bounded_vars),
                    _normalize_dispatch_expr(e.then, byte_vars, bounded_vars),
                    _normalize_dispatch_expr(e.els, byte_vars, bounded_vars))
    if isinstance(e, AbsE):
        return AbsE(_normalize_dispatch_expr(e.inner, byte_vars, bounded_vars))
    if isinstance(e, Reduction):
        # `any j in s: j == E` -> `E in s`
        if (e.kind == "any" and len(e.clauses) == 1 and not e.pre and e.guard is None
                and isinstance(e.clauses[0], ByteFor)
                and isinstance(e.tail, ast.Compare) and len(e.tail.ops) == 1
                and isinstance(e.tail.ops[0], ast.Eq)):
            bv = e.clauses[0].var
            if _reads(e.tail.left, bv) and bv not in _names(e.tail.comparators[0]):
                return InSlice(e.tail.comparators[0], "s")
            if _reads(e.tail.comparators[0], bv) and bv not in _names(e.tail.left):
                return InSlice(e.tail.left, "s")
        # `sum if P: K` (small positive literal K over s) -> `K * count P`
        if (e.kind == "sum" and len(e.clauses) == 1 and not e.pre
                and e.guard is not None and _lit(e.tail) and 2 <= e.tail.value <= 1024):
            c0 = e.clauses[0]
            if (isinstance(c0, (ByteFor, IndexedFor))
                    or (isinstance(c0, ForRange) and _is_len_s(c0.bound))):
                guard = _normalize_dispatch_expr(e.guard, byte_vars | _loop_byte_vars(c0), bounded_vars)
                cnt = Reduction("count", e.clauses, None, [], guard, None)
                return ast.BinOp(left=e.tail, op=ast.Mult(), right=cnt)
        # Bounded byte branch fold inside `sum`: `d = s[i]-C; if G { d*=K; if d>T d-=S }; d`
        bvs = set(byte_vars)
        blims = dict(bounded_vars)
        for c in e.clauses:
            bvs |= _loop_byte_vars(c)
            blims.update(_loop_bounded_index(c))
        pre = [_normalize_dispatch_stmt(s, bvs, blims) for s in e.pre]
        guard = None if e.guard is None else _normalize_dispatch_expr(e.guard, bvs, blims)
        tail = _normalize_dispatch_expr(e.tail, bvs, blims)
        seed = None if e.seed is None else _normalize_dispatch_expr(e.seed, bvs, blims)
        red = Reduction(e.kind, e.clauses, guard, pre, tail, seed)
        red = _fold_bounded_branch_sum(red, bvs)
        red = _fold_lis_memo(red)
        red = _fold_max_preinc(red)
        red = _fold_slice_all_or_steps(red)
        red = _fold_chained_cmp_in_red(red)
        return red
    return e


def _loop_byte_vars(c):
    if isinstance(c, ByteFor):
        return {c.var}
    if isinstance(c, IndexedFor):
        return {c.elem}
    return set()


def _fold_bounded_branch_sum(red, byte_vars):
    """Fold `d = byte - C; if G { d *= K; if d > T { d -= S } }; d` into
    `G ? K * (byte - C) - (S when byte >= thresh) : byte - C` (exact for all bytes 0..255)."""
    if (red.kind != "sum" or red.guard is not None or len(red.pre) != 2
            or not isinstance(red.tail, ast.Name)):
        return red
    decl, branch = red.pre
    name = red.tail.id
    if not (isinstance(decl, ast.Assign) and len(decl.targets) == 1
            and _reads(decl.targets[0], name)
            and isinstance(decl.value, ast.BinOp) and isinstance(decl.value.op, ast.Sub)
            and _is_byte_expr(decl.value.left, byte_vars) and _lit(decl.value.right)
            and 0 <= decl.value.right.value <= 255
            and isinstance(branch, ast.If) and not branch.orelse and len(branch.body) == 2):
        return red
    mul, sub_if = branch.body
    if not (isinstance(mul, ast.AugAssign) and isinstance(mul.op, ast.Mult)
            and _reads(mul.target, name) and _lit(mul.value) and mul.value.value > 0
            and isinstance(sub_if, ast.If) and not sub_if.orelse and len(sub_if.body) == 1
            and isinstance(sub_if.test, ast.Compare) and len(sub_if.test.ops) == 1
            and isinstance(sub_if.test.ops[0], ast.Gt) and _reads(sub_if.test.left, name)
            and _lit(sub_if.test.comparators[0])
            and isinstance(sub_if.body[0], ast.AugAssign) and isinstance(sub_if.body[0].op, ast.Sub)
            and _reads(sub_if.body[0].target, name) and _lit(sub_if.body[0].value)):
        return red
    if name in _names(branch.test):
        return red
    byte_e = decl.value.left
    c_val = decl.value.right.value
    k_val = mul.value.value
    t_val = sub_if.test.comparators[0].value
    s_val = sub_if.body[0].value
    # Solve `k_val * (b - c_val) > t_val` over integer `b`:
    # `b - c_val > t_val // k_val` (floor division), i.e., `b >= c_val + (t_val // k_val) + 1`.
    thresh = c_val + (t_val // k_val) + 1
    if not (1 <= thresh <= 255):
        return red
    cond = ast.Compare(left=copy.deepcopy(byte_e), ops=[ast.GtE()],
                       comparators=[ast.Constant(thresh)])
    scaled = ast.BinOp(left=ast.Constant(k_val), op=ast.Mult(), right=copy.deepcopy(decl.value))
    then_e = ast.BinOp(left=scaled, op=ast.Sub(), right=WhenE(s_val, cond))
    return red._replace(pre=[], tail=Tern(branch.test, then_e, decl.value))


def _fold_lis_memo(red):
    """Fold `v = 1; for j in 0..i { if G && table[j] >= v { v = table[j] + 1 } }; table[i] = v; v`
    inside `max` over `i` into `max memo 1 + max before if G table[j]`."""
    if (red.kind != "max" or red.guard is not None or len(red.clauses) != 1
            or len(red.pre) != 3 or not isinstance(red.tail, ast.Name)):
        return red
    outer = red.clauses[0]
    if not (isinstance(outer, ForRange) and _lit(outer.init, 0) and not outer.inclusive
            and outer.step == 1 and _is_len_s(outer.bound)):
        return red
    init, inner, store = red.pre
    vname = red.tail.id
    if not (isinstance(init, ast.Assign) and len(init.targets) == 1
            and _reads(init.targets[0], vname) and _lit(init.value, 1)
            and isinstance(inner, ForRange) and _lit(inner.init, 0) and not inner.inclusive
            and inner.step == 1 and _reads(inner.bound, outer.var) and len(inner.body) == 1
            and isinstance(store, ast.Assign) and len(store.targets) == 1
            and isinstance(store.targets[0], ast.Subscript)
            and _reads(store.targets[0].value, "table")
            and _reads(store.targets[0].slice, outer.var)
            and _reads(store.value, vname)):
        return red
    branch = inner.body[0]
    if not (isinstance(branch, ast.If) and not branch.orelse and len(branch.body) == 1
            and isinstance(branch.test, ast.BoolOp) and isinstance(branch.test.op, ast.And)
            and len(branch.test.values) == 2):
        return red
    guard, cmp_e = branch.test.values
    upd = branch.body[0]
    if not (isinstance(upd, ast.Assign) and len(upd.targets) == 1
            and _reads(upd.targets[0], vname)
            and isinstance(upd.value, ast.BinOp) and isinstance(upd.value.op, ast.Add)
            and _lit(upd.value.right, 1)
            and isinstance(upd.value.left, ast.Subscript)
            and _reads(upd.value.left.value, "table")
            and _reads(upd.value.left.slice, inner.var)
            and isinstance(cmp_e, ast.Compare) and len(cmp_e.ops) == 1
            and isinstance(cmp_e.ops[0], ast.GtE)
            and _same_expr(cmp_e.left, upd.value.left)
            and _reads(cmp_e.comparators[0], vname)
            and vname not in _names(guard)):
        return red
    inner_red = Reduction("max", [inner._replace(body=[])], guard, [], upd.value.left, None)
    expr = ast.BinOp(left=ast.Constant(1), op=ast.Add(), right=inner_red)
    return red._replace(pre=[], tail=MemoExpr(expr))


def _fold_max_preinc(red):
    """Fold `max(0) { place += 1; place }` -> `max ++place`."""
    if (red.kind == "max" and _lit(red.seed, 0) and red.guard is None
            and len(red.pre) == 1 and isinstance(red.pre[0], ast.AugAssign)
            and isinstance(red.pre[0].op, ast.Add) and _lit(red.pre[0].value, 1)
            and isinstance(red.pre[0].target, ast.Subscript)
            and _same_expr(red.pre[0].target, red.tail)):
        return red._replace(pre=[], tail=PostfixExpr(red.tail, "+", pre=True))
    return red


def _match_slice_eq_all(red):
    """`all j=A..B: s[j] == s[j + D]` (or `s[j] == s[B2 - A2 + j]`) -> `SliceEq`."""
    if not (isinstance(red, Reduction) and red.kind == "all" and len(red.clauses) == 1
            and not red.pre and red.guard is None and isinstance(red.clauses[0], ForRange)):
        return None
    c = red.clauses[0]
    if c.inclusive or c.step != 1:
        return None
    t = red.tail
    if not (isinstance(t, ast.Compare) and len(t.ops) == 1 and isinstance(t.ops[0], ast.Eq)
            and isinstance(t.left, ast.Subscript) and _reads(t.left.value, "s")
            and isinstance(t.comparators[0], ast.Subscript) and _reads(t.comparators[0].value, "s")):
        return None
    j = c.var
    lidx, ridx = t.left.slice, t.comparators[0].slice
    if _reads(ridx, j) and not _reads(lidx, j):
        lidx, ridx = ridx, lidx
    if not _reads(lidx, j):
        return None
    # Pattern 1 (`period`): `j in i..len(s)`, `s[j] == s[j - i]` -> `i.. == ..len(s)-i`
    if (isinstance(ridx, ast.BinOp) and isinstance(ridx.op, ast.Sub)
            and _reads(ridx.left, j) and _same_expr(ridx.right, c.init)
            and _is_len_s(c.bound)):
        left_r = SliceRange(c.init, None)
        right_r = SliceRange(None, ast.BinOp(left=c.bound, op=ast.Sub(), right=c.init))
        return SliceEq(left_r, right_r, steps=False)
    # Pattern 2 (`border`): `j in 0..k`, `s[j] == s[len(s) - k + j]` -> `..k == len(s)-k..`
    if (_lit(c.init, 0) and isinstance(ridx, ast.BinOp) and isinstance(ridx.op, ast.Add)
            and _reads(ridx.right, j) and isinstance(ridx.left, ast.BinOp)
            and isinstance(ridx.left.op, ast.Sub) and _is_len_s(ridx.left.left)
            and _same_expr(ridx.left.right, c.bound)):
        left_r = SliceRange(None, c.bound)
        right_r = SliceRange(ridx.left, None)
        return SliceEq(left_r, right_r, steps=False)
    return None


def _fold_slice_all_or_steps(red):
    """Fold `all` slice equality (`period`) and `steps k while i+k<A && j+k<B && s[i+k]==s[j+k]` (`common`)."""
    if isinstance(red.tail, Reduction):
        if se := _match_slice_eq_all(red.tail):
            red = red._replace(tail=se)
    # `common`: `pre = [k = 0, while i+k < A and j+k < B and s[i+k] == s[j+k]: k += 1], tail = k`
    if (len(red.pre) == 2 and isinstance(red.tail, ast.Name)
            and isinstance(red.pre[0], ast.Assign) and len(red.pre[0].targets) == 1
            and _reads(red.pre[0].targets[0], red.tail.id) and _lit(red.pre[0].value, 0)
            and isinstance(red.pre[1], ast.While) and not red.pre[1].orelse
            and len(red.pre[1].body) == 1 and _positive_step(red.pre[1].body[0]) == (red.tail.id, 1)):
        k = red.tail.id
        wt = red.pre[1].test
        if (isinstance(wt, ast.BoolOp) and isinstance(wt.op, ast.And) and len(wt.values) == 3):
            c1, c2, c3 = wt.values
            def match_lt(cmp_n):
                if (isinstance(cmp_n, ast.Compare) and len(cmp_n.ops) == 1
                        and isinstance(cmp_n.ops[0], ast.Lt)
                        and isinstance(cmp_n.left, ast.BinOp) and isinstance(cmp_n.left.op, ast.Add)
                        and _reads(cmp_n.left.right, k)):
                    return cmp_n.left.left, cmp_n.comparators[0]
                return None
            m1, m2 = match_lt(c1), match_lt(c2)
            if (m1 and m2 and isinstance(c3, ast.Compare) and len(c3.ops) == 1
                    and isinstance(c3.ops[0], ast.Eq)
                    and isinstance(c3.left, ast.Subscript) and _reads(c3.left.value, "s")
                    and isinstance(c3.comparators[0], ast.Subscript) and _reads(c3.comparators[0].value, "s")
                    and _same_expr(c3.left.slice, c1.left) and _same_expr(c3.comparators[0].slice, c2.left)):
                e1 = None if _is_len_s(m1[1]) else m1[1]
                e2 = None if _is_len_s(m2[1]) else m2[1]
                return red._replace(pre=[], tail=SliceEq(SliceRange(m1[0], e1), SliceRange(m2[0], e2), steps=True))
    return red


def _fold_chained_cmp_in_red(red):
    """Fold in-bounds `a > b && a > c` -> `b < a > c` and `a == c && a != b` -> `c == a != b`."""
    if (len(red.clauses) != 1 or red.pre or red.guard is not None
            or not isinstance(red.clauses[0], ForRange)
            or not isinstance(red.tail, ast.BoolOp) or not isinstance(red.tail.op, ast.And)
            or len(red.tail.values) != 2):
        return red
    c = red.clauses[0]
    if not (_lit(c.init) and c.init.value >= 0 and not c.inclusive and c.step == 1):
        return red
    # Extract trim from bound (`len(s)` or `len(s) - trim`).
    if _is_len_s(c.bound):
        trim = 0
    elif (isinstance(c.bound, ast.BinOp) and isinstance(c.bound.op, ast.Sub)
          and _is_len_s(c.bound.left) and _lit(c.bound.right) and c.bound.right.value >= 0):
        trim = c.bound.right.value
    else:
        return red
    c1, c2 = red.tail.values
    if not (isinstance(c1, ast.Compare) and len(c1.ops) == 1
            and isinstance(c2, ast.Compare) and len(c2.ops) == 1):
        return red
    # Verify every `s[pos + off]` in c1/c2 is provably in-bounds for `c.init..#s - trim`.
    def in_bounds(expr):
        if isinstance(expr, ast.Subscript) and _reads(expr.value, "s"):
            off = _neighbor_offset(expr.slice, c.var)
            return off is not None and -c.init.value <= off <= trim
        return False
    a, b = c1.left, c1.comparators[0]
    d, e = c2.left, c2.comparators[0]
    if not all(in_bounds(x) for x in (a, b, d, e)):
        return red
    if _same_expr(a, d):
        flip = {ast.Gt: ast.Lt, ast.GtE: ast.LtE, ast.Lt: ast.Gt, ast.LtE: ast.GtE,
                ast.Eq: ast.Eq, ast.NotEq: ast.NotEq}
        return red._replace(tail=ChainCmp([b, a, e], [flip[type(c1.ops[0])](), c2.ops[0]]))
    return red


def _normalize_dispatch_stmt(st, byte_vars, bounded_vars):
    if isinstance(st, ast.Return):
        return ast.Return(_normalize_dispatch_expr(st.value, byte_vars, bounded_vars))
    if isinstance(st, ast.Assign):
        return ast.Assign(targets=st.targets,
                          value=_normalize_dispatch_expr(st.value, byte_vars, bounded_vars))
    if isinstance(st, ast.AugAssign):
        return ast.AugAssign(target=st.target, op=st.op,
                             value=_normalize_dispatch_expr(st.value, byte_vars, bounded_vars))
    if isinstance(st, MinMaxAssign):
        return st._replace(value=_normalize_dispatch_expr(st.value, byte_vars, bounded_vars))
    if isinstance(st, ast.If):
        # Mixed `AugAssign` / `Assign` ternary on the same name (`collatz`).
        if len(st.body) == 1 and len(st.orelse) == 1:
            a, b = st.body[0], st.orelse[0]
            # `if a < b: a += E else: b += E` -> `min(a, b) += E` (`makespan`)
            if (isinstance(a, ast.AugAssign) and isinstance(b, ast.AugAssign)
                    and type(a.op) is type(b.op) and isinstance(a.target, ast.Name)
                    and isinstance(b.target, ast.Name) and a.target.id != b.target.id
                    and _same_expr(a.value, b.value)
                    and isinstance(st.test, ast.Compare) and len(st.test.ops) == 1
                    and _reads(st.test.left, a.target.id) and _reads(st.test.comparators[0], b.target.id)
                    and isinstance(st.test.ops[0], (ast.Lt, ast.Gt))):
                kind = "min" if isinstance(st.test.ops[0], ast.Lt) else "max"
                val = _normalize_dispatch_expr(a.value, byte_vars, bounded_vars)
                return MinMaxTargetAug(kind, a.target.id, b.target.id, a.op, val)
            if (isinstance(a, ast.AugAssign) and isinstance(b, ast.Assign)
                    and isinstance(a.target, ast.Name) and len(b.targets) == 1
                    and isinstance(b.targets[0], ast.Name) and a.target.id == b.targets[0].id):
                lhs_val = ast.BinOp(left=ast.Name(id=a.target.id, ctx=ast.Load()), op=a.op, right=a.value)
                return ast.Assign(targets=b.targets,
                                  value=Tern(_normalize_dispatch_expr(st.test, byte_vars, bounded_vars),
                                             _normalize_dispatch_expr(lhs_val, byte_vars, bounded_vars),
                                             _normalize_dispatch_expr(b.value, byte_vars, bounded_vars)))
        body = _normalize_dispatch_list(st.body, byte_vars, bounded_vars)
        orelse = _normalize_dispatch_list(st.orelse, byte_vars, bounded_vars)
        return ast.If(test=_normalize_dispatch_expr(st.test, byte_vars, bounded_vars),
                      body=body, orelse=orelse)
    if isinstance(st, ast.While):
        return ast.While(test=_normalize_dispatch_expr(st.test, byte_vars, bounded_vars),
                         body=_normalize_dispatch_list(st.body, byte_vars, bounded_vars),
                         orelse=_normalize_dispatch_list(st.orelse, byte_vars, bounded_vars))
    if isinstance(st, ForRange):
        # `for i in 0..N: table[i] = i` -> `fill N` (`components`)
        if (not st.inclusive and st.step == 1 and _lit(st.init, 0) and _lit(st.bound)
                and 0 < st.bound.value <= 257 and len(st.body) == 1
                and isinstance(st.body[0], ast.Assign) and len(st.body[0].targets) == 1
                and isinstance(st.body[0].targets[0], ast.Subscript)
                and _reads(st.body[0].targets[0].value, "table")
                and _reads(st.body[0].targets[0].slice, st.var)
                and _reads(st.body[0].value, st.var)):
            return FillStmt(st.bound.value)
        # `for i in 0..#s: j = i; while j > 0 && table[j-1] > s[i]: table[j] = table[j-1]; j -= 1; table[j] = s[i]` -> `for insert x`
        if (not st.inclusive and st.step == 1 and _lit(st.init, 0) and _is_len_s(st.bound)
                and len(st.body) == 3):
            s0, s1, s2 = st.body
            if (isinstance(s0, ast.Assign) and len(s0.targets) == 1
                    and isinstance(s0.targets[0], ast.Name) and _reads(s0.value, st.var)
                    and isinstance(s1, ast.While) and not s1.orelse and len(s1.body) == 2
                    and isinstance(s2, ast.Assign) and len(s2.targets) == 1
                    and isinstance(s2.targets[0], ast.Subscript)
                    and _reads(s2.targets[0].value, "table")
                    and _reads(s2.targets[0].slice, s0.targets[0].id)
                    and isinstance(s2.value, ast.Subscript) and _reads(s2.value.value, "s")
                    and _reads(s2.value.slice, st.var)):
                j = s0.targets[0].id
                wt = s1.test
                sh, dec = s1.body
                if (isinstance(wt, ast.BoolOp) and isinstance(wt.op, ast.And) and len(wt.values) == 2
                        and isinstance(wt.values[0], ast.Compare) and len(wt.values[0].ops) == 1
                        and isinstance(wt.values[0].ops[0], ast.Gt) and _reads(wt.values[0].left, j)
                        and _lit(wt.values[0].comparators[0], 0)
                        and isinstance(wt.values[1], ast.Compare) and len(wt.values[1].ops) == 1
                        and isinstance(wt.values[1].ops[0], ast.Gt)
                        and isinstance(wt.values[1].left, ast.Subscript)
                        and _reads(wt.values[1].left.value, "table")
                        and isinstance(wt.values[1].left.slice, ast.BinOp)
                        and isinstance(wt.values[1].left.slice.op, ast.Sub)
                        and _reads(wt.values[1].left.slice.left, j) and _lit(wt.values[1].left.slice.right, 1)
                        and _same_expr(wt.values[1].comparators[0], s2.value)
                        and isinstance(sh, ast.Assign) and len(sh.targets) == 1
                        and isinstance(sh.targets[0], ast.Subscript)
                        and _reads(sh.targets[0].value, "table") and _reads(sh.targets[0].slice, j)
                        and _same_expr(sh.value, wt.values[1].left)
                        and isinstance(dec, ast.AugAssign) and isinstance(dec.op, ast.Sub)
                        and _reads(dec.target, j) and _lit(dec.value, 1)):
                    return st._replace(body=[InsertStmt(s2.value)])
        blims = dict(bounded_vars)
        blims.update(_loop_bounded_index(st))
        return st._replace(
            init=_normalize_dispatch_expr(st.init, byte_vars, bounded_vars),
            bound=_normalize_dispatch_expr(st.bound, byte_vars, bounded_vars),
            body=_normalize_dispatch_list(st.body, byte_vars, blims),
        )
    if isinstance(st, (ByteFor, IndexedFor)):
        bvs = byte_vars | _loop_byte_vars(st)
        blims = dict(bounded_vars)
        blims.update(_loop_bounded_index(st))
        return st._replace(body=_normalize_dispatch_list(st.body, bvs, blims))
    return st


def _normalize_dispatch_list(ss, byte_vars, bounded_vars):
    out = [_normalize_dispatch_stmt(st, byte_vars, bounded_vars) for st in ss]
    # Fold `v += i; if i * i < n: v += n // i` -> `v += (i*i < n ? i + n//i : i)` (`divisors`).
    if len(out) == 2:
        a, b = out
        if (isinstance(a, ast.AugAssign) and isinstance(a.op, ast.Add)
                and isinstance(a.target, ast.Name)
                and isinstance(b, ast.If) and not b.orelse and len(b.body) == 1
                and isinstance(b.body[0], ast.AugAssign) and isinstance(b.body[0].op, ast.Add)
                and _reads(b.body[0].target, a.target.id)
                and isinstance(b.test, ast.Compare) and len(b.test.ops) == 1
                and isinstance(b.test.ops[0], ast.Lt)
                and isinstance(b.test.left, ast.BinOp) and isinstance(b.test.left.op, ast.Mult)
                and _same_expr(b.test.left.left, a.value) and _same_expr(b.test.left.right, a.value)
                and isinstance(b.body[0].value, ast.BinOp) and isinstance(b.body[0].value.op, ast.FloorDiv)
                and _same_expr(b.body[0].value.left, b.test.comparators[0])
                and _same_expr(b.body[0].value.right, a.value)):
            added = ast.BinOp(left=a.value, op=ast.Add(), right=b.body[0].value)
            return [ast.AugAssign(target=a.target, op=ast.Add(),
                                  value=Tern(b.test, added, copy.deepcopy(a.value)))]
    return out


def _normalize_dispatch_top(nodes, numeric):
    """Top-level mechanical normalizations for DispatchArm."""
    out = _inline_dispatch_extents(nodes, numeric)
    out = _drop_symbolic_zero_fill(out)
    bounded = _find_bounded_vars(out, numeric)
    out = _normalize_dispatch_list(out, set(), bounded)
    # 1. `variance`: split dual independent byte-bounded accumulators:
    #    `x = 0; return len(s) * sum(x += i; i * i) - x * x` -> `len(s) * sum.square - sq(sum)`
    if (not numeric and len(out) == 2 and isinstance(out[0], ast.Assign)
            and len(out[0].targets) == 1 and isinstance(out[0].targets[0], ast.Name)
            and _lit(out[0].value, 0) and isinstance(out[1], ast.Return)
            and isinstance(out[1].value, ast.BinOp) and isinstance(out[1].value.op, ast.Sub)):
        xname = out[0].targets[0].id
        lhs, rhs = out[1].value.left, out[1].value.right
        if (isinstance(rhs, ast.BinOp) and isinstance(rhs.op, ast.Mult)
                and _reads(rhs.left, xname) and _reads(rhs.right, xname)
                and isinstance(lhs, ast.BinOp) and isinstance(lhs.op, ast.Mult)
                and _is_len_s(lhs.left) and isinstance(lhs.right, Reduction)
                and lhs.right.kind == "sum" and len(lhs.right.clauses) == 1
                and isinstance(lhs.right.clauses[0], ByteFor)
                and len(lhs.right.pre) == 1 and lhs.right.guard is None):
            bv = lhs.right.clauses[0].var
            pre0 = lhs.right.pre[0]
            tail = lhs.right.tail
            if (isinstance(pre0, ast.AugAssign) and isinstance(pre0.op, ast.Add)
                    and _reads(pre0.target, xname) and _reads(pre0.value, bv)
                    and isinstance(tail, ast.BinOp) and isinstance(tail.op, ast.Mult)
                    and _reads(tail.left, bv) and _reads(tail.right, bv)):
                sum_sq = Reduction("sum", lhs.right.clauses, None, [], Square(ast.Name(id=bv, ctx=ast.Load())), None)
                sum_1 = Reduction("sum", lhs.right.clauses, None, [], ast.Name(id=bv, ctx=ast.Load()), None)
                expr = ast.BinOp(left=ast.BinOp(left=lhs.left, op=ast.Mult(), right=sum_sq),
                                 op=ast.Sub(), right=SqE(sum_1))
                return [ast.Return(expr)]
    # 2. `unique` / `collisions`: post-increment `table[idx]++` inside loop over `s`.
    if (not numeric and len(out) >= 3 and isinstance(out[-1], ast.Return)
            and isinstance(out[-1].value, ast.Name) and isinstance(out[-2], ByteFor)):
        vname = out[-1].value.id
        loop = out[-2]
        decl_idx = -1
        for k in range(len(out) - 2):
            if (isinstance(out[k], ast.Assign) and len(out[k].targets) == 1
                    and _reads(out[k].targets[0], vname) and _lit(out[k].value, 0)):
                decl_idx = k
                break
        if decl_idx >= 0 and _name_uses(out[:decl_idx], vname) == (0, 0) and _name_uses(out[decl_idx + 1:-2], vname) == (0, 0):
            # `unique`: `if table[idx] == 0 { v++; table[idx] = 1 }` (table dead after loop)
            if (len(loop.body) == 1 and isinstance(loop.body[0], ast.If)
                    and not loop.body[0].orelse and len(loop.body[0].body) == 2
                    and isinstance(loop.body[0].test, ast.Compare) and len(loop.body[0].test.ops) == 1
                    and isinstance(loop.body[0].test.ops[0], ast.Eq)
                    and _lit(loop.body[0].test.comparators[0], 0)
                    and isinstance(loop.body[0].test.left, ast.Subscript)
                    and _reads(loop.body[0].test.left.value, "table")):
                inc, set1 = loop.body[0].body
                place = loop.body[0].test.left
                if (_positive_step(inc) == (vname, 1)
                        and isinstance(set1, ast.Assign) and len(set1.targets) == 1
                        and _same_expr(set1.targets[0], place) and _lit(set1.value, 1)):
                    cmp_post = ast.Compare(left=PostfixExpr(place, "+"), ops=[ast.Eq()],
                                           comparators=[ast.Constant(0)])
                    red = Reduction("count", [loop._replace(body=[])], None, [], cmp_post, None)
                    res = out[:decl_idx] + out[decl_idx + 1:-2] + [ast.Return(red)]
                    return res
            # `collisions`: `v += table[idx]; table[idx] += 1`
            if (len(loop.body) == 2 and isinstance(loop.body[0], ast.AugAssign)
                    and isinstance(loop.body[0].op, ast.Add) and _reads(loop.body[0].target, vname)
                    and isinstance(loop.body[0].value, ast.Subscript)
                    and _reads(loop.body[0].value.value, "table")
                    and isinstance(loop.body[1], ast.AugAssign) and isinstance(loop.body[1].op, ast.Add)
                    and _same_expr(loop.body[1].target, loop.body[0].value)
                    and _lit(loop.body[1].value, 1)):
                red = Reduction("sum", [loop._replace(body=[])], None, [], PostfixExpr(loop.body[0].value, "+"), None)
                return out[:decl_idx] + out[decl_idx + 1:-2] + [ast.Return(red)]
    # 3. `clock_time`: `if G1: return M; h = E1; m = E2; return G2 ? M : R`
    #    -> `return !G1 && !G2(h:=E1, m:=E2) ? R : M`
    if (len(out) == 4 and isinstance(out[0], ast.If) and not out[0].orelse
            and len(out[0].body) == 1 and isinstance(out[0].body[0], ast.Return)
            and isinstance(out[1], ast.Assign) and len(out[1].targets) == 1
            and isinstance(out[1].targets[0], ast.Name)
            and isinstance(out[2], ast.Assign) and len(out[2].targets) == 1
            and isinstance(out[2].targets[0], ast.Name)
            and isinstance(out[3], ast.Return) and isinstance(out[3].value, Tern)):
        miss = out[0].body[0].value
        h_name, h_val = out[1].targets[0].id, out[1].value
        m_name, m_val = out[2].targets[0].id, out[2].value
        tern = out[3].value
        if (h_name != m_name and _same_expr(tern.then, miss)
                and m_name not in _names(h_val) and h_name not in _names(m_val)
                and isinstance(tern.test, ast.BoolOp) and isinstance(tern.test.op, ast.Or)
                and len(tern.test.values) == 2):
            g_h, g_m = tern.test.values
            if (isinstance(g_h, ast.Compare) and len(g_h.ops) == 1 and _reads(g_h.left, h_name)
                    and isinstance(g_m, ast.Compare) and len(g_m.ops) == 1 and _reads(g_m.left, m_name)):
                ng1 = _negate(out[0].test)
                ng_h = _negate(g_h)
                ng_m = _negate(g_m)
                w_h = ast.Compare(left=Walrus(h_name, h_val), ops=ng_h.ops, comparators=ng_h.comparators)
                w_m = ast.Compare(left=Walrus(m_name, m_val), ops=ng_m.ops, comparators=ng_m.comparators)
                g1_parts = ng1.values if isinstance(ng1, ast.BoolOp) and isinstance(ng1.op, ast.And) else [ng1]
                cond = ast.BoolOp(op=ast.And(), values=[*g1_parts, w_h, w_m])
                return [ast.Return(Tern(cond, tern.els, miss))]
    # 4. `palindromes`: `v = 0; for i in 0..2*#s { left = i//2; right = (i+1)//2; while left>=0 && right<#s && s[left]==s[right] { v++; left--; right++ } }; return v`
    if (not numeric and len(out) == 3 and isinstance(out[0], ast.Assign)
            and len(out[0].targets) == 1 and isinstance(out[0].targets[0], ast.Name)
            and _lit(out[0].value, 0) and isinstance(out[1], ForRange)
            and isinstance(out[2], ast.Return) and _reads(out[2].value, out[0].targets[0].id)):
        vname = out[0].targets[0].id
        loop = out[1]
        if (len(loop.body) == 3 and isinstance(loop.body[0], ast.Assign)
                and isinstance(loop.body[1], ast.Assign) and isinstance(loop.body[2], ast.While)):
            dl, dr, wh = loop.body
            if (len(dl.targets) == 1 and isinstance(dl.targets[0], ast.Name)
                    and len(dr.targets) == 1 and isinstance(dr.targets[0], ast.Name)
                    and not wh.orelse and len(wh.body) == 3):
                lname, rname = dl.targets[0].id, dr.targets[0].id
                wt = wh.test
                s0, s1, s2 = wh.body
                if (lname != rname and isinstance(wt, ast.BoolOp) and isinstance(wt.op, ast.And)
                        and len(wt.values) == 3
                        and isinstance(wt.values[0], ast.Compare) and len(wt.values[0].ops) == 1
                        and isinstance(wt.values[0].ops[0], ast.GtE) and _reads(wt.values[0].left, lname)
                        and _lit(wt.values[0].comparators[0], 0)
                        and isinstance(wt.values[1], ast.Compare) and len(wt.values[1].ops) == 1
                        and isinstance(wt.values[1].ops[0], ast.Lt) and _reads(wt.values[1].left, rname)
                        and _is_len_s(wt.values[1].comparators[0])
                        and isinstance(wt.values[2], ast.Compare) and len(wt.values[2].ops) == 1
                        and isinstance(wt.values[2].ops[0], ast.Eq)
                        and isinstance(wt.values[2].left, ast.Subscript) and _reads(wt.values[2].left.value, "s")
                        and _reads(wt.values[2].left.slice, lname)
                        and isinstance(wt.values[2].comparators[0], ast.Subscript) and _reads(wt.values[2].comparators[0].value, "s")
                        and _reads(wt.values[2].comparators[0].slice, rname)
                        and _positive_step(s0) == (vname, 1)
                        and isinstance(s1, ast.AugAssign) and isinstance(s1.op, ast.Sub)
                        and _reads(s1.target, lname) and _lit(s1.value, 1)
                        and _positive_step(s2) == (rname, 1)):
                    se = SliceEq(SliceRange(None, dl.value, inclusive=True, rev=True),
                                 SliceRange(dr.value, None), steps=True)
                    return [ast.Return(Reduction("sum", [loop._replace(body=[])], None, [], se, None))]
    return out


def _primes_plan(nodes):
    """Match trial-division prime-factor loop over `x`:
    `p = 2; while p*p <= x { if x%p == 0 { BODY(p); while x%p == 0 { x /= p } } p += 1 } if x > 1 { BODY(x) } return v`."""
    if len(nodes) < 4 or not isinstance(nodes[-1], ast.Return) or not isinstance(nodes[-1].value, ast.Name):
        return None
    tail_if, loop = nodes[-2], nodes[-3]
    if not (isinstance(loop, ast.While) and not loop.orelse and len(loop.body) == 2
            and isinstance(tail_if, ast.If) and not tail_if.orelse and len(tail_if.body) == 1):
        return None
    branch, inc = loop.body
    step = _positive_step(inc)
    if not (step and step[1] == 1 and isinstance(branch, ast.If) and not branch.orelse
            and len(branch.body) == 2):
        return None
    pname = step[0]
    start_p, decl_p = _find_declaration(nodes, len(nodes) - 3, pname)
    if decl_p is None or not _lit(decl_p.value, 2):
        return None
    wt = loop.test
    if not (isinstance(wt, ast.Compare) and len(wt.ops) == 1 and isinstance(wt.ops[0], ast.LtE)
            and isinstance(wt.left, ast.BinOp) and isinstance(wt.left.op, ast.Mult)
            and _reads(wt.left.left, pname) and _reads(wt.left.right, pname)
            and isinstance(wt.comparators[0], ast.Name)):
        return None
    xname = wt.comparators[0].id
    if xname == pname or _name_uses(nodes[-1:], xname) != (0, 0) or _name_uses(nodes[-2:], pname) != (0, 0):
        return None
    div_test = _divisibility(branch.test)
    if not (div_test and _reads(div_test[0], xname) and _reads(div_test[1], pname)):
        return None
    body_p, strip_loop = branch.body
    if not (isinstance(strip_loop, ast.While) and not strip_loop.orelse and len(strip_loop.body) == 1):
        return None
    sdiv = _divisibility(strip_loop.test)
    sstep = strip_loop.body[0]
    if not (sdiv and _reads(sdiv[0], xname) and _reads(sdiv[1], pname)
            and isinstance(sstep, ast.AugAssign) and isinstance(sstep.op, ast.FloorDiv)
            and _reads(sstep.target, xname) and _reads(sstep.value, pname)):
        return None
    # Tail `if x > 1 { BODY(x) }` must match `BODY(p)` with `p -> x`.
    if not (isinstance(tail_if.test, ast.Compare) and len(tail_if.test.ops) == 1
            and isinstance(tail_if.test.ops[0], ast.Gt) and _reads(tail_if.test.left, xname)
            and _lit(tail_if.test.comparators[0], 1)):
        return None
    expected_tail = _subst(body_p, pname, ast.Name(id=xname, ctx=ast.Load()))
    if not _same_expr(tail_if.body[0], expected_tail):
        return None
    vname = nodes[-1].value.id
    prefix = [st for st in nodes[:-3] if st is not decl_p]
    # Check `count primes` when `v = 0` and `body_p` is `v += 1`.
    if _positive_step(body_p) == (vname, 1):
        v_decls = [st for st in prefix if isinstance(st, ast.Assign)
                   and _reads(st.targets[0], vname) and _lit(st.value, 0)]
        if len(v_decls) == 1 and len(prefix) <= 2:
            rest = [st for st in prefix if st is not v_decls[0]]
            if not rest or (len(rest) == 1 and isinstance(rest[0], ast.Assign)
                            and _reads(rest[0].targets[0], xname)):
                return ("count", xname, pname, None, rest)
    return ("for", xname, pname, body_p, prefix)


def _power_plan(nodes):
    """Match binary exponentiation: `b = BASE; v = 1; while x > 0 { if x%2 == 1 { v = v*b [% M] } b = b*b [% M]; x //= 2 }; return v`."""
    if len(nodes) < 4 or not isinstance(nodes[-1], ast.Return) or not isinstance(nodes[-1].value, ast.Name):
        return None
    loop = nodes[-2]
    vname = nodes[-1].value.id
    if not (isinstance(loop, ast.While) and not loop.orelse and len(loop.body) == 3):
        return None
    if_mul, sq_b, div_x = loop.body
    if not (isinstance(div_x, ast.AugAssign) and isinstance(div_x.op, ast.FloorDiv)
            and isinstance(div_x.target, ast.Name) and _lit(div_x.value, 2)):
        return None
    xname = div_x.target.id
    wt = loop.test
    if not (isinstance(wt, ast.Compare) and len(wt.ops) == 1 and isinstance(wt.ops[0], ast.Gt)
            and _reads(wt.left, xname) and _lit(wt.comparators[0], 0)):
        return None
    if not (isinstance(if_mul, ast.If) and not if_mul.orelse and len(if_mul.body) == 1
            and isinstance(if_mul.test, ast.Compare) and len(if_mul.test.ops) == 1
            and isinstance(if_mul.test.ops[0], ast.Eq) and _lit(if_mul.test.comparators[0], 1)
            and isinstance(if_mul.test.left, ast.BinOp) and isinstance(if_mul.test.left.op, ast.Mod)
            and _reads(if_mul.test.left.left, xname) and _lit(if_mul.test.left.right, 2)):
        return None
    mul_v = if_mul.body[0]
    if not (isinstance(mul_v, ast.Assign) and len(mul_v.targets) == 1 and _reads(mul_v.targets[0], vname)
            and isinstance(sq_b, ast.Assign) and len(sq_b.targets) == 1 and isinstance(sq_b.targets[0], ast.Name)):
        return None
    bname = sq_b.targets[0].id
    if len({xname, bname, vname}) != 3:
        return None
    mv, sv = mul_v.value, sq_b.value
    mod_node = None
    if isinstance(mv, ast.BinOp) and isinstance(mv.op, ast.Mod) and isinstance(sv, ast.BinOp) and isinstance(sv.op, ast.Mod):
        if not _same_expr(mv.right, sv.right):
            return None
        mod_node = mv.right
        mv, sv = mv.left, sv.left
    if not (isinstance(mv, ast.BinOp) and isinstance(mv.op, ast.Mult)
            and _reads(mv.left, vname) and _reads(mv.right, bname)
            and isinstance(sv, ast.BinOp) and isinstance(sv.op, ast.Mult)
            and _reads(sv.left, bname) and _reads(sv.right, bname)):
        return None
    start_b, decl_b = _find_declaration(nodes, len(nodes) - 2, bname)
    start_v, decl_v = _find_declaration(nodes, len(nodes) - 2, vname)
    if decl_b is None or decl_v is None or not _lit(decl_v.value, 1):
        return None
    if not _entry_safe(decl_b.value):
        return None
    # Only `x = <init>` (optional), `decl_b`, `decl_v` may precede the loop.
    others = [st for st in nodes[:-2] if st is not decl_b and st is not decl_v]
    if len(others) > 1:
        return None
    if others and not (isinstance(others[0], ast.Assign) and _reads(others[0].targets[0], xname)):
        return None
    return xname, decl_b.value, mod_node, others


def _ratio_plan(nodes):
    """Match Euclidean continued-fraction quotient sum:
    `a = n; b = D; v = 0; while b > 0 { v += a // b; r = a % b; a = b; b = r }; return v`."""
    if len(nodes) != 5:
        return None
    da, db, dv, loop, ret = nodes
    if not (all(isinstance(s, ast.Assign) and len(s.targets) == 1 and isinstance(s.targets[0], ast.Name)
                for s in (da, db, dv))
            and isinstance(loop, ast.While) and not loop.orelse and len(loop.body) == 4
            and isinstance(ret, ast.Return) and isinstance(ret.value, ast.Name)):
        return None
    aname, bname, vname = da.targets[0].id, db.targets[0].id, dv.targets[0].id
    if (len({aname, bname, vname}) != 3 or ret.value.id != vname
            or not _reads(da.value, "n") or not _lit(dv.value, 0)
            or not (_lit(db.value) and db.value.value > 0)):
        return None
    wt = loop.test
    if not (isinstance(wt, ast.Compare) and len(wt.ops) == 1 and isinstance(wt.ops[0], ast.Gt)
            and _reads(wt.left, bname) and _lit(wt.comparators[0], 0)):
        return None
    add_q, s_rem, s_a, s_b = loop.body
    if not (isinstance(add_q, ast.AugAssign) and isinstance(add_q.op, ast.Add)
            and _reads(add_q.target, vname)
            and isinstance(add_q.value, ast.BinOp) and isinstance(add_q.value.op, ast.FloorDiv)
            and _reads(add_q.value.left, aname) and _reads(add_q.value.right, bname)):
        return None
    rot = _rotation([s_rem, s_a, s_b], nodes)
    if (rot is None or (rot.left, rot.right) != (aname, bname)
            or not (isinstance(rot.value, ast.BinOp) and isinstance(rot.value.op, ast.Mod)
                    and _reads(rot.value.left, aname) and _reads(rot.value.right, bname))):
        return None
    return db.value


def _memo_plan(nodes, numeric):
    """Match bottom-up 1D DP recurrences over fresh `table[257]`:
    1) `partition`: `table[0]=1; for i=1..=n: for j=i..=n: table[j] = (table[j] + table[j-i]) % M; return table[n]`
    2) `coins`: `for i=1..=n: v = table[i-1]+1; if i>=4: v min= table[i-4]+1; ...; table[i]=v; return table[n]`
    3) `reach`: `table[0]=1; for k=0..N: for pair: if table[s[i]-48]==1: table[s[i+1]-48]=1; return table[N]`."""
    if not nodes or not _is_table_zero_decl(nodes[0]) or not isinstance(nodes[-1], ast.Return):
        return None
    ret = nodes[-1].value
    if not (isinstance(ret, ast.Subscript) and _reads(ret.value, "table")):
        return None
    upper = ret.slice
    idx = 1
    seed = None
    if (idx < len(nodes) - 1 and isinstance(nodes[idx], ast.Assign)
            and len(nodes[idx].targets) == 1 and isinstance(nodes[idx].targets[0], ast.Subscript)
            and _reads(nodes[idx].targets[0].value, "table")
            and _lit(nodes[idx].targets[0].slice, 0) and _lit(nodes[idx].value)):
        seed = nodes[idx].value.value
        idx += 1
    if idx != len(nodes) - 2 or not isinstance(nodes[idx], ForRange):
        return None
    outer = nodes[idx]
    # Form 1 (`partition`): `for i in 1..=U { for j in i..=U { table[j] = (table[j] + table[j-i]) % M } }`
    if (numeric and outer.inclusive and outer.step == 1 and _lit(outer.init, 1)
            and _same_expr(outer.bound, upper) and len(outer.body) == 1
            and isinstance(outer.body[0], ForRange)):
        inner = outer.body[0]
        if (inner.inclusive and inner.step == 1 and _reads(inner.init, outer.var)
                and _same_expr(inner.bound, upper) and len(inner.body) == 1):
            st = inner.body[0]
            if (isinstance(st, ast.Assign) and len(st.targets) == 1
                    and isinstance(st.targets[0], ast.Subscript)
                    and _reads(st.targets[0].value, "table") and _reads(st.targets[0].slice, inner.var)):
                val = st.value
                mod_node = None
                if isinstance(val, ast.BinOp) and isinstance(val.op, ast.Mod):
                    mod_node = val.right
                    val = val.left
                if (isinstance(val, ast.BinOp) and isinstance(val.op, ast.Add)
                        and _same_expr(val.left, st.targets[0])
                        and isinstance(val.right, ast.Subscript)
                        and _reads(val.right.value, "table")
                        and isinstance(val.right.slice, ast.BinOp)
                        and isinstance(val.right.slice.op, ast.Sub)
                        and _reads(val.right.slice.left, inner.var)
                        and _reads(val.right.slice.right, outer.var)):
                    return ("suffix_add", seed, outer, mod_node, outer.var)
    # Form 2 (`coins`): `for i in 1..=U { v = table[i-d0]+1; (if i>=dk: v min= table[i-dk]+1)*; table[i]=v }`
    if (numeric and seed is None and outer.inclusive and outer.step == 1
            and _lit(outer.init, 1) and _same_expr(outer.bound, upper)
            and len(outer.body) >= 3):
        first_st, last_st = outer.body[0], outer.body[-1]
        if (isinstance(first_st, ast.Assign) and len(first_st.targets) == 1
                and isinstance(first_st.targets[0], ast.Name)
                and isinstance(last_st, ast.Assign) and len(last_st.targets) == 1
                and isinstance(last_st.targets[0], ast.Subscript)
                and _reads(last_st.targets[0].value, "table")
                and _reads(last_st.targets[0].slice, outer.var)
                and _reads(last_st.value, first_st.targets[0].id)):
            vname = first_st.targets[0].id
            def match_lag_plus1(e):
                if (isinstance(e, ast.BinOp) and isinstance(e.op, ast.Add) and _lit(e.right, 1)
                        and isinstance(e.left, ast.Subscript) and _reads(e.left.value, "table")
                        and isinstance(e.left.slice, ast.BinOp) and isinstance(e.left.slice.op, ast.Sub)
                        and _reads(e.left.slice.left, outer.var) and _lit(e.left.slice.right)
                        and e.left.slice.right.value >= 1):
                    return e.left.slice.right.value
                return None
            d0 = match_lag_plus1(first_st.value)
            if d0 == 1:
                ds = [d0]
                ok = True
                for mid in outer.body[1:-1]:
                    if not (isinstance(mid, ast.If) and not mid.orelse and len(mid.body) == 1
                            and isinstance(mid.test, ast.Compare) and len(mid.test.ops) == 1
                            and isinstance(mid.test.ops[0], ast.GtE) and _reads(mid.test.left, outer.var)
                            and _lit(mid.test.comparators[0])
                            and isinstance(mid.body[0], MinMaxAssign) and mid.body[0].is_min
                            and _reads(mid.body[0].target, vname)):
                        ok = False
                        break
                    dk = match_lag_plus1(mid.body[0].value)
                    if dk != mid.test.comparators[0].value:
                        ok = False
                        break
                    ds.append(dk)
                if ok:
                    return ("min_lags", seed, outer, ds)
    # Form 3 (`reach`): `table[0]=seed; for k in 0..N { for i in 0..#s by 2 { body } }; return table[N]`
    if (not numeric and not outer.inclusive and outer.step == 1 and _lit(outer.init, 0)
            and _lit(outer.bound) and outer.bound.value > 0
            and _lit(upper, outer.bound.value)
            and _name_uses(outer.body, outer.var) == (0, 0)
            and len(outer.body) == 1 and isinstance(outer.body[0], ForRange)):
        return ("repeat_for", seed, outer.bound.value, outer.body[0])
    return None


def _grid_plan(nodes):
    """Match 2D rolling-row DP over fresh `table[257]` (`edit`)."""
    if len(nodes) != 5 or not _is_table_zero_decl(nodes[0]):
        return None
    dw, init_loop, outer, ret = nodes[1:]
    if not (isinstance(dw, ast.Assign) and len(dw.targets) == 1 and isinstance(dw.targets[0], ast.Name)
            and isinstance(init_loop, ForRange) and isinstance(outer, ForRange)
            and isinstance(ret, ast.Return) and isinstance(ret.value, ast.Subscript)
            and _reads(ret.value.value, "table") and _reads(ret.value.slice, dw.targets[0].id)):
        return None
    wname = dw.targets[0].id
    # `width = len(s) - split`, `outer` is `1..=split`
    if not (isinstance(dw.value, ast.BinOp) and isinstance(dw.value.op, ast.Sub)
            and _is_len_s(dw.value.left)):
        return None
    split_e = dw.value.right
    init_ok = (init_loop.step == 1 and _lit(init_loop.init, 0) and len(init_loop.body) == 1
               and ((not init_loop.inclusive and isinstance(init_loop.bound, ast.BinOp)
                     and isinstance(init_loop.bound.op, ast.Add)
                     and _reads(init_loop.bound.left, wname) and _lit(init_loop.bound.right, 1))
                    or (init_loop.inclusive and _reads(init_loop.bound, wname))))
    if not (init_ok and isinstance(init_loop.body[0], ast.Assign)
            and len(init_loop.body[0].targets) == 1
            and isinstance(init_loop.body[0].targets[0], ast.Subscript)
            and _reads(init_loop.body[0].targets[0].value, "table")
            and _reads(init_loop.body[0].targets[0].slice, init_loop.var)
            and _reads(init_loop.body[0].value, init_loop.var)):
        return None
    if not (outer.inclusive and outer.step == 1 and _lit(outer.init, 1)
            and _same_expr(outer.bound, split_e) and len(outer.body) == 3):
        return None
    s_diag, s_t0, inner = outer.body
    if not (isinstance(s_diag, ast.Assign) and len(s_diag.targets) == 1
            and isinstance(s_diag.targets[0], ast.Name)
            and isinstance(s_diag.value, ast.Subscript) and _reads(s_diag.value.value, "table")
            and _lit(s_diag.value.slice, 0)
            and isinstance(s_t0, ast.Assign) and len(s_t0.targets) == 1
            and isinstance(s_t0.targets[0], ast.Subscript)
            and _reads(s_t0.targets[0].value, "table") and _lit(s_t0.targets[0].slice, 0)
            and _reads(s_t0.value, outer.var)
            and isinstance(inner, ForRange) and inner.inclusive and inner.step == 1
            and _lit(inner.init, 1) and _reads(inner.bound, wname)
            and len(inner.body) == 7):
        return None
    diag_n = s_diag.targets[0].id
    old_st, v_st, diff_if, m_up, m_left, store_j, upd_diag = inner.body
    if not (isinstance(old_st, ast.Assign) and len(old_st.targets) == 1
            and isinstance(old_st.targets[0], ast.Name)
            and isinstance(old_st.value, ast.Subscript) and _reads(old_st.value.value, "table")
            and _reads(old_st.value.slice, inner.var)
            and isinstance(v_st, ast.Assign) and len(v_st.targets) == 1
            and isinstance(v_st.targets[0], ast.Name) and _reads(v_st.value, diag_n)):
        return None
    old_n, v_n = old_st.targets[0].id, v_st.targets[0].id
    if not (isinstance(diff_if, ast.If) and not diff_if.orelse and len(diff_if.body) == 1
            and _positive_step(diff_if.body[0]) == (v_n, 1)
            and isinstance(diff_if.test, ast.Compare) and len(diff_if.test.ops) == 1
            and isinstance(diff_if.test.ops[0], ast.NotEq)
            and isinstance(diff_if.test.left, ast.Subscript) and _reads(diff_if.test.left.value, "s")
            and isinstance(diff_if.test.left.slice, ast.BinOp) and isinstance(diff_if.test.left.slice.op, ast.Sub)
            and _reads(diff_if.test.left.slice.left, outer.var) and _lit(diff_if.test.left.slice.right, 1)
            and isinstance(diff_if.test.comparators[0], ast.Subscript)
            and _reads(diff_if.test.comparators[0].value, "s")):
        return None
    # Match `s[split + j - 1]`
    rslice = diff_if.test.comparators[0].slice
    if not (isinstance(rslice, ast.BinOp) and isinstance(rslice.op, ast.Sub) and _lit(rslice.right, 1)
            and isinstance(rslice.left, ast.BinOp) and isinstance(rslice.left.op, ast.Add)
            and _same_expr(rslice.left.left, split_e) and _reads(rslice.left.right, inner.var)):
        return None
    if not (isinstance(m_up, MinMaxAssign) and m_up.is_min and _reads(m_up.target, v_n)
            and isinstance(m_up.value, ast.BinOp) and isinstance(m_up.value.op, ast.Add)
            and _reads(m_up.value.left, old_n) and _lit(m_up.value.right, 1)
            and isinstance(m_left, MinMaxAssign) and m_left.is_min and _reads(m_left.target, v_n)
            and isinstance(m_left.value, ast.BinOp) and isinstance(m_left.value.op, ast.Add)
            and isinstance(m_left.value.left, ast.Subscript) and _reads(m_left.value.left.value, "table")
            and isinstance(m_left.value.left.slice, ast.BinOp) and isinstance(m_left.value.left.slice.op, ast.Sub)
            and _reads(m_left.value.left.slice.left, inner.var) and _lit(m_left.value.left.slice.right, 1)
            and _lit(m_left.value.right, 1)
            and isinstance(store_j, ast.Assign) and len(store_j.targets) == 1
            and _same_expr(store_j.targets[0], old_st.value) and _reads(store_j.value, v_n)
            and isinstance(upd_diag, ast.Assign) and len(upd_diag.targets) == 1
            and _reads(upd_diag.targets[0], diag_n) and _reads(upd_diag.value, old_n)):
        return None
    return split_e


def _fold_plan(nodes, numeric):
    """Match 1-state (`interest`, `tabs`) and 2-state (`fibonacci`, `nonadjacent`, `decode`) folds."""
    if len(nodes) < 3 or not isinstance(nodes[-1], ast.Return) or not isinstance(nodes[-1].value, ast.Name):
        return None
    ret_name = nodes[-1].value.id
    loop = nodes[-2]
    if not isinstance(loop, LOOPS):
        return None
    # 1-state fold: `a = SEED; for ... { a = F(a) } return a`
    if len(nodes) == 3 and isinstance(nodes[0], ast.Assign) and len(nodes[0].targets) == 1:
        if _reads(nodes[0].targets[0], ret_name) and _lit(nodes[0].value) and len(loop.body) == 1:
            seed = nodes[0].value.value
            st = loop.body[0]
            if isinstance(st, ast.AugAssign) and _reads(st.target, ret_name) and isinstance(st.op, ast.Add):
                # Only use `fold` if `ret_name` is actually read in `st.value` (not a plain `sum`).
                if ret_name in _names(st.value):
                    next_e = ast.BinOp(left=ast.Name(id=ret_name, ctx=ast.Load()), op=ast.Add(), right=st.value)
                    next_e = _subst(next_e, ret_name, ast.Name(id="a", ctx=ast.Load()))
                    return (1, (seed,), None, loop._replace(body=[]), next_e)
    # 2-state fold: `a = S1; b = S2; for ... { ...; a = b; b = next [% M] } return (a|b)`
    if len(nodes) == 4 and all(isinstance(s, ast.Assign) and len(s.targets) == 1
                               and isinstance(s.targets[0], ast.Name) and _lit(s.value)
                               for s in nodes[:2]):
        a_name, s1 = nodes[0].targets[0].id, nodes[0].value.value
        b_name, s2 = nodes[1].targets[0].id, nodes[1].value.value
        if a_name == b_name or ret_name not in (a_name, b_name):
            return None
        # Case A (`fibonacci`): `t = (a + b) % M; a = b; b = t; return a` (with overflow-free mod M!)
        if (ret_name == a_name and len(loop.body) == 3 and s1 == 0 and s2 == 1):
            rot = _rotation(loop.body, nodes)
            if (rot is not None and (rot.left, rot.right) == (a_name, b_name)
                    and isinstance(rot.value, ast.BinOp) and isinstance(rot.value.op, ast.Mod)
                    and _lit(rot.value.right) and 2 <= rot.value.right.value <= INT_MAX // 2):
                add_e = rot.value.left
                if (isinstance(add_e, ast.BinOp) and isinstance(add_e.op, ast.Add)
                        and _reads(add_e.left, a_name) and _reads(add_e.right, b_name)):
                    next_e = ast.BinOp(left=ast.Name(id="a", ctx=ast.Load()), op=ast.Add(),
                                       right=ast.Name(id="b", ctx=ast.Load()))
                    return (2, (1, 0), rot.value.right, loop._replace(body=[]), next_e)
        # Case B (`nonadjacent`): `t = E(a); a = b; b max= t; return b`
        if (ret_name == b_name and len(loop.body) == 3 and isinstance(loop.body[0], ast.Assign)
                and len(loop.body[0].targets) == 1 and isinstance(loop.body[0].targets[0], ast.Name)
                and isinstance(loop.body[1], ast.Assign) and len(loop.body[1].targets) == 1
                and _reads(loop.body[1].targets[0], a_name) and _reads(loop.body[1].value, b_name)
                and isinstance(loop.body[2], MinMaxAssign) and not loop.body[2].is_min
                and _reads(loop.body[2].target, b_name) and _reads(loop.body[2].value, loop.body[0].targets[0].id)):
            tname = loop.body[0].targets[0].id
            if tname not in (a_name, b_name) and _name_uses(nodes, tname) == (1, 1):
                e_sub = _subst(_subst(loop.body[0].value, a_name, ast.Name(id="a", ctx=ast.Load())),
                               b_name, ast.Name(id="b", ctx=ast.Load()))
                next_e = MinMaxCall("max", [ast.Name(id="b", ctx=ast.Load()), e_sub])
                return (2, (s1, s2), None, loop._replace(body=[]), next_e)
        # Case C (`decode`): `v = 0; if P1: v = E1; if P2: v += E2; a = b; b = v % M; return b`
        if (ret_name == b_name and len(loop.body) == 5
                and isinstance(loop.body[0], ast.Assign) and len(loop.body[0].targets) == 1
                and isinstance(loop.body[0].targets[0], ast.Name) and _lit(loop.body[0].value, 0)
                and isinstance(loop.body[1], ast.If) and not loop.body[1].orelse and len(loop.body[1].body) == 1
                and isinstance(loop.body[2], ast.If) and not loop.body[2].orelse and len(loop.body[2].body) == 1
                and isinstance(loop.body[3], ast.Assign) and len(loop.body[3].targets) == 1
                and _reads(loop.body[3].targets[0], a_name) and _reads(loop.body[3].value, b_name)
                and isinstance(loop.body[4], ast.Assign) and len(loop.body[4].targets) == 1
                and _reads(loop.body[4].targets[0], b_name)):
            vn = loop.body[0].targets[0].id
            s1_st, s2_st = loop.body[1].body[0], loop.body[2].body[0]
            bval = loop.body[4].value
            mod_node = None
            if isinstance(bval, ast.BinOp) and isinstance(bval.op, ast.Mod):
                mod_node = bval.right
                bval = bval.left
            if (_reads(bval, vn) and isinstance(s1_st, ast.Assign) and len(s1_st.targets) == 1
                    and _reads(s1_st.targets[0], vn)
                    and isinstance(s2_st, ast.AugAssign) and isinstance(s2_st.op, ast.Add)
                    and _reads(s2_st.target, vn)
                    and vn not in _names(loop.body[1].test) and vn not in _names(loop.body[2].test)):
                def rename_ab(x):
                    return _subst(_subst(x, a_name, ast.Name(id="a", ctx=ast.Load())),
                                  b_name, ast.Name(id="b", ctx=ast.Load()))
                t1 = WhenE(rename_ab(s1_st.value), rename_ab(loop.body[1].test))
                t2 = WhenE(rename_ab(s2_st.value), rename_ab(loop.body[2].test))
                next_e = ast.BinOp(left=t1, op=ast.Add(), right=t2)
                return (2, (s1, s2), mod_node, loop._replace(body=[]), next_e)
    return None


def _double_sum_mod_plan(nodes):
    """Match `a = S; b = 0; for x in s { a = (a + x) % M; b = (b + a) % M }; return K * b + a`."""
    if len(nodes) != 4:
        return None
    da, db, loop, ret = nodes
    if not (isinstance(da, ast.Assign) and len(da.targets) == 1 and isinstance(da.targets[0], ast.Name)
            and _lit(da.value) and da.value.value >= 0
            and isinstance(db, ast.Assign) and len(db.targets) == 1 and isinstance(db.targets[0], ast.Name)
            and _lit(db.value, 0) and isinstance(loop, ByteFor) and len(loop.body) == 2
            and isinstance(ret, ast.Return)):
        return None
    aname, bname = da.targets[0].id, db.targets[0].id
    if aname == bname:
        return None
    sa, sb = loop.body
    if not (isinstance(sa, ast.Assign) and len(sa.targets) == 1 and _reads(sa.targets[0], aname)
            and isinstance(sb, ast.Assign) and len(sb.targets) == 1 and _reads(sb.targets[0], bname)
            and isinstance(sa.value, ast.BinOp) and isinstance(sa.value.op, ast.Mod)
            and isinstance(sb.value, ast.BinOp) and isinstance(sb.value.op, ast.Mod)
            and _lit(sa.value.right) and sa.value.right.value > 0
            and _same_expr(sa.value.right, sb.value.right)):
        return None
    al, bl = sa.value.left, sb.value.left
    if not (isinstance(al, ast.BinOp) and isinstance(al.op, ast.Add)
            and _reads(al.left, aname) and _reads(al.right, loop.var)
            and isinstance(bl, ast.BinOp) and isinstance(bl.op, ast.Add)
            and _reads(bl.left, bname) and _reads(bl.right, aname)):
        return None
    rv = ret.value
    if not (isinstance(rv, ast.BinOp) and isinstance(rv.op, ast.Add)
            and _reads(rv.right, aname) and isinstance(rv.left, ast.BinOp)
            and isinstance(rv.left.op, ast.Mult) and _lit(rv.left.left)
            and _reads(rv.left.right, bname)):
        return None
    return rv.left.left.value, sa.value.right, da.value.value, aname, loop._replace(body=[])


def _diff_pack_plan(nodes):
    """Match `last = 0; v = 0; for x in s { d = term - last; v = d < 0 ? v*B - 2*d - 1 : v*B + 2*d; v %= M; last = term }; return v`."""
    if len(nodes) != 4:
        return None
    d_last, d_v, loop, ret = nodes
    if not (isinstance(d_last, ast.Assign) and len(d_last.targets) == 1
            and isinstance(d_last.targets[0], ast.Name) and _lit(d_last.value, 0)
            and isinstance(d_v, ast.Assign) and len(d_v.targets) == 1
            and isinstance(d_v.targets[0], ast.Name) and _lit(d_v.value, 0)
            and isinstance(loop, ByteFor) and len(loop.body) == 4
            and isinstance(ret, ast.Return) and _reads(ret.value, d_v.targets[0].id)):
        return None
    lname, vname = d_last.targets[0].id, d_v.targets[0].id
    if lname == vname:
        return None
    sd, sv, smod, slast = loop.body
    if not (isinstance(sd, ast.Assign) and len(sd.targets) == 1 and isinstance(sd.targets[0], ast.Name)
            and isinstance(sd.value, ast.BinOp) and isinstance(sd.value.op, ast.Sub)
            and _reads(sd.value.right, lname)
            and isinstance(slast, ast.Assign) and len(slast.targets) == 1
            and _reads(slast.targets[0], lname) and _same_expr(slast.value, sd.value.left)
            and isinstance(smod, ast.AugAssign) and isinstance(smod.op, ast.Mod)
            and _reads(smod.target, vname) and _lit(smod.value) and 0 < smod.value.value <= INT_MAX // 100
            and isinstance(sv, ast.Assign) and len(sv.targets) == 1 and _reads(sv.targets[0], vname)
            and isinstance(sv.value, Tern)):
        return None
    dname = sd.targets[0].id
    term = sd.value.left
    if _byte_interval(term, {loop.var}) is None:
        return None
    tern = sv.value
    if not (isinstance(tern.test, ast.Compare) and len(tern.test.ops) == 1
            and isinstance(tern.test.ops[0], ast.Lt) and _reads(tern.test.left, dname)
            and _lit(tern.test.comparators[0], 0)):
        return None
    # Match `v * B - 2 * d - 1` and `v * B + 2 * d`
    neg_b, pos_b = tern.then, tern.els
    if not (isinstance(neg_b, ast.BinOp) and isinstance(neg_b.op, ast.Sub) and _lit(neg_b.right, 1)
            and isinstance(neg_b.left, ast.BinOp) and isinstance(neg_b.left.op, ast.Sub)
            and isinstance(pos_b, ast.BinOp) and isinstance(pos_b.op, ast.Add)
            and _same_expr(neg_b.left.left, pos_b.left)
            and isinstance(pos_b.left, ast.BinOp) and isinstance(pos_b.left.op, ast.Mult)
            and _reads(pos_b.left.left, vname) and _lit(pos_b.left.right) and pos_b.left.right.value >= 2
            and isinstance(pos_b.right, ast.BinOp) and isinstance(pos_b.right.op, ast.Mult)
            and _lit(pos_b.right.left, 2) and _reads(pos_b.right.right, dname)
            and _same_expr(neg_b.left.right, pos_b.right)):
        return None
    return pos_b.left.right.value, smod.value, loop._replace(body=[]), term


def _split_plan(nodes):
    """Match delimited-segment validator (`ipv4`):
    `parts = 0; v = 0; width = 0; for x in s { if x == D { if width == 0: return 0; parts++; width = 0; v = 0 } else { if width > 0 && v == 0: return 0; width++; v = v*10 + (x - 48); if v > 255: return 0 } }; return width > 0 && parts == N-1 ? 1 : 0`."""
    if len(nodes) != 5:
        return None
    d0, d1, d2, loop, ret = nodes
    if not (all(isinstance(s, ast.Assign) and len(s.targets) == 1
                and isinstance(s.targets[0], ast.Name) and _lit(s.value, 0) for s in (d0, d1, d2))
            and isinstance(loop, ByteFor) and len(loop.body) == 1
            and isinstance(loop.body[0], ast.If) and isinstance(ret, ast.Return)
            and isinstance(ret.value, Tern) and _lit(ret.value.then, 1) and _lit(ret.value.els, 0)):
        return None
    p_n, v_n, w_n = d0.targets[0].id, d1.targets[0].id, d2.targets[0].id
    if len({p_n, v_n, w_n}) != 3:
        return None
    br = loop.body[0]
    if not (isinstance(br.test, ast.Compare) and len(br.test.ops) == 1
            and isinstance(br.test.ops[0], ast.Eq) and _reads(br.test.left, loop.var)
            and _lit(br.test.comparators[0]) and len(br.body) == 4 and len(br.orelse) == 4):
        return None
    delim = br.test.comparators[0].value
    b0, b1, b2, b3 = br.body
    if not (isinstance(b0, ast.If) and not b0.orelse and len(b0.body) == 1
            and isinstance(b0.body[0], ast.Return) and _lit(b0.body[0].value, 0)
            and isinstance(b0.test, ast.Compare) and len(b0.test.ops) == 1
            and isinstance(b0.test.ops[0], ast.Eq) and _reads(b0.test.left, w_n)
            and _lit(b0.test.comparators[0], 0)
            and _positive_step(b1) == (p_n, 1)
            and isinstance(b2, ast.Assign) and _reads(b2.targets[0], w_n) and _lit(b2.value, 0)
            and isinstance(b3, ast.Assign) and _reads(b3.targets[0], v_n) and _lit(b3.value, 0)):
        return None
    e0, e1, e2, e3 = br.orelse
    if not (isinstance(e0, ast.If) and not e0.orelse and len(e0.body) == 1
            and isinstance(e0.body[0], ast.Return) and _lit(e0.body[0].value, 0)
            and isinstance(e0.test, ast.BoolOp) and isinstance(e0.test.op, ast.And)
            and len(e0.test.values) == 2
            and isinstance(e0.test.values[0], ast.Compare) and isinstance(e0.test.values[0].ops[0], ast.Gt)
            and _reads(e0.test.values[0].left, w_n) and _lit(e0.test.values[0].comparators[0], 0)
            and isinstance(e0.test.values[1], ast.Compare) and isinstance(e0.test.values[1].ops[0], ast.Eq)
            and _reads(e0.test.values[1].left, v_n) and _lit(e0.test.values[1].comparators[0], 0)
            and _positive_step(e1) == (w_n, 1)
            and isinstance(e2, ast.Assign) and len(e2.targets) == 1 and _reads(e2.targets[0], v_n)
            and isinstance(e3, ast.If) and not e3.orelse and len(e3.body) == 1
            and isinstance(e3.body[0], ast.Return) and _lit(e3.body[0].value, 0)
            and isinstance(e3.test, ast.Compare) and len(e3.test.ops) == 1
            and isinstance(e3.test.ops[0], ast.Gt) and _reads(e3.test.left, v_n)
            and _lit(e3.test.comparators[0]) and 0 <= e3.test.comparators[0].value <= 10**9):
        return None
    hi_lim = e3.test.comparators[0].value
    # Accept `v * base + term` OR `(v * base + byte) - C` (trap-exact since `0 <= v <= hi_lim` before update).
    ev = e2.value
    if (isinstance(ev, ast.BinOp) and isinstance(ev.op, ast.Sub)
            and _lit(ev.right) and 0 < ev.right.value <= 255
            and isinstance(ev.left, ast.BinOp) and isinstance(ev.left.op, ast.Add)
            and _reads(ev.left.right, loop.var)
            and isinstance(ev.left.left, ast.BinOp) and isinstance(ev.left.left.op, ast.Mult)
            and _reads(ev.left.left.left, v_n) and _lit(ev.left.left.right)
            and ev.left.left.right.value >= 2
            and hi_lim * ev.left.left.right.value <= INT_MAX - 255):
        base_v = ev.left.left.right.value
        term_e = ast.BinOp(left=ev.left.right, op=ast.Sub(), right=ev.right)
    elif (isinstance(ev, ast.BinOp) and isinstance(ev.op, ast.Add)
            and isinstance(ev.left, ast.BinOp) and isinstance(ev.left.op, ast.Mult)
            and _reads(ev.left.left, v_n) and _lit(ev.left.right)
            and ev.left.right.value >= 2):
        base_v = ev.left.right.value
        term_e = ev.right
    else:
        return None
    rt = ret.value.test
    if not (isinstance(rt, ast.BoolOp) and isinstance(rt.op, ast.And) and len(rt.values) == 2
            and isinstance(rt.values[0], ast.Compare) and isinstance(rt.values[0].ops[0], ast.Gt)
            and _reads(rt.values[0].left, w_n) and _lit(rt.values[0].comparators[0], 0)
            and isinstance(rt.values[1], ast.Compare) and isinstance(rt.values[1].ops[0], ast.Eq)
            and _reads(rt.values[1].left, p_n) and _lit(rt.values[1].comparators[0])):
        return None
    return (rt.values[1].comparators[0].value + 1, delim, v_n, base_v,
            term_e, hi_lim, loop._replace(body=[]))


def _argmin_lex_plan(nodes):
    """Match lexicographic `argmin lex`: `best = 0; for i in 1..#s { j = 0; while j < #s && K(i,j) == K(best,j): j++; if j < #s && K(i,j) < K(best,j): best = i }; return best`."""
    if len(nodes) != 3:
        return None
    db, loop, ret = nodes
    if not (isinstance(db, ast.Assign) and len(db.targets) == 1 and isinstance(db.targets[0], ast.Name)
            and _lit(db.value, 0) and isinstance(loop, ForRange)
            and _lit(loop.init, 1) and not loop.inclusive and loop.step == 1 and _is_len_s(loop.bound)
            and len(loop.body) == 3 and isinstance(ret, ast.Return) and _reads(ret.value, db.targets[0].id)):
        return None
    best_n = db.targets[0].id
    dj, wh, pick = loop.body
    if not (isinstance(dj, ast.Assign) and len(dj.targets) == 1 and isinstance(dj.targets[0], ast.Name)
            and _lit(dj.value, 0) and isinstance(wh, ast.While) and not wh.orelse and len(wh.body) == 1
            and _positive_step(wh.body[0]) == (dj.targets[0].id, 1)
            and isinstance(pick, ast.If) and not pick.orelse and len(pick.body) == 1
            and isinstance(pick.body[0], ast.Assign) and _reads(pick.body[0].targets[0], best_n)
            and _reads(pick.body[0].value, loop.var)):
        return None
    j_n = dj.targets[0].id
    wt, pt = wh.test, pick.test
    if not (isinstance(wt, ast.BoolOp) and isinstance(wt.op, ast.And) and len(wt.values) == 2
            and isinstance(pt, ast.BoolOp) and isinstance(pt.op, ast.And) and len(pt.values) == 2
            and isinstance(wt.values[0], ast.Compare) and isinstance(wt.values[0].ops[0], ast.Lt)
            and _reads(wt.values[0].left, j_n) and _is_len_s(wt.values[0].comparators[0])
            and _same_expr(pt.values[0], wt.values[0])
            and isinstance(wt.values[1], ast.Compare) and isinstance(wt.values[1].ops[0], ast.Eq)
            and isinstance(pt.values[1], ast.Compare) and isinstance(pt.values[1].ops[0], ast.Lt)
            and _same_expr(wt.values[1].left, pt.values[1].left)
            and _same_expr(wt.values[1].comparators[0], pt.values[1].comparators[0])):
        return None
    key_i = wt.values[1].left
    key_b = wt.values[1].comparators[0]
    if not _same_expr(_subst(key_i, loop.var, ast.Name(id=best_n, ctx=ast.Load())), key_b):
        return None
    return loop.var, j_n, key_i


def _ends_plan(nodes):
    """Match converging two-pointer loop (`water`):
    `left = 0; right = len(s) - 1; lo = 0; hi = 0; v = 0; while left <= right { x = s[left]; y = s[right]; ... }; return v`."""
    if len(nodes) < 5 or not isinstance(nodes[-1], ast.Return) or not isinstance(nodes[-1].value, ast.Name):
        return None
    loop = nodes[-2]
    if not (isinstance(loop, ast.While) and not loop.orelse and len(loop.body) == 3):
        return None
    wt = loop.test
    if not (isinstance(wt, ast.Compare) and len(wt.ops) == 1 and isinstance(wt.ops[0], ast.LtE)
            and isinstance(wt.left, ast.Name) and isinstance(wt.comparators[0], ast.Name)):
        return None
    ln, rn = wt.left.id, wt.comparators[0].id
    sx, sy, br = loop.body
    if not (isinstance(sx, ast.Assign) and len(sx.targets) == 1 and _reads(sx.targets[0], "x")
            and isinstance(sx.value, ast.Subscript) and _reads(sx.value.value, "s") and _reads(sx.value.slice, ln)
            and isinstance(sy, ast.Assign) and len(sy.targets) == 1 and _reads(sy.targets[0], "y")
            and isinstance(sy.value, ast.Subscript) and _reads(sy.value.value, "s") and _reads(sy.value.slice, rn)
            and isinstance(br, ast.If) and len(br.body) == 3 and len(br.orelse) == 3):
        return None
    _, d_l = _find_declaration(nodes, len(nodes) - 2, ln)
    _, d_r = _find_declaration(nodes, len(nodes) - 2, rn)
    if (d_l is None or d_r is None or not _lit(d_l.value, 0)
            or not (isinstance(d_r.value, ast.BinOp) and isinstance(d_r.value.op, ast.Sub)
                    and _is_len_s(d_r.value.left) and _lit(d_r.value.right, 1))):
        return None
    # Fold `lo max= x; v += lo - x` into `v += (lo max= x) - x` in both branches!
    def fold_branch(stmts):
        m, add, step = stmts
        if (isinstance(m, MinMaxAssign) and isinstance(m.target, ast.Name)
                and isinstance(add, ast.AugAssign) and isinstance(add.op, ast.Add)
                and isinstance(add.value, ast.BinOp) and isinstance(add.value.op, ast.Sub)
                and _reads(add.value.left, m.target.id) and _same_expr(add.value.right, m.value)):
            w = Walrus(m.target.id, m.value, "min" if m.is_min else "max")
            return [ast.AugAssign(target=add.target, op=ast.Add(),
                                  value=ast.BinOp(left=w, op=ast.Sub(), right=add.value.right)), step]
        return stmts
    prefix = [st for st in nodes[:-2] if st is not d_l and st is not d_r]
    new_if = ast.If(test=br.test, body=fold_branch(br.body), orelse=fold_branch(br.orelse))
    return prefix, new_if, nodes[-1]


def _components_plan(nodes):
    """Match `fill N; v = N; for pair { a = old; b = new; if a != b { v--; for j in 0..N { if table[j] == b { table[j] = a } } } }; return v`
    -> `fill N N-count pair replace N old,new` (evaluating `old` before `new` to preserve OOB traps!)."""
    if len(nodes) != 5 or not _is_table_zero_decl(nodes[0]):
        return None
    fill_st, dv, loop, ret = nodes[1:]
    if not (isinstance(fill_st, FillStmt) and isinstance(dv, ast.Assign)
            and len(dv.targets) == 1 and isinstance(dv.targets[0], ast.Name)
            and _lit(dv.value, fill_st.count) and isinstance(loop, ForRange)
            and isinstance(ret, ast.Return) and _reads(ret.value, dv.targets[0].id)
            and len(loop.body) == 3):
        return None
    vname = dv.targets[0].id
    sa, sb, br = loop.body
    if not (isinstance(sa, ast.Assign) and len(sa.targets) == 1 and isinstance(sa.targets[0], ast.Name)
            and isinstance(sb, ast.Assign) and len(sb.targets) == 1 and isinstance(sb.targets[0], ast.Name)
            and isinstance(br, ast.If) and not br.orelse and len(br.body) == 2):
        return None
    an, bn = sa.targets[0].id, sb.targets[0].id
    if not (an != bn and isinstance(br.test, ast.Compare) and len(br.test.ops) == 1
            and isinstance(br.test.ops[0], ast.NotEq)
            and _reads(br.test.left, an) and _reads(br.test.comparators[0], bn)):
        return None
    dec, repl_loop = br.body
    if not (isinstance(dec, ast.AugAssign) and isinstance(dec.op, ast.Sub)
            and _reads(dec.target, vname) and _lit(dec.value, 1)
            and isinstance(repl_loop, ForRange) and not repl_loop.inclusive and repl_loop.step == 1
            and _lit(repl_loop.init, 0) and _lit(repl_loop.bound, fill_st.count)
            and len(repl_loop.body) == 1 and isinstance(repl_loop.body[0], ast.If)
            and not repl_loop.body[0].orelse and len(repl_loop.body[0].body) == 1):
        return None
    rif = repl_loop.body[0]
    if not (isinstance(rif.test, ast.Compare) and len(rif.test.ops) == 1
            and isinstance(rif.test.ops[0], ast.Eq)
            and isinstance(rif.test.left, ast.Subscript) and _reads(rif.test.left.value, "table")
            and _reads(rif.test.left.slice, repl_loop.var) and _reads(rif.test.comparators[0], bn)
            and isinstance(rif.body[0], ast.Assign) and len(rif.body[0].targets) == 1
            and _same_expr(rif.body[0].targets[0], rif.test.left) and _reads(rif.body[0].value, an)):
        return None
    # Note: table is dead after returning component count `v`, so replacing `a -> b` (`old=a, new=b`)
    # keeps exact equivalence classes AND evaluates `sa.value` (`bin`) BEFORE `sb.value` (`peer`),
    # preserving exact OOB trap ordering on 1-byte non-digit inputs!
    return fill_st.count, loop._replace(body=[]), sa.value, sb.value


def _equilibrium_plan(nodes):
    """Match `right = 0; for x in s: right += E(x); left = 0; for i,x in s { right -= E(x); if left == right: return i; left += E(x) }; return -1`."""
    if len(nodes) != 5:
        return None
    dr, sum_loop, dl, scan_loop, ret = nodes
    if not (isinstance(dr, ast.Assign) and len(dr.targets) == 1 and isinstance(dr.targets[0], ast.Name)
            and _lit(dr.value, 0) and isinstance(sum_loop, ByteFor) and len(sum_loop.body) == 1
            and isinstance(dl, ast.Assign) and len(dl.targets) == 1 and isinstance(dl.targets[0], ast.Name)
            and _lit(dl.value, 0) and isinstance(scan_loop, IndexedFor) and len(scan_loop.body) == 3
            and isinstance(ret, ast.Return) and _signed_lit(ret.value) == -1):
        return None
    rn, ln = dr.targets[0].id, dl.targets[0].id
    s_add = sum_loop.body[0]
    sub_r, hit_if, add_l = scan_loop.body
    if not (isinstance(s_add, ast.AugAssign) and isinstance(s_add.op, ast.Add) and _reads(s_add.target, rn)
            and isinstance(sub_r, ast.AugAssign) and isinstance(sub_r.op, ast.Sub) and _reads(sub_r.target, rn)
            and isinstance(add_l, ast.AugAssign) and isinstance(add_l.op, ast.Add) and _reads(add_l.target, ln)
            and _same_expr(sub_r.value, add_l.value)
            and _same_expr(_subst(s_add.value, sum_loop.var, ast.Name(id=scan_loop.elem, ctx=ast.Load())), sub_r.value)
            and isinstance(hit_if, ast.If) and not hit_if.orelse and len(hit_if.body) == 1
            and isinstance(hit_if.body[0], ast.Return) and _reads(hit_if.body[0].value, scan_loop.index)
            and isinstance(hit_if.test, ast.Compare) and len(hit_if.test.ops) == 1
            and isinstance(hit_if.test.ops[0], ast.Eq)
            and _reads(hit_if.test.left, ln) and _reads(hit_if.test.comparators[0], rn)):
        return None
    return rn, sum_loop._replace(body=[]), s_add.value, scan_loop._replace(body=[]), sub_r.value


def _jumps_plan(nodes):
    """Match `edge = 0; reach = 0; v = 0; for i in 0..#s-1 { reach max= E; if i == edge { if reach == edge: return -1; v++; edge = reach } }; return v`."""
    if len(nodes) != 5:
        return None
    de, dr, dv, loop, ret = nodes
    if not (all(isinstance(s, ast.Assign) and len(s.targets) == 1
                and isinstance(s.targets[0], ast.Name) and _lit(s.value, 0) for s in (de, dr, dv))
            and isinstance(loop, ForRange) and len(loop.body) == 2
            and isinstance(ret, ast.Return) and _reads(ret.value, dv.targets[0].id)):
        return None
    en, rn, vn = de.targets[0].id, dr.targets[0].id, dv.targets[0].id
    if len({en, rn, vn}) != 3:
        return None
    mm, br = loop.body
    if not (isinstance(mm, MinMaxAssign) and not mm.is_min and _reads(mm.target, rn)
            and isinstance(br, ast.If) and not br.orelse and len(br.body) == 3
            and isinstance(br.test, ast.Compare) and len(br.test.ops) == 1
            and isinstance(br.test.ops[0], ast.Eq) and _reads(br.test.left, loop.var)
            and _reads(br.test.comparators[0], en)):
        return None
    chk, inc, upd = br.body
    if not (isinstance(chk, ast.If) and not chk.orelse and len(chk.body) == 1
            and isinstance(chk.body[0], ast.Return)
            and isinstance(chk.test, ast.Compare) and len(chk.test.ops) == 1
            and isinstance(chk.test.ops[0], ast.Eq)
            and _reads(chk.test.left, rn) and _reads(chk.test.comparators[0], en)
            and _positive_step(inc) == (vn, 1)
            and isinstance(upd, ast.Assign) and len(upd.targets) == 1
            and _reads(upd.targets[0], en) and _reads(upd.value, rn)):
        return None
    return en, loop._replace(body=[]), mm.value, chk.body[0].value


def _skip_plan(nodes):
    """Match cooldown/escape scans:
    - `count skip K P`: `v = 0; i = 0; while i < #s { if P { v++; i += K+1 } else { i += 1 } }; return v`
    - `steps skip K P`: `v = 0; i = 0; while i < #s { if P { i += K } v++; i += 1 }; return v`."""
    if len(nodes) != 4:
        return None
    dv, di, loop, ret = nodes
    if not (isinstance(dv, ast.Assign) and len(dv.targets) == 1 and isinstance(dv.targets[0], ast.Name)
            and _lit(dv.value, 0)
            and isinstance(di, ast.Assign) and len(di.targets) == 1 and isinstance(di.targets[0], ast.Name)
            and _lit(di.value, 0)
            and isinstance(loop, ast.While) and not loop.orelse
            and isinstance(ret, ast.Return) and _reads(ret.value, dv.targets[0].id)):
        return None
    vn, iname = dv.targets[0].id, di.targets[0].id
    wt = loop.test
    if not (isinstance(wt, ast.Compare) and len(wt.ops) == 1 and isinstance(wt.ops[0], ast.Lt)
            and _reads(wt.left, iname) and _is_len_s(wt.comparators[0])):
        return None
    # Form 1 (`debounce`): `if P { v++; i += K+1 } else { i += 1 }`
    if (len(loop.body) == 1 and isinstance(loop.body[0], ast.If)
            and len(loop.body[0].body) == 2 and len(loop.body[0].orelse) == 1):
        br = loop.body[0]
        if (_positive_step(br.body[0]) == (vn, 1) and _positive_step(br.orelse[0]) == (iname, 1)
                and (st_yes := _positive_step(br.body[1])) and st_yes[0] == iname and st_yes[1] >= 2):
            return ("count", st_yes[1] - 1, iname, br.test)
    # Form 2 (`percent`): `if P { i += K }; v++; i += 1`
    if (len(loop.body) == 3 and isinstance(loop.body[0], ast.If)
            and not loop.body[0].orelse and len(loop.body[0].body) == 1
            and _positive_step(loop.body[1]) == (vn, 1)
            and _positive_step(loop.body[2]) == (iname, 1)):
        if (st_skip := _positive_step(loop.body[0].body[0])) and st_skip[0] == iname and st_skip[1] >= 1:
            return ("steps", st_skip[1], iname, loop.body[0].test)
    return None


def _toggle_plan(nodes):
    """Match 0/1 parity toggle scan (`csv_fields`):
    `q = 0; return SEED + count(for x in s { if P: q = 1 - q; Q && q == 0 })`."""
    if len(nodes) != 2:
        return None
    dq, ret = nodes
    if not (isinstance(dq, ast.Assign) and len(dq.targets) == 1 and isinstance(dq.targets[0], ast.Name)
            and _lit(dq.value, 0) and isinstance(ret, ast.Return)):
        return None
    qname = dq.targets[0].id
    rv = ret.value
    seed = None
    if (isinstance(rv, ast.BinOp) and isinstance(rv.op, ast.Add) and _lit(rv.left)
            and isinstance(rv.right, Reduction)):
        seed, red = rv.left.value, rv.right
    elif isinstance(rv, Reduction):
        red = rv
    else:
        return None
    if not (red.kind == "count" and len(red.clauses) == 1 and red.guard is None
            and len(red.pre) == 1 and isinstance(red.pre[0], ast.If)
            and not red.pre[0].orelse and len(red.pre[0].body) == 1):
        return None
    t_st = red.pre[0].body[0]
    if not (isinstance(t_st, ast.Assign) and len(t_st.targets) == 1 and _reads(t_st.targets[0], qname)
            and isinstance(t_st.value, ast.BinOp) and isinstance(t_st.value.op, ast.Sub)
            and _lit(t_st.value.left, 1) and _reads(t_st.value.right, qname)):
        return None
    if not (isinstance(red.tail, ast.BoolOp) and isinstance(red.tail.op, ast.And)
            and len(red.tail.values) == 2):
        return None
    q_pred, q_cmp = red.tail.values
    if not (isinstance(q_cmp, ast.Compare) and len(q_cmp.ops) == 1 and isinstance(q_cmp.ops[0], ast.Eq)
            and _reads(q_cmp.left, qname) and _lit(q_cmp.comparators[0])
            and q_cmp.comparators[0].value in (0, 1)):
        return None
    return seed, red.clauses[0], red.pre[0].test, q_cmp.comparators[0].value == 0, q_pred


def _balance_exact_plan(nodes):
    """Match `depth = 0; best = max(0) { if P: depth++ else depth--; if depth < 0: return -1; depth }; return depth != 0 ? -1 : best`."""
    if len(nodes) != 3:
        return None
    dd, db, ret = nodes
    if not (isinstance(dd, ast.Assign) and len(dd.targets) == 1 and isinstance(dd.targets[0], ast.Name)
            and _lit(dd.value, 0)
            and isinstance(db, ast.Assign) and len(db.targets) == 1 and isinstance(db.targets[0], ast.Name)
            and isinstance(db.value, Reduction) and isinstance(ret, ast.Return)
            and isinstance(ret.value, Tern)):
        return None
    dname, bname = dd.targets[0].id, db.targets[0].id
    red = db.value
    if not (red.kind == "max" and _lit(red.seed, 0) and len(red.clauses) == 1
            and red.guard is None and len(red.pre) == 2 and _reads(red.tail, dname)):
        return None
    step_if, neg_if = red.pre
    bal = _balance_plan(step_if, dname)
    if not (bal and bal[0] == ""
            and isinstance(neg_if, ast.If) and not neg_if.orelse and len(neg_if.body) == 1
            and isinstance(neg_if.body[0], ast.Return)
            and isinstance(neg_if.test, ast.Compare) and len(neg_if.test.ops) == 1
            and isinstance(neg_if.test.ops[0], ast.Lt) and _reads(neg_if.test.left, dname)
            and _lit(neg_if.test.comparators[0], 0)):
        return None
    miss = neg_if.body[0].value
    tern = ret.value
    if not (isinstance(tern.test, ast.Compare) and len(tern.test.ops) == 1
            and isinstance(tern.test.ops[0], ast.NotEq) and _reads(tern.test.left, dname)
            and _lit(tern.test.comparators[0], 0) and _same_expr(tern.then, miss)
            and _reads(tern.els, bname) and _entry_safe(miss)):
        return None
    return miss, red.clauses[0], bal[1]


def _unbounded_find_plan(nodes):
    """Match `x = 1; while P(x): x += 1; return x` -> `find ... !P(i)` when P(0) is proved True & trap-free."""
    if len(nodes) != 3:
        return None
    dx, loop, ret = nodes
    if not (isinstance(dx, ast.Assign) and len(dx.targets) == 1 and isinstance(dx.targets[0], ast.Name)
            and _lit(dx.value, 1) and isinstance(loop, ast.While) and not loop.orelse
            and len(loop.body) == 1 and _positive_step(loop.body[0]) == (dx.targets[0].id, 1)
            and isinstance(ret, ast.Return) and _reads(ret.value, dx.targets[0].id)):
        return None
    xname = dx.targets[0].id
    # Prove `loop.test` at x=0 is guaranteed True and trap-free (`0 * n % M != 1` for M >= 2).
    t = loop.test
    if (isinstance(t, ast.Compare) and len(t.ops) == 1 and isinstance(t.ops[0], ast.NotEq)
            and _lit(t.comparators[0]) and t.comparators[0].value != 0
            and isinstance(t.left, ast.BinOp) and isinstance(t.left.op, ast.Mod)
            and _lit(t.left.right) and t.left.right.value >= 2
            and isinstance(t.left.left, ast.BinOp) and isinstance(t.left.left.op, ast.Mult)
            and (_reads(t.left.left.left, xname) or _reads(t.left.left.right, xname))):
        return xname, _negate(t)
    return None


def _while_sum_plan(nodes):
    """Match `i = S; v = 0; while C(i) { if G(i) { v += E(i) }; i += 1 }; return v` -> `sum S while C if G: E`."""
    if len(nodes) != 4:
        return None
    di, dv, loop, ret = nodes
    if not (isinstance(di, ast.Assign) and len(di.targets) == 1 and isinstance(di.targets[0], ast.Name)
            and _lit(di.value) and di.value.value >= 0
            and isinstance(dv, ast.Assign) and len(dv.targets) == 1 and isinstance(dv.targets[0], ast.Name)
            and _lit(dv.value, 0) and isinstance(loop, ast.While) and not loop.orelse
            and len(loop.body) == 2 and isinstance(ret, ast.Return) and _reads(ret.value, dv.targets[0].id)):
        return None
    iname, vname = di.targets[0].id, dv.targets[0].id
    if iname == vname or _positive_step(loop.body[1]) != (iname, 1):
        return None
    st = loop.body[0]
    guard = None
    if isinstance(st, ast.If) and not st.orelse and len(st.body) == 1:
        guard, st = st.test, st.body[0]
    if not (isinstance(st, ast.AugAssign) and isinstance(st.op, ast.Add)
            and _reads(st.target, vname) and vname not in _names(st.value)
            and (guard is None or vname not in _names(guard))):
        return None
    return iname, di.value.value, loop.test, guard, st.value


def _select_k_plan(nodes):
    """Match `table = [0]*257; for x in s: table[idx] += 1; i = 0; r = B; while r >= table[i] { r -= table[i]; i++ }; return i`."""
    if len(nodes) != 6 or not _is_table_zero_decl(nodes[0]):
        return None
    hist_loop, di, dr, wh, ret = nodes[1:]
    if not (isinstance(hist_loop, ByteFor) and len(hist_loop.body) == 1
            and isinstance(hist_loop.body[0], ast.AugAssign)
            and isinstance(hist_loop.body[0].op, ast.Add) and _lit(hist_loop.body[0].value, 1)
            and isinstance(hist_loop.body[0].target, ast.Subscript)
            and _reads(hist_loop.body[0].target.value, "table")
            and isinstance(di, ast.Assign) and len(di.targets) == 1 and isinstance(di.targets[0], ast.Name)
            and _lit(di.value, 0)
            and isinstance(dr, ast.Assign) and len(dr.targets) == 1 and isinstance(dr.targets[0], ast.Name)
            and isinstance(wh, ast.While) and not wh.orelse and len(wh.body) == 2
            and isinstance(ret, ast.Return) and _reads(ret.value, di.targets[0].id)):
        return None
    iname, rname = di.targets[0].id, dr.targets[0].id
    wt = wh.test
    sub_r, inc_i = wh.body
    if not (iname != rname and isinstance(wt, ast.Compare) and len(wt.ops) == 1
            and isinstance(wt.ops[0], ast.GtE) and _reads(wt.left, rname)
            and isinstance(wt.comparators[0], ast.Subscript)
            and _reads(wt.comparators[0].value, "table") and _reads(wt.comparators[0].slice, iname)
            and isinstance(sub_r, ast.AugAssign) and isinstance(sub_r.op, ast.Sub)
            and _reads(sub_r.target, rname) and _same_expr(sub_r.value, wt.comparators[0])
            and _positive_step(inc_i) == (iname, 1)):
        return None
    # Prove `dr.value` is nonnegative & pure (e.g. `len(s) // 2`).
    if not (_is_len_s(dr.value) or (isinstance(dr.value, ast.BinOp)
                                    and isinstance(dr.value.op, ast.FloorDiv)
                                    and _is_len_s(dr.value.left) and _lit(dr.value.right)
                                    and dr.value.right.value > 0)):
        return None
    return hist_loop, iname, wt.comparators[0], dr.value


class DispatchArm(Emitter):
    def __init__(self, task, nodes):
        self._task = task
        self._base_nodes = _computed_result(_guarded_truth(copy.deepcopy(nodes)))
        super().__init__(task, self._base_nodes)
        if _name_uses(nodes, "selector") != (0, 0):
            raise ValueError("dispatch selector conflicts with a tree name")
        self.implicit = []
        self.anchor = None
        self.depth = 0
        self.levels = len(POSITIONS)
        self.moduli = {}
        self.omit = set()
        self.views = {}
        self.extents = {}
        self.lengths = collections.Counter()
        self.normalizations = set()
        self.polarities = {}
        self.places = {}
        self.subscripts = set()
        self.spans = {}
        self.ranges = set()
        self.window = set()
        self.shift_windows = {}
        self.table_windows = {}
        self.shift_uses = collections.defaultdict(set)
        self.table_shift_uses = collections.defaultdict(set)
        self.used_shift_slots = collections.defaultdict(set)
        self.used_table_slots = collections.defaultdict(set)
        self._refresh_plans()

    def _refresh_plans(self):
        self.digits = {id(node): plan for i, node in enumerate(self.nodes)
                       if (plan := _digit_iteration(self.nodes, i))}
        self.division_result = _division_result(self.nodes)
        self.digit_reads = {}
        self.progress = {}
        self.step_result = None
        self.search = None
        self.projected = None
        # A pre-read of v already has the result's initial zero. Its
        # subsequent assignments (including a reset) stay in the arm.
        self.hoisted.discard("v")
        self.named_init = self.named_decl = None
        # An inlined length has no initializer left in the arm. Emit its
        # final read explicitly instead of falling through to the zero v.
        if self.named_ret != "v" or self.inline_len == "v":
            self.named_ret = None

    def enable_stream(self):
        if self.stream:
            return
        self.stream = True
        normalized = _normalize_dispatch_top(copy.deepcopy(self._base_nodes), self.numeric)
        Emitter.__init__(self, self._task, normalized)
        self._refresh_plans()

    stream = False

    def _bare_term(self, expr):
        """One stream contribution; explicit clauses and bindings take priority."""
        if expr.startswith(("++", "--", "!", '"')):
            return True
        if re.match(r"^[0-9]", expr):
            return not re.match(r"^\d+\.\.", expr)
        if re.match(r"^(?:==|!=|<=|>=|<|>)", expr):
            return True
        word = re.match(r"^([A-Za-z_]\w*)", expr)
        if word is None or word[1] in self.spans.values():
            return False
        if word[1] in {"in", "steps", "replace", "memo", "min", "max", "sq", "abs", "flag", "rev", "lag"}:
            return True
        if word[1] in (STREAM_KEYWORDS - {"in", "steps", "replace", "memo", "sq", "abs", "flag", "rev", "lag"}):
            return False
        return not re.match(r"(?: in\b|=(?!=)|:=|\.\.)", expr[word.end():])

    def _mod_str(self, node):
        if _lit(node) and node.value in self.moduli:
            return self.moduli[node.value]
        return self.expr(node)

    def _section_expr(self, n, *, tight_prefix=False):
        """Render `n`, emitting an operator section (`==40`, `!=32`, `<=54`, `in \"...\"`)
        when LHS is the active stream element `x` (or `i` for `in s`) and RHS is a literal."""
        if self.stream and not self.numeric and self.implicit:
            pos = self.implicit[-1].pos
            cur = WINDOWS[pos][0]
            if isinstance(n, CharClass) and self._byte_alias(n.elem) == cur:
                return f'in "{n.spec}"'
            if isinstance(n, InSlice) and self._position(n.elem) == pos:
                return f"in {n.target}"
            if (isinstance(n, ast.BoolOp) and isinstance(n.op, ast.Or)
                    and (members := _membership_pattern(n.values))
                    and all(32 <= k < 127 and k not in (34, 92, 123, 125) for k in members)
                    and self._byte_alias(n.values[0].left) == cur):
                return 'in "' + "".join(map(chr, members)) + '"'
            if (isinstance(n, ast.Compare) and len(n.ops) == 1
                    and _lit(n.comparators[0]) and self._byte_alias(n.left) == cur):
                # Prefer a 1-token shared view (`high`) over a 2-token section (`>=53`).
                vkey = self._view_key(n)
                if vkey is not None:
                    self.normalizations.add(vkey)
                    if isinstance(n.ops[0], (ast.Lt, ast.GtE)):
                        self.polarities[vkey] = "<" if isinstance(n.ops[0], ast.Lt) else ">="
                    if vkey in self.views:
                        return ("!" if self._negated_view(n, vkey) else "") + self.views[vkey]
                    alt = (vkey[0], ">=" if vkey[1] == "<" else "<", vkey[2])
                    if alt in self.views:
                        return ("!" if self._negated_view(n, alt) else "") + self.views[alt]
                op = n.ops[0]
                val = n.comparators[0].value
                if isinstance(op, ast.GtE) and val > INT_MIN:
                    return f">{val - 1}"
                if isinstance(op, ast.LtE) and val < INT_MAX:
                    return f"<{val + 1}"
                op_s = OPS[type(op)]
                return f"{op_s}{self.operand(n.comparators[0], LEVEL[type(op)], True)}"
        return self.expr(n)

    def _join_section(self, prefix, pred_text):
        """Join a stream keyword (`exact`, `runs`, `toggle`, `when`, `skip K`) with `pred_text`."""
        if re.match(r"^(?:==|!=|<=|>=|<|>)", pred_text):
            return prefix + pred_text
        return prefix + " " + pred_text

    def _body_offsets(self, region, pos, byte_var=None):
        """Collect all integer offsets `s[pos + off]` referenced on `pos` in `region`."""
        offs = set()
        for node in _walk_nodes(ast.Module(body=region if isinstance(region, list) else [region], type_ignores=[])):
            if isinstance(node, ast.Subscript) and _reads(node.value, "s"):
                off = _neighbor_offset(node.slice, pos)
                if off is not None:
                    offs.add(off)
            elif byte_var is not None and isinstance(node, ast.Name) and node.id == byte_var:
                offs.add(0)
        return offs

    def arm(self, shared, views=None, spans=None, places=None, moduli=None, extents=None,
            levels=len(POSITIONS), digit_source=None, shift_windows=None, table_windows=None):
        if not self.nodes or not isinstance(self.nodes[-1], ast.Return):
            raise ValueError("kernel must end with return")
        self.scopes[0] = {"n" if self.numeric else "s", *shared}
        self.views = views or {}
        self.spans = spans or {}
        self.places = places or {}
        self.moduli = moduli or {}
        self.extents = extents or {}
        self.levels = levels
        self.digit_source = digit_source
        self.shift_windows = shift_windows or {}
        self.table_windows = table_windows or {}
        self.digit_uses = set()
        self.depth = 0
        self.lengths.clear()
        self.normalizations.clear()
        self.polarities.clear()
        self.subscripts.clear()
        self.ranges.clear()
        self.window.clear()
        self.shift_uses.clear()
        self.table_shift_uses.clear()
        self.used_shift_slots.clear()
        self.used_table_slots.clear()
        self.omit = set()
        self.progress = {}
        self.step_result = None
        self.search = None
        self.projected = None

        if self.stream and self.levels:
            if res := self._special_arm(shared):
                return res
        if self.stream and not self.numeric and self.levels:
            if scan := self._scan_result([n for n in self.nodes if n is not self.inline_stmt]):
                return scan
        if not self.numeric and (packed := self._pack_result()):
            return packed
        if plan := _bisection(self.nodes, shared):
            last, mid, lo, hi, test = plan
            head = "bisect last" if last else "bisect"
            if (self.stream and self.numeric and self.levels and last and _lit(lo, 0)
                    and isinstance(hi, ast.BinOp) and isinstance(hi.op, ast.Add)
                    and _reads(hi.left, "n") and _lit(hi.right, 1)):
                pos = POSITIONS[0]
                probe = ForRange(pos, lo, hi.left, True, [])
                sub_test = _subst(test, mid, ast.Name(id=pos, ctx=ast.Load()))
                self._enter(Iteration(pos, probe))
                try:
                    return f"bisect last ..= {self.expr(sub_test)}"
                finally:
                    self.implicit.pop()
            if (self.stream and not self.numeric and self.levels and not last and _lit(lo, 0)
                    and _is_len_s(hi) and isinstance(test, ast.Compare)
                    and isinstance(test.left, ast.Subscript) and test.left.value.id == "s"
                    and isinstance(test.left.slice, ast.Name) and test.left.slice.id == mid
                    and _lit(test.comparators[0])):
                pos = POSITIONS[0]
                probe = ForRange(pos, lo, hi, False, [])
                current = ast.Subscript(value=test.left.value, slice=ast.Name(id=pos, ctx=ast.Load()), ctx=ast.Load())
                self._enter(Iteration(pos, probe))
                try:
                    return f"bisect {self.expr(ast.Compare(left=current, ops=test.ops, comparators=test.comparators))}"
                finally:
                    self.implicit.pop()
            begin = "" if _lit(lo, 0) else self.expr(lo) + ".."
            end = self.operand(hi, LEVEL[ast.Add], False)
            return f"{head} {mid}={begin}{end}:{self.expr(test)}"
        self.omit = {st for st, name, init in _initial_bindings(self.nodes)
                     if shared.get(name) == init}
        self.progress = {id(st): plan for i, st in enumerate(self.nodes)
                         if id(st) not in self.digits and (plan := _progression(self.nodes, i, shared))}
        if plan := _scaled_result(self.nodes, self.progress, stream=self.stream):
            return self._scaled_text(*plan)
        self.omit.update(plan[0] for plan in self.progress.values())
        self.step_result = _step_result(self.nodes, shared)
        if self.division_result:
            self.omit.add(self.division_result[0])
        elif self.step_result:
            self.omit.add(self.step_result[0])
        self.search = _live_search(self.nodes)
        if self.search and self.nodes[-3].targets[0].id in shared and self.nodes[-3] not in self.omit:
            self.search = None
        self.projected = _projected_find(self.nodes)
        self.anchor = self._fixed_window()
        if self.anchor is not None:
            self._enter(Iteration(POSITIONS[0], None))
        try:
            rows = self._rows(self.nodes, True)
            self.scopes.pop()
            if self.anchor is not None:
                return f"at {self.anchor}:" + " ".join(rows)
        finally:
            if self.anchor is not None:
                self.implicit.pop()
                self.anchor = None
        # All the initializers may now live in the common declaration.
        return " ".join(rows) or "v"

    def _special_arm(self, shared):
        """High-level general Wave-1 / Wave-2 whole-arm matchers."""
        nodes = [n for n in self.nodes if n is not self.inline_stmt]
        # 1. Numeric arms
        if self.numeric:
            if plan := _primes_plan(nodes):
                kind, xname, pname, body_p, prefix = plan
                self.omit = {st for st, name, init in _initial_bindings(nodes)
                             if shared.get(name) == init}
                if kind == "count":
                    if (len(prefix) == 1 and prefix[0] not in self.omit
                            and _reads(prefix[0].value, "n") and xname not in shared):
                        return self._digit_text("count primes", "n")
                    pref_rows = [r for st in prefix if (r := self.stmt(st, False))]
                    return " ".join([*pref_rows, self._digit_text("count primes", xname)])
                pref_rows = [r for st in prefix if (r := self.stmt(st, False))]
                self.scopes.append({pname})
                try:
                    b_str = self.stmt(body_p, True)
                finally:
                    self.scopes.pop()
                head = self._digit_text(f"for primes {pname}", xname)
                return " ".join([*pref_rows, f"{head} {b_str}"])
            if plan := _power_plan(nodes):
                xname, base_e, mod_n, others = plan
                self.omit = {st for st, name, init in _initial_bindings(nodes)
                             if shared.get(name) == init}
                op = f"power {self.expr(base_e)}"
                if mod_n is not None:
                    op += f" mod {self._mod_str(mod_n)}"
                if (len(others) == 1 and others[0] not in self.omit
                        and _reads(others[0].value, "n") and xname not in shared):
                    return self._digit_text(op, "n")
                pref_rows = [r for st in others if (r := self.stmt(st, False))]
                return " ".join([*pref_rows, self._digit_text(op, xname)])
            if div_n := _ratio_plan(nodes):
                return self._digit_text(f"sum ratio {self.expr(div_n)}", "x" if "x" in shared else "n")
            if plan := _unbounded_find_plan(nodes):
                xname, pred = plan
                pos = POSITIONS[0]
                sub_pred = _subst(pred, xname, ast.Name(id=pos, ctx=ast.Load()))
                self._enter(Iteration(pos, ForRange(pos, ast.Constant(0), ast.Name(id="n", ctx=ast.Load()), False, [])))
                try:
                    return f"find ... {self.expr(sub_pred)}"
                finally:
                    self.implicit.pop()
            if plan := _while_sum_plan(nodes):
                iname, start_v, cond, guard, val = plan
                pos = POSITIONS[0]
                sub_cond = _subst(cond, iname, ast.Name(id=pos, ctx=ast.Load()))
                sub_guard = None if guard is None else _subst(guard, iname, ast.Name(id=pos, ctx=ast.Load()))
                sub_val = _subst(val, iname, ast.Name(id=pos, ctx=ast.Load()))
                self._enter(Iteration(pos, ForRange(pos, ast.Constant(start_v), ast.Name(id="n", ctx=ast.Load()), True, [])))
                try:
                    head = f"sum {start_v} while {self.expr(sub_cond)}"
                    if sub_guard is not None:
                        return f"{head} if {self.expr(sub_guard)} {self.expr(sub_val)}"
                    return f"{head}:{self.expr(sub_val)}"
                finally:
                    self.implicit.pop()
            if plan := _memo_plan(nodes, True):
                return self._render_memo(plan)
            if plan := _fold_plan(nodes, True):
                return self._render_fold(plan)
            return None

        # 2. Text arms
        if plan := _memo_plan(nodes, False):
            return self._render_memo(plan)
        if split_e := _grid_plan(nodes):
            sp = self.expr(split_e)
            if sp.isidentifier() or sp.isdigit():
                return f"grid ..{sp},{sp}.. edge i:min(diag+flag a!=b,up+1,left+1)"
        if plan := _fold_plan(nodes, False):
            return self._render_fold(plan)
        if plan := _double_sum_mod_plan(nodes):
            k_val, mod_n, seed, aname, clause = plan
            each = self._each(clause, [])
            if each is not None and not each[0]:
                self._enter(each[1])
                try:
                    s_part = f"sums {seed}" if seed else "sums"
                    return f"{k_val}*sum mod {self._mod_str(mod_n)} {s_part} into {aname}+{aname}"
                finally:
                    self.implicit.pop()
        if plan := _diff_pack_plan(nodes):
            base, mod_n, clause, term = plan
            each = self._each(clause, [term])
            if each is not None and not each[0]:
                self._enter(each[1])
                try:
                    return f"pack.zigzag {base} mod {self._mod_str(mod_n)} diff {self.expr(term)}"
                finally:
                    self.implicit.pop()
        if plan := _split_plan(nodes):
            count_n, delim, v_n, base, term, hi_lim, clause = plan
            each = self._each(clause, [term])
            if each is not None and not each[0]:
                self._enter(each[1])
                try:
                    # Record `first` view reuse for `split` segment start (`i == 0`).
                    f_cmp = ast.Compare(left=ast.Name(id=each[1].pos, ctx=ast.Load()),
                                        ops=[ast.Eq()], comparators=[ast.Constant(0)])
                    f_key = (each[1].pos, "==", 0)
                    self.normalizations.add(f_key)
                    f_str = self.views.get(f_key, f"{each[1].pos}==0")
                    t_str = self.expr(term)
                    cmp_hi = f"<{hi_lim + 1}" if hi_lim < INT_MAX else f"<={hi_lim}"
                    return f"flag all split({count_n}) {delim}:{v_n}=0 every ({f_str}||{v_n}!=0)&&({v_n}*={base} +={t_str}){cmp_hi}"
                finally:
                    self.implicit.pop()
        if plan := _argmin_lex_plan(nodes):
            ivar, jvar, key_i = plan
            pos_i, pos_j = POSITIONS[0], POSITIONS[1]
            k_sub = _subst(_subst(key_i, ivar, ast.Name(id=pos_i, ctx=ast.Load())),
                           jvar, ast.Name(id=pos_j, ctx=ast.Load()))
            self._enter(Iteration(pos_i, ForRange(pos_i, ast.Constant(0), ast.Call(func=ast.Name(id="len", ctx=ast.Load()), args=[ast.Name(id="s", ctx=ast.Load())], keywords=[]), False, [])))
            try:
                return f"argmin lex {self.expr(k_sub)}"
            finally:
                self.implicit.pop()
        if plan := _ends_plan(nodes):
            prefix, br, ret = plan
            self.omit = {st for st, name, init in _initial_bindings(nodes)
                         if shared.get(name) == init}
            pref_rows = []
            for st in prefix:
                row = self.stmt(st, False)
                if row is None:
                    continue
                single_var = _SINGLE_VAR_ROW.match(row)
                if single_var and pref_rows and _VAR_LIST_ROW.match(pref_rows[-1]):
                    pref_rows[-1] += "," + single_var.group(1)
                else:
                    pref_rows.append(row)
            self.scopes.append({"x", "y", "left", "right"})
            try:
                body_str = self.stmt(br, True)
            finally:
                self.scopes.pop()
            pref = (" ".join(pref_rows) + " ") if pref_rows else ""
            return f"{pref}for ends:{body_str}"
        if plan := _components_plan(nodes):
            cnt, clause, old_e, new_e = plan
            each = self._each(clause, [old_e, new_e])
            if each is not None:
                self._enter(each[1])
                try:
                    return f"fill {cnt} {cnt}-count{each[0]} replace {cnt} {self.expr(old_e)},{self.expr(new_e)}"
                finally:
                    self.implicit.pop()
        if plan := _equilibrium_plan(nodes):
            rn, sum_c, sum_e, scan_c, scan_e = plan
            each1 = self._each(sum_c, [sum_e])
            each2 = self._each(scan_c, [scan_e])
            if each1 is not None and not each1[0] and each2 is not None and not each2[0]:
                self._enter(each1[1])
                try:
                    s_str = self.expr(sum_e)
                finally:
                    self.implicit.pop()
                self._enter(each2[1])
                try:
                    e_str = self.expr(scan_e)
                finally:
                    self.implicit.pop()
                return f"{rn}:=sum {s_str} find exclusive sum {e_str}==({rn}-={e_str})"
        if plan := _jumps_plan(nodes):
            en, clause, peak_e, miss_e = plan
            each = self._each(clause, [peak_e])
            if each is not None:
                self._enter(each[1])
                try:
                    pos = each[1].pos
                    return f"var {en} for{each[0]} peaks {self.expr(peak_e)}:if {pos}=={en}:if ({en}=it)=={pos} return {self.expr(miss_e)} v++"
                finally:
                    self.implicit.pop()
        if plan := _skip_plan(nodes):
            kind, k_skip, iname, pred = plan
            pos = POSITIONS[0]
            sub_p = _subst(pred, iname, ast.Name(id=pos, ctx=ast.Load()))
            self._enter(Iteration(pos, ForRange(pos, ast.Constant(0), ast.Call(func=ast.Name(id="len", ctx=ast.Load()), args=[ast.Name(id="s", ctx=ast.Load())], keywords=[]), False, [])))
            try:
                p_str = self._section_expr(sub_p)
                return self._join_section(f"{kind} skip {k_skip}", p_str)
            finally:
                self.implicit.pop()
        if plan := _toggle_plan(nodes):
            seed, clause, tog_p, neg, main_p = plan
            each = self._each(clause, [tog_p, main_p])
            if each is not None and not each[0]:
                self._enter(each[1])
                try:
                    hd = f"count({seed})" if seed else "count"
                    tp = self._section_expr(tog_p)
                    mp = self._section_expr(main_p)
                    bang = "!" if neg else ""
                    return f"{hd} {bang}{self._join_section('toggle', tp)}&&{mp}"
                finally:
                    self.implicit.pop()
        if plan := _balance_exact_plan(nodes):
            miss_e, clause, pred = plan
            each = self._each(clause, [pred])
            if each is not None and not each[0]:
                self._enter(each[1])
                try:
                    return self._join_section(f"max({self.expr(miss_e)}) balance exact", self._section_expr(pred))
                finally:
                    self.implicit.pop()
        if plan := _select_k_plan(nodes):
            hist_loop, iname, slot_e, bound_e = plan
            each1 = self._each(hist_loop, hist_loop.body)
            if each1 is not None and not each1[0]:
                self._enter(each1[1])
                try:
                    hist_s = self.expr(hist_loop.body[0].target) + "++"
                finally:
                    self.implicit.pop()
                pos = POSITIONS[0]
                sub_slot = _subst(slot_e, iname, ast.Name(id=pos, ctx=ast.Load()))
                self._enter(Iteration(pos, ForRange(pos, ast.Constant(0), ast.Call(func=ast.Name(id="len", ctx=ast.Load()), args=[ast.Name(id="s", ctx=ast.Load())], keywords=[]), False, [])))
                try:
                    return f"for {hist_s} find ... sums {self.expr(sub_slot)}>{self.expr(bound_e)}"
                finally:
                    self.implicit.pop()
        # `binary`: `v = 0; for x in s { v = (v * B + term) % M }; return v == 0 ? 1 : 0`
        if (len(nodes) == 3 and isinstance(nodes[0], ast.Assign) and len(nodes[0].targets) == 1
                and isinstance(nodes[0].targets[0], ast.Name) and _lit(nodes[0].value, 0)
                and isinstance(nodes[1], (ByteFor, IndexedFor)) and len(nodes[1].body) == 1
                and isinstance(nodes[2], ast.Return) and isinstance(nodes[2].value, Tern)
                and _lit(nodes[2].value.then, 1) and _lit(nodes[2].value.els, 0)
                and isinstance(nodes[2].value.test, ast.Compare) and len(nodes[2].value.test.ops) == 1
                and _reads(nodes[2].value.test.left, nodes[0].targets[0].id)):
            pack_s = self._pack_result(nodes=[nodes[0], nodes[1], ast.Return(nodes[2].value.test.left)])
            if pack_s is not None:
                op_s = OPS[type(nodes[2].value.test.ops[0])]
                rhs_s = self.expr(nodes[2].value.test.comparators[0])
                return f"flag {pack_s}{op_s}{rhs_s}"
        return None

    def _render_memo(self, plan):
        kind = plan[0]
        if kind == "suffix_add":
            _, seed, outer, mod_n, lag_v = plan
            each = self._each(outer, [])
            if each is None:
                return None
            self._enter(each[1])
            try:
                head = "memo" + (f" {seed}" if seed is not None else "") + each[0] + " suffix +="
                if mod_n is not None:
                    head += f" mod {self._mod_str(mod_n)}"
                return f"{head} lag {lag_v}"
            finally:
                self.implicit.pop()
        if kind == "min_lags":
            _, seed, outer, ds = plan
            each = self._each(outer, [])
            if each is None:
                return None
            self._enter(each[1])
            try:
                head = "memo" + (f" {seed}" if seed is not None else "") + each[0]
                dlist = ",".join(map(str, ds))
                return f"{head} 1+min d=[{dlist}] if {each[1].pos}>=d lag d"
            finally:
                self.implicit.pop()
        if kind == "repeat_for":
            _, seed, count_n, inner = plan
            each = self._each(inner, inner.body)
            if each is None:
                return None
            self._enter(each[1])
            try:
                head = "memo" + (f" {seed}" if seed is not None else "") + f" {count_n} for{each[0]}"
                body = self.block(inner.body, loop=True, tail=True)
                return head + body
            finally:
                self.implicit.pop()
        return None

    def _render_fold(self, plan):
        states, seeds, mod_n, clause, next_e = plan
        each = self._each(clause, [next_e])
        if each is None or each[0]:
            return None
        self._enter(each[1])
        try:
            head = "fold"
            if states == 1:
                if seeds != (0,):
                    head += f" {seeds[0]}"
            else:
                if seeds == (0, 0):
                    pass
                elif seeds[0] == 0:
                    head += f" {seeds[1]}"
                else:
                    head += f" {seeds[0]},{seeds[1]}"
            if mod_n is not None:
                head += f" mod {self._mod_str(mod_n)}"
            body_s = self.expr(next_e)
            sep = " " if self._bare_term(body_s) else ":"
            return head + sep + body_s
        finally:
            self.implicit.pop()

    def _scan_result(self, nodes):
        """An entire private scan. No later use may observe the hidden state."""
        if len(nodes) not in (2, 3):
            return None
        # Allow non-zero literal seed for `mins` (`low = 58` -> `max x-mins 58`).
        if not (isinstance(nodes[0], ast.Assign) and len(nodes[0].targets) == 1
                and isinstance(nodes[0].targets[0], ast.Name) and _lit(nodes[0].value)
                and nodes[0].targets[0].id not in {"n", "s", "table"}):
            return None
        name, seed_val = nodes[0].targets[0].id, nodes[0].value.value
        ret = nodes[-1].value
        projection = None
        if len(nodes) == 2 and isinstance(ret, Reduction):
            red = ret
        elif len(nodes) == 3 and isinstance(nodes[1], LOOPS) and _reads(ret, name):
            if seed_val != 0:
                return None
            loop = nodes[1]
            if (isinstance(loop, ForRange) and len(loop.body) == 2
                    and isinstance(loop.body[1], ForRange)):
                return self._nested_scan(name, loop)
            red = Reduction("last", [loop], None, loop.body, ret, None)
        elif len(nodes) == 3 and (plan := _projected_find(nodes)):
            if seed_val != 0:
                return None
            red, projection = plan
            if isinstance(red.clauses[0], ByteFor) or name in _names(projection):
                return None
        else:
            return None
        if (red.kind not in ("max", "min", "sum", "product", "count", "last", "find")
                or red.guard is not None or len(red.clauses) != 1 or not red.pre
                or name in _names(red.seed) or name in _clause_vars(red.clauses[0])):
            return None
        c = red.clauses[0]
        if name in _names(c._replace(body=[])):
            return None
        each = self._each(c, [*red.pre, red.tail, projection])
        if each is None or each[0]:
            return None
        self._enter(each[1])
        try:
            head = self._reduction_head(red)
            # Prefix-extremum scans `peaks` (`maxs`) and `mins [seed]` (`drawdown`, `rise`)
            if (len(red.pre) == 1 and isinstance(red.pre[0], MinMaxAssign)
                    and _reads(red.pre[0].target, name) and projection is None):
                mm = red.pre[0]
                if self._byte_alias(mm.value) == WINDOWS[each[1].pos][0]:
                    if not mm.is_min and seed_val == 0:
                        sub_tail = _subst(red.tail, name, RawExpr("peaks", ATOM))
                        return f"{head} {self.expr(sub_tail)}"
                    if mm.is_min:
                        tok = f"mins {seed_val}" if seed_val else "mins"
                        sub_tail = _subst(red.tail, name, RawExpr(tok, LEVEL[ast.Mult]))
                        return f"{head} {self.expr(sub_tail)}"
            if seed_val != 0:
                return None
            if plan := _rolling_plan(red, name):
                width, term = plan
                item = self.expr(term)
                if item.isidentifier():
                    return f"{head} rolling {width} {item}"
                return None
            tail = red.tail
            suffix = ""
            if (isinstance(tail, ast.Compare) and len(tail.ops) == 1
                    and _lit(tail.comparators[0]) and red.kind in ("count", "find")):
                suffix = OPS[type(tail.ops[0])] + self.expr(tail.comparators[0])
                tail = tail.left
            if not _reads(tail, name) or bool(suffix) != (red.kind in ("count", "find")):
                return None
            if projection is not None:
                suffix += " -> " + self.expr(projection)
            change = red.pre[0]
            if len(red.pre) == 1 and (plan := _balance_plan(change, name)):
                bounds, test = plan
                term = self.operand(test, UNARY, False)
                if not bounds and term.startswith("("):
                    return None
                return f"{head} balance{bounds} {term}{suffix}"
            if (not _changes(change, name, ast.Add) or name in _names(change.value)
                    or any(isinstance(n, Reduction) for n in _walk_nodes(change.value))):
                return None
            limit = ""
            if len(red.pre) == 2:
                clamp = red.pre[1]
                if not (isinstance(clamp, MinMaxAssign) and _reads(clamp.target, name)
                        and _lit(clamp.value) and clamp.value.value >= 0):
                    return None
                bound = "ceiling" if clamp.is_min else "floor"
                limit = f" {bound} {clamp.value.value}"
            elif len(red.pre) != 1:
                return None
            term = self.operand(change.value, LEVEL[ast.Add], False)
            if not limit and not self._bare_term(term):
                return None
            return f"{head} sums{limit} {term}{suffix}"
        finally:
            self.implicit.pop()

    def _nested_scan(self, name, outer):
        """The running total is fresh for each starting position."""
        init, inner = outer.body
        state = _starts(init)
        if (self.levels < 2 or not state or len({state, name, outer.var, inner.var}) != 4
                or len(inner.body) != 2 or not _reads(inner.init, outer.var)
                or outer.step != inner.step or outer.inclusive != inner.inclusive
                or not _same_ast(outer.bound, inner.bound)
                or _names(outer._replace(body=[])) & {state, name, outer.var, inner.var}):
            return None
        add, hit = inner.body
        if (not _changes(add, state, ast.Add) or _names(add.value) & {name, state}
                or any(isinstance(n, Reduction) for n in _walk_nodes(add.value))
                or not _one_test(hit) or not _reads(hit.test.left, state)
                or not _changes(hit.body[0], name, ast.Add, 1)):
            return None
        first = self._each(outer, outer.body)
        if not first or first[0]:
            return None
        self._enter(first[1])
        try:
            second = self._each(inner, inner.body)
            if not second:
                return None
            self._enter(second[1])
            term = self.operand(add.value, LEVEL[ast.Add], False)
            if not self._bare_term(term):
                return None
            cmp = OPS[type(hit.test.ops[0])]
            return f"count suffix sums {term}{cmp}{self.expr(hit.test.comparators[0])}"
        finally:
            self.implicit.clear()

    def _pack_result(self, nodes=None):
        """Match the exact expression tree; never reassociate a checked sum."""
        nodes = self.nodes if nodes is None else nodes
        if len(nodes) != 3:
            return None
        init, loop, ret = nodes
        if not (isinstance(ret.value, ast.Name) and isinstance(loop, (ByteFor, IndexedFor))
                and len(loop.body) == 1 and _lit(getattr(init, "value", None), 0)):
            return None
        name = ret.value.id
        if name in _clause_vars(loop):
            return None
        for st in (init, loop.body[0]):
            if not (isinstance(st, ast.Assign) and len(st.targets) == 1
                    and isinstance(st.targets[0], ast.Name) and st.targets[0].id == name):
                return None
        value = loop.body[0].value
        suffix = ""
        if isinstance(value, ast.BinOp) and isinstance(value.op, ast.Mod):
            if not _lit(value.right) or value.right.value <= 0:
                return None
            suffix = " mod " + self.moduli.get(value.right.value, self.expr(value.right))
            value = value.left
        if not (isinstance(value, ast.BinOp) and isinstance(value.op, ast.Add)
                and isinstance(value.left, ast.BinOp) and isinstance(value.left.op, ast.Mult)
                and isinstance(value.left.left, ast.Name) and value.left.left.id == name
                and _lit(value.left.right) and value.left.right.value >= 2
                and name not in _names(value.right)):
            return None
        each = self._each(loop, loop.body)
        if each is None:
            return None
        header, binding = each
        self._enter(binding)
        try:
            head = f"pack {value.left.right.value}{header}{suffix}"
            if self.stream and self._byte_alias(value.right) == WINDOWS[binding.pos][0]:
                return head
            term = self.expr(value.right)
            return head + (" " if self.stream and (self._bare_term(term) or term.startswith("(")) else ":") + term
        finally:
            self.implicit.pop()

    def _fixed_window(self):
        """One constant position for a cluster of fixed, guarded reads."""
        if self.numeric or not self.levels:
            return None
        pos = POSITIONS[0]
        tree = ast.Module(body=self.nodes, type_ignores=[])
        if _names(tree) & {pos, *WINDOWS[pos].values()}:
            return None
        offsets = set()
        for n in _walk_nodes(tree):
            if isinstance(n, (*LOOPS, ast.While, Reduction)):
                return None
            if isinstance(n, ast.Subscript) and n.value.id == "s":
                if not (_lit(n.slice) and 0 <= n.slice.value <= INT_MAX):
                    return None
                offsets.add(n.slice.value)
        if len(offsets) < 3:
            return None
        center = (min(offsets) + max(offsets)) // 2
        if all(i - center in WINDOWS[pos] for i in offsets):
            return center
        return None

    def _bound_window(self, decl, body):
        """Promote only a new local with repeated accesses at this level."""
        level = len(self.implicit)
        if self.numeric or level >= self.levels or not isinstance(decl, ast.Assign):
            return None
        pos = POSITIONS[level]
        if (not isinstance(decl.targets[0], ast.Name) or decl.targets[0].id != pos
                or self.declared(pos) or pos in _names(decl.value)
                or isinstance(decl.value, Reduction)):
            return None
        # A position is mutable just like a live loop counter. Retain
        # writes when proving comparison and nonnegative-index views.
        clause = ForRange(pos, decl.value, None, False, body)
        each = self._each(clause, body, live=True)
        if not each:
            return None
        uses = 0
        for node in _walk_nodes(ast.Module(body=body, type_ignores=[])):
            if isinstance(node, (*LOOPS, Reduction)):
                return None
            if not isinstance(node, ast.Subscript):
                continue
            if node.value.id == "s" and _neighbor(node.slice, pos):
                uses += 1
            elif (node.value.id == "table" and isinstance(node.slice, ast.Name)
                  and node.slice.id == pos and (pos, "", 0) in self.places):
                uses += 1
        if uses >= 2:
            return f"at {pos}={self.expr(decl.value)}:", each[1]
        return None

    def _loop_head(self, n):
        # A literal successor is exact even when the range is empty.
        if (isinstance(n, ForRange) and n.inclusive and n.step == 1
                and _lit(n.bound) and 0 <= n.bound.value < INT_MAX):
            n = n._replace(bound=ast.Constant(n.bound.value + 1), inclusive=False)
        return super()._loop_head(n)

    def _rows(self, ss, top, tail=False):
        if not top and (rot := _rotation(ss, self.nodes)) is not None:
            if self.declared(rot.left) and self.declared(rot.right):
                ss = [*ss[:-3], rot]
        return super()._rows(ss, top, tail)

    def _position(self, expr):
        if not isinstance(expr, ast.Name):
            return None
        for pos, clause in self.implicit:
            if not isinstance(clause, ByteFor) and expr.id == pos:
                return pos
        return None

    def _byte_pos_offset(self, expr):
        """Return `(pos, offset)` if `expr` reads the byte at `pos + offset`."""
        if self.numeric:
            return None
        for pos, clause in reversed(self.implicit):
            if isinstance(clause, ByteFor):
                if isinstance(expr, ast.Name) and expr.id == clause.var:
                    return pos, 0
                continue
            if (isinstance(clause, IndexedFor) and isinstance(expr, ast.Name)
                    and expr.id == clause.elem):
                return pos, 0
            if (isinstance(expr, ast.Subscript) and isinstance(expr.value, ast.Name)
                    and expr.value.id == "s"):
                if self.anchor is not None and _lit(expr.slice):
                    off = expr.slice.value - self.anchor
                    if off in WINDOWS[pos]:
                        return pos, off
                off = _neighbor_offset(expr.slice, pos)
                if off is not None:
                    return pos, off
        return None

    def _byte_alias(self, expr):
        po = self._byte_pos_offset(expr)
        return None if po is None else WINDOWS[po[0]].get(po[1])

    def _shift_match(self, expr):
        """Match `s[pos + off] - C` (`0 < C <= 255`) -> `(pos, off, C)`."""
        if (not self.numeric and self.implicit and isinstance(expr, ast.BinOp)
                and isinstance(expr.op, ast.Sub) and _lit(expr.right)
                and 0 < expr.right.value <= 255):
            po = self._byte_pos_offset(expr.left)
            if po is not None:
                return po[0], po[1], expr.right.value
        return None

    def _nonnegative_index(self, pos):
        clause = next(c for p, c in self.implicit if p == pos)
        # A live counter can be changed anywhere in its body, including
        # before this use. Counted clauses have no such writes.
        return (isinstance(clause, IndexedFor) or
                isinstance(clause, ForRange) and _lit(clause.init) and clause.init.value >= 0
                and not _name_uses(clause.body, pos)[0])

    def _view_key(self, n):
        if not self.implicit:
            return None
        if self.numeric:
            pos = self.implicit[-1].pos
            if (isinstance(n, ast.BinOp) and isinstance(n.op, ast.Mult)
                    and _reads(n.left, pos) and _reads(n.right, pos)):
                return (pos, "*", pos)
            if (isinstance(n, ast.Compare) and len(n.ops) == 1
                    and isinstance(n.ops[0], ast.LtE) and _reads(n.comparators[0], "n")
                    and isinstance(n.left, ast.BinOp) and isinstance(n.left.op, ast.Mult)
                    and _reads(n.left.left, pos) and _reads(n.left.right, pos)):
                return ("sq", "<=", "n")
            return None
        if isinstance(n, ast.Compare) and len(n.ops) == 1:
            op, rhs = n.ops[0], n.comparators[0]
            if ((pos := self._position(n.left)) and _lit(rhs, 0)
                    and isinstance(op, (ast.Eq, ast.Gt, ast.NotEq))):
                positive = isinstance(op, ast.Gt) and not self._nonnegative_index(pos)
                return (pos, ">" if positive else "==", 0)
            left = self._byte_alias(n.left)
            if left and isinstance(op, (ast.Lt, ast.GtE)) and _lit(rhs) and 0 < rhs.value <= 255:
                return (left, "<", rhs.value)
            right = self._byte_alias(rhs)
            if left and right:
                for pos, c in self.implicit:
                    prev, cur = WINDOWS[pos][-1], WINDOWS[pos][0]
                    if isinstance(op, ast.Gt) and (left, right) == (cur, prev):
                        return (cur, ">", prev)
                    # Moving the current read before the preceding read is
                    # safe only when it cannot trap. The previous byte is
                    # still checked exactly where the test is reached.
                    if (isinstance(op, ast.Lt) and (left, right) == (prev, cur)
                            and isinstance(c, ForRange) and not c.inclusive
                            and self._nonnegative_index(pos)
                            and (_is_len_s(c.bound) or isinstance(c.bound, ast.Name)
                                 and c.bound.id == self.inline_len)):
                        return (cur, ">", prev)
        if not (isinstance(n, ast.BinOp) and isinstance(n.op, ast.Sub)
                and _lit(n.right) and 0 < n.right.value <= 255):
            return None
        alias = self._byte_alias(n.left)
        return (alias, "-", n.right.value) if alias else None

    def _extent_key(self, n):
        if self.numeric:
            return None
        divisor = 1
        if (isinstance(n, ast.BinOp) and isinstance(n.op, ast.FloorDiv)
                and _lit(n.right) and n.right.value > 1):
            divisor, n = n.right.value, n.left
        if _is_len_s(n) or (isinstance(n, ast.Name) and n.id == self.inline_len):
            return divisor
        return None

    def level(self, n):
        if isinstance(n, Reduction) and self.stream:
            # Bare default-element `sum` / `sum.square` (`variance`) and `count runs` (`run_bytes`)
            # and bare `max before if G E` (`lis`) need no parens on the RHS of `*` / `+`.
            if self._match_runs_reduction(n) == "count runs":
                return ATOM
            if (n.kind == "sum" and not n.pre and n.guard is None and len(n.clauses) == 1
                    and isinstance(n.clauses[0], ByteFor)
                    and (_reads(n.tail, n.clauses[0].var)
                         or (isinstance(n.tail, Square) and _reads(n.tail.value, n.clauses[0].var)))):
                return ATOM
            if n.kind in ("max", "min") and not n.pre and n.guard is not None:
                return LEVEL[ast.Mult]
        if isinstance(n, RawExpr):
            return n.prec
        if isinstance(n, (SqE, Walrus, PostfixExpr, MinMaxCall, MemoExpr)):
            return ATOM
        if isinstance(n, (PrefixAbsE, FlagE)):
            return UNARY
        if isinstance(n, EucMod):
            return LEVEL[ast.Mod]
        if isinstance(n, WhenE):
            return 0
        if isinstance(n, (ChainCmp, InSlice, CharClass, SliceEq)):
            return LEVEL[ast.Eq]
        if isinstance(n, ast.BinOp) and n in self.digit_reads:
            return ATOM
        if self._extent_key(n) in self.extents:
            return ATOM
        if (sm := self._shift_match(n)) and (sm[0], sm[2]) in self.shift_windows and sm[1] in self.shift_windows[sm[0], sm[2]]:
            return ATOM
        key = self._view_key(n)
        if key is not None:
            if key in self.views:
                return UNARY if self._negated_view(n, key) else ATOM
            alt = (key[0], ">=" if key[1] == "<" else "<", key[2])
            if alt in self.views:
                return UNARY if self._negated_view(n, alt) else ATOM
        return super().level(n)

    @staticmethod
    def _negated_view(n, key):
        if not isinstance(n, ast.Compare):
            return False
        op = n.ops[0]
        if key[1] == ">=":
            return isinstance(op, ast.Lt)
        return (isinstance(op, (ast.NotEq, ast.GtE)) or
                isinstance(op, ast.Gt) and key[1] == "==")

    def _index_key(self, index):
        """Keep each position distinct from the byte at that position."""
        alias = self._position(index) or self._byte_alias(index)
        if alias:
            return (alias, "", 0)
        key = self._view_key(index)
        return key if key and key[1] == "-" else None

    def _slice_range_str(self, r):
        s = "" if r.start is None else self.expr(r.start)
        e = "" if r.end is None else self.expr(r.end)
        dots = "..=" if r.inclusive else ".."
        return ("rev " if r.rev else "") + s + dots + e

    def expr(self, n, signed_head=False):
        if isinstance(n, RawExpr):
            return n.text
        if isinstance(n, SqE):
            return f"sq({self.expr(n.value)})"
        if isinstance(n, PrefixAbsE):
            return f"abs {self.expr(n.value)}"
        if isinstance(n, FlagE):
            return f"flag {self.expr(n.cond)}"
        if isinstance(n, MemoExpr):
            return f"memo {self.expr(n.value)}"
        if isinstance(n, WhenE):
            val_s = self.operand(n.value, 1, False)
            cond_s = self._section_expr(n.cond)
            return self._join_section(f"{val_s} when", cond_s)
        if isinstance(n, EucMod):
            if (isinstance(n.left, ast.UnaryOp) and isinstance(n.left.op, ast.USub)
                    and isinstance(n.left.operand, Reduction)):
                return f"-{self.expr(n.left.operand)}%%{self.operand(n.right, LEVEL[ast.Mod], True)}"
            return f"{self.operand(n.left, LEVEL[ast.Mod], False)}%%{self.operand(n.right, LEVEL[ast.Mod], True)}"
        if isinstance(n, Walrus):
            if n.op is None:
                return f"({n.name}:={self.expr(n.value)})"
            if n.op in ("min", "max"):
                return f"({n.name} {n.op}={self.expr(n.value)})"
            return f"({n.name}{n.op}={self.expr(n.value)})"
        if isinstance(n, PostfixExpr):
            t_s = self.expr(n.target)
            return f"{n.op * 2}{t_s}" if n.pre else f"{t_s}{n.op * 2}"
        if isinstance(n, MinMaxCall):
            return f"{n.kind}(" + ",".join(self.expr(a) for a in n.args) + ")"
        if isinstance(n, ChainCmp):
            out = [self.operand(n.operands[0], LEVEL[ast.Eq], True)]
            for op, rhs in zip(n.ops, n.operands[1:]):
                out.append(OPS[type(op)] + self.operand(rhs, LEVEL[ast.Eq], True))
            return "".join(out)
        if isinstance(n, SliceEq):
            body = f"{self._slice_range_str(n.left)}=={self._slice_range_str(n.right)}"
            return f"steps {body}" if n.steps else body
        if isinstance(n, InSlice):
            if self.stream and self.implicit and self._position(n.elem) == self.implicit[-1].pos:
                return f"in {n.target}"
            return f"{self.expr(n.elem)} in {n.target}"
        if isinstance(n, CharClass):
            if self.stream and not self.numeric and self.implicit and self._byte_alias(n.elem) == WINDOWS[self.implicit[-1].pos][0]:
                return f'in "{n.spec}"'
            return f'{self.expr(n.elem)} in "{n.spec}"'
        if isinstance(n, AbsE) and self.stream and isinstance(n.inner, Reduction):
            return f"abs {self.expr(n.inner)}"
        if isinstance(n, ast.BinOp) and n in self.digit_reads:
            return self.digit_reads[n]
        if (pair := _divisibility(n, allow_expr=self.stream)) and n.left not in self.digit_reads:
            value, divisor = pair
            return f"{self.expr(divisor)} divides {self.expr(value)}"
        divisor = self._extent_key(n)
        if divisor is not None:
            self.lengths[divisor] += 1
            if divisor in self.extents:
                return self.extents[divisor]
        if isinstance(n, Square):
            return self.operand(n.value, ATOM, False) + ".square()"
        if (isinstance(n, ast.BinOp) and isinstance(n.op, ast.Mod)
                and _lit(n.right) and n.right.value in self.moduli):
            return self.operand(n.left, self.level(n), False, signed_head) + "%" + self.moduli[n.right.value]
        if (self.implicit and isinstance(n, ast.Subscript)
                and isinstance(n.value, ast.Name) and n.value.id == "table"):
            if (sm := self._shift_match(n.slice)) is not None:
                pos, off, bias = sm
                self.table_shift_uses[pos, bias].add(off)
                if (pos, bias) in self.table_windows and off in self.table_windows[pos, bias]:
                    self.used_table_slots[pos, bias].add(off)
                    return self.table_windows[pos, bias][off]
            access = self._index_key(n.slice)
            if access:
                self.subscripts.add(access)
                if access in self.places:
                    return self.places[access]
        if (sm := self._shift_match(n)) is not None:
            pos, off, bias = sm
            self.shift_uses[pos, bias].add(off)
            if (pos, bias) in self.shift_windows and off in self.shift_windows[pos, bias]:
                self.used_shift_slots[pos, bias].add(off)
                return self.shift_windows[pos, bias][off]
        key = self._view_key(n)
        if key is not None:
            self.normalizations.add(key)
            if key == ("sq", "<=", "n"):
                self.normalizations.add((self.implicit[-1].pos, "*", self.implicit[-1].pos))
            if (not self.numeric and isinstance(n, ast.Compare)
                    and isinstance(n.ops[0], (ast.Lt, ast.GtE))):
                self.polarities[key] = "<" if isinstance(n.ops[0], ast.Lt) else ">="
            if key in self.views:
                if self._negated_view(n, key):
                    return "!" + self.views[key]
                return self.views[key]
            alt = (key[0], ">=" if key[1] == "<" else "<", key[2])
            if alt in self.views:
                if self._negated_view(n, alt):
                    return "!" + self.views[alt]
                return self.views[alt]
        alias = self._byte_alias(n)
        if alias:
            self.window.add(alias)
            return alias
        if isinstance(n, ast.BoolOp) and isinstance(n.op, ast.Or):
            members = _membership_pattern(n.values)
            if members and all(32 <= k < 127 and k not in (34, 92, 123, 125) for k in members):
                spec = "".join(map(chr, members))
                if (self.stream and not self.numeric and self.implicit
                        and self._byte_alias(n.values[0].left) == WINDOWS[self.implicit[-1].pos][0]):
                    return f'in "{spec}"'
                return self.expr(n.values[0].left) + f' in "{spec}"'
        if isinstance(n, ast.BoolOp) and isinstance(n.op, ast.And):
            # Inside stream expressions, emit operator sections on RHS literal comparisons
            # (`prev>=97&&<=90`, `one==2&&<=54`, `len==5&&==58`).
            if self.stream and not self.numeric and self.implicit:
                parts = []
                for idx, v in enumerate(n.values):
                    if idx > 0 and isinstance(v, ast.Compare) and len(v.ops) == 1 and _lit(v.comparators[0]):
                        parts.append(self._section_expr(v))
                    else:
                        parts.append(self.operand(v, LEVEL[ast.And], True))
                return "&&".join(parts)
            if len(n.values) > 2:
                # Keep the left-to-right prefix, including its short circuit.
                pair = n.values[-2:]
                span = _contains_pattern(pair)
                if span and isinstance(span[0], ast.Name):
                    joined = ast.BoolOp(op=ast.And(), values=pair)
                    return "&&".join([*(self.operand(v, LEVEL[ast.And], True) for v in n.values[:-2]),
                                      self.expr(joined)])
        if isinstance(n, Tern) and self.stream and not self.numeric and self.implicit:
            if isinstance(n.test, ast.Compare) and len(n.test.ops) == 1 and _lit(n.test.comparators[0]):
                cond = self._section_expr(n.test)
                then = self.expr(n.then)
                els = self.expr(n.els)
                if isinstance(n.then, Reduction):
                    then = "(" + then + ")"
                if isinstance(n.els, Reduction):
                    els = "(" + els + ")"
                return f"{cond}?{then}:{els}"
        if (self.stream and isinstance(n, ast.Compare) and len(n.ops) == 1
                and _lit(n.comparators[0])):
            op = n.ops[0]
            val = n.comparators[0].value
            if isinstance(op, ast.GtE) and val > INT_MIN:
                return f"{self.operand(n.left, LEVEL[ast.Gt], True, signed_head)}>{val - 1}"
            if isinstance(op, ast.LtE) and val < INT_MAX:
                return f"{self.operand(n.left, LEVEL[ast.Lt], True, signed_head)}<{val + 1}"
        return super().expr(n, signed_head)

    def _range_suffix(self, c, live, region=None):
        """Spell only bounds admitted by the implicit range grammar."""
        bound, trim = c.bound, -1
        if (isinstance(bound, ast.BinOp) and isinstance(bound.op, ast.Sub)
                and _lit(bound.right) and bound.right.value >= 0):
            trim = bound.right.value
            bound = bound.left
        default = ((isinstance(bound, ast.Name) and bound.id == "n") if self.numeric
                   else _is_len_s(bound) or isinstance(bound, ast.Name) and bound.id == self.inline_len)
        literal = _lit(c.init) and c.init.value >= 0
        if default and literal:
            # Distinguish an absent trim from subtracting a literal zero.
            shape = Span(c.init.value, c.inclusive, trim, c.step)
            text = _span_text(shape)
            if not text:
                return ""
            if live:  # `while by` tests a variable named by.
                return " " + ("0.. " if text.startswith("by ") else "") + text
            # `fit` window-bounds clause: matches `max(0, -min_off)..#s - max(0, max_off)`
            # when non-trivial (preferring `tail` for `1..#s` so `tail` stays >= 3 arms).
            if (self.stream and not self.numeric and region is not None
                    and not c.inclusive and c.step == 1
                    and shape != Span(1, False, -1, 1)):
                offs = self._body_offsets(region, c.var)
                if offs:
                    need_lo = max(0, -min(offs))
                    need_hi = max(0, max(offs))
                    eff_trim = max(0, trim)
                    if (need_lo > 0 or need_hi > 0) and c.init.value == need_lo and eff_trim == need_hi:
                        return " fit"
            self.ranges.add((c.var, shape))
            return " " + self.spans.get((c.var, shape), text)
        # An explicit upper endpoint replaces the extent. A minus after
        # the dots always subtracts from that extent, never another name.
        if not default and (trim >= 0 or not (isinstance(bound, ast.Name)
                                              or _lit(bound) and bound.value >= 0)):
            if not (self._extent_key(bound) in self.extents and trim < 0):
                return None
        start = c.init
        if not (literal or isinstance(start, ast.Name)
                or self._extent_key(start) in self.extents
                or isinstance(start, ast.BinOp) and isinstance(start.left, ast.Name)
                and isinstance(start.op, (ast.Add, ast.Sub)) and _lit(start.right)
                and start.right.value >= 0):
            return None
        lo = "" if _lit(start, 0) else self.expr(start)
        hi = ("" if trim < 0 else f"-{trim}") if default else self.expr(bound)
        if not re.fullmatch(r"(?:\w+(?:[+-]\d+)?)?", lo) or not re.fullmatch(r"-?\w*", hi):
            return None
        step = "" if c.step == 1 else f" by {c.step}"
        return " " + lo + ("..=" if c.inclusive else "..") + hi + step

    def _each(self, c, region, *, live=False):
        """Return (header suffix, binding mode) only for equivalent loops."""
        if len(self.implicit) >= self.levels:
            return None
        pos = POSITIONS[len(self.implicit)]
        window = WINDOWS[pos]
        binding = Iteration(pos, c)
        tree = ast.Module(body=region, type_ignores=[])
        names = _names(tree)
        bindings = set()
        for node in _walk_nodes(tree):
            if isinstance(node, LOOPS):
                bindings.update(_clause_vars(node))
        if pos in bindings:
            return None
        if not self.numeric:
            aliases = set(window.values())
            if bindings & aliases or names & (aliases - {window[0]}):
                return None
            if isinstance(c, IndexedFor):
                return ("", binding) if (c.index, c.elem) == (pos, window[0]) else None
            if isinstance(c, ByteFor):
                if (c.var not in bindings and not names & ({pos, window[0]} - {c.var})
                        and not _name_uses(region, c.var)[0]):
                    return "", binding
                return None
            if window[0] in names:
                return None
        if not isinstance(c, ForRange) or c.var != pos:
            return None
        if live and c.bound is None:  # steps: only the original test controls the scan
            return " ..", binding
        suffix = self._range_suffix(c, live, region=region)
        return None if suffix is None else (suffix, binding)

    def _enter(self, binding):
        self.implicit.append(binding)
        self.depth = max(self.depth, len(self.implicit))

    def _match_diff_reduction(self, n):
        """Match finite-difference scans (`variation`, `manhattan`, `trades`, `convolution`)."""
        if not (self.stream and not self.numeric and len(n.clauses) == 1 and not n.pre
                and isinstance(n.clauses[0], ForRange) and not n.clauses[0].inclusive
                and n.clauses[0].step == 1):
            return None
        c = n.clauses[0]
        # 1. `sum.abs K..#s: s[i] - s[i - K]` -> `sum.abs diff [K]`
        if (n.kind == "sum" and n.guard is None and _is_len_s(c.bound) and _lit(c.init)
                and c.init.value >= 1 and isinstance(n.tail, AbsE)
                and isinstance(n.tail.inner, ast.BinOp) and isinstance(n.tail.inner.op, ast.Sub)
                and isinstance(n.tail.inner.left, ast.Subscript) and _reads(n.tail.inner.left.value, "s")
                and _reads(n.tail.inner.left.slice, c.var)
                and isinstance(n.tail.inner.right, ast.Subscript) and _reads(n.tail.inner.right.value, "s")
                and _neighbor_offset(n.tail.inner.right.slice, c.var) == -c.init.value):
            lag = "" if c.init.value == 1 else f" {c.init.value}"
            return f"sum.abs diff{lag}"
        # 2. `sum 1..#s if s[i] > s[i - 1]: s[i] - s[i - 1]` -> `sum diff>0`
        if (n.kind == "sum" and _lit(c.init, 1) and _is_len_s(c.bound)
                and n.guard is not None and isinstance(n.guard, ast.Compare)
                and len(n.guard.ops) == 1 and isinstance(n.guard.ops[0], ast.Gt)
                and isinstance(n.tail, ast.BinOp) and isinstance(n.tail.op, ast.Sub)
                and _same_expr(n.guard.left, n.tail.left) and _same_expr(n.guard.comparators[0], n.tail.right)
                and isinstance(n.tail.left, ast.Subscript) and _reads(n.tail.left.value, "s")
                and _reads(n.tail.left.slice, c.var)
                and isinstance(n.tail.right, ast.Subscript) and _reads(n.tail.right.value, "s")
                and _neighbor_offset(n.tail.right.slice, c.var) == -1):
            return "sum diff>0"
        # 3. `sum.square 1..#s-1: s[i-1] + s[i+1] - 2*s[i]` -> `sum.square diff diff`
        if (n.kind == "sum" and n.guard is None and _lit(c.init, 1)
                and isinstance(c.bound, ast.BinOp) and isinstance(c.bound.op, ast.Sub)
                and _is_len_s(c.bound.left) and _lit(c.bound.right, 1)
                and isinstance(n.tail, Square) and isinstance(n.tail.value, ast.BinOp)
                and isinstance(n.tail.value.op, ast.Sub)):
            lhs, rhs = n.tail.value.left, n.tail.value.right
            if (isinstance(lhs, ast.BinOp) and isinstance(lhs.op, ast.Add)
                    and isinstance(lhs.left, ast.Subscript) and _reads(lhs.left.value, "s")
                    and isinstance(lhs.right, ast.Subscript) and _reads(lhs.right.value, "s")
                    and {_neighbor_offset(lhs.left.slice, c.var), _neighbor_offset(lhs.right.slice, c.var)} == {-1, 1}
                    and isinstance(rhs, ast.BinOp) and isinstance(rhs.op, ast.Mult)
                    and _lit(rhs.left, 2) and isinstance(rhs.right, ast.Subscript)
                    and _reads(rhs.right.value, "s") and _reads(rhs.right.slice, c.var)):
                return "sum.square diff diff"
        return None

    def _match_runs_reduction(self, n):
        """Match `count runs` (value-change) and `count runs P` (predicate runs)."""
        if not (self.stream and not self.numeric and n.kind == "count" and len(n.clauses) == 1
                and not n.pre and n.guard is None and isinstance(n.clauses[0], ForRange)):
            return None
        c = n.clauses[0]
        if not (_lit(c.init, 0) and not c.inclusive and c.step == 1 and _is_len_s(c.bound)):
            return None
        t = n.tail
        # Value-change `i == 0 || s[i] != s[i - 1]` -> `count runs`
        if (isinstance(t, ast.BoolOp) and isinstance(t.op, ast.Or) and len(t.values) == 2):
            v0, v1 = t.values
            if (isinstance(v0, ast.Compare) and len(v0.ops) == 1 and isinstance(v0.ops[0], ast.Eq)
                    and _reads(v0.left, c.var) and _lit(v0.comparators[0], 0)
                    and isinstance(v1, ast.Compare) and len(v1.ops) == 1 and isinstance(v1.ops[0], ast.NotEq)
                    and isinstance(v1.left, ast.Subscript) and _reads(v1.left.value, "s")
                    and isinstance(v1.comparators[0], ast.Subscript) and _reads(v1.comparators[0].value, "s")
                    and {_neighbor_offset(v1.left.slice, c.var), _neighbor_offset(v1.comparators[0].slice, c.var)} == {-1, 0}):
                return "count runs"
        # Predicate runs `P(i) && (i == 0 || !P(i - 1))` -> `count runs P`
        if (isinstance(t, ast.BoolOp) and isinstance(t.op, ast.And) and len(t.values) == 2):
            p_cur, rest = t.values
            if (isinstance(rest, ast.BoolOp) and isinstance(rest.op, ast.Or) and len(rest.values) == 2):
                z_chk, p_prev = rest.values
                if (isinstance(z_chk, ast.Compare) and len(z_chk.ops) == 1
                        and isinstance(z_chk.ops[0], ast.Eq) and _reads(z_chk.left, c.var)
                        and _lit(z_chk.comparators[0], 0)
                        and isinstance(p_cur, ast.Compare) and len(p_cur.ops) == 1
                        and isinstance(p_cur.left, ast.Subscript) and _reads(p_cur.left.value, "s")
                        and _reads(p_cur.left.slice, c.var) and _lit(p_cur.comparators[0])
                        and isinstance(p_prev, ast.Compare) and len(p_prev.ops) == 1
                        and isinstance(p_prev.left, ast.Subscript) and _reads(p_prev.left.value, "s")
                        and _neighbor_offset(p_prev.left.slice, c.var) == -1
                        and _lit(p_prev.comparators[0], p_cur.comparators[0].value)
                        and type(p_prev.ops[0]) is _NEG_OPS[type(p_cur.ops[0])]):
                    self._enter(Iteration(POSITIONS[0], c))
                    try:
                        return self._join_section("count runs", self._section_expr(p_cur))
                    finally:
                        self.implicit.pop()
        return None

    def _match_literal_find(self, n):
        """Match `find 0..#s-(K-1): s[i] == c0 && s[i+1] == c1 && ...` -> `find \"...\"`."""
        if not (self.stream and not self.numeric and n.kind == "find" and _signed_lit(n.seed) == -1
                and len(n.clauses) == 1 and not n.pre and n.guard is None
                and isinstance(n.clauses[0], ForRange) and not n.clauses[0].inclusive
                and n.clauses[0].step == 1 and _lit(n.clauses[0].init, 0)
                and isinstance(n.tail, ast.BoolOp) and isinstance(n.tail.op, ast.And)):
            return None
        c = n.clauses[0]
        k = len(n.tail.values)
        if not (k >= 2 and isinstance(c.bound, ast.BinOp) and isinstance(c.bound.op, ast.Sub)
                and _is_len_s(c.bound.left) and _lit(c.bound.right, k - 1)):
            return None
        chars = []
        for off, item in enumerate(n.tail.values):
            if not (isinstance(item, ast.Compare) and len(item.ops) == 1
                    and isinstance(item.ops[0], ast.Eq)
                    and isinstance(item.left, ast.Subscript) and _reads(item.left.value, "s")
                    and _neighbor_offset(item.left.slice, c.var) == off
                    and _lit(item.comparators[0])
                    and 32 <= item.comparators[0].value < 127
                    and item.comparators[0].value not in (34, 92, 123, 125)):
                return None
            chars.append(chr(item.comparators[0].value))
        return 'find "' + "".join(chars) + '"'

    def _match_wrap_pair(self, clause, pre):
        """Match `pre = [j = (i + stride) % len(s)]` on cyclic pair (`area`)."""
        if not (self.stream and not self.numeric and len(pre) == 1
                and isinstance(clause, ForRange) and _lit(clause.init, 0)
                and not clause.inclusive and _is_len_s(clause.bound)):
            return None
        st = pre[0]
        if not (isinstance(st, ast.Assign) and len(st.targets) == 1
                and isinstance(st.targets[0], ast.Name)
                and isinstance(st.value, ast.BinOp) and isinstance(st.value.op, ast.Mod)
                and _is_len_s(st.value.right)
                and isinstance(st.value.left, ast.BinOp) and isinstance(st.value.left.op, ast.Add)
                and _reads(st.value.left.left, clause.var) and _lit(st.value.left.right, clause.step)):
            return None
        pos = POSITIONS[len(self.implicit)]
        if st.targets[0].id != pos:
            return None
        return Iteration(pos, ForRange(pos, ast.Constant(0), clause.bound, False, [], clause.step))

    def _reduction_text(self, n, projection=None):
        n = _private_squares(n, self.nodes)
        # In DispatchArm, use `sq(A)+sq(B)` for sums of two squares (`diameter`).
        if (self.stream and isinstance(n.tail, ast.BinOp) and isinstance(n.tail.op, ast.Add)
                and isinstance(n.tail.left, Square) and isinstance(n.tail.right, Square)):
            n = n._replace(tail=ast.BinOp(left=SqE(n.tail.left.value), op=ast.Add(),
                                          right=SqE(n.tail.right.value)))
        if projection is None:
            if diff_s := self._match_diff_reduction(n):
                return diff_s
            if runs_s := self._match_runs_reduction(n):
                return runs_s
            if find_s := self._match_literal_find(n):
                return find_s
        head = self._reduction_head(n)
        if head == n.kind and head.isidentifier() and isinstance(n.tail, (Square, AbsE)):
            head += ".square" if isinstance(n.tail, Square) else ".abs"
            n = n._replace(tail=n.tail[0])
        outer = len(self.implicit)
        # Only the remaining headers and the final body are in scope.
        # Original, unmaterialized clause bodies are analysis metadata.
        headers = [c._replace(body=[]) for c in n.clauses]
        pair_base = None
        if outer > 0 and isinstance(self.implicit[-1].clause, ForRange):
            pair_base = self.implicit[-1].clause
        try:
            for i, clause in enumerate(n.clauses):
                region = [*headers[i+1:], n.guard, *n.pre, n.tail, projection]
                byte_result = i == 0 and n.kind == "find" and isinstance(clause, ByteFor)
                each = None if byte_result else self._each(clause, region)
                if each is None:
                    head += (" for " if i else " ") + self._loop_head(clause)
                else:
                    suffix, binding = each
                    if (i == 0 and outer == 0 and isinstance(clause, ForRange)
                            and (not suffix or suffix.strip() in self.spans.values())):
                        pair_base = clause
                    pair = _relative_pair(pair_base, clause) if ((i == 1 or (i == 0 and outer > 0)) and pair_base) else None
                    head += " " + pair if pair else (" for" if i else "") + suffix
                    self._enter(binding)
            # Default stream element on `sum` / `sum.square` (`variance`: `len*sum.square-sq(sum)`).
            if (self.stream and not self.numeric and projection is None
                    and not n.pre and n.guard is None and len(n.clauses) == 1
                    and head in ("sum", "sum.square")
                    and outer + 1 == len(self.implicit)
                    and self._byte_alias(n.tail) == WINDOWS[self.implicit[-1].pos][0]):
                return head
            # Cyclic pair clause `wrap` (`area`: `abs sum pair wrap x*z-y*next`).
            if (projection is None and len(n.clauses) == 1 and n.guard is None
                    and outer + 1 == len(self.implicit)
                    and (wrap_b := self._match_wrap_pair(n.clauses[0], n.pre))):
                self._enter(wrap_b)
                return f"{head} wrap {self.expr(n.tail)}"
            if (projection is None and len(n.pre) == 1 and n.guard is None
                    and outer + len(n.clauses) == len(self.implicit)
                    and (at := self._bound_window(n.pre[0], [n.tail]))):
                prefix, binding = at
                self._enter(binding)
                return head + ":" + prefix + self.expr(n.tail)
            if (projection is None and len(n.pre) == 2 and isinstance(n.tail, ast.Name)
                    and not self.declared(n.tail.id)
                    and not any(n.tail.id in _clause_vars(c) for c in n.clauses)
                    and (plan := _step_result([*n.pre, ast.Return(n.tail)], {}))
                    and len(n.pre[1].body) == 1):
                if n.guard is not None:
                    head += " if " + self.expr(n.guard)
                return head + ":" + self._step_text(n.pre[1], plan)
            compact = (self.stream and outer + len(n.clauses) == len(self.implicit)
                       and (not head.endswith(("..", "..=")) or isinstance(n.tail, SliceEq)))
            # Support bare `SliceEq` after implicit clause (`period`: `find(len) tail i..==..len-i`).
            if compact and n.guard is None and not n.pre and isinstance(n.tail, SliceEq):
                text = f"{head} {self.expr(n.tail)}"
                return text if projection is None else text + " -> " + self.expr(projection)
            # Support bare body after `if G` on `max`/`min` (`lis`: `max before if y<x table[j]`).
            if compact and n.guard is not None and not n.pre:
                tail_s = self.expr(n.tail)
                if self._bare_term(tail_s):
                    text = f"{head} if {self.expr(n.guard)} {tail_s}"
                    return text if projection is None else text + " -> " + self.expr(projection)
            compact = compact and not n.guard
            text = self._reduction_tail(n, head, stream=compact)
            return text if projection is None else text + " -> " + self.expr(projection)
        finally:
            del self.implicit[outer:]

    def block(self, ss, top=False, *, loop=False, tail=False, before_else=False):
        if (self.stream and not top and loop and len(ss) == 1
                and isinstance(ss[0], (InsertStmt, MinMaxTargetAug))):
            rows = self._rows(ss, False, tail)
            bindings = self.scopes.pop()
            if not bindings:
                return " " + rows[0]
            return " {" + " ".join(rows) + "}"
        return super().block(ss, top, loop=loop, tail=tail, before_else=before_else)

    def _implicit_loop(self, keyword, each, body, tail):
        suffix, binding = each
        self._enter(binding)
        self.scopes.append(_clause_vars(binding.clause))
        try:
            if len(body) > 1 and (at := self._bound_window(body[0], body[1:])):
                prefix, inner = at
                self._enter(inner)
                self.scopes.append({inner.pos})
                try:
                    rows = self._rows(body[1:], False, tail=True)
                    self.scopes.pop()
                finally:
                    self.scopes.pop()
                    self.implicit.pop()
                text = prefix + " ".join(rows)
                block = ":" + text if tail else " {" + text + "}"
            else:
                if tail and keyword == "for" and _rotation_tail(body, self.nodes):
                    tail = False
                block = self.block(body, loop=True, tail=tail)
        finally:
            self.scopes.pop()
            self.implicit.pop()
        if not block.startswith((":", " {")):
            # block() has already checked the statement count, scope,
            # possible `else` capture and postfix boundaries. Only `for`
            # admits a bare body after an omitted extent. A digit header
            # like `for bits max=i` would declare `max`, not update bits.
            if keyword == "for" and not suffix:
                if block.startswith((" insert ", " min(", " max(")):
                    return keyword + block
                first = re.match(r" (\w+)", block)
                if (first and first[1] not in self.spans.values()
                        and first[1] not in ("by", "bits", "digits", "quotients")
                        and not block.startswith("=", first.end())):
                    return keyword + block
            if keyword == "for" and suffix:
                row = block[1:]
                # A keyword-led nested control cannot be mistaken for
                # a clause binding, whatever range or span precedes
                # it, so it may follow the explicit suffix directly.
                if re.match(r"(?:if|while|for)\b", row):
                    return keyword + suffix + block
                # A subscript assignment/update cannot be a binding
                # either, but the parser takes it bare only when the
                # range bound was omitted (the suffix ends in `..` or
                # `..=`); after an explicit bound it would be read as
                # part of the header. A space after the open range
                # distinguishes this statement from a written endpoint.
                if suffix.endswith(("..=", "..")) and re.match(r"\w+\[", row):
                    return keyword + suffix + block
            block = ":" + block[1:] if tail else " {" + block[1:] + "}"
        return keyword + suffix + block

    def _scaled_text(self, clause, live, kind, expr):
        head = kind + (" while" if live else "")
        each = self._each(clause, clause.body, live=live)
        if each:
            suffix, binding = each
            # In `run_num`, allow named `span` (like `full = 1..=n`) after `while`.
            if live and self.numeric and _lit(clause.init, 1) and clause.inclusive and clause.step == 1 and _reads(clause.bound, "n"):
                shape = Span(1, True, -1, 1)
                self.ranges.add((clause.var, shape))
                suffix = " " + self.spans.get((clause.var, shape), "1..=")
            head += suffix
            self._enter(binding)
        elif live:
            dots = "..=" if clause.inclusive else ".."
            head += f" {clause.var}={self.expr(clause.init)}{dots}{self.expr(clause.bound)}"
            if clause.step != 1:
                head += f" by {clause.step}"
        else:
            head += " " + self._loop_head(clause)
        try:
            rem = isinstance(expr.op, ast.Mod)
            op = "mod" if rem else "over"
            rhs = expr.right
            divisor = (self.moduli[rhs.value] if rem and _lit(rhs) and rhs.value in self.moduli
                       else self.expr(rhs))
            head += " " + _word_operand(op, divisor)
            term = self.expr(expr.left.right)
            if self.stream and each and self.numeric and term == binding.pos:
                return head
            return head + (" " if self.stream and each and self._bare_term(term) else ":") + term
        finally:
            if each:
                self.implicit.pop()

    def _progress_text(self, n, tail):
        decl, name, step, body = self.progress[id(n)]
        cond = n.test
        header = f"while {name}={self.expr(decl.value)}"
        if (isinstance(cond, ast.Compare) and isinstance(cond.left, ast.Name)
                and cond.left.id == name and isinstance(cond.ops[0], (ast.Lt, ast.LtE))):
            inclusive = isinstance(cond.ops[0], ast.LtE)
            bound = cond.comparators[0]
            clause = ForRange(name, decl.value, bound, inclusive, body, step)
            if (each := self._each(clause, body, live=True)) is not None:
                return self._implicit_loop("while", each, body, tail)
            header += ("..=" if inclusive else "..") + self.expr(bound)
        else:
            header += ("," if self.stream else ", ") + self.expr(cond)
        if step != 1:
            header += f" by {step}"
        self.scopes.append({name})
        try:
            block = self.block(body, loop=True, tail=tail)
        finally:
            self.scopes.pop()
        return header + block

    def _step_text(self, loop, plan):
        decl, name = plan
        seed = "" if _lit(decl.value, 0) else f"({self.expr(decl.value)})"
        header = "steps" + seed + (f" {name}" if name else "")
        outer = len(self.implicit)
        if (not self.numeric and name and outer < self.levels and name == POSITIONS[outer]
                and any(isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Name)
                        and n.slice.id == name for n in _walk_nodes(loop))):
            # Retain any writes before the final step: they can invalidate
            # the nonnegative-index proof used by comparison views.
            clause = ForRange(name, decl.value, None, False, loop.body[:-1])
            if each := self._each(clause, [loop], live=True):
                self._enter(each[1])
                header = "steps" + seed + each[0]
        self.scopes.append({name} if name else set())
        try:
            header += " while " + self.expr(loop.test)
            if len(loop.body) == 1:
                return header
            body = loop.body[:-1]
            rows = self._rows(body, False, tail=True)
            self.scopes.pop()
            text = " ".join(rows)
            return header + (" {" + text + "}" if _rotation_tail(body, self.nodes) else ":" + text)
        finally:
            self.scopes.pop()
            del self.implicit[outer:]

    def _digit_text(self, operation, source):
        self.digit_uses.add(source)
        if self.stream:
            operation = re.sub(r"\((\d+)\)", r" \1", operation)
        return operation if source == self.digit_source else f"{operation} of {source}"

    def _arithmetic_chain(self, n):
        target = n.targets[0]
        value = n.value
        scalar = isinstance(target, ast.Name) and self.declared(target.id)
        cell = (isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name)
                and target.value.id == "table" and _is_atom(target.slice))
        if not ((scalar or cell) and isinstance(value, ast.BinOp)
                and isinstance(value.op, (ast.Mod, ast.FloorDiv))):
            return None
        steps = []
        while isinstance(value, ast.BinOp):
            if not isinstance(value.op, (ast.Add, ast.Sub, ast.Mult, ast.FloorDiv, ast.Mod)):
                return None
            steps.append((value.op, value.right))
            value = value.left
        if len(steps) < 2 or type(value) is not type(target) or not _same_ast(value, target):
            return None
        parts = [self.expr(target)]
        for op, operand in reversed(steps):
            if isinstance(op, ast.Mod) and _lit(operand) and operand.value in self.moduli:
                text = self.moduli[operand.value]
            else:
                text = self.expr(operand)
                if isinstance(operand, Reduction):
                    text = f"({text})"
            parts.append((" " if len(parts) > 1 else "") + OPS[type(op)] + "=" + text)
        return "".join(parts)

    @staticmethod
    def _flag(predicate):
        if re.match(r"[(\[-]|(?:and|or|to)\b", predicate):
            return predicate + "?1:0"
        return "flag " + predicate

    def stmt(self, n, tail):
        if isinstance(n, FillStmt):
            return f"fill {n.count}"
        if isinstance(n, InsertStmt):
            return f"insert {self.expr(n.value)}"
        if isinstance(n, MinMaxTargetAug):
            return f"{n.kind}({n.a},{n.b}){OPS[type(n.op)]}={self.expr(n.value)}"
        if self.division_result:
            if n is self.nodes[-1]:
                return None
            if n is self.nodes[-2]:
                return self._digit_text(*self.division_result[1:])
        if self.search:
            count, kind, direction, bound, test, guard = self.search
            if n is self.nodes[-count]:
                decl = self.nodes[-3]
                name = decl.targets[0].id
                # Numeric `all 2 while within:n%i!=0` (using implicit stream `i`!)
                if (self.stream and self.numeric and kind in ("all", "any")
                        and direction == "while" and _lit(decl.value)
                        and name not in _names(guard)):
                    pos = POSITIONS[0]
                    sub_bound = _subst(bound, name, ast.Name(id=pos, ctx=ast.Load()))
                    sub_test = _subst(test, name, ast.Name(id=pos, ctx=ast.Load()))
                    self._enter(Iteration(pos, ForRange(pos, decl.value, ast.Name(id="n", ctx=ast.Load()), True, [])))
                    try:
                        g_node = guard
                        if (isinstance(g_node, ast.Compare) and len(g_node.ops) == 1
                                and isinstance(g_node.ops[0], ast.GtE) and _lit(g_node.comparators[0])
                                and g_node.comparators[0].value > INT_MIN):
                            g_node = ast.Compare(left=g_node.left, ops=[ast.Gt()],
                                                 comparators=[ast.Constant(g_node.comparators[0].value - 1)])
                        prefix = "" if g_node is None else self.operand(g_node, LEVEL[ast.And], False) + "&&"
                        head = f"{kind} {decl.value.value} while {self.expr(sub_bound)}"
                        return self._flag(prefix + head + ":" + self.expr(sub_test))
                    finally:
                        self.implicit.pop()
                # Text `border`: `find(0) k=len-1 down 0: all ..k == len-k..` -> `find(0) rev tail ..i==len-i..`
                if (self.stream and not self.numeric and kind == "find" and direction == "down"
                        and _lit(bound, 0) and isinstance(decl.value, ast.BinOp)
                        and isinstance(decl.value.op, ast.Sub) and _is_len_s(decl.value.left)
                        and _lit(decl.value.right, 1) and (se := _match_slice_eq_all(test))):
                    pos = POSITIONS[0]
                    sub_se = _subst(se, name, ast.Name(id=pos, ctx=ast.Load()))
                    self._enter(Iteration(pos, ForRange(pos, ast.Constant(1), decl.value.left, False, [])))
                    try:
                        shape = Span(1, False, -1, 1)
                        self.ranges.add((pos, shape))
                        span_s = self.spans.get((pos, shape), "1..")
                        miss = self.expr(self.nodes[-1].value)
                        fk = "find" if miss == "-1" else f"find({miss})"
                        return f"{fk} rev {span_s} {self.expr(sub_se)}"
                    finally:
                        self.implicit.pop()
                prefix = "" if guard is None else self.operand(guard, LEVEL[ast.And], False) + "&&"
                if kind == "find":
                    miss = self.expr(self.nodes[-1].value)
                    if miss != "-1":
                        kind += f"({miss})"
                binding = f"inout {name}" if name in self.scopes[0] else f"{name}={self.expr(decl.value)}"
                limit = self.expr(bound)
                condition = _word_operand("down", limit) if direction == "down" else "while " + limit
                head = f"{kind} {binding} {condition}"
                text = prefix + head + ":" + self.expr(test)
                return text if kind.startswith("find") else self._flag(text)
            if any(n is st for st in self.nodes[-count+1:]):
                return None
        if self.projected:
            if n is self.nodes[-2]:
                return self._reduction_text(*self.projected)
            if n is self.nodes[-1]:
                return None
        if self.step_result:
            if n is self.nodes[-1]:
                return None
            if n is self.nodes[-2]:
                return self._step_text(n, self.step_result)
        if (tail and isinstance(n, ast.Return) and isinstance(n.value, Tern)
                and _lit(n.value.then, 1) and _lit(n.value.els, 0)):
            cond = n.value.test
            if isinstance(cond, ast.BoolOp) and isinstance(cond.values[-1], Reduction):
                prefix = [self.operand(v, self.level(cond), True) for v in cond.values[:-1]]
                return self._flag(OPS[type(cond.op)].join([*prefix, self.expr(cond.values[-1])]))
            return self._flag(self.expr(cond))
        if id(n) in self.progress:
            return self._progress_text(n, tail)
        if (isinstance(n, ast.While) and not n.orelse and len(n.body) == 1
                and (pair := _divisibility(n.test)) and n.test.left not in self.digit_reads):
            value, divisor = pair
            step = n.body[0]
            if (isinstance(step, ast.AugAssign) and isinstance(step.op, ast.FloorDiv)
                    and isinstance(step.target, ast.Name) and step.target.id == value.id
                    and _same_ast(step.value, divisor)):
                # `exactly` requires one identifier or literal. The
                # rendered divisor may be a byte alias or an inlined #s.
                rhs = self.expr(divisor)
                if _lit(divisor) or rhs.isidentifier():
                    return f"while {self.expr(value)}/={rhs} exactly"
        if (tail and self.named_ret == "v" and len(self.nodes) >= 2 and n is self.nodes[-2]
                and (id(n) in self.digits or isinstance(n, ast.While))
                and any(st.targets[0].id == "v" and _lit(st.value, 0) for st in self.omit)
                and _name_uses(self.nodes[:-2], "v") == (1, 0)):
            plan = self.digits.get(id(n))
            result = _digit_result(n, plan) if plan else _quotient_sum(n)
            if result:
                return self._digit_text(*result)
        if id(n) in self.digits:
            stem, width, source, reads = self.digits[id(n)]
            tree = ast.Module(body=self.nodes, type_ignores=[])
            names = _names(tree)
            for loop in _walk_nodes(tree):
                if isinstance(loop, LOOPS):
                    names.update(_clause_vars(loop))
            digit = stem
            suffix = 1
            while digit in names or self.declared(digit):
                suffix += 1
                digit = f"{stem}{suffix}"
            clause = f"{stem}s{width} {digit}={_read_name(source)}"
            body = n.body[:-1]
            self.digit_reads = dict.fromkeys(reads, digit)
            try:
                if tail and source == self.digit_source and _rotation_tail(body, self.nodes):
                    tail = False
                block = self.block(body, loop=True, tail=tail)
                if block.startswith((":", " {")):
                    self.digit_uses.add(source)
                    if source == self.digit_source:
                        clause = f"{stem}s{width} {digit}"
                return "for " + clause + block
            finally:
                self.digit_reads = {}
        if isinstance(n, Rotation):
            sep = "," if self.stream else ", "
            return f"{n.left}{sep}{n.right}={n.right}{sep}{self.expr(n.value)}"
        if (isinstance(n, ast.AugAssign) and isinstance(n.op, ast.Mod)
                and _lit(n.value) and n.value.value in self.moduli):
            return self.expr(n.target) + "%=" + self.moduli[n.value.value]
        if isinstance(n, ast.Assign) and n in self.omit:
            return None
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and (chain := self._arithmetic_chain(n)):
            return chain
        if isinstance(n, LOOPS) and (each := self._each(n, n.body)) is not None:
            return self._implicit_loop("for", each, n.body, tail)
        # Only statements qualify. A find expression can return the binding
        # even when its predicate never refers to it.
        if isinstance(n, ForRange) and _name_uses(n.body, n.var) == (0, 0):
            n = n._replace(var="_")
        return super().stmt(n, tail)


def _format_key_specs(keys):
    """Format sorted integer keys as comma-separated `a..=b` ranges and singletons."""
    specs = []
    start = prev = keys[0]
    for k in keys[1:]:
        if k == prev + 1:
            prev = k
        else:
            specs.append(f"{start}..={prev}" if prev > start else str(start))
            start = prev = k
    specs.append(f"{start}..={prev}" if prev > start else str(start))
    return ", ".join(specs)


def dispatch(entries, numeric, moduli=None, *, distinct=False):
    """Group sorted (manifest index, arm) pairs into multi-key/range blocks."""
    if (not entries or any(arm.numeric != numeric for _, arm in entries)
            or any(a >= b for (a, _), (b, _) in zip(entries, entries[1:]))):
        raise ValueError("expected increasing keys with the same input type")
    sig = "run_num(selector, n)" if numeric else "run_txt(selector, s: ArgView)"
    for _, arm in entries:
        arm.enable_stream()
    shared = _common_locals([arm for _, arm in entries])
    views, spans, places, extents, levels, shift_windows, table_windows = _shared_iteration(entries, shared)
    digit_source = None
    if numeric:
        # Count only eligible uses in the preceding rendering pass.
        available = {"n"} | (shared.keys() - {"v", "table"})
        uses = collections.Counter()
        for _, arm in entries:
            uses.update(sorted(arm.digit_uses & available))
        for name, count in uses.most_common(1):
            if count >= 3:
                digit_source = name
    rendered = {i: arm.arm(shared, views, spans, places, moduli, extents, levels, digit_source,
                           shift_windows, table_windows)
                for i, arm in entries}
    # A `for primes <name>` clause introduces a local binding that cannot
    # shadow a shared dispatch `var` of the same name. If another arm also
    # relies on that shared `var`, drop it from `shared` and re-render.
    prime_binders = {m.group(1) for line in rendered.values()
                     if (m := re.search(r"\bfor primes ([A-Za-z_]\w*)\b", line))}
    if prime_binders & shared.keys():
        other_lines = [
            re.sub(rf"\b{re.escape(m.group(1))}\b", "", line)
            if (m := re.search(r"\bfor primes ([A-Za-z_]\w*)\b", line)) else line
            for line in rendered.values()
        ]
        other_text = "\n".join(other_lines)
        clashing = {name for name in prime_binders & shared.keys()
                    if name == digit_source or re.search(rf"\b{re.escape(name)}\b", other_text)}
        if clashing:
            shared = {k: v for k, v in shared.items() if k not in clashing}
            rendered = {i: arm.arm(shared, views, spans, places, moduli, extents, levels, digit_source,
                                   shift_windows, table_windows)
                        for i, arm in entries}
    # Prune shared header locals that ended up unused across all rendered arms
    # and header declarations (so `check --forbid-unsafe` stays warning-free).
    stripped_lines = []
    for line in rendered.values():
        m = re.search(r"\bfor primes ([A-Za-z_]\w*)\b", line)
        if m:
            line = re.sub(rf"\b{re.escape(m.group(1))}\b", "", line)
        if re.search(r"\bfor ends:", line):
            line = re.sub(r"\b(?:left|right)\b", "", line)
        if line.startswith("grid "):
            line = re.sub(r"\b(?:a|b|diag|up|left)\b", "", line)
        if line.startswith("fold "):
            line = re.sub(r"\b(?:a|b)\b", "", line)
        stripped_lines.append(line)
    all_text = "\n".join(stripped_lines)
    used_in_header = set()
    if digit_source:
        used_in_header.add(digit_source)
    if places or table_windows or any(re.search(r"\b(?:memo|grid|fill|replace|insert|table)\b", line) for line in rendered.values()):
        used_in_header.add("table")
    active_shared = {"v": ""}
    for name, init in shared.items():
        if name == "v":
            continue
        if name in used_in_header or re.search(rf"\b{re.escape(name)}\b", all_text):
            active_shared[name] = init
    rows = [f"dispatch {sig} -> v {{"]
    zero = []
    for name, init in active_shared.items():
        if init.startswith(" ="):
            rows.append("  var " + name + init)
        elif name != "v":
            zero.append(name + init)
    if zero:
        rows.append("  var " + ", ".join(zero))
    if digit_source:
        rows.append(f"  digits of {digit_source}")
    for divisor, name in extents.items():
        rows.append(f"  view {name} = #s" + ("" if divisor == 1 else f" / {divisor}"))
    used = {key[0] for key in (*views, *places)}
    used.update(right for _, _, right in views if isinstance(right, str))
    for _, arm in entries:
        used.update(arm.window)
    for pos in POSITIONS[:levels]:
        window = WINDOWS[pos]
        names = {pos, *window.values()}
        if numeric:
            rows.append(f"  stream {pos} = n")
        else:
            used.add(window[0])
            radius = max(abs(i) for i, name in window.items() if name in used)
            slots = [window[i] if window[i] in used else "_" for i in range(-radius, radius + 1)]
            pattern = "[" + ", ".join(slots) + "]" if radius else window[0]
            rows.append(f"  stream {pos}, {pattern} = s")
            # Emit shared mapped byte-shift windows `stream [...] = s - C`
            for (spos, bias), mapping in shift_windows.items():
                if spos != pos:
                    continue
                active_offs = set()
                for _, arm in entries:
                    active_offs.update(arm.used_shift_slots.get((spos, bias), ()))
                if not active_offs:
                    continue
                rad = max(abs(o) for o in active_offs)
                mslots = [mapping[o] if o in active_offs else "_" for o in range(-rad, rad + 1)]
                rows.append(f"  stream [{', '.join(mslots)}] = s - {bias}")
            # Emit shared mapped table windows `stream [...] = table[s - C]`
            for (tpos, bias), mapping in table_windows.items():
                if tpos != pos:
                    continue
                active_offs = set()
                for _, arm in entries:
                    active_offs.update(arm.used_table_slots.get((tpos, bias), ()))
                if not active_offs:
                    continue
                rad = max(abs(o) for o in active_offs)
                tslots = [mapping[o] if o in active_offs else "_" for o in range(-rad, rad + 1)]
                rows.append(f"  stream [{', '.join(tslots)}] = table[s - {bias}]")
        view_names = set()
        for (left, op, right), name in views.items():
            if left in names or left in view_names:
                rows.append(f"  view {name} = {left} {op} {right}")
                view_names.add(name)
        for key, name in places.items():
            if key[0] in names:
                rows.append(f"  view {name} = table[{views.get(key, key[0])}]")
        for (owner, shape), name in spans.items():
            if owner == pos:
                rows.append(f"  span {name} = " + _span_text(shape, "n" if numeric else "#s"))
    kernels = {}
    # An identical arm or one that appears as a substring inside another arm
    # (e.g. `sum.abs diff` inside `sum.abs diff 2`) keeps its selector key so
    # every charged kernel string appears exactly once in `suite.swt`.
    all_rendered = list(rendered.values())
    header_text = "\n".join(rows)
    needs_key = {
        idx for idx, line in rendered.items()
        if distinct and (sum(other.count(line) for other in all_rendered) > 1 or line in header_text)
    }

    def group_key(entry):
        index, _ = entry
        if index in needs_key:
            return ("single", index)
        return ("group",)

    for _, run in itertools.groupby(entries, key=group_key):
        group = list(run)
        ranged = len(group) > 1
        if ranged:
            rows.append(f"  {_format_key_specs([idx for idx, _ in group])} {{")
        for index, _ in group:
            line = rendered[index]
            kernels[index] = line if ranged else f"{index} {line}"
            rows.append(("    " if ranged else "  ") + kernels[index])
        if ranged:
            rows.append("  }")
    return "\n".join([*rows, "  _ 0", "}"]), kernels


# --- Catalogue interface and argv driver ---

HEAD = """module suite

use std.env (arg_count, arg_view, ArgView)
use std.io (StackBufWriter)"""


def _suite():
    groups = {True: [], False: []}
    for i, task in enumerate(TASKS):
        arm = DispatchArm(task, rewrite_tree(body(task), task))
        groups[arm.numeric].append((i, arm))
    moduli = _moduli(arm for group in groups.values() for _, arm in group)
    numbers, num = dispatch(groups[True], True, moduli, distinct=True)
    texts, txt = dispatch(groups[False], False, moduli, distinct=True)
    lines = num | txt
    return [*_constants(moduli), numbers, texts], {task: lines[i] for i, task in enumerate(TASKS)}


def kernels():
    return _suite()[1]


def driver():
    numeric = [i for i, t in enumerate(TASKS) if t in NUMERIC]
    return f"""fn main() io fails IoError -> Unit {{
  let selector = arg_view(1usize) else {{ return }}
  let k = selector.parse_int().unwrap_or(-1)
  if k < 0 || k >= {len(TASKS)} {{ return }}
  var output = StackBufWriter.new(1)
  let number = match k {{
    {" | ".join(map(str, numeric))} {{ true }}
    _ {{ false }}
  }}
  if number {{
    for i in 2usize..arg_count() {{
      let a = arg_view(i) else {{ return }}
      let vn = a.parse_int().unwrap_or(0)
      output.write_int_line(run_num(k, vn))?
    }}
  }} else {{
    for i in 2usize..arg_count() {{
      let a = arg_view(i) else {{ return }}
      output.write_int_line(run_txt(k, a))?
    }}
  }}
  output.flush()?
}}"""


def files():
    declarations, _ = _suite()
    return {"suite.swt": "\n\n".join([HEAD, *declarations, driver()]) + "\n"}


def build(folder, tools):
    step([
        str(tools / TOOL), "build", "suite.swt", "--release", "--strip",
        "--forbid-unsafe", "--no-cache", "--human", "-o", ARTIFACT,
    ], cwd=folder, timeout=180)
    return [ARTIFACT]
