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
  followed by the next statement. Inside braces the same rule applies.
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
  byte. The byte loop snapshots the view's length once and never
  bounds-checks, matching the checked ``s[i]`` reads it replaces.
* Strided counted loops: a ``while`` loop whose only update is a final
  ``i += 2`` becomes ``for i in B by 2`` (or the offset form
  ``for j in init..B by 2``), under the same declaration, purity,
  liveness and dominance proofs as the step-1 rewrite, plus bounds
  proving the ``+2`` step cannot overflow ``Int``.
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
* Containment: ``E >= LO && E <= HI`` becomes ``E in LO..=HI`` (and
  ``E >= LO && E < HI`` becomes ``E in LO..HI``) when both comparisons
  share the identical left operand ``E``. The desugaring binds ``E``
  once, so evaluation order, short-circuiting, and every trap are
  preserved. A disjunction of equality tests of one name against
  three or more distinct integer literals becomes ``x in [a, b, c]``.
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
  and read only by the three pattern statements, the returned value
  does not read ``j``, and no reduction occurs in INIT/bound/``P``. The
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
  values of the loop's other variables, except clause bindings.

The driver borrows argv through ``ArgView`` to avoid copying text. An invalid
or missing selector exits without output. A ``match`` before the argument
loop chooses which inputs to parse. Only numbers are parsed, once per input
(defaulting to zero on a parse error). A 1024-byte ``StackBufWriter`` batches
output to reduce write calls. It flushes when full and on successful exit;
a panic can discard earlier lines still in the buffer.

Build with the documented ``sweat build --release --strip`` mode. The
additional ``--forbid-unsafe`` enforces safe source and ``--no-cache``
ensures a fresh build. Neither selects a code generation optimization.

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
NAME, KEY, VERSION, REVISION, DIGEST = "Sweat", "sweat", "", "", ""
ARTIFACT, LAUNCH, RUN_ENV = "suite", ["./suite"], {}
INT_MIN, INT_MAX = -(2**63), 2**63 - 1
INT_MIN_LITERAL = 2**63
# Sweat keywords, the discard pattern and the tree's only builtin.
RESERVED_BINDINGS = frozenset("""
as assert async break const continue default dyn effect else ensures enum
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
    if name in ("table", "n", "s") or name not in declared:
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


def _offset_bound_safe(bound, inc, init, aliases, loop_top):
    if not (0 < inc.value <= INT_MAX and _lit(init) and _in_range(init.value + inc.value)):
        return False
    if _is_len_s(bound):
        return True
    if _lit(bound):
        return _in_range(bound.value - inc.value)
    return isinstance(bound, ast.Name) and bound.id in aliases and aliases[bound.id] < loop_top


def analyze_tree(nodes):
    defs = _top_level_definitions(nodes)
    aliases = {n: i for n, (i, v) in defs.items() if _is_len_s(v)}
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
            if not _offset_bound_safe(bound, inc, decl.value, aliases, loop_top):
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
            threshold = INT_MAX - 1 if c.inclusive else INT_MAX
            if (_upper_bound(c.bound, defs, c.loop_top) >= threshold
                    and not _bound_is_len_s(c.bound, defs)
                    and rule != "inclusive_body_dominates_exit"):
                continue
        c = c._replace(rule=rule)
        candidates.append(c)
        skipped.add(id(c.decl_node))
    return Analysis(candidates, skipped)


def _bound_is_len_s(bound, defs):
    if _is_len_s(bound):
        return True
    return (isinstance(bound, ast.Name) and bound.id in defs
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


def _byte_rewrite(var, init, bound, body, defs, root=None, while_node=None):
    """Counted ``len(s)`` loop -> direct byte / indexed loop, when exact.

    The elem-binding form is rejected when ``elem`` is read after the
    loop (a Sweat pattern binding does not outlive the loop, unlike the
    tree's function-scoped variable) or stored to anywhere in the
    remaining body (pattern bindings are immutable, ``E0660``); the
    counted form is the conservative fallback in both cases."""
    if not (_lit(init, 0) and _bound_is_len_s(bound, defs)):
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


def _prefix_match(loop, body, name):
    """``j = INIT; while j < BOUND && P { j++ } if j == BOUND { upd }``
    becomes an inner clause: the update fires exactly when every
    ``P`` fails on ``INIT..BOUND``, i.e. an ``all`` over ``NEG(P)``.
    Returns (kind, clauses, guard, pre, tail) or None."""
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
            and _same_ast(itest.comparators[0], bound)):
        return None
    # INIT <= BOUND must be provable, or an empty range would disagree
    # with the while loop when INIT > BOUND.
    proved = _same_ast(init, bound)
    if _lit(init) and _lit(bound):
        proved = proved or init.value <= bound.value
    if isinstance(loop, ForRange) and _lit(loop.init) and _lit(init) \
            and isinstance(bound, ast.Name) and bound.id == loop.var:
        proved = proved or init.value <= loop.init.value
    if not proved or j in _names(bound):
        return None
    upd = ifst.body[0]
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


def _materialize(stmts, guard, tail):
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
                    matched = _loop_match(loop, name, decl.value)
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


def _loop_match(loop, name, seed_expr=None):
    clauses, body = [loop], loop.body
    while len(body) == 1 and isinstance(body[0], (ForRange, ByteFor, IndexedFor)):
        clauses.append(body[0])
        body = body[0].body
    if len(clauses) == 1:
        prefixed = _prefix_match(loop, body, name)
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
        return kind.split("-")[0], clauses, None, _materialize(pre, None, tail), tail
    return kind, clauses, guard, _materialize(pre, guard, tail), tail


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


def _any_prefix(loop, clauses, body, ret):
    """``var j; while j < B && P { j++ } if j == B { return A }`` fused
    with the enclosing loop into ``all`` over ``any`` of ``NEG(P)``:
    reaching ``B`` means no ``j`` satisfied ``NEG(P)``. Returns the
    replacement Return statement's Tern, or None."""
    stmts = body
    init = ast.Constant(0)
    if isinstance(stmts[0], ast.Assign):
        if not (len(stmts[0].targets) == 1
                and isinstance(stmts[0].targets[0], ast.Name)):
            return None
        init = stmts[0].value
        stmts = stmts[1:]
    if len(stmts) != 2:
        return None
    wh, ifst = stmts
    decl = body[0] if isinstance(body[0], ast.Assign) else None
    j = None
    # j is the while counter: recover it from the increment.
    if not (isinstance(wh, ast.While) and not wh.orelse and len(wh.body) == 1
            and isinstance(wh.body[0], ast.AugAssign)
            and isinstance(wh.body[0].target, ast.Name)
            and isinstance(wh.body[0].op, ast.Add) and _lit(wh.body[0].value, 1)):
        return None
    j = wh.body[0].target.id
    if decl is not None and decl.targets[0].id != j:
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
    if not (isinstance(ifst, ast.If) and not ifst.orelse and len(ifst.body) == 1
            and isinstance(ifst.body[0], ast.Return)
            and isinstance(ifst.test, ast.Compare) and len(ifst.test.ops) == 1
            and isinstance(ifst.test.ops[0], ast.Eq)
            and isinstance(ifst.test.left, ast.Name) and ifst.test.left.id == j
            and _same_ast(ifst.test.comparators[0], bound)):
        return None
    proved = _same_ast(init, bound) or (_lit(init, 0) and _is_len_s(bound))
    if _lit(init) and _lit(bound):
        proved = proved or init.value <= bound.value
    if not proved or j in _names(bound):
        return None
    a_value, b_value = ifst.body[0].value, ret.value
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
        if len(body) == 4 or (len(body) == 3 and isinstance(body[0], ast.Assign)):
            prefixed = _any_prefix(loop, clauses, body, ret)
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
    if i + 2 >= len(ss):
        return None, None
    decl, wh, ifst = ss[i], ss[i + 1], ss[i + 2]
    if not (isinstance(decl, ast.Assign) and len(decl.targets) == 1
            and isinstance(decl.targets[0], ast.Name)):
        return None, None
    j = decl.targets[0].id
    if j in ("n", "s", "table") or j in _names(decl.value):
        return None, None
    if not (isinstance(wh, ast.While) and not wh.orelse
            and isinstance(wh.test, ast.BoolOp)
            and isinstance(wh.test.op, ast.And) and len(wh.test.values) >= 2):
        return None, None
    head = wh.test.values[0]
    if not (isinstance(head, ast.Compare) and len(head.ops) == 1
            and isinstance(head.ops[0], ast.Lt)
            and isinstance(head.left, ast.Name) and head.left.id == j):
        return None, None
    bound = head.comparators[0]
    if j in _names(bound):
        return None, None
    if not (len(wh.body) == 1 and isinstance(wh.body[0], ast.AugAssign)
            and isinstance(wh.body[0].target, ast.Name)
            and wh.body[0].target.id == j
            and isinstance(wh.body[0].op, ast.Add)
            and _lit(wh.body[0].value, 1)):
        return None, None
    rest = wh.test.values[1:]
    p_expr = rest[0] if len(rest) == 1 else ast.BoolOp(op=ast.And(), values=rest)
    if not (isinstance(ifst, ast.If) and not ifst.orelse
            and len(ifst.body) == 1 and isinstance(ifst.body[0], ast.Return)
            and isinstance(ifst.test, ast.Compare) and len(ifst.test.ops) == 1
            and isinstance(ifst.test.ops[0], ast.Eq)
            and isinstance(ifst.test.left, ast.Name)
            and ifst.test.left.id == j
            and _same_expr(ifst.test.comparators[0], bound)):
        return None, None
    a_value = ifst.body[0].value
    if a_value is None or j in _names(a_value):
        return None, None
    if any(isinstance(x, Reduction)
           for e in (decl.value, bound, p_expr) for x in _walk_nodes(e)):
        return None, None
    if not _init_le_bound(decl.value, bound, ctx):
        return None, None
    pattern_loads = _load_count(wh.test, j) + _load_count(ifst.test, j)
    if _name_uses(root, j) != (2, pattern_loads):
        return None, None
    clause = ForRange(j, decl.value, bound, False, [], 1)
    red = Reduction("all", [clause], None, [], p_expr, None)
    return ast.If(test=red, body=[ast.Return(a_value)], orelse=[]), j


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
            matched = _loop_match(loop, name, seed_expr)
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
            if _name_uses([ret], name) == (0, 1) \
                    and _subst_first(ret.value, name, written):
                new_ret = ast.Return(_subst(ret.value, name, repl))
                out = ss[:i] + [new_ret] + ss[i + 2:]
            else:
                # Accumulator read several times in the return
                # expression, or substitution would move its checked
                # evaluation behind earlier/short-circuited return
                # subexpressions: materialize it once at the loop
                # position instead.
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
                                      nodes, c.while_node)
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
    # ForRange isn't a Python AST node. Collect assignments during the same
    # traversal as reads so definitions inside rewritten loops stay visible.
    assigned, unbound = set(), set()
    scopes = [{parameter, "table"}]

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
                    assigned.add(target.id)
                    scopes[-1].add(target.id)
                else:
                    read(target)
            elif isinstance(st, ast.AugAssign):
                read(st.target)
                read(st.value)
                if isinstance(st.target, ast.Name):
                    assigned.add(st.target.id)
                    if not visible(st.target.id):
                        unbound.add(st.target.id)
                    scopes[-1].add(st.target.id)
            elif isinstance(st, MinMaxAssign):
                # `v min= E` reads both `v` and `E` and writes `v`.
                read(st.value)
                if isinstance(st.target, ast.Name):
                    assigned.add(st.target.id)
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
                assigned.add(st.var)
                nested(st.body, st.var)
            elif isinstance(st, ByteFor):
                assigned.add(st.var)
                nested(st.body, st.var)
            elif isinstance(st, IndexedFor):
                assigned.add(st.index)
                assigned.add(st.elem)
                nested(st.body, st.index, st.elem)
            elif isinstance(st, Reduction):
                if st.seed is not None:
                    read(st.seed)
                scopes.append(set())
                for clause in st.clauses:
                    if isinstance(clause, ForRange):
                        read(clause.init)
                        read(clause.bound)
                        assigned.add(clause.var)
                        scopes[-1].add(clause.var)
                    elif isinstance(clause, ByteFor):
                        assigned.add(clause.var)
                        scopes[-1].add(clause.var)
                    elif isinstance(clause, IndexedFor):
                        assigned.add(clause.index)
                        assigned.add(clause.elem)
                        scopes[-1].add(clause.index)
                        scopes[-1].add(clause.elem)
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
    return assigned & unbound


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
        if name in (parameter, "table") or name in self.hoisted or name[0].isupper():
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
            return "#s" if n.id == self.inline_len else n.id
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
                return (self.operand(e_node, own, True) + " in "
                        + self.operand(lo, own, True)
                        + ("..=" if inclusive else "..")
                        + self.operand(hi, own, True))
        if isinstance(n, ast.BoolOp) and isinstance(n.op, ast.Or):
            members = _membership_pattern(n.values)
            if members is not None:
                return self.expr(n.values[0].left) + " in [" + ", ".join(map(str, members)) + "]"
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
        return (self.operand(left, own, isinstance(n, ast.Compare), signed_head)
                + OPS[type(op)] + self.operand(right, own, True))

    def block(self, ss, top=False, *, loop=False, tail=False):
        rows = self._rows(ss, top, tail)
        bindings = self.scopes.pop()
        if not top and len(ss) == 1 and not bindings:
            # Only loops may take an unbraced nested control. An `else`
            # always stays attached to the same `if` as in the tree.
            if (isinstance(ss[0], (ast.Assign, ast.AugAssign, ast.Return, MinMaxAssign))
                    or (loop and isinstance(ss[0], (ast.If, ast.While, ForRange,
                                                    ByteFor, IndexedFor)))):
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
            # Semicolon-free short bodies: a separator is kept only when
            # the next statement starts with `-`, `(` or `[` after a
            # statement not ending in `}`. Those continuations would be
            # absorbed into the previous RHS (or, at a bare-body or
            # `--` boundary, rejected/misread), e.g. `return 1 -n`,
            # `x++ -n` in a bare body, or `x-- -y`. Every other next
            # statement (identifier, keyword, digit, ...) starts a new
            # statement after `return`, `++`/`--` or a bare control.
            if rows and row.startswith(("-", "(", "[")) and not rows[-1].endswith("}"):
                rows[-1] += ";"
            rows.append(row)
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

    def _reduction_tail(self, n, text):
        if n.guard is not None:
            text += " if " + self.expr(n.guard)
        text += ":"
        clause_vars = set().union(*map(_clause_vars, n.clauses))
        self.scopes.append(clause_vars)
        rows = [self.stmt(stmt, False) for stmt in n.pre]
        rows = [row for row in rows if row is not None]
        tail = self.expr(n.tail)
        self.scopes.pop()
        return text + " ".join(rows + [tail])

    def stmt(self, n, tail):
        if isinstance(n, ast.Return):
            return ("" if tail else "return ") + self.expr(n.value)
        if isinstance(n, ast.While) and n.orelse:
            raise ValueError("while-else cannot be emitted")
        if isinstance(n, ast.If):
            # A reduction test needs parentheses: its colon tail would
            # otherwise swallow the following statement (`return ...`).
            test = self.expr(n.test)
            if isinstance(n.test, Reduction):
                test = "(" + test + ")"
            row, rest = "if " + test + self.block(n.body, tail=tail), n.orelse
            while len(rest) == 1 and isinstance(rest[0], ast.If):
                inner = rest[0]
                itest = self.expr(inner.test)
                if isinstance(inner.test, Reduction):
                    itest = "(" + itest + ")"
                row += " else if " + itest + self.block(inner.body, tail=tail)
                rest = inner.orelse
            return row + (" else" + self.block(rest, tail=tail) if rest else "")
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
            if op in ("+", "-") and _lit(n.value, 1):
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
POSITIONS = tuple(WINDOWS)
ITER_NAMES = {key for pos, slots in WINDOWS.items() for key in (pos, *slots.values())}
Iteration = collections.namedtuple("Iteration", "pos clause")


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


def _neighbor(index, pos):
    window = WINDOWS[pos]
    if isinstance(index, ast.Name) and index.id == pos:
        return window[0]
    if (isinstance(index, ast.BinOp) and isinstance(index.left, ast.Name)
            and index.left.id == pos and _lit(index.right)
            and 1 <= index.right.value <= 15):
        if isinstance(index.op, ast.Add):
            return window[index.right.value]
        if isinstance(index.op, ast.Sub):
            return window[-index.right.value]
    return None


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
    """Count distinct arms using each operation or range after eligibility checks."""
    counts = collections.Counter()
    accesses = collections.Counter()
    ranges = collections.Counter()
    divisors = collections.Counter()
    lengths = []
    occupied = set(shared) | ITER_NAMES | {"s", "n", "selector"}
    # A nested default is shared only if it works in three distinct
    # arms. Recount the actual emitted operations after any fallback.
    for _, arm in entries:
        arm.arm(shared, levels=len(POSITIONS))
    levels = 2 if sum(arm.depth >= 2 for _, arm in entries) >= 3 else 1
    for _, arm in entries:
        if levels != len(POSITIONS):
            arm.arm(shared, levels=levels)
        counts.update(sorted(arm.normalizations))
        accesses.update(sorted(arm.subscripts))
        ranges.update(sorted(arm.ranges))
        lengths.append(arm.lengths.copy())
        divisors.update(d for d in arm.lengths if d > 1)
        tree = ast.Module(body=arm.nodes, type_ignores=[])
        occupied.update(_names(tree))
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

    views = {}
    for key, uses in counts.most_common():
        if uses < 3 or len(views) == 31:
            break
        left, op, bias = key
        if left in POSITIONS:
            stem = "first" if op == "==" else "later"
        elif op == "<":
            stem = "below"
        elif op == ">":
            stem = "rising"
        elif bias == ord("0"):
            stem = "decimal" if left == "x" else "paired"
        else:
            stem = "centered"
        views[key] = fresh(stem)
    places = {}
    for key, uses in accesses.most_common():
        if uses < 3 or len(views) + len(places) == 31 or shared.get("table") != "[257]":
            break
        if not key[1] or key in views:
            places[key] = fresh({"i": "slot", "j": "column"}.get(key[0], "bucket"))
    spans = {}
    for (pos, shape), uses in ranges.most_common():
        if uses < 3 or len(spans) == 31:
            break
        if shape.step == 2 and shape.start == 0 and shape.trim == -1 and not shape.inclusive:
            stem = "pairs"
        elif shape.step != 1:
            stem = "strided"
        elif shape.start and shape.trim > 0:
            stem = "inside"
        elif shape.trim > 0:
            stem = "prefix"
        else:
            stem = "tail"
        spans[pos, shape] = fresh(stem)
    # Each quotient replaces one use of the underlying length. Count
    # the remaining direct reads separately to avoid unused declarations.
    named = [d for d, uses in divisors.most_common() if uses >= 3][:31]
    extents = {}
    if len(named) < 31 and sum(c[1] > sum(c[d] for d in named) for c in lengths) >= 3:
        extents[1] = fresh("length")
    for d in named:
        extents[d] = fresh("middle" if d == 2 else "groups")
    return views, spans, places, extents, levels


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


def _divisibility(test):
    if not (isinstance(test, ast.Compare) and len(test.ops) == 1
            and isinstance(test.ops[0], ast.Eq) and _lit(test.comparators[0], 0)
            and isinstance(test.left, ast.BinOp) and isinstance(test.left.op, ast.Mod)
            and isinstance(test.left.left, ast.Name)):
        return None
    d = test.left.right
    if isinstance(d, ast.Name) or (_lit(d) and d.value >= 0):
        return test.left.left, d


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


def _scaled_result(nodes, progress):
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


class DispatchArm(Emitter):
    def __init__(self, task, nodes):
        super().__init__(task, _computed_result(_guarded_truth(nodes)))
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
        self.places = {}
        self.subscripts = set()
        self.spans = {}
        self.ranges = set()
        self.window = set()
        self.digits = {id(node): plan for i, node in enumerate(self.nodes)
                       if (plan := _digit_iteration(self.nodes, i))}
        self.division_result = _division_result(self.nodes)
        self.digit_reads = {}
        self.progress = {}
        self.step_result = None
        # A pre-read of v already has the result's initial zero. Its
        # subsequent assignments (including a reset) stay in the arm.
        self.hoisted.discard("v")
        self.named_init = self.named_decl = None
        if self.named_ret != "v":
            self.named_ret = None

    def arm(self, shared, views=None, spans=None, places=None, moduli=None, extents=None,
            levels=len(POSITIONS), digit_source=None):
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
        self.digit_uses = set()
        self.depth = 0
        self.lengths.clear()
        self.normalizations.clear()
        self.subscripts.clear()
        self.ranges.clear()
        self.window.clear()
        if not self.numeric and (packed := self._pack_result()):
            return packed
        if plan := _bisection(self.nodes, shared):
            last, mid, lo, hi, test = plan
            head = "bisect last" if last else "bisect"
            begin = "" if _lit(lo, 0) else self.expr(lo) + ".."
            end = self.operand(hi, LEVEL[ast.Add], False)
            return f"{head} {mid}={begin}{end}:{self.expr(test)}"
        self.omit = {st for st, name, init in _initial_bindings(self.nodes)
                     if shared.get(name) == init}
        self.progress = {id(st): plan for i, st in enumerate(self.nodes)
                         if id(st) not in self.digits and (plan := _progression(self.nodes, i, shared))}
        if plan := _scaled_result(self.nodes, self.progress):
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

    def _pack_result(self):
        """Match the exact expression tree; never reassociate a checked sum."""
        if len(self.nodes) != 3:
            return None
        init, loop, ret = self.nodes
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
            return f"pack {value.left.right.value}{header}{suffix}:{self.expr(value.right)}"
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

    def _byte_alias(self, expr):
        if self.numeric:
            return None
        for pos, clause in reversed(self.implicit):
            if isinstance(clause, ByteFor):
                # Here the old binding is the byte, even if it was named i.
                if isinstance(expr, ast.Name) and expr.id == clause.var:
                    return WINDOWS[pos][0]
                continue
            if (isinstance(clause, IndexedFor) and isinstance(expr, ast.Name)
                    and expr.id == clause.elem):
                return WINDOWS[pos][0]
            if (isinstance(expr, ast.Subscript) and isinstance(expr.value, ast.Name)
                    and expr.value.id == "s"):
                if self.anchor is not None and _lit(expr.slice):
                    return WINDOWS[pos].get(expr.slice.value - self.anchor)
                alias = _neighbor(expr.slice, pos)
                if alias:
                    return alias
        return None

    def _nonnegative_index(self, pos):
        clause = next(c for p, c in self.implicit if p == pos)
        # A live counter can be changed anywhere in its body, including
        # before this use. Counted clauses have no such writes.
        return (isinstance(clause, IndexedFor) or
                isinstance(clause, ForRange) and _lit(clause.init) and clause.init.value >= 0
                and not _name_uses(clause.body, pos)[0])

    def _view_key(self, n):
        if not self.implicit or self.numeric:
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
        if isinstance(n, ast.BinOp) and n in self.digit_reads:
            return ATOM
        if self._extent_key(n) in self.extents:
            return ATOM
        key = self._view_key(n)
        if key not in self.views:
            return super().level(n)
        return UNARY if self._negated_view(n, key) else ATOM

    @staticmethod
    def _negated_view(n, key):
        return (isinstance(n, ast.Compare) and
                (isinstance(n.ops[0], (ast.NotEq, ast.GtE)) or
                 isinstance(n.ops[0], ast.Gt) and key[1] == "=="))

    def _index_key(self, index):
        """Keep each position distinct from the byte at that position."""
        alias = self._position(index) or self._byte_alias(index)
        if alias:
            return (alias, "", 0)
        key = self._view_key(index)
        return key if key and key[1] == "-" else None

    def expr(self, n, signed_head=False):
        if isinstance(n, ast.BinOp) and n in self.digit_reads:
            return self.digit_reads[n]
        if (pair := _divisibility(n)) and n.left not in self.digit_reads:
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
            access = self._index_key(n.slice)
            if access:
                self.subscripts.add(access)
                if access in self.places:
                    return self.places[access]
        key = self._view_key(n)
        if key is not None:
            self.normalizations.add(key)
            if key in self.views:
                if self._negated_view(n, key):
                    return "!" + self.views[key]
                return self.views[key]
        alias = self._byte_alias(n)
        if alias:
            self.window.add(alias)
            return alias
        if isinstance(n, ast.BoolOp) and isinstance(n.op, ast.Or):
            members = _membership_pattern(n.values)
            if members and all(32 <= k < 127 and k not in (34, 92, 123, 125) for k in members):
                return self.expr(n.values[0].left) + ' in "' + "".join(map(chr, members)) + '"'
        if isinstance(n, ast.BoolOp) and isinstance(n.op, ast.And) and len(n.values) > 2:
            # Keep the left-to-right prefix, including its short circuit.
            pair = n.values[-2:]
            span = _contains_pattern(pair)
            if span and isinstance(span[0], ast.Name):
                joined = ast.BoolOp(op=ast.And(), values=pair)
                return "&&".join([*(self.operand(v, LEVEL[ast.And], True) for v in n.values[:-2]),
                                  self.expr(joined)])
        return super().expr(n, signed_head)

    def _range_suffix(self, c, live):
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
            self.ranges.add((c.var, shape))
            return " " + self.spans.get((c.var, shape), text)
        # An explicit upper endpoint replaces the extent. A minus after
        # the dots always subtracts from that extent, never another name.
        if not default and (trim >= 0 or not (isinstance(bound, ast.Name)
                                              or _lit(bound) and bound.value >= 0)):
            return None
        start = c.init
        if not (literal or isinstance(start, ast.Name)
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
        suffix = self._range_suffix(c, live)
        return None if suffix is None else (suffix, binding)

    def _enter(self, binding):
        self.implicit.append(binding)
        self.depth = max(self.depth, len(self.implicit))

    def _reduction_text(self, n, projection=None):
        n = _private_squares(n, self.nodes)
        head = self._reduction_head(n)
        if head == n.kind and head.isidentifier() and isinstance(n.tail, (Square, AbsE)):
            head += ".square" if isinstance(n.tail, Square) else ".abs"
            n = n._replace(tail=n.tail[0])
        outer = len(self.implicit)
        # Only the remaining headers and the final body are in scope.
        # Original, unmaterialized clause bodies are analysis metadata.
        headers = [c._replace(body=[]) for c in n.clauses]
        pair_base = None
        try:
            for i, clause in enumerate(n.clauses):
                region = [*headers[i+1:], n.guard, *n.pre, n.tail, projection]
                byte_result = i == 0 and n.kind == "find" and isinstance(clause, ByteFor)
                each = None if byte_result else self._each(clause, region)
                if each is None:
                    head += (" for " if i else " ") + self._loop_head(clause)
                else:
                    suffix, binding = each
                    if (i == 0 and isinstance(clause, ForRange)
                            and (not suffix or suffix.strip() in self.spans.values())):
                        pair_base = clause
                    pair = _relative_pair(pair_base, clause) if i == 1 and pair_base else None
                    head += " " + pair if pair else (" for" if i else "") + suffix
                    self._enter(binding)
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
            text = self._reduction_tail(n, head)
            return text if projection is None else text + " -> " + self.expr(projection)
        finally:
            del self.implicit[outer:]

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
                block = self.block(body, loop=True, tail=tail)
        finally:
            self.scopes.pop()
            self.implicit.pop()
        if not block.startswith((":", " {")):
            block = ":" + block[1:] if tail else " {" + block[1:] + "}"
        return keyword + suffix + block

    def _scaled_text(self, clause, live, kind, expr):
        head = kind + (" while" if live else "")
        each = self._each(clause, clause.body, live=live)
        if each:
            suffix, binding = each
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
            op = " mod " if rem else " over "
            rhs = expr.right
            divisor = (self.moduli[rhs.value] if rem and _lit(rhs) and rhs.value in self.moduli
                       else self.expr(rhs))
            return head + op + divisor + ":" + self.expr(expr.left.right)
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
            header += ", " + self.expr(cond)
        if step != 1:
            header += f" by {step}"
        self.scopes.append({name})
        try:
            block = self.block(body, loop=True, tail=tail)
        finally:
            self.scopes.pop()
        if block.startswith((" by=", " by+", " by-", " by*", " by/", " by%", " by ")):
            block = " {" + block[1:] + "}"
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
            rows = self._rows(loop.body[:-1], False, tail=True)
            self.scopes.pop()
            return header + ":" + " ".join(rows)
        finally:
            self.scopes.pop()
            del self.implicit[outer:]

    def _digit_text(self, operation, source):
        self.digit_uses.add(source)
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
                prefix = "" if guard is None else self.operand(guard, LEVEL[ast.And], False) + "&&"
                if kind == "find":
                    miss = self.expr(self.nodes[-1].value)
                    if miss != "-1":
                        kind += f"({miss})"
                binding = f"inout {name}" if name in self.scopes[0] else f"{name}={self.expr(decl.value)}"
                head = f"{kind} {binding} {direction} {self.expr(bound)}"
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
                return f"while {self.expr(value)}/={self.expr(divisor)} exactly"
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
            clause = f"{stem}s{width} {digit}={source}"
            body = n.body[:-1]
            self.digit_reads = dict.fromkeys(reads, digit)
            try:
                block = self.block(body, loop=True, tail=tail)
                if block.startswith((":", " {")):
                    self.digit_uses.add(source)
                    if source == self.digit_source:
                        clause = f"{stem}s{width} {digit}"
                return "for " + clause + block
            finally:
                self.digit_reads = {}
        if isinstance(n, Rotation):
            return f"{n.left}, {n.right}={n.right}, {self.expr(n.value)}"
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


def dispatch(entries, numeric, moduli=None):
    """Group sorted (manifest index, arm) pairs into exact contiguous runs."""
    if (not entries or any(arm.numeric != numeric for _, arm in entries)
            or any(a >= b for (a, _), (b, _) in zip(entries, entries[1:]))):
        raise ValueError("expected increasing keys with the same input type")
    sig = "run_num(selector, n)" if numeric else "run_txt(selector, s: ArgView)"
    shared = _common_locals([arm for _, arm in entries])
    rows = [f"dispatch {sig} -> v {{"]
    zero = []
    for name, init in shared.items():
        if init.startswith(" ="):
            rows.append("  var " + name + init)
        elif name != "v":
            zero.append(name + init)
    if zero:
        rows.append("  var " + ", ".join(zero))
    views, spans, places, extents, levels = _shared_iteration(entries, shared)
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
                rows.append(f"  digits of {name}")
    for divisor, name in extents.items():
        rows.append(f"  view {name} = #s" + ("" if divisor == 1 else f" / {divisor}"))
    rendered = {i: arm.arm(shared, views, spans, places, moduli, extents, levels, digit_source)
                for i, arm in entries}
    used = {key[0] for key in (*views, *places)}
    used.update(right for _, _, right in views if isinstance(right, str))
    for _, arm in entries:
        used.update(arm.window)
    for pos in POSITIONS[:levels]:
        window = WINDOWS[pos]
        names = {pos, *window.values()}
        if numeric:
            rows.append(f"  each {pos} = n")
        else:
            used.add(window[0])
            radius = max(abs(i) for i, name in window.items() if name in used)
            slots = [window[i] if window[i] in used else "_" for i in range(-radius, radius + 1)]
            pattern = "[" + ", ".join(slots) + "]" if radius else window[0]
            rows.append(f"  each {pos}, {pattern} = s")
        for (left, op, right), name in views.items():
            if left in names:
                rows.append(f"  view {name} = {left} {op} {right}")
        for key, name in places.items():
            if key[0] in names:
                rows.append(f"  view {name} = table[{views.get(key, key[0])}]")
        for (owner, shape), name in spans.items():
            if owner == pos:
                rows.append(f"  span {name} = " + _span_text(shape, "n" if numeric else "#s"))
    kernels = {}
    for _, run in itertools.groupby(enumerate(entries), key=lambda p: p[1][0] - p[0]):
        group = [pair for _, pair in run]
        ranged = len(group) > 1
        if ranged:
            rows.append(f"  {group[0][0]}..={group[-1][0]} {{")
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
    numbers, num = dispatch(groups[True], True, moduli)
    texts, txt = dispatch(groups[False], False, moduli)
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
  for i in 2usize..arg_count() {{
    let a = arg_view(i) else {{ return }}
    let value = if number {{
      let vn = a.parse_int().unwrap_or(0)
      run_num(k, vn)
    }} else {{
      run_txt(k, a)
    }}
    output.write_int_line(value)?
  }}
  output.flush()?
}}"""


def files():
    declarations, _ = _suite()
    return {"suite.swt": "\n\n".join([HEAD, *declarations, driver()]) + "\n"}


def build(folder, tools):
    step([
        str(tools / TOOL), "build", "suite.swt", "--release", "--strip",
        "--forbid-unsafe", "--no-cache", "-o", ARTIFACT,
    ], cwd=folder, timeout=180)
    return [ARTIFACT]
