"""Sweat Language Index adapter: shared trees as compact, safe one-line kernels.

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
position. Loops may use a single nested control as their body. A fresh integer initialized with literal zero uses ``var name``.
Single-statement bodies and ``++``/``--`` use the same checked operations and
canonical formatting as their longer forms. A top-level ``name = len(s)``
cache read at most three times is inlined as direct ``s.size`` reads (the
``ArgView`` parameter is immutable, so the reads are identical and a counted
loop still snapshots its bound once); caches read more often stay.

Sweat 1.1.5 canonical rewrites (each is generic and rule-checked):

* Polymorphic short signatures: a text kernel is ``q{index} s = ...``
  (no ``: Arg`` annotation) and the numeric form is ``q{index} n = ...``.
  A non-``pub`` short function with an unannotated parameter is inferred
  at its call site, so ``s`` takes ``ArgView`` and ``n`` takes ``Int``
  from the driver's sole call in the matching ``match`` arm; no other
  call site constrains either parameter. ``HEAD`` therefore imports
  ``arg_count``/``arg_view`` without the ``ArgView as Arg`` alias.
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

Sweat 1.1.5 V2 canonical rewrites (each generic and rule-checked):

* Direct byte iteration ``for x in s``: a counted loop over ``len(s)``
  whose first statement binds ``x = s[i]`` and which never reads ``i``
  again becomes ``for x in s`` over the remaining body (the tree name
  ``x`` is kept). When the index is used again it becomes indexed
  iteration ``for i,x in s`` (compact comma, as in short functions).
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

Sweat 1.1.5 V3 canonical rewrites (each generic and rule-checked):

* Prefix length ``#s``: ``len(s)`` and an inlined ``len(s)`` cache read
  emit as ``#s`` -- on ``ArgView`` this is exactly ``s.size`` (``Int``),
  with the same counted-loop snapshot and bounds-elision proofs.
* Named zero-initialized result: a kernel whose accumulator is declared
  ``var name`` (literal zero, top level, never hoisted, never a loop
  variable) and returned as the final expression drops both the
  declaration and the tail read, and declares ``->name=`` instead. The
  named variable is bound at entry with value zero, exactly where
  ``var name`` initialized it, and the implicit tail returns it, so
  every assignment, ``return`` and read keeps its meaning.

Sweat 1.1.5 V6 canonical rewrites (each generic and rule-checked):

* Reduction expressions: a top-level accumulator declaration (zero, or
  an entry-safe initializer for ``max``) immediately followed by one
  loop whose body ends in the accumulator update (``v++``/``v += 1``
  under an optional guard for ``count``, ``v += E`` for ``sum``,
  ``v max= E`` for ``max(seed)``), nested loops flattened into chained
  clauses, and a final ``return v``, becomes the single reduction
  expression ``sum``/``count``/``max(seed)`` with the pre-update body
  statements kept verbatim and the update operand as the tail. The
  accumulator name must have no other store or load anywhere in the
  kernel, so no iteration, evaluation order, or trap changes: the
  parser desugars reductions to the same checked loops, compound
  assignments, and bounds checks.
* Ternary conditional: a block ending ``if G { return A } return B``
  (or the ``else`` form) becomes ``return G?A:B``, and
  ``if G { v = A } else { v = B }`` becomes ``v = G?A:B``. The
  condition and branches evaluate in exactly the original order.
* Checked absolute value: ``if E < 0 { v -= E } else { v += E }``
  (and the mirrored ``>`` form) becomes ``v += E.abs()``. ``E`` is
  AST-identical in all three places and is evaluated once, exactly
  as the checked comparison evaluated it first; ``Int.abs()`` traps
  on ``Int.min`` exactly like the original subtraction.
* Containment: ``E >= LO && E <= HI`` becomes ``E in LO..=HI`` (and
  ``E >= LO && E < HI`` becomes ``E in LO..HI``) when both comparisons
  share the identical left operand ``E``. The desugaring binds ``E``
  once, so evaluation order, short-circuiting, and every trap are
  preserved.
* Driver dispatch: kernels are called from one-line short dispatch
  functions ``run_num(k: Int, n: Int) = match k {...}`` and ``run_txt(k: Int, s: ArgView) = match k
  {...}`` instead of two inline matches in ``main``; the catalogue
  interface (96 kernels, answers, and I/O) is unchanged.
* Tail-of-scope ``:`` bodies: a control statement (``if``/``while``/
  ``for``) that is the final statement of its enclosing short-function,
  ``:`` or ``{}`` scope and has a multi-statement body emits
  ``header:stmt stmt`` instead of ``header {stmt stmt}``. The colon
  body runs to the end of the enclosing scope (the closing brace or
  the end of the kernel line), which is exactly the braced statements;
  an ``if`` then-body stops before ``else`` as the grammar requires.

Sweat 1.1.5 V4 canonical rewrites (each generic and rule-checked):

* Every loop emits the ``for pat = iter`` spelling (``for i=#s``,
  ``for x=s``, ``for i,x=s``, ``for i=1..=n``), the same AST node as
  ``for pat in iter``, and every short kernel emits a tight ``=``
  (``q8 n=...`` like ``q0 n->v=...``).
* Named result initializer: when the returned accumulator's first
  top-level binding is a simple entry-safe initializer instead of
  literal zero -- an integer literal, the numeric parameter ``n``, or
  the length ``#s`` -- and the name is never read before that binding,
  the kernel declares ``->name=init:`` instead of ``->name=``. The
  named variable is bound at entry with exactly that initializer
  (``n`` and ``s`` are never assigned in a kernel tree, and on the
  driver's ``ArgView`` ``#s`` is the ``Int`` ``s.size``), so every
  later assignment, ``return`` and read keeps its meaning.

The driver borrows argv through ``ArgView`` to avoid copying text. An invalid
or missing selector exits without output. Separate numeric and text loops
dispatch with ``match`` so only numeric inputs are parsed, once per input
(defaulting to zero on a parse error). A 1024-byte ``StackBufWriter`` batches
output to reduce write calls. It flushes when full and on successful exit;
a panic can discard earlier lines still in the buffer.

Build with the documented ``sweat build --release --strip`` mode. The
additional ``--forbid-unsafe`` enforces safe source and ``--no-cache``
ensures a fresh build. Neither selects a code generation optimization.

The supported trees have integer variables and Boolean conditions. Invalid
bindings and reads of undeclared names are rejected. ``VERSION``,
``REVISION`` and ``DIGEST`` stay blank until a compiler release supporting
the emitted syntax and APIs is published.
"""
from __future__ import annotations

import ast
import collections
import copy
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

def _names(n, ctx=None):
    return set() if n is None else {
        x.id for x in ast.walk(n)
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


def _deep_nodes(node):
    if isinstance(node, (ForRange, ByteFor, IndexedFor, MinMaxAssign,
                         ast.AST)):
        yield node
        for child in ast.iter_child_nodes(node):
            yield from _deep_nodes(child)
        if isinstance(node, ast.AST):
            for f in node._fields:
                v = getattr(node, f)
                if isinstance(v, tuple) and hasattr(v, "_fields"):
                    yield from _deep_nodes(v)
                elif isinstance(v, list):
                    for item in v:
                        if isinstance(item, tuple) and hasattr(item, "_fields"):
                            yield from _deep_nodes(item)
    elif isinstance(node, (list, tuple)):
        for child in node:
            yield from _deep_nodes(child)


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
    if isinstance(node, (ForRange, ByteFor, IndexedFor, MinMaxAssign)):
        return node._replace(**{
            f: _subst_byte(getattr(node, f), var) for f in node._fields})
    if isinstance(node, ast.AST):
        return type(node)(**{
            f: _subst_byte(v, var) for f, v in ast.iter_fields(node)})
    if isinstance(node, list):
        return [_subst_byte(x, var) for x in node]
    return node


def _byte_rewrite(var, init, bound, body, defs):
    """Counted ``len(s)`` loop -> direct byte / indexed loop, when exact."""
    if not (_lit(init, 0) and _bound_is_len_s(bound, defs)):
        return None
    first = body[0] if body else None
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
        used = any(isinstance(x, ast.Name) and x.id == var
                   and isinstance(x.ctx, ast.Load)
                   for st in rest for x in _deep_nodes(st))
        used = used or any(isinstance(x, MinMaxAssign)
                           and isinstance(x.target, ast.Name)
                           and x.target.id == var
                           for st in rest for x in _deep_nodes(st))
        if used:
            return IndexedFor(var, elem, rest)
        return ByteFor(elem, rest)
    # `i` read solely as `s[i]`: substitute the byte value for the index.
    bad = False
    for st in body:
        for x in _deep_nodes(st):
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

    def loads_ok(node, in_slice=False):
        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) \
                and node.value.id == "s" and isinstance(node.slice, ast.Name) \
                and node.slice.id == var:
            return loads_ok(node.value, in_slice)
        if isinstance(node, ast.Name) and node.id == var \
                and isinstance(node.ctx, ast.Load):
            return in_slice
        if isinstance(node, (ForRange, ByteFor, IndexedFor, MinMaxAssign,
                             ast.AST)):
            return all(loads_ok(c, in_slice) for c in ast.iter_child_nodes(node))
        return True

    if all(loads_ok(st) for st in body):
        return ByteFor(var, _subst_byte(body, var))
    return None



# --- V6 canonical rewrites: ternary, abs, reductions ---

def _abs_rewrite(test, body, orelse):
    """``if E < 0 { v -= E } else { v += E }`` (or the mirrored ``>``)
    becomes ``v += E.abs()``. ``E`` must be AST-identical everywhere."""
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
            if not st.orelse and len(st.body) == 2:
                # ``if G { x += E1; if G2 { x += E2 } }`` merges to
                # ``if G x += E1 + (G2 ? E2 : 0)`` (same merge the
                # while-sum rewrite applies to its tail): neither term
                # mentions x, and the ternary keeps E2 short-circuited
                # behind G2 exactly as the nested ``if`` did.
                a1, inner = st.body
                if isinstance(a1, ast.AugAssign) and type(a1.op) is ast.Add \
                        and isinstance(a1.target, ast.Name) \
                        and isinstance(inner, ast.If) and not inner.orelse \
                        and len(inner.body) == 1 \
                        and isinstance(inner.body[0], ast.AugAssign) \
                        and type(inner.body[0].op) is ast.Add \
                        and isinstance(inner.body[0].target, ast.Name) \
                        and inner.body[0].target.id == a1.target.id \
                        and a1.target.id not in _names(a1.value) \
                        and a1.target.id not in _names(inner.body[0].value) \
                        and a1.target.id not in _names(inner.test):
                    merged = ast.AugAssign(
                        target=a1.target, op=ast.Add(),
                        value=ast.BinOp(left=a1.value, op=ast.Add(),
                                        right=Tern(inner.test,
                                                   inner.body[0].value,
                                                   ast.Constant(0))))
                    out[i] = ast.If(test=st.test, body=[merged], orelse=[])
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
    """Innermost loop body -> (kind, guard, pre, tail) or None."""
    guard = None
    if len(body) == 1 and isinstance(body[0], ast.If) and not body[0].orelse:
        guard, body = body[0].test, body[0].body
    elif body and isinstance(body[-1], ast.If) and not body[-1].orelse \
            and len(body[-1].body) == 1:
        guard = body[-1].test
        body = body[:-1] + body[-1].body
    if not body:
        return None
    last = body[-1]
    if isinstance(last, ast.AugAssign) and isinstance(last.target, ast.Name) \
            and last.target.id == name and isinstance(last.op, ast.Add):
        if _lit(last.value, 1):
            if guard is not None and not body[:-1]:
                # `if G v++` with no pre-statements is `count ...: G`.
                return ("count", None, [], guard, False)
            return ("count", guard, body[:-1], ast.Constant(True), False)
        if name in _names(last.value):
            return None
        return ("sum", guard, body[:-1], last.value, False)
    if isinstance(last, ast.AugAssign) and isinstance(last.target, ast.Name) \
            and last.target.id == name and isinstance(last.op, ast.Sub):
        if _lit(last.value, 1):
            return ("count", guard, body[:-1], ast.Constant(True), True)
        if name in _names(last.value):
            return None
        return ("sum", guard, body[:-1], last.value, True)
    if isinstance(last, MinMaxAssign) and isinstance(last.target, ast.Name) \
            and last.target.id == name and not last.is_min:
        if name in _names(last.value):
            return None
        return ("max", guard, body[:-1], last.value, False)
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
        return ("count", [loop], None, [], allred, False)
    if j not in _names(upd.value):
        return ("sum", [loop], None, [], Tern(allred, upd.value, ast.Constant(0)), False)
    return None


def _hoisted_match(body, name):
    """Accumulator update mid-body with trailing statements that store
    nothing the guard or tail reads: the update becomes the reduction
    tail and the trailing statements move into the body prefix.
    ``v -= E`` forms come back negated (``init - sum`` / ``init - count``)."""
    for k, st in enumerate(body):
        guard, upd = None, st
        if isinstance(st, ast.If) and not st.orelse and len(st.body) == 1:
            guard, upd = st.test, st.body[0]
        kind, tail, neg = None, None, False
        if isinstance(upd, ast.AugAssign) and isinstance(upd.target, ast.Name) \
                and upd.target.id == name:
            if isinstance(upd.op, ast.Add) and _lit(upd.value, 1):
                kind, tail = "count", ast.Constant(True)
            elif isinstance(upd.op, ast.Add):
                kind, tail = "sum", upd.value
            elif isinstance(upd.op, ast.Sub) and _lit(upd.value, 1):
                kind, tail, neg = "count", ast.Constant(True), True
            elif isinstance(upd.op, ast.Sub):
                kind, tail, neg = "sum", upd.value, True
        elif isinstance(upd, MinMaxAssign) and isinstance(upd.target, ast.Name) \
                and upd.target.id == name and not upd.is_min:
            kind, tail = "max", upd.value
        if kind is None or name in _names(tail):
            continue
        trailing = body[k + 1:]
        read_vars = _names(guard) | _names(tail)
        stores = set()
        for tstmt in trailing:
            for node in _walk_nodes(tstmt):
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                    stores.add(node.id)
                elif isinstance(node, (ast.Assign, ast.AugAssign, MinMaxAssign)):
                    tgt = node.targets[0] if isinstance(node, ast.Assign) else node.target
                    if isinstance(tgt, ast.Subscript) and isinstance(tgt.value, ast.Name):
                        stores.add(tgt.value.id)
                elif isinstance(node, (ForRange, ByteFor)):
                    stores.add(node.var)
                elif isinstance(node, IndexedFor):
                    stores.update((node.index, node.elem))
        if stores & read_vars:
            continue
        pre = list(body[:k]) + list(trailing)
        if kind == "count" and guard is not None and not pre:
            return ("count", None, [], guard, True)
        return (kind, guard, pre, tail, neg)
    return None



def _materialize(stmts, guard, tail):
    """Replace ``acc2 = INIT; LOOP(acc2 += ...)`` statement pairs inside
    a reduction body prefix with ``acc2 = INIT + (reduction)`` (or the
    seeded ``max`` / negated forms). Same-position evaluation, so INIT
    needs no entry-safety proof; later reads of ``acc2`` are kept."""
    out = []
    i = 0
    while i < len(stmts):
        replaced = None
        for has_decl in (True, False):
            if has_decl:
                if i + 1 >= len(stmts):
                    continue
                decl, loop = stmts[i], stmts[i + 1]
                if not (isinstance(decl, ast.Assign) and len(decl.targets) == 1
                        and isinstance(decl.targets[0], ast.Name)):
                    continue
                name = decl.targets[0].id
            else:
                decl, loop = None, stmts[i]
                # Accumulator candidate: an update target inside the loop.
                name = None
                if isinstance(loop, (ForRange, ByteFor, IndexedFor)):
                    for node in _walk_nodes(loop):
                        if isinstance(node, (ast.AugAssign, MinMaxAssign)) \
                                and isinstance(node.target, ast.Name):
                            name = node.target.id
                            break
                if name is None:
                    continue
            if name in ("n", "s", "table") or not isinstance(
                    loop, (ForRange, ByteFor, IndexedFor)):
                continue
            matched = _loop_match(loop, name)
            if matched is None:
                continue
            kind2, clauses2, guard2, pre2, tail2, neg2 = matched
            allowed = set()
            for node in _walk_nodes(loop):
                if isinstance(node, (ast.AugAssign, MinMaxAssign)) \
                        and isinstance(node.target, ast.Name) \
                        and node.target.id == name:
                    allowed.add(id(node.target))
            if decl is not None:
                allowed.add(id(decl.targets[0]))
            # No use of acc2 before the pair; no other store anywhere.
            uses_before = any(
                isinstance(node, ast.Name) and node.id == name
                for st in stmts[:i] for node in _walk_nodes(st))
            if uses_before:
                continue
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
            if not stores_ok:
                continue
            seed2 = None
            if kind2 == "max":
                seed2 = decl.value if decl is not None else ast.Constant(0)
            red2 = Reduction(kind2, clauses2, guard2, pre2, tail2, seed2)
            if neg2:
                init2 = decl.value if decl is not None else ast.Constant(0)
                value2 = ast.BinOp(left=init2, op=ast.Sub(), right=red2)
            elif kind2 in ("sum", "count") and decl is not None \
                    and not _lit(decl.value, 0):
                value2 = ast.BinOp(left=decl.value, op=ast.Add(), right=red2)
            else:
                value2 = red2
            replaced = (ast.Assign(
                targets=[ast.Name(id=name, ctx=ast.Store())], value=value2),
                2 if has_decl else 1)
            break
        if replaced is not None:
            out.append(replaced[0])
            i += replaced[1]
        else:
            out.append(stmts[i])
            i += 1
    return out



def _inside_hoisted_match(body, name):
    """Update inside ``if G { ... upd ... trail }`` where ``trail``
    stores nothing ``G`` or the tail reads: trail moves into the
    prefix under the same guard, update becomes the reduction tail."""
    for k, st in enumerate(body):
        if not (isinstance(st, ast.If) and not st.orelse and st.body):
            continue
        for u, upd in enumerate(st.body):
            kind, tail, neg = None, None, False
            if isinstance(upd, ast.AugAssign) and isinstance(upd.target, ast.Name) \
                    and upd.target.id == name:
                if isinstance(upd.op, ast.Add) and _lit(upd.value, 1):
                    kind, tail = "count", ast.Constant(True)
                elif isinstance(upd.op, ast.Add):
                    kind, tail = "sum", upd.value
                elif isinstance(upd.op, ast.Sub) and _lit(upd.value, 1):
                    kind, tail, neg = "count", ast.Constant(True), True
                elif isinstance(upd.op, ast.Sub):
                    kind, tail, neg = "sum", upd.value, True
            elif isinstance(upd, MinMaxAssign) and isinstance(upd.target, ast.Name) \
                    and upd.target.id == name and not upd.is_min:
                kind, tail = "max", upd.value
            if kind is None or name in _names(tail):
                continue
            trail = st.body[u + 1:]
            read_vars = _names(st.test) | _names(tail)
            stores = set()
            for tstmt in list(trail) + list(body[k + 1:]):
                for node in _walk_nodes(tstmt):
                    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                        stores.add(node.id)
                    elif isinstance(node, (ast.Assign, ast.AugAssign, MinMaxAssign)):
                        tgt = node.targets[0] if isinstance(node, ast.Assign) else node.target
                        if isinstance(tgt, ast.Subscript) and isinstance(tgt.value, ast.Name):
                            stores.add(tgt.value.id)
            if stores & read_vars:
                continue
            inner_pre = list(st.body[:u]) + list(trail)
            pre = list(body[:k])
            if inner_pre:
                pre.append(ast.If(test=st.test, body=inner_pre, orelse=[]))
            pre += list(body[k + 1:])
            if kind == "count" and not pre:
                return ("count", None, [], st.test, neg)
            return (kind, st.test, pre, tail, neg)
    return None


def _loop_match(loop, name):
    clauses, body = [loop], loop.body
    while len(body) == 1 and isinstance(body[0], (ForRange, ByteFor, IndexedFor)):
        clauses.append(body[0])
        body = body[0].body
    if len(clauses) == 1:
        prefixed = _prefix_match(loop, body, name)
        if prefixed is not None:
            return prefixed
    matched = _match_update(body, name)
    if matched is not None:
        kind, guard, pre, tail, neg = matched
        return kind, clauses, guard, _materialize(pre, guard, tail), tail, neg
    hoisted = _hoisted_match(body, name)
    if hoisted is None:
        return None
    kind, guard, pre, tail, neg = hoisted
    return kind, clauses, guard, _materialize(pre, guard, tail), tail, neg


def _walk_nodes(n):
    """Every AST/namedtuple node under ``n`` (loops are namedtuples)."""
    yield n
    if isinstance(n, ast.AST):
        for c in ast.iter_child_nodes(n):
            yield from _walk_nodes(c)
        for f in n._fields:
            v = getattr(n, f)
            if isinstance(v, tuple) and hasattr(v, "_fields"):
                yield from _walk_nodes(v)
            elif isinstance(v, list):
                for item in v:
                    if isinstance(item, tuple) and hasattr(item, "_fields"):
                        yield from _walk_nodes(item)
    elif isinstance(n, tuple) and hasattr(n, "_fields"):
        for f in n._fields:
            v = getattr(n, f)
            if isinstance(v, list):
                for item in v:
                    yield from _walk_nodes(item)
            elif isinstance(v, (ast.AST, tuple)):
                yield from _walk_nodes(v)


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
    if len(stmts) != 3 and len(body) != 3:
        pass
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
    proved = _same_ast(init, bound) or (_lit(init, 0) and (_lit(bound) or _is_len_s(bound)))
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
    inner = ForRange(j, init, bound, False, [], 1)
    anyred = Reduction("any", [inner], None, [], _negate(p_expr), None)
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


def _apply_ternary(ss):
    """Apply `_ternary_rewrite` to a statement list and nested blocks.
    Runs after the walk (byte-loop rewrites included) so ternary nodes
    never hide loop-header reads from those analyses."""
    ss = _ternary_rewrite(ss)
    for i, st in enumerate(ss):
        if isinstance(st, ast.If):
            st.body = _apply_ternary(st.body)
            st.orelse = _apply_ternary(st.orelse)
        elif isinstance(st, ast.While):
            st.body = _apply_ternary(st.body)
            st.orelse = _apply_ternary(st.orelse)
        elif isinstance(st, (ForRange, ByteFor, IndexedFor)):
            ss[i] = st._replace(body=_apply_ternary(st.body))
    return ss



def _table_zero_drop(ss):
    """Drop ``for i in A..B { table[i] = 0 }`` after the
    ``table = [0] * 257`` declaration when no intervening statement
    stores into ``table[A..B)``: ``var table[257]`` is already
    zero-filled, so the loop only rewrites zeros with zeros."""
    out = []
    for i, st in enumerate(ss):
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
            matched = _loop_match(loop, name)
            if matched is None:
                continue
            kind, clauses, guard, pre, tail, neg = matched
            decl, decl_idx = None, -1
            for d in range(i):
                st = ss[d]
                if isinstance(st, ast.Assign) and len(st.targets) == 1 \
                        and isinstance(st.targets[0], ast.Name) \
                        and st.targets[0].id == name:
                    decl, decl_idx = st, d
                    break
            if decl is not None and not _entry_safe(decl.value):
                continue
            allowed_ret = {id(node) for node in _walk_nodes(ret.value)
                           if isinstance(node, ast.Name) and node.id == name}
            allowed = set(allowed_ret)
            for node in _walk_nodes(loop):
                if isinstance(node, (ast.AugAssign, MinMaxAssign)) \
                        and isinstance(node.target, ast.Name) \
                        and node.target.id == name:
                    allowed.add(id(node.target))
            if decl is not None:
                allowed.add(id(decl.targets[0]))
            if not _acc_allowed(ss, name, allowed):
                continue
            seed = None
            if kind == "max":
                seed = decl.value if decl is not None else ast.Constant(0)
            red = Reduction(kind, clauses, guard, pre, tail, seed)
            if neg:
                init = decl.value if decl is not None else ast.Constant(0)
                repl = ast.BinOp(left=init, op=ast.Sub(), right=red)
            elif kind in ("sum", "count") and decl is not None \
                    and not _lit(decl.value, 0):
                repl = ast.BinOp(left=decl.value, op=ast.Add(), right=red)
            else:
                repl = red
            loop_stores = {node.id for node in _walk_nodes(loop)
                           if isinstance(node, ast.Name)
                           and isinstance(node.ctx, ast.Store)}
            for clause in clauses:
                if isinstance(clause, IndexedFor):
                    loop_stores.update((clause.index, clause.elem))
                else:
                    loop_stores.add(clause.var)
            loop_stores.discard(name)
            subst_unsafe = bool((_names(ret.value) - {name}) & loop_stores)
            if len(allowed_ret) == 1 and not subst_unsafe:
                new_ret = ast.Return(_subst(ret.value, name, repl))
                out = ss[:i] + [new_ret] + ss[i + 2:]
            else:
                # Accumulator read several times in the return expression:
                # materialize it once instead of duplicating the reduction.
                assign = ast.Assign(
                    targets=[ast.Name(id=name, ctx=ast.Store())], value=repl)
                out = ss[:i] + [assign, ret] + ss[i + 2:]
            if decl_idx >= 0:
                del out[decl_idx]
            return out
    return None


def _border_rewrite(ss):
    """Descending prefix search -> ``max(0) k=1..INIT: all i=0..k ? k : 0``.

    Shape: ``[size = len(s)] k = size-1; while k > 0 { i = 0;
    while i < k && P { i++ } if i == k { return k } k-- } return 0``.
    The largest matching ``k`` is the first found descending, and is
    exactly the maximum over all checked ``k``."""
    for d in range(len(ss) - 2):
        decl, wh, ret = ss[d], ss[d + 1], ss[d + 2]
        if len(ss) != d + 3:
            continue
        if not (isinstance(decl, ast.Assign) and len(decl.targets) == 1
                and isinstance(decl.targets[0], ast.Name)
                and isinstance(wh, ast.While) and not wh.orelse
                and isinstance(ret, ast.Return) and _lit(ret.value, 0)):
            continue
        k = decl.targets[0].id
        init = decl.value
        if not (isinstance(init, ast.BinOp) and isinstance(init.op, ast.Sub)
                and _lit(init.right, 1)):
            continue
        left = init.left
        if _is_len_s(left):
            pass
        elif isinstance(left, ast.Name) and any(
                isinstance(st, ast.Assign) and len(st.targets) == 1
                and isinstance(st.targets[0], ast.Name)
                and st.targets[0].id == left.id and _is_len_s(st.value)
                for st in ss[:d]):
            pass
        else:
            continue
        if not (isinstance(wh.test, ast.Compare) and len(wh.test.ops) == 1
                and isinstance(wh.test.ops[0], ast.Gt)
                and isinstance(wh.test.left, ast.Name) and wh.test.left.id == k
                and _lit(wh.test.comparators[0], 0)):
            continue
        body = wh.body
        if len(body) != 4:
            continue
        idecl, iwh, ifst, kdec = body
        if not (isinstance(idecl, ast.Assign) and len(idecl.targets) == 1
                and isinstance(idecl.targets[0], ast.Name) and _lit(idecl.value, 0)
                and isinstance(iwh, ast.While) and not iwh.orelse
                and isinstance(ifst, ast.If) and not ifst.orelse and len(ifst.body) == 1
                and isinstance(ifst.body[0], ast.Return)
                and isinstance(ifst.body[0].value, ast.Name)
                and ifst.body[0].value.id == k
                and isinstance(kdec, ast.AugAssign) and isinstance(kdec.op, ast.Sub)
                and isinstance(kdec.target, ast.Name) and kdec.target.id == k
                and _lit(kdec.value, 1)):
            continue
        i = idecl.targets[0].id
        if i == k:
            continue
        test = iwh.test
        if not (isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And)
                and len(test.values) >= 2):
            continue
        head = test.values[0]
        if not (isinstance(head, ast.Compare) and len(head.ops) == 1
                and isinstance(head.ops[0], ast.Lt)
                and isinstance(head.left, ast.Name) and head.left.id == i
                and isinstance(head.comparators[0], ast.Name)
                and head.comparators[0].id == k):
            continue
        rest = test.values[1:]
        p_expr = rest[0] if len(rest) == 1 else ast.BoolOp(op=ast.And(), values=rest)
        if not (len(iwh.body) == 1 and isinstance(iwh.body[0], ast.AugAssign)
                and isinstance(iwh.body[0].target, ast.Name)
                and iwh.body[0].target.id == i
                and isinstance(iwh.body[0].op, ast.Add) and _lit(iwh.body[0].value, 1)
                and isinstance(ifst.test, ast.Compare) and len(ifst.test.ops) == 1
                and isinstance(ifst.test.ops[0], ast.Eq)
                and isinstance(ifst.test.left, ast.Name) and ifst.test.left.id == i
                and isinstance(ifst.test.comparators[0], ast.Name)
                and ifst.test.comparators[0].id == k):
            continue
        inner = ForRange(i, ast.Constant(0), ast.Name(id=k, ctx=ast.Load()), False, [], 1)
        allred = Reduction("all", [inner], None, [], p_expr, None)
        tail = Tern(allred, ast.Name(id=k, ctx=ast.Load()), ast.Constant(0))
        outer = ForRange(k, ast.Constant(1), init, True, [], 1)
        red = Reduction("max", [outer], None, [], tail, ast.Constant(0))
        return ss[:d] + [ast.Return(red)]
    return None



def _while_bound(p_var, test):
    """Monotone while-test -> (range_hi, negated_test) or None.
    ``p < B`` ranges to ``B``. Nonlinear tests (``p*p <= B``) are NOT
    rewritten: ranging to ``B`` would change O(sqrt(B)) to O(B) and
    evaluate ``p*p`` past the first failing value, changing overflow
    trap behavior. Requires a nonnegative constant start at the caller."""
    if not (isinstance(test, ast.Compare) and len(test.ops) == 1):
        return None
    left, op, right = test.left, test.ops[0], test.comparators[0]
    if isinstance(left, ast.Name) and left.id == p_var and isinstance(op, ast.Lt):
        return right, _negate(test), False
    return None


def _while_all_rewrite(ss):
    """``p = INIT; while P(p) { if G { return A } p++ } return B`` ->
    ``return all p=INIT..HI: NEG(P) || NEG(G) ? B : A``."""
    for i in range(1, len(ss) - 1):
        decl, wh, ret = ss[i - 1], ss[i], ss[i + 1]
        if not (isinstance(decl, ast.Assign) and len(decl.targets) == 1
                and isinstance(decl.targets[0], ast.Name)
                and _lit(decl.value) and decl.value.value >= 0
                and isinstance(wh, ast.While) and not wh.orelse
                and isinstance(ret, ast.Return) and ret.value is not None):
            continue
        p_var, init = decl.targets[0].id, decl.value
        bound = _while_bound(p_var, wh.test)
        if bound is None:
            continue
        hi, neg_test, inclusive = bound
        if len(wh.body) != 2:
            continue
        guard_stmt, inc = wh.body
        if not (isinstance(guard_stmt, ast.If) and not guard_stmt.orelse
                and len(guard_stmt.body) == 1
                and isinstance(guard_stmt.body[0], ast.Return)
                and isinstance(inc, ast.AugAssign) and isinstance(inc.op, ast.Add)
                and isinstance(inc.target, ast.Name) and inc.target.id == p_var
                and _lit(inc.value, 1)):
            continue
        a_value = guard_stmt.body[0].value
        if a_value is None or p_var in _names(a_value) or p_var in _names(ret.value):
            continue
        clause = ForRange(p_var, init, hi, inclusive, [], 1)
        tail = ast.BoolOp(op=ast.Or(), values=[neg_test, _negate(guard_stmt.test)])
        red = Reduction("all", [clause], None, [], tail, None)
        return ss[:i - 1] + [ast.Return(Tern(red, ret.value, a_value))] + ss[i + 2:]
    return None


def _while_sum_rewrite(ss):
    """``i = INIT; while P(i) { if G { acc += E1 [if G2 { acc += E2 }] }
    i++ }`` -> ``sum i=INIT..HI if P && G: E1 [+ (G2 ? E2 : 0)]``."""
    for i in range(1, len(ss) - 1):
        wh, ret = ss[i], ss[i + 1]
        if not (isinstance(wh, ast.While) and not wh.orelse
                and isinstance(ret, ast.Return)
                and isinstance(ret.value, ast.Name)):
            continue
        acc = ret.value.id
        if acc in ("n", "s", "table"):
            continue
        if len(wh.body) != 2:
            continue
        if_stmt, inc = wh.body
        if not (isinstance(if_stmt, ast.If) and not if_stmt.orelse
                and 1 <= len(if_stmt.body) <= 2
                and isinstance(inc, ast.AugAssign) and isinstance(inc.op, ast.Add)
                and isinstance(inc.target, ast.Name)):
            continue
        i_var = inc.target.id
        if not _lit(inc.value, 1):
            continue
        bound = _while_bound(i_var, wh.test)
        if bound is None:
            continue
        hi, _neg_t, inclusive = bound
        decl, decl_idx = None, -1
        init = None
        for d in range(i):
            st = ss[d]
            if isinstance(st, ast.Assign) and len(st.targets) == 1 \
                    and isinstance(st.targets[0], ast.Name) \
                    and st.targets[0].id == i_var:
                decl, decl_idx, init = st, d, st.value
                break
        if init is None or not _lit(init) or init.value < 0:
            continue
        inner = if_stmt.body
        if not (isinstance(inner[0], ast.AugAssign) and isinstance(inner[0].op, ast.Add)
                and isinstance(inner[0].target, ast.Name)
                and inner[0].target.id == acc):
            continue
        e1 = inner[0].value
        if acc in _names(e1):
            continue
        tail = e1
        if len(inner) == 2:
            second = inner[1]
            if not (isinstance(second, ast.If) and not second.orelse
                    and len(second.body) == 1
                    and isinstance(second.body[0], ast.AugAssign)
                    and isinstance(second.body[0].op, ast.Add)
                    and isinstance(second.body[0].target, ast.Name)
                    and second.body[0].target.id == acc
                    and acc not in _names(second.body[0].value)):
                continue
            tail = ast.BinOp(left=e1, op=ast.Add(),
                             right=Tern(second.test, second.body[0].value,
                                        ast.Constant(0)))
        allowed = {id(ret.value), id(inner[0].target)}
        if len(inner) == 2:
            allowed.add(id(inner[1].body[0].target))
        acc_decl_idx = -1
        for d in range(i):
            st = ss[d]
            if isinstance(st, ast.Assign) and len(st.targets) == 1 \
                    and isinstance(st.targets[0], ast.Name) \
                    and st.targets[0].id == acc:
                if not _lit(st.value, 0):
                    allowed = None
                    break
                acc_decl_idx = d
                allowed.add(id(st.targets[0]))
                break
        if allowed is None or not _acc_allowed(ss, acc, allowed):
            continue
        guard = ast.BoolOp(op=ast.And(), values=[wh.test, if_stmt.test])
        red = Reduction("sum", [ForRange(i_var, init, hi, inclusive, [], 1)],
                        guard, [], tail, None)
        out = ss[:i] + [ast.Return(red)] + ss[i + 2:]
        for drop in sorted((decl_idx, acc_decl_idx), reverse=True):
            if drop >= 0:
                del out[drop]
        return out
    return None



def _while_steps_rewrite(ss):
    """Two-pointer loop -> counted ``sum`` over the step count.

    ``while L <= R { pre; if G { pre1; acc += E1; L++ }
    else { pre2; acc += E2; R-- } }`` with ``L = 0`` and ``R = LEN-1``
    runs exactly ``LEN`` iterations (``R-L`` drops by one each step),
    so it becomes ``sum i=0..LEN: pre; if G { pre1; L++ }
    else { pre2; R-- } G?E1:E2``."""
    for i in range(len(ss) - 1):
        wh, ret = ss[i], ss[i + 1]
        if not (isinstance(wh, ast.While) and not wh.orelse
                and isinstance(ret, ast.Return)
                and isinstance(ret.value, ast.Name)):
            continue
        acc = ret.value.id
        if acc in ("n", "s", "table"):
            continue
        test = wh.test
        if not (isinstance(test, ast.Compare) and len(test.ops) == 1
                and isinstance(test.ops[0], ast.LtE)
                and isinstance(test.left, ast.Name)
                and isinstance(test.comparators[0], ast.Name)):
            continue
        lo_name, hi_name = test.left.id, test.comparators[0].id
        if len(wh.body) < 2:
            continue
        if_stmt = wh.body[-1]
        if not (isinstance(if_stmt, ast.If) and if_stmt.body and if_stmt.orelse):
            continue
        branches = []
        ok = True
        for branch, inc_var, inc_op in ((if_stmt.body, lo_name, ast.Add),
                                        (if_stmt.orelse, hi_name, ast.Sub)):
            last = branch[-1]
            if not (isinstance(last, ast.AugAssign) and isinstance(last.op, inc_op)
                    and isinstance(last.target, ast.Name)
                    and last.target.id == inc_var and _lit(last.value, 1)):
                ok = False
                break
            upd = branch[-2] if len(branch) >= 2 else None
            if not (isinstance(upd, ast.AugAssign) and isinstance(upd.op, ast.Add)
                    and isinstance(upd.target, ast.Name)
                    and upd.target.id == acc and acc not in _names(upd.value)):
                ok = False
                break
            branches.append((list(branch[:-2]), upd.value))
        if not ok:
            continue
        (pre1, e1), (pre2, e2) = branches
        # L = 0 and R = LEN-1 declarations before the loop.
        lo_decl = hi_decl = None
        for st in ss[:i]:
            if isinstance(st, ast.Assign) and len(st.targets) == 1 \
                    and isinstance(st.targets[0], ast.Name) \
                    and st.targets[0].id in (lo_name, hi_name):
                if st.targets[0].id == lo_name and _lit(st.value, 0):
                    lo_decl = st
                elif st.targets[0].id == hi_name and isinstance(st.value, ast.BinOp) \
                        and isinstance(st.value.op, ast.Sub) and _lit(st.value.right, 1):
                    hi_decl = st
        if lo_decl is None or hi_decl is None:
            continue
        counter = None
        for cand in ("i", "i1", "i2", "i3"):
            if cand not in _names(ast.Module(body=ss, type_ignores=[])):
                counter = cand
                break
        if counter is None:
            continue
        allowed = {id(ret.value)}
        for node in _walk_nodes(wh):
            if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name) \
                    and node.target.id == acc:
                allowed.add(id(node.target))
        acc_decl_idx = -1
        for d, st in enumerate(ss[:i]):
            if isinstance(st, ast.Assign) and len(st.targets) == 1 \
                    and isinstance(st.targets[0], ast.Name) \
                    and st.targets[0].id == acc and _lit(st.value, 0):
                acc_decl_idx = d
                allowed.add(id(st.targets[0]))
                break
        if acc_decl_idx < 0 or not _acc_allowed(ss, acc, allowed):
            continue
        # L/R stores: only the declarations and the branch increments.
        ptr_ok = True
        for node in _walk_nodes(wh):
            if isinstance(node, ast.Name) and node.id in (lo_name, hi_name) \
                    and isinstance(node.ctx, ast.Store):
                if not (isinstance(node, ast.Name) and id(node) in allowed):
                    # branch increments are AugAssign targets in `allowed`
                    # only for acc; check them structurally below.
                    pass
        for branch in (if_stmt.body, if_stmt.orelse):
            for st in branch[:-2]:
                if _names(st) & {lo_name, hi_name} and any(
                        isinstance(n, ast.Name) and n.ctx.__class__ is ast.Store
                        for n in _walk_nodes(st)):
                    # pre-branch stores to L/R would break the step proof
                    for n in _walk_nodes(st):
                        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store) \
                                and n.id in (lo_name, hi_name):
                            ptr_ok = False
        if not ptr_ok:
            continue
        new_if = ast.If(test=if_stmt.test,
                        body=pre1 + [ast.AugAssign(
                            target=ast.Name(id=lo_name, ctx=ast.Store()),
                            op=ast.Add(), value=ast.Constant(1))],
                        orelse=pre2 + [ast.AugAssign(
                            target=ast.Name(id=hi_name, ctx=ast.Store()),
                            op=ast.Sub(), value=ast.Constant(1))])
        pre = list(wh.body[:-1]) + [new_if]
        clause = ForRange(counter, ast.Constant(0), hi_decl.value.left, False, [], 1)
        red = Reduction("sum", [clause], None, pre,
                        Tern(if_stmt.test, e1, e2), None)
        out = ss[:i] + [ast.Return(red)] + ss[i + 2:]
        del out[acc_decl_idx]
        return out
    return None


def _reduction_rewrite(ss, parameter):
    while True:
        rewritten = (_reduction_rewrite_once(ss, parameter) or _any_rewrite_once(ss)
                     or _border_rewrite(ss) or _while_all_rewrite(ss)
                     or _while_sum_rewrite(ss))
        if rewritten is None:
            return ss
        ss = rewritten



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
                byte = (_byte_rewrite(c.var, c.init, bound, walked, defs)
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
                    out.append(_abs_rewrite(st.test, walked_body, walked_orelse)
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

    walked = _apply_ternary(walk(nodes, initial))
    walked = _table_zero_drop(walked)
    parameter = "n" if task is None or task in NUMERIC else "s"
    if task is None:
        parameter = "n"
    return _reduction_rewrite(walked, parameter)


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
        unbound.update(name for name in _names(e, ast.Load) if not visible(name))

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
                walk(st.pre)
                if st.guard is not None:
                    read(st.guard)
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
        elif isinstance(n, ast.AST):
            for child in ast.iter_child_nodes(n):
                walk(child)
            for field in n._fields:
                v = getattr(n, field)
                if isinstance(v, tuple) and hasattr(v, "_fields"):
                    walk(v)
                elif isinstance(v, list):
                    for item in v:
                        if isinstance(item, tuple) and hasattr(item, "_fields"):
                            walk(item)
        elif isinstance(n, tuple) and hasattr(n, "_fields"):
            for f in n._fields:
                v = getattr(n, f)
                if isinstance(v, list):
                    for item in v:
                        walk(item)
                elif isinstance(v, (ast.AST, tuple)):
                    walk(v)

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
        if name in (parameter, "table") or name in self.hoisted:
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
                if _lit(st.value, 0):
                    decl = st
                elif all(name not in _names(before, ast.Load)
                         for before in nodes[:index]):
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
        if sum(1 for st in nodes if st is not decl) < 2:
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
            return cond + "?" + self.expr(n.then) + ":" + self.expr(n.els)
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
        return ("" if self.named_init is not None else "=") + " ".join(rows) if top \
            else (" {" + " ".join(rows) + "}")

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

    def _reduction_text(self, n):
        head = n.kind
        if n.kind == "max" and not _lit(n.seed, 0):
            head += "(" + self.expr(n.seed) + ")"
        text = head + " " + " for ".join(self._loop_head(c) for c in n.clauses)
        if n.guard is not None:
            text += " if " + self.expr(n.guard)
        text += ":"
        clause_vars = set()
        for clause in n.clauses:
            if isinstance(clause, IndexedFor):
                clause_vars.update((clause.index, clause.elem))
            else:
                clause_vars.add(clause.var)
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
            row, rest = "if " + self.expr(n.test) + self.block(n.body, tail=tail), n.orelse
            while len(rest) == 1 and isinstance(rest[0], ast.If):
                inner = rest[0]
                row += " else if " + self.expr(inner.test) + self.block(inner.body, tail=tail)
                rest = inner.orelse
            return row + (" else" + self.block(rest, tail=tail) if rest else "")
        if isinstance(n, ast.While):
            return "while " + self.expr(n.test) + self.block(n.body, loop=True, tail=tail)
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


# --- catalogue interface and canonical typed-inline driver ---

HEAD = """module suite

use std.env (arg_count, arg_view, ArgView)
use std.io (StackBufWriter)"""


def kernels():
    return {
        task: render_kernel(task, body(task), i)
        for i, task in enumerate(TASKS)
    }


def _dispatch(name, sig, indices, arg):
    arms = " ".join([f"{i} {{q{i}({arg})}}" for i in indices] + ["_ {0}"])
    return f"{name}({sig}) = match k {{{arms}}}"


def driver():
    numeric = [i for i, t in enumerate(TASKS) if t in NUMERIC]
    text = [i for i, t in enumerate(TASKS) if t not in NUMERIC]
    return f"""{_dispatch("run_num", "k: Int, n: Int", numeric, "n")}

{_dispatch("run_txt", "k: Int, s: ArgView", text, "s")}

fn main() io fails IoError -> Unit {{
  let selector = arg_view(1usize) else {{ return }}
  let k = selector.parse_int().unwrap_or(-1)
  if k < 0 || k >= {len(TASKS)} {{ return }}
  var output = StackBufWriter.new(1)
  match k {{
    {" | ".join(map(str, numeric))} {{
      for i in 2usize..arg_count() {{
        let a = arg_view(i) else {{ return }}
        let vn = a.parse_int().unwrap_or(0)
        output.write_int_line(run_num(k, vn))?
      }}
    }}
    _ {{
      for i in 2usize..arg_count() {{
        let a = arg_view(i) else {{ return }}
        output.write_int_line(run_txt(k, a))?
      }}
    }}
  }}
  output.flush()?
}}"""


def files():
    return {"suite.swt": "\n\n".join([HEAD, *kernels().values(), driver()]) + "\n"}


def build(folder, tools):
    step([
        str(tools / TOOL), "build", "suite.swt", "--release", "--strip",
        "--forbid-unsafe", "--no-cache", "-o", ARTIFACT,
    ], cwd=folder, timeout=180)
    return [ARTIFACT]
