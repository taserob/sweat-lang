#!/usr/bin/env python3
"""Comprehensive test suite for Sweat Wave 3 (`type-eff-2`):
  1. Generic Trait Bounds, `where` Clauses, Default Trait Methods & Conditional Generic Trait Impls
  2. Effect-Polymorphic Closures, `List` Higher-Order Functions & `[effect E]` User HOFs (with E0801 soundness)
  3. Multi-Shot Algebraic Continuations (`multishot`), Backtracking, Pythagorean Triples, Tree Exploration & Safety
  4. Core Ergonomics: Checked Slice Syntax (`List[T]`/`String`/`Bytes`), Default Struct Field Values,
     Raw Strings & Multiline Triple-Quoted Strings
  5. Zero-Overhead Invariant (`examples/hello --strip` == 840 B x86-64, 792 B AArch64, 0 PT_INTERP)
"""
import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWEAT = os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2"))

PASS = 0
FAIL = 0


def ok(name):
    global PASS
    PASS += 1
    print(f"  [PASS] {name}")


def fail(name, detail=""):
    global FAIL
    FAIL += 1
    print(f"  [FAIL] {name}: {detail}")


def check(cond, name, detail=""):
    if cond:
        ok(name)
    else:
        fail(name, detail)


def run_cmd(cmd, timeout=25):
    return subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )


def build_and_run(td, name, src, expect_rc=0, extra_flags=None, runner=()):
    fpath = os.path.join(td, f"{name}.swt")
    bpath = os.path.join(td, f"{name}.bin")
    with open(fpath, "w") as f:
        f.write(src)
    cmd = [SWEAT, "build", fpath, "--no-cache", "-o", bpath, "--human"] + (extra_flags or [])
    br = run_cmd(cmd)
    if br.returncode != 0:
        return None, bpath, f"build failed (rc={br.returncode}): {br.stderr.strip()}"
    rr = run_cmd([*runner, bpath])
    if expect_rc is not None and rr.returncode != expect_rc:
        return rr, bpath, f"expected rc={expect_rc}, got rc={rr.returncode}; out={rr.stdout!r}; err={rr.stderr!r}"
    return rr, bpath, None


def check_diag(td, name, src, expect_code):
    fpath = os.path.join(td, f"{name}.swt")
    with open(fpath, "w") as f:
        f.write(src)
    r = run_cmd([SWEAT, "check", fpath, "--json"])
    codes = []
    for line in (r.stdout + "\n" + r.stderr).splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
            if "code" in obj:
                codes.append(obj["code"])
        except Exception:
            pass
    check(
        r.returncode != 0 and expect_code in codes,
        f"diag {name} -> {expect_code}",
        f"rc={r.returncode}, codes={codes}, stderr={r.stderr.strip()[:240]}",
    )


def check_literal_ranges(td):
    # A folded unary node can precede its literal in the arena. Preserve
    # signed minima for both node orders and after argument coercion.
    source = """fn narrow(x: I8) -> I8 { x }
fn main() {
  let x: I8 = comptime { 0 - 128 }
  let y: I64 = comptime { -9223372036854775807 - 1 }
  assert narrow(-128) == x
  assert y == -9223372036854775808
}
"""
    _, _, err = build_and_run(td, "folded_minima", source, extra_flags=["--release", "--strip"])
    check(not err, "signed minima survive folding and argument coercion", err)

    source = """fn narrow(x: I8) -> I8 { x }
fn unsigned(x: U32) -> U32 { x }
fn main() {
  let a = narrow(128)
  let b = narrow(-129)
  let c = unsigned(4294967296)
  if a == 300 && a == b && c == 0u32 { return }
}
"""
    path = os.path.join(td, "literal_order.swt")
    with open(path, "w") as f:
        f.write(source)
    r = run_cmd([SWEAT, "check", path, "--json", "--no-cache"])
    errors = [json.loads(line) for line in r.stderr.splitlines() if line.startswith("{")]
    spans = [x["primary"] for x in errors]
    values = [source[s["start"]["byte"]:s["end"]["byte"]] for s in spans]
    check(r.returncode == 1 and [x["code"] for x in errors] == ["E0601"] * 4
          and values == ["128", "129", "4294967296", "300"],
          "late literal diagnostics preserve operand spans and order", r.stderr[:900])
    check_diag(td, "folded_negative_overflow",
               "fn main() { let bad: I8 = comptime { 0 - 129 } }\n", "E0601")


def check_sparse_substitutions(td):
    # Static method templates have no all_fns index of their own. Keep both
    # Self types across sparse symbol IDs, including late instantiations.
    prefix = """struct Left { v: Int }
struct Right { v: Int }
impl Left { fn make[T](x: T, n: Int) -> Self { Self(v: n) } }
impl Right { fn make[T](x: T, n: Int) -> Self { Self(v: n + 1) } }
fn id[T](x: T) -> T { x }
fn filler(x: Int) -> Int {
"""
    prefix += "".join(f"  let _x{i} = x\n" for i in range(4250)) + "  x\n}\n"
    late = prefix + """fn main() {
  assert Left.make(17u8, 4).v == 4
  assert Right.make(false, 4).v == 5
  assert id(filler(9)) == 9
}
"""
    _, _, err = build_and_run(td, "sparse_methods", late, extra_flags=["--release", "--strip"])
    check(not err, "sparse generic methods preserve distinct Self types", err)

    def peak(src):
        path = os.path.join(td, "measure_substs.swt")
        with open(path, "w") as f:
            f.write(src)
        p = run_cmd([SWEAT, "check", path, "--json", "--timings", "--no-cache"])
        assert p.returncode == 0, p.stderr
        return json.loads(p.stdout)["arena_peak_bytes"]

    extra = peak(late) - peak(prefix + "fn main() { assert filler(9) == 9 }\n")
    # A flat table indexed by the last symbol ID costs over 600 KiB here.
    check(extra < 256 * 1024, "late generic calls allocate only used substitution pages",
          f"added {extra} bytes")

    # Four impl parameters plus four associated types fill all eight
    # name/type pairs in a substitution. Force the page directory to grow
    # twice while method bodies using the earlier entries are still pending.
    full = """trait Four {
  type First
  type Second
  type Third
  type Last
  fn last(ref self) -> Self.Last
}
struct Quad[A, B, C, D] { a: A, b: B, c: C, d: D }
impl[A, B, C, D] Four for Quad[A, B, C, D] {
  type First = A
  type Second = B
  type Third = C
  type Last = D
  fn last(ref self) -> Self.Last {
    let _a: Self.First = self.a
    let _b: Self.Second = self.b
    let _c: Self.Third = self.c
    let result: Self.Last = self.d
    result
  }
}
fn main() {
  let q: Quad[Int, U8, Bool, String] = Quad(a: 1, b: 2u8, c: false, d: "hello")
  assert q.last() == "hello"
"""
    full += "".join(f"  let _n{i} = {i}\n" for i in range(1400))
    full += """  let p: Quad[Bool, U16, Int, U32] = Quad(a: false, b: 1u16, c: 3, d: 4u32)
  assert p.last() == 4u32
"""
    full += "".join(f"  let _m{i} = {i}\n" for i in range(3100))
    full += """  let r: Quad[U8, String, U32, Int] = Quad(a: 1u8, b: "s", c: 7u32, d: -4)
  assert r.last() == -4 && q.last() == "hello"
}
"""
    _, _, err = build_and_run(td, "full_substitutions", full, extra_flags=["--release", "--strip"])
    check(not err, "eight substitution entries survive repeated directory growth", err)
    check_diag(td, "wrong_last_type", full.replace("Self.Last = self.d", "Self.Last = self.a"), "E0601")

    # Rebuild both lookup tables repeatedly. Nominal records with the same
    # fields remain distinct, while independently written structural types
    # must resolve to the same Slot. An alias must not replace Slot's args.
    source = """struct Slot[T] { value: T }
type Indirect[T] = Slot[(T, U8)]
fn read[T](ref s: Slot[T]) -> T { s.value }
fn identity[T](x: T) -> T { x }
"""
    for i in range(540):
        source += f"""struct Record{i} {{ n: Int = {i} }}
fn one{i}(s: Indirect[Record{i}]) -> Int {{
  let same: Slot[(Record{i}, U8)] = identity(s)
  let (r, tag) = read(same)
  assert tag == 42u8
  r.n
}}
"""
    source += """fn apply(s: Slot[fn(Int) -> Int]) -> Int { read(s)(1) }
fn bump(x: Int) -> Int { x+1 }
fn main() {
  let s: Slot[fn(Int) -> Int] = Slot(value: bump)
  assert apply(s) == 2
"""
    for i in (539, 0, 1, 254, 255, 256, 510, 511, 512):
        source += f"  assert one{i}(Slot(value: (Record{i}(), 42u8))) == {i}\n"
    source += "}\n"
    _, _, err = build_and_run(td, "mono_growth", source, extra_flags=["--release", "--strip"])
    check(not err, "specializations preserve structural types and aliases across growth", err)
    check_diag(td, "distinct_after_growth", source.replace("one0(Slot(value: (Record0()",
                                                         "one0(Slot(value: (Record1()"), "E0601")


def check_call_borrows(td):
    def expect(name, src, codes=(), spans=None):
        path = os.path.join(td, name + ".swt")
        with open(path, "w") as f:
            f.write(src)
        r = run_cmd([SWEAT, "check", path, "--json", "--no-cache"])
        errors = [d for line in (r.stdout + "\n" + r.stderr).splitlines()
                  if line.startswith("{") and (d := json.loads(line))["severity"] == "error"]
        actual = [e["code"] for e in errors]
        ok = r.returncode == int(bool(codes)) and actual == list(codes)
        if ok and spans:
            def text(span):
                return src[span["start"]["byte"]:span["end"]["byte"]]
            ok = (text(errors[0]["primary"]), text(errors[0]["notes"][0]["span"])) == spans
        check(ok, name, f"rc={r.returncode}, errors={actual[:10]}, {r.stderr[:650]}")

    # Use distinct places across both the inline and spilled parts of the
    # borrow lists. A method receiver and a boxed field each add roots.
    def wide(args, receiver=""):
        params = ", ".join(f"{arg.split()[0]} a{i}: Int" for i, arg in enumerate(args))
        head = "struct Pair { a: Int, b: Int }\n"
        if receiver:
            head += f"impl Pair {{ fn visit({receiver} self, {params}) {{}} }}\n"
        else:
            head += f"fn visit({params}) {{}}\n"
        locals_ = "".join(f"var x{i} = {i}\n" for i in range(len(args)))
        prefix = {"ref": "bx.", "inout": "(inout bx).", "": ""}[receiver]
        return (head + "fn main() {\nvar p = Pair(a: 1, b: 2)\nvar bx = Box.new(p)\n"
                + locals_ + prefix + "visit(" + ", ".join(args) + ")\n}\n")

    writers = [f"inout x{i}" for i in range(200)]
    readers = [f"ref x{i}" for i in range(80)]
    expect("wide_distinct", wide(writers))
    expect("wide_disjoint_fields", wide(writers[:63] + ["inout p.a", "inout p.b"]))
    expect("wide_repeated_reads", wide(["inout p.a"] + ["ref p.b"] * 80))
    for n in (16, 17, 64, 65, 200):
        expect(f"wide_write_{n}", wide(writers[:n-1] + ["inout x0"]), ["E1040"])
    expect("wide_last_pair", wide(writers[:79] + ["inout x78"]), ["E1040"])
    expect("wide_late_reader", wide(["inout p.a"] + readers + ["ref p.a"]), ["E1040"])
    expect("wide_early_reader", wide(["ref p.a"] + writers + ["inout p.a"]), ["E1040"])
    for n in (13, 61, 64):
        # Include cases where the final heap and local roots straddle a boundary.
        args = writers[:n] + ["inout bx.a"]
        expect(f"wide_box_{n}", wide(["inout bx.a"] + args), ["E1040"] * 2)
        expect(f"wide_receiver_{n}", wide(args, "inout"), ["E1040"] * 2)
    expect("wide_read_receiver", wide(writers[:70] + ["inout bx.a"], "ref"), ["E1040"] * 2)
    expect("wide_repeated_writer", wide(["inout x0"] * 200), ["E1040"] * 64)

    # Follow repeated fields and cycles without losing a late Box or IO drop.
    base = """struct Holder { n: Int, inner: Box[Int] }
struct Tree { kids: List[Tree], more: List[Tree], leaf: Box[Int] }
fn visit(tree: Tree, ref n: Int) -> Int { n }
fn see(ref b: Box[Int]) {}
fn main() {
  let h = Box.new(Holder(n: 1, inner: Box.new(2)))
  let t = Tree(kids: List.empty(), more: List.empty(), leaf: Box.new(3))
"""
    expect("recursive_box_first", base + "  let _ = visit(t, ref h.n)\n}\n",
           ["E1040"], ("t", "ref h.n"))
    expect("borrow_own_slot", base + "  see(ref h.inner)\n}\n")
    expect("active_box_priority", base + "  let r = ref h.n\n  see(ref h.inner)\n  assert r == 1\n}\n",
           ["E1048"], ("see(ref h.inner)", "let r = ref h.n"))
    # A summary covers a type, never the result of checking a call. Exercise
    # stack growth, collisions and a late carrier through a recursive type.
    fields = "".join(f"struct Cell{i} {{ x: Int }}\n" for i in range(72))
    fields += "struct Plain { " + ", ".join(f"x{i}: Cell{i}" for i in range(72)) + " }\n"
    fields += """struct Link { next: List[Link], tag: Plain, tail: Option[Box[Int]] }
struct Point { n: Int }
fn plain(ref p: Plain, ref n: Int) {}
fn link(ref t: Link, ref n: Int) {}
fn run(ref p: Plain, ref t: Link, ref h: Box[Point]) {
"""
    calls = "  plain(p, ref h.n)\n" * 100
    expect("repeated_plain_fields", fields + calls + "}\n")
    expect("repeated_late_carrier", fields + calls +
           "  link(t, ref h.n)\n  plain(p, ref h.n)\n  link(t, ref h.n)\n"
           "  let r = ref h.n\n  link(t, ref r)\n  assert r == 1\n}\n",
           ["E1040", "E1040", "E1048"], ("t", "ref h.n"))
    expect("recursive_drop_io", """struct Loud { n: Int }
impl Drop for Loud { fn drop(inout self) io {} }
struct Tree { kids: List[Tree], more: List[Tree], a: Loud, b: Loud }
fn consume(t: Tree) {}
fn main() {}
""", ["E0801"])
    decls = "".join(f"  var x{i} = {i}\n" for i in range(10))
    arms = "".join(f"    {i} {{ ref x{i} }}\n" for i in range(10))
    expect("joined_reference_growth", "fn choose(k: Int) {\n" + decls +
           "  let v = match k {\n" + arms + "    _ { ref x0 }\n  }\n"
           "  x0 = 10\n  x9 = 19\n  assert v >= 0\n}\nfn main() {}\n", ["E1048"] * 2)


def check_match_witnesses(td):
    variants = "enum State { off\n ready\n data(active: Bool, count: Int) }\n"
    cases = (
        ("bool", "Bool", "false { 0 }", "true"),
        ("guard", "Bool", "_ if ready { 1 } true { 0 }", "false"),
        ("option", "Option[Bool]", ".some(true) { 1 } .none { 0 }", ".some(false)"),
        ("payload", "Option[Bool]", ".none { 0 }", ".some(_)"),
        ("tuple", "(Bool, Bool)", "(true, true) { 1 } (false, _) { 0 }", "(true, false)"),
        ("enum", "State", ".off | .data(active: _, count: _) { 0 }", ".ready"),
        ("named", "State", ".off | .ready { 0 } .data(count: _, active: false) { 1 }",
         ".data(active: true, count: _)"),
        ("scalar", "Int", "0 { 0 }", "_"),
        ("long", "Large", ".off { 0 }", "_"),
    )
    for name, ty, arms, pattern in cases:
        path = os.path.join(td, f"match_{name}.swt")
        decl = variants if ty == "State" else ""
        if ty == "Large":
            decl = "enum Large { off\n " + "x" * 200 + " }\n"
        start = decl + f"fn f(x: {ty}, ready: Bool) -> Int {{ match x {{ {arms} "
        end = "} }\nfn main() {}\n"
        with open(path, "w") as f:
            f.write(start + end)
        r = run_cmd([SWEAT, "check", path, "--json"])
        human = run_cmd([SWEAT, "check", path, "--human"])
        diags = [json.loads(line) for line in r.stderr.splitlines()]
        msg = diags[0]["message"] if diags else ""
        fixes = diags[0]["fixes"] if diags else []
        if pattern == "_":
            fixes_ok = fixes == []
        else:
            fixes_ok = (len(fixes) == 1
                        and fixes[0].get("confidence") == "medium"
                        and "add missing `match` arm" in fixes[0].get("title", ""))
        check(r.returncode == human.returncode == 1 and len(diags) == 1
              and diags[0]["code"] == "E0901" and fixes_ok
              and f"`{pattern}`" in msg and "unguarded" in msg and len(msg.encode()) <= 160
              and msg in human.stderr, f"match {name} suggests {pattern} in JSON and text", r.stderr)
        with open(path, "w") as f:
            f.write(start + pattern + " { 2 } " + end)
        fixed = run_cmd([SWEAT, "check", path, "--json"])
        check(fixed.returncode == 0, f"match {name} is exhaustive with {pattern}", fixed.stderr)

    # The analysis budget can be exhausted even with a wildcard. No case is known missing.
    path = os.path.join(td, "match_limit.swt")
    with open(path, "w") as f:
        f.write("fn f(x: (" + ", ".join(["Int"] * 65) + ")) -> Int { match x { _ { 1 } } }\nfn main() {}\n")
    r = run_cmd([SWEAT, "check", path, "--json"])
    check(r.returncode == 1 and "E0901" in r.stderr and "depth limit" in r.stderr
          and "unguarded" not in r.stderr, "match limit reports no spurious case", r.stderr)


def check_pattern_duplicate_bindings(td):
    def errors_for(name, src):
        path = os.path.join(td, f"{name}.swt")
        with open(path, "w") as f:
            f.write(src)
        r = run_cmd([SWEAT, "check", path, "--json"])
        diags = []
        for line in (r.stdout + "\n" + r.stderr).splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                diags.append(json.loads(line))
            except Exception:
                pass
        return r, [d for d in diags if d.get("severity") == "error"]

    duplicate_cases = (
        ("dup_match_tuple", "module dup_match_tuple\nfn f(p: (Int, Int)) -> Int { match p { (x, x) { x + x } } }\nfn main() {}\n"),
        ("dup_let_tuple", "module dup_let_tuple\nfn main() { let (x, x) = (1, 2); let _ = x }\n"),
        ("dup_if_let_tuple", "module dup_if_let_tuple\nfn main() { if let (x, x) = (1, 2) { let _ = x } }\n"),
        ("dup_for_tuple", "module dup_for_tuple\nfn main() { for (x, x) in [(1, 2)] { let _ = x } }\n"),
        ("dup_variant_fields", "module dup_variant_fields\nenum E { a(x: Int, y: Int) }\nfn f(e: E) -> Int { match e { .a(x: v, y: v) { v + v } } }\nfn main() {}\n"),
        ("dup_or_alt", "module dup_or_alt\nfn f(p: (Int, Int)) -> Int { match p { (x, x) | (x, x) { x } } }\nfn main() {}\n"),
        ("dup_nested_or_path", "module dup_nested_or_path\nfn f(p: ((Int, Int), Int)) -> Int { match p { ((x | x), x) { x } } }\nfn main() {}\n"),
    )
    for name, src in duplicate_cases:
        r, errs = errors_for(name, src)
        check(
            r.returncode != 0 and len(errs) == 1
            and errs[0].get("code") == "E0601"
            and "duplicate binding" in errs[0].get("message", ""),
            f"pattern duplicate {name} -> one E0601",
            f"rc={r.returncode}, errors={errs}, stderr={r.stderr.strip()[:240]}",
        )

    r, errs = errors_for(
        "or_type_mismatch",
        "module or_type_mismatch\nfn f(p: (Int, Bool)) -> Int { match p { (x, _) | (_, x) { x } } }\nfn main() {}\n",
    )
    check(
        r.returncode != 0 and len(errs) == 1
        and errs[0].get("code") == "E0601"
        and "same type" in errs[0].get("message", ""),
        "OR pattern alternatives still require matching binding types",
        f"rc={r.returncode}, errors={errs}, stderr={r.stderr.strip()[:240]}",
    )

    _, _, err = build_and_run(td, "pattern_bind_ok", """module pattern_bind_ok
enum E {
  a(v: Int)
  b(v: Int)
}
fn pick(e: E) -> Int {
  match e { .a(v: x) | .b(v: x) { x } }
}
fn either(p: (Int, Int)) -> Int {
  match p {
    (0, x) | (x, 1) { x }
    _ { 0 }
  }
}
fn wild(p: (Int, Int)) -> Int { match p { (_, _) { 7 } } }
fn arms(p: (Int, Int)) -> Int { match p { (x, _) { x } (_, x) { x } } }
fn with_param(x: Int, p: (Int, Int)) -> Int { let (x, _) = p; x + 1 }
fn main() {
  assert pick(E.a(v: 3)) == 3
  assert pick(E.b(v: 4)) == 4
  assert either((0, 5)) == 5
  assert either((2, 1)) == 2
  assert either((2, 2)) == 0
  assert wild((1, 2)) == 7
  assert arms((8, 9)) == 8
  assert with_param(1, (2, 3)) == 3
  let (x, _) = (10, 11)
  let (x, _) = (12, 13)
  assert x == 12
}
""")
    check(err is None, "pattern duplicate check allows wildcards, OR reuse, and distinct scopes", err or "")


def check_trait_solver_limits(td):
    nested = "let w0 = 1\n" + "".join(f"  let w{i} = W(v: w{i - 1})\n" for i in range(1, 41)) + "  emit(w40)"
    _, _, err = build_and_run(td, "deep_conditional_impl", f"""module deep_conditional_impl
use std.io (println)
trait Show {{ fn show(self) -> String }}
impl Show for Int {{ fn show(self) -> String {{ String.from_int(self) }} }}
struct W[T] {{ v: T }}
impl[T: Show] Show for W[T] {{ fn show(self) -> String {{ "(" + self.v.show() + ")" }} }}
fn emit[T: Show](x: T) io {{ println(x.show()) }}
fn main() io {{
  {nested}
}}
""")
    check(err is None, "trait solver proves a 40-level conditional impl chain", err or "")

    path = os.path.join(td, "solver_cycles.swt")
    with open(path, "w") as f:
        f.write("""module solver_cycles
trait Grow { fn g(self) -> Int }
trait Loop { fn l(self) -> Int }
struct W[T] { v: T }
impl[T] Grow for W[T] where W[W[T]]: Grow { fn g(self) -> Int { 1 } }
impl[T] Loop for W[T] where W[T]: Loop { fn l(self) -> Int { 2 } }
fn need_grow[T: Grow](x: T) -> Int { x.g() }
fn need_loop[T: Loop](x: T) -> Int { x.l() }
fn main() {
  let a = need_grow(W.[Int](v: 1))
  let b = need_loop(W.[Int](v: 1))
  assert a + b == 3
}
""")
    r = run_cmd([SWEAT, "check", path, "--json"])
    check(r.returncode == 1 and "exceed the solver limit" in r.stderr
          and "type `W[Int]` does not satisfy trait bound `Loop`" in r.stderr,
          "trait solver reports growing obligations as overflow and cyclic ones as unsatisfied", r.stderr[-600:])

    _, _, err = build_and_run(td, "wide_disjoint_impls", """module wide_disjoint_impls
trait Tag { fn tag(self) -> Int }
struct P[X, Y] { x: X, y: Y }
impl[A, B, C, D, E] Tag for P[(A, B, C), (D, E)] { fn tag(self) -> Int { 1 } }
impl[A, B] Tag for P[Int, (A, B)] { fn tag(self) -> Int { 2 } }
impl[A, B, C, D, E] Tag for P[(A, B), (C, D, E)] { fn tag(self) -> Int { 3 } }
fn main() {
  assert P.[Int, (Int, Bool)](x: 1, y: (2, true)).tag() == 2
}
""")
    check(err is None, "coherence accepts structurally disjoint impls with more than four parameters", err or "")
    check_diag(td, "wide_overlapping_impls", """module wide_overlapping_impls
trait Tag {}
struct P[X, Y] { x: X, y: Y }
impl[A, B, C, D, E] Tag for P[(A, B, C), (D, E)] {}
impl[A, B, C, D, E] Tag for P[(A, B, C), (D, E)] {}
fn main() {}
""", "E0642")


def check_compound_impl_bounds(td):
    definitions = """module bound_cases
trait Has {}
trait Tag {}
trait Other {}
trait Missing {}
effect Ask[T] { fn ask() -> T }
effect Log { fn log() -> Int }
struct Row[effect E] { cb: fn() E -> Int }
struct Constrained[T: Other] { v: T }
trait Key[T] {}
const WIDTH: Int = 2
type Width = Int
type ClosedWrap = Wrap[Width]
trait Relation[A,B] {}
trait FromOther {}
trait Runs[effect E] {}
effect Outer[effect E] { fn run(f: fn() E -> Int) -> Int }
struct Yes { n: Int }
struct No { n: Int }
struct Wrap[T] { v: T }
struct Pair[A,B] { a: A, b: B }
impl Has for (Int, Bool) {}
impl Has for [Int; 2] {}
impl Has for Wrap[Yes] {}
impl Other for Wrap[Yes] {}
impl Key[Int] for No {}
impl Key[Bool] for Yes {}
impl[T] Key[T] for Wrap[T] {}
impl[A,B] Relation[A,B] for Pair[A,B] {}
impl[T: Other] FromOther for Wrap[T] {}
"""
    fixtures = [
        ("tuple", "impl[T: Has] Tag for Pair[T,Int] {}", "impl[U] Tag for Pair[(Int,Bool),U] {}", True),
        ("tuple_order", "impl[T: Has] Tag for Pair[T,Int] {}", "impl[U] Tag for Pair[(Bool,Int),U] {}", False),
        ("array", "impl[T: Has] Tag for Pair[T,Int] {}", "impl[U] Tag for Pair[[Int;2],U] {}", True),
        ("array_length", "impl[T: Has] Tag for Pair[T,Int] {}", "impl[U] Tag for Pair[[Int;3],U] {}", False),
        ("nested", "impl[T: Has] Tag for Pair[T,Yes] {}", "impl[U] Tag for Pair[Wrap[U],U] {}", True),
        ("nested_disjoint", "impl[T: Has] Tag for Pair[T,No] {}", "impl[U] Tag for Pair[Wrap[U],U] {}", False),
        ("where_subject", "impl[T] Tag for Pair[T,Int] where Wrap[T]: Has {}", "impl[U] Tag for Pair[Yes,U] {}", True),
        ("where_subject_disjoint", "impl[T] Tag for Pair[T,Int] where Wrap[T]: Has {}", "impl[U] Tag for Pair[No,U] {}", False),
        ("trait_argument", "impl[T: Key[Bool]] Tag for Pair[T,Int] {}", "impl[U] Tag for Pair[Yes,U] {}", True),
        ("trait_argument_disjoint", "impl[T: Key[Int]] Tag for Pair[T,Int] {}", "impl[U] Tag for Pair[Yes,U] {}", False),
        ("generic_trait", "impl[T] Tag for Pair[T,Bool] where Wrap[T]: Key[T] {}", "impl[U] Tag for Pair[Int,U] {}", True),
        ("generic_trait_disjoint", "impl[T] Tag for Pair[T,Bool] where Wrap[T]: Key[Bool] {}", "impl[U] Tag for Pair[Int,U] {}", False),
        ("free_bounds", "impl[T: Has] Tag for Pair[T,Int] {}", "impl[U: Other] Tag for Pair[U,Int] {}", True),
        ("free_bounds_disjoint", "impl[T: Has] Tag for Pair[T,Int] {}", "impl[U: Missing] Tag for Pair[U,Int] {}", False),
        ("self_where", "impl[T] Tag for Wrap[T] where Self: Key[T] {}", "impl[U] Tag for Wrap[U] {}", True),
        ("self_header", "impl[T] Relation[Self,Bool] for Wrap[T] {}", "impl[U] Relation[Wrap[U],Bool] for Wrap[U] {}", True),
        ("self_header_disjoint", "impl[T] Relation[Self,Bool] for Wrap[T] {}", "impl[U] Relation[Pair[U,U],Bool] for Wrap[U] {}", False),
        ("bounded_nominal_head", "impl[T] Tag for Constrained[T] {}", "impl[U] Tag for Constrained[U] {}", True),
        ("bounded_nominal_disjoint", "impl[T] Tag for Constrained[T] {}", "impl[U: Missing] Tag for Constrained[U] {}", False),
        ("unused_generic_relation", "impl[T: Relation[Int,Yes]] Tag for Wrap[T] {}",
         "impl[U] Tag for Wrap[U] where U: Relation[Int,Yes] {}", True),
        ("unused_conditional_bound", "impl[T: FromOther] Tag for Pair[T,Int] {}",
         "impl[U] Tag for Pair[U,Int] where U: FromOther {}", True),
        ("named_array_length", "impl[T] Tag for Wrap[[T;WIDTH]] {}", "impl[U] Tag for Wrap[[U;2]] {}", True),
        ("named_array_length_disjoint", "impl[T] Tag for Wrap[[T;WIDTH]] {}", "impl[U] Tag for Wrap[[U;3]] {}", False),
        ("dyn_member", "impl[T] Tag for Pair[T,dyn Other] {}", "impl[U] Tag for Pair[U,dyn Other] {}", True),
        ("dyn_member_disjoint", "impl[T] Tag for Pair[T,dyn Other] {}", "impl[U] Tag for Pair[U,dyn Has] {}", False),
        ("integer_alias", "impl[T] Tag for Pair[Int,T] {}", "impl[U] Tag for Pair[I64,U] {}", True),
        ("type_alias", "impl[T] Tag for Pair[Int,T] {}", "impl[U] Tag for Pair[Width,U] {}", True),
        ("closed_alias", "impl[T] Tag for Pair[Wrap[Int],T] {}", "impl[U] Tag for Pair[ClosedWrap,U] {}", True),
        ("unused_generic_bound", "impl[T: Key[Yes]] Tag for Pair[T,Int] {}",
         "impl[U] Tag for Pair[U,Int] where U: Key[Yes] {}", True),
        ("free_argument_disjoint", "impl[T: Key[Bool]] Tag for Pair[T,Int] {}",
         "impl[U] Tag for Pair[U,Int] where U: Key[Int] {}", False),
        ("free_builtin", "impl[T: Ord] Tag for Pair[T,Int] {}", "impl[U: Eq] Tag for Pair[U,Int] {}", True),
        ("free_where", "impl[T] Tag for Pair[T,Int] where T: Has {}", "impl[U] Tag for Pair[U,Int] {}", True),
        ("two_bounds", "impl[T: Has,U: Key[Int]] Tag for Pair[T,U] {}", "impl[V,W] Tag for Pair[V,W] {}", True),
        ("two_bounds_disjoint", "impl[T: Has,U: Key[Int]] Tag for Pair[T,U] {}", "impl[V,W: Missing] Tag for Pair[V,W] {}", False),
        ("open_row", "impl[effect E] Tag for Wrap[fn() E -> Int] {}", "impl[T] Tag for Wrap[fn() io -> T] {}", True),
        ("coupled_rows", "impl[effect E] Tag for Pair[fn() E -> Int,fn() E -> Int] {}",
         "impl[T] Tag for Pair[fn() io -> T,fn() async -> T] {}", False),
        ("independent_rows", "impl[effect E,effect F] Tag for Pair[fn() E -> Int,fn() F -> Int] {}",
         "impl[T] Tag for Pair[fn() io -> T,fn() async -> T] {}", True),
        ("open_rows_both_sides", "impl[effect E] Tag for Wrap[fn() E io -> Int] {}",
         "impl[effect F] Tag for Wrap[fn() F async -> Int] {}", True),
        ("effect_type_argument", "impl[T] Tag for Wrap[fn(T) Ask[T] -> Int] {}", "impl[U] Tag for Wrap[fn(Bool) Ask[Bool] -> U] {}", True),
        ("effect_type_argument_disjoint", "impl[T] Tag for Wrap[fn(T) Ask[T] -> Int] {}",
         "impl[U] Tag for Wrap[fn(Bool) Ask[Int] -> U] {}", False),
        ("effect_type_argument_only", "impl[T] Tag for Wrap[fn() Ask[List[T]] -> Int] {}",
         "impl[U] Tag for Wrap[fn() Ask[List[No]] -> U] {}", True),
        ("reordered_effect_applications", "impl[T] Tag for Wrap[fn(T) Ask[T], Ask[Int] -> Int] {}",
         "impl[U] Tag for Wrap[fn(No) Ask[Int], Ask[No] -> U] {}", True),
        ("positional_row", "impl[effect E] Tag for Pair[Row[E],fn() E -> Int] {}", "impl[T] Tag for Pair[Row[io],fn() io -> T] {}", True),
        ("positional_row_disjoint", "impl[effect E] Tag for Pair[Row[E],fn() E -> Int] {}",
         "impl[T] Tag for Pair[Row[io],fn() async -> T] {}", False),
        ("trait_row_disjoint", "impl[effect E] Key[fn() E -> Int] for Row[E] {}", "impl[T] Key[fn() async -> T] for Row[io] {}", False),
        ("declared_row", "impl[effect E] Runs[E] for Row[E] {}", "impl Runs[io] for Row[io] {}", True),
        ("declared_row_disjoint", "impl[effect E] Runs[E] for Row[E] {}", "impl Runs[async] for Row[io] {}", False),
        ("open_nested_effect", "impl[effect E] Tag for Wrap[fn() Outer[E], E -> Int] {}",
         "impl[T] Tag for Wrap[fn() Outer[io] io -> T] {}", True),
        ("open_nested_effect_disjoint", "impl[effect E] Tag for Wrap[fn() Outer[E], E -> Int] {}",
         "impl[T] Tag for Wrap[fn() Outer[async] io -> T] {}", False),
        ("named_row_layers", "impl[effect E] Tag for Wrap[fn() Log, Outer[Outer[E]] -> Int] {}",
         "impl[T] Tag for Wrap[fn() Outer[Outer[io]], Log -> T] {}", True),
        ("nested_row_shared", "impl[effect E] Tag for Pair[fn() Outer[E] -> Int,Row[E]] {}",
         "impl[T] Tag for Pair[fn() Outer[async] -> T,Row[io]] {}", False),
        ("nested_callback_result", "impl[T] Tag for Wrap[fn() Ask[fn() -> T] -> Bool] {}",
         "impl[U] Tag for Wrap[fn() Ask[fn() -> Yes] -> U] {}", True),
        ("effect_occurs_check", "impl[T] Tag for Pair[T,fn() Ask[T] -> Int] {}", "impl[U] Tag for Pair[U,U] {}", False),
    ]
    for name, left, right, overlap in fixtures:
        for first, second in ((left, right), (right, left)):
            path = os.path.join(td, "bounds_" + name + ".swt")
            with open(path, "w") as f:
                f.write(definitions + first + "\n" + second + "\nfn main() {}\n")
            r = run_cmd([SWEAT, "check", path, "--json"])
            errors = [json.loads(line) for line in r.stderr.splitlines() if line.startswith("{")]
            first_line = len(definitions.splitlines()) + 1
            diagnosed = (len(errors) == 1 and errors[0]["code"] == "E0642"
                         and errors[0]["primary"]["start"]["line"] == first_line + 1
                         and any(note["span"]["start"]["line"] == first_line for note in errors[0]["notes"]))
            check((r.returncode == 1 and diagnosed) if overlap else r.returncode == 0,
                  f"trait overlap for {name}, first declaration {first}", r.stderr)

    # Neither conditional impl alone supplies the shared constructed receiver.
    # Repeated variables also require a finite solution on both sides.
    join_cases = [
        ("complementary", "impl[T,U] Foo for Pair[Wrap[T],U] {}", "impl[V,W] Bar for Pair[V,Wrap[W]] {}", True),
        ("nested", "impl[T,U] Foo for Pair[Wrap[Wrap[T]],U] {}", "impl[V,W] Bar for Pair[V,Wrap[Wrap[W]]] {}", True),
        ("repeated", "impl[T] Foo for Pair[Wrap[T],T] {}", "impl[U] Bar for Pair[Wrap[Wrap[U]],Wrap[U]] {}", True),
        ("recursive", "impl[T] Foo for Pair[Wrap[T],T] {}", "impl[U] Bar for Pair[U,Wrap[U]] {}", False),
        ("fixed", "impl[T] Foo for Pair[Wrap[T],T] {}", "impl[U] Bar for Pair[Wrap[Int],Wrap[U]] {}", False),
        ("distinct_arguments", "impl[T,U] Foo for Pair[Wrap[T],U] {}",
         "impl[V,W] Bar for Pair[V,Wrap[W]] {}", False),
    ]
    for name, left, right, overlaps in join_cases:
        head = definitions + "trait Foo {}\ntrait Bar {}\n" + left + "\n" + right + "\n"
        bounds = ["impl[T:Foo] Relation[Int,Bool] for Wrap[T] {}",
                  "impl[U] Relation[Int,Bool] for Wrap[U] where U:Bar {}"]
        if name == "distinct_arguments":
            bounds[1] = bounds[1].replace("Relation[Int,Bool]", "Relation[Bool,Int]")
        for order in (bounds, bounds[::-1]):
            path = os.path.join(td, "constructed_intersection.swt")
            with open(path, "w") as f:
                f.write(head + "\n".join(order) + "\nfn main() {}")
            r = run_cmd([SWEAT, "check", path, "--json"])
            errors = [json.loads(line) for line in r.stderr.splitlines() if line.startswith("{")]
            first = len(head.splitlines()) + 1
            conflict = (len(errors) == 1 and errors[0]["code"] == "E0642"
                        and errors[0]["message"] == "overlapping trait implementations"
                        and errors[0]["primary"]["start"]["line"] == first + 1
                        and errors[0]["notes"][0]["span"]["start"]["line"] == first)
            check((r.returncode == 1 and conflict) if overlaps else r.returncode == 0,
                  f"constructed intersection {name} with {order[0]} first", r.stderr)

    composed = definitions + """trait Foo {}
trait Bar {}
impl[T,U] Foo for Wrap[Pair[Wrap[T],U]] {}
impl[T,U] Bar for Wrap[Pair[T,Wrap[U]]] {}
impl[T] Tag for Wrap[T] where Wrap[T]:Foo {}
impl[U] Tag for Wrap[U] where Wrap[U]:Bar {}
"""
    check_diag(td, "constructed_where_subject", composed, "E0642")

    triple = definitions + """trait A {}
trait B {}
trait C {}
struct Three[X,Y,Z] { x: X, y: Y, z: Z }
impl[X,Y,Z] A for Three[Wrap[X],Y,Z] {}
impl[X,Y,Z] B for Three[X,Wrap[Y],Z] {}
"""
    for label, third, observed, expected in [
        ("uninstantiated", "impl[X,Y,Z] C for Three[X,Y,Wrap[Z]] {}", "", "overlapping trait implementations"),
        ("instantiated", "impl[X,Y,Z] C for Three[X,Y,Wrap[Z]] {}",
         "fn seen(x:Wrap[Three[Wrap[Int],Wrap[Int],Wrap[Int]]]) {}", "overlapping trait implementations"),
        ("disjoint", "impl[X,Y] C for Three[Bool,X,Wrap[Y]] {}", "", None),
    ]:
        path = os.path.join(td, "triple_intersection.swt")
        with open(path, "w") as f:
            f.write(triple + third + "\nimpl[T:A+B] Tag for Wrap[T] {}\nimpl[U:C] Tag for Wrap[U] {}\n" + observed)
        r = run_cmd([SWEAT, "check", path, "--json"])
        check((r.returncode == 1 and expected in r.stderr) if expected else r.returncode == 0,
              f"three constructed bounds, {label}", r.stderr)

    # Every pair of receiver patterns below can unify in isolation. Their
    # shared substitution either contradicts a constant or requires an
    # infinite type, so no finite receiver implements all three traits.
    impossible = [
        ("Pair[T,T]", "Pair[Int,U]", "Pair[V,Wrap[Int]]"),
        ("Pair[T,Wrap[T]]", "Pair[U,Wrap[Int]]", "Pair[Wrap[Int],V]"),
        ("Pair[Bool,T]", "Pair[U,Wrap[Int]]", "Pair[V,V]"),
        ("Pair[T,Wrap[Int]]", "Pair[U,U]", "Pair[Bool,V]"),
        ("Pair[T,Wrap[Int]]", "Pair[Int,U]", "Pair[V,V]"),
        ("Pair[T,T]", "Pair[U,Wrap[Int]]", "Pair[Bool,V]"),
    ]
    names = definitions + "trait A {}\ntrait B {}\ntrait C {}\n"
    for i, (a, b, c) in enumerate(impossible):
        decls = [f"impl[T] A for {a} {{}}", f"impl[U] B for {b} {{}}", f"impl[V] C for {c} {{}}"]
        for left, right in [("A+B", "C"), ("C", "B+A")]:
            path = os.path.join(td, "joint_disjoint.swt")
            with open(path, "w") as f:
                f.write(names + "\n".join(decls + [f"impl[T:{left}] Tag for Wrap[T] {{}}",
                                                   f"impl[U:{right}] Tag for Wrap[U] {{}}", "fn main() {}"]))
            r = run_cmd([SWEAT, "check", path, "--json"])
            check(r.returncode == 0, f"disjoint three-bound substitution {i}, {left} first", r.stderr)

    cycle = names + """
struct Three[X,Y,Z] { x:X, y:Y, z:Z }
impl[T,U] A for Three[T,T,U] {}
impl[V,W] B for Three[V,W,W] {}
impl[X,Y] C for Three[X,Y,Wrap[X]] {}
"""
    for extra, overlaps in [("", False), ("impl[X] C for Three[X,X,X] {}", True),
                            ("impl C for Three[Bool,Bool,Bool] {}", True)]:
        path = os.path.join(td, "joint_cycle.swt")
        with open(path, "w") as f:
            f.write(cycle + extra + "\nimpl[T:A+B] Tag for Wrap[T] {}\nimpl[U:C] Tag for Wrap[U] {}\nfn main() {}")
        r = run_cmd([SWEAT, "check", path, "--json"])
        check((r.returncode == 1 and "overlapping trait implementations" in r.stderr) if overlaps else r.returncode == 0,
              f"three-bound occurs check with alternate generic provider={overlaps}", r.stderr)

    # More than 128 concrete impls and four independent parameters formerly
    # exhausted the global candidate list before reaching the shared receiver.
    many = ["trait Broad {}", "trait Narrow {}", "trait Flag {}", "struct Four[A,B,C,D] { a:A,b:B,c:C,d:D }"]
    for i in range(144):
        many.extend([f"struct Node{i} {{ n: Int }}", f"impl Broad for Node{i} {{}}"])
    head = "\n".join(many) + "\n"
    left = "impl[A: Broad,B: Broad,C: Broad,D: Broad] Flag for Four[A,B,C,D] {}"
    right = "impl[W: Narrow,X: Narrow,Y: Narrow,Z: Narrow] Flag for Four[W,X,Y,Z] {}"
    for intersects in (False, True):
        source = head + ("impl Narrow for Node143 {}\n" if intersects else "") + left + "\n" + right + "\nfn main() {}"
        path = os.path.join(td, "finite_domains.swt")
        with open(path, "w") as f:
            f.write(source)
        r = run_cmd([SWEAT, "check", path, "--json"])
        check((r.returncode == 1 and '"code":"E0642"' in r.stderr) if intersects else r.returncode == 0,
              f"four bounded variables with 144 concrete candidates, overlap={intersects}", r.stderr)

    # A concrete receiver determines which arguments a parameterized trait can
    # take. The only shared pair in the positive case is the last receiver.
    relations = ["trait Left[A,B] {}", "trait Right[A,B] {}", "trait Flag {}",
                 "struct Pair[A,B] { a: A, b: B }"]
    for i in range(34):
        relations.append(f"struct Subject{i} {{ n: Int }}")
    for i in range(34):
        relations.extend([f"impl Left[Int,Subject{i}] for Subject{i} {{}}",
                          f"impl Right[Int,Subject{(i + 1) % 34}] for Subject{i} {{}}"])
    for intersects in (False, True):
        extra = ["impl Right[Int,Subject33] for Subject33 {}"] if intersects else []
        heads = ["impl[A:Left[Int,B],B] Flag for Pair[A,B] {}",
                 "impl[X,Y] Flag for Pair[X,Y] where X:Right[Int,Y] {}", "fn main() {}"]
        path = os.path.join(td, "argument_domains.swt")
        with open(path, "w") as f:
            f.write("\n".join(relations + extra + heads))
        r = run_cmd([SWEAT, "check", path, "--json"])
        check((r.returncode == 1 and "overlapping trait implementations" in r.stderr) if intersects
              else r.returncode == 0, f"two-argument bounded relation, overlap={intersects}", r.stderr)

    # Each second argument yields the leaf inside List[B]. A candidate only
    # witnesses overlap if both concrete implementations have the same receiver.
    compound = [line.replace("[Int,Subject", "[Int,List[Subject").replace("] for", "]] for")
                if line.startswith("impl") else line for line in relations]
    for overlaps in (False, True):
        extra = ["impl Right[Int,List[Subject33]] for Subject33 {}"] if overlaps else []
        heads = ["impl[A:Left[Int,List[B]],B] Flag for Pair[A,B] {}",
                 "impl[Y,X] Flag for Pair[X,Y] where X:Right[Int,List[Y]] {}", "fn main() {}"]
        path = os.path.join(td, "nested_argument_domains.swt")
        with open(path, "w") as f:
            f.write("\n".join(compound + extra + heads))
        r = run_cmd([SWEAT, "check", path, "--json"])
        check((r.returncode == 1 and "overlapping trait implementations" in r.stderr) if overlaps
              else r.returncode == 0, f"nested trait arguments across 34 receivers, overlap={overlaps}", r.stderr)

    tables = """trait Left[A] {}
trait Right[A] {}
trait Flag {}
struct Pair[A,B] { a:A, b:B }
struct Only { value:Int }
type Boxed[T] = List[T]
type Width = Int
effect Ask[A] { fn get() -> A }
effect Outer[effect E] { fn act() }
"""
    # Compare callback effects as sets. Several Ask instances can supply a
    # candidate. The complete row and all repeated occurrences must still match.
    for left, right, pattern in [
        ("fn() Ask[Int], Ask[Bool] -> Int", "fn() Ask[Int], Ask[$] -> Int", "fn() Ask[Y], Ask[Width] -> Int"),
        ("fn() Outer[Ask[Bool]] -> Int", "fn() Outer[Ask[$]] -> Int", "fn() Outer[Ask[Y]] -> Int"),
        ("fn() fails Bool -> Int", "fn() fails $ -> Int", "fn() fails Y -> Int"),
        ("List[Bool]", "List[$]", "Boxed[Y]"),
    ]:
        for leaf, overlaps in [("Bool", True), ("Only", False)]:
            path = os.path.join(td, "projected_trait_arg.swt")
            with open(path, "w") as f:
                f.write(tables + f"impl Left[{left}] for Only {{}}\nimpl Right[{right.replace('$', leaf)}] for Only {{}}\n"
                        + f"impl[X:Left[{pattern}],Y] Flag for Pair[X,Y] {{}}\n"
                        + f"impl[V,U] Flag for Pair[U,V] where U:Right[{right.replace('$', 'V')}] {{}}\nfn main() {{}}")
            r = run_cmd([SWEAT, "check", path, "--json"])
            check((r.returncode == 1 and "overlapping trait implementations" in r.stderr) if overlaps
                  else r.returncode == 0, f"project {pattern}, shared leaf={overlaps}", r.stderr)

    # The head permits many rows. A concrete trait argument observes the
    # chosen row, including an effect that also appears explicitly in a callback.
    for wrap, left, right, expected in [
        (False, "io", "io", True),
        (False, "io", "async", False),
        (False, "Ask[Width]", "Ask[Bool]", False),
        (True, "fn() async io -> Int", "fn() async -> Int", True),
        (True, "fn() async io -> Int", "fn() Ask[Int] -> Int", False),
    ]:
        param = "A" if wrap else "effect A"
        lhs = "fn() E io -> Int" if wrap else "E"
        rhs = "fn() F -> Int" if wrap else "F"
        src = tables + f"trait L[{param}] {{}}\ntrait R[{param}] {{}}\n" + f"impl L[{left}] for Only {{}}\nimpl R[{right}] for Only {{}}\n"
        src += f"impl[X:L[{lhs}],effect E] Flag for Pair[X,fn() E -> Int] {{}}\n"
        src += f"impl[effect F,U] Flag for Pair[U,fn() F -> Int] where U:R[{rhs}] {{}}\nfn main() {{}}"
        path = os.path.join(td, "predicate_rows.swt")
        with open(path, "w") as f:
            f.write(src)
        r = run_cmd([SWEAT, "check", path, "--json"])
        check((r.returncode == 1 and "overlapping trait implementations" in r.stderr) if expected else r.returncode == 0,
              f"trait predicates constrain the effect row, {left} and {right}", r.stderr)

    check_diag(td, "formal_shadows_closed_alias", tables +
               "impl[Width] Flag for Pair[Width,Width] {}\nimpl[T] Flag for Pair[T,T] {}\nfn main() {}", "E0642")
    check_diag(td, "generic_provider_with_concrete_alternative", tables +
               "impl[T] Left[List[T]] for Pair[T,Int] {}\nimpl Left[List[Bool]] for Only {}\n"
               "impl Right[List[Int]] for Pair[Int,Int] {}\nimpl[X:Left[List[Y]],Y] Flag for Pair[X,Y] {}\n"
               "impl[V,U] Flag for Pair[U,V] where U:Right[List[V]] {}\nfn main() {}", "E0642")

    _, _, err = build_and_run(td, "trait_effect_default", """module trait_args
trait Call[effect E] {
  fn call(ref self, f: fn() E -> Int) E -> Int { f() }
}
struct Holder[effect F] { cb: fn() F -> Int }
impl[effect G] Call[G] for Holder[G] {}
effect A { fn get() -> Int }
effect B { fn get() -> Int }
fn inc() A -> Int { perform A.get() + 1 }
fn takes[T: Call[A]](v: T) -> Int { 3 }
fn main() {
  let h = Holder.[A](cb: inc)
  assert takes(h) == 3
  let r = handle { h.call(inc) } with A { fn get(resume) { resume(11) } }
  assert r == 12
}
""")
    check(err is None, "trait effect default", err)

    _, _, err = build_and_run(td, "nested_effect_bound", """trait Mark {}
struct Wrap[T] { value: T }
struct Carrier[effect E] { cb: fn() E -> Int }
effect Outer[effect E] { fn run(f: fn() E -> Int) -> Int }
effect Get[T] { fn get() -> T }
impl[effect E] Mark for Wrap[fn() Outer[E] -> Int] {}
trait OpenMark {}
impl[effect E] OpenMark for Wrap[fn() Outer[E], E -> Int] {}
fn open_witness[T: OpenMark](v: T) -> Int { 10 }
fn witness[T: Mark](v: T) -> Int { 9 }
fn named() Outer[io] -> Int { 5 }
fn composite() Outer[io] io -> Int { 6 }
fn main() {
  assert witness(Wrap.[fn() Outer[io] -> Int](value: named)) == 9
  assert open_witness(Wrap.[fn() Outer[io] io -> Int](value: composite)) == 10
}
""")
    check(err is None, "nested effect bound", err)

    _, _, err = build_and_run(td, "recursive_signature", """effect Nested { fn combine(x: Bool, f: fn() Other -> Int, n: Int) -> Int }
effect Other { fn fetch(n: Int, f: fn() Nested -> Int) -> Int }
fn other() Other -> Int { 1 }
fn main() {
  let z = handle { perform Nested.combine(true, other, 6) } with Nested {
    fn combine(x, f, n, resume) { if x { resume(n) } else { resume(0) } }
  }
  assert z == 6
}
""")
    check(err is None, "recursive signature", err)

    check_diag(td, "trait_effect_bound_mismatch", definitions +
               "impl Runs[io] for Yes {}\nfn needs[T: Runs[async]](v:T) {}\nfn main() { needs(Yes(n:1)) }", "E0610")
    check_diag(td, "supertrait_contract", definitions +
               "trait Derived: Other {}\nimpl Derived for No {}", "E0610")
    check_diag(td, "trait_where_contract", definitions +
               "trait Accept[T] where T: Other {}\nimpl Accept[No] for Yes {}", "E0610")
    check_diag(td, "trait_formal_bound", definitions +
               "trait Accept[T: Other] {}\nimpl Accept[No] for Yes {}", "E0610")
    check_diag(td, "conditional_trait_formal_bound", definitions + """
trait Accept[T: Other] {}
impl[T] Accept[T] for Wrap[T] {}
fn accepts[T: Accept[No]](v:T) {}
fn use_value(v:Wrap[No]) { accepts(v) }
""", "E0610")
    check_diag(td, "undeclared_trait_effect", definitions +
               "impl[T] Runs[Outer[Undeclared]] for Wrap[T] {}", "E0401")
    check_diag(td, "trait_type_used_as_effect", definitions +
               "impl[T] Runs[T] for Wrap[T] {}", "E0601")
    check_diag(td, "trait_effect_used_as_type", definitions +
               "impl[effect E] Key[E] for Row[E] {}", "E0601")
    check_diag(td, "expanding_effect_signature",
               "effect Grow[T] { fn visit(f: fn() Grow[List[T]] -> Int) -> Int }\n"
               "fn use_it() Grow[Int] -> Int { 1 }", "E0601")
    check_diag(td, "extra_dyn_argument", definitions + "fn use_it(x: dyn Other[Int]) {}", "E0601")
    check_diag(td, "generic_trait_object", definitions + "fn use_it(x: dyn Runs) {}", "E0601")
    check_diag(td, "trait_method_effect_contract", definitions +
               "trait Run[effect E] { fn call(ref self) E -> Int }\n"
               "impl Run[Log] for Yes { fn call(ref self) io -> Int { 2 } }", "E0801")

    _, _, err = build_and_run(td, "row_bound_dispatch", definitions + """impl[effect E] Tag for Pair[fn() E io -> Int,fn() E -> Int] {}
impl[T] Tag for Wrap[fn() Ask[T] -> Int] {}
fn need[T: Tag](v: T) -> Int { 3 }
fn with_io() io -> Int { 4 }
fn pure() -> Int { 5 }
fn asks() Ask[Bool] -> Int { 6 }
fn main() {
  let p = Pair.[fn() io -> Int,fn() -> Int](a: with_io, b: pure)
  assert need(p) == 3
  assert need(Wrap.[fn() Ask[Bool] -> Int](v: asks)) == 3
}
""")
    check(err is None, "trait dispatch solves shared callback rows and infers named effect arguments", err)

    for name, subject in [("concrete", "Yes"), ("conditional", "Wrap[Bool]")]:
        check_diag(td, "wrong_bound_argument_" + name, definitions +
                   f"fn accept[T: Key[Int]](x: T) {{}}\nfn use_it(x: {subject}) {{ accept(x) }}\n", "E0610")

    _, _, err = build_and_run(td, "parameterized_bounds", definitions + """fn accept[T: Key[Bool]](x: T) -> Int { 7 }
fn require_has[T: Has](x: T) -> Int { 9 }
fn main() {
  assert accept(Yes(n: 4)) == 7
  assert accept(Wrap(v: true)) == 7
  assert require_has((3,true)) == 9
  assert require_has([2,4]) == 9
}
""")
    check(err is None, "parameterized trait arguments and structural receivers at generic calls", err)


def has_pt_interp(path):
    with open(path, "rb") as f:
        data = f.read()
    # ELF64 header: e_phoff @ 32 (u64), e_phentsize @ 54 (u16), e_phnum @ 56 (u16)
    e_phoff = int.from_bytes(data[32:40], "little")
    e_phentsize = int.from_bytes(data[54:56], "little")
    e_phnum = int.from_bytes(data[56:58], "little")
    for i in range(e_phnum):
        p_type = int.from_bytes(data[e_phoff + i * e_phentsize : e_phoff + i * e_phentsize + 4], "little")
        if p_type == 3:  # PT_INTERP
            return True
    return False


def main():
    global SWEAT
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=SWEAT)
    args = ap.parse_args()
    SWEAT = os.path.abspath(args.compiler)

    with tempfile.TemporaryDirectory(prefix="sweat_te2_") as td:
        # =====================================================================
        print("\n=== 1. Trait Bounds, `where` Clauses, Default Trait Methods & Conditional Generic Impls ===")
        # =====================================================================
        traits_src = r'''
use std.io (println)
use std.rt (heap_live_count)

trait Measure {
  fn raw(ref self) -> Int;
  fn doubled(ref self) -> Int {
    self.raw() * 2
  }
  fn plus_offset(ref self, off: Int) -> Int {
    self.doubled() + off
  }
}

struct Meter { n: Int }
impl Measure for Meter {
  fn raw(ref self) -> Int { self.n }
}

struct CustomMeter { n: Int }
impl Measure for CustomMeter {
  fn raw(ref self) -> Int { self.n }
  fn doubled(ref self) -> Int { self.n * 10 }
}

struct Score { v: Int }
impl Eq for Score {
  fn eq(ref self, ref other: Score) -> Bool { self.v == other.v }
}
impl Ord for Score {
  fn cmp(ref self, ref other: Score) -> Int { self.v - other.v }
}
impl Debug for Score {
  fn debug(ref self) -> String { "Score(" + self.v.debug() + ")" }
}

struct Wrapper[T] { val: T }
impl[T: Debug] Debug for Wrapper[T] {
  fn debug(ref self) -> String { "W(" + self.val.debug() + ")" }
}
impl[T: Measure] Measure for Wrapper[T] {
  fn raw(ref self) -> Int { self.val.raw() + 1 }
}

struct Boxed[T] { inner: T }
impl[T] Debug for Boxed[T] where T: Debug {
  fn debug(ref self) -> String { "B(" + self.inner.debug() + ")" }
}

@derive(Eq, Debug)
struct Point { x: Int, y: Int }

fn clamp_max[T: Ord](a: T, b: T) -> T {
  if a > b { a } else { b }
}

fn show_eq[T: Eq + Debug](a: T, b: T) -> String {
  if a == b {
    "same:" + a.debug()
  } else {
    a.debug() + "!=" + b.debug()
  }
}

fn check_where[T, U](x: T, y: U) -> String
where T: Eq + Hash, U: Debug {
  let h = x.hash()
  if x == x && h != 0u64 {
    y.debug()
  } else {
    "zero:" + y.debug()
  }
}

fn measure_twice[T: Measure](ref x: T) -> Int {
  x.doubled() + x.plus_offset(3)
}

fn dbg_any[T: Debug](ref x: T) -> String {
  x.debug()
}

fn dyn_measure(m: dyn Measure) -> Int {
  m.doubled() + m.plus_offset(5)
}

fn run_tests() {
  assert clamp_max(10, 42) == 42
  assert clamp_max("apple", "banana") == "banana"
  assert clamp_max("zebra", "ant") == "zebra"
  assert clamp_max(Score(v: 10), Score(v: 25)).debug() == "Score(25)"

  assert show_eq(7, 7) == "same:7"
  assert show_eq(1, 2) == "1!=2"
  assert show_eq(Point(x: 1, y: 2), Point(x: 1, y: 2)) == "same:Point(x: 1, y: 2)"
  assert check_where("hello", Point(x: 3, y: 4)) == "Point(x: 3, y: 4)"

  let m = Meter(n: 5)
  assert m.raw() == 5 && m.doubled() == 10 && m.plus_offset(3) == 13
  assert measure_twice(m) == 23

  let cm = CustomMeter(n: 5)
  assert cm.doubled() == 50 && cm.plus_offset(3) == 53
  assert measure_twice(cm) == 103
  assert dyn_measure(ref m) == 25
  assert dyn_measure(ref cm) == 105

  let w1 = Wrapper(val: 99)
  assert w1.debug() == "W(99)" && dbg_any(w1) == "W(99)"
  let w2 = Wrapper(val: Wrapper(val: "hi"))
  assert w2.debug() == "W(W(hi))" && dbg_any(w2) == "W(W(hi))"
  let b1 = Boxed(inner: Score(v: 7))
  assert b1.debug() == "B(Score(7))"

  let wm = Wrapper(val: Meter(n: 4))
  assert wm.raw() == 5 && wm.doubled() == 10 && wm.plus_offset(1) == 11
}

fn main() io {
  run_tests()
  assert heap_live_count() == 0
  println("traits-ok")
}
'''
        for tag, flags in [("opt", []), ("no-opt", ["--no-opt"])]:
            r, _, err = build_and_run(td, f"traits_{tag}", traits_src, extra_flags=flags)
            check(err is None and r.stdout.strip() == "traits-ok", f"Bounds, where, default trait methods & conditional impls (0 leaks) [{tag}]", err or r.stdout)

        check_compound_impl_bounds(td)
        check_trait_solver_limits(td)

        check_diag(td, "bound_missing_ord", '''
struct NoOrd { x: Int }
fn clamp_max[T: Ord](a: T, b: T) -> T { if a > b { a } else { b } }
fn main() { let _ = clamp_max(NoOrd(x: 1), NoOrd(x: 2)) }
''', "E0610")

        check_diag(td, "bound_where_missing_hash", '''
@derive(Eq)
struct NoHash { x: Int }
fn foo[T, U](x: T, y: U) -> Int where T: Eq + Hash, U: Debug { 1 }
fn main() { let _ = foo(NoHash(x: 1), 42) }
''', "E0610")

        check_diag(td, "cond_impl_bound_fail_generic", '''
struct NoDebug { x: Int }
struct Wrapper[T] { val: T }
impl[T: Debug] Debug for Wrapper[T] {
  fn debug(ref self) -> String { self.val.debug() }
}
fn dbg_any[T: Debug](ref x: T) -> String { x.debug() }
fn main() {
  let w = Wrapper(val: NoDebug(x: 1))
  let _ = dbg_any(w)
}
''', "E0610")

        check_diag(td, "cond_impl_bound_fail_direct", '''
struct NoDebug { x: Int }
struct Wrapper[T] { val: T }
impl[T: Debug] Debug for Wrapper[T] {
  fn debug(ref self) -> String { self.val.debug() }
}
fn main() {
  let w = Wrapper(val: NoDebug(x: 1))
  let _ = w.debug()
}
''', "E0610")

        # =====================================================================
        print("\n=== 2. Effect-Polymorphic Closures, List HOFs & [effect E] User HOFs ===")
        # =====================================================================
        eff_hof_src = r'''
use std.io (println)
use std.rt (heap_live_count)

effect Log { fn emit(msg: String) -> Unit }
effect Count { fn tick(n: Int) -> Int }
effect Abort { fn bail(code: Int) -> Int }

fn log_inc(x: Int) Log -> Int {
  perform Log.emit("n=" + x.debug())
  x + 1
}

fn map_with_log(xs: List[Int]) Log -> List[Int] {
  xs.map(fn(x) {
    perform Log.emit("m:" + x.debug())
    x * 10
  })
}

fn apply[T, U, effect E](x: T, f: fn(T) E -> U) E -> U {
  f(x)
}

fn compose[A, B, C, effect E](x: A, f: fn(A) E -> B, g: fn(B) E -> C) E -> C {
  g(f(x))
}

fn make_ints() -> List[Int] {
  var xs: List[Int] = List.empty()
  xs.push(3); xs.push(1); xs.push(4); xs.push(1); xs.push(5)
  xs
}

fn make_strs() -> List[String] {
  var xs: List[String] = List.empty()
  xs.push("delta"); xs.push("alpha"); xs.push("charlie"); xs.push("bravo"); xs.push("echo")
  xs
}

fn run_tests() {
  /* Explicit & inferred effectful closures + effect subtyping */
  var logs: List[String] = List.empty()
  let r1 = handle {
    let f1: fn(Int) Log -> Int = fn(x: Int) Log -> Int {
      perform Log.emit("f1:" + x.debug())
      x + 5
    }
    let f2: fn(Int) Log -> Int = fn(x: Int) -> Int { x * 2 }
    let f3 = fn(x: Int) Log { perform Log.emit("f3:" + x.debug()) }
    f3(9)
    f1(10) + f2(7)
  } with Log {
    fn emit(msg, resume) { logs.push(msg); resume(()) }
  }
  assert r1 == 29 && logs.len == 2usize && logs[0] == "f3:9" && logs[1] == "f1:10"

  /* All 7 List HOFs (map, filter, fold, sort_by, any, all, find) with closures & named effectful fn */
  var log2: List[String] = List.empty()
  var cnt = 0
  handle {
    let xs = make_ints()
    let ys = map_with_log(xs)
    assert ys.len == 5usize && ys[0] == 30 && ys[4] == 50
    let zs = xs.map(log_inc)
    assert zs[0] == 4 && zs[2] == 5
    let ev = xs.filter(fn(x) { let _ = perform Count.tick(1); x > 2 })
    assert ev.len == 3usize
    let tot = xs.fold(0, fn(acc, x) { perform Log.emit("fold"); acc + x })
    assert tot == 14
    let srt = xs.sort_by(fn(a, b) { let _ = perform Count.tick(1); a - b })
    assert srt[0] == 1 && srt[1] == 1 && srt[2] == 3 && srt[3] == 4 && srt[4] == 5
    assert xs.any(fn(x) { let _ = perform Count.tick(1); x == 5 })
    assert xs.all(fn(x) { let _ = perform Count.tick(1); x > 0 })
    match xs.find(fn(x) { let _ = perform Count.tick(1); x == 4 }) {
      .some(v) { assert v == 4 }
      .none { assert false }
    }
  } with Log {
    fn emit(msg, resume) { log2.push(msg); resume(()) }
  } with Count {
    fn tick(n, resume) { cnt += n; resume(cnt) }
  }
  assert log2.len == 15usize && cnt > 15

  /* A filtered count must still evaluate every predicate in source order,
     even when the first match is enough to answer is_empty(). */
  var seen = 0
  handle {
    let xs = make_ints()
    assert !xs.filter(fn(x) { let _ = perform Count.tick(x); x == 3 }).is_empty()
    assert xs.filter(fn(x) { let _ = perform Count.tick(x); x > 2 }).len == 3usize
  } with Count {
    fn tick(n, resume) { seen = seen * 10 + n; resume(0) }
  }
  assert seen == 3141531415

  seen = 0
  handle {
    let xs = make_ints()
    assert xs.map(fn(x) { let _ = perform Count.tick(x); 0 }).len() == 5usize
    assert !xs.map(fn(x) { let _ = perform Count.tick(x); 0 }).is_empty()
  } with Count {
    fn tick(n, resume) { seen = seen * 10 + n; resume(0) }
  }
  assert seen == 3141531415

  /* Observable stages keep eager order. The map must wait for the last tick. */
  seen = 0
  handle {
    let xs = make_ints()
    assert xs.filter(fn(x) { let _ = perform Count.tick(x); x == 1 }).map(fn(x) { let _ = perform Count.tick(7); 0 }).len == 2usize
  } with Count {
    fn tick(n, resume) { seen = seen * 10 + n; resume(0) }
  }
  assert seen == 3141577

  /* Effect-polymorphic user HOFs (pure + single + multi-effect union) */
  assert apply(21, fn(x) { x * 2 }) == 42
  var log3: List[String] = List.empty()
  var cnt3 = 0
  let comp_res = handle {
    compose(
      5,
      fn(x) { perform Log.emit("step1:" + x.debug()); x + 10 },
      fn(y) { let t = perform Count.tick(y); t * 2 }
    )
  } with Log {
    fn emit(msg, resume) { log3.push(msg); resume(()) }
  } with Count {
    fn tick(n, resume) { cnt3 += n; resume(cnt3) }
  }
  assert comp_res == 30 && log3.len == 1usize && log3[0] == "step1:5" && cnt3 == 15

  /* Aborting mid-iteration across all List HOFs on heap Strings -> 0 leaks! */
  let strs = make_strs()
  let tag = "prefix:"
  let a_map = handle {
    let _ = strs.map(fn(s) { if s == "charlie" { let _ = perform Abort.bail(10) }; tag + s })
    0
  } with Abort { fn bail(c, resume) { c } }
  assert a_map == 10
  let a_flt = handle {
    let _ = strs.filter(fn(s) { if s == "charlie" { let _ = perform Abort.bail(20) }; s != "alpha" })
    0
  } with Abort { fn bail(c, resume) { c } }
  assert a_flt == 20
  let a_fld = handle {
    let _ = strs.fold("init", fn(acc, s) { if s == "bravo" { let _ = perform Abort.bail(30) }; acc + ":" + s })
    0
  } with Abort { fn bail(c, resume) { c } }
  assert a_fld == 30
  let a_srt = handle {
    let _ = strs.sort_by(fn(a, b) {
      if a == "bravo" || b == "bravo" { let _ = perform Abort.bail(40) }
      if a < b { -1 } else if a > b { 1 } else { 0 }
    })
    0
  } with Abort { fn bail(c, resume) { c } }
  assert a_srt == 40
  let a_any = handle {
    let _ = strs.any(fn(s) { if s == "charlie" { let _ = perform Abort.bail(50) }; false })
    0
  } with Abort { fn bail(c, resume) { c } }
  assert a_any == 50
  let a_fnd = handle {
    let _ = strs.find(fn(s) { if s == "bravo" { let _ = perform Abort.bail(60) }; false })
    0
  } with Abort { fn bail(c, resume) { c } }
  assert a_fnd == 60
}

fn main() io {
  run_tests()
  assert heap_live_count() == 0
  println("eff-hof-ok")
}
'''
        for tag, flags in [("opt", []), ("no-opt", ["--no-opt"])]:
            r, _, err = build_and_run(td, f"eff_hof_{tag}", eff_hof_src, extra_flags=flags)
            check(err is None and r.stdout.strip() == "eff-hof-ok", f"Effect-polymorphic closures, List HOFs & user HOFs + abort 0 leaks [{tag}]", err or r.stdout)

        for name, method, code in (
            ("drop_escapes_handler", "fn drop(inout self) Stop { perform Stop.stop() }", "E0801"),
            ("drop_unsafe_receiver", "fn drop(inout self) unsafe {}", "E0801"),
            ("drop_suspends", "fn drop(inout self) async {}", "E0801"),
            ("drop_fails", "fn drop(inout self) fails Int { fail 7 }", "E0801"),
            ("drop_borrows_self", "fn drop(ref self) {}", "E0601"),
            ("drop_takes_arguments", "fn drop(inout self, v: Int) {}", "E0601"),
            ("drop_returns_value", "fn drop(inout self) -> Int { 4 }", "E0601"),
            ("drop_missing_method", "", "E0601"),
        ):
            src = ("effect Stop { fn stop() }\nstruct Guard { n: Int }\n"
                   f"impl Drop for Guard {{ {method} }}\nfn main() {{ let _ = Guard(n: 4) }}")
            check_diag(td, name, src, code)

        shadow = """trait Drop { fn drop(ref self) -> Int }
struct Item { n: Int }
impl Drop for Item { fn drop(ref self) -> Int { self.n } }
fn main() {
  let first = Item(n: 4)
  let copy = first
  assert copy.drop() == 4 && first.n == 4
}
"""
        _, _, err = build_and_run(td, "local_drop_trait", shadow)
        check(err is None, "a locally declared Drop trait leaves implicit cleanup and ownership alone", err)

        drop_types = """struct Loud { n: Int }
impl Drop for Loud { fn drop(inout self) io { let _ = self.n } }
struct Envelope { item: Loud }
fn observe(ref x: Loud) -> Int { x.n }
fn transfer(x: Loud) -> Loud { x }
"""
        for name, body in (
            ("owned_parameter", "fn bad(x: Loud) {}"),
            ("owned_local", "fn bad() { let r = Loud(n: 1) }"),
            ("nested_field", "fn bad(x: Envelope) {}"),
            ("tuple", "fn bad(x: (Int, Loud)) {}"),
            ("fixed_array", "fn bad(x: [Loud; 2]) {}"),
            ("boxed", "fn bad(x: Box[Loud]) {}"),
            ("nested_box", "struct Holder { box: Box[Loud] }\nfn bad(x: Holder) {}"),
            ("partial_struct", "effect Stop { fn stop() -> Int }\nstruct Pair { x: Loud, n: Int }\nfn bad(x: Loud) Stop -> Pair { Pair(x: x, n: perform Stop.stop()) }"),
            ("partial_args", "effect Stop { fn stop() -> Int }\nfn take(x: Loud, n: Int) -> Loud { x }\nfn bad(x: Loud) Stop -> Loud { take(x, perform Stop.stop()) }"),
            ("partial_tuple", "fn bad(x: Loud, n: Option[Int]) -> Option[(Loud, Int)] { Option.some((x, n?)) }"),
            ("generic_drop", "struct Wrap[T] { x: T }\nimpl[T] Drop for Wrap[T] { fn drop(inout self) io {} }\nfn bad() { let _ = Wrap[Int](x: 2) }"),
            ("wildcard", "fn bad() { let _ = Loud(n: 1) }"),
            ("reassignment", "fn bad(x: Loud) -> Loud { var y = x\n y = Loud(n: 12)\n y }"),
            ("conditional_release", "fn bad(x: Loud, yes: Bool) -> Loud { if yes { return x }\n Loud(n: 2) }"),
            ("break_release", "fn bad() { loop { let x = Loud(n: 1)\n break } }"),
            ("early_return", "fn bad(x: Loud) -> Int { return observe(ref x) }"),
            ("borrowed_temporary", "fn bad() -> Int { observe(Loud(n: 1)) }"),
            ("field_temporary", "fn bad() -> Int { Loud(n: 2).n }"),
            ("callback_temporary", """struct Job { item: Loud, run: fn() -> Int }
fn make() -> Job { Job(item: Loud(n: 2), run: fn() 1) }
fn bad() -> Int { make().run() }"""),
            ("try_release", "fn bad(x: Loud, y: Option[Int]) -> Option[Loud] { let _ = y?\n Option.some(x) }"),
            ("loop_may_skip", "fn bad(x: Loud, yes: Bool) -> Loud { while yes { return x }\n Loud(n: 2) }"),
            ("effect_unwind", "effect Stop { fn stop() }\nfn bad(x: Loud) Stop -> Loud { perform Stop.stop()\n x }"),
        ):
            check_diag(td, "io_drop_" + name, drop_types + body + "\nfn main() {}", "E0801")

        transfer_src = drop_types + """fn forward(x: Loud, first: Bool) -> Loud {
  if first { return transfer(x) }
  x
}
fn forward_nested(x: Envelope) -> Envelope { x }
fn forward_box(x: Box[Loud]) -> Box[Loud] { x }
fn borrow_box(ref x: Box[Loud]) -> Int { x.n }
fn make_box(first: Bool) -> Box[Loud] {
  if first { let box = Box.new(Loud(n: 7))
    box } else { Box.new(Loud(n: 8)) }
}
fn relay_closure() -> fn(Box[Loud]) -> Box[Loud] { fn(x: Box[Loud]) -> Box[Loud] { x } }
fn main() io {
  let x = forward(Loud(n: 4), true)
  assert observe(ref x) == 4
  let boxed = forward_nested(Envelope(item: x))
  assert boxed.item.n == 4
  let relay_box = relay_closure()
  let strong = relay_box(forward_box(make_box(true)))
  assert borrow_box(ref strong) == 7
}
"""
        _, _, err = build_and_run(td, "io_drop_transfer", transfer_src)
        check(err is None, "borrowing, forwarding and returning resources preserve pure signatures", err)

        # Concrete captures determine disposal independently of invocation.
        callbacks = """use std.io (println)
use std.rt (heap_live_count)
struct Loud { n: Int }
impl Drop for Loud { fn drop(inout self) io { println("closed {self.n}") } }
type Callback = fn() drops(io) -> Int
type Mapper = fn(Int) drops(io) -> Int
struct Holder { cb: Callback }
fn loud() -> Callback { let box = Box.new(Loud(n: 9))
  fn() -> Int { box.n } }
fn quiet() -> fn() -> Int { fn() -> Int { 7 } }
fn loud_mapper() -> Mapper { let box = Box.new(Loud(n: 5))
  fn(v) { v + box.n } }
fn forward[T](x: T) -> T { x }
fn pack(f: Callback) -> Holder { Holder(cb: f) }
fn apply[T](ref f: T) -> Int { f() }
fn map_ref(ref items: List[Int], ref cb: Mapper) -> List[Int] { items.map(cb) }
fn discard(cb: Callback) io {}
"""
        erased = callbacks + """fn use_values() io {
  discard(quiet())
  let holder = pack(forward(loud()))
  assert apply(ref holder.cb) == 9
  var items: List[Int] = List.empty()
  items.push(1)
  assert map_ref(ref items, loud_mapper())[0] == 6
}
fn main() io { use_values()
  assert heap_live_count() == 0 }
"""
        ran, _, err = build_and_run(td, "drop_erased_capture", erased)
        check(err is None and ran.stdout == "closed 5\nclosed 9\n",
              "qualifier survives aliases and forwarding, borrowed invocation stays pure, captures close exactly once", err)
        thread_src = "use std.thread (Thread, TaskPool, ParallelRange, AtomicInt, parallel_chunks, parallel_find)\n" + callbacks + """fn pure_thread() -> Int {
  let worker = Thread.start(fn() -> Int { 4 })
  worker.join()
}
fn loud_range(n: Int) -> fn(USize, USize) drops(io) io -> Int {
  let box = Box.new(Loud(n: n))
  fn(start: USize, end: USize) -> Int { box.n }
}
fn loud_search(n: Int) -> fn(USize) drops(io) io -> Bool {
  let box = Box.new(Loud(n: n))
  fn(i: USize) -> Bool { box.n == 7 }
}
fn make_range() io -> ParallelRange {
  let box = Box.new(Loud(n: 4))
  ParallelRange.new(37usize, 3usize, 4usize, fn(i: USize) -> Int { box.n })
}
fn share_range() io {
  let batch = make_range()
  let cursor = AtomicInt.new(0)
  let worker = Thread.start_io(fn() -> Int { batch.drain(cursor) })
  let subtotal = batch.drain(cursor)
  assert subtotal + worker.join() == 148
}
fn main() io {
  assert pure_thread() == 4
  share_range()
  run_workers()
  assert heap_live_count() == 0
}
fn run_workers() io {
  let worker = Thread.start_io(loud())
  assert worker.join() == 9
  let pool = TaskPool.new(1usize)
  let task = pool.spawn_task(loud())
  assert task.join() == 9
  assert pool.parallel_chunks(7usize, 2usize, loud_range(6)).unwrap_or(0) == 24
  pool.shutdown()
  assert pool.parallel_chunks(7usize, 2usize, loud_range(8)).is_none()
  assert parallel_chunks(2usize, 0usize, 2usize, loud_range(5)) == 0
  assert parallel_chunks(2usize, 7usize, 2usize, loud_range(3)) == 12
  assert parallel_find(2usize, 257usize, loud_search(7)).unwrap_or(1usize) == 0usize
  assert parallel_find(2usize, 0usize, loud_search(10)).is_none()
  assert pool.parallel_find(257usize, loud_search(11)).is_err()
}
"""
        ran, _, err = build_and_run(td, "thread_capture_cleanup", thread_src)
        closes = "closed 4\nclosed 9\nclosed 9\nclosed 6\nclosed 8\nclosed 5\nclosed 3\nclosed 7\nclosed 10\nclosed 11\n"
        check(err is None and ran.stdout == closes, "Threads, ranges, chunks and searches close each capture once, even when empty or rejected", err)
        check_diag(td, "range_requires_cleanup_io", "use std.thread (ParallelRange)\n"
                   + "fn bad(batch: ParallelRange) {}\nfn main() {}\n", "E0801")
        check_diag(td, "thread_requires_cleanup_io", "use std.thread (Thread)\n" + callbacks
                   + "fn bad() -> Int { Thread.start_io(loud()).join() }\nfn main() {}\n", "E0801")
        check_diag(td, "collect_invokes_io", "use std.thread (parallel_collect, current_thread_id)\n"
                   + "fn main() { let _ = parallel_collect(2usize, fn(i: USize) io -> I32 { current_thread_id() }) }\n", "E0801")
        check_diag(td, "collect_cleanup_io", "use std.thread (parallel_collect)\n" + callbacks
                   + "fn main() io { let f = loud(); let _ = parallel_collect(2usize, fn(i: USize) -> Int { f() }) }\n", "E0801")
        map_src = callbacks + """fn replace_values() io {
  var values: Map[Int, Callback] = Map.empty()
  values.set_io(1, loud())
  values.set_io(1, quiet())
  println("replaced")
  for key in 1..80 { values.set_io(key, quiet()) }
  values.set_io(1, loud())
}
fn main() io { replace_values()
  assert heap_live_count() == 0 }
"""
        ran, _, err = build_and_run(td, "map_replace_capture_cleanup", map_src)
        check(err is None and ran.stdout == "closed 9\nreplaced\nclosed 9\n",
              "Map.set_io releases the displaced owner exactly once across growth and replacement", err)
        cleanup_cases = (
            ("implicit_erasure", "fn bad() io -> fn() -> Int { loud() }", "E0801"),
            ("nested_capture", "fn bad(c: Callback) -> fn() -> Int { fn() { c() } }", "E0801"),
            ("drop_param", "fn bad(f: Callback) { let _ = f() }", "E0801"),
            ("generic_sink", "fn sink[T](x: T) {}\nfn bad() { sink(loud()) }", "E0801"),
            ("aggregate", "fn bad(xs: List[Holder]) {}", "E0801"),
            ("annotated_local", "fn bad() io { let f: fn() -> Int = loud() }", "E0801"),
            ("temp_call", "fn bad() -> Int { loud()() }", "E0801"),
            ("borrow_temp", "fn bad() -> Int { apply(loud()) }", "E0801"),
            ("hof_temp", "fn bad(ref xs: List[Int]) -> List[Int] { xs.map(loud_mapper()) }", "E0801"),
            ("hof_signature", "fn bad(ref xs: List[Callback]) -> List[Int] { xs.map(fn(cb: fn() -> Int) { cb() }) }", "E0601"),
            ("inout_widen", "fn write(inout f: Callback) io { f = loud() }\nfn bad() io { var f = quiet()\n write(inout f) }", "E0801"),
            ("partial_map", "effect Stop { fn stop() }\nfn bad(ref xs: List[Int]) Stop -> List[Callback] { xs.map(fn(i) { if i == 1 { perform Stop.stop() }; loud() }) }", "E0801"),
        )
        for name, body, expected in cleanup_cases:
            check_diag(td, "callable_cleanup_" + name, callbacks + body + "\nfn main() {}", expected)

        # Critical soundness E0801 compile-fail tests
        e0801_cases = [
            ("hof_map_unhandled", '''
effect Log { fn emit(x: Int) -> Unit }
fn main() { var xs: List[Int] = List.empty(); xs.push(1); let _ = xs.map(fn(x) { perform Log.emit(x); x + 1 }) }
'''),
            ("hof_filter_unhandled", '''
effect Log { fn emit(x: Int) -> Unit }
fn main() { var xs: List[Int] = List.empty(); xs.push(1); let _ = xs.filter(fn(x) { perform Log.emit(x); x > 0 }) }
'''),
            ("hof_sort_by_unhandled", '''
effect Log { fn emit(x: Int) -> Unit }
fn main() { var xs: List[Int] = List.empty(); xs.push(1); let _ = xs.sort_by(fn(a, b) { perform Log.emit(a); a - b }) }
'''),
            ("escape_let_inferred_pure", '''
effect Log { fn emit(x: Int) -> Unit }
fn main() { let f: fn(Int) -> Int = fn(x: Int) { perform Log.emit(x); x + 1 }; let _ = f(1) }
'''),
            ("escape_let_explicit_pure", '''
effect Log { fn emit(x: Int) -> Unit }
fn main() { let f: fn(Int) -> Int = fn(x: Int) Log -> Int { perform Log.emit(x); x + 1 }; let _ = f(1) }
'''),
            ("escape_fnref_pure", '''
effect Log { fn emit(x: Int) -> Unit }
fn emit_inc(x: Int) Log -> Int { perform Log.emit(x); x + 1 }
fn main() { let f: fn(Int) -> Int = emit_inc; let _ = f(1) }
'''),
            ("escape_param_pure", '''
effect Log { fn emit(x: Int) -> Unit }
fn take_pure(f: fn(Int) -> Int) -> Int { f(1) }
fn main() { let _ = take_pure(fn(x) { perform Log.emit(x); x + 1 }) }
'''),
            ("call_inferred_clos_unhandled", '''
effect Log { fn emit(x: Int) -> Unit }
fn main() { let f = fn(x: Int) { perform Log.emit(x); x + 1 }; let _ = f(1) }
'''),
            ("poly_hof_unhandled", '''
effect Log { fn emit(x: Int) -> Unit }
fn apply[T, U, effect E](x: T, f: fn(T) E -> U) E -> U { f(x) }
fn main() { let _ = apply(5, fn(x) { perform Log.emit(x); x + 1 }) }
'''),
            ("explicit_clos_undeclared_eff", '''
effect Log { fn emit(x: Int) -> Unit }
effect Other { fn boom() -> Unit }
fn main() { let _ = fn(x: Int) Log -> Int { perform Other.boom(); x } }
'''),
        ]
        for cname, csrc in e0801_cases:
            check_diag(td, cname, csrc, "E0801")

        # =====================================================================
        print("\n=== 3. Multi-Shot Algebraic Continuations (`multishot`) ===")
        # =====================================================================
        native_modes = [("opt", [], ()), ("no-opt", ["--no-opt"], ())]
        if platform.machine() not in ("aarch64", "arm64"):
            qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
            if qemu:
                native_modes.append(("aarch64", ["--target", "aarch64"], [qemu]))
                native_modes.append(("aarch64-release", ["--target", "aarch64", "--release"], [qemu]))
        inline_drop = r'''
module inline_drop
use std.io (println)
struct Loud { tag: Int }
impl Drop for Loud { fn drop(inout self) io { println("drop {self.tag}") } }
struct Wrap { value: Loud }
fn discard(x: Wrap) io {}
fn forward(x: Wrap) -> Wrap { x }
fn use_after(x: Wrap) -> Wrap { later(x) }
fn main() io {
  let keep = Loud(tag: 2)
  assert keep.tag == 2
  discard(forward(Wrap(value: Loud(tag: 1))))
  discard(use_after(Wrap(value: Loud(tag: 3))))
  discard(forward(Wrap(value: Loud(tag: 4))))
}
fn later(x: Wrap) -> Wrap { return x }
'''
        for tag, flags, runner in native_modes:
            r, _, err = build_and_run(td, f"inline_drop_{tag}", inline_drop, extra_flags=flags, runner=runner)
            expected = ["drop 1", "drop 3", "drop 4", "drop 2"]
            check(err is None and r.stdout.splitlines() == expected,
                  f"Owned arguments drop once after nested inline moves [{tag}]", err or r.stdout)

        def check_resume_trap(name, source, message):
            for tag, flags, runner in native_modes:
                _, _, err = build_and_run(td, f"{name}_{tag}", source, expect_rc=101, extra_flags=flags, runner=runner)
                check(err is None, f"{message} [{tag}]", err or "")

        multishot_src = r'''
use std.io (println)
use std.rt (heap_live_count)
use std.thread (Thread)

effect Choose {
  fn flip() -> Bool
  fn prune() -> Never
}

effect Pick {
  fn one_of(choices: List[String]) -> String
}

effect Abort {
  fn stop(v: Int) -> Never
}

fn choose_range(lo: Int, hi: Int) Choose -> Int {
  var cur = lo
  while cur <= hi {
    if perform Choose.flip() { return cur }
    cur += 1
  }
  perform Choose.prune()
}

fn explore_tree(depth: Int, path: List[String], prefix: String) Choose -> List[String] {
  if depth == 0 {
    var out: List[String] = List.empty()
    var s = prefix
    for p in path { s = s + p }
    out.push(s)
    return out
  }
  var next_path = path
  if perform Choose.flip() {
    next_path.push("L")
  } else {
    next_path.push("R")
  }
  explore_tree(depth - 1, next_path, prefix)
}

fn count_pythag(limit: Int) -> Int {
  var cnt = 0
  handle {
    let a = choose_range(1, limit)
    let b = choose_range(a + 1, limit)
    let c = choose_range(b + 1, limit)
    let _label = a.debug() + "," + b.debug() + "," + c.debug()
    if a * a + b * b != c * c { perform Choose.prune() }
    cnt += 1
  } with Choose multishot {
    fn flip(resume) { resume(true); resume(false) }
    fn prune(resume) { () }
  }
  cnt
}

struct ScopedGuard { id: Int }
impl Drop for ScopedGuard {
  fn drop(inout self) { let _ = self.id }
}

fn run_tests() {
  let choices: List[String] = List.empty()
  let words = handle { perform Pick.one_of(choices) } with Pick multishot {
    fn one_of(choices, resume) {
      let a = resume("a" + "b")
      let b = resume("c" + "d")
      a + b
    }
  }
  assert words == "abcd"

  /* 1. Accumulator multishot with heap Strings */
  var acc: List[String] = List.empty()
  let tag = "k:"
  handle {
    @align(128)
    let a = if perform Choose.flip() { tag + "A" } else { tag + "B" }
    let b = if perform Choose.flip() { "1" } else { "2" }
    acc.push(a + "-" + b)
  } with Choose multishot {
    fn flip(resume) { resume(true); resume(false) }
    fn prune(resume) { () }
  }
  assert acc.len == 4usize && acc[0] == "k:A-1" && acc[3] == "k:B-2"

  /* 2. Pure functional List[String]-returning handler over binary tree exploration (CoW List) */
  let paths: List[String] = handle {
    let empty_p: List[String] = List.empty()
    explore_tree(3, empty_p, "root:")
  } with Choose multishot {
    fn flip(resume) {
      var left = resume(true)
      let right = resume(false)
      for s in right { left.push(s) }
      left
    }
    fn prune(resume) {
      let e: List[String] = List.empty()
      e
    }
  }
  assert paths.len == 8usize && paths[0] == "root:LLL" && paths[7] == "root:RRR"

  /* 3. Pythagorean triple solver (1 <= a < b < c <= 20) with 0-shot prune */
  var triples: List[String] = List.empty()
  handle {
    let a = choose_range(1, 20)
    let b = choose_range(a + 1, 20)
    let c = choose_range(b + 1, 20)
    if a * a + b * b != c * c { perform Choose.prune() }
    triples.push(a.debug() + "," + b.debug() + "," + c.debug())
  } with Choose multishot {
    fn flip(resume) { resume(true); resume(false) }
    fn prune(resume) { () }
  }
  assert triples.len == 6usize
  assert triples[0] == "3,4,5" && triples[1] == "5,12,13" && triples[5] == "12,16,20"

  /* 4. Heap List[String] arg to perform + heap String arg to resume */
  var words: List[String] = List.empty()
  var c1: List[String] = List.empty()
  c1.push("red"); c1.push("blue")
  var c2: List[String] = List.empty()
  c2.push("cat"); c2.push("dog"); c2.push("fox")
  handle {
    let col = perform Pick.one_of(c1)
    let ani = perform Pick.one_of(c2)
    words.push(col + "_" + ani)
  } with Pick multishot {
    fn one_of(choices, resume) {
      for ch in choices { resume(ch) }
    }
  }
  assert words.len == 6usize && words[0] == "red_cat" && words[5] == "blue_fox"

  /* 5. List.map performing multishot Choose.flip() (2^3 = 8 sign combinations) */
  var nums: List[Int] = List.empty()
  nums.push(1); nums.push(2); nums.push(4)
  var sums: List[Int] = List.empty()
  handle {
    let signed = nums.map(fn(x) { if perform Choose.flip() { x } else { 0 - x } })
    sums.push(signed.fold(0, fn(a, b) { a + b }))
  } with Choose multishot {
    fn flip(resume) { resume(true); resume(false) }
    fn prune(resume) { () }
  }
  assert sums.len == 8usize && sums[0] == 7 && sums[7] == -7

  /* Heap strings from six sorting branches share the same initial list. */
  var keys: List[String] = List.empty()
  keys.push("a" + "1"); keys.push("b" + "2"); keys.push("c" + "3")
  var permutations: List[String] = List.empty()
  handle {
    let ordered = keys.sort_by(fn(a, b) {
      if perform Choose.flip() { a < b } else { a > b }
    })
    permutations.push(ordered.join(""))
  } with Choose multishot {
    fn flip(resume) { resume(true); resume(false) }
    fn prune(resume) { () }
  }
  assert permutations.sort().join("/") == "a1b2c3/a1c3b2/b2a1c3/b2c3a1/c3a1b2/c3b2a1"
  assert keys.join("") == "a1b2c3"

  /* 6. Outer Abort unwinding mid-search through multishot handler */
  let found = handle {
    handle {
      let a = choose_range(1, 15)
      let b = choose_range(a + 1, 15)
      let _s = "pair:" + a.debug() + "+" + b.debug()
      if a + b == 17 && a * b == 70 {
        perform Abort.stop(a * 100 + b)
      }
      0
    } with Choose multishot {
      fn flip(resume) { let _ = resume(true); resume(false) }
      fn prune(resume) { 0 }
    }
  } with Abort {
    fn stop(v, resume) { v }
  }
  assert found == 710

  /* 7. Scoped Drop guard completed between performs is safe */
  var gcnt = 0
  handle {
    let x = if perform Choose.flip() { 10 } else { 20 }
    if x > 0 { let _g = ScopedGuard(id: x) }
    let y = if perform Choose.flip() { 1 } else { 2 }
    gcnt += x + y
  } with Choose multishot {
    fn flip(resume) { resume(true); resume(false) }
    fn prune(resume) { () }
  }
  assert gcnt == 66

  /* 8. Concurrent multi-threaded multishot backtracking solvers */
  let t1 = Thread.start(fn() -> Int { count_pythag(20) })
  let t2 = Thread.start(fn() -> Int { count_pythag(15) })
  assert t1.join() == 6 && t2.join() == 4
}

fn main() io {
  run_tests()
  assert heap_live_count() == 0
  println("multishot-ok")
}
'''
        for tag, flags, runner in native_modes:
            r, _, err = build_and_run(td, f"multishot_{tag}", multishot_src, extra_flags=flags, runner=runner)
            check(err is None and r.stdout.strip() == "multishot-ok", f"Multishot backtracking, Pythagorean triples, tree search, HOF & MT (0 leaks) [{tag}]", err or r.stdout)

        check_resume_trap("oneshot_double_resume_trap", r'''
effect Flip { fn flip() -> Bool }
fn main() {
  let _ = handle {
    if perform Flip.flip() { 1 } else { 2 }
  } with Flip {
    fn flip(resume) { let a = resume(true); let b = resume(false); a + b }
  }
}
''', "One-shot handler without `multishot` still traps on double resume (rc=101)")

        check_resume_trap("multishot_live_drop_trap", r'''
effect Choose { fn flip() -> Bool }
struct Res { id: Int }
impl Drop for Res { fn drop(inout self) { let _ = self.id } }
fn main() {
  handle {
    @align(64)
    let r = Res(id: 42)
    let b = perform Choose.flip()
    if b { let _ = r.id }
  } with Choose multishot {
    fn flip(resume) { resume(true); resume(false) }
  }
}
''', "Live CLASS_RESOURCE (`Drop`) across multishot `perform` traps safely (rc=101)")

        nested_ms_src = r'''
use std.io (println)
use std.rt (heap_live_count)

effect Choose {
  fn flip() -> Bool
  fn prune() -> Never
}
effect ChooseB {
  fn flip_b() -> Bool
}
effect Log {
  fn emit(msg: String) -> Unit
}

fn run_tests() {
  /* 1. Outer multishot + inner one-shot Log with heap Strings on BOTH stacks */
  var all_logs: List[String] = List.empty()
  let total = handle {
    let outer_s = "out:" + "live"
    let r = handle {
      let inner_s = "in:" + "live"
      perform Log.emit("before:" + inner_s)
      let b = perform Choose.flip()
      let v = if b { "T" } else { "F" }
      perform Log.emit(outer_s + "/" + inner_s + "/" + v)
      if b { 10 } else { 20 }
    } with Log {
      fn emit(msg, resume) { all_logs.push(msg); resume(()) }
    }
    r
  } with Choose multishot {
    fn flip(resume) { resume(true) + resume(false) }
    fn prune(resume) { 0 }
  }
  assert total == 30 && all_logs.len == 3usize
  assert all_logs[0] == "before:in:live"
  assert all_logs[1] == "out:live/in:live/T"
  assert all_logs[2] == "out:live/in:live/F"

  /* 2. Backtrackable local List[String] state captured by inner one-shot handler */
  var snaps: List[String] = List.empty()
  handle {
    var local_log: List[String] = List.empty()
    let r = handle {
      perform Log.emit("start")
      let b = perform Choose.flip()
      let dir = if b { "left" } else { "right" }
      perform Log.emit(dir)
      if b { "L" } else { "R" }
    } with Log {
      fn emit(msg, resume) { local_log.push(msg); resume(()) }
    }
    var joined = r + ":"
    for item in local_log { joined = joined + item + "," }
    snaps.push(joined)
  } with Choose multishot {
    fn flip(resume) { resume(true); resume(false) }
    fn prune(resume) { () }
  }
  assert snaps.len == 2usize && snaps[0] == "L:start,left," && snaps[1] == "R:start,right,"

  /* 3. Nested multishot Order A: Outer flip then Inner flip */
  var ord_a: List[String] = List.empty()
  let sum_a = handle {
    let otag = "O:" + "1"
    handle {
      let itag = "I:" + "2"
      let a = perform Choose.flip()
      let b = perform ChooseB.flip_b()
      let sa = if a { "T" } else { "F" }
      let sb = if b { "1" } else { "0" }
      ord_a.push(otag + "/" + itag + "=" + sa + sb)
      let va = if a { 10 } else { 20 }
      let vb = if b { 1 } else { 2 }
      va + vb
    } with ChooseB multishot {
      fn flip_b(resume) { resume(true) + resume(false) }
    }
  } with Choose multishot {
    fn flip(resume) { resume(true) + resume(false) }
    fn prune(resume) { 0 }
  }
  assert sum_a == 66 && ord_a.len == 4usize

  /* 4. Nested multishot Order B: Inner flip FIRST, then Outer flip inside Inner's resume */
  var ord_b: List[String] = List.empty()
  let sum_b = handle {
    let otag = "OB:" + "x"
    handle {
      let itag = "IB:" + "y"
      let b = perform ChooseB.flip_b()
      let a = perform Choose.flip()
      let sb = if b { "1" } else { "0" }
      let sa = if a { "T" } else { "F" }
      ord_b.push(otag + itag + sb + sa)
      let vb = if b { 100 } else { 200 }
      let va = if a { 1 } else { 2 }
      vb + va
    } with ChooseB multishot {
      fn flip_b(resume) { resume(true) + resume(false) }
    }
  } with Choose multishot {
    fn flip(resume) { resume(true) + resume(false) }
    fn prune(resume) { 0 }
  }
  assert sum_b == 1212 && ord_b.len == 6usize

  /* 5. Nested multishot Order C: Inner handler op performs Outer flip before resuming */
  let sum_c = handle {
    handle {
      let b = perform ChooseB.flip_b()
      if b { 7 } else { 3 }
    } with ChooseB multishot {
      fn flip_b(resume) {
        let pick = perform Choose.flip()
        resume(pick)
      }
    }
  } with Choose multishot {
    fn flip(resume) { resume(true) + resume(false) }
    fn prune(resume) { 0 }
  }
  assert sum_c == 10

  /* 6. 3-deep nested handle: Outer multishot -> Mid one-shot Log -> Inner multishot */
  var log3: List[String] = List.empty()
  let sum3 = handle {
    let s1 = "L1" + "!"
    handle {
      let s2 = "L2" + "!"
      handle {
        let s3 = "L3" + "!"
        let a = perform Choose.flip()
        perform Log.emit(s1 + s2 + s3)
        let b = perform ChooseB.flip_b()
        let va = if a { 10 } else { 20 }
        let vb = if b { 1 } else { 2 }
        va + vb
      } with ChooseB multishot {
        fn flip_b(resume) { resume(true) + resume(false) }
      }
    } with Log {
      fn emit(m, resume) { log3.push(m); resume(()) }
    }
  } with Choose multishot {
    fn flip(resume) { resume(true) + resume(false) }
    fn prune(resume) { 0 }
  }
  assert sum3 == 66 && log3.len == 2usize && log3[0] == "L1!L2!L3!"

  /* 7. 0-shot prune from inside nested handle (100 iterations -> 0 heap & 0 mmap leaks) */
  var iter = 0
  while iter < 100 {
    let r: Int = handle {
      let os = "outer_" + iter.debug()
      handle {
        let is = "inner_" + iter.debug()
        perform Log.emit(os + is)
        perform Choose.prune()
        0
      } with Log {
        fn emit(m, resume) { resume(()) }
      }
    } with Choose multishot {
      fn flip(resume) { resume(true) + resume(false) }
      fn prune(resume) { 99 }
    }
    assert r == 99
    iter += 1
  }
}

fn main() io {
  run_tests()
  assert heap_live_count() == 0
  println("nested-multishot-ok")
}
'''
        for tag, flags, runner in native_modes:
            r, _, err = build_and_run(td, f"nested_multishot_{tag}", nested_ms_src, extra_flags=flags, runner=runner)
            check(err is None and r.stdout.strip() == "nested-multishot-ok", f"Nested handle inside multishot (one-shot + multishot + 3-deep + 0-shot, 0 leaks) [{tag}]", err or r.stdout)

        check_resume_trap("nested_ms_drop_outer_trap", r'''
effect Choose { fn flip() -> Bool }
effect Log { fn emit(x: Int) -> Unit }
struct Res { id: Int }
impl Drop for Res { fn drop(inout self) { let _ = self.id } }
fn main() {
  handle {
    let r = Res(id: 1)
    handle {
      let _ = perform Choose.flip()
      perform Log.emit(r.id)
    } with Log { fn emit(x, resume) { resume(()) } }
  } with Choose multishot {
    fn flip(resume) { resume(true); resume(false) }
  }
}
''', "Live `Drop` on outer stack across nested multishot `perform` traps safely (rc=101)")

        check_resume_trap("nested_ms_drop_inner_trap", r'''
effect Choose { fn flip() -> Bool }
effect Log { fn emit(x: Int) -> Unit }
struct Res { id: Int }
impl Drop for Res { fn drop(inout self) { let _ = self.id } }
fn main() {
  handle {
    handle {
      let r = Res(id: 1)
      let _ = perform Choose.flip()
      perform Log.emit(r.id)
    } with Log { fn emit(x, resume) { resume(()) } }
  } with Choose multishot {
    fn flip(resume) { resume(true); resume(false) }
  }
}
''', "Live `Drop` on inner stack across nested multishot `perform` traps safely (rc=101)")

        # =====================================================================
        print("\n=== 4. Core Ergonomics: Slices, Default Struct Fields, Raw & Multiline Strings ===")
        # =====================================================================
        ergo_src = r'''
use std.io (println)
use std.rt (heap_live_count)

struct ServerCfg {
  host: String = "127.0.0.1",
  port: Int = 8080,
  workers: Int = 4
}

struct GenBox[T] {
  val: T,
  tag: String = "default-tag"
}

fn run_tests() {
  /* 1. Raw strings & multiline strings (interpolated and raw) */
  let raw1 = r"a\nb\tc"
  assert raw1.len == 7usize
  let raw2 = r#"he said "hi\n" {nope}"#
  assert raw2.len == 21usize
  let name = "world"
  let ml = """
    hello {name}
      indented
  """
  assert ml == "hello world\n  indented"
  let rml = r"""
    raw\n{name}
      line2
  """
  assert rml == r"raw\n{name}" + "\n  line2"

  /* 2. Default struct field values (empty, partial, full, generic) */
  let c0 = ServerCfg()
  assert c0.host == "127.0.0.1" && c0.port == 8080 && c0.workers == 4
  let c1 = ServerCfg(port: 9000)
  assert c1.host == "127.0.0.1" && c1.port == 9000 && c1.workers == 4
  let c2 = ServerCfg(host: "0.0.0.0", workers: 8)
  assert c2.host == "0.0.0.0" && c2.port == 8080 && c2.workers == 8
  let g1 = GenBox(val: 42)
  assert g1.val == 42 && g1.tag == "default-tag"

  /* 3. Slices on List[Int], List[String], String (ASCII & UTF-8), and Bytes */
  var xs: List[Int] = List.empty()
  xs.push(10); xs.push(20); xs.push(30); xs.push(40); xs.push(50)
  let s1 = xs[1..4]
  assert s1.len == 3usize && s1[0] == 20 && s1[2] == 40
  let s2 = xs[..2]
  assert s2.len == 2usize && s2[0] == 10 && s2[1] == 20
  let s3 = xs[3..]
  assert s3.len == 2usize && s3[0] == 40 && s3[1] == 50
  let s4 = xs[..]
  assert s4.len == 5usize && s4[4] == 50
  let s5 = xs[1..=3]
  assert s5.len == 3usize && s5[0] == 20 && s5[2] == 40
  let s6 = xs[2..2]
  assert s6.len == 0usize

  var ss: List[String] = List.empty()
  ss.push("alpha" + "1"); ss.push("beta" + "2"); ss.push("gamma" + "3")
  let ss1 = ss[1..]
  assert ss1.len == 2usize && ss1[0] == "beta2" && ss1[1] == "gamma3"

  let txt = "hello world"
  assert txt[0..5] == "hello"
  assert txt[6..] == "world"
  assert txt[..5] == "hello"
  assert txt[..] == "hello world"
  assert txt[0..=4] == "hello"

  let utf = "héllo"  /* 'h'(1) + 'é'(2) + 'l'(1) + 'l'(1) + 'o'(1) = 6 bytes */
  assert utf[0..3] == "hé"
  assert utf[3..] == "llo"

  let bs: Bytes = b"abcdef"
  let bs1 = bs[1..4]
  assert bs1.len == 3usize && bs1[0] == 98u8 && bs1[2] == 100u8
  let bs2 = bs[..2]
  assert bs2.len == 2usize && bs2[0] == 97u8 && bs2[1] == 98u8
  let bs3 = bs[4..]
  assert bs3.len == 2usize && bs3[0] == 101u8 && bs3[1] == 102u8
  let bs4 = bs[..]
  assert bs4.len == 6usize
}

fn main() io {
  run_tests()
  assert heap_live_count() == 0
  println("ergo-ok")
}
'''
        for tag, flags in [("opt", []), ("no-opt", ["--no-opt"])]:
            r, _, err = build_and_run(td, f"ergo_{tag}", ergo_src, extra_flags=flags)
            check(err is None and r.stdout.strip() == "ergo-ok", f"Raw/multiline strings, default fields & slices on List/String/Bytes (0 leaks) [{tag}]", err or r.stdout)

        # Slice runtime trap tests (all must trap with exit 101!)
        trap_cases = [
            ("slice_list_oob_hi", 'fn main() { var xs: List[Int] = List.empty(); xs.push(1); let _ = xs[0..5] }'),
            ("slice_list_lo_gt_hi", 'fn main() { var xs: List[Int] = List.empty(); xs.push(1); xs.push(2); let _ = xs[2..1] }'),
            ("slice_list_neg_lo", 'fn main() { var xs: List[Int] = List.empty(); xs.push(1); let lo = -1; let _ = xs[lo..1] }'),
            ("slice_str_utf8_midchar", 'fn main() { let s = "héllo"; let _ = s[0..2] }'),
            ("slice_bytes_oob", 'fn main() { let b: Bytes = b"abc"; let _ = b[1..10] }'),
        ]
        for tname, tsrc in trap_cases:
            r, _, err = build_and_run(td, tname, tsrc, expect_rc=101)
            check(err is None, f"Runtime bounds/UTF-8 trap `{tname}` -> rc=101", err or "")

        # =====================================================================
        print("\n=== 5. Zero-Overhead Invariant (`examples/hello --strip`) ===")
        # =====================================================================
        hx64 = os.path.join(td, "hello_x64")
        br = run_cmd([SWEAT, "build", os.path.join(ROOT, "examples", "hello"), "--strip", "--no-cache", "-o", hx64, "--human"])
        check(
            br.returncode == 0 and os.path.getsize(hx64) == 840 and not has_pt_interp(hx64),
            f"examples/hello --strip (x86-64) == 840 B with 0 PT_INTERP (got {os.path.getsize(hx64) if br.returncode == 0 else 'ERR'} B)",
            br.stderr.strip(),
        )

        ha64 = os.path.join(td, "hello_a64")
        br2 = run_cmd([SWEAT, "build", os.path.join(ROOT, "examples", "hello"), "--target", "aarch64-linux", "--strip", "--no-cache", "-o", ha64, "--human"])
        check(
            br2.returncode == 0 and os.path.getsize(ha64) == 792 and not has_pt_interp(ha64),
            f"examples/hello --strip (AArch64) == 792 B with 0 PT_INTERP (got {os.path.getsize(ha64) if br2.returncode == 0 else 'ERR'} B)",
            br2.stderr.strip(),
        )

        # =====================================================================
        print("\n=== 6. Frontend Ownership, Borrow, Exhaustiveness & Interpolation Spans ===")
        # =====================================================================
        check_diag(
            td,
            "resource_no_drop_move",
            "resource struct Token { id: Int }\nfn take(t: Token) -> Int { t.id }\nfn main() { let t = Token(id: 1); let _ = take(t); let _ = take(t) }\n",
            "E1044",
        )
        # Check both sides of the eight-slot snapshot boundary and both
        # input orders when a branch moves an outer resource.
        for pad, branch in ((6, "if b { take(t) }"),
                            (7, "if b {} else { take(t) }"),
                            (15, "match b { true {} false { take(t) } }")):
            locals_before = "".join(f"let _x{i} = {i}; " for i in range(pad))
            check_diag(td, f"branch_move_{pad}",
                       "resource struct Ticket { id: Int }\nfn take(t: Ticket) {}\n"
                       "fn checked(b: Bool) { " + locals_before +
                       "let t = Ticket(id: 3); " + branch + "; take(t) }\nfn main() {}\n", "E1044")
        check_diag(
            td,
            "loop_backedge_move",
            "resource struct Res { x: Int }\nimpl Drop for Res { fn drop(inout self) {} }\nfn consume(r: Res) {}\nfn main() { let r = Res(x: 1); var i = 0; while i < 2 { consume(r); i += 1 } }\n",
            "E1044",
        )
        check_diag(
            td,
            "loop_continue_move",
            "resource struct Res { x: Int }\nimpl Drop for Res { fn drop(inout self) {} }\nfn consume(r: Res) {}\nfn main() { var r = Res(x: 1); var i = 0; while i < 2 { i += 1; consume(r); if i == 1 { continue }; r = Res(x: 2) } }\n",
            "E1044",
        )
        check_diag(td, "continue_outside_loop", "fn main() { continue }\n", "E0601")
        check_diag(td, "break_outside_loop", "fn main() { break }\n", "E0601")
        sibling_fields = """
struct Counter { n: Int }
struct Session { panel: Counter, count: Int, items: List[Int], saved: List[Int] }
struct Workspace { left: Session, right: Session, total: Int }
impl Counter {
  fn step(inout self, inout other: Int) { self.n += 1; other += 2 }
}
fn copy(ref src: List[Int], inout dst: List[Int]) { dst.push(src[0usize]) }
fn advance(inout s: Session) {
  s.panel.step(inout s.count)
  copy(s.saved, inout s.items)
}
fn increment(inout a: Int, inout b: Int) { a += 1; b += 2 }
fn update(inout w: Workspace) {
  w.left.panel.step(inout w.right.panel.n)
  increment(inout w.left.panel.n, inout w.left.count)
  increment(inout w.total, inout w.right.panel.n)
  copy(w.left.saved, inout w.right.items)
}
fn main() {
  var values: List[Int] = List.empty()
  values.push(7)
  var s = Session(panel: Counter(n: 1), count: 2, items: values, saved: values)
  advance(inout s)
  assert s.panel.n == 2 && s.count == 4
  assert s.items.len() == 2usize && s.items[1usize] == 7 && s.saved.len() == 1usize
  var w = Workspace(left: s, right: s, total: 0)
  update(inout w)
  assert w.left.panel.n == 4 && w.right.panel.n == 6 && w.left.count == 6 && w.total == 1
  assert w.left.saved.len() == 1usize && w.right.items.len() == 3usize && s.items.len() == 2usize
}
"""
        for tag, flags, runner in [*native_modes, ("release", ["--release"], ())]:
            _, _, err = build_and_run(td, f"sibling_fields_{tag}", sibling_fields, extra_flags=flags, runner=runner)
            check(err is None, f"disjoint fields preserve value semantics ({tag})", err or "")
        prefix = "struct Pair { a: Int, b: Int }\nfn two(inout a: Int, inout b: Int) {}\n"
        for name, call in (
            ("repeated_field", "two(inout p.a, inout p.a)"),
            ("parent_and_field", "both(inout p, inout p.b)"),
            ("read_and_write_field", "read(p.b, inout p.b)"),
        ):
            check_diag(td, name, prefix + "fn both(inout p: Pair, inout n: Int) {}\nfn read(ref a: Int, inout b: Int) {}\n"
                       + "fn main() { var p = Pair(a: 1, b: 2); " + call + " }\n", "E1040")
        # Subscripts can be part of a path, but the index alone never proves separation.
        check_diag(td, "indexed_overlap", prefix +
                   "fn main() { var xs: List[Pair] = List.empty(); xs.push(Pair(a: 1, b: 2)); "
                   "let i = 0usize; two(inout xs[i].a, inout xs[0usize].a) }\n", "E1040")
        check_diag(td, "boxed_siblings", prefix +
                   "fn main() { let p = Box.new(Pair(a: 1, b: 2)); two(inout p.a, inout p.b) }\n", "E1040")
        nested = prefix + "struct Outer { p: Pair, n: Int }\nfn both(inout p: Pair, inout n: Int) {}\n"
        for name, call in (
            ("nested_same", "two(inout o.p.a, inout o.p.a)"),
            ("nested_parent", "both(inout o.p, inout o.p.a)"),
            ("nested_read", "read(o.p, inout o.p.b)"),
        ):
            check_diag(td, name, nested + "fn read(ref p: Pair, inout n: Int) {}\n"
                       + "fn main() { var o = Outer(p: Pair(a: 1, b: 2), n: 3); " + call + " }\n", "E1040")
        _, _, err = build_and_run(td, "indexed_siblings", """
struct Pair { a: Int, b: Int }
struct T { xs: List[Pair], n: Int }
fn two(inout a: Int, inout b: Int) { a += 1; b += 2 }
fn main() {
  var t = T(xs: List.empty(), n: 1)
  t.xs.push(Pair(a: 1, b: 2))
  let old = t
  let i = 0usize
  two(inout t.xs[i].a, inout t.xs[i].b)
  two(inout t.xs[0usize].a, inout t.n)
  assert t.xs[0].a == 3 && t.xs[0].b == 4 && t.n == 3
  assert old.xs[0].a == 1 && old.xs[0].b == 2
}
""")
        check(err is None, "disjoint indexed fields and suffixes", err or "")
        check_diag(
            td,
            "list_ref_aliases_inout",
            "fn hold(ref xs: List[Int], inout ys: List[Int]) { ys.push(xs[0]) }\nfn main() { var xs: List[Int] = List.empty(); xs.push(1); hold(xs, inout xs) }\n",
            "E1040",
        )
        check_diag(
            td,
            "list_push_while_borrowed",
            "fn main() { var xs: List[Int] = List.empty(); xs.push(1); let r = ref xs; xs.push(2); assert r[0] == 1 }\n",
            "E1048",
        )
        check_diag(
            td,
            "bytes_put_u32_while_borrowed",
            "fn main() { var b: Bytes = List.empty(); b.push(0u8); b.push(0u8); b.push(0u8); b.push(0u8); let r = ref b; (inout b).put_u32(0usize, 2u32); assert r.len == 4usize }\n",
            "E1048",
        )
        check_diag(
            td,
            "for_struct_list_mutated",
            "struct Bag { items: List[Int], sum: Int }\nfn step(inout b: Bag, x: Int) { b.sum += x }\nfn main() { var b = Bag(items: List.empty(), sum: 0); for x in b.items { step(inout b, x) } }\n",
            "E1048",
        )
        check_literal_ranges(td)
        check_sparse_substitutions(td)
        check_call_borrows(td)
        check_match_witnesses(td)
        check_pattern_duplicate_bindings(td)
        check_diag(
            td,
            "box_set_while_borrowed",
            "struct Pair { a: Int, b: Int }\nfn main() { let bx = Box.new(Pair(a: 1, b: 2)); let r = ref bx.a; bx.set(Pair(a: 3, b: 4)); assert r == 1 }\n",
            "E1048",
        )
        check_diag(
            td,
            "box_carry_aliases_box_borrow_call",
            "struct Pair { a: Int, b: Int }\nfn bad(ref r: Int, bx: Box[Pair]) -> Int { bx.set(Pair(a: 9, b: 9)); r }\nfn main() { let bx = Box.new(Pair(a: 1, b: 2)); let _ = bad(bx.a, bx) }\n",
            "E1040",
        )
        check_diag(
            td,
            "box_set_drops_io_in_pure_fn",
            "struct Loud { x: Int }\nimpl Drop for Loud { fn drop(inout self) io { println(\"drop\") } }\nfn pure_replace(inout b: Box[Loud]) { b.set(Loud(x: 2)) }\nfn main() io { var b = Box.new(Loud(x: 1)); pure_replace(inout b) }\n",
            "E0801",
        )
        check_diag(
            td,
            "interp_debug_io_in_pure_fn",
            "struct Noisy { x: Int }\nimpl Noisy { pub fn debug(ref self) io -> String { println(\"hi\"); \"n\" } }\nfn pure_fmt(n: Noisy) -> String { \"{n:debug}\" }\nfn main() io { let _ = pure_fmt(Noisy(x: 1)) }\n",
            "E0801",
        )
        forbid_pkg = os.path.join(td, "interp_forbid_pkg")
        os.makedirs(os.path.join(forbid_pkg, "src"), exist_ok=True)
        with open(os.path.join(forbid_pkg, "sweat.json"), "w") as f:
            f.write('{"name":"interp_forbid","version":"0.1.0","edition":"2026","src":"src"}\n')
        with open(os.path.join(forbid_pkg, "src", "raw_helper.swt"), "w") as f:
            f.write('module interp_forbid.raw_helper\npub struct Raw { pub x: Int }\nimpl Raw { pub fn debug(ref self) unsafe -> String { "r" } }\n')
        with open(os.path.join(forbid_pkg, "src", "main.swt"), "w") as f:
            f.write('@forbid(unsafe)\nmodule interp_forbid.main\nuse interp_forbid.raw_helper (Raw)\nfn show(r: Raw) -> String { "{r:debug}" }\nfn main() {}\n')
        fr_forbid = run_cmd([SWEAT, "check", forbid_pkg, "--json"])
        forbid_codes = [json.loads(ln).get("code") for ln in (fr_forbid.stdout + "\n" + fr_forbid.stderr).splitlines() if ln.strip().startswith("{")]
        check(
            fr_forbid.returncode != 0 and "E1801" in forbid_codes,
            "diag interp_debug_unsafe_forbidden -> E1801",
            fr_forbid.stderr.strip(),
        )

        # Verify exact line/col span inside multiline """...""" and non-destructive `sweat fix`
        span_path = os.path.join(td, "interp_span.swt")
        with open(span_path, "w") as f:
            f.write('fn main() {\n  let s = """hello\nworld {missing_ident + 1}"""\n  let _ = s\n}\n')
        sr = run_cmd([SWEAT, "check", span_path, "--json"])
        span_objs = [json.loads(ln) for ln in (sr.stdout + "\n" + sr.stderr).splitlines() if ln.strip().startswith("{")]
        check(
            sr.returncode != 0 and any(o.get("primary", {}).get("start", {}).get("line") == 3 and o.get("primary", {}).get("start", {}).get("col") == 8 for o in span_objs),
            "multiline interpolated string diagnostic reports exact line 3, col 8",
            sr.stderr.strip(),
        )

        fix_path = os.path.join(td, "interp_fix.swt")
        fix_orig = 'fn bump(inout x: Int) -> Int {\n  x += 1\n  x\n}\n\nfn main() {\n  var n = 4\n  let msg = "val={bump(n)}"\n  let _ = msg\n}\n'
        with open(fix_path, "w") as f:
            f.write(fix_orig)
        fr = run_cmd([SWEAT, "fix", fix_path])
        fixed_txt = open(fix_path).read()
        fc = run_cmd([SWEAT, "check", fix_path, "--json"])
        check(
            fr.returncode == 0 and '"val={bump(inout n)}"' in fixed_txt and fc.returncode == 0,
            "sweat fix rewrites missing `inout` inside interpolated string without corrupting source",
            fixed_txt,
        )

        sound_ok_src = '''resource struct Ticket { id: Int }
impl Drop for Ticket { fn drop(inout self) {} }

fn consume(t: Ticket) -> Int { t.id }

fn classify(x: Option[(Bool, Option[Int])]) -> Int {
  match x {
    .none { 0 }
    .some((true, .some(v))) { v }
    .some((true, .none)) { 1 }
    .some((false, _)) { 2 }
  }
}

fn main() {
  var t = Ticket(id: 10)
  let a = consume(t)
  t = Ticket(id: 20)
  var total = a
  var i = 0
  while i < 3 {
    total += consume(t)
    t = Ticket(id: i + 1)
    i += 1
  }
  total += consume(t)
  assert total == 10 + 20 + 1 + 2 + 3
  assert classify(Option.some((true, Option.some(7)))) == 7
  assert classify(Option.some((false, Option.none))) == 2
}
'''
        r_ok, _, err_ok = build_and_run(td, "sound_ok", sound_ok_src)
        check(err_ok is None, "Reassigned moved resource var across loop + nested pattern exhaustiveness", err_ok or "")

    print(f"\nTOTAL: {PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL > 0 else 0)


if __name__ == "__main__":
    main()
