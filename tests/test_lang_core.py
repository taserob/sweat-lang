#!/usr/bin/env python3
"""End-to-end test suite for Core Language Features wave in Sweat self-hosted compiler:
  1. Custom destructors (`Drop` trait) & `with expr as pat { ... }` RAII blocks
  2. Heap indirection (`Box[T]` & `Weak[T]`) with split strong/weak RC (0 leaks on cycles)
  3. Operator overloading (`Add`, `Sub`, `Mul`, `Div`, `Rem`, `Neg`, `Eq`, `Ord`, compound assign)
  4. `@derive(Eq, Hash, Json, Debug)` on `enum`s (unit, positional, named, generic, nested, recursive)
  5. Custom `Iterator` trait (`for x in my_iter`, `for x in inout my_iter`, `Drop` & heap elements)
  6. Executable contracts (`requires`, `ensures` with `result` & `old(...)`, `example` in `sweat test`)
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile

if __package__:
    from .language_cases import LANGUAGE_CASES
else:
    from language_cases import LANGUAGE_CASES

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


def run_cmd(cmd, stdin_data=None, env=None, cwd=None, timeout=20):
    return subprocess.run(
        cmd,
        input=stdin_data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        cwd=cwd,
        timeout=timeout,
    )


def build_and_run(td, name, src, extra_build_flags=None, expect_rc=0):
    fpath = os.path.join(td, f"{name}.swt")
    bpath = os.path.join(td, f"{name}.bin")
    with open(fpath, "w") as f:
        f.write(src)
    cmd = [SWEAT, "build", fpath, "-o", bpath, "--human"] + (extra_build_flags or [])
    br = run_cmd(cmd)
    if br.returncode != 0:
        return None, f"build failed (rc={br.returncode}): {br.stderr.strip()}"
    rr = run_cmd([bpath])
    if expect_rc is not None and rr.returncode != expect_rc:
        return rr, f"expected rc={expect_rc}, got rc={rr.returncode}; stdout={rr.stdout!r}; stderr={rr.stderr!r}"
    return rr, None


def test_language_cases(td):
    for path, expected, label in LANGUAGE_CASES:
        src = path.read_text(encoding="utf-8")
        for mode, flags in [("opt", []), ("no-opt", ["--no-opt"])]:
            rr, err = build_and_run(td, f"{path.stem}_{mode}", src, extra_build_flags=flags)
            check(
                err is None and rr.stdout.strip() == expected,
                f"{label} [{mode}]",
                err or f"got stdout={rr.stdout.strip()!r}, expected={expected!r}",
            )
    for name, signature, code in (
        ("owned_eq", "self, other: Item", "E1044"),
        ("mutable_eq", "inout self, ref other: Item", "E0601"),
    ):
        check_diag(td, name, f"""
struct Item {{ n: Int }}
impl Drop for Item {{ fn drop(inout self) {{}} }}
impl Item {{ fn eq({signature}) -> Bool {{ self.n == other.n }} }}
fn main() {{ let x = (Item(n: 1), 2); let _ = x == x }}
""", code)
    check_diag(td, "moved_before_eq", """
struct Item { n: Int }
impl Drop for Item { fn drop(inout self) {} }
impl Item { fn eq(ref self, ref other: Item) -> Bool { self.n == other.n } }
fn take(x: (Item, Int)) -> (Item, Int) { x }
fn main() { let x = (Item(n: 1), 2); let _ = x == take(x) }
""", "E1044")


def check_diag(td, name, src, expect_code):
    fpath = os.path.join(td, f"{name}.swt")
    with open(fpath, "w") as f:
        f.write(src)
    r = run_cmd([SWEAT, "check", fpath, "--json"])
    codes = []
    for line in r.stderr.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                codes.append(json.loads(line).get("code", ""))
            except json.JSONDecodeError:
                pass
    check(
        r.returncode != 0 and expect_code in codes,
        f"diag {name} -> {expect_code}",
        f"rc={r.returncode}, codes={codes}, stderr={r.stderr.strip()[:250]}",
    )


def test_function_context_growth(td):
    bindings = "".join(f"  let n{i} = n{i - 1} + 1\n" for i in range(1, 80))
    loops = "  loop {\n" * 18 + "  count += 1\n" + "  break\n  }\n" * 18
    source = f"""module growth
fn main() {{
  let n0 = 1
{bindings}  let last: @type_of(n79) = n79
  var count = 0
{loops}  assert count == 1 && last == 80 && n0 == 1
}}
"""
    _, err = build_and_run(td, "growth", source)
    check(err is None, "nested loops and a type query preserve earlier locals", err)

    bindings = "".join(f"  var x{i} = {i}\n  let r{i} = ref x{i}\n" for i in range(40))
    for i in (0, 39):
        source = f"""module retained
fn bump(inout x: Int) {{ x += 1 }}
fn main() {{
{bindings}  bump(inout x{i})
}}
"""
        check_diag(td, f"borrow_growth_{i}", source, "E1048")


def test_truncate_diagnostics(td):
    for name, body, code in [
        ("immutable", "let xs = List.from([1])\nxs.truncate(0)", "E0660"),
        ("borrow", "var xs = Bytes.empty()\nlet view = ref xs\nxs.truncate(0)", "E1048"),
        ("boxed", 'var xs = Box.new(List.from(["a"]))\nlet view = ref xs\nxs.truncate(0)', "E1048"),
        ("missing", "var xs = Bytes.empty()\nxs.truncate()", "E0601"),
        ("extra", 'var xs = List.from(["a"])\nxs.truncate(1, 1)', "E0601"),
        ("type", "var xs = List.from([1])\nxs.truncate(true)", "E0601"),
    ]:
        check_diag(td, f"truncate_{name}", f"fn main() {{\n{body}\n}}\n", code)


def test_join_and_pattern_borrows(td):
    # A borrow bound through an `if`/`match` join or a pattern over a
    # borrowed scrutinee must stay tracked while the alias is live (E1048),
    # exactly like `let r = ref xs`. A borrow created inside a branch block
    # must not escape that block (E1042).
    negatives = [
        ("join_if_ref_assign", """
fn main() {
  var xs = List.from([1])
  let r = if true { ref xs } else { ref xs }
  xs = List.from([9])
  assert r[0usize] == 1
}
""", "E1048"),
        ("join_if_ref_push", """
fn main() {
  var xs = List.from([1])
  let r = if true { ref xs } else { ref xs }
  xs.push(2)
  assert r[0usize] == 1
}
""", "E1048"),
        ("join_else_if_ref_push", """
fn main() {
  var xs = List.from([1])
  var ys = List.from([7])
  let r = if false { ref ys } else if true { ref xs } else { ref ys }
  xs.push(2)
  assert r[0usize] == 1
}
""", "E1048"),
        ("join_match_ref_push", """
fn main() {
  var xs = List.from([1])
  var o: Option[Int] = Option.some(1)
  let r = match o {
    .some(_) { ref xs }
    .none { ref xs }
  }
  xs.push(2)
  assert r[0usize] == 1
}
""", "E1048"),
        ("join_if_ref_block_escape", """
fn main() {
  var xs = List.from([5])
  let r = if true {
    var q = List.from([1])
    ref q
  } else { ref xs }
  assert r[0usize] == 1
}
""", "E1042"),
        ("join_match_ref_block_escape", """
fn main() {
  var xs = List.from([5])
  var o: Option[Int] = Option.some(1)
  let r = match o {
    .some(_) {
      var q = List.from([1])
      ref q
    }
    .none { ref xs }
  }
  assert r[0usize] == 5
}
""", "E1042"),
        ("pattern_match_ref_scrutinee_push", """
fn main() {
  var xs = List.from([1])
  match ref xs {
    v {
      xs.push(2)
      assert v[0usize] == 1
    }
  }
}
""", "E1048"),
        ("pattern_match_ref_int_assign", """
fn main() {
  var n = 1
  match ref n {
    v {
      n = 9
      assert v == 1
    }
  }
}
""", "E1048"),
        ("pattern_match_ref_enum_assign", """
fn main() {
  var o: Option[List[Int]] = Option.some(List.from([1]))
  match ref o {
    .some(v) {
      let r = ref v
      o = Option.none
      assert r[0usize] == 1
    }
    .none {}
  }
}
""", "E1048"),
        ("pattern_iflet_ref_assign", """
fn main() {
  var o: Option[List[Int]] = Option.some(List.from([1]))
  if let v = ref o {
    o = Option.some(List.from([9]))
    assert true
  }
}
""", "E1048"),
        ("pattern_match_inout_scrutinee_push", """
fn main() {
  var xs = List.from([1])
  match (inout xs) {
    v {
      xs.push(2)
      assert v[0usize] == 1
    }
  }
}
""", "E1048"),
    ]
    for name, src, code in negatives:
        check_diag(td, name, src, code)

    # Borrow tracking is scope based: once the arm/block that bound the
    # alias ends, the source may be mutated again.
    rr, err = build_and_run(td, "pattern_borrow_ends_with_arm", """
use std.io (println)
fn main() io {
  var xs = List.from([1])
  var o: Option[Int] = Option.some(1)
  match o {
    .some(v) {
      let r = ref xs
      println("{r[0usize]}")
    }
    .none {}
  }
  xs.push(2)
  let n = xs.len()
  println("{n}")
}
""")
    check(err is None and rr.stdout.strip().splitlines() == ["1", "2"], "borrow in match arm ends at arm scope", err or rr.stdout)

    # An owned scrutinee reaches its arm as a temporary copy, so assigning
    # the source binding in the arm does not alias the payload binding.
    rr, err = build_and_run(td, "pattern_owned_scrutinee_assign", """
use std.io (println)
fn main() io {
  var o: Option[List[Int]] = Option.some(List.from([1]))
  match o {
    .some(v) {
      o = Option.none
      println("{v[0usize]}")
    }
    .none {}
  }
}
""")
    check(err is None and rr.stdout.strip() == "1", "owned match scrutinee payload is a copy", err or rr.stdout)

    # A join-produced borrow with no later mutation is fine.
    rr, err = build_and_run(td, "join_ref_read_only", """
use std.io (println)
fn main() io {
  var xs = List.from([1])
  let r = if true { ref xs } else { ref xs }
  println("{r[0usize]}")
}
""")
    check(err is None and rr.stdout.strip() == "1", "join-produced borrow reads the source", err or rr.stdout)


def test_drop_and_with(td):
    for mode in ("ref", "inout"):
        check_diag(td, f"borrowed_iterator_move_{mode}", f"""
struct Cursor {{ pos: Int }}
impl Drop for Cursor {{ fn drop(inout self) {{}} }}
impl Cursor {{ fn next(inout self) -> Option[Int] {{ Option.none }} }}
fn bad({mode} c: Cursor) {{ for _ in c {{}} }}
fn main() {{}}
""", "E1044")
    check_diag(td, "owned_next", """
struct Cursor { pos: Int }
impl Cursor { fn next(self) -> Option[Int] { Option.none } }
fn main() { for _ in Cursor(pos: 0) {} }
""", "E0601")

    # Negative compile-time test: use-after-move on Drop struct
    uam_src = """
struct Res { x: Int }
impl Drop for Res {
  fn drop(inout self) {}
}
fn take(r: Res) -> Int { r.x }
fn main() {
  let r = Res(x: 1)
  let _ = take(r)
  let _ = r.x
}
"""
    check_diag(td, "drop_use_after_move", uam_src, "E1044")

    # Negative compile-time tests: CLASS_RESOURCE (Drop) cannot be duplicated via List, closure, Option.unwrap_or, Mutex.get
    drop_hdr = """
struct Guard { name: String }
impl Drop for Guard {
  fn drop(inout self) {}
}
"""
    check_diag(
        td,
        "collect_resource",
        "use std.thread (parallel_collect)\n" + drop_hdr + """
fn main() {
  let _ = parallel_collect(2usize, fn(i: USize) -> Guard { Guard(name: "g-{i}") })
}
""",
        "E1044",
    )
    check_diag(
        td,
        "list_drop_alias",
        drop_hdr + """
fn main() {
  var xs: List[Guard] = List.empty()
  xs.push(Guard(name: "a"))
  var ys = xs
  xs.push(Guard(name: "b"))
  let _ = ys.len()
}
""",
        "E1044",
    )
    check_diag(
        td,
        "list_drop_index_copy",
        drop_hdr + """
fn main() {
  var xs: List[Guard] = List.empty()
  xs.push(Guard(name: "a"))
  let g = xs[0]
  let _ = g.name
}
""",
        "E1044",
    )
    check_diag(
        td,
        "list_drop_get_copy",
        drop_hdr + """
fn main() {
  var xs: List[Guard] = List.empty()
  xs.push(Guard(name: "a"))
  let _ = xs.get(0usize)
}
""",
        "E1044",
    )
    check_diag(
        td,
        "list_drop_for_copy",
        drop_hdr + """
fn main() {
  var xs: List[Guard] = List.empty()
  xs.push(Guard(name: "a"))
  for g in xs {
    let _ = g.name
  }
}
""",
        "E1044",
    )
    check_diag(
        td,
        "closure_drop_capture",
        drop_hdr + """
fn main() {
  let g = Guard(name: "a")
  let f = fn() -> String { g.name }
  let _ = f()
}
""",
        "E1044",
    )
    check_diag(
        td,
        "option_drop_unwrap_or",
        drop_hdr + """
fn main() {
  let o = Option.some(Guard(name: "a"))
  let g = o.unwrap_or(Guard(name: "b"))
  let _ = g.name
}
""",
        "E1044",
    )
    check_diag(
        td,
        "mutex_drop_get",
        drop_hdr + """
fn main() {
  let m = Mutex.new(Guard(name: "a"))
  let g = m.get()
  let _ = g.name
}
""",
        "E1044",
    )


def test_move_state_merges(td):
    # Regression tests for move-state merges at control-flow joins (H1):
    # match-guard fallthrough, loop exits via break nested in a branch,
    # and `select` arms must merge moved state like `if`/`match` arms do.
    hdr = """
resource struct Res { x: Int }
impl Drop for Res { fn drop(inout self) {} }
fn take(r: Res) -> Int { r.x }
fn takeb(r: Res) -> Bool { false }
"""
    check_diag(td, "match_guard_move_next_arm", hdr + """
fn main() {
  let r = Res(x: 1)
  match 1 { 1 if takeb(r) {} _ { let _ = take(r) } }
}
""", "E1044")
    check_diag(td, "match_guard_move_after", hdr + """
fn main() {
  let r = Res(x: 1)
  match true { true if takeb(r) {} _ {} }
  let _ = take(r)
}
""", "E1044")
    check_diag(td, "while_break_in_if_move_use_after", hdr + """
fn main() {
  let r = Res(x: 1)
  var i = 0
  while i < 2 { i += 1; if true { let _ = take(r); break } }
  let _ = take(r)
}
""", "E1044")
    check_diag(td, "loop_break_in_match_move_use_after", hdr + """
fn main() {
  let r = Res(x: 1)
  loop { match 1 { 1 { let _ = take(r); break } _ {} } }
  let _ = take(r)
}
""", "E1044")
    check_diag(td, "select_arm_move_reassign_use_after", hdr + """
fn main() async {
  let ch: Channel[Int] = Channel.new(1usize)
  var r = Res(x: 1)
  select {
    _ = ch.recv() { let _ = take(r) }
    default { r = Res(x: 2) }
  }
  let _ = take(r)
}
""", "E1044")
    check_diag(td, "and_rhs_move_use_after", hdr + """
fn main() {
  let r = Res(x: 1)
  let b = true
  let _ = b && takeb(r)
  let _ = take(r)
}
""", "E1044")

    # Guard-false path reassigns before use: valid on every path.
    rr, err = build_and_run(td, "match_guard_move_reassign_valid", "use std.io (print)\n" + hdr + """
fn main() io {
  var r = Res(x: 1)
  match 1 { 1 if takeb(r) {} _ { r = Res(x: 2); assert take(r) == 2 } }
  print("ok")
}
""")
    check(err is None and rr.stdout.strip() == "ok", "guard move then reassign in next arm is valid", err or repr(rr.stdout))
    # Break path moves, but the owner is reassigned after the loop.
    rr, err = build_and_run(td, "while_break_move_reassign_valid", "use std.io (print)\n" + hdr + """
fn main() io {
  var r = Res(x: 1)
  var i = 0
  while i < 2 { i += 1; match 1 { 1 { let _ = take(r); break } _ {} } }
  r = Res(x: 3)
  assert take(r) == 3
  print("ok")
}
""")
    check(err is None and rr.stdout.strip() == "ok", "break-in-match move then reassign after loop is valid", err or repr(rr.stdout))


def test_box_shadowing(td):
    # User-defined struct Box[T] still shadows built-in cleanly
    shadow_src = """
use std.io (print)
struct Box[T] { val: T }
fn main() io {
  let b = Box.[Int](val: 99)
  assert b.val == 99
  print("shadow-ok")
}
"""
    rr, err = build_and_run(td, "box_shadow", shadow_src)
    check(err is None and rr.stdout.strip() == "shadow-ok", "user struct Box[T] shadows built-in cleanly", err or repr(rr.stdout))


def test_contract_failures_and_examples(td):
    # Negative runtime test 1: requires violation traps (rc != 0, panic rc=101)
    req_fail_src = """
fn must_pos(x: Int) -> Int {
  requires x > 0
  x
}
fn main() {
  let _ = must_pos(-1)
}
"""
    rr, err = build_and_run(td, "req_fail", req_fail_src, expect_rc=101)
    check(err is None, "violated `requires` panics at runtime (rc=101)", err or "")

    # Negative runtime test 2: ensures violation on implicit return traps (rc=101)
    ens_fail_src = """
fn buggy_abs(x: Int) -> Int {
  ensures result >= 0
  x
}
fn main() {
  let _ = buggy_abs(-7)
}
"""
    rr, err = build_and_run(td, "ens_fail", ens_fail_src, expect_rc=101)
    check(err is None, "violated `ensures` (result) panics at runtime (rc=101)", err or "")

    # Negative runtime test 3: ensures violation on early `return` traps (rc=101)
    ens_early_src = """
fn buggy_early(x: Int) -> Int {
  ensures result > 0
  if x < 0 {
    return x
  }
  x + 1
}
fn main() {
  let _ = buggy_early(-3)
}
"""
    rr, err = build_and_run(td, "ens_early_fail", ens_early_src, expect_rc=101)
    check(err is None, "violated `ensures` on early `return` panics (rc=101)", err or "")

    # Negative runtime test 4: ensures violation with `old(...)` traps (rc=101)
    ens_old_src = """
fn buggy_inc(inout n: Int) {
  ensures n == old(n) + 1
  n += 2
}
fn main() {
  var k = 5
  buggy_inc(inout k)
}
"""
    rr, err = build_and_run(td, "ens_old_fail", ens_old_src, expect_rc=101)
    check(err is None, "violated `ensures` with `old(...)` panics (rc=101)", err or "")

    # Negative compile-time test: non-Bool contract rejected with E0601
    check_diag(
        td,
        "req_non_bool",
        "fn f(x: Int) -> Int {\n  requires x\n  x\n}\nfn main() { let _ = f(1) }\n",
        "E0601",
    )
    check_diag(
        td,
        "ens_non_bool",
        "fn f(x: Int) -> Int {\n  ensures result\n  x\n}\nfn main() { let _ = f(1) }\n",
        "E0601",
    )

    # `sweat test` auto-discovers and runs `example` blocks/expressions alongside `test` blocks
    ex_pass_path = os.path.join(td, "examples_pass.swt")
    with open(ex_pass_path, "w") as f:
        f.write("""
fn abs_val(x: Int) -> Int {
  ensures result >= 0
  example abs_val(0) == 0
  example abs_val(-5) == 5
  example {
    assert abs_val(7) == 7
    assert abs_val(-12) == 12
  }
  if x < 0 { 0 - x } else { x }
}

fn id_gen[T](x: T) -> T {
  example id_gen(42) == 42
  x
}

struct Calc { base: Int }
impl Calc {
  fn add(ref self, v: Int) -> Int {
    example Calc(base: 10).add(5) == 15
    self.base + v
  }
}

example "top_level_ex" {
  assert abs_val(-9) == 9
}

test "regular_test" {
  assert abs_val(-3) == 3
}
""")
    tr = run_cmd([SWEAT, "test", ex_pass_path])
    out = tr.stdout + tr.stderr
    check(
        tr.returncode == 0
        and "[PASS] example: abs_val #1" in out
        and "[PASS] example: abs_val #2" in out
        and "[PASS] example: abs_val #3" in out
        and "[PASS] example: id_gen #1" in out
        and "[PASS] example: add #1" in out
        and "[PASS] top_level_ex" in out
        and "[PASS] regular_test" in out,
        "sweat test executes function/generic/method/top-level `example`s alongside `test`",
        f"rc={tr.returncode}, out={out!r}",
    )

    # Failing `example` reports [FAIL] and exits non-zero, while fork-isolation runs subsequent tests
    ex_fail_path = os.path.join(td, "examples_fail.swt")
    with open(ex_fail_path, "w") as f:
        f.write("""
fn bad_double(x: Int) -> Int {
  example bad_double(3) == 6
  x + 1
}

test "still_runs_after_failed_example" {
  assert 1 + 1 == 2
}
""")
    tfr = run_cmd([SWEAT, "test", ex_fail_path])
    fout = tfr.stdout + tfr.stderr
    check(
        tfr.returncode != 0
        and "[FAIL] example: bad_double #1" in fout
        and "[PASS] still_runs_after_failed_example" in fout,
        "sweat test catches failing `example` and continues remaining tests",
        f"rc={tfr.returncode}, out={fout!r}",
    )


def test_fix_positions(td):
    lines = [
        "module positions",
        "use std.io (println)",
        "",
        "fn demo(_a: Int, // -> ignored",
        "        _b: Int) /* café 😊 */ -> Unit {",
        "  /* 中文e\u0301 */ let x = 1",
        "  x = 2",
        '  println("x")',
        "}",
    ]
    for name, endings in [("lf", ["\n"]), ("crlf", ["\r\n"]), ("cr", ["\r"]),
                          ("mixed", ["\r", "\r\n", "\n"])]:
        path = os.path.join(td, f"positions_{name}.swt")
        source = "".join(line + endings[i % len(endings)] for i, line in enumerate(lines)).encode()
        with open(path, "wb") as f:
            f.write(source)
        result = run_cmd([SWEAT, "check", path, "--json"])
        edits = {}
        for line in result.stderr.splitlines():
            diag = json.loads(line)
            for fix in diag["fixes"]:
                for edit in fix["edits"]:
                    edits[diag["code"]] = (edit["start"], edit["end"])

        def pos(token, delta=0):
            offset = source.index(token) + delta
            prefix = source[:offset].decode().replace("\r\n", "\n").replace("\r", "\n")
            return {"line": prefix.count("\n") + 1, "col": len(prefix.split("\n")[-1]) + 1, "byte": offset}

        arrow = pos(b"-> Unit")
        expected = {"E0801": (arrow, arrow), "E0660": (pos(b"let x"), pos(b"let x", 3))}
        check(result.returncode == 1 and edits == expected,
              f"{name} fix spans use scalar columns and original byte offsets", result.stderr)
        fixed = run_cmd([SWEAT, "fix", path])
        with open(path, "rb") as f:
            actual = f.read()
        check(fixed.returncode == 0 and actual == source.replace(b"-> Unit", b"io -> Unit").replace(b"let x", b"var x"),
              f"{name} effect and binding fixes preserve other bytes", fixed.stdout + fixed.stderr)


def main():
    global SWEAT
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=None, help="Path to sweat compiler binary")
    args = ap.parse_args()
    if args.compiler:
        SWEAT = args.compiler

    if not os.path.exists(SWEAT):
        print(f"ERROR: compiler not found at {SWEAT}", file=sys.stderr)
        sys.exit(2)

    with tempfile.TemporaryDirectory(prefix="sweat_lang_core_") as td:
        test_function_context_growth(td)
        test_truncate_diagnostics(td)
        test_join_and_pattern_borrows(td)
        test_language_cases(td)
        test_drop_and_with(td)
        test_move_state_merges(td)
        test_box_shadowing(td)
        test_contract_failures_and_examples(td)
        test_fix_positions(td)

    print(f"\nTOTAL: {PASS} passed, {FAIL} failed")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
