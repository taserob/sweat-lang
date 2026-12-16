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


def build_and_run_both_modes(td, name, src, expect_stdout, label):
    for mode, flags in [("opt", []), ("no-opt", ["--no-opt"])]:
        rr, err = build_and_run(td, f"{name}_{mode}", src, extra_build_flags=flags, expect_rc=0)
        check(
            err is None and rr.stdout.strip() == expect_stdout,
            f"{label} [{mode}]",
            err or f"got stdout={rr.stdout.strip()!r}, expected={expect_stdout!r}",
        )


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


def test_drop_and_with(td):
    print("\n=== 1. Custom Destructors (Drop) & with RAII Blocks ===")
    src = """
use std.io (print)
use std.rt (heap_live_count)

struct Log {
  events: List[Int]
}

struct Guard {
  id: Int
  label: String
  log: Box[Log]
}

impl Drop for Guard {
  fn drop(inout self) {
    self.log.events.push(self.id)
  }
}

fn consume_guard(g: Guard) -> Int {
  let id = g.id
  id
}

fn rewrap_guard(g: Guard, new_id: Int) -> Guard {
  let lg = g.log
  Guard(id: new_id, label: "rewrap-" + g.label, log: lg)
}

fn early_ret_drop(log: Box[Log], flag: Bool) -> Int {
  let g1 = Guard(id: 10, label: "a", log: log)
  if flag {
    let g2 = Guard(id: 11, label: "b", log: log)
    return g1.id + g2.id
  }
  99
}

struct MyErr { code: Int }

fn maybe_fail(ok_flag: Bool) fails MyErr -> Int {
  if !ok_flag {
    fail MyErr(code: 7)
  }
  42
}

fn try_fail_drop(log: Box[Log], ok_flag: Bool) fails MyErr -> Int {
  let g = Guard(id: 20, label: "try", log: log)
  let v = maybe_fail(ok_flag)?
  v + g.id
}

fn cond_move(log: Box[Log], do_move: Bool) -> Int {
  let g = Guard(id: 30, label: "cond", log: log)
  if do_move {
    return consume_guard(g)
  }
  0
}

struct Holder {
  g: Guard
  tag: Int
}

struct GenGuard[T] {
  id: Int
  payload: T
  log: Box[Log]
}

impl[T] Drop for GenGuard[T] {
  fn drop(inout self) {
    self.log.events.push(self.id)
  }
}

struct Lock {
  id: Int
  log: Box[Log]
}

impl Enter for Lock {
  fn enter(inout self) -> Unit {
    self.log.events.push(self.id)
  }
}

impl Drop for Lock {
  fn drop(inout self) {
    self.log.events.push(0 - self.id)
  }
}

struct Pool {
  handle: Int
  log: Box[Log]
}

impl Enter for Pool {
  fn enter(inout self) -> Int {
    self.log.events.push(self.handle)
    self.handle * 10
  }
}

impl Drop for Pool {
  fn drop(inout self) {
    self.log.events.push(0 - self.handle)
  }
}

fn with_early_return(log: Box[Log]) -> Int {
  with Lock(id: 50, log: log) as lk {
    if lk.id == 50 {
      return 123
    }
    0
  }
}

fn with_try_fail(log: Box[Log]) fails MyErr -> Int {
  with Lock(id: 60, log: log) as _ {
    let v = maybe_fail(false)?
    v
  }
}

enum DropEnum {
  alive(id: Int, msg: String, log: Box[Log])
  dead(Int, Box[Log])
}

impl Drop for DropEnum {
  fn drop(inout self) {
    match self {
      .alive(id: i, msg: _, log: lg) {
        var ml = lg
        ml.events.push(i)
      }
      .dead(i, lg) {
        var ml = lg
        ml.events.push(i)
      }
    }
  }
}

struct StrPool {
  prefix: String
  log: Box[Log]
}

impl Enter for StrPool {
  fn enter(inout self) -> String {
    self.log.events.push(90)
    self.prefix + ":open"
  }
}

impl Drop for StrPool {
  fn drop(inout self) {
    self.log.events.push(-90)
  }
}

struct GuardPool {
  log: Box[Log]
}

impl Enter for GuardPool {
  fn enter(inout self) -> Guard {
    self.log.events.push(100)
    Guard(id: -101, label: "handle", log: self.log)
  }
}

impl Drop for GuardPool {
  fn drop(inout self) {
    self.log.events.push(-100)
  }
}

fn run_all() io {
  var log = Box.new(Log(events: List.empty()))

  /* 1a. LIFO scope exit */
  if true {
    let _a = Guard(id: 1, label: "one", log: log)
    let _b = Guard(id: 2, label: "two", log: log)
  }
  assert log.events.len() == 2usize
  assert log.events[0] == 2
  assert log.events[1] == 1

  /* 1b. Variable overwrite & self-transforming overwrite */
  if true {
    var g = Guard(id: 3, label: "v1", log: log)
    g = Guard(id: 4, label: "v2", log: log)
    assert log.events.len() == 3usize
    assert log.events[2] == 3
    g = rewrap_guard(g, 5)
    assert log.events.len() == 4usize
    assert log.events[3] == 4
  }
  assert log.events.len() == 5usize
  assert log.events[4] == 5

  /* 1c. Early return drops in LIFO order */
  let er = early_ret_drop(log, true)
  assert er == 21
  assert log.events.len() == 7usize
  assert log.events[5] == 11
  assert log.events[6] == 10

  /* 1d. ? / fail propagation drops deterministically */
  let r_fail = try_fail_drop(log, false)
  assert r_fail.is_err()
  assert log.events.len() == 8usize
  assert log.events[7] == 20
  let r_ok = try_fail_drop(log, true)
  assert r_ok.is_ok()
  assert log.events.len() == 9usize
  assert log.events[8] == 20

  /* 1e. Conditional move drops exactly once on both paths */
  assert cond_move(log, true) == 30
  assert log.events.len() == 10usize
  assert log.events[9] == 30
  assert cond_move(log, false) == 0
  assert log.events.len() == 11usize
  assert log.events[10] == 30

  /* 1f. Match moving resource out of Option without double-drop */
  if true {
    let og = Option.some(Guard(id: 40, label: "opt", log: log))
    match og {
      .some(inner) {
        assert inner.id == 40
      }
      .none {
        assert false
      }
    }
    assert log.events.len() == 12usize
    assert log.events[11] == 40
  }
  assert log.events.len() == 12usize

  /* 1g. Struct holding Drop field + Generic impl[T] Drop */
  if true {
    let h = Holder(g: Guard(id: 41, label: "held", log: log), tag: 9)
    assert h.tag == 9
    let gg = GenGuard.[String](id: 42, payload: "hello", log: log)
    assert gg.payload == "hello"
  }
  assert log.events.len() == 14usize
  assert log.events[12] == 42
  assert log.events[13] == 41

  /* 1h. with block without Enter hook, as value expression, plus break in loop */
  let wval = with Guard(id: 45, label: "raii", log: log) as g {
    g.id = 46
    g.id + 100
  }
  assert wval == 146
  assert log.events.len() == 15usize
  assert log.events[14] == 46

  var bi = 0
  while bi < 3 {
    bi += 1
    with Guard(id: 47, label: "brk", log: log) as _ {
      if bi == 2 {
        break
      }
    }
  }
  assert bi == 2
  assert log.events.len() == 17usize
  assert log.events[15] == 47
  assert log.events[16] == 47

  /* 1i. with block with Enter -> Unit (early return & ? fail) */
  assert with_early_return(log) == 123
  assert log.events.len() == 19usize
  assert log.events[17] == 50
  assert log.events[18] == -50

  let wf = with_try_fail(log)
  assert wf.is_err()
  assert log.events.len() == 21usize
  assert log.events[19] == 60
  assert log.events[20] == -60

  /* 1j. with block with Enter -> value handle + nested with */
  let pval = with Pool(handle: 70, log: log) as h {
    with Lock(id: 71, log: log) as _ {
      h + 5
    }
  }
  assert pval == 705
  assert log.events.len() == 25usize
  assert log.events[21] == 70
  assert log.events[22] == 71
  assert log.events[23] == -71
  assert log.events[24] == -70

  /* 1k. Custom Drop on an enum with heap payload (runs before payload drop) */
  if true {
    let _e1 = DropEnum.alive(id: 80, msg: "hello", log: log)
    let _e2 = DropEnum.dead(81, log)
  }
  assert log.events.len() == 27usize
  assert log.events[25] == 81
  assert log.events[26] == 80

  /* 1l. Enter returning droppable String handle (both handle and resource drop cleanly) */
  let hlen = with StrPool(prefix: "conn", log: log) as conn_name {
    assert conn_name == "conn:open"
    conn_name.len()
  }
  assert hlen == 9usize
  assert log.events.len() == 29usize
  assert log.events[27] == 90
  assert log.events[28] == -90

  /* 1m. Regression: `with expr as _` MUST run body BEFORE dropping resource (no-Enter, Enter->Unit, Enter->Guard, tuple wildcard) */
  let n0 = log.events.len()
  with Guard(id: 201, label: "wild-guard", log: log) as _ {
    log.events.push(200)
  }
  assert log.events.len() == n0 + 2usize
  assert log.events[n0] == 200
  assert log.events[n0 + 1usize] == 201

  let n1 = log.events.len()
  with Lock(id: 210, log: log) as _ {
    log.events.push(211)
  }
  assert log.events.len() == n1 + 3usize
  assert log.events[n1] == 210
  assert log.events[n1 + 1usize] == 211
  assert log.events[n1 + 2usize] == -210

  let n2 = log.events.len()
  with GuardPool(log: log) as _ {
    log.events.push(220)
  }
  assert log.events.len() == n2 + 4usize
  assert log.events[n2] == 100
  assert log.events[n2 + 1usize] == 220
  assert log.events[n2 + 2usize] == -101
  assert log.events[n2 + 3usize] == -100

  let n3 = log.events.len()
  with (Guard(id: 231, label: "g1", log: log), Guard(id: 232, label: "g2", log: log)) as (_a, _) {
    log.events.push(230)
  }
  assert log.events.len() == n3 + 3usize
  assert log.events[n3] == 230
  assert log.events[n3 + 1usize] == 232
  assert log.events[n3 + 2usize] == 231

  let n4 = log.events.len()
  with (Guard(id: 241, label: "g1", log: log), Guard(id: 242, label: "g2", log: log)) as (a, _) {
    let _ = consume_guard(a)
    log.events.push(240)
  }
  assert log.events.len() == n4 + 3usize
  assert log.events[n4] == 241
  assert log.events[n4 + 1usize] == 240
  assert log.events[n4 + 2usize] == 242

  /* 1n. Valid unique List[Guard]: push, borrowed field read xs[0].id, pop, single drop (0 leaks) */
  let n5 = log.events.len()
  if true {
    var gs: List[Guard] = List.empty()
    gs.push(Guard(id: 251, label: "a", log: log))
    gs.push(Guard(id: 252, label: "b", log: log))
    assert gs[0].id == 251
    match gs.pop() {
      .some(popped) { assert popped.id == 252 }
      .none { assert false }
    }
    assert log.events.len() == n5 + 1usize
    assert log.events[n5] == 252
  }
  assert log.events.len() == n5 + 2usize
  assert log.events[n5 + 1usize] == 251

  print("drop-with-ok")
}

fn main() io {
  run_all()
  assert heap_live_count() == 0
}
"""
    build_and_run_both_modes(td, "drop_with", src, "drop-with-ok", "Drop + with RAII (0 leaks)")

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


def test_box_and_weak(td):
    print("\n=== 2. Heap Indirection (Box[T] & Weak[T]) ===")
    src = """
use std.io (print)
use std.rt (heap_live_count)

enum Expr {
  lit(Int)
  neg(Box[Expr])
  add(Box[Expr], Box[Expr])
  mul(Box[Expr], Box[Expr])
}

impl Expr {
  fn eval(ref self) -> Int {
    match self {
      .lit(v) { v }
      .neg(e) { 0 - e.eval() }
      .add(l, r) { l.eval() + r.eval() }
      .mul(l, r) { l.eval() * r.eval() }
    }
  }
}

fn eval_box_match(b: Box[Expr]) -> Int {
  /* Auto-deref match directly on Box[Expr] */
  match b {
    .lit(v) { v }
    .neg(e) { 0 - e.eval() }
    .add(l, r) { l.eval() + r.eval() }
    .mul(l, r) { l.eval() * r.eval() }
  }
}

struct ListNode {
  val: Int
  next: Option[Box[ListNode]]
}

fn sum_list(cur: Option[Box[ListNode]]) -> Int {
  match cur {
    .none { 0 }
    .some(node) { node.val + sum_list(node.next) }
  }
}

struct TreeNode {
  name: String
  parent: Weak[TreeNode]
  children: List[Box[TreeNode]]
}

struct DropCounter {
  hits: Box[Int]
}

struct DropItem {
  tag: Int
  counter: Box[Int]
}

impl Drop for DropItem {
  fn drop(inout self) {
    self.counter.set(self.counter.get() + self.tag)
  }
}

/* Mutually recursive cyclic types via Box + Weak */
struct Dept {
  title: String
  members: List[Box[Person]]
}

struct Person {
  name: String
  dept: Weak[Dept]
}

/* Binary tree stress test via Box */
struct BinTree {
  val: Int
  left: Option[Box[BinTree]]
  right: Option[Box[BinTree]]
}

fn make_tree(depth: Int, v: Int) -> Box[BinTree] {
  if depth <= 0 {
    return Box.new(BinTree(val: v, left: Option.none, right: Option.none))
  }
  Box.new(BinTree(
    val: v,
    left: Option.some(make_tree(depth - 1, v)),
    right: Option.some(make_tree(depth - 1, v))
  ))
}

fn count_tree(t: Box[BinTree]) -> Int {
  let lc = match t.left {
    .none { 0 }
    .some(l) { count_tree(l) }
  }
  let rc = match t.right {
    .none { 0 }
    .some(r) { count_tree(r) }
  }
  t.val + lc + rc
}

fn run_all() io {
  /* 2a. Recursive enum AST via Box[Expr] */
  let e = Box.new(Expr.mul(
    Box.new(Expr.add(Box.new(Expr.lit(3)), Box.new(Expr.lit(4)))),
    Box[Expr](Expr.neg(Box.new(Expr.lit(6))))
  ))
  assert e.eval() == -42
  assert eval_box_match(e) == -42
  assert e.strong_count() == 1u64
  assert e.weak_count() == 0u64

  /* 2b. Recursive linked list + auto-deref field read/write */
  var n3 = Box.new(ListNode(val: 30, next: Option.none))
  var n2 = Box.new(ListNode(val: 20, next: Option.some(n3)))
  var n1 = Box.new(ListNode(val: 10, next: Option.some(n2)))
  n2.val = 25
  assert sum_list(Option.some(n1)) == 65

  /* 2c. Box.get / Box.set / refcount tracking */
  let bi = Box.new(100)
  let bi2 = bi
  assert bi.strong_count() == 2u64
  bi2.set(200)
  assert bi.get() == 200

  /* 2d. Cyclic parent <-> child graph using Weak[TreeNode] -> 0 leaks! */
  var dangling: Weak[TreeNode] = Weak.empty()
  if true {
    var root = Box.new(TreeNode(name: "root", parent: Weak.empty(), children: List.empty()))
    let wroot = root.downgrade()
    assert root.strong_count() == 1u64
    assert root.weak_count() == 1u64

    let c1 = Box.new(TreeNode(name: "child-1", parent: wroot, children: List.empty()))
    let c2 = Box.new(TreeNode(name: "child-2", parent: root.downgrade(), children: List.empty()))
    root.children.push(c1)
    root.children.push(c2)
    assert root.weak_count() == 3u64

    /* Upgrade child->parent back-edge while parent is alive */
    match root.children[0].parent.upgrade() {
      .some(p) {
        assert p.name == "root"
        assert p.strong_count() == 2u64
      }
      .none { assert false }
    }
    assert root.strong_count() == 1u64
    if true {
      let up = root.children[0].parent.upgrade()
      assert up.is_some()
      assert root.strong_count() == 2u64
    }
    assert root.strong_count() == 1u64
    dangling = root.downgrade()
  }
  /* Root + children all dropped; cyclic back-edges did not leak! */
  assert dangling.strong_count() == 0u64
  assert dangling.weak_count() == 1u64
  assert dangling.upgrade().is_none()
  assert dangling.upgrade() == Option.none

  /* 2e. Box[DropItem] runs inner Drop when strong RC hits 0, even while Weak survives */
  let drops = Box.new(0)
  var wd: Weak[DropItem] = Weak.empty()
  if true {
    let b = Box.new(DropItem(tag: 77, counter: drops))
    wd = b.downgrade()
    assert drops.get() == 0
  }
  /* Strong RC hit 0 -> DropItem.drop ran immediately while Weak still holds control block */
  assert drops.get() == 77
  assert wd.upgrade().is_none()

  /* 2f. Mutually recursive Dept <-> Person cycle via Box + Weak -> 0 leaks */
  var wdept: Weak[Dept] = Weak.empty()
  if true {
    var eng = Box.new(Dept(title: "eng", members: List.empty()))
    let p1 = Box.new(Person(name: "alice", dept: eng.downgrade()))
    let p2 = Box.new(Person(name: "bob", dept: eng.downgrade()))
    eng.members.push(p1)
    eng.members.push(p2)
    match eng.members[1].dept.upgrade() {
      .some(d) { assert d.title == "eng" }
      .none { assert false }
    }
    wdept = eng.downgrade()
  }
  assert wdept.upgrade().is_none()

  /* 2g. Binary tree stress test: 2047 heap Box nodes -> 0 leaks */
  let bt = make_tree(10, 1)
  assert count_tree(bt) == 2047

  print("box-weak-ok")
}

fn main() io {
  run_all()
  assert heap_live_count() == 0
}
"""
    build_and_run_both_modes(td, "box_weak", src, "box-weak-ok", "Box[T] + Weak[T] recursive & cyclic (0 leaks)")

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


def test_operator_overloading(td):
    print("\n=== 3. Operator Overloading (Add, Sub, Mul, Div, Rem, Neg, Eq, Ord) ===")
    src = """
use std.io (print)
use std.rt (heap_live_count)

enum Ordering {
  less
  equal
  greater
}

struct Vec2 {
  x: Int
  y: Int
}

impl Add for Vec2 {
  type Output = Vec2
  fn add(ref self, other: Vec2) -> Self.Output {
    Vec2(x: self.x + other.x, y: self.y + other.y)
  }
}

impl Sub for Vec2 {
  fn sub(ref self, other: Vec2) -> Vec2 {
    Vec2(x: self.x - other.x, y: self.y - other.y)
  }
}

impl Mul for Vec2 {
  fn mul(ref self, other: Vec2) -> Vec2 {
    Vec2(x: self.x * other.x, y: self.y * other.y)
  }
}

impl Mul[Int] for Vec2 {
  fn mul(ref self, s: Int) -> Vec2 {
    Vec2(x: self.x * s, y: self.y * s)
  }
}

impl Div[Int] for Vec2 {
  fn div(ref self, s: Int) -> Vec2 {
    Vec2(x: self.x / s, y: self.y / s)
  }
}

impl Rem[Int] for Vec2 {
  fn rem(ref self, s: Int) -> Vec2 {
    Vec2(x: self.x % s, y: self.y % s)
  }
}

impl Neg for Vec2 {
  fn neg(ref self) -> Vec2 {
    Vec2(x: 0 - self.x, y: 0 - self.y)
  }
}

impl Eq for Vec2 {
  fn eq(ref self, ref other: Vec2) -> Bool {
    self.x == other.x && self.y == other.y
  }
}

/* Ord via Ordering enum */
struct Score { pts: Int }
impl Ord for Score {
  fn cmp(ref self, ref other: Score) -> Ordering {
    if self.pts < other.pts {
      Ordering.less
    } else if self.pts > other.pts {
      Ordering.greater
    } else {
      Ordering.equal
    }
  }
}

/* Ord via signed Int cmp */
struct Temp { c: Int }
impl Ord for Temp {
  fn cmp(ref self, ref other: Temp) -> Int {
    self.c - other.c
  }
}

/* Ord via lt method */
struct Weight { kg: Int }
impl Ord for Weight {
  fn lt(ref self, ref other: Weight) -> Bool {
    self.kg < other.kg
  }
}

/* Large >16B sret struct with heap String field */
struct BigLabel {
  tag: String
  a: Int
  b: Int
}

impl Add for BigLabel {
  fn add(ref self, ref other: BigLabel) -> BigLabel {
    BigLabel(tag: self.tag + "+" + other.tag, a: self.a + other.a, b: self.b + other.b)
  }
}

impl Eq for BigLabel {
  fn eq(ref self, ref other: BigLabel) -> Bool {
    self.tag == other.tag && self.a == other.a && self.b == other.b
  }
}

/* Drop (CLASS_RESOURCE) struct implementing Eq (borrows operands without dropping!) */
struct Tracked {
  id: Int
  drops: Box[Int]
}

impl Drop for Tracked {
  fn drop(inout self) {
    self.drops.set(self.drops.get() + 1)
  }
}

impl Eq for Tracked {
  fn eq(ref self, ref other: Tracked) -> Bool {
    self.id == other.id
  }
}

fn run_all() io {
  /* 3a. Add/Sub/Mul(Vec2 & Int)/Div/Rem/Neg/Eq + compound assignments */
  let a = Vec2(x: 3, y: 4)
  let b = Vec2(x: 1, y: 2)
  assert a + b == Vec2(x: 4, y: 6)
  assert a - b == Vec2(x: 2, y: 2)
  assert a * b == Vec2(x: 3, y: 8)
  assert a * 3 == Vec2(x: 9, y: 12)
  assert (a * 3) / 3 == a
  assert Vec2(x: 10, y: 7) % 4 == Vec2(x: 2, y: 3)
  assert -a == Vec2(x: -3, y: -4)
  assert a != b
  assert (a + b) * 2 - (-b) == Vec2(x: 9, y: 14)

  var acc = Vec2(x: 1, y: 2)
  acc += Vec2(x: 5, y: 6)
  acc -= Vec2(x: 1, y: 1)
  acc *= 2
  assert acc == Vec2(x: 10, y: 14)

  /* 3b. Ord via Ordering enum (tested in value expr, if cond, and while loop!) */
  let s1 = Score(pts: 10)
  let s2 = Score(pts: 20)
  let s3 = Score(pts: 10)
  assert s1 < s2
  assert s1 <= s2
  assert s1 <= s3
  assert s2 > s1
  assert s2 >= s1
  assert s1 >= s3
  assert !(s2 < s1)
  assert !(s1 > s2)
  var hits = 0
  if s1 < s2 { hits += 1 }
  if s2 >= s1 { hits += 1 }
  if s1 <= s3 { hits += 1 }
  assert hits == 3
  var cur_s = Score(pts: 0)
  let lim_s = Score(pts: 4)
  var wcnt = 0
  while cur_s < lim_s {
    cur_s = Score(pts: cur_s.pts + 1)
    wcnt += 1
  }
  assert wcnt == 4

  /* 3c. Ord via signed Int cmp */
  let t1 = Temp(c: -5)
  let t2 = Temp(c: 15)
  assert t1 < t2 && t1 <= t2 && t2 > t1 && t2 >= t1 && !(t1 > t2)

  /* 3d. Ord via lt fallback */
  let w1 = Weight(kg: 50)
  let w2 = Weight(kg: 80)
  let w3 = Weight(kg: 50)
  assert w1 < w2 && w1 <= w2 && w1 <= w3 && w2 > w1 && w2 >= w1 && w1 >= w3
  assert !(w2 <= w1) && !(w1 > w3)

  /* 3e. Large (>16B sret) struct with heap String field */
  let l1 = BigLabel(tag: "alpha", a: 10, b: 20)
  let l2 = BigLabel(tag: "beta", a: 30, b: 40)
  let l3 = l1 + l2
  assert l3 == BigLabel(tag: "alpha+beta", a: 40, b: 60)

  /* 3f. Resource (Drop) struct == does NOT prematurely move/drop */
  let dcnt = Box.new(0)
  if true {
    let tr1 = Tracked(id: 7, drops: dcnt)
    let tr2 = Tracked(id: 7, drops: dcnt)
    let tr3 = Tracked(id: 8, drops: dcnt)
    assert tr1 == tr2
    assert tr1 != tr3
    assert dcnt.get() == 0
  }
  assert dcnt.get() == 3

  print("ops-ok")
}

fn main() io {
  run_all()
  assert heap_live_count() == 0
}
"""
    build_and_run_both_modes(td, "op_overload", src, "ops-ok", "Operator overloading (+,-,*,/,%,neg,==,!=,<,<=,>,>=,+=) (0 leaks)")


def test_enum_derives(td):
    print("\n=== 4. @derive(Eq, Hash, Json, Debug) on enums ===")
    src = """
use std.io (print)
use std.rt (heap_live_count)
use std.core (Map)
use std.json (parse)

@derive(Eq, Hash, Json, Debug)
enum Color {
  red
  green
  blue
}

@derive(Eq, Hash, Json, Debug)
enum Shape {
  point
  circle(r: Int)
  rect(w: Int, h: Int)
  pair(Int, String)
}

@derive(Eq, Hash, Json, Debug)
enum Maybe[T] {
  nothing
  just(T)
}

@derive(Eq, Hash, Json, Debug)
enum Expr {
  lit(Int)
  neg(Box[Expr])
  add(Box[Expr], Box[Expr])
}

@derive(Eq, Hash, Json, Debug)
enum Envelope {
  empty
  colored(Color, Shape)
}

fn run_all() io {
  /* 4a. Unit enum */
  let c1 = Color.red
  let c2 = Color.red
  let c3 = Color.blue
  assert c1 == c2
  assert c1 != c3
  assert c1.hash() == c2.hash()
  assert c1.debug() == "Color.red"
  assert "{c3}" == "Color.blue"
  let cj = c1.to_json()
  assert cj == "\\"red\\""
  assert parse(cj).is_ok()

  /* 4b. Positional & named payload enum */
  let s1 = Shape.rect(w: 3, h: 4)
  let s2 = Shape.rect(w: 3, h: 4)
  let s3 = Shape.circle(r: 5)
  let s4 = Shape.pair(9, "hi")
  assert s1 == s2
  assert s1 != s3
  assert s1.debug() == "Shape.rect(w: 3, h: 4)"
  assert s3.debug() == "Shape.circle(r: 5)"
  assert s4.debug() == "Shape.pair(9, hi)"
  assert Shape.point.debug() == "Shape.point"
  assert parse(s1.to_json()).is_ok()
  assert parse(s3.to_json()).is_ok()
  assert parse(s4.to_json()).is_ok()
  assert parse(Shape.point.to_json()).is_ok()

  /* 4c. Map[EnumKey, V] using derived Eq + Hash */
  var mp: Map[Shape, String] = Map.empty()
  (inout mp).set(Shape.point, "origin")
  (inout mp).set(Shape.circle(r: 5), "ball")
  (inout mp).set(Shape.rect(w: 3, h: 4), "box")
  (inout mp).set(Shape.pair(9, "hi"), "tuple")
  assert (mp.get(Shape.point) else "") == "origin"
  assert (mp.get(Shape.circle(r: 5)) else "") == "ball"
  assert (mp.get(Shape.rect(w: 3, h: 4)) else "") == "box"
  assert (mp.get(Shape.pair(9, "hi")) else "") == "tuple"
  assert mp.get(Shape.circle(r: 6)).is_none()

  /* 4d. Generic enum */
  let m1 = Maybe.[Int].just(42)
  let m2 = Maybe.[Int].just(42)
  let m3: Maybe[Int] = Maybe.[Int].nothing
  assert m1 == m2
  assert m1 != m3
  assert m1.debug() == "Maybe.just(42)"
  assert m3.debug() == "Maybe.nothing"
  assert parse(m1.to_json()).is_ok()
  assert parse(m3.to_json()).is_ok()

  /* 4e. Nested enum */
  let env1 = Envelope.colored(Color.green, Shape.rect(w: 2, h: 8))
  let env2 = Envelope.colored(Color.green, Shape.rect(w: 2, h: 8))
  let env3 = Envelope.colored(Color.red, Shape.rect(w: 2, h: 8))
  assert env1 == env2
  assert env1 != env3
  assert env1.hash() == env2.hash()
  assert env1.debug() == "Envelope.colored(Color.green, Shape.rect(w: 2, h: 8))"
  assert parse(env1.to_json()).is_ok()

  /* 4f. Recursive enum via Box[Expr] */
  let e1 = Expr.add(Box.new(Expr.lit(1)), Box.new(Expr.neg(Box.new(Expr.lit(2)))))
  let e2 = Expr.add(Box.new(Expr.lit(1)), Box.new(Expr.neg(Box.new(Expr.lit(2)))))
  let e3 = Expr.add(Box.new(Expr.lit(1)), Box.new(Expr.lit(2)))
  assert e1 == e2
  assert e1 != e3
  assert e1.hash() == e2.hash()
  assert e1.debug() == "Expr.add(Expr.lit(1), Expr.neg(Expr.lit(2)))"
  let ej = e1.to_json()
  assert parse(ej).is_ok()

  print("enum-derive-ok")
}

fn main() io {
  run_all()
  assert heap_live_count() == 0
}
"""
    build_and_run_both_modes(td, "enum_derives", src, "enum-derive-ok", "@derive(Eq, Hash, Json, Debug) on enums (0 leaks)")


def test_custom_iterator(td):
    print("\n=== 5. Custom Iterator Trait (for x in my_iter) ===")
    src = """
use std.io (print)
use std.rt (heap_live_count)

trait Iterator {
  type Item
  fn next(inout self) -> Option[Self.Item]
}

struct RangeStep {
  cur: Int
  end: Int
  step: Int
}

impl Iterator for RangeStep {
  type Item = Int
  fn next(inout self) -> Option[Self.Item] {
    if self.cur >= self.end {
      return Option.none
    }
    let v = self.cur
    self.cur += self.step
    Option.some(v)
  }
}

struct RepeatStr {
  prefix: String
  idx: Int
  limit: Int
}

impl Iterator for RepeatStr {
  type Item = String
  fn next(inout self) -> Option[String] {
    if self.idx >= self.limit {
      return Option.none
    }
    let k = self.idx
    self.idx += 1
    Option.some("{self.prefix}-{k}")
  }
}

struct DropIter {
  cur: Int
  end: Int
  dropped: Box[Int]
}

impl Iterator for DropIter {
  type Item = Int
  fn next(inout self) -> Option[Int] {
    if self.cur >= self.end {
      return Option.none
    }
    let v = self.cur
    self.cur += 1
    Option.some(v)
  }
}

impl Drop for DropIter {
  fn drop(inout self) {
    self.dropped.set(self.dropped.get() + 1)
  }
}

struct PairIter[T] {
  first: T
  second: T
  state: Int
}

impl[T] Iterator for PairIter[T] {
  type Item = T
  fn next(inout self) -> Option[Self.Item] {
    if self.state == 0 {
      self.state = 1
      return Option.some(self.first)
    }
    if self.state == 1 {
      self.state = 2
      return Option.some(self.second)
    }
    Option.none
  }
}

fn early_return_iter(dropped: Box[Int]) -> Int {
  let it = DropIter(cur: 1, end: 100, dropped: dropped)
  for x in it {
    if x == 3 {
      return x * 10
    }
  }
  0
}

fn run_all() io {
  /* 5a. Owned rvalue custom iterator with continue */
  var sum = 0
  for x in RangeStep(cur: 0, end: 10, step: 2) {
    if x == 4 {
      continue
    }
    sum += x
  }
  /* 0 + 2 + 6 + 8 = 16 */
  assert sum == 16

  /* 5b. Borrowed `inout` iterator: break & resume (both `inout rs` and `(inout rs)`) */
  var rs = RangeStep(cur: 1, end: 10, step: 2)
  var part1 = 0
  for x in inout rs {
    part1 += x
    if x == 5 {
      break
    }
  }
  /* 1 + 3 + 5 = 9 */
  assert part1 == 9
  var part2 = 0
  for x in (inout rs) {
    part2 += x
  }
  /* 7 + 9 = 16 */
  assert part2 == 16

  /* 5c. Nested custom iterators */
  var prod_sum = 0
  for a in RangeStep(cur: 1, end: 4, step: 1) {
    for b in RangeStep(cur: 10, end: 30, step: 10) {
      prod_sum += a * b
    }
  }
  /* (1+2+3)*(10+20) = 180 */
  assert prod_sum == 180

  /* 5d. Heap String elements + wildcard _ discard (0 leaks) */
  var joined = ""
  for s in RepeatStr(prefix: "item", idx: 0, limit: 3) {
    joined = joined + s + ";"
  }
  assert joined == "item-0;item-1;item-2;"
  for _ in RepeatStr(prefix: "drop", idx: 0, limit: 4) {}

  /* 5e. Generic Iterator impl[T] */
  var gcat = ""
  for s in PairIter.[String](first: "foo", second: "bar", state: 0) {
    gcat = gcat + s
  }
  assert gcat == "foobar"

  /* 5f. Iterator implementing Drop (normal exit, break, early return) */
  let dc = Box.new(0)
  var dsum = 0
  for x in DropIter(cur: 1, end: 5, dropped: dc) {
    dsum += x
    if x == 2 {
      break
    }
  }
  assert dsum == 3
  assert dc.get() == 1
  assert early_return_iter(dc) == 30
  assert dc.get() == 2

  print("iter-ok")
}

fn main() io {
  run_all()
  assert heap_live_count() == 0
}
"""
    build_and_run_both_modes(td, "custom_iter", src, "iter-ok", "Custom Iterator trait (0 leaks)")


def test_executable_contracts(td):
    print("\n=== 6. Executable Contracts (requires, ensures, example) ===")
    ok_src = """
use std.io (print)
use std.rt (heap_live_count)

fn safe_div(a: Int, b: Int) -> Int {
  requires b != 0
  ensures result * b + (a % b) == a
  a / b
}

fn clamp_pos(x: Int) -> Int {
  ensures result >= 0
  if x < 0 {
    return 0
  }
  x
}

fn bump(inout n: Int, delta: Int) {
  requires delta > 0
  ensures n == old(n) + delta
  n += delta
}

fn append_tag(inout s: String, tag: String) -> String {
  requires tag.len() > 0usize
  ensures result == old(s) + ":" + tag
  ensures s == result
  s = s + ":" + tag
  s
}

struct BadInput { msg: String }

fn parse_pos(x: Int) fails BadInput -> Int {
  requires x > -100
  ensures result > 0
  if x <= 0 {
    fail BadInput(msg: "non-positive")
  }
  x
}

fn run_all() io {
  assert safe_div(20, 3) == 6
  assert clamp_pos(-5) == 0
  assert clamp_pos(9) == 9
  var x = 10
  bump(inout x, 5)
  assert x == 15
  var msg = "hello"
  let out = append_tag(inout msg, "world")
  assert out == "hello:world"
  assert msg == "hello:world"
  /* `result` and `old` remain ordinary identifiers outside `ensures` */
  let result = 7
  let old = 8
  assert result + old == 15
  /* Contracts on `fails` functions: Ok checks ensures, fail skips ensures */
  assert (parse_pos(5) else -1) == 5
  assert parse_pos(0).is_err()
  print("contracts-ok")
}

fn main() io {
  run_all()
  assert heap_live_count() == 0
}
"""
    build_and_run_both_modes(td, "contracts_pass", ok_src, "contracts-ok", "Passing requires + ensures (result & old, 0 leaks)")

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
        test_drop_and_with(td)
        test_box_and_weak(td)
        test_operator_overloading(td)
        test_enum_derives(td)
        test_custom_iterator(td)
        test_executable_contracts(td)

    print(f"\nTOTAL: {PASS} passed, {FAIL} failed")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
