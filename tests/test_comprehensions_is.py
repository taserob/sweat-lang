#!/usr/bin/env python3
"""End-to-end test suite for list comprehensions and chainable `expr is Pattern`."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_COMPILER = ROOT / "build" / "sweat-stage2"
QEMU_A64 = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
NODE = shutil.which("node")

WASI_RUNNER = r"""
const fs = require("fs");
const { WASI } = require("wasi");
const wasi = new WASI({ version: "preview1" });
(async () => {
  const bytes = fs.readFileSync(process.argv[1]);
  const { instance } = await WebAssembly.instantiate(bytes, wasi.getImportObject());
  wasi.start(instance);
})().catch(err => { console.error(err); process.exit(1); });
"""

# Full end-to-end positive program exercising both @paxaral examples,
# all list comprehension forms, all `expr is Pattern` forms, contextual `is`,
# RC / Drop / resource / ? leak safety, closures, generics, and short fns.
POSITIVE_PROGRAM = r'''module comp_is_suite

use std.io (println)

enum Event {
  login(String)
  post(String, String)
}

enum Cmd {
  join(String)
  part(String)
  other
}

enum NamedEvent {
  msg(user: String, body: String)
  ping
}

enum NumOrPair {
  num(Int)
  pair(Int, Int)
  empty
}

struct Item {
  name: String
  tag: Int
}

struct HasIs {
  is: Int
}

struct ImplicitSelfBox {
  v: Option[Int]
  fn has_val() -> Bool {
    self.v is .some(_)
  }
  fn items() -> List[Int] {
    [x for x in 0..4 if self.v is .some(k) && x < k]
  }
}

resource struct Token {
  id: Int
}

enum ResEv {
  tok(Token)
  none
}

error ParseErr {
  detail: String
}

fn parse_cmd(body: String) -> Cmd {
  if body.starts_with("/join ") {
    return Cmd.join(body.slice(6usize, body.len()))
  }
  if body.starts_with("/part ") {
    return Cmd.part(body.slice(6usize, body.len()))
  }
  Cmd.other
}

fn parse_pos(x: Int) fails ParseErr -> String {
  if x < 0 {
    fail ParseErr(detail: "negative")
  }
  "ok:{x}"
}

fn check_pos(x: Int) fails ParseErr -> Bool {
  if x == 99 {
    fail ParseErr(detail: "sentinel")
  }
  x > 0
}

fn get_nums(ok: Bool) fails ParseErr -> List[Int] {
  if !ok {
    fail ParseErr(detail: "no list")
  }
  var xs: List[Int] = List.empty()
  (inout xs).push(1)
  (inout xs).push(2)
  (inout xs).push(3)
  xs
}

fn make_token(id: Int) -> Token {
  Token(id: id)
}

fn consume_token(t: Token) -> Int {
  t.id
}

fn filter_some[T](xs: List[Option[T]]) -> List[T] {
  [v for x in xs if x is .some(v)]
}

fn is(x: Int) -> Int {
  x * 10
}

fn eval_count_ev(inout calls: Int) -> Event {
  calls += 1
  Event.post("once_user", "/join once_room")
}

fn test_paxaral_examples() {
  var events: List[Event] = List.empty()
  (inout events).push(Event.login("alice"))
  (inout events).push(Event.post("alice", "hello world"))
  (inout events).push(Event.post("bob", "/join rust"))
  (inout events).push(Event.post("carol", "/join sweat"))
  (inout events).push(Event.login("dave"))

  let chat = [
    "{user}: {body}"
    for e in events
    if e is .post(user, body)
  ]
  assert chat.len() == 3usize
  assert chat[0usize] == "alice: hello world"
  assert chat[1usize] == "bob: /join rust"
  assert chat[2usize] == "carol: /join sweat"

  let joins = [
    "{user} -> #{room}"
    for e in events
    if e is .post(user, body)
    && parse_cmd(body) is .join(room)
  ]
  assert joins.len() == 2usize
  assert joins[0usize] == "bob -> #rust"
  assert joins[1usize] == "carol -> #sweat"

  let joins_one_line = ["{user} -> #{room}" for e in events if e is .post(user, body) && parse_cmd(body) is .join(room)]
  assert joins_one_line.len() == 2usize
  assert joins_one_line[0usize] == "bob -> #rust"
  assert joins_one_line[1usize] == "carol -> #sweat"

  let joins_word_and = [
    "{user} -> #{room}"
    for e in events
    if e is .post(user, body)
    and parse_cmd(body) is .join(room)
  ]
  assert joins_word_and.len() == 2usize
  assert joins_word_and[1usize] == "carol -> #sweat"
}

fn test_comprehensions() {
  /* Ordinary array literals and repeat remain unaffected */
  let arr = [1, 2, 3]
  assert arr[0usize] == 1 && arr[2usize] == 3
  let rep = [7; 4]
  assert rep[3usize] == 7
  let empty_arr: [Int; 0] = []
  assert empty_arr.len() == 0usize

  /* Single-line, multiline, ranges (.., ..=, to), by step, count loop, = separator */
  let sq = [x * x for x in 0..5]
  assert sq.len() == 5usize && sq[4usize] == 16
  let incl = [x for x in 1..=4]
  assert incl.len() == 4usize && incl[3usize] == 4
  let to_step = [x for x in 0 to 10 by 3]
  assert to_step.len() == 4usize && to_step[0usize] == 0 && to_step[3usize] == 9
  let eq_sep = [i + 1 for i = 0..4 by 2]
  assert eq_sep.len() == 2usize && eq_sep[0usize] == 1 && eq_sep[1usize] == 3
  let counted = [i * 3 for i in 4]
  assert counted.len() == 4usize && counted[3usize] == 9

  /* Empty comprehension still infers concrete List[T] */
  let empty_comp = [x * 2 for x in 0..0]
  assert empty_comp.len() == 0usize

  /* Chained `for ... for ...`, multiple `if` clauses, tuple destructuring */
  let pairs = [(i, j) for i in 0..4 for j in 0..i if (i + j) % 2 == 1]
  assert pairs.len() == 4usize
  assert pairs[0usize].0 == 1 && pairs[0usize].1 == 0
  assert pairs[3usize].0 == 3 && pairs[3usize].1 == 2

  let flipped = [(b, a) for (a, b) in pairs if a > 1 if b > 0]
  assert flipped.len() == 2usize
  assert flipped[0usize].0 == 1 && flipped[0usize].1 == 2
  assert flipped[1usize].0 == 2 && flipped[1usize].1 == 3

  /* Indexed `i, x in xs` and `i, x = xs` */
  var words: List[String] = List.empty()
  (inout words).push("alpha")
  (inout words).push("beta")
  (inout words).push("gamma")
  let idx_in = ["{i}:{w}" for i, w in words]
  assert idx_in.len() == 3usize && idx_in[0usize] == "0:alpha" && idx_in[2usize] == "2:gamma"
  let idx_eq = ["{i}={w}" for i, w = words if i > 0usize]
  assert idx_eq.len() == 2usize && idx_eq[0usize] == "1=beta" && idx_eq[1usize] == "2=gamma"

  /* Nested comprehensions and comprehension in iter_expr */
  let grid = [
    [i * 10 + j for j in 0..3]
    for i in 0..3
  ]
  assert grid.len() == 3usize && grid[2usize].len() == 3usize && grid[2usize][1usize] == 21

  let nested_iter = [y + 1 for y in [x * 2 for x in 0..5] if y >= 4]
  assert nested_iter.len() == 3usize && nested_iter[0usize] == 5 && nested_iter[2usize] == 9

  /* RC struct & List elements (leak-checked under --check-leaks) */
  let items = [Item(name: "n{i}", tag: i) for i in 0..4]
  assert items.len() == 4usize && items[3usize].name == "n3" && items[3usize].tag == 3

  /* Expected-type guidance (`List[U8]`, `List[Option[Int]]`) */
  let bytes: List[U8] = [0 for _ in 0..4]
  assert bytes.len() == 4usize && bytes[3usize] == 0u8
  let opts: List[Option[Int]] = [Option.none for _ in 0..3]
  assert opts.len() == 3usize && opts[1usize] is .none

  /* Interleaved `for` -> `if is` -> `for` -> `if` */
  var evs: List[Event] = List.empty()
  (inout evs).push(Event.post("u1", "hi"))
  (inout evs).push(Event.login("u2"))
  (inout evs).push(Event.post("u3", "yo"))
  let cross = [
    "{u}:{k}"
    for e in evs
    if e is .post(u, _)
    for k in 0..2
    if k == 1
  ]
  assert cross.len() == 2usize && cross[0usize] == "u1:1" && cross[1usize] == "u3:1"

  /* `is` inside string interpolation + comprehension length in interpolation + closure capture + generics */
  let cnt_gt2 = [x for x in 0..5 if x > 2].len()
  let msg = "n={cnt_gt2},is={evs[0usize] is .post(_, _)}"
  assert msg == "n=2,is=true"
  let pfx = "pre"
  let mk = fn() -> List[String] {
    ["{pfx}:{w}" for w in words if w.len() > 4usize]
  }
  let captured = mk()
  assert captured.len() == 2usize && captured[0usize] == "pre:alpha" && captured[1usize] == "pre:gamma"

  var raw_opts: List[Option[String]] = List.empty()
  (inout raw_opts).push(Option.some("k1"))
  (inout raw_opts).push(Option.none)
  (inout raw_opts).push(Option.some("k2"))
  let unpacked = filter_some(raw_opts)
  assert unpacked.len() == 2usize && unpacked[0usize] == "k1" && unpacked[1usize] == "k2"

  /* Move-only resource elements in comprehension */
  let toks = [make_token(i) for i in 0..3]
  assert toks.len() == 3usize
  let _ = toks

  /* Explicit inner loop & closure loop with break/continue inside comprehension */
  let inner_loops = [
    if true {
      var s = 0
      for k in 0..5 {
        if k == 4 { break }
        if k == 1 { continue }
        s += k
      }
      s + i
    } else {
      0
    }
    for i in 0..2
  ]
  assert inner_loops.len() == 2usize && inner_loops[0usize] == 5 && inner_loops[1usize] == 6

  let clos_loops = [
    (fn() -> Int {
      var s = 0
      for k in 0..5 {
        if k == 4 { break }
        s += k
      }
      s
    })()
    for _ in 0..2
  ]
  assert clos_loops.len() == 2usize && clos_loops[0usize] == 6 && clos_loops[1usize] == 6

  /* Implicit self receiver in struct methods using `is` and comprehensions */
  let isb = ImplicitSelfBox(v: Option.some(3))
  assert isb.has_val()
  let isb_items = isb.items()
  assert isb_items.len() == 3usize && isb_items[2usize] == 2
  let isb_empty = ImplicitSelfBox(v: Option.none)
  assert !isb_empty.has_val() && isb_empty.items().len() == 0usize
}

fn try_elem(nums: List[Int]) fails ParseErr -> List[String] {
  [parse_pos(x)? for x in nums]
}

fn try_cond(nums: List[Int]) fails ParseErr -> List[Int] {
  [x * 2 for x in nums if check_pos(x)?]
}

fn try_iter(ok: Bool) fails ParseErr -> List[Int] {
  [x + 10 for x in get_nums(ok)?]
}

fn test_try_propagation() {
  var good: List[Int] = List.empty()
  (inout good).push(1)
  (inout good).push(2)
  let r1 = try_elem(good)
  assert r1 is .ok(xs) && xs.len() == 2usize && xs[1usize] == "ok:2"

  var bad: List[Int] = List.empty()
  (inout bad).push(1)
  (inout bad).push(2)
  (inout bad).push(-3)
  (inout bad).push(4)
  let r2 = try_elem(bad)
  assert r2 is .err(_)

  var bad_cond: List[Int] = List.empty()
  (inout bad_cond).push(5)
  (inout bad_cond).push(99)
  let r3 = try_cond(bad_cond)
  assert r3 is .err(_)

  let r4 = try_iter(true)
  assert r4 is .ok(ys) && ys.len() == 3usize && ys[0usize] == 11
  let r5 = try_iter(false)
  assert r5 is .err(_)
}

fn classify(e: Event, flag: Bool) -> String {
  if e is .post(u, b) && parse_cmd(b) is .join(r) {
    "join:{u}:{r}"
  } else if flag && e is .post(u, b) {
    "flag:{u}:{b}"
  } else if e is .post(u, b) && b.len() > 3usize {
    "long:{u}:{b}"
  } else if e is .login(u) {
    "login:{u}"
  } else {
    "other"
  }
}

fn classify_after_plain_if(n: Int, e: Event) -> String {
  if n > 100 {
    "huge"
  } else if e is .post(u, b) && parse_cmd(b) is .join(r) {
    "{u}#{r}"
  } else {
    "none"
  }
}

fn test_is_patterns() {
  /* if / else if / else chains */
  assert classify(Event.post("a", "/join dev"), false) == "join:a:dev"
  assert classify(Event.post("a", "hi"), true) == "flag:a:hi"
  assert classify(Event.post("a", "hello"), false) == "long:a:hello"
  assert classify(Event.post("a", "hi"), false) == "other"
  assert classify(Event.login("z"), false) == "login:z"
  assert classify_after_plain_if(1, Event.post("bob", "/join core")) == "bob#core"
  assert classify_after_plain_if(200, Event.login("x")) == "huge"

  /* Standalone Bool expressions, negation, && chains with trailing non-binding is */
  let ep = Event.post("u", "/join ops")
  let el = Event.login("u")
  let ok1 = ep is .post(_, _)
  let ok2 = el is .post(_, _)
  assert ok1 && !ok2
  assert !(ep is .login(_))
  assert not (el is .post(_, _))
  assert ep is .post(_, b) && b.len() > 0usize
  assert ep is .post(_, b) && parse_cmd(b) is .join(_)
  assert ep is .login(_) || ep is .post(_, _)
  assert el is .login(_) or el is .post(_, _)

  /* Option wildcard must match .none (no if-let implicit .some wrapping) */
  let none_opt: Option[Int] = Option.none
  assert none_opt is _
  assert none_opt is .none
  assert !(none_opt is .some(_))

  /* Named fields, tuples, literals, negative ints, chars, strings, or-patterns, nested */
  let nev = NamedEvent.msg(user: "ada", body: "hi")
  if nev is .msg(user: u, body: "hi") {
    assert u == "ada"
  } else {
    assert false
  }
  if nev is .msg(user, body) && body == "hi" {
    assert user == "ada"
  } else {
    assert false
  }

  let tup = (42, Option.some((1, "z")))
  let extracted = if tup is (42, .some((1, s))) { s } else { "miss" }
  assert extracted == "z"

  let k = 2
  assert k is 1 | 2 | 3
  assert !(k is 4 | 5)
  let neg = -9
  assert neg is -9
  let ch = 'q'
  assert ch is 'p' | 'q'
  let st = "hello"
  assert st is "hello" | "world"

  let np = NumOrPair.pair(3, 4)
  let sum_or = if np is .num(x) | .pair(x, _) { x } else { -1 }
  assert sum_or == 3

  /* Ternary with is */
  let tern = ep is .post(u, b) && parse_cmd(b) is .join(r) ? "{u}:{r}" : "none"
  assert tern == "u:ops"

  /* Evaluate scrutinee exactly ONCE */
  var evals = 0
  if eval_count_ev(inout evals) is .post(u, b) && parse_cmd(b) is .join(r) {
    assert u == "once_user" && r == "once_room"
  } else {
    assert false
  }
  assert evals == 1

  /* Shadowed binding in chained is */
  let s_res = if Option.some(10) is .some(x) && Option.some(x + 5) is .some(x) {
    x
  } else {
    0
  }
  assert s_res == 15

  /* Resource move in both then and else (mutually exclusive) + consumed resource in middle conjunct */
  let outer_tok = make_token(77)
  let moved_val = if ep is .post(u, b) && parse_cmd(b) is .join(_) {
    let _ = u
    consume_token(outer_tok)
  } else {
    consume_token(outer_tok) + 1
  }
  assert moved_val == 77

  let rev = ResEv.tok(make_token(5))
  let consumed_mid = if rev is .tok(t) && consume_token(t) == 5 && Option.some(8) is .some(v) {
    let t = 100
    v + t
  } else {
    0
  }
  assert consumed_mid == 108

  /* Consumed resource shadowed in `then` by `while ... is ...` and `while let` */
  let rev2 = ResEv.tok(make_token(5))
  let opt2: Option[Int] = Option.some(99)
  let shadow_while = if rev2 is .tok(t) && consume_token(t) == 5 && Option.some(8) is .some(v) {
    while opt2 is .some(t) {
      let _ = t
      break
    }
    while let .some(t) = opt2 {
      let _ = t
      break
    }
    v
  } else {
    0
  }
  assert shadow_while == 8

  /* while with chained is + break / continue */
  var q: List[Option[Event]] = List.empty()
  (inout q).push(Option.some(Event.post("a", "/join r1")))
  (inout q).push(Option.some(Event.post("b", "skip")))
  (inout q).push(Option.some(Event.post("c", "/join r2")))
  (inout q).push(Option.none)
  var qi: USize = 0usize
  var found: List[String] = List.empty()
  while qi < q.len() && q[qi] is .some(ev) {
    qi += 1usize
    if ev is .post(u, b) && parse_cmd(b) is .join(r) {
      (inout found).push("{u}:{r}")
    } else {
      continue
    }
  }
  assert found.len() == 2usize && found[0usize] == "a:r1" && found[1usize] == "c:r2"
}

fn test_ref_and_shadow(ref e: Event) -> String {
  let List = 1
  let Option = 2
  let _ = List + Option
  let xs = [i + 1 for i in 0..3]
  let who = if true && e is .post(u, _) { u } else { "none" }
  if xs.len() == 3usize { who } else { "bad" }
}

fn test_contextual_is() {
  let call_res = is(3)
  assert call_res == 30

  let is = 42
  assert is + 1 == 43
  assert is - 1 == 41
  assert is is 42

  var s = HasIs(is: 7)
  assert s.is == 7
  if true s.is = 11
  assert s.is == 11

  let not = true
  assert not is true

  var mut_is = 5
  mut_is += 1
  assert mut_is == 6
}

fn test_bare_assign_is() -> Int {
  var is = 10
  if true is = 20
  if true is += 5
  if true is++
  if true is min= 22
  is
}

short_is(x: Option[Int]) -> Int = if x is .some(v) {v} else {0}
short_comp(n: Int) -> List[Int] = [i*2 for i in 0..n if i%2==0]
short_is_call(n: Int) -> Int = a:=n is(a)
short_is_tuple(p: (Int, Int)) -> Bool = p is (1, 2)
short_is_neg(x: Int) -> Bool = x is -9
short_is_sub(is: Int, n: Int) -> Int = is-n
short_is_sub_adj(is: Int) -> Int = x:=1 is-x

fn main() io {
  test_paxaral_examples()
  test_comprehensions()
  test_try_propagation()
  test_is_patterns()
  let ev = Event.post("ref_u", "body")
  assert test_ref_and_shadow(ref ev) == "ref_u"
  test_contextual_is()
  assert test_bare_assign_is() == 22
  assert short_is(Option.some(9)) == 9
  assert short_is(Option.none) == 0
  let sc = short_comp(6)
  assert sc.len() == 3usize && sc[2usize] == 8
  assert short_is_call(4) == 40
  assert short_is_tuple((1, 2)) && !short_is_tuple((1, 3))
  assert short_is_neg(-9) && !short_is_neg(9)
  assert short_is_sub(10, 3) == 7
  assert short_is_sub_adj(10) == 9
  println("COMP_IS_SUITE_OK")
}
'''

NEGATIVE_CASES = [
    (
        "binding leaks into else",
        "E0401",
        """
module neg1
enum E {
  post(String, String)
  login(String)
}
fn f(e: E) -> String {
  if e is .post(u, b) { u } else { u }
}
""",
    ),
    (
        "binding leaks after if",
        "E0401",
        """
module neg2
enum E {
  post(String, String)
  login(String)
}
fn f(e: E) -> String {
  if e is .post(u, _) { let _ = u }
  u
}
""",
    ),
    (
        "binding leaks after while",
        "E0401",
        """
module neg3
fn f(o: Option[Int]) -> Int {
  while o is .some(x) { break }
  x
}
""",
    ),
    (
        "binding inside negation used in then",
        "E0601",
        """
module neg4
enum E {
  post(String, String)
  login(String)
}
fn f(e: E) -> String {
  if !(e is .post(u, b)) { u } else { "" }
}
""",
    ),
    (
        "binding inside negation unused",
        "E0601",
        """
module neg5
enum E {
  post(String, String)
  login(String)
}
fn f(e: E) -> Int {
  if !(e is .post(u, b)) { 1 } else { 0 }
}
""",
    ),
    (
        "binding inside word not",
        "E0601",
        """
module neg6
enum E {
  post(String, String)
  login(String)
}
fn f(e: E) -> Int {
  if not (e is .post(u, b)) { 1 } else { 0 }
}
""",
    ),
    (
        "binding across ||",
        "E0601",
        """
module neg7
enum E {
  post(String, String)
  login(String)
}
fn f(e: E, other: Bool) -> String {
  if e is .post(u, b) || other { u } else { "" }
}
""",
    ),
    (
        "binding across || used in RHS",
        "E0601",
        """
module neg8
enum E {
  post(String, String)
  login(String)
}
fn f(e: E) -> Bool {
  e is .post(_, b) || b.len() > 0usize
}
""",
    ),
    (
        "binding across word or",
        "E0601",
        """
module neg9
enum E {
  post(String, String)
  login(String)
}
fn f(e: E, other: Bool) -> Int {
  if e is .post(u, b) or other { 1 } else { 0 }
}
""",
    ),
    (
        "binding from && inside || leaks to then",
        "E0401",
        """
module neg10
enum E {
  post(String, String)
  login(String)
}
fn f(e: E, other: Bool) -> String {
  if (e is .post(u, b) && b.len() > 0usize) || other { u } else { "" }
}
""",
    ),
    (
        "binding from && inside ! leaks to then",
        "E0401",
        """
module neg11
enum E {
  post(String, String)
  login(String)
}
fn f(e: E) -> String {
  if !(e is .post(u, b) && b.len() > 0usize) { u } else { "" }
}
""",
    ),
    (
        "standalone binding in let",
        "E0601",
        """
module neg12
enum E {
  post(String, String)
  login(String)
}
fn f(e: E) -> Bool {
  let ok = e is .post(u, b)
  ok
}
""",
    ),
    (
        "trailing binding in standalone && chain",
        "E0601",
        """
module neg13
enum E {
  post(String, String)
  login(String)
}
enum C {
  join(String)
  other
}
fn parse(s: String) -> C { C.other }
fn f(e: E) -> Bool {
  e is .post(_, b) && parse(b) is .join(room)
}
""",
    ),
    (
        "binding in negated comprehension guard",
        "E0601",
        """
module neg14
enum E {
  post(String, String)
  login(String)
}
fn f(es: List[E]) -> List[String] {
  [u for e in es if !(e is .post(u, _))]
}
""",
    ),
    (
        "binding in OR comprehension guard",
        "E0601",
        """
module neg15
enum E {
  post(String, String)
  login(String)
}
fn f(es: List[E]) -> List[String] {
  [u for e in es if e is .post(u, _) || e is .login(u)]
}
""",
    ),
    (
        "chaining is with == rejected",
        "E0210",
        """
module neg16
enum E {
  post(String, String)
  login(String)
}
fn f(e: E) -> Bool {
  e is .post(_, _) == true
}
""",
    ),
    (
        "break in comprehension elem outside loop",
        "E0601",
        """
module neg17
fn f() -> List[Int] {
  [if x == 2 { break } else { x } for x in 0..5]
}
""",
    ),
    (
        "continue in comprehension elem outside loop",
        "E0601",
        """
module neg18
fn f() -> List[Int] {
  [if x == 2 { continue } else { x } for x in 0..5]
}
""",
    ),
    (
        "break in comprehension guard outside loop",
        "E0601",
        """
module neg19
fn f() -> List[Int] {
  [x for x in 0..5 if (if x == 2 { break } else { true })]
}
""",
    ),
    (
        "break in comprehension inside outer loop",
        "E0601",
        """
module neg20
fn f() {
  for outer in 0..3 {
    let _ = [if x == 2 { break } else { x } for x in 0..5]
  }
}
""",
    ),
    (
        "continue in stepped comprehension inside outer loop",
        "E0601",
        """
module neg21
fn f() {
  for outer in 0..3 {
    let _ = [if x == 2 { continue } else { x } for x in 0..5 by 2]
  }
}
""",
    ),
    (
        "break in indexed comprehension inside outer loop",
        "E0601",
        """
module neg22
fn f(xs: List[Int]) {
  for outer in 0..3 {
    let _ = [if i == 1usize { break } else { x } for i, x in xs]
  }
}
""",
    ),
    (
        "break in inner comp for iter inside outer loop",
        "E0601",
        """
module neg23
fn f() {
  for outer in 0..3 {
    let _ = [y for x in 0..3 for y in (if x == 1 { break } else { 0..2 })]
  }
}
""",
    ),
    (
        "forbid(unsafe) in uninstantiated generic comp elem",
        "E1801",
        """
@forbid(unsafe)
module neg24
fn gen[T](xs: List[T]) -> List[Int] {
  [if true { unsafe { 1 } } else { 0 } for _ in xs]
}
""",
    ),
    (
        "forbid(unsafe) in uninstantiated generic comp iter",
        "E1801",
        """
@forbid(unsafe)
module neg25
fn gen[T](xs: List[T]) -> List[Int] {
  [1 for _ in (if true { unsafe { xs } } else { xs })]
}
""",
    ),
    (
        "forbid(unsafe) in uninstantiated generic comp guard",
        "E1801",
        """
@forbid(unsafe)
module neg26
fn gen[T](xs: List[T]) -> List[Int] {
  [1 for _ in xs if (if true { unsafe { true } } else { false })]
}
""",
    ),
    (
        "forbid(unsafe) in uninstantiated generic is scrutinee",
        "E1801",
        """
@forbid(unsafe)
module neg27
fn gen[T](x: Option[T]) -> Bool {
  (if true { unsafe { x } } else { x }) is .some(_)
}
""",
    ),
]


def run(cmd, **kwargs):
    return subprocess.run(cmd, capture_output=True, text=True, **kwargs)


def main():
    compiler = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_COMPILER
    if not compiler.exists():
        print(f"FAIL: compiler not found at {compiler}", file=sys.stderr)
        sys.exit(1)

    passed = 0
    failed = 0

    def check(name, ok, detail=""):
        nonlocal passed, failed
        if ok:
            passed += 1
            print(f"  [PASS] {name}")
        else:
            failed += 1
            print(f"  [FAIL] {name}")
            if detail:
                for line in detail.strip().splitlines()[:20]:
                    print(f"         {line}")

    with tempfile.TemporaryDirectory(prefix="sweat_comp_is_") as td:
        td_path = Path(td)
        src = td_path / "suite.swt"
        src.write_text(POSITIVE_PROGRAM, encoding="utf-8")

        # 1. sweat fmt --check round-trip & idempotence
        r_fmt = run([str(compiler), "fmt", "--stdout", str(src)])
        fmt_src = td_path / "suite_fmt.swt"
        if r_fmt.returncode == 0:
            fmt_src.write_text(r_fmt.stdout, encoding="utf-8")
            r_fmt2 = run([str(compiler), "fmt", "--check", str(fmt_src)])
            check("sweat fmt round-trip + idempotence", r_fmt2.returncode == 0, r_fmt2.stderr)
        else:
            check("sweat fmt round-trip + idempotence", False, r_fmt.stderr)

        # 1b. sweat fmt short-line `is - n` vs `x is -9` vs `p is (1, 2)`
        short_fmt_src = td_path / "short_fmt.swt"
        short_fmt_src.write_text(
            "module sf\n"
            "is_sub(is: Int, n: Int) -> Int = is - n\n"
            "is_neg(x: Int) -> Bool = x is -9\n"
            "is_tup(p: (Int, Int)) -> Bool = p is (1, 2)\n",
            encoding="utf-8",
        )
        r_sf = run([str(compiler), "fmt", "--stdout", str(short_fmt_src)])
        sf_out = r_sf.stdout
        sf_ok = (
            r_sf.returncode == 0
            and "is_sub(is: Int, n: Int) -> Int = is-n" in sf_out
            and "is -n" not in sf_out
            and "is_neg(x: Int) -> Bool = x is -9" in sf_out
            and "is_tup(p: (Int, Int)) -> Bool = p is (1, 2)" in sf_out
        )
        if sf_ok:
            short_fmt_src.write_text(sf_out, encoding="utf-8")
            r_sf2 = run([str(compiler), "fmt", "--check", str(short_fmt_src)])
            sf_ok = r_sf2.returncode == 0
        check("sweat fmt short-line is-n vs x is -9 vs p is (1, 2)", sf_ok, sf_out + r_sf.stderr)

        # 1c. Minimal comprehension with custom Iterator and no other `for` / `List` (std_slice coverage)
        min_iter_src = td_path / "min_iter.swt"
        min_iter_src.write_text(
            "module min_iter\n"
            "use std.io (println)\n"
            "struct Counter { cur: Int, lim: Int }\n"
            "impl Counter {\n"
            "  fn next(inout self) -> Option[Int] {\n"
            "    if self.cur >= self.lim { return Option.none }\n"
            "    let v = self.cur\n"
            "    self.cur += 1\n"
            "    Option.some(v)\n"
            "  }\n"
            "}\n"
            "fn main() io {\n"
            "  let ys = [x * 3 for x in Counter(cur: 1, lim: 4)]\n"
            "  assert ys.len() == 3usize && ys[0usize] == 3 && ys[2usize] == 9\n"
            "  println(\"MIN_ITER_OK\")\n"
            "}\n",
            encoding="utf-8",
        )
        min_iter_bin = td_path / "min_iter_bin"
        r_mib = run([str(compiler), "build", str(min_iter_src), "--check-leaks", "--no-cache", "-o", str(min_iter_bin)])
        if r_mib.returncode == 0:
            r_mir = run([str(min_iter_bin)])
            check(
                "minimal comprehension std_slice custom Iterator",
                r_mir.returncode == 0 and "MIN_ITER_OK" in r_mir.stdout and "LEAK" not in r_mir.stderr.upper(),
                r_mir.stdout + r_mir.stderr,
            )
        else:
            check("minimal comprehension std_slice custom Iterator", False, r_mib.stdout + r_mib.stderr)

        # 2. sweat lint & verify-contracts / verify-traps
        r_lint = run([str(compiler), "lint", str(src)])
        check("sweat lint clean", r_lint.returncode == 0 and r_lint.stdout.strip() == "", r_lint.stdout + r_lint.stderr)

        r_vc = run([str(compiler), "check", str(src), "--verify-contracts", "--verify-traps"])
        check("sweat check --verify-contracts --verify-traps", r_vc.returncode == 0, r_vc.stdout + r_vc.stderr)

        # 3. x86-64 builds & execution: --check-leaks, --no-opt, --release --strip, formatted source
        for label, src_file, flags in [
            ("x86-64 --check-leaks (0 leaks)", src, ["--check-leaks", "--no-cache"]),
            ("x86-64 --no-opt", src, ["--no-opt", "--no-cache"]),
            ("x86-64 --release --strip", src, ["--release", "--strip", "--no-cache"]),
            ("x86-64 formatted source --check-leaks", fmt_src, ["--check-leaks", "--no-cache"]),
        ]:
            out_bin = td_path / label.replace(" ", "_").replace("/", "_")
            rb = run([str(compiler), "build", str(src_file), *flags, "-o", str(out_bin)])
            if rb.returncode != 0:
                check(label, False, rb.stderr + rb.stdout)
                continue
            rr = run([str(out_bin)])
            check(
                label,
                rr.returncode == 0 and "COMP_IS_SUITE_OK" in rr.stdout and "LEAK" not in rr.stderr.upper(),
                f"rc={rr.returncode}\nstdout={rr.stdout}\nstderr={rr.stderr}",
            )

        # 4. AArch64 build + QEMU execution
        a64_bin = td_path / "suite_a64"
        rb = run([str(compiler), "build", str(src), "--target", "aarch64-linux", "--release", "--strip", "--no-cache", "-o", str(a64_bin)])
        if rb.returncode != 0:
            check("aarch64-linux build + QEMU run", False, rb.stderr + rb.stdout)
        elif QEMU_A64:
            rr = run([QEMU_A64, str(a64_bin)])
            check("aarch64-linux build + QEMU run", rr.returncode == 0 and "COMP_IS_SUITE_OK" in rr.stdout, f"rc={rr.returncode}\n{rr.stdout}\n{rr.stderr}")
        else:
            check("aarch64-linux build (qemu not installed)", True)

        # 5. Wasm32 build + Node WASI execution
        wasm_bin = td_path / "suite.wasm"
        rb = run([str(compiler), "build", str(src), "--target", "wasm32", "--release", "--no-cache", "-o", str(wasm_bin)])
        if rb.returncode != 0:
            check("wasm32 build + Node WASI run", False, rb.stderr + rb.stdout)
        elif NODE:
            rr = run([NODE, "--no-warnings", "-e", WASI_RUNNER, str(wasm_bin)])
            check("wasm32 build + Node WASI run", rr.returncode == 0 and "COMP_IS_SUITE_OK" in rr.stdout, f"rc={rr.returncode}\n{rr.stdout}\n{rr.stderr}")
        else:
            check("wasm32 build (node not installed)", True)

        # 6. Cross-target compile checks: windows-x64 & macos-aarch64
        for target, ext in [("windows-x64", ".exe"), ("macos-aarch64", "_macos")]:
            out_t = td_path / f"suite{ext}"
            rb = run([str(compiler), "build", str(src), "--target", target, "--release", "--no-cache", "-o", str(out_t)])
            check(f"{target} build", rb.returncode == 0 and out_t.exists() and out_t.stat().st_size > 0, rb.stderr + rb.stdout)

        # 7. Negative compile-error tests (must fail cleanly with expected diagnostic code, never crash/ICE)
        for idx, (name, want_code, code) in enumerate(NEGATIVE_CASES):
            neg_src = td_path / f"neg_{idx}.swt"
            neg_src.write_text(code.lstrip(), encoding="utf-8")
            rc = run([str(compiler), "check", str(neg_src), "--json"])
            out = rc.stderr + rc.stdout
            ok = rc.returncode != 0 and rc.returncode < 128 and f'"{want_code}"' in out and '"E0200"' not in out
            check(f"negative ({want_code}): {name}", ok, f"rc={rc.returncode}\n{out}")

    print(f"\nSummary: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
