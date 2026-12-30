#!/usr/bin/env python3
"""Comprehensive E2E & adversarial test suite for Wave-8B Blood language &
metaprogramming ergonomics in Sweat:

  1. Pre-existing sema.swt linear-type escape fixes (#348):
     - `while` / `loop` `break` & `continue` reject unconsumed linear locals (E1051)
     - `"{x}"` formatting borrows `linear struct` (e.g. `SecretBytes`) instead of
       silently consuming or double-freeing it
  2. `errdefer stmt` / `errdefer { ... }` & `fail .Variant` / `fail .Variant(args...)`
     target-typed error inference across single enums and `fails { E1, E2 }` error sets
  3. Refinement types (`type Percent = U64 where self <= 100`) with `.check`,
     `.new` (`requires` verified by `--verify-traps` and trapped at runtime), `.value`
  4. Declarative `provide { L1, L2, ... } { body }` DI sugar (LIFO teardown,
     std.caps/std.alloc + inline `with Effect { ... }`) & `shareable effect`
     enforcement across `spawn` and `par for` boundaries
  5. Contextual tagged template literals (`sql"..."` -> `packages/sql` `SqlQuery.from_template`,
     `html"..."` -> `std.safe.SafeHtml` XSS-proof escaping, custom `<tag>_template`,
     zero conflict with `r"..."` / `b"..."`)
  6. Per-function `@overflow(wrap)` lowering `+`, `-`, `*`, `+=`, `-=`, `*=`, unary `-`
     to wrapping arithmetic across signed/unsigned types and complex places
  7. Built-in `@derive(SoA)`, `@derive(Cli)`, `@derive(SqlRow)`, `@derive(Abi)`
     (including live `gcc -std=c11` verification of `_Static_assert`s!) PLUS
     extensible pure-Sweat `@deriver(comptime_fn)` hook (bounded by E1302,
     inspectable via `sweat expand`) and `sweat fmt --check` parity.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SWEAT = Path(os.environ.get("SWEAT_BIN", str(ROOT / "build" / "sweat-stage2")))
GCC = shutil.which("gcc") or shutil.which("cc")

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


def run_cmd(cmd, cwd=None, timeout=90):
    return subprocess.run(
        [str(c) for c in cmd],
        cwd=str(cwd or ROOT),
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def build_and_run(td, name, src, check_leaks=True, extra_flags=None, expect_rc=0):
    fp = Path(td) / f"{name}.swt"
    bp = Path(td) / f"{name}.bin"
    fp.write_text(src)
    cmd = [SWEAT, "build", fp, "--no-cache", "-o", bp, "--human"]
    if check_leaks:
        cmd.append("--check-leaks")
    if extra_flags:
        cmd.extend(extra_flags)
    br = run_cmd(cmd)
    if br.returncode != 0:
        return False, f"build failed (rc={br.returncode}):\n{br.stdout}\n{br.stderr}", br.returncode
    rr = run_cmd([bp])
    if expect_rc is not None and rr.returncode != expect_rc:
        return False, f"expected rc={expect_rc}, got {rr.returncode}\nstdout={rr.stdout!r}\nstderr={rr.stderr!r}", rr.returncode
    return True, rr.stdout, rr.returncode


def build_and_run_pkg(td, name, src, deps_json, check_leaks=True):
    pdir = Path(td) / name
    (pdir / "src").mkdir(parents=True, exist_ok=True)
    (pdir / "sweat.json").write_text(json.dumps({
        "name": name,
        "version": "0.1.0",
        "entry": "src/main.swt",
        "dependencies": deps_json,
    }))
    (pdir / "src" / "main.swt").write_text(src)
    bp = pdir / "app.bin"
    cmd = [SWEAT, "build", pdir, "--no-cache", "-o", bp, "--human"]
    if check_leaks:
        cmd.append("--check-leaks")
    br = run_cmd(cmd)
    if br.returncode != 0:
        return False, f"pkg build failed (rc={br.returncode}):\n{br.stdout}\n{br.stderr}"
    rr = run_cmd([bp])
    if rr.returncode != 0:
        return False, f"pkg run failed (rc={rr.returncode}):\n{rr.stdout}\n{rr.stderr}"
    return True, rr.stdout


def expect_diag(td, name, src, code, needle=None):
    fp = Path(td) / f"{name}.swt"
    fp.write_text(src)
    r = run_cmd([SWEAT, "check", fp, "--no-cache", "--human"])
    out = r.stdout + "\n" + r.stderr
    matched = r.returncode != 0 and code in out and (needle is None or needle in out)
    check(matched, f"diag {name} -> {code}", f"rc={r.returncode}, out={out[:500]!r}")


# =========================================================================
# 1. Linear-Type Escape Fixes (#348)
# =========================================================================
def test_linear_fixes(td):
    print("=== 1. Linear-Type Escape Fixes (#348) ===")

    # 1a. while break with unconsumed linear local -> E1051
    expect_diag(td, "while_break_linear_leak", """module m
linear struct Tok { id: Int }
impl Tok { fn close(self) {} }
fn bad(cond: Bool) {
  while cond {
    let t = Tok(id: 1)
    break
  }
}
fn main() {}
""", "E1051")

    # 1b. while continue with unconsumed linear local -> E1051
    expect_diag(td, "while_continue_linear_leak", """module m
linear struct Tok { id: Int }
impl Tok { fn close(self) {} }
fn bad(cond: Bool) {
  var i = 0
  while i < 3 {
    let t = Tok(id: i)
    i += 1
    if cond { continue }
    t.close()
  }
}
fn main() {}
""", "E1051")

    # 1c. loop break & continue with unconsumed linear local -> E1051
    expect_diag(td, "loop_break_linear_leak", """module m
use std.pqc (SecretBytes)
fn bad() {
  loop {
    let sb = SecretBytes.zeroed(16usize)
    break
  }
}
fn main() {}
""", "E1051")

    # 1d. String interpolation "{sb}" must NOT consume linear SecretBytes -> E1051 if unwiped
    expect_diag(td, "fmt_linear_still_needs_wipe", """module m
use std.pqc (SecretBytes)
use std.io (println)
fn bad() io {
  let sb = SecretBytes.zeroed(16usize)
  let s = "secret={sb}"
  println(s)
}
fn main() io { bad() }
""", "E1051")

    # 1e. Unbound linear temporary inside "{...}" -> E1051
    expect_diag(td, "fmt_linear_temp_rejected", """module m
use std.pqc (SecretBytes)
use std.io (println)
fn bad() io {
  println("tmp={SecretBytes.zeroed(8usize)}")
}
fn main() io { bad() }
""", "E1051")

    # 1f. Positive runtime test: while break/continue with consumed linear + defer +
    #     outer linear + "{sb}" followed by sb.wipe() (0 leaks, no double-free!)
    src_ok = """module linear_ok
use std.pqc (SecretBytes)
use std.io (println)

linear struct HeapTok {
  label: String
}
impl Debug for HeapTok {
  fn debug(ref self) -> String { "HeapTok(" + self.label + ")" }
}
impl HeapTok {
  fn consume(self) -> String { self.label }
}

fn fmt_ref(ref sb: SecretBytes, ref n: Int) -> String {
  "{sb}:{n}"
}

fn main() io {
  // Outer linear survives while break, consumed afterwards
  let outer = HeapTok(label: "outer-" + String.from_int(1))
  var i = 0
  while i < 4 {
    let inner = SecretBytes.zeroed(32usize)
    defer inner.wipe()
    let s = "{inner}"
    if i == 0 {
      println(s)
      i += 1
      continue
    }
    if i == 2 {
      break
    }
    i += 1
  }

  // Format linear SecretBytes & custom heap-owning linear struct, then consume both
  let sb = SecretBytes.zeroed(24usize)
  let num = 77
  let a = "fmt1={sb}"
  let b = fmt_ref(sb, num)
  sb.wipe()

  let ht = HeapTok(label: "tok-" + String.from_int(9))
  let hfmt = "{ht}"
  let consumed = ht.consume()
  let out_lbl = outer.consume()
  println("{a}|{b}|{hfmt}|{consumed}|{out_lbl}")
}
"""
    good, out, _ = build_and_run(td, "linear_fixes_ok", src_ok, check_leaks=True)
    lines = out.strip().splitlines() if good else []
    check(
        good and len(lines) == 2 and "REDACTED" in lines[0] and "HeapTok(tok-9)|tok-9|outer-1" in lines[1],
        "linear while break/continue + fmt borrow + wipe (0 leaks)",
        out,
    )


# =========================================================================
# 2. errdefer & fail .Variant Target-Typed Error Inference
# =========================================================================
def test_errdefer_and_fail_shorthand(td):
    print("=== 2. errdefer & fail .Variant Target-Typed Error Inference ===")

    # 2a. `fail` inside `errdefer` forbidden (E0652)
    expect_diag(td, "errdefer_forbids_fail", """module m
enum E { boom }
fn f() fails E -> Int {
  errdefer fail .boom
  1
}
fn main() {}
""", "E0652")

    # 2b. Ambiguous shorthand `fail .dup` across two enums in `fails { A, B }` -> E0601
    expect_diag(td, "fail_shorthand_ambiguous", """module m
enum A {
  dup
  only_a
}
enum B {
  dup
  only_b
}
fn f() fails { A, B } -> Int {
  fail .dup
}
fn main() {}
""", "E0601")

    # 2c. Unknown shorthand variant in `fails { A, B }` -> E0401
    expect_diag(td, "fail_shorthand_unknown", """module m
enum A { one }
enum B { two }
fn f() fails { A, B } -> Int {
  fail .three
}
fn main() {}
""", "E0401")

    # 2d. E2E runtime: errdefer runs ONLY on fail / ?, NEVER on normal return/fallthrough,
    #     LIFO order, + fail .Variant / fail .Variant(args...) on single enum & error set!
    src = """module errdefer_shorthand
use std.io (println)

enum ParseErr {
  empty
  bad_char(ch: String)
}
enum NetErr {
  timeout(ms: Int)
  reset
}

fn parse_step(k: Int) fails ParseErr -> Int {
  if k == 1 { fail .empty }
  if k == 2 { fail .bad_char(ch: "z-" + String.from_int(k)) }
  10
}

fn combined(k: Int, inout log: List[String]) fails { ParseErr, NetErr } -> Int {
  errdefer log.push("err1")
  defer log.push("def1")
  errdefer {
    log.push("err2")
  }
  if k == 0 {
    return 100
  }
  if k == 3 {
    fail .timeout(ms: 500)
  }
  if k == 4 {
    fail .reset
  }
  if k == 5 {
    fail .empty
  }
  let v = parse_step(k)?
  v + 1
}

fn join_s(ref xs: List[String]) -> String {
  var out = ""
  for i in 0usize..xs.len() {
    if i > 0usize { out = out + "," }
    out = out + xs[i]
  }
  out
}

fn run_one(k: Int) -> String {
  var log: List[String] = List.empty()
  let res = match combined(k, inout log) {
    .ok(v) { "ok=" + String.from_int(v) }
    .err(e) {
      match e {
        .ParseErr(pe) {
          match pe {
            .empty { "P:empty" }
            .bad_char(ch) { "P:bad=" + ch }
          }
        }
        .NetErr(ne) {
          match ne {
            .timeout(ms) { "N:timeout=" + String.from_int(ms) }
            .reset { "N:reset" }
          }
        }
      }
    }
  }
  res + "|" + join_s(log)
}

fn main() io {
  for k in 0..7 {
    println(run_one(k))
  }
}
"""
    good, out, _ = build_and_run(td, "errdefer_shorthand_e2e", src, check_leaks=True)
    expected = [
        "ok=100|def1",
        "P:empty|err2,def1,err1",
        "P:bad=z-2|err2,def1,err1",
        "N:timeout=500|err2,def1,err1",
        "N:reset|err2,def1,err1",
        "P:empty|err2,def1,err1",
        "ok=11|def1",
    ]
    lines = out.strip().splitlines() if good else []
    check(good and lines == expected, "errdefer LIFO + fail .Variant on single & multi-error sets (0 leaks)", f"got={lines}, out={out}")


# =========================================================================
# 3. Refinement Types (`type Percent = U64 where self <= 100`)
# =========================================================================
def test_refinement_types(td):
    print("=== 3. Refinement Types (`type Name = Base where pred`) ===")

    # 3a. Nominal type isolation: Percent is NOT assignable to U64
    expect_diag(td, "refinement_nominal_mismatch", """module m
type Percent = U64 where self <= 100
fn bad() -> U64 {
  let p = Percent.new(50u64)
  p
}
fn main() {}
""", "E0601")

    # 3b. E2E runtime: .check, .new, .value, @derive(Eq, Debug), String & generic refinement
    src = """module refinement_e2e
use std.io (println)

@derive(Eq, Debug)
pub type Percent = U64 where self <= 100

pub type NonEmpty = String where self.len() > 0usize

pub type NonEmptyList[T] = List[T] where self.len() > 0usize

fn make_safe(x: U64) -> U64 {
  if x <= 100u64 {
    let p = Percent.new(x)
    p.value()
  } else {
    0u64
  }
}

fn main() io {
  let ok0 = Percent.check(0u64).is_some()
  let ok100 = Percent.check(100u64).is_some()
  let bad101 = Percent.check(101u64).is_none()
  let p42 = Percent.new(42u64)
  let p42b = Percent.check(42u64) else { Percent.new(0u64) }
  let eq_ok = p42 == p42b

  let ne_bad = NonEmpty.check("").is_none()
  let ne_ok = NonEmpty.new("hello").value()

  let empty_xs: List[Int] = List.empty()
  let nel_bad = NonEmptyList.[Int].check(empty_xs).is_none()
  var xs: List[Int] = List.empty()
  xs.push(9)
  let nel = NonEmptyList.[Int].new(xs)
  let nel_len = nel.value().len()

  let s50 = make_safe(50u64)
  let s200 = make_safe(200u64)
  println("{ok0},{ok100},{bad101},{p42.value()},{eq_ok},{ne_bad},{ne_ok},{nel_bad},{nel_len},{s50},{s200}")
}
"""
    good, out, _ = build_and_run(td, "refinement_e2e", src, check_leaks=True)
    check(
        good and out.strip() == "true,true,true,42,true,true,hello,true,1,50,0",
        "refinement types (.check/.new/.value/@derive/String/generic, 0 leaks)",
        out,
    )

    # 3c. Runtime trap when Percent.new(101u64) violates `requires`
    trap_src = """module refinement_trap
type Percent = U64 where self <= 100
fn main() {
  let _ = Percent.new(101u64)
}
"""
    ok_t, out_t, rc_t = build_and_run(td, "refinement_trap", trap_src, check_leaks=False, expect_rc=None)
    check(ok_t and rc_t != 0, "refinement Percent.new(101u64) traps at runtime", f"rc={rc_t}, out={out_t}")

    # 3d. Static contract verification (`--verify-traps` / `--verify-contracts`)
    fp_v = Path(td) / "refinement_verify.swt"
    fp_v.write_text("""module refinement_verify
pub type Percent = U64 where self <= 100
pub fn make_const() -> Percent {
  Percent.new(75u64)
}
pub fn make_guarded(x: U64) -> Option[Percent] {
  if x <= 100u64 {
    Option.some(Percent.new(x))
  } else {
    Option.none
  }
}
fn main() {
  let _ = make_const()
  let _ = make_guarded(50u64)
}
""")
    vr = run_cmd([SWEAT, "check", fp_v, "--verify-traps", "--verify-contracts", "--no-cache", "--json"])
    vout = vr.stdout + vr.stderr
    check(vr.returncode == 0, "refinement --verify-traps / --verify-contracts check passes", vout[:400])

    # 3e. Verifier regression #4: hygienic param name (outer `const v` must NOT be shadowed!) + custom `@deriver` / `@derive(Trait)` on refinement type!
    src_hyg = """module refinement_hygiene_deriver
use std.io (println)

const v: U64 = 100u64

comptime fn gen_desc(type_name: String) -> String {
  "impl Describe for " + type_name + " { fn desc(ref self) -> String { \\"" + type_name + "\\" } }"
}

@deriver(gen_desc)
trait Describe {
  fn desc(ref self) -> String
}

@derive(Describe)
pub type Bounded = U64 where self <= v

fn main() io {
  let reject_hi = Bounded.check(999999u64).is_none()
  let accept_ok = Bounded.check(100u64).is_some()
  let b = Bounded.new(42u64)
  println("{reject_hi},{accept_ok},{b.desc()},{b.value()}")
}
"""
    good_h, out_h, _ = build_and_run(td, "refinement_hygiene_deriver", src_hyg, check_leaks=True)
    check(
        good_h and out_h.strip() == "true,true,Bounded,42",
        "refinement type hygienic param (outer `const v` unshadowed) + @derive(CustomTrait)",
        out_h,
    )

    trap_hyg = """module refinement_hygiene_trap
const v: U64 = 100u64
pub type Bounded = U64 where self <= v
fn main() {
  let _ = Bounded.new(999999u64)
}
"""
    ok_th, out_th, rc_th = build_and_run(td, "refinement_hygiene_trap", trap_hyg, check_leaks=False, expect_rc=None)
    check(ok_th and rc_th != 0, "refinement Bounded.new(999999u64) traps against outer `const v`", f"rc={rc_th}")


# =========================================================================
# 4. Declarative `provide { L1, L2, ... } { body }` & `shareable effect`
# =========================================================================
def test_provide_and_shareable_effect(td):
    print("=== 4. Declarative `provide { ... } { ... }` & `shareable effect` ===")

    # 4a. Non-shareable effect captured across `spawn` -> E1203
    expect_diag(td, "spawn_non_shareable_effect", """module m
effect LocalCfg {
  fn get() -> Int
}
fn worker() async LocalCfg -> Int {
  perform LocalCfg.get()
}
fn main() async {
  let _ = handle {
    scope {
      let t = spawn worker()
      let _ = t.join()
    }
  } with LocalCfg {
    get(resume) { resume(1) }
  }
}
""", "E1203")

    # 4b. Non-shareable effect used inside `par for` -> E0661
    expect_diag(td, "par_for_non_shareable_effect", """module m
effect LocalLog {
  fn note(v: Int) -> Unit
}
fn run(inout xs: [Int; 8]) io LocalLog {
  par for i in 0usize..8usize {
    perform LocalLog.note(xs[i])
  }
}
fn main() {}
""", "E0661")

    # 4c. `shareable effect` allowed in `spawn` signature check
    fp_sh = Path(td) / "shareable_spawn_ok.swt"
    fp_sh.write_text("""module m
pub shareable effect Metrics {
  fn read_base() -> Int
}
fn worker() async Metrics -> Int {
  perform Metrics.read_base() + 1
}
fn run() async Metrics -> Int {
  scope {
    let t = spawn worker()
    t.join()
  }
}
fn main() {}
""")
    sr = run_cmd([SWEAT, "check", fp_sh, "--no-cache", "--human"])
    check(sr.returncode == 0, "shareable effect permitted across `spawn`", sr.stdout + sr.stderr)

    # 4d. Multi-layer `provide { ... } { ... }` with std.caps, std.alloc, inline `with Effect`,
    #     LIFO teardown verification, shadowing, and backwards-compat `provide(val, fn() { ... })`!
    src = """module provide_e2e
use std.io (println)
use std.caps (
  Clock, Logger, Ask, State, ask, provide, get_state, set_state,
  provide_clock, provide_logger, provide_null_logger, provide_state,
  FakeClock, LogCapture, log_info
)
use std.alloc (Alloc, AllocTracker, with_alloc_tracker)

shareable effect Auth {
  fn user() -> String
}
effect Trace {
  fn mark(tag: String) -> Unit
}

fn push_event(order: Box[List[String]], ev: String) -> Unit {
  var xs = order.get()
  xs.push(ev)
  order.set(xs)
}

fn with_layer[T, effect E](tag: String, order: Box[List[String]], body: fn() E -> T) E -> T {
  push_event(order, "enter:" + tag)
  defer push_event(order, "exit:" + tag)
  body()
}

fn service() Clock, Logger, Auth, Ask[String], State[Int], Trace -> String {
  let u = perform Auth.user()
  let tenant = ask.[String]()
  let seq = get_state.[Int]()
  set_state(seq + 1)
  log_info("svc:" + u)
  perform Trace.mark("body")
  "{tenant}:{u}:{seq}"
}

fn main() io {
  let init_ord: List[String] = List.empty()
  let order = Box.new(init_ord)
  let clk = FakeClock.new(1000u64, 1u64)
  let cap = LogCapture.new()
  let tracker = AllocTracker.new()
  var traces: List[String] = List.empty()

  let (msg, next_seq) = provide {
    with Trace {
      mark(tag, resume) {
        traces.push(tag)
        resume(())
      }
    },
    with_layer("L1", order),
    provide_state(10),
    provide("acme"),
    provide_clock(clk),
    provide_logger(cap),
    with_alloc_tracker(tracker),
    with_layer("L2", order),
    with Auth {
      user(resume) { resume("alice") }
    },
  } {
    service()
  }

  // Zero-arg provider layer + shadowing + backwards-compat `provide(val, fn() { ... })`
  let shadowed = provide {
    provide_null_logger,
    provide("outer"),
    provide("inner"),
  } {
    ask.[String]()
  }
  let compat = provide("legacy", fn() { ask.[String]() })

  let ord_list = order.get()
  var ord_s = ""
  for i in 0usize..ord_list.len() {
    if i > 0usize { ord_s = ord_s + "," }
    ord_s = ord_s + ord_list[i]
  }
  println("{msg}|{next_seq}|{ord_s}|{traces.len()}|{shadowed}|{compat}")
}
"""
    good, out, _ = build_and_run(td, "provide_e2e", src, check_leaks=True)
    expected = "acme:alice:10|11|enter:L1,enter:L2,exit:L2,exit:L1|1|inner|legacy"
    check(good and out.strip() == expected, "provide { ... } { ... } LIFO + std.caps + inline with + compat (0 leaks)", out)


# =========================================================================
# 5. Contextual Tagged Template Literals (`sql"..."`, `html"..."`, custom)
# =========================================================================
def test_tagged_templates(td):
    print("=== 5. Contextual Tagged Template Literals ===")

    # 5a. Undefined tag handler -> E0401
    expect_diag(td, "tagged_tmpl_unknown", """module m
fn main() {
  let x = 1
  let _ = bogus"a=$x"
}
""", "E0401")

    # 5b. `html"..."` (std.safe.SafeHtml), custom `<tag>_template`, `r"..."` & `b"..."` coexistence
    src_html = r"""module tmpl_html_custom
use std.safe (SafeHtml)
use std.io (println)

fn kv_template(parts: List[String], args: List[String]) -> String {
  var out = ""
  for i in 0usize..parts.len() {
    out = out + parts[i]
    if i < args.len() {
      out = out + "[" + args[i] + "]"
    }
  }
  out
}

fn main() io {
  let untrusted = "<script>alert('xss')</script>"
  let n = 21
  let inner = html"<b>ok</b>"
  let page = html"<style>a { color: red; }</style><div>$untrusted:$inner:${n * 2}:$$10</div>"

  let user = "bob"
  let age = 30
  let kv = kv"u=$user a=$age next=${age + 1} lit=$$"

  // Verify zero lexer conflict with raw & byte strings
  let raw_s = r"raw\n$not_interp"
  let bs = b"AB"
  println(page.as_str())
  println(kv)
  println("{raw_s}|{bs.len()}")
}
"""
    good, out, _ = build_and_run(td, "tmpl_html_custom", src_html, check_leaks=True)
    lines = out.strip().splitlines() if good else []
    want_html = "<style>a { color: red; }</style><div>&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;:<b>ok</b>:42:$10</div>"
    want_kv = "u=[bob] a=[30] next=[31] lit=$"
    check(
        good and len(lines) == 3 and lines[0] == want_html and lines[1] == want_kv and lines[2] == r"raw\n$not_interp|2",
        "html\"...\" XSS-safe + nested SafeHtml + custom tag + r\"...\"/b\"...\" (0 leaks)",
        f"lines={lines}\nout={out}",
    )

    # 5c. Real `packages/sql` consumer: `sql"..."` -> `SqlQuery.from_template` + `@derive(SqlRow)`!
    src_sql = """module sql_tmpl_pkg.main
use std.io (println)
use sql (SqlQuery, SqlParam, SqlValue, SqlRow, SqlError, SqlDialect)

@derive(SqlRow)
struct User {
  id: Int
  name: String
  active: Bool
  score: F64
  bio: Option[String]
}

fn run_sql_demo() fails SqlError -> String {
  let id = 42
  let evil = "'; DROP TABLE users; --"
  let active = true
  let min_score = 9.0
  let q0 = sql"SELECT 1"?
  let s0 = q0.to_sqlite_sql()?
  let q = sql"SELECT id, name FROM users WHERE id = $id AND name = $evil AND active = $active AND score >= ${min_score + 0.5}"?
  let sqlite_s = q.to_sqlite_sql()?
  let pg_s = q.to_postgres_sql()?
  let pc = q.param_count()
  let p1_ok = q.params()[1usize].value == SqlValue.Text(evil)

  // Decode User via @derive(SqlRow)
  let cols = User.columns()
  var vals: List[SqlValue] = List.empty()
  vals.push(SqlValue.Int(7))
  vals.push(SqlValue.Text("Ada"))
  vals.push(SqlValue.Bool(true))
  vals.push(SqlValue.Float(98.5))
  vals.push(SqlValue.Null)
  let row = SqlRow.from_names(cols, vals)
  let u = User.from_row(row)?
  let bio_none = u.bio.is_none()
  "{s0}|{sqlite_s}|{pg_s}|{pc}|{p1_ok}|{User.column_list()}|{u.id}:{u.name}:{u.active}:{bio_none}"
}

fn main() io {
  match run_sql_demo() {
    .ok(s) { println(s) }
    .err(e) { println("ERR:" + e.message) }
  }
}
"""
    good_sql, out_sql = build_and_run_pkg(
        td,
        "sql_tmpl_pkg",
        src_sql,
        {"sql": {"path": str(ROOT / "packages" / "sql")}},
        check_leaks=True,
    )
    want_sql = (
        "SELECT 1"
        "|SELECT id, name FROM users WHERE id = ? AND name = ? AND active = ? AND score >= ?"
        "|SELECT id, name FROM users WHERE id = $1 AND name = $2 AND active = $3 AND score >= $4"
        "|4|true|id, name, active, score, bio|7:Ada:true:true"
    )
    check(good_sql and out_sql.strip() == want_sql, "packages/sql sql\"...\" + @derive(SqlRow) E2E (0 leaks)", out_sql)

    # 5d. Verifier regressions #1, #2, #3:
    #   - ref/inout String & SafeHtml in html"..." (no garbage pointer read!)
    #   - Move-only / linear consuming expressions in html"..." (single check_expr, no bogus E1044!)
    #   - Effect & @forbid(unsafe) enforcement on custom/built-in tagged templates!
    src_html_ref_move = """module html_ref_move
use std.safe (SafeHtml)
use std.io (println)

linear struct Tok {
  label: String
}
impl Tok {
  fn consume(self) -> String { self.label }
}

resource struct Res {
  val: Int
}
impl Drop for Res {
  fn drop(inout self) {}
}
fn take_res(r: Res) -> Int { r.val }

fn render_ref(ref s: String, ref h: SafeHtml) -> SafeHtml {
  html"<div>$s:$h</div>"
}
fn render_inout(inout s: String) -> SafeHtml {
  html"<p>$s</p>"
}

fn main() io {
  var s = "<x>1"
  let h = html"<b>ok</b>"
  let r1 = render_ref(s, h)
  let r2 = render_inout(inout s)
  let rs = ref s
  let r2b = html"<a>$rs</a>|<b>${ref s}</b>|<c>${ref h}</c>"
  let t = Tok(label: "<lin>")
  let r3 = html"<b>${t.consume()}</b>"
  let res = Res(val: 77)
  let r4 = html"<p>${take_res(res)}</p>"
  println(r1.as_str())
  println(r2.as_str())
  println(r2b.as_str())
  println(r3.as_str())
  println(r4.as_str())
}
"""
    good_hr, out_hr, _ = build_and_run(td, "html_ref_move", src_html_ref_move, check_leaks=True)
    hr_lines = out_hr.strip().splitlines() if good_hr else []
    check(
        good_hr and hr_lines == [
            "<div>&lt;x&gt;1:<b>ok</b></div>",
            "<p>&lt;x&gt;1</p>",
            "<a>&lt;x&gt;1</a>|<b>&lt;x&gt;1</b>|<c><b>ok</b></c>",
            "<b>&lt;lin&gt;</b>",
            "<p>77</p>",
        ],
        "html\"...\" ref/inout/unary-ref String+SafeHtml & single-checked linear/resource moves (0 leaks)",
        f"lines={hr_lines}\nout={out_hr}",
    )

    # Effect & @forbid(unsafe) enforcement on custom <tag>_template (List[SafeHtml]) and fake SafeHtml/SqlQuery
    expect_diag(td, "tmpl_forbid_unsafe_e1801", """@forbid(unsafe)
module m
use std.safe (SafeHtml)
fn html_template(parts: List[String], args: List[SafeHtml]) unsafe -> Int {
  let _ = parts
  let _ = args
  1
}
fn bad(x: String) -> Int {
  html"<p>$x</p>"
}
fn main() {}
""", "E1801")

    expect_diag(td, "tmpl_pure_calls_io_e0801", """module m
use std.safe (SafeHtml)
use std.io (println)
fn html_template(parts: List[String], args: List[SafeHtml]) io -> Int {
  println("leaked")
  let _ = parts
  let _ = args
  1
}
fn pure_fn(x: String) -> Int {
  html"<p>$x</p>"
}
fn main() {}
""", "E0801")

    expect_diag(td, "tmpl_sync_calls_async_e0801", """module m
use std.safe (SafeHtml)
fn html_template(parts: List[String], args: List[SafeHtml]) async -> Int {
  let _ = parts
  let _ = args
  1
}
fn sync_fn(x: String) -> Int {
  html"<p>$x</p>"
}
fn main() {}
""", "E0801")

    expect_diag(td, "tmpl_builtin_html_io_e0801", """module m
use std.io (println)
struct SafeHtml { s: String }
impl SafeHtml {
  pub fn literal(s: String) io -> SafeHtml { println(s); SafeHtml(s: s) }
  pub fn escape(s: String) io -> SafeHtml { println(s); SafeHtml(s: s) }
  pub fn join(xs: List[SafeHtml]) io -> SafeHtml { let _ = xs; SafeHtml(s: "") }
}
fn pure_fn(x: String) -> SafeHtml {
  html"<p>$x</p>"
}
fn main() {}
""", "E0801")

    expect_diag(td, "tmpl_builtin_sql_io_e0801", """module m
use std.io (println)
struct SqlParam { v: Int }
impl SqlParam {
  pub fn int(v: Int) io -> SqlParam { println("p"); SqlParam(v: v) }
}
struct SqlQuery { n: Int }
impl SqlQuery {
  pub fn from_template(parts: List[String], params: List[SqlParam]) io -> SqlQuery {
    println("q"); let _ = parts; let _ = params; SqlQuery(n: 0)
  }
}
fn pure_fn(x: Int) -> SqlQuery {
  sql"SELECT $x"
}
fn main() {}
""", "E0801")

    expect_diag(td, "tmpl_realtime_e1901", """module m
use std.safe (SafeHtml)
@realtime
fn rt_fn(x: String) -> SafeHtml {
  html"<p>$x</p>"
}
fn main() {}
""", "E1901")

    # 5e. Verifier regression #5 for @derive(SqlRow): strict range/sign checks, I8, F32, Option[narrow]
    src_sql_bounds = """module sql_row_bounds.main
use std.io (println)
use sql (SqlRow, SqlValue, SqlError)

@derive(SqlRow)
struct TypedRow {
  i8v: I8
  i16v: I16
  u8v: U8
  u16v: U16
  u32v: U32
  u64v: U64
  f32v: F32
  opt_u16: Option[U16]
  opt_i8: Option[I8]
  opt_f32: Option[F32]
}

fn decode_one(i8v: Int, i16v: Int, u8v: Int, u16v: Int, u32v: Int, u64v: Int, f32v: F64, opt_u16: SqlValue, opt_i8: SqlValue, opt_f32: SqlValue) -> String {
  let cols = TypedRow.columns()
  var vals: List[SqlValue] = List.empty()
  vals.push(SqlValue.Int(i8v))
  vals.push(SqlValue.Int(i16v))
  vals.push(SqlValue.Int(u8v))
  vals.push(SqlValue.Int(u16v))
  vals.push(SqlValue.Int(u32v))
  vals.push(SqlValue.Int(u64v))
  vals.push(SqlValue.Float(f32v))
  vals.push(opt_u16)
  vals.push(opt_i8)
  vals.push(opt_f32)
  let row = SqlRow.from_names(cols, vals)
  match TypedRow.from_row(row) {
    .ok(r) {
      let ou = match r.opt_u16 { .some(x) { String.from_u64(x as U64) } .none { "none" } }
      let oi = match r.opt_i8 { .some(x) { String.from_int(x as Int) } .none { "none" } }
      "OK:{r.i8v}:{r.i16v}:{r.u8v}:{r.u16v}:{r.u32v}:{r.u64v}:{ou}:{oi}:{r.opt_f32.is_some()}"
    }
    .err(e) { "ERR:" + e.message }
  }
}

fn main() io {
  println(decode_one(-128, -32768, 255, 65535, 4294967295, 99, 2.5, SqlValue.Int(500), SqlValue.Int(-42), SqlValue.Float(1.5)))
  println(decode_one(0, 0, 300, 0, 0, 0, 0.0, SqlValue.Null, SqlValue.Null, SqlValue.Null))
  println(decode_one(0, 0, 0, -1, 0, 0, 0.0, SqlValue.Null, SqlValue.Null, SqlValue.Null))
  println(decode_one(0, 40000, 0, 0, 0, 0, 0.0, SqlValue.Null, SqlValue.Null, SqlValue.Null))
  println(decode_one(128, 0, 0, 0, 0, 0, 0.0, SqlValue.Null, SqlValue.Null, SqlValue.Null))
  println(decode_one(0, 0, 0, 0, 0, -5, 0.0, SqlValue.Null, SqlValue.Null, SqlValue.Null))
  println(decode_one(0, 0, 0, 0, 0, 0, 0.0, SqlValue.Int(70000), SqlValue.Null, SqlValue.Null))
}
"""
    good_sb, out_sb = build_and_run_pkg(
        td,
        "sql_row_bounds",
        src_sql_bounds,
        {"sql": {"path": str(ROOT / "packages" / "sql")}},
        check_leaks=True,
    )
    sb_lines = out_sb.strip().splitlines() if good_sb else []
    check(
        good_sb
        and len(sb_lines) == 7
        and sb_lines[0] == "OK:-128:-32768:255:65535:4294967295:99:500:-42:true"
        and "ERR:column u8v out of U8 range" in sb_lines[1]
        and "ERR:column u16v out of U16 range" in sb_lines[2]
        and "ERR:column i16v out of I16 range" in sb_lines[3]
        and "ERR:column i8v out of I8 range" in sb_lines[4]
        and "ERR:column u64v out of U64 range" in sb_lines[5]
        and "ERR:column opt_u16 out of U16 range" in sb_lines[6],
        "@derive(SqlRow) strict range/sign checks + I8/F32/Option[narrow] (0 leaks)",
        f"lines={sb_lines}\nout={out_sb}",
    )


# =========================================================================
# 6. Per-Function `@overflow(wrap)` Attribute
# =========================================================================
def test_overflow_wrap(td):
    print("=== 6. Per-Function `@overflow(wrap)` Attribute ===")

    # 6a. Unknown mode -> E0200
    expect_diag(td, "overflow_bad_mode", """module m
@overflow(banana)
fn f(x: U8) -> U8 { x + 1u8 }
fn main() {}
""", "E0200")

    # 6b. All 7 operators (+, -, *, +=, -=, *=, unary -) on signed & unsigned + side-effect index!
    src = """module overflow_wrap_e2e
use std.io (println)

struct Acc {
  v: U8
}
impl Acc {
  @overflow(wrap)
  fn bump(inout self, d: U8) -> U8 {
    self.v += d
    self.v -= 2u8
    self.v *= 3u8
    self.v
  }
}

@overflow(wrap)
fn test_wrap() -> String {
  let a: U8 = 255u8 + 1u8
  let b: U8 = 0u8 - 1u8
  let c: U8 = 200u8 * 2u8
  let imax: I64 = 9223372036854775807
  let imin: I64 = imax + 1
  let back_max: I64 = imin - 1
  let neg_min: I64 = -imin
  let i8_min: I8 = -128i8
  let neg_i8: I8 = -i8_min

  var x: U8 = 250u8
  x += 10u8
  x -= 20u8
  x *= 3u8

  var arr: [U8; 2] = [255u8, 10u8]
  var calls = 0
  arr[pick_idx(inout calls)] += 1u8

  var acc = Acc(v: 255u8)
  let acc_r = acc.bump(3u8)
  "{a},{b},{c},{imin == neg_min},{back_max == imax},{neg_i8},{x},{arr[0usize]},{calls},{acc_r}"
}

fn pick_idx(inout calls: Int) -> USize {
  calls += 1
  0usize
}

fn main() io {
  println(test_wrap())
}
"""
    good, out, _ = build_and_run(td, "overflow_wrap_e2e", src, check_leaks=True)
    # x: 250+10=4, 4-20=240, 240*3=720 mod 256 = 208; acc: 255+3=2, 2-2=0, 0*3=0
    want = "0,255,144,true,true,-128,208,0,1,0"
    check(good and out.strip() == want, "@overflow(wrap) all ops + side-effect index + impl method (0 leaks)", out)

    # 6c. Without @overflow(wrap) (and with explicit @overflow(trap)), U8 overflow still traps!
    src_trap = """module overflow_trap_default
@overflow(trap)
fn add_u8(a: U8, b: U8) -> U8 { a + b }
fn main() {
  let _ = add_u8(255u8, 1u8)
}
"""
    ok_t, out_t, rc_t = build_and_run(td, "overflow_trap_default", src_trap, check_leaks=False, expect_rc=None)
    check(ok_t and rc_t != 0, "default / @overflow(trap) function still traps on overflow", f"rc={rc_t}")


# =========================================================================
# 7. Built-in `@derive(SoA/Cli/SqlRow/Abi)` + Pure-Sweat `@deriver` + `expand` + `fmt`
# =========================================================================
def test_derives_and_deriver(td):
    print("=== 7. @derive(SoA, Cli, Abi) + Pure-Sweat @deriver + expand + fmt ===")

    # 7a. Unknown derive trait -> E0601
    expect_diag(td, "unknown_derive_e0601", """module m
@derive(NoSuchTrait)
struct Foo { x: Int }
fn main() {}
""", "E0601")

    # 7b. Infinite-loop @deriver comptime fn bounded by E1302
    expect_diag(td, "deriver_infinite_e1302", """module m
comptime fn runaway(name: String) -> String {
  var i = 0
  while i >= 0 { i += 1 }
  name
}
@deriver(runaway)
struct Bad { x: Int }
fn main() {}
""", "E1302")

    # 7c. E2E runtime: @derive(SoA), @derive(Cli), @derive(Abi), AND pure-Sweat @deriver!
    src = """module derive_and_deriver_e2e
use std.io (println)

@derive(SoA)
pub struct Particle {
  pub x: F64
  pub y: F64
  pub tag: String
}

@derive(SoA)
struct Pair[T] {
  a: T
  b: T
}

@derive(Cli)
struct ServerCli {
  host: String = "127.0.0.1"
  port: Int = 8080
  verbose: Bool = false
  workers: U32 = 4u32
  ratio: F64 = 0.5
  scale: F32 = 1.0f32
  bias: I8 = 0i8
  u8v: U8 = 1u8
  u16v: U16 = 2u16
  i16v: I16 = 3i16
  i32v: I32 = 4i32
  app_name: String
  label: Option[String]
}

@repr(C)
@derive(Abi)
struct Vertex {
  pos: [F32; 3]
  color: [F32; 4]
  flags: U32
}

@repr(C)
@derive(Abi)
struct GpuVertex {
  pos: [F32; 4]
  color: [F32; 4]
  flags: [U32; 4]
}

@repr(C)
@derive(Abi)
struct MixedAbi {
  tag: U32
  small: U8
  wide: U64
}

comptime fn gen_summary(type_name: String, fields: List[String]) -> String {
  var code = "impl Summary for " + type_name + " {\\n"
  code = code + "  fn summarize(ref self) -> String {\\n"
  code = code + "    \\"" + type_name + "[" + String.from_u64(fields.len() as U64) + "]:"
  var i = 0usize
  while i < fields.len() {
    if i > 0usize { code = code + "," }
    code = code + fields[i]
    i += 1usize
  }
  code = code + "\\"\\n  }\\n}\\n"
  code
}

@deriver(gen_summary)
trait Summary {
  fn summarize(ref self) -> String
}

@derive(Summary)
struct Order {
  id: Int
  qty: Int
  sku: String
}

comptime fn gen_schema(type_name: String, fields: List[String], types: List[String]) -> String {
  var code = "impl " + type_name + " {\\n  pub fn schema_sig() -> String {\\n    \\"" + type_name + "("
  var i = 0usize
  while i < fields.len() {
    if i > 0usize { code = code + "," }
    code = code + fields[i] + ":" + types[i]
    i += 1usize
  }
  code = code + ")\\"\\n  }\\n}\\n"
  code
}

@deriver(gen_schema)
struct Record {
  k: Int
  v: String
}

fn main() io {
  // 1. @derive(SoA) concrete + generic
  var soa = ParticleSoA.with_capacity(4usize)
  soa.push(Particle(x: 1.0, y: 2.0, tag: "p1"))
  soa.push(Particle(x: 3.0, y: 4.0, tag: "p2"))
  let got = soa.get(1usize)
  var psoa = PairSoA.[Int].new()
  psoa.push(Pair(a: 10, b: 20))
  println("SOA:{soa.len()}:{soa.x[0usize]}:{got.tag}:{psoa.get(0usize).b}")

  // 2. @derive(Cli)
  var argv: List[String] = List.empty()
  argv.push("--app-name")
  argv.push("demo")
  argv.push("--port=9090")
  argv.push("--verbose")
  argv.push("--workers")
  argv.push("8")
  argv.push("--ratio=1.25")
  argv.push("--scale=2.5")
  argv.push("--bias=-42")
  argv.push("--u8v=255")
  argv.push("--u16v=65535")
  argv.push("--i16v=-32768")
  argv.push("--i32v=2147483647")
  argv.push("--label")
  argv.push("prod")
  let cli_ok = match ServerCli.parse_args(argv) {
    .ok(c) { "{c.host}:{c.port}:{c.verbose}:{c.workers}:{c.bias}:{c.u8v}:{c.u16v}:{c.i16v}:{c.i32v}:{c.app_name}:{c.label.is_some()}" }
    .err(e) { "ERR:" + e }
  }
  var bad_argv: List[String] = List.empty()
  bad_argv.push("--port")
  bad_argv.push("1234")
  let missing_ok = match ServerCli.parse_args(bad_argv) {
    .ok(_) { false }
    .err(e) { e.starts_with("missing required option: --app-name") }
  }
  var ov_u8: List[String] = List.empty(); ov_u8.push("--app-name"); ov_u8.push("x"); ov_u8.push("--u8v"); ov_u8.push("300")
  let u8_err = match ServerCli.parse_args(ov_u8) { .ok(_) { false } .err(e) { e.contains("U8 range") } }
  var ov_u16: List[String] = List.empty(); ov_u16.push("--app-name"); ov_u16.push("x"); ov_u16.push("--u16v"); ov_u16.push("70000")
  let u16_err = match ServerCli.parse_args(ov_u16) { .ok(_) { false } .err(e) { e.contains("U16 range") } }
  var ov_u32: List[String] = List.empty(); ov_u32.push("--app-name"); ov_u32.push("x"); ov_u32.push("--workers"); ov_u32.push("5000000000")
  let u32_err = match ServerCli.parse_args(ov_u32) { .ok(_) { false } .err(e) { e.contains("U32 range") } }
  var ov_i16: List[String] = List.empty(); ov_i16.push("--app-name"); ov_i16.push("x"); ov_i16.push("--i16v"); ov_i16.push("40000")
  let i16_err = match ServerCli.parse_args(ov_i16) { .ok(_) { false } .err(e) { e.contains("I16 range") } }
  var ov_i32: List[String] = List.empty(); ov_i32.push("--app-name"); ov_i32.push("x"); ov_i32.push("--i32v"); ov_i32.push("3000000000")
  let i32_err = match ServerCli.parse_args(ov_i32) { .ok(_) { false } .err(e) { e.contains("I32 range") } }
  var ov_i8: List[String] = List.empty(); ov_i8.push("--app-name"); ov_i8.push("x"); ov_i8.push("--bias"); ov_i8.push("200")
  let i8_err = match ServerCli.parse_args(ov_i8) { .ok(_) { false } .err(e) { e.contains("I8 range") } }
  let help_ok = ServerCli.help_text().starts_with("Usage: ServerCli")
  println("CLI:{cli_ok}:{missing_ok}:{help_ok}:{u8_err}:{u16_err}:{u32_err}:{i16_err}:{i32_err}:{i8_err}")

  // 3. @derive(Abi)
  println("C_BEGIN")
  println(Vertex.c_header())
  println("C_END")
  println("WGSL_BEGIN")
  println(Vertex.wgsl_struct())
  println(GpuVertex.wgsl_struct())
  println(MixedAbi.wgsl_struct())
  println("WGSL_END")

  // 4. Pure-Sweat @deriver(comptime_fn) (trait-attached & direct 3-arg)
  let ord = Order(id: 1, qty: 5, sku: "X")
  println("DERIVER:{ord.summarize()}|{Record.schema_sig()}")
}
"""
    good, out, _ = build_and_run(td, "derive_and_deriver_e2e", src, check_leaks=True)
    check(good, "derive(SoA/Cli/Abi) + pure-Sweat @deriver build & run (0 leaks)", out)
    if good:
        check("SOA:2:1:p2:20" in out or "SOA:2:1.0:p2:20" in out or "SOA:2:1.000000:p2:20" in out, "@derive(SoA) concrete & generic output", out)
        check("CLI:127.0.0.1:9090:true:8:-42:255:65535:-32768:2147483647:demo:true:true:true:true:true:true:true:true:true" in out, "@derive(Cli) parse_args/I8/F32/strict narrow range checks/help_text", out)
        check("DERIVER:Order[3]:id,qty,sku|Record(k:Int,v:String)" in out, "pure-Sweat @deriver trait & direct 3-arg hooks", out)

        # Extract generated C header and verify with real gcc -std=c11!
        c_part = out.split("C_BEGIN\n", 1)[1].split("\nC_END", 1)[0]
        wgsl_part = out.split("WGSL_BEGIN\n", 1)[1].split("\nWGSL_END", 1)[0]
        check("sizeof(Vertex) == 32" in c_part and "offsetof(Vertex, flags) == 28" in c_part, "@derive(Abi) c_header static reflection layout", c_part)
        check(
            "pos: vec3<f32>, // offset=0" in wgsl_part
            and "color: array<f32, 4>, // offset=12 (unaligned for vec4<f32>)" in wgsl_part
            and "flags: u32, // offset=28" in wgsl_part
            and "color: vec4<f32>, // offset=16" in wgsl_part
            and "flags: vec4<u32>, // offset=32" in wgsl_part
            and "unsupported WGSL field small: U8" in wgsl_part
            and "wide: array<u32, 2>, // U64" in wgsl_part,
            "@derive(Abi) layout-accurate wgsl_struct output (aligned vecN vs unaligned array + 64-bit/sub-32-bit)",
            wgsl_part,
        )
        if GCC:
            c_file = Path(td) / "vertex_abi.c"
            c_file.write_text("#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\n" + c_part + "\n")
            gr = run_cmd([GCC, "-std=c11", "-fsyntax-only", c_file])
            check(gr.returncode == 0, "@derive(Abi) c_header passes real gcc -std=c11 _Static_asserts", gr.stderr)

    # 7d. `sweat expand` shows expanded @derive(SoA/Cli/Abi) AND @deriver impls!
    fp_exp = Path(td) / "derive_and_deriver_e2e.swt"
    er = run_cmd([SWEAT, "expand", fp_exp])
    eout = er.stdout + er.stderr
    check(
        er.returncode == 0
        and "<derive:SoA>" in eout
        and "struct ParticleSoA" in eout
        and "<derive:Abi>" in eout
        and "<deriver:Order:Summary>" in eout
        and "impl Summary for Order" in eout,
        "sweat expand dumps built-in @derive(SoA/Abi) and pure-Sweat @deriver",
        eout[:600],
    )

    # 7e. `sweat fmt --check` passes on canonical source containing ALL new syntax!
    fmt_src = """module fmt_all_new_syntax

use std.safe (SafeHtml)

@derive(SoA, Cli, Abi)
pub struct Item {
  pub count: U32
  pub name: String
}

pub type Percent = U64 where self <= 100

pub shareable effect Audit {
  fn record(code: Int) -> Unit
}

enum MyErr {
  bad
  msg(text: String)
}

@overflow(wrap)
fn wrap_sum(a: U8, b: U8) -> U8 {
  var out = a + b
  out -= 1u8
  out
}

fn try_fail(k: Int) fails MyErr -> Int {
  errdefer {
    let _ = k
  }
  if k == 0 {
    fail .bad
  }
  if k < 0 {
    fail .msg(text: "neg")
  }
  k
}

fn make_html(title: String) -> SafeHtml {
  html"<h1>$title</h1>"
}

fn with_audit(x: Int) -> Int {
  provide {
    with Audit {
      record(code, resume) {
        let _ = code
        resume(())
      }
    },
  } {
    perform Audit.record(x)
    x
  }
}

fn main() {
  let _ = wrap_sum(255u8, 2u8)
  let _ = make_html("hi")
  let _ = with_audit(1)
  let _ = try_fail(1)
}
"""
    fp_fmt = Path(td) / "fmt_all_new.swt"
    fp_fmt.write_text(fmt_src)
    fr = run_cmd([SWEAT, "fmt", fp_fmt, "--check"])
    if fr.returncode != 0:
        # Show formatted diff for diagnostics
        fr2 = run_cmd([SWEAT, "fmt", fp_fmt, "--stdout"])
        fail("sweat fmt --check on all new syntax", f"stderr={fr.stderr}\nformatted:\n{fr2.stdout}")
    else:
        ok("sweat fmt --check on all new syntax")
    cr = run_cmd([SWEAT, "check", fp_fmt, "--no-cache", "--human"])
    check(cr.returncode == 0, "sweat check on formatted new-syntax showcase", cr.stdout + cr.stderr)


# =========================================================================
# 8. Zero Hot .text Pollution (`cold_tail == 0`)
# =========================================================================
def test_cold_tail_isolation():
    print("=== 8. Zero Hot .text Pollution (cold_tail == 0) ===")
    nm_bin = shutil.which("nm")
    if not nm_bin:
        ok("nm not available; skipped cold_tail symbol check")
        return
    nm = run_cmd([nm_bin, "-n", "-S", SWEAT])
    if nm.returncode != 0 or not nm.stdout.strip():
        ok("compiler binary stripped; skipped cold_tail symbol check")
        return
    syms = {}
    for line in nm.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[2] in ("t", "T"):
            syms[parts[3]] = int(parts[0], 16)
    hot_needles = [
        "12run_compiler_",
        "13lex_file_impl_",
        "18parse_module_batch_",
        "13std_slice_one_",
        "16elf_write_pie_ex_",
        "9sl_sym_ok_",
    ]
    hot_addrs = [a for n, a in syms.items() if any(h in n for h in hot_needles)]
    check(len(hot_addrs) >= 5, f"located {len(hot_addrs)} hot compiler anchors", str(hot_addrs))
    hot_end = max(hot_addrs)
    cold_needles = [
        "check_fmt_expr_typed_cold",
        "tmpl_check_callee_effs_cold",
        "p_provide_cold",
        "p_item_refinement_cold",
        "p_atom_tagged_template_cold",
        "p_atom_shorthand_enum_cold",
        "p_synth_soa_derive_cold",
        "p_synth_cli_derive_cold",
        "p_synth_sqlrow_derive_cold",
        "p_synth_abi_derive_cold",
        "parse_deriver_items_cold",
        "check_shorthand_enum_field_cold",
        "check_shorthand_enum_call_cold",
        "resolve_fail_errset_hint_cold",
        "check_tagged_template_cold",
        "lower_overflow_wrap_bin_cold",
        "lower_overflow_wrap_neg_cold",
        "sema_expand_custom_derivers_cold",
        "sema_eff_is_shareable_cold",
    ]
    polluted = []
    found = 0
    for nd in cold_needles:
        ms = [(n, a) for n, a in syms.items() if nd in n]
        if ms:
            found += 1
            min_a = min(a for _, a in ms)
            if min_a <= hot_end:
                polluted.append((nd, hex(min_a), hex(hot_end)))
    check(
        found == len(cold_needles) and len(polluted) == 0,
        f"cold_tail == 0: all {found}/{len(cold_needles)} Wave-8B @cold helpers sit strictly > hot_end ({hex(hot_end)})",
        f"found={found} polluted={polluted}",
    )


def main():
    with tempfile.TemporaryDirectory(prefix="sw_lang_ergo_") as td:
        test_linear_fixes(td)
        test_errdefer_and_fail_shorthand(td)
        test_refinement_types(td)
        test_provide_and_shareable_effect(td)
        test_tagged_templates(td)
        test_overflow_wrap(td)
        test_derives_and_deriver(td)
    test_cold_tail_isolation()
    print(f"\nLANG_ERGO_BLOOD SUMMARY: {PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
