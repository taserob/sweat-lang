#!/usr/bin/env python3
"""Tests for Blood-inspired Algebraic Effects (direct tail-resumptive, return(x),
shallow, @realtime) + True Linear Types (E1051/E1052) + Transactional errdefer."""

import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWEAT = os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2"))

passed = 0
failed = 0


def run_cmd(args, cwd=None, timeout=60):
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def build_and_run(name, src, expect_out=None, extra_flags=None, check_zero_mmap=False):
    global passed, failed
    with tempfile.TemporaryDirectory() as td:
        fp = os.path.join(td, "main.swt")
        bp = os.path.join(td, "app")
        with open(fp, "w") as f:
            f.write(src)
        cmd = [SWEAT, "build", fp, "-o", bp, "--check-leaks"]
        if extra_flags:
            cmd.extend(extra_flags)
        r = run_cmd(cmd, cwd=ROOT)
        if r.returncode != 0:
            print(f"  [FAIL] {name}: build failed (rc={r.returncode})\n{r.stdout}\n{r.stderr}")
            failed += 1
            return
        if check_zero_mmap and shutil.which("strace"):
            sr = run_cmd(["strace", "-e", "trace=mmap,mprotect,munmap", bp], cwd=td)
            if sr.returncode != 0:
                print(f"  [FAIL] {name}: strace run failed (rc={sr.returncode})\n{sr.stdout}\n{sr.stderr}")
                failed += 1
                return
            out = sr.stdout
            syscalls = [ln for ln in sr.stderr.splitlines() if ln.startswith(("mmap(", "mprotect(", "munmap("))]
            fiber_mmaps = [ln for ln in syscalls if "266240" in ln]
            if fiber_mmaps:
                print(f"  [FAIL] {name}: expected 0 fiber mmaps, got {fiber_mmaps}")
                failed += 1
                return
        else:
            rr = run_cmd([bp], cwd=td)
            if rr.returncode != 0:
                print(f"  [FAIL] {name}: runtime failed (rc={rr.returncode})\n{rr.stdout}\n{rr.stderr}")
                failed += 1
                return
            out = rr.stdout
        if expect_out is not None and out.strip() != expect_out.strip():
            print(f"  [FAIL] {name}: output mismatch\n  expected: {expect_out!r}\n  got:      {out!r}")
            failed += 1
            return
        print(f"  [PASS] {name}")
        passed += 1


def check_diag(name, src, code):
    global passed, failed
    with tempfile.TemporaryDirectory() as td:
        fp = os.path.join(td, "main.swt")
        with open(fp, "w") as f:
            f.write(src)
        r = run_cmd([SWEAT, "check", fp, "--human"], cwd=ROOT)
        combined = r.stdout + "\n" + r.stderr
        if r.returncode == 0 or code not in combined:
            print(f"  [FAIL] diag {name}: expected {code}, rc={r.returncode}\n{combined}")
            failed += 1
            return
        print(f"  [PASS] diag {name} -> {code}")
        passed += 1


def main():
    global passed, failed
    print("=== 1. Zero-Stack Direct-Call Tail-Resumptive Effect Handlers ===")

    build_and_run(
        "tail_resumptive_direct_zero_mmap_50k",
        """module m
use std.io (println)
effect Counter {
  fn next(step: Int) -> Int
}
fn work(n: Int) Counter -> Int {
  var acc = 0
  var i = 0
  while i < n {
    acc += perform Counter.next(1)
    i += 1
  }
  acc
}
fn main() io -> Unit {
  var cur = 0
  let total = handle {
    work(50000)
  } with Counter {
    next(step, resume) {
      cur += step
      resume(cur)
    }
  }
  println(String.from_int(total))
}
""",
        expect_out="1250025000",
        check_zero_mmap=True,
    )

    build_and_run(
        "tail_resumptive_if_match_and_early_return_resume",
        """module m
use std.io (println)
effect Choose {
  fn pick(x: Int) -> Int
}
enum Mode {
  double
  neg
  keep
}
fn run_choice(m: Mode) -> Int {
  handle {
    let a = perform Choose.pick(5)
    let b = perform Choose.pick(-3)
    a + b
  } with Choose {
    pick(x, resume) {
      if x < 0 {
        return resume(0 - x)
      }
      match m {
        .double { resume(x * 2) }
        .neg { resume(0 - x) }
        .keep { resume(x) }
      }
    }
  }
}
fn main() io -> Unit {
  let r1 = run_choice(Mode.double)
  let r2 = run_choice(Mode.keep)
  println(String.from_int(r1) + "," + String.from_int(r2))
}
""",
        expect_out="13,8",
        check_zero_mmap=True,
    )

    build_and_run(
        "tail_resumptive_nested_in_multishot_and_abort",
        """module m
use std.io (println)
use std.rt (to_int)
effect Flip {
  fn coin() -> Bool
}
effect Scale {
  fn mul(x: Int) -> Int
}
effect Abort {
  fn stop(code: Int) -> Int
}
fn main() io -> Unit {
  var sum = 0
  let _ = handle {
    handle {
      let c = perform Flip.coin()
      let a = if c { 10 } else { 1 }
      let b = perform Scale.mul(a)
      sum += b
      b
    } with Scale {
      mul(x, resume) { resume(x * 3) }
    }
  } with multishot Flip {
    coin(resume) {
      let _ = resume(true)
      let _ = resume(false)
      0
    }
  }

  let aborted = handle {
    handle {
      let v = perform Scale.mul(7)
      let s = "heap-" + String.from_int(v)
      let _ = perform Abort.stop(to_int(s.len()))
      999
    } with Scale {
      mul(x, resume) { resume(x + 1) }
    }
  } with Abort {
    stop(code) { code }
  }
  println(String.from_int(sum) + "," + String.from_int(aborted))
}
""",
        expect_out="33,6",
    )

    build_and_run(
        "tail_resume_preserves_defer_and_drop_order",
        """module m
use std.io (println)
use std.rt (to_int)
effect Ask {
  fn get() -> Int
}
effect Pass {
  fn take(g: Guard) -> Int
}
struct Guard {
  log: Box[List[Int]]
  tag: Int
}
impl Drop for Guard {
  fn drop(inout self) -> Unit {
    var xs = self.log.get()
    xs.push(self.tag)
    self.log.set(xs)
  }
}
fn join_list(ref xs: List[Int]) -> String {
  var out = ""
  for i in 0usize..xs.len() {
    if i > 0usize { out = out + "," }
    out = out + String.from_int(xs[i])
  }
  out
}
fn main() io -> Unit {
  // 1. defer inside handler op must run AFTER resumed continuation
  var log1 = List.empty.[Int]()
  let r1 = handle {
    log1.push(1)
    let x = perform Ask.get()
    log1.push(3)
    x + 1
  } with Ask {
    get(resume) {
      defer { log1.push(4) }
      log1.push(2)
      resume(5)
    }
  }

  // 2. local Drop guard inside handler op must drop AFTER resumed continuation
  let log2 = Box.new(List.empty.[Int]())
  let r2 = handle {
    var xs = log2.get()
    xs.push(1)
    log2.set(xs)
    let x = perform Ask.get()
    var xs2 = log2.get()
    xs2.push(3)
    log2.set(xs2)
    x + 1
  } with Ask {
    get(resume) {
      let _g = Guard(log: log2, tag: 4)
      var xs = log2.get()
      xs.push(2)
      log2.set(xs)
      resume(5)
    }
  }

  // 3. droppable op parameter must drop AFTER resumed continuation
  let log3 = Box.new(List.empty.[Int]())
  let r3 = handle {
    var xs = log3.get()
    xs.push(1)
    log3.set(xs)
    let x = perform Pass.take(Guard(log: log3, tag: 4))
    var xs2 = log3.get()
    xs2.push(3)
    log3.set(xs2)
    x + 1
  } with Pass {
    take(g, resume) {
      let _ = g.tag
      var xs = log3.get()
      xs.push(2)
      log3.set(xs)
      resume(5)
    }
  }

  let l2 = log2.get()
  let l3 = log3.get()
  println(String.from_int(r1) + ":" + join_list(log1) + "|" + String.from_int(r2) + ":" + join_list(l2) + "|" + String.from_int(r3) + ":" + join_list(l3))
}
""",
        expect_out="6:1,2,3,4|6:1,2,3,4|6:1,2,3,4",
    )

    print("\n=== 2. Handler `return(x)` Clauses & `shallow` Handlers ===")

    build_and_run(
        "return_clause_tail_only_and_abort",
        """module m
use std.io (println)
effect Ask {
  fn get() -> Int
}
effect Fail {
  fn raise(msg: String) -> Int
}
fn run_fail(do_fail: Bool) -> Option[String] {
  handle {
    let base = perform Ask.get()
    if do_fail {
      let _ = perform Fail.raise("boom")
    }
    "val=" + String.from_int(base)
  } with Fail {
    raise(msg) {
      let _ = msg
      Option.none
    }
    return(v) {
      Option.some(v)
    }
  } with Ask {
    get(resume) { resume(42) }
    return(opt) { opt }
  }
}
fn main() io -> Unit {
  let a = match run_fail(false) {
    .some(s) { s }
    .none { "none" }
  }
  let b = match run_fail(true) {
    .some(s) { s }
    .none { "none" }
  }
  println(a + "|" + b)
}
""",
        expect_out="val=42|none",
    )

    build_and_run(
        "return_clause_multishot",
        """module m
use std.io (println)
effect Amb {
  fn pick() -> Int
}
fn main() io -> Unit {
  let res = handle {
    let x = perform Amb.pick()
    x + 1
  } with multishot Amb {
    pick(resume) {
      let a = resume(10)
      let b = resume(20)
      a + b
    }
    return(v) { v * 2 }
  }
  println(String.from_int(res))
}
""",
        expect_out="64",
    )

    build_and_run(
        "shallow_handler_outer_and_reinstall",
        """module m
use std.io (println)
effect Emit {
  fn next() -> Int
}
fn two_calls() Emit -> Int {
  let a = perform Emit.next()
  let b = perform Emit.next()
  a * 10 + b
}
fn main() io -> Unit {
  let r1 = handle {
    handle {
      two_calls()
    } with shallow Emit {
      next(resume) { resume(1) }
    }
  } with Emit {
    next(resume) { resume(2) }
  }

  let r2 = handle {
    two_calls()
  } with shallow Emit {
    next(resume) {
      handle {
        resume(3)
      } with Emit {
        next(r2_k) { r2_k(4) }
      }
    }
  }

  let r3 = handle {
    5
  } with shallow Emit {
    next(resume) {
      handle { resume(0) } with Emit { next(k) { k(0) } }
    }
    return(x) { x + 100 }
  }
  println(String.from_int(r1) + "," + String.from_int(r2) + "," + String.from_int(r3))
}
""",
        expect_out="12,34,105",
    )

    check_diag(
        "shallow_resume_requires_effect_in_scope",
        """module m
effect Step {
  fn go() -> Int
}
fn bad() -> Int {
  handle {
    perform Step.go() + perform Step.go()
  } with shallow Step {
    go(resume) { resume(1) }
  }
}
""",
        "E0803",
    )

    print("\n=== 3. @realtime Tail-Resumptive Effect Handlers ===")

    build_and_run(
        "realtime_tail_resumptive_di",
        """module m
use std.io (println)
effect Clock {
  fn ticks() -> Int
}
fn sample(bias: Int) Clock -> Int {
  perform Clock.ticks() + bias
}
@realtime
fn audio_cb(bias: Int) -> Int {
  handle {
    sample(bias)
  } with Clock {
    ticks(resume) { resume(100) }
    return(v) { v * 2 }
  }
}
fn main() io -> Unit {
  println(String.from_int(audio_cb(23)))
}
""",
        expect_out="246",
        check_zero_mmap=True,
    )

    check_diag(
        "realtime_rejects_aborting_handler",
        """module m
effect Bail {
  fn fail_now() -> Int
}
@realtime
fn cb() -> Int {
  handle {
    perform Bail.fail_now()
  } with Bail {
    fail_now() { 0 }
  }
}
""",
        "E1901",
    )

    check_diag(
        "realtime_rejects_allocating_tail_op",
        """module m
use std.rt (to_int)
effect Log {
  fn emit(x: Int) -> Int
}
@realtime
fn cb() -> Int {
  handle {
    perform Log.emit(7)
  } with Log {
    emit(x, resume) {
      let s = "x=" + String.from_int(x)
      resume(to_int(s.len()))
    }
  }
}
""",
        "E1901",
    )

    print("\n=== 4. True Linear Types (`linear struct`/`enum`, E1051/E1052) & `errdefer` ===")

    build_and_run(
        "linear_struct_enum_and_errdefer_tx",
        """module m
use std.io (println)
use std.rt (to_int)
error DbErr { code: Int }

linear struct Tx {
  id: Int

  pub fn commit(self) -> Int {
    self.id * 10
  }

  pub fn rollback(self, inout log: List[Int]) -> Unit {
    log.push(0 - self.id)
  }
}

linear enum Conn {
  open(Int)
  closed
}

fn close_conn(c: Conn) -> Int {
  match c {
    .open(fd) { fd }
    .closed { 0 }
  }
}

fn id_lin[T](x: T) -> T { x }

fn maybe_fail(fail_it: Bool) fails DbErr -> Int {
  if fail_it {
    fail DbErr(code: 7)
  }
  1
}

fn run_tx(id: Int, fail_it: Bool, inout log: List[Int]) fails DbErr -> Int {
  let tx = id_lin(Tx(id: id))
  errdefer tx.rollback(inout log)
  errdefer log.push(99)
  defer log.push(100)
  let _ = maybe_fail(fail_it)?
  tx.commit()
}

fn main() io -> Unit {
  var log = List.empty.[Int]()
  let r_ok = match run_tx(3, false, inout log) {
    .ok(v) { v }
    .err(e) { e.code }
  }
  let r_err = match run_tx(5, true, inout log) {
    .ok(v) { v }
    .err(e) { e.code }
  }
  let c = close_conn(Conn.open(42))
  let l0 = log[0]
  let l1 = log[1]
  let l2 = log[2]
  let l3 = log[3]
  println(String.from_int(r_ok) + "," + String.from_int(r_err) + "," + String.from_int(c) + "," + String.from_int(to_int(log.len())) + "," + String.from_int(l0) + "," + String.from_int(l1) + "," + String.from_int(l2) + "," + String.from_int(l3))
}
""",
        expect_out="30,7,42,4,100,100,99,-5",
    )

    check_diag(
        "linear_unconsumed_scope_exit",
        """module m
linear struct Tok {
  x: Int
  pub fn done(self) -> Unit {}
}
fn bad() -> Unit {
  let t = Tok(x: 1)
  let _ = t.x
}
""",
        "E1051",
    )

    check_diag(
        "linear_branch_mismatch",
        """module m
linear struct Tok {
  x: Int
  pub fn done(self) -> Unit {}
}
fn bad(b: Bool) -> Unit {
  let t = Tok(x: 1)
  if b {
    t.done()
  }
}
""",
        "E1051",
    )

    check_diag(
        "linear_discard_wildcard",
        """module m
linear struct Tok {
  x: Int
  pub fn done(self) -> Unit {}
}
fn bad() -> Unit {
  let _ = Tok(x: 1)
}
""",
        "E1051",
    )

    check_diag(
        "linear_discard_stmt",
        """module m
linear struct Tok {
  x: Int
  pub fn done(self) -> Unit {}
}
fn bad() -> Unit {
  Tok(x: 1)
}
""",
        "E1051",
    )

    check_diag(
        "linear_error_exit_without_errdefer",
        """module m
error E {}
linear struct Tx {
  x: Int
  pub fn commit(self) -> Unit {}
}
fn step() fails E -> Unit { fail E() }
fn bad() fails E -> Unit {
  let tx = Tx(x: 1)
  step()?
  tx.commit()
}
""",
        "E1051",
    )

    check_diag(
        "linear_impl_drop_forbidden",
        """module m
linear struct Tok {
  x: Int
}
impl Drop for Tok {
  fn drop(inout self) -> Unit {}
}
""",
        "E1052",
    )

    check_diag(
        "errdefer_use_after_move_before_try",
        """module m
error E {}
linear struct Tx {
  x: Int
  pub fn commit(self) -> Unit {}
  pub fn rollback(self) -> Unit {}
}
fn step() fails E -> Unit { fail E() }
fn bad() fails E -> Unit {
  let tx = Tx(x: 1)
  errdefer tx.rollback()
  tx.commit()
  step()?
}
""",
        "E1044",
    )

    check_diag(
        "errdefer_before_defer_double_consume",
        """module m
error E {}
linear struct Tx {
  x: Int
  pub fn commit(self) -> Unit {}
  pub fn rollback(self) -> Unit {}
}
fn step() fails E -> Unit { fail E() }
fn bad() fails E -> Unit {
  let tx = Tx(x: 1)
  errdefer tx.rollback()
  defer tx.commit()
  step()?
}
""",
        "E1044",
    )

    check_diag(
        "linear_in_box_new_forbidden",
        """module m
linear struct Tok {
  id: Int
  pub fn close(self) -> Unit {}
}
fn bad() -> Unit {
  let b = Box.new(Tok(id: 1))
  let _ = b
}
""",
        "E1051",
    )

    check_diag(
        "linear_in_box_type_forbidden",
        """module m
linear struct Tok {
  id: Int
  pub fn close(self) -> Unit {}
}
fn bad(b: Box[Tok]) -> Unit {
  let _ = b
}
""",
        "E1051",
    )

    check_diag(
        "linear_in_weak_type_forbidden",
        """module m
linear struct Tok {
  id: Int
  pub fn close(self) -> Unit {}
}
fn bad(w: Weak[Tok]) -> Unit {
  let _ = w
}
""",
        "E1051",
    )

    check_diag(
        "linear_in_channel_type_forbidden",
        """module m
linear struct Tok {
  id: Int
  pub fn close(self) -> Unit {}
}
fn bad() -> Unit {
  let c = Channel[Tok](1usize)
  let _ = c
}
""",
        "E1051",
    )

    check_diag(
        "linear_in_mutex_new_forbidden",
        """module m
linear struct Tok {
  id: Int
  pub fn close(self) -> Unit {}
}
fn bad() -> Unit {
  let m = Mutex.new(Tok(id: 1))
  let _ = m
}
""",
        "E1051",
    )

    check_diag(
        "linear_in_sync_mutex_new_forbidden",
        """module m
use std.thread (SyncMutex)
linear struct Tok {
  id: Int
  pub fn close(self) -> Unit {}
}
fn bad() -> Unit {
  let m = SyncMutex.new(Tok(id: 1))
  let _ = m
}
""",
        "E1051",
    )

    check_diag(
        "linear_in_sync_channel_type_forbidden",
        """module m
use std.thread (SyncChannel)
linear struct Tok {
  id: Int
  pub fn close(self) -> Unit {}
}
fn bad() -> Unit {
  let c = SyncChannel[Tok](1usize)
  let _ = c
}
""",
        "E1051",
    )

    check_diag(
        "linear_in_task_spawn_forbidden",
        """module m
linear struct Tok {
  id: Int
  pub fn close(self) -> Unit {}
}
fn make_tok() async -> Tok { Tok(id: 1) }
fn bad() async -> Unit {
  let t = spawn make_tok()
  let _ = t
}
""",
        "E1051",
    )

    check_diag(
        "linear_wrapped_deferred_box_forbidden",
        """module m
struct Holder { b: Box[Wrap] }
struct Wrap { t: Tok }
linear struct Tok {
  id: Int
  pub fn close(self) -> Unit {}
}
fn bad(h: Holder) -> Unit {
  let _ = h
}
""",
        "E1051",
    )

    print("\n=== 5. Cross-Target AArch64 QEMU Tail-Resumptive Control-Flow Parity (if/match/block/return) ===")
    tail_cf_src = """module m
use std.io (println)

effect Pick {
  fn get(x: Int) -> Int
}

fn drive() Pick -> Int {
  let a = perform Pick.get(1)
  let b = perform Pick.get(0)
  let c = perform Pick.get(-5)
  a + b + c
}

fn main() io -> Unit {
  let r_if = handle {
    drive()
  } with Pick {
    get(x, resume) {
      if x > 0 { resume(10) } else { resume(20) }
    }
  }
  let r_match = handle {
    drive()
  } with Pick {
    get(x, resume) {
      match x {
        1 { resume(100) }
        0 { resume(200) }
        _ { resume(300) }
      }
    }
  }
  let r_blk = handle {
    drive()
  } with Pick {
    get(x, resume) {
      let y = x + 1
      if y > 1 { return resume(7) } else { resume(3) }
    }
  }
  println(String.from_int(r_if) + "," + String.from_int(r_match) + "," + String.from_int(r_blk))
}
"""
    build_and_run("tail_resumptive_if_match_block_x64", tail_cf_src, expect_out="50,600,13", extra_flags=["--release"])
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    if qemu:
        for tag, extra in [("debug", []), ("release", ["--release"])]:
            with tempfile.TemporaryDirectory(prefix="sw_a64_eff_") as td:
                src_p = os.path.join(td, "main.swt")
                out_p = os.path.join(td, "bin")
                with open(src_p, "w") as f:
                    f.write(tail_cf_src)
                cr = subprocess.run(
                    [SWEAT, "build", src_p, "--target", "aarch64-linux", "--no-cache", "-o", out_p] + extra,
                    capture_output=True, text=True,
                )
                if cr.returncode != 0:
                    print(f"  [FAIL] aarch64_tail_resumptive_{tag}: build failed: {cr.stderr}")
                    failed += 1
                    continue
                rr = subprocess.run([qemu, out_p], capture_output=True, text=True)
                if rr.returncode != 0 or rr.stdout.strip() != "50,600,13":
                    print(f"  [FAIL] aarch64_tail_resumptive_{tag}: rc={rr.returncode} out={rr.stdout!r} err={rr.stderr!r}")
                    failed += 1
                else:
                    print(f"  [PASS] aarch64_tail_resumptive_{tag}")
                    passed += 1

    print(f"\nTOTAL: {passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
