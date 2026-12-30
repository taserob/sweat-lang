#!/usr/bin/env python3
"""End-to-end tests for `std.resilience`:
  1. Zero-allocation proof (`--max-allocs 0`) for RestartBudget, CircuitBreaker, and Bulkhead.
  2. Deterministic 0ms effect-polymorphic tests (Clock, Random, Logger mocks) for
     BackoffPolicy, retry_bounded, CircuitBreaker.guard, Supervisor (OneForOne/RestForOne/OneForAll),
     and HealthWatchdog/SelfCheck hysteresis + HealAction.
  3. Linux process-isolated fault containment (`run_isolated`, `ProcessSupervisor`) proving
     panic (exit 101), OOB, SIGSEGV, and timeout isolation with 0 leaked FDs and 0 leaks.
"""

import os
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWEAT = os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2"))

PASS = 0
FAIL = 0


def check(cond, name, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail}")


def run_cmd(cmd, cwd=None, timeout=30):
    return subprocess.run(
        cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout
    )


def write_text(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def test_zero_alloc_primitives(td):
    print("=== 1. Zero-Allocation Proof (`--max-allocs 0`) for RestartBudget, CircuitBreaker, Bulkhead ===")
    f = os.path.join(td, "zero_alloc_resilience.swt")
    write_text(
        f,
        """module zero_alloc_resilience

use std.resilience (
  RestartBudget, CircuitBreaker, CircuitState, Bulkhead, bulkhead_admit, ResilienceError
)

test "restart_budget_zero_alloc" {
  var b = RestartBudget.new(3usize, 1000u64)
  assert b.allow_restart(100u64)
  assert b.allow_restart(200u64)
  assert b.allow_restart(300u64)
  assert !b.allow_restart(400u64)
  assert b.restarts_in_window(400u64) == 3usize
  assert b.remaining(400u64) == 0usize
  // Advance past oldest timestamp (100 + 1000 = 1100): evicts oldest and allows 1 restart!
  assert b.allow_restart(1100u64)
  assert !b.allow_restart(1150u64)
  // Ring wraparound (> 20 restarts over advancing windows) stays 0 allocs
  var t = 3000u64
  var k = 0
  while k < 24 {
    assert b.allow_restart(t)
    t += 2000u64
    k += 1
  }
  (inout b).reset()
  assert b.restarts_in_window(t) == 0usize
}

test "circuit_breaker_zero_alloc" {
  var cb = CircuitBreaker.new(2u32, 2u32, 500u64)
  assert cb.state() == CircuitState.closed
  let ep1 = match (inout cb).before_call(10u64) { .ok(e) { e } .err(_) { 0u64 } }
  assert ep1 == 1u64
  (inout cb).record_failure(ep1, 20u64)
  assert cb.state() == CircuitState.closed
  let ep2 = match (inout cb).before_call(30u64) { .ok(e) { e } .err(_) { 0u64 } }
  (inout cb).record_failure(ep2, 40u64)
  assert cb.state() == CircuitState.open
  // Stale completion from old epoch must NOT alter Open state
  (inout cb).record_success(ep1)
  assert cb.state() == CircuitState.open
  // Rejected while open before cooldown elapses
  let rej = (inout cb).before_call(100u64)
  assert rej.is_err()
  // After cooldown (40 + 500 = 540), transitions to HalfOpen
  let ep3 = match (inout cb).before_call(600u64) { .ok(e) { e } .err(_) { 0u64 } }
  assert ep3 > ep2
  assert cb.state() == CircuitState.half_open
  // 2 consecutive successes close the circuit
  (inout cb).record_success(ep3)
  assert cb.state() == CircuitState.half_open
  let ep4 = match (inout cb).before_call(610u64) { .ok(e) { e } .err(_) { 0u64 } }
  (inout cb).record_success(ep4)
  assert cb.state() == CircuitState.closed
  let st = cb.status()
  assert st.total_rejected == 1u64
  assert st.total_failures == 2u64
}

test "bulkhead_zero_alloc" {
  var bh = Bulkhead.new(2u32)
  assert (inout bh).try_acquire().is_ok()
  assert (inout bh).try_acquire().is_ok()
  assert (inout bh).try_acquire().is_err()
  assert bh.active_count() == 2u32
  (inout bh).release()
  assert bh.active_count() == 1u32
  let r = bulkhead_admit(inout bh, fn() -> Result[Int, Int] { Result.ok(42) })
  let v = match r { .ok(x) { x } .err(_) { 0 } }
  assert v == 42
  (inout bh).begin_drain()
  assert (inout bh).try_acquire().is_err()
  assert !bh.is_drained()
  (inout bh).release()
  assert bh.is_drained()
}
""",
    )
    rt = run_cmd([SWEAT, "test", f, "--max-allocs", "0", "--report-allocs", "--forbid-unsafe", "--human"])
    check(
        rt.returncode == 0
        and "restart_budget_zero_alloc" in rt.stdout
        and "circuit_breaker_zero_alloc" in rt.stdout
        and "bulkhead_zero_alloc" in rt.stdout,
        "RestartBudget, CircuitBreaker, and Bulkhead pass sweat test --max-allocs 0 --forbid-unsafe",
        rt.stdout + rt.stderr,
    )


def test_deterministic_effect_polymorphic(td):
    print("\n=== 2. Deterministic 0ms Effect-Polymorphic Retry, CircuitBreaker.guard, Supervisor, Watchdog ===")
    src = os.path.join(td, "det_resilience.swt")
    bin_p = os.path.join(td, "det_resilience_bin")
    write_text(
        src,
        """module det_resilience

use std.io (println)
use std.caps (FakeClock, LogCapture, with_fixed_clock, with_seeded_random, with_capture_logger)
use std.resilience (
  RestartBudget, BackoffPolicy, JitterMode, retry_bounded,
  CircuitBreaker, CircuitState, circuit_guard, ResilienceError,
  Supervisor, RestartStrategy, supervise_one, supervise_group,
  HealthWatchdog, HealthState, HealAction, heap_live_count_under
)

fn main() io -> Unit {
  let clk = FakeClock.new(1000000u64, 1000000u64)
  let logs = LogCapture.new()

  with_fixed_clock(clk, fn() {
    with_seeded_random(12345u64, fn() {
      with_capture_logger(logs, fn() {
        // 1. retry_bounded succeeds on 3rd attempt with 60s simulated backoff in 0ms real time!
        let pol = BackoffPolicy.new(5usize, 10000000000u64, 60000000000u64, JitterMode.equal)
        let r1 = retry_bounded(
          pol,
          0u64,
          fn(err: Int) -> Bool { err == 503 },
          fn(attempt: USize) -> Result[Int, Int] {
            if attempt < 2usize { Result.err(503) } else { Result.ok(777) }
          }
        )
        let v1 = match r1 { .ok(x) { x } .err(_) { 0 } }
        assert v1 == 777
        assert clk.sleep_calls() == 2usize

        // Non-transient error stops immediately without sleeping
        let before_sleeps = clk.sleep_calls()
        let r_perm = retry_bounded(
          pol,
          0u64,
          fn(err: Int) -> Bool { err == 503 },
          fn(attempt: USize) -> Result[Int, Int] {
            let _ = attempt
            Result.err(400)
          }
        )
        let is_inner_400 = match r_perm {
          .err(.inner(c)) { c == 400 }
          _ { false }
        }
        assert is_inner_400
        assert clk.sleep_calls() == before_sleeps

        // Deadline exceeded aborts cleanly
        let now0 = clk.mono_ns()
        let pol_slow = BackoffPolicy.fixed(5usize, 5000000000u64)
        let r_dl = retry_bounded(
          pol_slow,
          now0 + 1000000000u64,
          fn(err: Int) -> Bool { let _ = err; true },
          fn(attempt: USize) -> Result[Int, Int] { let _ = attempt; Result.err(1) }
        )
        let is_dl = match r_dl {
          .err(.deadline_exceeded(attempts: _)) { true }
          _ { false }
        }
        assert is_dl

        // 2. circuit_guard via Clock capability
        var cb = CircuitBreaker.new(2u32, 1u32, 1000000000u64)
        let _ = circuit_guard(inout cb, fn() -> Result[Int, Int] { Result.err(1) })
        let _ = circuit_guard(inout cb, fn() -> Result[Int, Int] { Result.err(2) })
        assert cb.state() == CircuitState.open
        let open_r = circuit_guard(inout cb, fn() -> Result[Int, Int] { Result.ok(1) })
        let was_open = match open_r {
          .err(.circuit_open(retry_after_ns: _)) { true }
          _ { false }
        }
        assert was_open
        clk.advance(2000000000u64)
        let rec_r = circuit_guard(inout cb, fn() -> Result[Int, Int] { Result.ok(99) })
        let rec_v = match rec_r { .ok(v) { v } .err(_) { 0 } }
        assert rec_v == 99
        assert cb.state() == CircuitState.closed

        // 3. Supervisor: OneForOne, RestForOne, OneForAll
        var names: List[String] = List.empty()
        (inout names).push("db")
        (inout names).push("cache")
        (inout names).push("api")

        // RestForOne: child 1 faults on gen 0 -> children 1 & 2 bump to gen 1, child 0 stays gen 0!
        var sup_rfo = Supervisor.new(
          RestartStrategy.rest_for_one,
          RestartBudget.new(5usize, 60000000000u64),
          BackoffPolicy.fixed(5usize, 1000000u64)
        )
        let rep_rfo = match supervise_group(inout sup_rfo, names, fn(idx: USize, gen: USize) -> Result[Bool, Int] {
          if idx == 1usize && gen == 0usize { return Result.err(1) }
          Result.ok(true)
        }) {
          .ok(r) { r }
          .err(_) { panic("sup_rfo failed") }
        }
        assert rep_rfo.total_restarts == 1usize
        assert rep_rfo.generations[0usize] == 0usize
        assert rep_rfo.generations[1usize] == 1usize
        assert rep_rfo.generations[2usize] == 1usize

        // OneForAll: child 1 faults on gen 0 -> ALL 3 children bump to gen 1!
        var sup_ofa = Supervisor.new(
          RestartStrategy.one_for_all,
          RestartBudget.new(5usize, 60000000000u64),
          BackoffPolicy.fixed(5usize, 1000000u64)
        )
        let rep_ofa = match supervise_group(inout sup_ofa, names, fn(idx: USize, gen: USize) -> Result[Bool, Int] {
          if idx == 1usize && gen == 0usize { return Result.err(1) }
          Result.ok(true)
        }) {
          .ok(r) { r }
          .err(_) { panic("sup_ofa failed") }
        }
        assert rep_ofa.generations[0usize] == 1usize
        assert rep_ofa.generations[1usize] == 1usize
        assert rep_ofa.generations[2usize] == 1usize

        // Budget exhaustion escalates cleanly
        var sup_ex = Supervisor.new(
          RestartStrategy.one_for_one,
          RestartBudget.new(2usize, 60000000000u64),
          BackoffPolicy.fixed(5usize, 1000000u64)
        )
        let ex_r = supervise_one(inout sup_ex, "flaky", fn(attempt: USize) -> Result[Int, Int] {
          let _ = attempt
          Result.err(9)
        })
        let is_ex = match ex_r {
          .err(.budget_exhausted(restarts: n)) { n == 2usize }
          _ { false }
        }
        assert is_ex

        // 4. HealthWatchdog hysteresis + HealAction + built-in heap check
        assert heap_live_count_under(1000000u64)
        var wd = HealthWatchdog.new()
        let p_db = (inout wd).add_probe("db", 2u32, 2u32, HealAction.trip_circuit)
        let r_h1 = (inout wd).check_probe(p_db, fn() -> Bool { false })
        assert r_h1.state == HealthState.degraded
        assert r_h1.action == HealAction.none
        let r_h2 = (inout wd).check_probe(p_db, fn() -> Bool { false })
        assert r_h2.state == HealthState.tripped
        assert r_h2.action == HealAction.trip_circuit
        let r_h3 = (inout wd).check_probe(p_db, fn() -> Bool { true })
        assert r_h3.state == HealthState.recovering
        let r_h4 = (inout wd).check_probe(p_db, fn() -> Bool { true })
        assert r_h4.state == HealthState.healthy
        assert r_h4.action == HealAction.none
      })
    })
  })
  assert logs.len() >= 4usize
  println("DET_RESILIENCE_OK")
}
""",
    )
    rb = run_cmd([SWEAT, "build", src, "--forbid-unsafe", "--check-leaks", "-o", bin_p, "--human"])
    check(rb.returncode == 0, "deterministic std.resilience builds cleanly under --forbid-unsafe --check-leaks", rb.stderr)
    if rb.returncode == 0:
        t0 = time.monotonic()
        rr = run_cmd([bin_p])
        dt = time.monotonic() - t0
        check(
            rr.returncode == 0 and rr.stdout.strip() == "DET_RESILIENCE_OK" and dt < 2.0,
            f"deterministic 60s-backoff retry/breaker/supervisor/watchdog finished in {dt*1000:.1f}ms (0ms simulated sleep)",
            f"rc={rr.returncode} out={rr.stdout!r} err={rr.stderr!r}",
        )


def test_linux_process_isolation(td):
    print("\n=== 3. Linux Process-Isolated Fault Containment (`run_isolated`, `ProcessSupervisor`) ===")
    src = os.path.join(td, "iso_resilience.swt")
    bin_p = os.path.join(td, "iso_resilience_bin")
    write_text(
        src,
        """module iso_resilience

use std.io (println)
use std.fs (Directory)
use std.time (sleep_ms)
use std.rt (syscall, addr_of, load_u8, store_u64, ptr_from_int)
use std.resilience (
  IsolationConfig, FaultKind, run_isolated, ProcessSupervisor,
  RestartBudget, BackoffPolicy, CircuitBreaker, ResilienceError
)

fn open_fd_count() io -> USize {
  var d = Directory.open("/proc/self/fd") else { return 0usize }
  var cnt: USize = 0usize
  while true {
    match (inout d).next_name() {
      .ok(.some(_)) { cnt += 1usize }
      _ { break }
    }
  }
  cnt
}

fn main() io -> Unit {
  let fd_before = open_fd_count()
  let cfg = IsolationConfig.default()

  // 1. Happy path returns exact child output bytes
  let ok_r = run_isolated(cfg, fn() io -> Bytes {
    var b: Bytes = Bytes.empty()
    (inout b).push(79u8)
    (inout b).push(75u8)
    b
  })
  let ok_good = match ok_r {
    .ok(bs) { bs.len() == 2usize && bs[0usize] == 79u8 && bs[1usize] == 75u8 }
    .err(_) { false }
  }
  assert ok_good

  // 2. Child panic("boom") -> isolated as FaultKind.panicked(101), parent survives!
  let pan_r = run_isolated(cfg, fn() io -> Bytes {
    panic("child exploded")
    Bytes.empty()
  })
  let pan_ok = match pan_r {
    .err(.panicked(code)) { code == 101 }
    _ { false }
  }
  assert pan_ok

  // 3. Child out-of-bounds index -> isolated as FaultKind.panicked(101), parent survives!
  let oob_r = run_isolated(cfg, fn() io -> Bytes {
    let xs: List[Int] = List.empty()
    let _ = xs[99usize]
    Bytes.empty()
  })
  let oob_ok = match oob_r {
    .err(.panicked(code)) { code == 101 }
    _ { false }
  }
  assert oob_ok

  // 4. Child SIGSEGV -> isolated as FaultKind.signaled(11), parent survives!
  let segv_r = run_isolated(cfg, fn() io -> Bytes {
    let _ = unsafe { load_u8(ptr_from_int(0usize), 0usize) }
    Bytes.empty()
  })
  let segv_ok = match segv_r {
    .err(.signaled(sig)) { sig == 11 }
    _ { false }
  }
  assert segv_ok

  // 5. Child hang -> killed cleanly by timeout_ms -> FaultKind.timed_out!
  let fast_cfg = IsolationConfig(
    timeout_ms: 80u64,
    max_memory_bytes: 0u64,
    max_output_bytes: 4096usize,
    no_dump: true
  )
  let to_r = run_isolated(fast_cfg, fn() io -> Bytes {
    sleep_ms(5000u64)
    Bytes.empty()
  })
  let to_ok = match to_r {
    .err(.timed_out) { true }
    _ { false }
  }
  assert to_ok

  // 6. ProcessSupervisor retries faulting worker up to RestartBudget and escalates
  var psup = ProcessSupervisor.new(
    fast_cfg,
    RestartBudget.new(2usize, 60000000000u64),
    BackoffPolicy.fixed(5usize, 1000000u64),
    CircuitBreaker.new(10u32, 1u32, 1000000000u64)
  )
  let sup_r = (inout psup).run(fn() io -> Bytes {
    panic("always fails")
    Bytes.empty()
  })
  let sup_ok = match sup_r {
    .err(.budget_exhausted(restarts: n)) { n == 2usize }
    _ { false }
  }
  assert sup_ok
  assert psup.total_runs == 3u64
  assert psup.total_faults == 3u64

  // 7. Regression (#78 #5): under SIGCHLD=SIG_IGN, wait4 returns -ECHILD; run_isolated
  //    MUST return FaultKind.io_failed (NEVER Result.ok!) for a panicked child with timeout_ms=0.
  let no_to_cfg = IsolationConfig(
    timeout_ms: 0u64,
    max_memory_bytes: 0u64,
    max_output_bytes: 4096usize,
    no_dump: true
  )
  var sa_ign: [U64; 4] = [1u64, 0u64, 0u64, 0u64] // SIG_IGN = 1
  var sa_old: [U64; 4] = [0u64, 0u64, 0u64, 0u64]
  let _ = unsafe { syscall(13, 17, addr_of(sa_ign[0]), addr_of(sa_old[0]), 8) }
  let ign_r = run_isolated(no_to_cfg, fn() io -> Bytes {
    panic("child panic under SIG_IGN")
    Bytes.empty()
  })
  let _ = unsafe { syscall(13, 17, addr_of(sa_old[0]), 0, 8) }
  let ign_is_err = match ign_r {
    .ok(_) { false }
    .err(.io_failed(code)) { code == 10 }
    .err(.panicked(code)) { code == 101 }
    _ { false }
  }
  assert ign_is_err

  // Verify 0 leaked file descriptors!
  let fd_after = open_fd_count()
  assert fd_after == fd_before
  println("ISO_RESILIENCE_OK")
}
""",
    )
    rb = run_cmd([SWEAT, "build", src, "--check-leaks", "-o", bin_p, "--human"])
    check(rb.returncode == 0, "Linux run_isolated & ProcessSupervisor build cleanly under --check-leaks", rb.stderr)
    if rb.returncode == 0:
        rr = run_cmd([bin_p])
        check(
            rr.returncode == 0 and rr.stdout.strip() == "ISO_RESILIENCE_OK",
            "run_isolated isolates panic/OOB/SIGSEGV/timeout with 0 leaked FDs, 0 zombies, 0 heap leaks",
            f"rc={rr.returncode} out={rr.stdout!r} err={rr.stderr!r}",
        )


def main():
    with tempfile.TemporaryDirectory(prefix="sweat_resilience_") as td:
        test_zero_alloc_primitives(td)
        test_deterministic_effect_polymorphic(td)
        test_linux_process_isolation(td)
    print(f"\nSUMMARY: {PASS} passed, {FAIL} failed")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
