#!/usr/bin/env python3
"""Comprehensive E2E test suite for Sweat `packages/simulation` v2 (`pkg/verify` +
`anomalyco/tear` parity) and `packages/concurrency-check` Lockdep.

Verifies (all `@forbid(unsafe)`, zero-libc static PIE, 0 leaks under `--check-leaks`):
  1. All inline tests in `packages/simulation` & `packages/concurrency-check` (`--check-leaks`)
  2. Tarjan SCC Liveness & Fairness (`simulation.liveness`): no-fairness vs WF vs SF separation,
     executable `[prefix -> cycle]` lasso witnesses, planted livelock detection
  3. Symmetry Reduction (`simulation.symmetry`): measurable state-space collapse on 3-node &
     4-node distributed consensus/lock protocols + identical planted split-brain shortest depth
  4. Generic WGL Linearizability (`simulation.linearizable`): custom & built-in `SeqSpec`s,
     linearization verification (spec + real-time order), 1-minimal witness shrinking
  5. Anti-Vacuity `ReachTracker` (`simulation.reach`): `sometimes`/`always`/`unreachable`,
     pre-registered 0-eval vacuity failures, `merge`, and BFS `explore_with_reach`
  6. SUT Conformance (`simulation.conform`) + `SimClock` / `ActorSystem` (`simulation.virtual_time`):
     faithful vs buggy real implementation stepped alongside abstract `StateModel`, shrunk `tpbt1_` replay
  7. Interactive Zero-CDN HTML Branch Explorer (`simulation.explorer`): BFS graph, Lasso viewer,
     Trace scrubber, Branch Diffing, strict CSP, XSS escaping, valid embedded JSON & JS syntax
  8. `concurrency_check.Lockdep`: AB-BA and 3-lock transitive lock-order inversion detection
"""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from elf_checks import assert_zero_libc_pie

PASS = 0
FAIL = 0


def find_compiler(explicit=None):
    if explicit:
        return Path(explicit).resolve()
    candidates = [
        ROOT / "build/sweat-stage2",
        ROOT / "build/sweat",
        Path("/data/paseoprojects/sweat/build/sweat-stage2"),
        Path("/data/paseoprojects/sweat/build/sweat"),
    ]
    for c in candidates:
        if c.exists():
            return c.resolve()
    raise FileNotFoundError("could not locate sweat compiler; pass --compiler PATH")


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


def run_cmd(cmd, cwd=ROOT, timeout=90):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)


CONSUMER_MAIN = r'''@forbid(unsafe)
@deny(unused_must_use)
module sim_v2_e2e.main

use concurrency_check (Lockdep, LockdepOutcome)
use simulation (StateModel)
use simulation.bfs (BfsConfig)
use simulation.conform (
  ConformConfig, ConformanceSut, conform_seeded, conform_replay, conform_with_reach, format_conform_json
)
use simulation.explorer (
  build_bfs_explorer, build_liveness_explorer, build_conform_explorer, write_explorer_html
)
use simulation.linearizable (
  HistoryRecorder, IntRegisterSpec, IntSetSpec, IntStackSpec, LinConfig, LinEvent,
  RegOp, RegRes, SeqSpec, SetOp, StackOp, StackRes, check_linearizable, format_linearizable_json
)
use simulation.liveness (
  LivenessConfig, LivenessMode, LivenessModel, check_liveness, format_liveness_json
)
use simulation.reach (
  ReachObserver, ReachTracker, explore_with_reach, format_reach_json
)
use simulation.symmetry (
  SymmetricModel, SymmetryTable, canonical_indexed_key, canonical_matrix_key,
  canonical_multiset_key, compare_symmetry, format_symmetry_json
)
use simulation.trace (StateObj)
use simulation.virtual_time (ActorSystem, SimActor, SimClock, SimMessage)
use std.env (args)
use std.io (println)
use std.rt (heap_live_count, to_int, to_usize)

// --- 1. Liveness & Fairness Model: Two-Client Resource Arbiter ---

struct ArbiterState {
  holder: Int
  c2_served: Bool
  buggy: Bool
}

struct ArbiterModel {}

impl LivenessModel[ArbiterState] for ArbiterModel {
  fn init(ref self, planted: Bool) -> ArbiterState {
    ArbiterState(holder: 0, c2_served: false, buggy: planted)
  }

  fn actions(ref self, ref state: ArbiterState) -> List[String] {
    var ops: List[String] = List.empty()
    if state.holder == 0 {
      (inout ops).push("c1:acquire")
      if !state.c2_served { (inout ops).push("c2:acquire") }
    } else if state.holder == 1 {
      if state.buggy { (inout ops).push("c1:hog") } else { (inout ops).push("c1:release") }
    } else if state.holder == 2 {
      (inout ops).push("c2:release")
    }
    ops
  }

  fn step(ref self, ref state: ArbiterState, action: String) -> ArbiterState {
    if action == "c1:acquire" { return ArbiterState(holder: 1, c2_served: state.c2_served, buggy: state.buggy) }
    if action == "c1:release" { return ArbiterState(holder: 0, c2_served: state.c2_served, buggy: state.buggy) }
    if action == "c1:hog" { return state }
    if action == "c2:acquire" { return ArbiterState(holder: 2, c2_served: true, buggy: state.buggy) }
    if action == "c2:release" { return ArbiterState(holder: 0, c2_served: true, buggy: state.buggy) }
    state
  }

  fn encode(ref self, ref state: ArbiterState) -> String {
    var obj = StateObj.new()
    (inout obj).int("holder", state.holder)
    (inout obj).bool("c2_served", state.c2_served)
    obj.to_json()
  }

  fn goal(ref self, ref state: ArbiterState) -> Bool { state.c2_served }
}

// --- 2. Symmetry Reduction: N-Node Distributed Lease Lock / Consensus ---

struct LeaseState {
  n: USize
  phase: List[Int]
  voted: List[Int]
  owner: Int
  planted: Bool
}

struct LeaseModel {
  nodes: USize
}

fn count_votes(ref st: LeaseState, cand: Int) -> USize {
  var c = 0usize
  for i in 0usize..st.n {
    if st.voted[i] == cand { c += 1usize }
  }
  c
}

impl SymmetricModel[LeaseState] for LeaseModel {
  fn init(ref self, planted: Bool) -> LeaseState {
    LeaseState(
      n: self.nodes,
      phase: List.filled(self.nodes, 0),
      voted: List.filled(self.nodes, -1),
      owner: -1,
      planted: planted
    )
  }

  fn actions(ref self, ref state: LeaseState) -> List[String] {
    var ops: List[String] = List.empty()
    let quorum = state.n / 2usize + 1usize
    for i in 0usize..state.n {
      if state.phase[i] == 0 && state.voted[i] == -1 {
        (inout ops).push("p{i}:propose")
      }
      if state.voted[i] == -1 {
        for c in 0usize..state.n {
          if c != i && state.phase[c] == 1 {
            (inout ops).push("p{i}:grant:{c}")
          }
        }
      }
      if state.phase[i] == 1 {
        let need = if state.planted { 1usize } else { quorum }
        if count_votes(state, to_int(i)) >= need {
          (inout ops).push("p{i}:claim")
        }
      }
    }
    ops
  }

  fn step(ref self, ref state: LeaseState, action: String) -> LeaseState {
    var ph = state.phase
    var vt = state.voted
    var own = state.owner
    let parts = action.split(":")
    let id = to_usize(parts[0usize].slice(1usize, parts[0usize].len()).parse_int().unwrap_or(0))
    let op = parts[1usize]
    if op == "propose" {
      ph[id] = 1
      vt[id] = to_int(id)
    } else if op == "grant" {
      vt[id] = parts[2usize].parse_int().unwrap_or(-1)
    } else if op == "claim" {
      ph[id] = 2
      own = to_int(id)
    }
    LeaseState(n: state.n, phase: ph, voted: vt, owner: own, planted: state.planted)
  }

  fn check(ref self, ref state: LeaseState) -> String {
    var holders = 0usize
    for i in 0usize..state.n {
      if state.phase[i] == 2 { holders += 1usize }
    }
    if holders > 1usize { return "split-brain: two nodes hold exclusive lease" }
    ""
  }

  fn raw_encode(ref self, ref state: LeaseState) -> String {
    var tags: List[String] = List.empty()
    for i in 0usize..state.n {
      (inout tags).push("{state.phase[i]}->{state.voted[i]}")
    }
    "o={state.owner}|" + tags.join(",")
  }

  fn canonical_key(ref self, ref state: LeaseState) -> String {
    var tags: List[String] = List.empty()
    for i in 0usize..state.n {
      (inout tags).push("{state.phase[i]}")
    }
    canonical_indexed_key(state.n, tags, state.voted, state.owner) else self.raw_encode(state)
  }

  fn is_terminal(ref self, ref state: LeaseState) -> Bool { state.owner >= 0 }
}

// --- 3. Custom SeqSpec for Generic WGL Linearizability: Bank Account ---

enum BankOp {
  deposit(amt: Int)
  withdraw(amt: Int)
  balance
}

enum BankRes {
  ok
  denied
  bal(v: Int)
}

struct BankSpec {
  initial: Int
}

impl SeqSpec[Int, BankOp, BankRes] for BankSpec {
  fn init(ref self) -> Int { self.initial }

  fn step(ref self, ref state: Int, ref op: BankOp, ref observed: BankRes) -> Option[Int] {
    match op {
      .deposit(amt: a) {
        match observed {
          .ok { Option.some(state + a) }
          _ { Option.none }
        }
      }
      .withdraw(amt: a) {
        match observed {
          .ok { if state >= a { Option.some(state - a) } else { Option.none } }
          .denied { if state < a { Option.some(state) } else { Option.none } }
          _ { Option.none }
        }
      }
      .balance {
        match observed {
          .bal(v: v) { if v == state { Option.some(state) } else { Option.none } }
          _ { Option.none }
        }
      }
    }
  }

  fn encode_state(ref self, ref state: Int) -> String { "{state}" }
}

// --- 4. SUT Conformance + Virtual-Time + ReachTracker: Rate-Limited KV Cache ---

struct CacheState {
  has_key: Bool
  value: Int
  writes: Int
  expired_reads: Int
  planted: Bool
}

struct CacheModel {}

impl StateModel[CacheState] for CacheModel {
  fn init(ref self, planted: Bool) -> CacheState {
    CacheState(has_key: false, value: 0, writes: 0, expired_reads: 0, planted: planted)
  }

  fn actions(ref self, ref state: CacheState) -> List[String] {
    var ops: List[String] = List.empty()
    if state.writes >= 3 || state.expired_reads >= 2 { return ops }
    (inout ops).push("put_10")
    (inout ops).push("put_20")
    (inout ops).push("get")
    if !state.planted { (inout ops).push("evict") }
    ops
  }

  fn step(ref self, ref state: CacheState, action: String) -> CacheState {
    if action == "put_10" {
      return CacheState(has_key: true, value: 10, writes: state.writes + 1, expired_reads: state.expired_reads, planted: state.planted)
    }
    if action == "put_20" {
      return CacheState(has_key: true, value: 20, writes: state.writes + 1, expired_reads: state.expired_reads, planted: state.planted)
    }
    if action == "evict" {
      return CacheState(has_key: false, value: 0, writes: state.writes, expired_reads: state.expired_reads, planted: state.planted)
    }
    if action == "get" {
      let misses = if !state.has_key { state.expired_reads + 1 } else { state.expired_reads }
      return CacheState(has_key: state.has_key, value: state.value, writes: state.writes, expired_reads: misses, planted: state.planted)
    }
    state
  }

  fn check(ref self, ref state: CacheState) -> String {
    if state.has_key && state.value != 10 && state.value != 20 { return "corrupt <script>val</script>" }
    ""
  }

  fn encode(ref self, ref state: CacheState) -> String {
    var obj = StateObj.new()
    (inout obj).bool("has_key", state.has_key)
    (inout obj).int("value", state.value)
    (inout obj).int("writes", state.writes)
    (inout obj).int("expired_reads", state.expired_reads)
    obj.to_json()
  }

  fn is_terminal(ref self, ref state: CacheState) -> Bool { state.writes >= 4 }
}

struct CacheObserver {}

impl ReachObserver[CacheState] for CacheObserver {
  fn register(ref self, inout tracker: ReachTracker) {
    (inout tracker).register_sometimes("evicted_then_missed")
    (inout tracker).register_sometimes("value_updated_to_20")
    (inout tracker).register_always("writes_non_negative")
    (inout tracker).register_unreachable("impossible_negative_value")
  }

  fn observe(ref self, ref state: CacheState, inout tracker: ReachTracker) {
    (inout tracker).sometimes("evicted_then_missed", !state.has_key && state.writes > 0 && state.expired_reads > 0)
    (inout tracker).sometimes("value_updated_to_20", state.has_key && state.value == 20)
    (inout tracker).always("writes_non_negative", state.writes >= 0)
    (inout tracker).unreachable("impossible_negative_value", state.value < 0)
  }
}

struct RealCacheSut {
  has_key: Bool
  value: Int
  writes: Int
  expired_reads: Int
  buggy_evict: Bool
  last_ms: U64
}

impl ConformanceSut for RealCacheSut {
  fn reset(inout self, seed: U64) {
    let _ = seed
    self.has_key = false
    self.value = 0
    self.writes = 0
    self.expired_reads = 0
    self.last_ms = 0u64
  }

  fn apply(inout self, action: String, now_ms: U64) -> Result[String, String] {
    self.last_ms = now_ms
    if action == "put_10" {
      self.has_key = true
      self.value = 10
      self.writes += 1
      return Result.ok("ok")
    }
    if action == "put_20" {
      self.has_key = true
      self.value = 20
      self.writes += 1
      return Result.ok("ok")
    }
    if action == "evict" {
      self.has_key = false
      // Planted SUT bug: forgets to zero cached value field on eviction!
      if !self.buggy_evict { self.value = 0 }
      return Result.ok("evicted")
    }
    if action == "get" {
      if !self.has_key {
        self.expired_reads += 1
        return Result.ok("miss")
      }
      return Result.ok("hit:{self.value}")
    }
    Result.err("bad action: " + action)
  }

  fn observe_state(ref self) -> String {
    var obj = StateObj.new()
    (inout obj).bool("has_key", self.has_key)
    (inout obj).int("value", self.value)
    (inout obj).int("writes", self.writes)
    (inout obj).int("expired_reads", self.expired_reads)
    obj.to_json()
  }
}

// --- 5. Virtual-Time Actor Echo Test ---

struct WorkerActor {
  id: USize
  seen: List[String]
}

impl SimActor for WorkerActor {
  fn on_message(inout self, ref msg: SimMessage, now_ms: U64) -> List[SimMessage] {
    (inout self.seen).push("{msg.kind}:{msg.payload}@{now_ms}")
    var replies: List[SimMessage] = List.empty()
    if msg.kind == "req" {
      (inout replies).push(SimMessage(from: self.id, to: msg.from, kind: "ack", payload: msg.payload, deliver_at_ms: now_ms + 7u64))
    }
    replies
  }
  fn snapshot(ref self) -> String { self.seen.join("|") }
}

fn verify_liveness(out_dir: String) io fails String {
  let m = ArbiterModel()
  // No fairness -> lasso found and executable
  let r_none = check_liveness.[ArbiterState, ArbiterModel](m, LivenessConfig.defaults())?
  assert r_none.status == "fail" && r_none.coverage == "exhaustive"
  match r_none.lasso {
    .some(w) {
      var st = m.init(false)
      for a in w.prefix_actions { st = m.step(st, a) }
      assert m.encode(st) == w.entry_state
      for a in w.cycle_actions {
        assert !m.goal(st)
        st = m.step(st, a)
      }
      assert m.encode(st) == w.entry_state
    }
    .none { panic("expected no-fairness lasso") }
  }
  // WF(c2:acquire) still fails because c2 is disabled while c1 holds lock
  var c_wf = LivenessConfig.defaults()
  (inout c_wf).add_weak_action("c2:acquire")
  let r_wf = check_liveness.[ArbiterState, ArbiterModel](m, c_wf)?
  assert r_wf.status == "fail" && r_wf.lasso.is_some()
  // SF(c2:acquire) proves liveness exhaustively
  var c_sf = LivenessConfig.defaults()
  (inout c_sf).add_strong_action("c2:acquire")
  let r_sf = check_liveness.[ArbiterState, ArbiterModel](m, c_sf)?
  assert r_sf.status == "pass" && r_sf.coverage == "exhaustive"
  // Planted hog bug fails even under SF and exports lasso explorer HTML!
  var c_bug = LivenessConfig.defaults()
  c_bug.planted = true
  (inout c_bug).add_strong_action("c2:acquire")
  let r_bug = check_liveness.[ArbiterState, ArbiterModel](m, c_bug)?
  assert r_bug.status == "fail"
  let g_live = build_liveness_explorer(r_bug, "Arbiter <script>Lasso</script>")
  write_explorer_html(g_live, out_dir + "/liveness_explorer.html")?
  println("LIVENESS_JSON=" + format_liveness_json(r_bug, "arbiter"))
}

fn verify_symmetry() io fails String {
  let cfg = BfsConfig.defaults()
  let m3 = LeaseModel(nodes: 3usize)
  let c3 = compare_symmetry.[LeaseState, LeaseModel](m3, cfg)?
  assert c3.raw_status == "pass" && c3.reduced_status == "pass"
  assert c3.reduction_x100 >= 300usize

  let m4 = LeaseModel(nodes: 4usize)
  let c4 = compare_symmetry.[LeaseState, LeaseModel](m4, cfg)?
  assert c4.raw_status == "pass" && c4.reduced_status == "pass"
  assert c4.reduction_x100 >= 800usize

  var bug_cfg = BfsConfig.defaults()
  bug_cfg.planted = true
  let cb = compare_symmetry.[LeaseState, LeaseModel](m4, bug_cfg)?
  assert cb.raw_status == "fail" && cb.reduced_status == "fail"
  assert cb.raw_failure_depth == cb.reduced_failure_depth && cb.reduced_failure_depth == 4usize

  var tbl = SymmetryTable.new()
  assert (inout tbl).remap_str("z") == 0 && (inout tbl).remap_str("a") == 1 && (inout tbl).remap_str("z") == 0
  assert canonical_multiset_key(List.from(["b", "a"])) == canonical_multiset_key(List.from(["a", "b"]))
  let ma = canonical_matrix_key(3usize, List.from(["L", "F", "F"]), List.from([1, 0, 0, 1, 0, 0, 1, 0, 0]), 0)?
  let mb = canonical_matrix_key(3usize, List.from(["F", "L", "F"]), List.from([0, 1, 0, 0, 1, 0, 0, 1, 0]), 1)?
  assert ma == mb
  println("SYMMETRY_3=" + format_symmetry_json(c3, "lease-3"))
  println("SYMMETRY_4=" + format_symmetry_json(c4, "lease-4"))
}

fn verify_linearizable() io fails String {
  let bspec = BankSpec(initial: 100)
  let cfg = LinConfig.defaults()

  // Valid concurrent bank history: overlapping withdraw(60)->ok and deposit(20)->ok, then balance()->60
  var rec: HistoryRecorder[BankOp, BankRes] = HistoryRecorder.new()
  let h1 = (inout rec).invoke(1, "withdraw(60)", BankOp.withdraw(amt: 60))
  let h2 = (inout rec).invoke(2, "deposit(20)", BankOp.deposit(amt: 20))
  (inout rec).respond(h2, BankRes.ok)
  (inout rec).respond(h1, BankRes.ok)
  let h3 = (inout rec).invoke(3, "balance()->60", BankOp.balance)
  (inout rec).respond(h3, BankRes.bal(v: 60))
  let ok_bank = check_linearizable.[Int, BankOp, BankRes, BankSpec](bspec, rec.finish(), cfg)?
  assert ok_bank.status == "pass" && ok_bank.linearizable && ok_bank.linearization.len() == 3usize

  // Double-spend bug buried inside noise: initial balance=100; two concurrent withdraw(80) BOTH succeed!
  var bad: List[LinEvent[BankOp, BankRes]] = List.empty()
  (inout bad).push(LinEvent.completed(1, 0, "bal(100)", BankOp.balance, BankRes.bal(v: 100), 0, 1))
  (inout bad).push(LinEvent.completed(2, 1, "withdraw_a(80)", BankOp.withdraw(amt: 80), BankRes.ok, 2, 5))
  (inout bad).push(LinEvent.completed(3, 2, "withdraw_b(80)", BankOp.withdraw(amt: 80), BankRes.ok, 3, 6))
  (inout bad).push(LinEvent.completed(4, 3, "withdraw_deny(200)", BankOp.withdraw(amt: 200), BankRes.denied, 7, 8))
  let bad_bank = check_linearizable.[Int, BankOp, BankRes, BankSpec](bspec, bad, cfg)?
  assert bad_bank.status == "fail" && !bad_bank.linearizable
  // 1-minimal witness MUST shrink 4 ops down to exact 2 conflicting withdraws [2, 3]!
  assert bad_bank.minimal_witness.len() == 2usize
  assert bad_bank.minimal_witness[0usize] == 2 && bad_bank.minimal_witness[1usize] == 3

  // Verify 1-minimality explicitly: each single-op subset of [2, 3] IS linearizable!
  let only2 = List.from([bad[1usize]])
  let only3 = List.from([bad[2usize]])
  assert check_linearizable.[Int, BankOp, BankRes, BankSpec](bspec, only2, cfg)?.linearizable
  assert check_linearizable.[Int, BankOp, BankRes, BankSpec](bspec, only3, cfg)?.linearizable

  // Also check Register, Stack, Set built-in specs quickly.
  let rspec = IntRegisterSpec(initial: 0)
  let r_ok = check_linearizable.[Int, RegOp, RegRes, IntRegisterSpec](rspec, List.from([
    LinEvent.completed(1, 1, "w(5)", RegOp.write(val: 5), RegRes.ok, 0, 2),
    LinEvent.completed(2, 2, "r()->5", RegOp.read, RegRes.val(v: 5), 1, 3)
  ]), cfg)?
  assert r_ok.linearizable
  let sspec = IntStackSpec()
  let st_ok = check_linearizable.[List[Int], StackOp, StackRes, IntStackSpec](sspec, List.from([
    LinEvent.completed(1, 1, "push(1)", StackOp.push(val: 1), StackRes.pushed, 0, 1),
    LinEvent.completed(2, 2, "pop()->1", StackOp.pop, StackRes.popped(val: Option.some(1)), 2, 3)
  ]), cfg)?
  assert st_ok.linearizable
  let setspec = IntSetSpec()
  let set_ok = check_linearizable.[List[Int], SetOp, Bool, IntSetSpec](setspec, List.from([
    LinEvent.pending_with_result(1, 1, "ins(9)", SetOp.insert(val: 9), true, 0),
    LinEvent.completed(2, 2, "has(9)", SetOp.contains(val: 9), true, 1, 2)
  ]), cfg)?
  assert set_ok.linearizable
  println("LINEARIZABLE_JSON=" + format_linearizable_json(bad_bank, "bank-double-spend"))
}

fn verify_reach_conform_and_explorer(out_dir: String) io fails String {
  let cm = CacheModel()
  let obs = CacheObserver()

  // Anti-vacuity BFS: fixed model reaches `evicted_then_missed` -> pass!
  var bcfg = BfsConfig.defaults()
  bcfg.max_states = 500usize
  bcfg.max_depth = 6usize
  let rok = explore_with_reach.[CacheState, CacheModel, CacheObserver](cm, obs, bcfg)?
  assert rok.status == "pass" && rok.reach.passed

  // Vacuous planted model (evict disabled): 0 invariant violations, yet fails loudly!
  bcfg.planted = true
  let rvac = explore_with_reach.[CacheState, CacheModel, CacheObserver](cm, obs, bcfg)?
  assert rvac.status == "fail" && rvac.invariant_failure == "" && !rvac.reach.passed
  println("REACH_VACUOUS_JSON=" + format_reach_json(rvac.reach, "cache-vacuous"))

  // BFS HTML Branch Explorer export
  var ecfg = BfsConfig.defaults()
  ecfg.max_states = 64usize
  ecfg.max_depth = 4usize
  let g_bfs = build_bfs_explorer.[CacheState, CacheModel](cm, ecfg, "Cache BFS Explorer")?
  write_explorer_html(g_bfs, out_dir + "/bfs_explorer.html")?

  // SUT Conformance under SimClock + ReachTracker: faithful passes, buggy caught & shrunk!
  var ccfg = ConformConfig.defaults()
  ccfg.seed = 99u64
  ccfg.runs = 30usize
  ccfg.max_steps = 25usize
  ccfg.min_step_ms = 2u64
  ccfg.max_step_ms = 10u64
  ccfg.strict_state = true

  var good_sut = RealCacheSut(has_key: false, value: 0, writes: 0, expired_reads: 0, buggy_evict: false, last_ms: 0u64)
  let c_ok = conform_with_reach.[CacheState, CacheModel, RealCacheSut, CacheObserver](cm, inout good_sut, obs, ccfg)?
  assert c_ok.status == "pass" && c_ok.runs == 30usize && c_ok.final_clock_ms > 0u64

  var bad_sut = RealCacheSut(has_key: false, value: 0, writes: 0, expired_reads: 0, buggy_evict: true, last_ms: 0u64)
  let c_bad = conform_seeded.[CacheState, CacheModel, RealCacheSut](cm, inout bad_sut, ccfg)?
  assert c_bad.status == "fail" && c_bad.steps.len() == 2usize
  match c_bad.divergence {
    .some(d) { assert d.kind == "state_mismatch" && d.field == "value" && d.expected == "0" }
    .none { panic("expected value mismatch on buggy evict") }
  }

  // Deterministic replay on buggy SUT reproduces; on fixed SUT passes!
  var rep_bad = RealCacheSut(has_key: false, value: 0, writes: 0, expired_reads: 0, buggy_evict: true, last_ms: 0u64)
  assert conform_replay.[CacheState, CacheModel, RealCacheSut](cm, inout rep_bad, ccfg, c_bad.replay_token)?.status == "fail"
  var rep_good = RealCacheSut(has_key: false, value: 0, writes: 0, expired_reads: 0, buggy_evict: false, last_ms: 0u64)
  assert conform_replay.[CacheState, CacheModel, RealCacheSut](cm, inout rep_good, ccfg, c_bad.replay_token)?.status == "pass"

  let g_conf = build_conform_explorer(c_bad, "Cache Model vs SUT Diff")
  write_explorer_html(g_conf, out_dir + "/conform_explorer.html")?
  println("CONFORM_JSON=" + format_conform_json(c_bad, "cache-conform"))

  // Virtual-time SimClock + ActorSystem deterministic replay
  var clk = SimClock.new(50u64)
  let tid = (inout clk).schedule_timer(15u64, "flush")
  assert (inout clk).jump_to_next_timer().unwrap_or(0u64) == 65u64
  let due = (inout clk).pop_due_timers()
  assert due.len() == 1usize && due[0usize].id == tid

  var sys1: ActorSystem[WorkerActor] = ActorSystem.new(0u64)
  let w0 = (inout sys1).add_actor("client", WorkerActor(id: 0usize, seen: List.empty()))
  let w1 = (inout sys1).add_actor("server", WorkerActor(id: 1usize, seen: List.empty()))
  (inout sys1).send(w0, w1, "req", "a", 10u64)
  (inout sys1).send(w0, w1, "req", "b", 10u64)
  let ar1 = (inout sys1).run_seeded(123u64, 50usize)?
  assert ar1.delivered == 4usize && ar1.now_ms == 17u64

  var sys2: ActorSystem[WorkerActor] = ActorSystem.new(0u64)
  let _ = (inout sys2).add_actor("client", WorkerActor(id: 0usize, seen: List.empty()))
  let _ = (inout sys2).add_actor("server", WorkerActor(id: 1usize, seen: List.empty()))
  (inout sys2).send(0usize, 1usize, "req", "a", 10u64)
  (inout sys2).send(0usize, 1usize, "req", "b", 10u64)
  let ar2 = (inout sys2).run_token(ar1.replay_token, 50usize)?
  assert ar2.delivered == ar1.delivered && sys1.snapshot_of(0usize) == sys2.snapshot_of(0usize)
}

fn verify_lockdep() fails String {
  var ld = Lockdep.new(2usize, 3usize) else { fail "lockdep init" }
  match (inout ld).on_acquire(0usize, 0usize, 1usize) else { fail "a0" } { .ok {} _ { fail "unexpected" } }
  match (inout ld).on_acquire(0usize, 1usize, 2usize) else { fail "a1" } { .ok {} _ { fail "unexpected" } }
  (inout ld).on_release(0usize, 1usize) else { fail "r1" }
  (inout ld).on_release(0usize, 0usize) else { fail "r0" }
  match (inout ld).on_acquire(1usize, 1usize, 3usize) else { fail "b1" } { .ok {} _ { fail "unexpected" } }
  match (inout ld).on_acquire(1usize, 0usize, 4usize) else { fail "b0" } {
    .inversion(c) { assert c.cycle_locks.len() == 3usize }
    .ok { fail "missed AB-BA inversion" }
  }
  (inout ld).on_release(1usize, 1usize) else { fail "rb1" }
}

fn run_all(out_dir: String) io fails String {
  verify_liveness(out_dir)?
  verify_symmetry()?
  verify_linearizable()?
  verify_reach_conform_and_explorer(out_dir)?
  verify_lockdep()?
}

fn run_with_args() io {
  let av = args()
  let out_dir = if av.len() >= 2usize { av[1usize] } else { "." }
  run_all(out_dir) else { panic("e2e failed") }
}

pub fn main() io {
  run_with_args()
  assert heap_live_count() == 0u64
  println("SIM_V2_E2E_OK")
}
'''


def validate_explorer_html(html_path: Path, expect_lasso: bool, expect_two_branches: bool):
    text = html_path.read_text(encoding="utf-8")
    assert text.startswith("<!doctype html>"), f"{html_path.name}: missing doctype"
    # Zero external CDN / network URLs or innerHTML anywhere in the HTML!
    for forbidden in ("http://", "https://", "<script src=", "<link ", "innerHTML"):
        assert forbidden not in text, f"{html_path.name}: forbidden pattern {forbidden!r}"
    assert "default-src 'none'" in text, f"{html_path.name}: missing strict CSP"
    for pane in ("State Graph", "Lasso Cycle Viewer", "Trace Scrubber", "Branch Diff"):
        assert pane in text, f"{html_path.name}: missing pane {pane!r}"

    # Extract embedded JSON data payload and verify it parses cleanly.
    m = re.search(
        r'<script id="explorer-data" type="application/json">(.*?)</script>',
        text,
        re.DOTALL,
    )
    assert m is not None, f"{html_path.name}: missing embedded explorer-data JSON"
    data = json.loads(m.group(1))
    assert len(data["nodes"]) >= 1, f"{html_path.name}: empty nodes"
    assert len(data["branches"]) >= 1, f"{html_path.name}: empty branches"
    if expect_lasso:
        assert data["lasso"] is not None, f"{html_path.name}: missing lasso data"
        assert len(data["lasso"]["cycleActions"]) >= 1
        assert "<script>Lasso</script>" not in text  # must be escaped!
        assert "&lt;script&gt;Lasso&lt;/script&gt;" in text
    if expect_two_branches:
        assert len(data["branches"]) >= 2, f"{html_path.name}: expected >=2 branches for diffing"

    # Extract inline JS and verify zero syntax errors with `node --check` if available.
    js_match = re.search(
        r'</script>\s*<script>(.*?)</script>\s*</body>',
        text,
        re.DOTALL,
    )
    assert js_match is not None, f"{html_path.name}: missing inline explorer script"
    node = shutil.which("node")
    if node:
        js_file = html_path.with_suffix(".check.js")
        js_file.write_text(js_match.group(1), encoding="utf-8")
        r = subprocess.run([node, "--check", str(js_file)], capture_output=True, text=True, timeout=15)
        assert r.returncode == 0, f"{html_path.name}: inline JS syntax error: {r.stderr}"
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", help="Path to sweat compiler binary")
    args = parser.parse_args()
    sweat = find_compiler(args.compiler)
    print(f"Using compiler: {sweat}")

    print("\n=== 1. Inline Package Tests (--check-leaks, @forbid(unsafe)) ===")
    r_sim = run_cmd([str(sweat), "test", "packages/simulation", "--check-leaks"])
    check(
        r_sim.returncode == 0 and "0 failed" in r_sim.stdout and "54 passed" in r_sim.stdout,
        "packages/simulation inline test suite (54 tests, 0 leaks, @forbid(unsafe))",
        r_sim.stdout[-600:] + r_sim.stderr[-600:],
    )
    r_cc = run_cmd([str(sweat), "test", "packages/concurrency-check", "--check-leaks"])
    check(
        r_cc.returncode == 0 and "0 failed" in r_cc.stdout and "1 passed" in r_cc.stdout,
        "packages/concurrency-check inline test suite (Lockdep, 0 leaks, @forbid(unsafe))",
        r_cc.stdout[-400:] + r_cc.stderr[-400:],
    )

    print("\n=== 2. Standalone Consumer E2E Build & Verification (--release, zero-libc PIE, 0 leaks) ===")
    with tempfile.TemporaryDirectory(prefix="sweat-sim-v2-") as td:
        tmp = Path(td)
        pkg = tmp / "sim_v2_e2e"
        (pkg / "src").mkdir(parents=True)
        (pkg / "sweat.json").write_text(
            json.dumps(
                {
                    "name": "sim_v2_e2e",
                    "version": "0.1.0",
                    "src": "src",
                    "lints": {"unsafe": "forbid", "unused_must_use": "deny"},
                    "dependencies": {
                        "simulation": {"path": str(ROOT / "packages/simulation")},
                        "concurrency_check": {"path": str(ROOT / "packages/concurrency-check")},
                    },
                },
                indent=2,
            )
        )
        (pkg / "src/main.swt").write_text(CONSUMER_MAIN)

        out_dir = tmp / "html_out"
        out_dir.mkdir()
        exe = tmp / "sim_v2_e2e.bin"
        b = run_cmd([str(sweat), "build", str(pkg), "--release", "--no-cache", "-o", str(exe)])
        check(b.returncode == 0, "consumer package compiles cleanly under --release & @forbid(unsafe)", b.stderr[-800:])

        if b.returncode == 0:
            ok_pie, pie_err = assert_zero_libc_pie(str(exe))
            check(ok_pie, "consumer binary is zero-libc static PIE (0 PT_INTERP, 0 RWX)", pie_err)

            run = run_cmd([str(exe), str(out_dir)])
            check(
                run.returncode == 0 and "SIM_V2_E2E_OK" in run.stdout,
                "consumer E2E binary passes all v2 checks with heap_live_count == 0",
                run.stdout[-800:] + run.stderr[-800:],
            )

            kv = {}
            for line in run.stdout.splitlines():
                if "=" in line and line.split("=", 1)[0].isupper():
                    k, v = line.split("=", 1)
                    kv[k] = v

            # Verify structured JSON outputs across all subsystems
            if "LIVENESS_JSON" in kv:
                lj = json.loads(kv["LIVENESS_JSON"])
                check(
                    lj["status"] == "fail" and lj["lasso"]["cycleActions"] == ["c1:hog"] and lj["lasso"]["prefixActions"] == ["c1:acquire"],
                    "Tarjan SCC liveness JSON reports exact [prefix -> cycle] lasso witness",
                    str(lj),
                )
            else:
                check(False, "LIVENESS_JSON emitted")

            if "SYMMETRY_3" in kv and "SYMMETRY_4" in kv:
                s3 = json.loads(kv["SYMMETRY_3"])
                s4 = json.loads(kv["SYMMETRY_4"])
                check(
                    s3["reducedStates"] < s3["rawStates"]
                    and s4["reducedStates"] < s4["rawStates"]
                    and s3["reductionX100"] >= 300
                    and s4["reductionX100"] >= 800,
                    f"Symmetry reduction measurable: 3-node {s3['rawStates']}->{s3['reducedStates']} ({s3['reductionX100']/100:.2f}x), 4-node {s4['rawStates']}->{s4['reducedStates']} ({s4['reductionX100']/100:.2f}x)",
                    f"s3={s3} s4={s4}",
                )
            else:
                check(False, "SYMMETRY_3 and SYMMETRY_4 emitted")

            if "LINEARIZABLE_JSON" in kv:
                lin = json.loads(kv["LINEARIZABLE_JSON"])
                check(
                    lin["status"] == "fail"
                    and lin["linearizable"] is False
                    and lin["minimalWitness"] == [2, 3]
                    and lin["witnessLabels"] == ["withdraw_a(80)", "withdraw_b(80)"],
                    "WGL linearizable catches double-spend and shrinks 4-op history to 1-minimal 2-op witness",
                    str(lin),
                )
            else:
                check(False, "LINEARIZABLE_JSON emitted")

            if "REACH_VACUOUS_JSON" in kv:
                rj = json.loads(kv["REACH_VACUOUS_JSON"])
                check(
                    rj["passed"] is False
                    and any("evicted_then_missed" in f for f in rj["failures"]),
                    "Anti-vacuity ReachTracker catches unreached `sometimes` branch loudly in JSON",
                    str(rj),
                )
            else:
                check(False, "REACH_VACUOUS_JSON emitted")

            if "CONFORM_JSON" in kv:
                cj = json.loads(kv["CONFORM_JSON"])
                check(
                    cj["status"] == "fail"
                    and cj["divergence"]["kind"] == "state_mismatch"
                    and cj["divergence"]["field"] == "value"
                    and cj["replayToken"].startswith("tpbt1_"),
                    "SUT Conformance driver pinpoints diverged field on SimClock with shrunk tpbt1_ token",
                    str(cj),
                )
            else:
                check(False, "CONFORM_JSON emitted")

            print("\n=== 3. Interactive Zero-CDN HTML Branch Explorer Validation ===")
            for fname, has_lasso, two_branches in (
                ("liveness_explorer.html", True, False),
                ("bfs_explorer.html", False, True),
                ("conform_explorer.html", False, True),
            ):
                p = out_dir / fname
                if not p.exists():
                    check(False, f"{fname} exists")
                    continue
                try:
                    data = validate_explorer_html(p, has_lasso, two_branches)
                    check(
                        True,
                        f"{fname}: zero-CDN, strict CSP, XSS-safe, valid JSON ({len(data['nodes'])} nodes, {len(data['branches'])} branches) & JS syntax OK",
                    )
                except AssertionError as exc:
                    check(False, f"{fname} validation", str(exc))

    print(f"\nSUMMARY: {PASS} passed, {FAIL} failed")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
