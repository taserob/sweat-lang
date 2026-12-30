#!/usr/bin/env python3
"""End-to-end tests for built-in Deterministic Simulation Testing:
  - std.caps: SimFaultConfig, SimReport, SimNet, with_sim_faults, with_sim_env,
              sim_seed_from_env, sim_fault_config_from_env (@forbid(unsafe))
  - sweat test --sim --seeds N --seed S --fault-rate P --fault-mask M --shrink --json
  - Automatic 64-bit fault_mask shrinking (1-bit single-fault & 2-bit k-fault bugs)
  - Exact 1-command deterministic reproducer verification (`repro_cmd`)
"""

import argparse
import json
import os
import shlex
import subprocess
import sys
import tempfile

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


def run_cmd(cmd, cwd=None, timeout=60, env=None):
    return subprocess.run(
        cmd,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
        env=env,
    )


def write_text(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def parse_last_json(stdout):
    for line in reversed(stdout.splitlines()):
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            try:
                return json.loads(s)
            except json.JSONDecodeError:
                pass
    return None


def main():
    global SWEAT
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=SWEAT)
    args = ap.parse_args()
    SWEAT = args.compiler

    if not os.path.exists(SWEAT):
        print(f"ERROR: compiler not found at {SWEAT}", file=sys.stderr)
        sys.exit(2)

    with tempfile.TemporaryDirectory(prefix="sweat-sim-runner-") as td:
        print("=== 1. std.caps SimFaultConfig / SimReport / with_sim_faults (@forbid(unsafe), 0 leaks) ===")
        caps_sim_path = os.path.join(td, "caps_sim_unit.swt")
        write_text(
            caps_sim_path,
            """@forbid(unsafe)
@deny(unused_must_use)
module caps_sim_unit

use std.caps (
  Clock, Random, Logger, FileSystem, Storage, SimNet,
  SimFaultConfig, SimReport,
  with_sim_faults, sim_seed_from_env, sim_fault_config_from_env
)

fn run_once(seed: U64, cfg: SimFaultConfig) -> (Int, SimReport) {
  with_sim_faults(seed, cfg, fn() {
    var ok_writes = 0
    var i = 0
    while i < 8 {
      match perform FileSystem.write_bytes("/k", b"payload-123456") {
        .ok(_) { ok_writes += 1 }
        .err(_) {}
      }
      let _ = perform Clock.monotonic_ns()
      let _ = perform SimNet.send("peer-a", b"ping")
      i += 1
    }
    ok_writes
  })
}

test "with_sim_faults determinism and mask gating" {
  let cfg = SimFaultConfig(
    fs_fail_pct: 40u8,
    clock_jitter_ns: 1000u64,
    partial_read_pct: 50u8,
    net_drop_pct: 40u8,
    max_faults: 0u32,
    fault_mask: 0xffffffffffffffffu64
  )
  let (w1, r1) = run_once(42u64, cfg)
  let (w2, r2) = run_once(42u64, cfg)
  assert w1 == w2
  assert r1 == r2
  assert r1.seed == 42u64
  assert r1.ops_count == 24u32
  assert r1.faults_injected > 0u32
  assert r1.fault_mask_hit != 0u64

  // Zero mask disables every fault injection.
  let cfg0 = SimFaultConfig(
    fs_fail_pct: 100u8,
    clock_jitter_ns: 5000u64,
    partial_read_pct: 100u8,
    net_drop_pct: 100u8,
    max_faults: 0u32,
    fault_mask: 0u64
  )
  let (w0, r0) = run_once(42u64, cfg0)
  assert w0 == 8
  assert r0.faults_injected == 0u32
  assert r0.fault_mask_hit == 0u64

  // Single-bit mask restricts injected faults strictly to bit 3.
  let cfg_bit3 = SimFaultConfig(
    fs_fail_pct: 100u8,
    clock_jitter_ns: 5000u64,
    partial_read_pct: 100u8,
    net_drop_pct: 100u8,
    max_faults: 0u32,
    fault_mask: 8u64
  )
  let (_wb, rb) = run_once(42u64, cfg_bit3)
  assert rb.faults_injected == 1u32
  assert rb.fault_mask_hit == 8u64

  // max_faults caps total faults injected.
  let cfg_cap = SimFaultConfig(
    fs_fail_pct: 100u8,
    clock_jitter_ns: 5000u64,
    partial_read_pct: 100u8,
    net_drop_pct: 100u8,
    max_faults: 2u32,
    fault_mask: 0xffffffffffffffffu64
  )
  let (_wc, rc) = run_once(7u64, cfg_cap)
  assert rc.faults_injected == 2u32

  // Partial read truncates strictly below full length when partial_read_pct == 100.
  let cfg_pr = SimFaultConfig(
    fs_fail_pct: 0u8,
    clock_jitter_ns: 0u64,
    partial_read_pct: 100u8,
    net_drop_pct: 0u8,
    max_faults: 0u32,
    fault_mask: 0xffffffffffffffffu64
  )
  let (got_len, rpr) = with_sim_faults(99u64, cfg_pr, fn() {
    let _ = perform FileSystem.write_bytes("/doc", b"abcdefghij")
    match perform FileSystem.read_bytes("/doc") {
      .ok(bs) { bs.len() }
      .err(_) { 0usize }
    }
  })
  assert got_len >= 1usize && got_len < 10usize
  assert rpr.faults_injected == 1u32

  // SimNet delivers when net_drop_pct == 0 and drops when 100.
  let (net_ok, _rn) = with_sim_faults(1u64, SimFaultConfig.none(), fn() {
    let _ = perform SimNet.send("db", b"hi")
    match perform SimNet.recv("db") {
      .ok(.some(bs)) { bs.len() == 2usize }
      _ { false }
    }
  })
  assert net_ok
}
""",
        )
        r_unit = run_cmd([SWEAT, "test", caps_sim_path, "--forbid-unsafe", "--check-leaks", "--human"])
        check(
            r_unit.returncode == 0,
            "std.caps SimFaultConfig/SimReport/with_sim_faults pass --forbid-unsafe --check-leaks",
            r_unit.stdout + r_unit.stderr,
        )

        print("\n=== 2. Deliberately Buggy Stateful Service -> Multi-Seed Discovery + 1-Bit Shrink + Repro ===")
        buggy_path = os.path.join(td, "buggy_kv_service.swt")
        write_text(
            buggy_path,
            """@forbid(unsafe)
module buggy_kv_service

use std.caps (
  Clock, FileSystem, Logger, SimNet,
  with_sim_faults, sim_seed_from_env, sim_fault_config_from_env, log_info
)

// Deliberately buggy stateful ledger service:
// It persists balance updates to `/ledger.bin` via FileSystem.write_bytes.
// BUG: on write failure, it increments `mem_committed` anyway instead of
// rolling back, so subsequent durability verification detects divergence!
fn run_buggy_ledger() FileSystem, Clock, Logger -> Bool {
  var mem_committed: U64 = 0u64
  var persisted: U64 = 0u64
  var step: U64 = 0u64
  while step < 12u64 {
    let _ = perform Clock.monotonic_ns()
    let next_val = mem_committed + 10u64
    let payload = String.from_u64(next_val).as_bytes()
    match perform FileSystem.write_bytes("/ledger.bin", payload) {
      .ok(_) {
        mem_committed = next_val
        persisted = next_val
      }
      .err(_) {
        log_info("write failed, forgetting to roll back mem_committed")
        // BUG: updates mem_committed even though write_bytes failed!
        mem_committed = next_val
      }
    }
    step += 1u64
  }
  mem_committed == persisted
}

test "buggy_ledger_durability_invariant" {
  let seed = sim_seed_from_env()
  let cfg = sim_fault_config_from_env()
  let (invariant_ok, _report) = with_sim_faults(seed, cfg, fn() {
    run_buggy_ledger()
  })
  assert invariant_ok
}
""",
        )

        # Plain test run (no --sim) passes because sim_fault_config_from_env() defaults to 0 faults.
        r_plain = run_cmd([SWEAT, "test", buggy_path, "--human"])
        check(
            r_plain.returncode == 0,
            "plain `sweat test` passes with 0 injected faults when --sim is not active",
            r_plain.stdout + r_plain.stderr,
        )

        # Multi-seed simulation with --shrink --json finds failing seed and shrinks to 1 bit!
        r_sim = run_cmd([SWEAT, "test", buggy_path, "--sim", "--seeds", "64", "--shrink", "--json"])
        j_sim = parse_last_json(r_sim.stdout)
        sim_obj = j_sim.get("sim") if j_sim else None
        check(
            r_sim.returncode == 1
            and j_sim is not None
            and j_sim.get("ok") is False
            and sim_obj is not None
            and sim_obj.get("seeds_run", 0) >= 1
            and sim_obj.get("seeds_run", 999) <= 64
            and sim_obj.get("failed_seed") is not None
            and sim_obj.get("failed_test") == "buggy_ledger_durability_invariant"
            and sim_obj.get("shrunk") is True
            and sim_obj.get("shrunk_bits") == 1
            and bin(sim_obj.get("shrunk_fault_mask", 0)).count("1") == 1
            and isinstance(sim_obj.get("repro_cmd"), str)
            and "--sim" in sim_obj.get("repro_cmd", "")
            and "--seed" in sim_obj.get("repro_cmd", "")
            and "--fault-mask" in sim_obj.get("repro_cmd", ""),
            "sweat test --sim --seeds 64 --shrink --json finds failing seed and shrinks fault_mask to 1 minimal bit",
            f"rc={r_sim.returncode} out={r_sim.stdout[:800]} err={r_sim.stderr[:400]}",
        )

        if sim_obj and sim_obj.get("repro_cmd"):
            repro_tokens = shlex.split(sim_obj["repro_cmd"])
            assert repro_tokens[0] == "sweat"
            repro_cmd = [SWEAT] + repro_tokens[1:]
            # Run repro_cmd twice to verify 100% determinism!
            r_rep1 = run_cmd(repro_cmd + ["--json"])
            r_rep2 = run_cmd(repro_cmd + ["--human"])
            j_rep1 = parse_last_json(r_rep1.stdout)
            check(
                r_rep1.returncode == 1
                and r_rep2.returncode == 1
                and j_rep1 is not None
                and j_rep1.get("sim", {}).get("failed_seed") == sim_obj["failed_seed"]
                and j_rep1.get("sim", {}).get("seeds_run") == 1
                and "repro:" in r_rep2.stderr,
                "printed repro_cmd reproduces the exact failure 100% deterministically (JSON + human)",
                f"cmd={repro_cmd} rc1={r_rep1.returncode} rc2={r_rep2.returncode} out1={r_rep1.stdout[:400]} err2={r_rep2.stderr[:400]}",
            )
            # Clearing that single shrunk bit (fault-mask 0) makes the exact same seed PASS!
            r_zero = run_cmd([SWEAT, "test", buggy_path, "--sim", "--seed", str(sim_obj["failed_seed"]), "--fault-mask", "0", "--json"])
            j_zero = parse_last_json(r_zero.stdout)
            check(
                r_zero.returncode == 0 and j_zero is not None and j_zero.get("ok") is True,
                "clearing the shrunk fault bit (--fault-mask 0) on the same seed passes cleanly",
                f"rc={r_zero.returncode} out={r_zero.stdout[:400]} err={r_zero.stderr[:400]}",
            )

        print("\n=== 3. Two-Fault Interaction Bug -> Delta-Debug Shrinks 64-bit Mask to Exact 2-Bit Subset ===")
        two_fault_path = os.path.join(td, "two_fault_retry.swt")
        write_text(
            two_fault_path,
            """@forbid(unsafe)
module two_fault_retry

use std.caps (
  FileSystem,
  with_sim_faults, sim_seed_from_env, sim_fault_config_from_env
)

// Retries ONCE on write failure: tolerates any 1 fault, only fails when
// BOTH the initial write and its retry fail (requires a 2-bit fault mask!).
fn write_with_one_retry(path: String, data: Bytes) FileSystem -> Bool {
  match perform FileSystem.write_bytes(path, data) {
    .ok(_) { true }
    .err(_) {
      match perform FileSystem.write_bytes(path, data) {
        .ok(_) { true }
        .err(_) { false }
      }
    }
  }
}

test "double_fault_exhausts_retry" {
  let seed = sim_seed_from_env()
  let cfg = sim_fault_config_from_env()
  let (ok_all, _rep) = with_sim_faults(seed, cfg, fn() {
    var ok_flag = true
    var i = 0
    while i < 6 {
      if !write_with_one_retry("/wal", b"entry") {
        ok_flag = false
      }
      i += 1
    }
    ok_flag
  })
  assert ok_all
}
""",
        )
        r_two = run_cmd([SWEAT, "test", two_fault_path, "--sim", "--seeds", "64", "--fault-rate", "50", "--shrink", "--json"])
        j_two = parse_last_json(r_two.stdout)
        sim2 = j_two.get("sim") if j_two else None
        m2 = sim2.get("shrunk_fault_mask", 0) if sim2 else 0
        bits2 = [b for b in range(64) if (m2 >> b) & 1]
        check(
            r_two.returncode == 1
            and sim2 is not None
            and sim2.get("shrunk") is True
            and sim2.get("shrunk_bits") == 2
            and len(bits2) == 2,
            "ddmin shrinks 2-fault retry-exhaustion bug from 64 bits down to exact 2-bit subset",
            f"rc={r_two.returncode} sim={sim2} err={r_two.stderr[:400]}",
        )
        if sim2 and len(bits2) == 2:
            # Verify 1-minimality: removing EITHER bit makes the seed pass!
            repro2 = [SWEAT] + shlex.split(sim2["repro_cmd"])[1:]
            r_rep2_ok = run_cmd(repro2)
            m_drop0 = m2 & ~(1 << bits2[0])
            m_drop1 = m2 & ~(1 << bits2[1])
            r_d0 = run_cmd([SWEAT, "test", two_fault_path, "--sim", "--seed", str(sim2["failed_seed"]), "--fault-rate", "50", "--fault-mask", hex(m_drop0)])
            r_d1 = run_cmd([SWEAT, "test", two_fault_path, "--sim", "--seed", str(sim2["failed_seed"]), "--fault-rate", "50", "--fault-mask", hex(m_drop1)])
            check(
                r_rep2_ok.returncode == 1 and r_d0.returncode == 0 and r_d1.returncode == 0,
                "2-bit shrunk mask is proven 1-minimal (both bits fail; dropping either bit passes)",
                f"repro_rc={r_rep2_ok.returncode} drop0_rc={r_d0.returncode} drop1_rc={r_d1.returncode}",
            )

        print("\n=== 4. Fault-Tolerant Service Passes All 32 Seeds & CLI Validation ===")
        healthy_path = os.path.join(td, "healthy_service.swt")
        write_text(
            healthy_path,
            """@forbid(unsafe)
module healthy_service

use std.caps (
  FileSystem, Clock, SimNet,
  with_sim_faults, sim_seed_from_env, sim_fault_config_from_env
)

test "healthy_rollback_on_fault" {
  let seed = sim_seed_from_env()
  let cfg = sim_fault_config_from_env()
  let (ok_inv, _rep) = with_sim_faults(seed, cfg, fn() {
    var committed: U64 = 0u64
    var persisted: U64 = 0u64
    var i: U64 = 0u64
    while i < 10u64 {
      let next_v = committed + 1u64
      match perform FileSystem.write_bytes("/good", String.from_u64(next_v).as_bytes()) {
        .ok(_) {
          committed = next_v
          persisted = next_v
        }
        .err(_) {
          // Properly preserves invariant on failure!
        }
      }
      let _ = perform SimNet.send("replica", b"sync")
      i += 1u64
    }
    committed == persisted
  })
  assert ok_inv
}
""",
        )
        r_ok = run_cmd([SWEAT, "test", healthy_path, "--sim", "--seeds", "32", "--json"])
        j_ok = parse_last_json(r_ok.stdout)
        check(
            r_ok.returncode == 0
            and j_ok is not None
            and j_ok.get("ok") is True
            and j_ok.get("sim", {}).get("seeds_run") == 32
            and j_ok.get("sim", {}).get("failed_seed") is None,
            "fault-tolerant service passes all 32 simulation seeds with structured JSON report",
            f"rc={r_ok.returncode} out={r_ok.stdout[:500]} err={r_ok.stderr[:300]}",
        )

        r_bad_rate = run_cmd([SWEAT, "test", healthy_path, "--sim", "--fault-rate", "101"])
        r_bad_seeds = run_cmd([SWEAT, "test", healthy_path, "--sim", "--seeds", "0"])
        r_bad_mask = run_cmd([SWEAT, "test", healthy_path, "--sim", "--fault-mask", "not_a_mask"])
        r_lz_mask = run_cmd([SWEAT, "test", healthy_path, "--sim", "--seed", "1", "--fault-mask", "0x00000000000000001"])
        check(
            r_bad_rate.returncode == 2 and r_bad_seeds.returncode == 2 and r_bad_mask.returncode == 2 and r_lz_mask.returncode == 0,
            "invalid --fault-rate / --seeds / --fault-mask rejected with exit 2; leading-zero hex mask accepted",
            f"rcs=({r_bad_rate.returncode}, {r_bad_seeds.returncode}, {r_bad_mask.returncode}, {r_lz_mask.returncode})",
        )

        print("\n=== 5. Security Quoting, Leading-Dash Target, Env Hygiene & Cross-Target wasm32 ===")
        # 5a. Shell metacharacters & single-quote breakout in repro_cmd
        weird_files = [
            "semi;id.swt",
            "$(echo_pwn).swt",
            "a 'b;id'.swt",
        ]
        weird_ok = True
        weird_detail = ""
        for fname in weird_files:
            wp = os.path.join(td, fname)
            write_text(wp, open(buggy_path, "r", encoding="utf-8").read())
            rw = run_cmd([SWEAT, "test", wp, "--sim", "--seeds", "32", "--fault-rate", "50", "--shrink", "--json"])
            jw = parse_last_json(rw.stdout)
            sw = jw.get("sim") if jw else None
            if not (rw.returncode == 1 and sw and sw.get("repro_cmd")):
                weird_ok = False
                weird_detail = f"initial fail {fname}: rc={rw.returncode} sim={sw}"
                break
            rcmd = sw["repro_cmd"]
            # Must parse cleanly via shlex AND reproduce 100% AND never execute shell metacharacters!
            repro_argv = [SWEAT] + shlex.split(rcmd)[1:]
            rr = run_cmd(repro_argv)
            # Also execute through /bin/sh with sweat binary path substituted to verify zero shell injection
            sh_cmd = shlex.quote(SWEAT) + rcmd[len("sweat"):]
            rsh = subprocess.run(["/bin/sh", "-c", sh_cmd], cwd=ROOT, capture_output=True, text=True, timeout=60)
            if rr.returncode != 1 or rsh.returncode != 1 or "uid=" in (rsh.stdout + rsh.stderr):
                weird_ok = False
                weird_detail = f"repro {fname}: rcmd={rcmd!r} shlex_rc={rr.returncode} sh_rc={rsh.returncode} out={rsh.stdout[:200]}"
                break
        check(
            weird_ok,
            "repro_cmd POSIX-quotes shell metacharacters and embedded single quotes without breakout",
            weird_detail,
        )

        # 5b. Relative target starting with '-' uses `--` separator in repro_cmd and reproduces cleanly
        sweat_abs = os.path.abspath(os.path.join(ROOT, SWEAT))
        lead_name = "-leading.swt"
        lead_path = os.path.join(td, lead_name)
        write_text(lead_path, open(buggy_path, "r", encoding="utf-8").read())
        r_lead = subprocess.run(
            [sweat_abs, "test", "--sim", "--seeds", "32", "--fault-rate", "50", "--shrink", "--json", "--", lead_name],
            cwd=td, capture_output=True, text=True, timeout=60,
        )
        j_lead = parse_last_json(r_lead.stdout)
        s_lead = j_lead.get("sim") if j_lead else None
        lead_ok = False
        if r_lead.returncode == 1 and s_lead and s_lead.get("repro_cmd"):
            lead_repro = [sweat_abs] + shlex.split(s_lead["repro_cmd"])[1:]
            r_lead_rep = subprocess.run(lead_repro, cwd=td, capture_output=True, text=True, timeout=60)
            lead_ok = (" -- " in s_lead["repro_cmd"]) and (r_lead_rep.returncode == 1)
        check(
            lead_ok,
            "leading-dash target (`-leading.swt`) emits `--` in repro_cmd and reproduces cleanly",
            f"rc={r_lead.returncode} sim={s_lead} err={r_lead.stderr[:300]}",
        )

        # 5c. Ambient SWEAT_SIM_MAX_FAULTS=1 does NOT hide a 2-fault bug during --sim
        env_cap = os.environ.copy()
        env_cap["SWEAT_SIM_MAX_FAULTS"] = "1"
        r_cap = run_cmd([SWEAT, "test", two_fault_path, "--sim", "--seeds", "64", "--fault-rate", "50", "--json"], env=env_cap)
        check(
            r_cap.returncode == 1,
            "ambient SWEAT_SIM_MAX_FAULTS=1 is stripped by --sim runner and cannot hide multi-fault bugs",
            f"rc={r_cap.returncode} out={r_cap.stdout[:300]}",
        )

        # 5d. Empty/invalid SWEAT_SIM_* env vars do NOT silently activate 25% fault injection
        env_inv = os.environ.copy()
        env_inv["SWEAT_SIM_SEED"] = "invalid"
        env_inv["SWEAT_SIM_FAULT_RATE"] = ""
        env_inv["SWEAT_SIM_FAULT_MASK"] = "not_hex"
        r_inv = run_cmd([SWEAT, "test", buggy_path], env=env_inv)
        check(
            r_inv.returncode == 0,
            "empty/invalid SWEAT_SIM_* env vars do not silently enable fault injection",
            f"rc={r_inv.returncode} out={r_inv.stdout[:300]} err={r_inv.stderr[:300]}",
        )

        # 5e. Cross-target compilation of with_sim_faults (wasm32 build + aarch64/macos/windows check)
        wasm_src = os.path.join(td, "sim_cross.swt")
        write_text(
            wasm_src,
            """@forbid(unsafe)
module sim_cross

use std.caps (
  FileSystem, Storage, SimNet, SimFaultConfig,
  with_sim_faults
)

fn run_once(seed: U64) -> Bool {
  let cfg = SimFaultConfig.with_rate(30u8)
  let (ok, rep) = with_sim_faults(seed, cfg, fn() {
    let _ = perform FileSystem.write_bytes("/k", b"val")
    let _ = perform FileSystem.read_bytes("/k")
    let _ = perform Storage.write_file("/s", b"data")
    let _ = perform Storage.read_file("/s")
    let _ = perform SimNet.send("peer", b"hi")
    let _ = perform SimNet.recv("peer")
    true
  })
  ok && rep.ops_count == 6u32
}

fn main() {
  assert run_once(7u64)
}
""",
        )
        wasm_out = os.path.join(td, "sim_cross.wasm")
        r_wasm = run_cmd([SWEAT, "build", wasm_src, "--target", "wasm32", "--no-cache", "-o", wasm_out])
        r_a64 = run_cmd([SWEAT, "check", wasm_src, "--target", "aarch64-linux", "--no-cache"])
        r_mac = run_cmd([SWEAT, "check", wasm_src, "--target", "macos-aarch64", "--no-cache"])
        r_win = run_cmd([SWEAT, "check", wasm_src, "--target", "windows-x64", "--no-cache"])
        check(
            r_wasm.returncode == 0
            and os.path.exists(wasm_out)
            and r_a64.returncode == 0
            and r_mac.returncode == 0
            and r_win.returncode == 0,
            "with_sim_faults builds cleanly for wasm32 and checks cleanly for aarch64-linux/macos-aarch64/windows-x64",
            f"wasm={r_wasm.returncode}({r_wasm.stderr[:250]}) a64={r_a64.returncode} mac={r_mac.returncode} win={r_win.returncode}",
        )

    print(f"\nSUMMARY: {PASS} passed, {FAIL} failed")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
