#!/usr/bin/env python3
"""End-to-end tests for static proof scorecards, continuous proving baselines, and MCP parity.

Covers:
  1. Per-function "Open Traps" scorecard in `sweat check --verify-traps` (human & --json):
     overflow, bounds, div_zero, shift; proved vs residual vs refuted (E1911); exact 1-based
     file:line:col; 100%-proved and 0-trap edge cases; deterministic ordering; --workspace
     deduplication (including -j 2 --incremental).
  2. Continuous proving baseline in `sweat api-check [--contracts] --proofs`:
     --snapshot (compiler version, BLAKE3 source digest, aggregate + per-function counts),
     --check unchanged (rc=0), proof improvement (rc=0, proof_improvements), proof regressions
     (fewer proved traps, more open traps, new refuted trap, broken contract -> rc=1),
     header/flag mismatch & malformed snapshot fail-closed (rc=2), and symlink/clobber safety
     on --snapshot (existing symlink, dangling symlink, source file, sweat.json -> rc=2).
  3. Standalone `sweat-mcp` parity for `sweat_check` and `sweat_gate` with `verify_traps=true`.

Usage:
  python3 tests/test_proof_scorecard.py --compiler ./build/sweat-stage2 --mcp ./build/sweat-mcp
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PASS = 0
FAIL = 0


def check(cond, name, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  PASS: {name}")
    else:
        FAIL += 1
        print(f"  FAIL: {name}")
        if detail:
            print(f"        {detail}")


def run(cmd, cwd=None, env=None, timeout=60):
    return subprocess.run(
        [str(c) for c in cmd],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def write(path: Path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def parse_json_lines(text: str):
    out = []
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("{"):
            out.append(json.loads(s))
    return out


def test_verify_traps_scorecard(compiler: Path, work: Path):
    print("\n=== 1. Per-Function Open Traps Scorecard (`--verify-traps`) ===")
    src = work / "scorecard.swt"
    # Keep line & column positions deterministic and explicit.
    source = """module scorecard
use std.rt (to_int, wrapping_add)

fn proved_all(b: U8, x: Int, d: Int, n: Int, ref a: [Int; 4]) -> Int {
  requires d > 0
  requires n >= 0 && n < 32
  let t1 = to_int(b) + 1
  let t2 = x / d
  let t3 = x >> n
  var s = 0
  for i in 0usize..4usize {
    s = wrapping_add(s, a[i])
  }
  wrapping_add(wrapping_add(t1, t2), wrapping_add(t3, s))
}

fn open_mix(b: U8, x: Int, d: Int, sh: Int, idx: Int, ref a: [Int; 4]) -> Int {
  let ok_add = to_int(b) + 2
  let r_ovf = x + 1
  let r_div = x / d
  let r_sh = x << sh
  let r_bnd = a[idx]
  wrapping_add(wrapping_add(ok_add, r_ovf), wrapping_add(r_div, wrapping_add(r_sh, r_bnd)))
}

fn refuted_mix(x: Int, ref a: [Int; 4]) -> Int {
  let e_ovf = 9223372036854775807 + 1
  let e_div = x / 0
  let e_sh = x << 64
  let e_bnd = a[9]
  wrapping_add(wrapping_add(e_ovf, e_div), wrapping_add(e_sh, e_bnd))
}

fn main() {}
"""
    write(src, source)

    # JSON check
    rj = run([compiler, "check", src, "--verify-traps", "--json"])
    diags = parse_json_lines(rj.stderr)
    e1911 = [d for d in diags if d.get("code") == "E1911"]
    check(rj.returncode == 1 and len(e1911) == 4,
          "verify-traps emits 4 E1911 diagnostics and exits 1",
          f"rc={rj.returncode} e1911={len(e1911)} stderr={rj.stderr}")

    rep = json.loads(rj.stdout)
    traps = rep.get("traps", {})
    check(
        traps.get("proved") == 5
        and traps.get("refuted") == 4
        and traps.get("residual") == 4
        and traps.get("total") == 13,
        "JSON traps aggregate counts match (5 proved, 4 refuted, 4 residual, 13 total)",
        str(traps),
    )

    fns = traps.get("functions", [])
    expected_fns = [
        {"name": "open_mix", "file": str(src), "proved": 1, "refuted": 0, "residual": 4, "total": 5},
        {"name": "proved_all", "file": str(src), "proved": 4, "refuted": 0, "residual": 0, "total": 4},
        {"name": "refuted_mix", "file": str(src), "proved": 0, "refuted": 4, "residual": 0, "total": 4},
    ]
    check(fns == expected_fns,
          "JSON traps.functions has deterministic per-function counts",
          f"got={fns}\nexpected={expected_fns}")

    opens = traps.get("open", [])
    expected_open = [
        {"fn": "open_mix", "kind": "overflow", "status": "residual", "file": str(src), "line": 19, "col": 15},
        {"fn": "open_mix", "kind": "div_zero", "status": "residual", "file": str(src), "line": 20, "col": 15},
        {"fn": "open_mix", "kind": "shift", "status": "residual", "file": str(src), "line": 21, "col": 14},
        {"fn": "open_mix", "kind": "bounds", "status": "residual", "file": str(src), "line": 22, "col": 15},
        {"fn": "refuted_mix", "kind": "overflow", "status": "refuted", "file": str(src), "line": 27, "col": 15},
        {"fn": "refuted_mix", "kind": "div_zero", "status": "refuted", "file": str(src), "line": 28, "col": 15},
        {"fn": "refuted_mix", "kind": "shift", "status": "refuted", "file": str(src), "line": 29, "col": 14},
        {"fn": "refuted_mix", "kind": "bounds", "status": "refuted", "file": str(src), "line": 30, "col": 15},
    ]
    check(opens == expected_open,
          "JSON traps.open reports all 4 kinds with exact 1-based file:line:col",
          f"got={opens}\nexpected={expected_open}")

    # Human check
    rh = run([compiler, "check", src, "--verify-traps", "--human"])
    lines = rh.stdout.splitlines()
    check(
        rh.returncode == 1
        and len(lines) >= 12
        and lines[0] == "contracts: 0 proved, 0 refuted, 2 residual; traps: 5 proved, 4 refuted, 4 residual"
        and lines[1] == "scorecard: 5 of 13 traps proved across 3 functions (8 open in 2 functions)"
        and "  open_mix  1 of 5 proved" in lines
        and f"    overflow  {src}:19:15  (residual)" in lines
        and f"    div_zero  {src}:20:15  (residual)" in lines
        and f"    shift  {src}:21:14  (residual)" in lines
        and f"    bounds  {src}:22:15  (residual)" in lines
        and "  refuted_mix  0 of 4 proved" in lines
        and f"    overflow  {src}:27:15  (refuted)" in lines
        and f"    div_zero  {src}:28:15  (refuted)" in lines
        and f"    shift  {src}:29:14  (refuted)" in lines
        and f"    bounds  {src}:30:15  (refuted)" in lines
        and not any("proved_all" in l for l in lines),
        "human scorecard preserves line 1, prints summary + sorted per-fn open breakdown, omits fully proved fns",
        rh.stdout,
    )

    # 100%-proved file (0 open)
    clean_src = work / "all_proved.swt"
    write(clean_src, """module all_proved
use std.rt (to_int)
fn ok_math(b: U8, x: Int, d: Int) -> Int {
  requires d > 0
  let y = to_int(b) + 1
  x / d
}
fn main() {}
""")
    rc_j = run([compiler, "check", clean_src, "--verify-traps", "--json"])
    rc_h = run([compiler, "check", clean_src, "--verify-traps", "--human"])
    clean_rep = json.loads(rc_j.stdout)
    check(
        rc_j.returncode == 0
        and clean_rep["traps"] == {
            "proved": 2, "refuted": 0, "residual": 0, "total": 2,
            "functions": [{"name": "ok_math", "file": str(clean_src), "proved": 2, "refuted": 0, "residual": 0, "total": 2}],
            "open": [],
        }
        and rc_h.stdout == (
            "contracts: 0 proved, 0 refuted, 1 residual; traps: 2 proved, 0 refuted, 0 residual\n"
            "scorecard: 2 of 2 traps proved across 1 function (0 open)\n"
        ),
        "100%-proved file reports 0 open traps in both JSON and human modes",
        rc_j.stdout + "\n" + rc_h.stdout,
    )

    # Zero-trap file
    empty_src = work / "no_traps.swt"
    write(empty_src, "module no_traps\nfn main() {}\n")
    re_j = run([compiler, "check", empty_src, "--verify-traps", "--json"])
    re_h = run([compiler, "check", empty_src, "--verify-traps", "--human"])
    check(
        re_j.returncode == 0
        and json.loads(re_j.stdout)["traps"] == {
            "proved": 0, "refuted": 0, "residual": 0, "total": 0, "functions": [], "open": []
        }
        and re_h.stdout == "contracts: 0 proved, 0 refuted, 0 residual; traps: 0 proved, 0 refuted, 0 residual\n",
        "zero-trap file keeps compact single-line human output and empty JSON arrays",
        re_j.stdout + "\n" + re_h.stdout,
    )

    # Same-file method/trait/test name disambiguation (Audit #198 Finding 3)
    meth_src = work / "method_disambig.swt"
    write(meth_src, """module method_disambig
use std.rt (to_int)
struct Foo { v: U8 }
struct Bar { v: Int }
trait TraitA { fn go(ref self, x: Int) -> Int }
trait TraitB { fn go(ref self, x: Int) -> Int }
struct S { v: U8 }

impl Foo {
  fn get(ref self) -> Int { to_int(self.v) + 1 }
}
impl Bar {
  fn get(ref self) -> Int { self.v + 1 }
}
impl TraitA for S {
  fn go(ref self, x: Int) -> Int { to_int(self.v) + 2 }
}
impl TraitB for S {
  fn go(ref self, x: Int) -> Int { x + 1 }
}
fn collide(x: Int) -> Int { x + 1 }
test "collide" {
  let y: U8 = 3u8
  let _ = to_int(y) + 1
}
test "" {
  let z: U8 = 4u8
  let _ = to_int(z) + 1
}
fn main() {
  let f = Foo(v: 1u8)
  let b = Bar(v: 2)
  let s = S(v: 3u8)
  let _ = f.get()
  let _ = b.get()
  let _ = TraitA.go(s, 1)
  let _ = TraitB.go(s, 1)
  let _ = collide(1)
}
""")
    rm = run([compiler, "check", meth_src, "--verify-traps", "--json"])
    rm_traps = json.loads(rm.stdout)["traps"]
    rm_names = [f["name"] for f in rm_traps["functions"]]
    check(
        rm.returncode == 0
        and len(rm_names) == len(set(rm_names))
        and "Foo.get" in rm_names and "Bar.get" in rm_names
        and "<S as TraitA>.go" in rm_names and "<S as TraitB>.go" in rm_names
        and "collide" in rm_names and 'test "collide"' in rm_names
        and any(n.startswith("test @L") for n in rm_names),
        "same-file inherent methods, trait impl methods, fns, and tests never collide",
        str(rm_names),
    )


def test_workspace_dedup(compiler: Path, work: Path):
    print("\n=== 2. Workspace Deduplication (`--workspace --verify-traps`) ===")
    ws = work / "trap_ws"
    write(ws / "sweat.json", json.dumps({"workspace": {"members": ["shared", "left", "right"]}}))
    write(ws / "shared/sweat.json", json.dumps({"name": "shared"}))
    write(ws / "left/sweat.json", json.dumps({"name": "left", "dependencies": {"shared": {"path": "../shared"}}}))
    write(ws / "right/sweat.json", json.dumps({"name": "right", "dependencies": {"shared": {"path": "../shared"}}}))

    shared_lib = ws / "shared/src/lib.swt"
    left_lib = ws / "left/src/lib.swt"
    right_lib = ws / "right/src/lib.swt"
    write(shared_lib, """module shared
use std.rt (to_int)
pub fn safe_inc(b: U8) -> Int {
  to_int(b) + 1
}
pub fn open_add(x: Int) -> Int {
  x + 1
}
""")
    write(left_lib, """module left
use shared (safe_inc, open_add)
pub fn left_div(x: Int, d: Int) -> Int {
  let _ = safe_inc(1u8)
  let _ = open_add(x)
  x / d
}
""")
    write(right_lib, """module right
use shared (safe_inc, open_add)
pub fn right_shift(x: Int, n: Int) -> Int {
  requires n >= 0 && n < 32
  let _ = safe_inc(2u8)
  let _ = open_add(x)
  x >> n
}
""")

    rw_j = run([compiler, "check", ws, "--workspace", "-j", "2", "--incremental", "--verify-traps", "--json"])
    rw_h = run([compiler, "check", ws, "--workspace", "--verify-traps", "--human"])
    rep = json.loads(rw_j.stdout)
    traps = rep["traps"]
    # shared.safe_inc (1 proved), shared.open_add (1 residual), left.left_div (1 residual), right.right_shift (1 proved)
    fn_names = [f["name"] for f in traps["functions"]]
    open_fns = [(o["fn"], o["kind"], o["status"]) for o in traps["open"]]
    check(
        rw_j.returncode == 0
        and traps["proved"] == 2 and traps["refuted"] == 0 and traps["residual"] == 2 and traps["total"] == 4
        and sorted(fn_names) == ["left_div", "open_add", "right_shift", "safe_inc"]
        and len(traps["functions"]) == 4
        and sorted(open_fns) == [("left_div", "div_zero", "residual"), ("open_add", "overflow", "residual")]
        and "scorecard: 2 of 4 traps proved across 4 functions (2 open in 2 functions)" in rw_h.stdout,
        "workspace deduplicates shared dependency traps across multiple consumers (JSON & human)",
        f"json={traps}\nhuman={rw_h.stdout}",
    )

    # Add a refuted trap to shared and verify E1911 is emitted only ONCE across left + right + shared.
    write(shared_lib, shared_lib.read_text() + "\npub fn bad_div(x: Int) -> Int {\n  x / 0\n}\n")
    rw_bad = run([compiler, "check", ws, "--workspace", "--verify-traps", "--json"])
    bad_diags = [d for d in parse_json_lines(rw_bad.stderr) if d.get("code") == "E1911"]
    bad_traps = json.loads(rw_bad.stdout)["traps"]
    check(
        rw_bad.returncode == 1
        and len(bad_diags) == 1
        and bad_traps["refuted"] == 1
        and sum(1 for o in bad_traps["open"] if o["fn"] == "bad_div") == 1,
        "workspace emits shared refuted E1911 trap exactly once",
        f"rc={rw_bad.returncode} diags={len(bad_diags)} traps={bad_traps}",
    )


def test_api_check_proofs(compiler: Path, work: Path):
    print("\n=== 3. Continuous Proving Baseline (`sweat api-check --proofs`) ===")
    pkg = work / "proof_pkg"
    lib = pkg / "src/lib.swt"
    write(pkg / "sweat.json", json.dumps({"name": "proof_pkg", "version": "0.1.0", "src": "src"}))

    base_src = """module proof_pkg
pub fn bounded(x: Int) -> Int {
  requires x >= 0
  ensures result >= 0
  x
}
pub fn divide(x: Int, d: Int) -> Int {
  x / d
}
pub fn safe_shift(x: Int, n: Int) -> Int {
  requires n >= 0 && n < 32
  x >> n
}
"""
    write(lib, base_src)
    snap = work / "baseline.api"
    contracts_only_snap = work / "contracts_only.api"
    proofs_only_snap = work / "proofs_only.api"

    # Snapshot with --contracts --proofs
    r_snap = run([compiler, "api-check", pkg, "--contracts", "--proofs", "--snapshot", snap])
    snap_text = snap.read_text(encoding="utf-8") if snap.exists() else ""
    r_stdout = run([compiler, "api-check", pkg, "--contracts", "--proofs"])
    check(
        r_snap.returncode == 0
        and snap_text.startswith("# sweat-api-contracts-proofs-v1\n# proofs\t{")
        and "# fn\t{" in snap_text
        and r_stdout.returncode == 0
        and r_stdout.stdout == snap_text,
        "api-check --contracts --proofs --snapshot writes versioned proof baseline matching stdout",
        f"rc={r_snap.returncode} stderr={r_snap.stderr}\nsnap={snap_text[:400]}",
    )

    # JSON snapshot inspection
    r_json = run([compiler, "api-check", pkg, "--contracts", "--proofs", "--json"])
    j_snap = json.loads(r_json.stdout)
    p_obj = j_snap.get("proofs", {})
    check(
        r_json.returncode == 0
        and bool(p_obj.get("compiler_version"))
        and len(p_obj.get("source_blake3", "")) == 64
        and p_obj.get("contracts", {}).get("proved") == 1
        and p_obj.get("traps", {}).get("proved") == 1
        and p_obj.get("traps", {}).get("residual") == 1
        and len(p_obj.get("functions", [])) == 3,
        "api-check --contracts --proofs --json includes compiler_version, 64-hex BLAKE3, and per-fn counts",
        str(p_obj),
    )

    # Unchanged check -> rc=0, no regressions/improvements
    r_unch_j = run([compiler, "api-check", pkg, "--contracts", "--proofs", "--check", snap, "--json"])
    r_unch_h = run([compiler, "api-check", pkg, "--contracts", "--proofs", "--check", snap])
    unch = json.loads(r_unch_j.stdout)
    check(
        r_unch_j.returncode == 0
        and r_unch_h.returncode == 0
        and not unch["breaking"]
        and unch["contracts_changed"] == []
        and unch["proof_regressions"] == []
        and unch["proof_improvements"] == []
        and unch["proof_baseline"]["source_blake3"] == unch["proof_current"]["source_blake3"]
        and "public API and proofs match baseline" in r_unch_h.stdout,
        "unchanged package passes --check with rc=0 and matching BLAKE3",
        r_unch_j.stdout + r_unch_h.stdout,
    )

    # Proof improvement: guard `divide` with `if d <= 0 { return 0 }` (proves div_zero + MIN/-1, no API/contract edit)
    improved_src = base_src.replace("  x / d\n", "  if d <= 0 { return 0 }\n  x / d\n")
    write(lib, improved_src)
    r_imp_j = run([compiler, "api-check", pkg, "--contracts", "--proofs", "--check", snap, "--json"])
    r_imp_h = run([compiler, "api-check", pkg, "--contracts", "--proofs", "--check", snap])
    imp = json.loads(r_imp_j.stdout)
    check(
        r_imp_j.returncode == 0
        and r_imp_h.returncode == 0
        and imp["proof_regressions"] == []
        and len(imp["proof_improvements"]) == 1
        and imp["proof_improvements"][0]["fn"] == "divide"
        and imp["proof_improvements"][0]["before"]["traps_proved"] == 0
        and imp["proof_improvements"][0]["after"]["traps_proved"] == 1
        and imp["proof_improvements"][0]["after"]["traps_open"] == 0
        and imp["proof_baseline"]["source_blake3"] != imp["proof_current"]["source_blake3"]
        and "[PROOF IMPROVED]" in r_imp_h.stdout,
        "proof improvement exits 0 and reports proof_improvements",
        r_imp_j.stdout + r_imp_h.stdout,
    )

    # Re-snapshot improved state, then test 3 distinct proof regressions (all exit 1!)
    assert run([compiler, "api-check", pkg, "--contracts", "--proofs", "--snapshot", snap]).returncode == 0

    # Regression A: fewer proved traps / more open traps (remove guard in divide)
    write(lib, base_src)
    r_reg1_j = run([compiler, "api-check", pkg, "--contracts", "--proofs", "--check", snap, "--json"])
    r_reg1_h = run([compiler, "api-check", pkg, "--contracts", "--proofs", "--check", snap])
    reg1 = json.loads(r_reg1_j.stdout)
    check(
        r_reg1_j.returncode == 1
        and r_reg1_h.returncode == 1
        and len(reg1["proof_regressions"]) == 1
        and reg1["proof_regressions"][0]["fn"] == "divide"
        and "fewer proved traps" in reg1["proof_regressions"][0]["reason"]
        and "more open traps" in reg1["proof_regressions"][0]["reason"]
        and "[PROOF REGRESSION]" in r_reg1_h.stdout,
        "removing guard triggers proof_regressions (rc=1) with fewer proved / more open traps",
        r_reg1_j.stdout + r_reg1_h.stdout,
    )

    # Regression B: new refuted trap (x / 0)
    write(lib, improved_src.replace("  if d <= 0 { return 0 }\n  x / d\n", "  x / 0\n"))
    r_reg2 = run([compiler, "api-check", pkg, "--contracts", "--proofs", "--check", snap, "--json"])
    reg2 = json.loads(r_reg2.stdout)
    check(
        r_reg2.returncode == 1
        and len(reg2["proof_regressions"]) == 1
        and reg2["proof_regressions"][0]["fn"] == "divide"
        and "new refuted traps" in reg2["proof_regressions"][0]["reason"]
        and reg2["proof_current"]["traps"]["refuted"] == 1,
        "new refuted trap triggers proof_regressions (rc=1)",
        r_reg2.stdout,
    )

    # Regression C: broken contract (ensures result >= 0 refuted by returning -1)
    write(lib, improved_src.replace("  ensures result >= 0\n  x\n", "  ensures result >= 0\n  -1\n"))
    r_reg3 = run([compiler, "api-check", pkg, "--contracts", "--proofs", "--check", snap, "--json"])
    reg3 = json.loads(r_reg3.stdout)
    check(
        r_reg3.returncode == 1
        and len(reg3["proof_regressions"]) == 1
        and reg3["proof_regressions"][0]["fn"] == "bounded"
        and "fewer proved contracts" in reg3["proof_regressions"][0]["reason"]
        and "new refuted contracts" in reg3["proof_regressions"][0]["reason"],
        "refuted contract triggers proof_regressions (rc=1)",
        r_reg3.stdout,
    )

    # Restore improved_src and test standalone --proofs (without --contracts) + flag mismatch + malformed snapshot
    write(lib, improved_src)
    r_po = run([compiler, "api-check", pkg, "--proofs", "--snapshot", proofs_only_snap])
    r_po_chk = run([compiler, "api-check", pkg, "--proofs", "--check", proofs_only_snap, "--json"])
    check(
        r_po.returncode == 0
        and proofs_only_snap.read_text().startswith("# sweat-api-proofs-v1\n")
        and r_po_chk.returncode == 0
        and "contracts_changed" not in json.loads(r_po_chk.stdout),
        "standalone --proofs works without --contracts",
        r_po.stderr + r_po_chk.stdout,
    )

    assert run([compiler, "api-check", pkg, "--contracts", "--snapshot", contracts_only_snap]).returncode == 0
    r_mis1 = run([compiler, "api-check", pkg, "--contracts", "--check", snap])
    r_mis2 = run([compiler, "api-check", pkg, "--contracts", "--proofs", "--check", contracts_only_snap])
    r_mis3 = run([compiler, "api-check", pkg, "--proofs", "--check", contracts_only_snap])
    r_mis4 = run([compiler, "api-check", pkg, "--check", proofs_only_snap])
    bad_snap = work / "malformed.api"
    write(bad_snap, "# sweat-api-proofs-v1\n# proofs\t{broken\n")
    r_mal = run([compiler, "api-check", pkg, "--proofs", "--check", bad_snap])
    check(
        r_mis1.returncode == 2 and "--proofs" in r_mis1.stderr
        and r_mis2.returncode == 2 and "missing proof baseline" in r_mis2.stderr
        and r_mis3.returncode == 2 and "--contracts" in r_mis3.stderr
        and r_mis4.returncode == 2 and "--proofs" in r_mis4.stderr
        and r_mal.returncode == 2 and "invalid proof snapshot" in r_mal.stderr,
        "flag/header mismatch and malformed proof snapshots fail closed with rc=2",
        f"{r_mis1.stderr} | {r_mis2.stderr} | {r_mis3.stderr} | {r_mis4.stderr} | {r_mal.stderr}",
    )

    # Symlink & source/manifest clobber refusal on --snapshot (rc=2)
    victim = work / "victim.txt"
    write(victim, "DO NOT TOUCH\n")
    sym_exist = work / "sym_snap.api"
    sym_exist.symlink_to(victim)
    sym_dangle = work / "dangle_snap.api"
    dangle_target = work / "never_created.api"
    sym_dangle.symlink_to(dangle_target)

    # Ancestor symlink traversals & nonexistent sibling manifest planting (Audit #198 Finding 1)
    outside_dir = work / "outside_dir"
    outside_dir.mkdir()
    outside_secret = outside_dir / "secret.txt"
    write(outside_secret, "SECRET\n")
    (outside_dir / "sub").mkdir()
    sym_dir = work / "sym_dir"
    sym_dir.symlink_to(outside_dir)
    real_sub = work / "real_sub"
    real_sub.mkdir()

    scfg_pkg = work / "scfg_pkg"
    write(scfg_pkg / "sweat.scfg", 'name "scfg_pkg"\nversion "0.1.0"\nsrc "src"\n')
    write(scfg_pkg / "src/lib.swt", "module scfg_pkg\npub fn ok(x: U8) -> Int { std.rt.to_int(x) + 1 }\n")

    r_sym1 = run([compiler, "api-check", pkg, "--contracts", "--proofs", "--snapshot", sym_exist])
    r_sym2 = run([compiler, "api-check", pkg, "--contracts", "--proofs", "--snapshot", sym_dangle])
    r_clob_src = run([compiler, "api-check", pkg, "--contracts", "--proofs", "--snapshot", lib])
    r_clob_man = run([compiler, "api-check", pkg, "--contracts", "--proofs", "--snapshot", pkg / "sweat.json"])
    r_plant_scfg = run([compiler, "api-check", pkg, "--contracts", "--proofs", "--snapshot", pkg / "sweat.scfg"])
    r_plant_json = run([compiler, "api-check", scfg_pkg, "--proofs", "--snapshot", scfg_pkg / "sweat.json"])
    r_anc1 = run([compiler, "api-check", pkg, "--proofs", "--snapshot", sym_dir / "out.api"])
    r_anc2 = run([compiler, "api-check", pkg, "--proofs", "--snapshot", sym_dir / "secret.txt"])
    r_anc3 = run([compiler, "api-check", pkg, "--proofs", "--snapshot", sym_dir / "sub/deep.api"])
    r_anc4 = run([compiler, "api-check", pkg, "--proofs", "--snapshot", real_sub / "../sym_dir/out3.api"])
    r_anc5 = run([compiler, "api-check", pkg, "--proofs", "--snapshot", sym_dir / "../victim.txt"])
    check(
        r_sym1.returncode == 2 and victim.read_text() == "DO NOT TOUCH\n"
        and r_sym2.returncode == 2 and not dangle_target.exists()
        and r_clob_src.returncode == 2 and lib.read_text() == improved_src
        and r_clob_man.returncode == 2 and "proof_pkg" in (pkg / "sweat.json").read_text()
        and r_plant_scfg.returncode == 2 and not (pkg / "sweat.scfg").exists()
        and r_plant_json.returncode == 2 and not (scfg_pkg / "sweat.json").exists()
        and r_anc1.returncode == 2 and not (outside_dir / "out.api").exists()
        and r_anc2.returncode == 2 and outside_secret.read_text() == "SECRET\n"
        and r_anc3.returncode == 2 and not (outside_dir / "sub/deep.api").exists()
        and r_anc4.returncode == 2 and not (outside_dir / "out3.api").exists()
        and r_anc5.returncode == 2 and victim.read_text() == "DO NOT TOUCH\n",
        "--snapshot refuses direct/dangling/ancestor symlinks, source clobber, and sweat.json/sweat.scfg planting (rc=2)",
        f"rcs={(r_sym1.returncode, r_sym2.returncode, r_clob_src.returncode, r_clob_man.returncode, r_plant_scfg.returncode, r_plant_json.returncode, r_anc1.returncode, r_anc2.returncode, r_anc3.returncode, r_anc4.returncode, r_anc5.returncode)}",
    )

    # Crafted/corrupt/truncated/overflow proof snapshots fail closed rc=2 (Audit #198 Finding 2)
    b3_zero = "0" * 64
    crafted_cases = [
        ("u32_ovf_meta", f'# sweat-api-proofs-v1\n# proofs\t{{"compiler_version":"1.2.9","source_blake3":"{b3_zero}","fn_count":0,"contracts":{{"proved":0,"refuted":4294967295,"residual":1,"open":0}},"traps":{{"proved":0,"refuted":0,"residual":0,"open":0,"total":0}}}}\n'),
        ("u32_ovf_fn", f'# sweat-api-proofs-v1\n# proofs\t{{"compiler_version":"1.2.9","source_blake3":"{b3_zero}","fn_count":1,"contracts":{{"proved":0,"refuted":0,"residual":0,"open":0}},"traps":{{"proved":0,"refuted":0,"residual":0,"open":0,"total":0}}}}\n# fn\t{{"name":"f","file":"a.swt","contracts_proved":0,"contracts_refuted":0,"contracts_residual":0,"contracts_open":0,"traps_proved":4294967295,"traps_refuted":1,"traps_residual":0,"traps_open":1,"traps_total":0}}\n'),
        ("truncated_no_fns", f'# sweat-api-proofs-v1\n# proofs\t{{"compiler_version":"1.2.9","source_blake3":"{b3_zero}","fn_count":3,"contracts":{{"proved":1,"refuted":0,"residual":2,"open":2}},"traps":{{"proved":2,"refuted":0,"residual":0,"open":0,"total":2}}}}\n'),
        ("mismatched_totals", f'# sweat-api-proofs-v1\n# proofs\t{{"compiler_version":"1.2.9","source_blake3":"{b3_zero}","fn_count":1,"contracts":{{"proved":0,"refuted":0,"residual":0,"open":0}},"traps":{{"proved":5,"refuted":0,"residual":0,"open":0,"total":5}}}}\n# fn\t{{"name":"f","file":"a.swt","contracts_proved":0,"contracts_refuted":0,"contracts_residual":0,"contracts_open":0,"traps_proved":1,"traps_refuted":0,"traps_residual":0,"traps_open":0,"traps_total":1}}\n'),
        ("hash_garbage", f'# sweat-api-proofs-v1\n# proofs\t{{"compiler_version":"1.2.9","source_blake3":"{b3_zero}","fn_count":0,"contracts":{{"proved":0,"refuted":0,"residual":0,"open":0}},"traps":{{"proved":0,"refuted":0,"residual":0,"open":0,"total":0}}}}\n#garbage\n'),
        ("empty_file", f'# sweat-api-proofs-v1\n# proofs\t{{"compiler_version":"1.2.9","source_blake3":"{b3_zero}","fn_count":1,"contracts":{{"proved":0,"refuted":0,"residual":0,"open":0}},"traps":{{"proved":0,"refuted":0,"residual":0,"open":0,"total":0}}}}\n# fn\t{{"name":"f","file":"","contracts_proved":0,"contracts_refuted":0,"contracts_residual":0,"contracts_open":0,"traps_proved":0,"traps_refuted":0,"traps_residual":0,"traps_open":0,"traps_total":0}}\n'),
        ("extra_key", f'# sweat-api-proofs-v1\n# proofs\t{{"compiler_version":"1.2.9","source_blake3":"{b3_zero}","fn_count":0,"extra":1,"contracts":{{"proved":0,"refuted":0,"residual":0,"open":0}},"traps":{{"proved":0,"refuted":0,"residual":0,"open":0,"total":0}}}}\n'),
        ("nul_ver", f'# sweat-api-proofs-v1\n# proofs\t{{"compiler_version":"\\u0000","source_blake3":"{b3_zero}","fn_count":0,"contracts":{{"proved":0,"refuted":0,"residual":0,"open":0}},"traps":{{"proved":0,"refuted":0,"residual":0,"open":0,"total":0}}}}\n'),
        ("nul_fn_file", f'# sweat-api-proofs-v1\n# proofs\t{{"compiler_version":"1.2.9","source_blake3":"{b3_zero}","fn_count":1,"contracts":{{"proved":0,"refuted":0,"residual":0,"open":0}},"traps":{{"proved":0,"refuted":0,"residual":0,"open":0,"total":0}}}}\n# fn\t{{"name":"f","file":"src/lib.swt\\u0000spoof","contracts_proved":0,"contracts_refuted":0,"contracts_residual":0,"contracts_open":0,"traps_proved":0,"traps_refuted":0,"traps_residual":0,"traps_open":0,"traps_total":0}}\n'),
        ("nul_fn_name", f'# sweat-api-proofs-v1\n# proofs\t{{"compiler_version":"1.2.9","source_blake3":"{b3_zero}","fn_count":1,"contracts":{{"proved":0,"refuted":0,"residual":0,"open":0}},"traps":{{"proved":0,"refuted":0,"residual":0,"open":0,"total":0}}}}\n# fn\t{{"name":"a\\u0000spoof","file":"src/lib.swt","contracts_proved":0,"contracts_refuted":0,"contracts_residual":0,"contracts_open":0,"traps_proved":0,"traps_refuted":0,"traps_residual":0,"traps_open":0,"traps_total":0}}\n'),
    ]
    crafted_ok = True
    crafted_detail = []
    for cname, payload in crafted_cases:
        cf = work / f"crafted_{cname}.api"
        write(cf, payload)
        rc_c = run([compiler, "api-check", pkg, "--proofs", "--check", cf])
        if rc_c.returncode != 2:
            crafted_ok = False
            crafted_detail.append((cname, rc_c.returncode, rc_c.stdout, rc_c.stderr))
    check(crafted_ok, "crafted/overflow/truncated/extra-key proof snapshots fail closed with rc=2 (no crash)", str(crafted_detail))

    # Control-char filename \uXXXX round-trip (Audit #198 Finding 2)
    ctrl_src = work / "ctrl\x07file.swt"
    write(ctrl_src, "module ctrl_m\npub fn f(b: U8) -> Int { std.rt.to_int(b) + 1 }\n")
    ctrl_snap = work / "ctrl.api"
    r_cs1 = run([compiler, "api-check", ctrl_src, "--proofs", "--snapshot", ctrl_snap])
    r_cs2 = run([compiler, "api-check", ctrl_src, "--proofs", "--check", ctrl_snap, "--json"])
    check(r_cs1.returncode == 0 and r_cs2.returncode == 0 and json.loads(r_cs2.stdout)["proof_regressions"] == [],
          "control-char filename \\uXXXX round-trips cleanly through --snapshot and --check",
          f"rc=({r_cs1.returncode},{r_cs2.returncode}) err={r_cs1.stderr}{r_cs2.stderr}")

    # Combined --snapshot and --check, plus empty --snapshot/--check arguments rejected with rc=2 (Audit #198 Finding 6 & #200 Finding 2)
    r_both = run([compiler, "api-check", pkg, "--proofs", "--snapshot", work / "both.api", "--check", proofs_only_snap])
    r_empty_s1 = run([compiler, "api-check", pkg, "--proofs", "--snapshot", ""])
    r_empty_s2 = run([compiler, "api-check", pkg, "--proofs", "--snapshot="])
    r_empty_c1 = run([compiler, "api-check", pkg, "--proofs", "--check", ""])
    r_empty_c2 = run([compiler, "api-check", pkg, "--proofs", "--check="])
    check(
        r_both.returncode == 2 and "cannot be combined" in r_both.stderr
        and r_empty_s1.returncode == 2 and r_empty_s2.returncode == 2
        and r_empty_c1.returncode == 2 and r_empty_c2.returncode == 2,
        "--snapshot/--check combined or given empty path (both forms) fail closed with rc=2",
        f"rcs={(r_both.returncode, r_empty_s1.returncode, r_empty_s2.returncode, r_empty_c1.returncode, r_empty_c2.returncode)}",
    )

    # Same-file method regression hidden by sibling improvement & removed proved private fn (Audit #198 Findings 3 & 4)
    priv_src = work / "priv_regress.swt"
    write(priv_src, """module priv_regress
use std.rt (to_int)
struct Foo { v: U8 }
struct Bar { v: Int }
impl Foo {
  fn get(ref self) -> Int { to_int(self.v) + 1 }
}
impl Bar {
  fn get(ref self) -> Int { self.v + 1 }
}
fn helper(x: Int) -> Int {
  requires x >= 0
  ensures result >= 0
  x
}
pub fn entry(x: Int) -> Int {
  let f = Foo(v: 1u8)
  let b = Bar(v: x)
  if x >= 0 { helper(x) } else { f.get() }
}
""")
    priv_snap = work / "priv.api"
    assert run([compiler, "api-check", priv_src, "--proofs", "--snapshot", priv_snap]).returncode == 0

    # Swap Foo.get (regress 1->0) and Bar.get (improve 0->1): MUST catch Foo.get regression!
    write(priv_src, """module priv_regress
use std.rt (to_int)
struct Foo { v: Int }
struct Bar { v: U8 }
impl Foo {
  fn get(ref self) -> Int { self.v + 1 }
}
impl Bar {
  fn get(ref self) -> Int { to_int(self.v) + 1 }
}
fn helper(x: Int) -> Int {
  requires x >= 0
  ensures result >= 0
  x
}
pub fn entry(x: Int) -> Int {
  let f = Foo(v: x)
  let b = Bar(v: 1u8)
  if x >= 0 { helper(x) } else { f.get() }
}
""")
    r_swap = run([compiler, "api-check", priv_src, "--proofs", "--check", priv_snap, "--json"])
    swap_j = json.loads(r_swap.stdout)
    check(
        r_swap.returncode == 1
        and any(r["fn"] == "Foo.get" for r in swap_j["proof_regressions"])
        and any(i["fn"] == "Bar.get" for i in swap_j["proof_improvements"]),
        "regressing Foo.get while improving Bar.get is caught (no method-name collision)",
        r_swap.stdout,
    )

    # Rename private proved fn helper -> helper2 dropping ensures: MUST catch removed proved fn!
    write(priv_src, """module priv_regress
use std.rt (to_int)
struct Foo { v: U8 }
struct Bar { v: Int }
impl Foo {
  fn get(ref self) -> Int { to_int(self.v) + 1 }
}
impl Bar {
  fn get(ref self) -> Int { self.v + 1 }
}
fn helper2(x: Int) -> Int { x }
pub fn entry(x: Int) -> Int {
  let f = Foo(v: 1u8)
  let b = Bar(v: x)
  if x >= 0 { helper2(x) } else { f.get() }
}
""")
    r_ren = run([compiler, "api-check", priv_src, "--proofs", "--check", priv_snap, "--json"])
    ren_j = json.loads(r_ren.stdout)
    check(
        r_ren.returncode == 1
        and any(r["fn"] == "helper" and "removed function with proved" in r["reason"] for r in ren_j["proof_regressions"]),
        "removing/renaming private proved function triggers proof_regressions (rc=1)",
        r_ren.stdout,
    )

    # Path-dependency invocation invariance + dep manifest clobber refusal (Audit #198 Findings 1 & 5)
    dep_ws = work / "dep_det"
    dep_dir = dep_ws / "dep"
    app_dir = dep_ws / "app"
    write(dep_dir / "sweat.json", json.dumps({"name": "dep", "version": "0.1.0", "src": "src"}))
    write(dep_dir / "src/lib.swt", "module dep\npub fn add1(b: U8) -> Int { std.rt.to_int(b) + 1 }\n")
    write(app_dir / "sweat.json", json.dumps({
        "name": "app", "version": "0.1.0", "src": "src",
        "dependencies": {"dep": {"path": "../dep"}},
    }))
    write(app_dir / "src/lib.swt", "module app\nuse dep (add1)\npub fn run(b: U8) -> Int { add1(b) }\n")

    j_abs = json.loads(run([compiler, "api-check", app_dir, "--proofs", "--json"], cwd=dep_ws).stdout)["proofs"]
    j_rel = json.loads(run([compiler, "api-check", "app", "--proofs", "--json"], cwd=dep_ws).stdout)["proofs"]
    j_dot = json.loads(run([compiler, "api-check", ".", "--proofs", "--json"], cwd=app_dir).stdout)["proofs"]
    dep_snap = work / "dep_app.api"
    assert run([compiler, "api-check", app_dir, "--proofs", "--snapshot", dep_snap], cwd=dep_ws).returncode == 0
    r_dot_chk = run([compiler, "api-check", ".", "--proofs", "--check", dep_snap, "--json"], cwd=app_dir)
    r_dep_man = run([compiler, "api-check", ".", "--proofs", "--snapshot", "../dep/sweat.json"], cwd=app_dir)
    r_dep_scfg = run([compiler, "api-check", ".", "--proofs", "--snapshot", "../dep/sweat.scfg"], cwd=app_dir)
    check(
        j_abs["source_blake3"] == j_rel["source_blake3"] == j_dot["source_blake3"]
        and j_abs["functions"] == j_rel["functions"] == j_dot["functions"]
        and r_dot_chk.returncode == 0 and json.loads(r_dot_chk.stdout)["proof_regressions"] == []
        and r_dep_man.returncode == 2 and "dep" in (dep_dir / "sweat.json").read_text()
        and r_dep_scfg.returncode == 2 and not (dep_dir / "sweat.scfg").exists(),
        "path-dep source_blake3 & # fn files are invocation-path invariant and dep manifests cannot be clobbered",
        f"b3=({j_abs['source_blake3'][:12]},{j_rel['source_blake3'][:12]},{j_dot['source_blake3'][:12]}) rcs=({r_dot_chk.returncode},{r_dep_man.returncode},{r_dep_scfg.returncode})",
    )


def mcp_call(proc, msg):
    proc.stdin.write(json.dumps(msg) + "\n")
    proc.stdin.flush()
    line = proc.stdout.readline()
    assert line, f"MCP closed unexpectedly; stderr={proc.stderr.read()}"
    return json.loads(line)


def test_mcp_verify_traps(compiler: Path, mcp_bin: Path, work: Path):
    print("\n=== 4. MCP Parity (`sweat_check` & `sweat_gate` with `verify_traps`) ===")
    env = dict(os.environ)
    env["SWEAT_BIN"] = str(compiler)
    env["SWEAT_MCP_ROOT"] = str(work)
    env.pop("SWEAT_MCP_EXEC", None)
    env.pop("SWEAT_MCP_READ_ONLY", None)

    proc = subprocess.Popen(
        [str(mcp_bin)],
        cwd=str(work),
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        init = mcp_call(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert "result" in init, init
        tools = mcp_call(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})["result"]["tools"]
        props = {t["name"]: t["inputSchema"]["properties"] for t in tools}
        check(
            props["sweat_check"]["verify_traps"]["type"] == "boolean"
            and props["sweat_gate"]["verify_traps"]["type"] == "boolean",
            "MCP schema exposes boolean verify_traps on sweat_check and sweat_gate",
        )

        # Inline sweat_check with verify_traps=True
        ok_src = """module mcp_traps
fn safe_div(x: Int, d: Int) -> Int {
  requires d > 0
  x / d
}
fn open_shift(x: Int, n: Int) -> Int {
  x << n
}
fn main() {
  let _ = safe_div(8, 2)
  let _ = open_shift(1, 2)
}
"""
        r_chk = mcp_call(proc, {
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "sweat_check", "arguments": {"source": ok_src, "verify_traps": True}},
        })["result"]
        body = json.loads(r_chk["content"][0]["text"])
        check(
            not r_chk["isError"]
            and body["ok"]
            and body["traps"]["proved"] == 1
            and body["traps"]["refuted"] == 0
            and body["traps"]["residual"] == 1
            and body["traps"]["total"] == 2
            and len(body["traps"]["functions"]) == 2
            and body["traps"]["open"][0]["fn"] == "open_shift"
            and body["traps"]["open"][0]["kind"] == "shift",
            "MCP sweat_check verify_traps returns full per-function open-traps scorecard",
            str(body),
        )

        # File sweat_gate with verify_traps=True (clean pass)
        f_ok = work / "mcp_ok.swt"
        write(f_ok, ok_src)
        r_gate = mcp_call(proc, {
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "sweat_gate", "arguments": {"path": f_ok.name, "verify_traps": True}},
        })["result"]
        gbody = json.loads(r_gate["content"][0]["text"])
        check(
            not r_gate["isError"]
            and gbody["ok"]
            and gbody["stages"]["check"]["traps"] == {"proved": 1, "refuted": 0, "residual": 1, "total": 2},
            "MCP sweat_gate verify_traps passes clean package with summarized traps scorecard",
            str(gbody),
        )

        # Refuted E1911 fails both sweat_check and sweat_gate
        f_bad = work / "mcp_bad.swt"
        write(f_bad, "module mcp_bad\nfn boom(x: Int) -> Int { x / 0 }\nfn main() {}\n")
        r_chk_bad = mcp_call(proc, {
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {"name": "sweat_check", "arguments": {"path": f_bad.name, "verify_traps": True}},
        })["result"]
        bbody = json.loads(r_chk_bad["content"][0]["text"])
        check(
            r_chk_bad["isError"]
            and not bbody["ok"]
            and bbody["traps"]["refuted"] == 1
            and any(d.get("code") == "E1911" for d in bbody["diagnostics"]),
            "MCP sweat_check verify_traps fails on E1911",
            str(bbody),
        )

        r_gate_bad = mcp_call(proc, {
            "jsonrpc": "2.0", "id": 6, "method": "tools/call",
            "params": {"name": "sweat_gate", "arguments": {"path": f_bad.name, "verify_traps": True}},
        })["result"]
        gb_body = json.loads(r_gate_bad["content"][0]["text"])
        check(
            not gb_body["ok"]
            and not gb_body["stages"]["check"]["ok"]
            and gb_body["stages"]["check"]["traps"]["refuted"] == 1
            and "E1911" in gb_body["stages"]["check"]["diagnostics"]
            and set(gb_body["stages"]) == {"check"},
            "MCP sweat_gate verify_traps stops at check stage on E1911",
            str(gb_body),
        )

        # Mistyped verify_traps rejected
        r_type = mcp_call(proc, {
            "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": {"name": "sweat_check", "arguments": {"path": f_ok.name, "verify_traps": "true"}},
        })["result"]
        check(r_type["isError"], "MCP sweat_check rejects non-boolean verify_traps", str(r_type))
    finally:
        proc.stdin.close()
        proc.wait(timeout=10)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    ap.add_argument("--mcp", default=str(ROOT / "build" / "sweat-mcp"))
    args = ap.parse_args()
    compiler = Path(args.compiler).resolve()
    mcp_bin = Path(args.mcp).resolve()
    assert compiler.is_file(), f"compiler not found: {compiler}"
    assert mcp_bin.is_file(), f"sweat-mcp not found: {mcp_bin}"

    with tempfile.TemporaryDirectory(prefix="sweat_proof_scorecard_") as td:
        work = Path(td)
        test_verify_traps_scorecard(compiler, work)
        test_workspace_dedup(compiler, work)
        test_api_check_proofs(compiler, work)
        test_mcp_verify_traps(compiler, mcp_bin, work)

    print(f"\nPROOF_SCORECARD SUMMARY: {PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
