#!/usr/bin/env python3
"""End-to-end tests for transactional `sweat fix --verify`, `--verify-contracts`,
`--verify-test`, `--strict-security`, `--format`, multi-edit diagnostics (`diag_emit_multi_fix`),
expanded `typo.swt` stdlib/workspace auto-import & import merging, and MCP `sweat_fix` parity.
"""

import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWEAT = os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2"))
MCP = os.environ.get("SWEAT_MCP_BIN", os.path.join(ROOT, "build", "sweat-mcp"))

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


def parse_jsonl(txt):
    out = []
    for line in txt.splitlines():
        line = line.strip()
        if line.startswith("{"):
            out.append(json.loads(line))
    return out


def test_fix_verify_and_gates(td):
    print("=== 1. Transactional `sweat fix --verify`, `--format`, `--verify-contracts`, `--verify-test` ===")

    # 1a. Multi-pass in-memory fix + --verify + --format
    f1 = os.path.join(td, "verify_ok.swt")
    write_text(
        f1,
        """module verify_ok

fn main() -> Unit {
  let x = 1;
  println("hi=" + String.from_int(x))
}
""",
    )
    r1 = run_cmd([SWEAT, "fix", f1, "--verify", "--format", "--json"])
    j1 = json.loads(r1.stdout) if r1.stdout.strip().startswith("{") else {}
    s1 = open(f1, encoding="utf-8").read()
    check(
        r1.returncode == 0
        and j1.get("verified") is True
        and j1.get("passes", 0) >= 2
        and j1.get("reverted") == []
        and j1.get("remaining_errors") == 0
        and "use std.io (println)" in s1
        and "fn main() io -> Unit" in s1
        and "let x = 1;" not in s1,
        "sweat fix --verify --format repairs multi-pass in memory, formats, and publishes atomically",
        r1.stdout + r1.stderr + "\n--- SRC ---\n" + s1,
    )

    # 1b. --verify-contracts: PASSES when contract is proved, ABORTS write when contract is refuted!
    f_cpass = os.path.join(td, "contract_pass.swt")
    write_text(
        f_cpass,
        """module contract_pass

fn inc_pos(x: Int) -> Int {
  requires x >= 0
  ensures result > 0
  x + 1
}

fn main() -> Unit {
  println(String.from_int(inc_pos(4)))
}
""",
    )
    rcp = run_cmd([SWEAT, "fix", f_cpass, "--verify", "--verify-contracts", "--json"])
    jcp = json.loads(rcp.stdout) if rcp.stdout.strip().startswith("{") else {}
    check(
        rcp.returncode == 0
        and jcp.get("verified") is True
        and jcp.get("contracts_refuted") == 0
        and jcp.get("files_modified") == 1,
        "sweat fix --verify-contracts writes atomically when contracts hold",
        rcp.stdout + rcp.stderr,
    )

    f_cfail = os.path.join(td, "contract_fail.swt")
    orig_cfail = """module contract_fail

fn bad_pos(x: Int) -> Int {
  requires x >= 0
  ensures result > 10
  0
}

fn main() -> Unit {
  println(String.from_int(bad_pos(1)))
}
"""
    write_text(f_cfail, orig_cfail)
    rcf = run_cmd([SWEAT, "fix", f_cfail, "--verify", "--verify-contracts", "--json"])
    jcf = json.loads(rcf.stdout) if rcf.stdout.strip().startswith("{") else {}
    check(
        rcf.returncode != 0
        and jcf.get("verified") is False
        and jcf.get("contracts_refuted", 0) >= 1
        and jcf.get("files_modified") == 0
        and open(f_cfail, encoding="utf-8").read() == orig_cfail,
        "sweat fix --verify-contracts ABORTS write and leaves disk untouched when contract is refuted",
        rcf.stdout + rcf.stderr,
    )

    # 1c. --verify-test: PASSES when unit tests pass, ABORTS write when unit test fails!
    f_tpass = os.path.join(td, "test_pass.swt")
    write_text(
        f_tpass,
        """module test_pass

fn add_one(x: Int) -> Int { x + 1 }

fn main() -> Unit {
  println(String.from_int(add_one(1)))
}

test "add_one_works" {
  assert add_one(2) == 3
}
""",
    )
    rtp = run_cmd([SWEAT, "fix", f_tpass, "--verify", "--verify-test", "--json"])
    jtp = json.loads(rtp.stdout) if rtp.stdout.strip().startswith("{") else {}
    check(
        rtp.returncode == 0
        and jtp.get("verified") is True
        and jtp.get("files_modified") == 1,
        "sweat fix --verify-test runs tests in memory and publishes when tests pass",
        rtp.stdout + rtp.stderr,
    )

    f_tfail = os.path.join(td, "test_fail.swt")
    orig_tfail = """module test_fail

fn add_one(x: Int) -> Int { x + 1 }

fn main() -> Unit {
  println(String.from_int(add_one(1)))
}

test "broken_assertion" {
  assert add_one(2) == 999
}
"""
    write_text(f_tfail, orig_tfail)
    rtf = run_cmd([SWEAT, "fix", f_tfail, "--verify", "--verify-test", "--json"])
    jtf = json.loads(rtf.stdout) if rtf.stdout.strip().startswith("{") else {}
    check(
        rtf.returncode != 0
        and jtf.get("verified") is False
        and jtf.get("files_modified") == 0
        and open(f_tfail, encoding="utf-8").read() == orig_tfail,
        "sweat fix --verify-test ABORTS write and leaves disk untouched when a test fails",
        rtf.stdout + rtf.stderr,
    )

    # 1d. --strict-security activates security lints cleanly & atomic publish leaves 0 staging dirs
    sec_dir = os.path.join(td, "sec_clean")
    os.makedirs(sec_dir, exist_ok=True)
    f_sec = os.path.join(sec_dir, "sec_lint.swt")
    write_text(
        f_sec,
        """module sec_lint

use std.fs (read_to_string)

fn main() -> Unit {
  let _ = read_to_string("a.txt")
}
""",
    )
    rsec = run_cmd([SWEAT, "fix", f_sec, "--verify", "--strict-security", "--json"])
    jsec = json.loads(rsec.stdout) if rsec.stdout.strip().startswith("{") else {}
    leftover = [e for e in os.listdir(sec_dir) if e != "sec_lint.swt"]
    check(
        rsec.returncode == 0
        and jsec.get("verified") is True
        and jsec.get("files_modified") == 1
        and any(d.get("code") == "L2220" for d in jsec.get("unfixed_diagnostics", []))
        and len(leftover) == 0,
        "sweat fix --verify --strict-security reports L2220, fixes io atomically, and leaves 0 temp artifacts",
        rsec.stdout + rsec.stderr + f" leftover={leftover}",
    )


def test_typo_imports_and_multiedit(td):
    print("\n=== 2. Expanded `typo.swt` Stdlib/Workspace Imports, Merge & Multi-Edit Diagnostics ===")

    # 2a. Stdlib auto-import for new std.safe, std.zeroize, std.resilience + import merging!
    f_std = os.path.join(td, "auto_std.swt")
    write_text(
        f_std,
        """module auto_std

use std.safe (SafeHtml)

fn main() -> Unit {
  let _ = SafeHtml.escape("ok")
  let _ = SafeUrl.verify_ip("1.1.1.1")
  let _ = RestartBudget.new(3usize, 1000u64)
  let _ = SecretString.from_string("pw")
}
""",
    )
    rstd = run_cmd([SWEAT, "fix", f_std, "--verify", "--json"])
    jstd = json.loads(rstd.stdout) if rstd.stdout.strip().startswith("{") else {}
    s_std = open(f_std, encoding="utf-8").read()
    check(
        rstd.returncode == 0
        and jstd.get("verified") is True
        and jstd.get("remaining_errors") == 0
        and s_std.count("use std.safe") == 1
        and "use std.safe (SafeHtml, SafeUrl)" in s_std
        and "use std.resilience (RestartBudget)" in s_std
        and "use std.zeroize (SecretString)" in s_std,
        "typo.swt merges `SafeUrl` into existing `use std.safe (...)` and auto-imports `RestartBudget` + `SecretString`",
        rstd.stdout + rstd.stderr + "\n--- SRC ---\n" + s_std,
    )

    # 2b. Workspace public symbol auto-import AND atomic 2-edit multi-fix (import + rename)!
    pkg = os.path.join(td, "ws_typo_pkg")
    write_text(
        os.path.join(pkg, "sweat.json"),
        json.dumps({"name": "ws_typo_pkg", "version": "0.1.0", "src": "src"}),
    )
    write_text(
        os.path.join(pkg, "src", "util.swt"),
        """module ws_typo_pkg.util

pub fn compute_checksum(n: Int) -> Int {
  n * 7 + 3
}

pub fn format_badge(n: Int) -> String {
  "B" + String.from_int(n)
}
""",
    )
    main_f = os.path.join(pkg, "src", "main.swt")
    write_text(
        main_f,
        """module ws_typo_pkg.main

use std.io (println)
use ws_typo_pkg.util (format_badge)

fn main() io -> Unit {
  let a = compute_checksm(5)
  println(format_badge(a))
}
""",
    )
    # Check JSON diagnostic emits a single fix with 2 atomic edits (merge import + rename typo!)
    rchk = run_cmd([SWEAT, "check", pkg, "--json"])
    ds = parse_jsonl(rchk.stderr)
    multi_d = next((d for d in ds if d.get("code") == "E0401" and d.get("fixes")), None)
    check(
        multi_d is not None
        and len(multi_d["fixes"][0]["edits"]) == 2
        and multi_d["fixes"][0]["is_machine_applicable"] is True,
        "diag_emit_multi_fix emits atomic 2-edit fix (import merge + typo rename) in JSON diagnostics",
        repr(multi_d),
    )

    rfix = run_cmd([SWEAT, "fix", pkg, "--verify", "--json"])
    jfix = json.loads(rfix.stdout) if rfix.stdout.strip().startswith("{") else {}
    s_main = open(main_f, encoding="utf-8").read()
    check(
        rfix.returncode == 0
        and jfix.get("verified") is True
        and jfix.get("remaining_errors") == 0
        and "use ws_typo_pkg.util (format_badge, compute_checksum)" in s_main
        and "compute_checksum(5)" in s_main,
        "sweat fix --verify applies 2-edit workspace import-merge + rename cleanly",
        rfix.stdout + rfix.stderr + "\n--- MAIN ---\n" + s_main,
    )

    # 2c. Regression for bisect stale-offset bug (#78 #4): multiple offset-shifting edits
    # (inserting `use std.io (println)` at line 2 + mutating `let x` -> `var x` later in file)
    # alongside a regressing fix (`Router` -> `use std.web` when std.web isn't wired on this branch)
    # must NOT corrupt `let->var` with stale byte offsets or emit duplicate `reverted[]` entries.
    f_bis = os.path.join(td, "bisect_offsets.swt")
    write_text(
        f_bis,
        """module bisect_offsets

fn main() io -> Unit {
  let x = 1
  x = 2
  println(String.from_int(x))
  let _ = Router
}
""",
    )
    rbis = run_cmd([SWEAT, "fix", f_bis, "--verify", "--json"])
    jbis = json.loads(rbis.stdout) if rbis.stdout.strip().startswith("{") else {}
    s_bis = open(f_bis, encoding="utf-8").read()
    rev_keys = [(r["file"], r["code"], r["title"]) for r in jbis.get("reverted", [])]
    check(
        jbis.get("verified") is True
        and len(rev_keys) == len(set(rev_keys))
        and "use std.io (println)" in s_bis
        and "var x = 1" in s_bis
        and "var x = 1\n  x = 2" in s_bis,
        "sweat fix --verify bisects against snap_datas without stale-offset corruption or duplicate reverted[]",
        rbis.stdout + rbis.stderr + "\n--- SRC ---\n" + s_bis,
    )


def test_mcp_fix_parity(td):
    print("\n=== 3. MCP `sweat_fix` Parity (`plan`, `include_medium`, `strict_security`, `verify`, `verify_contracts`, `format`) ===")
    if not os.path.isfile(MCP):
        check(False, f"sweat-mcp binary exists at {MCP}")
        return

    env = os.environ.copy()
    env["SWEAT_BIN"] = SWEAT
    env["SWEAT_MCP_ROOT"] = td
    proc = subprocess.Popen(
        [MCP],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    try:
        def rpc(obj):
            proc.stdin.write((json.dumps(obj) + "\n").encode("utf-8"))
            proc.stdin.flush()
            return json.loads(proc.stdout.readline().decode("utf-8"))

        _ = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        tools_r = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        fix_tool = next(t for t in tools_r["result"]["tools"] if t["name"] == "sweat_fix")
        props = fix_tool["inputSchema"]["properties"]
        expected_flags = ("plan", "include_medium", "strict_security", "verify", "verify_contracts", "format")
        check(
            all(props.get(k, {}).get("type") == "boolean" for k in expected_flags),
            "MCP sweat_fix schema exposes all new boolean flags",
            str(list(props.keys())),
        )

        mcp_f = os.path.join(td, "mcp_fix_sample.swt")
        orig = "module mcp_fix_sample\nfn main() -> Unit {\n  println(\"ok\")\n}\n"
        write_text(mcp_f, orig)

        # plan=True returns plan and does not touch disk
        rp = rpc({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "sweat_fix", "arguments": {"path": mcp_f, "plan": True, "verify": True}},
        })
        rp_j = json.loads(rp["result"]["content"][0]["text"])
        check(
            not rp["result"]["isError"]
            and rp_j["dry_run"] is True
            and "plan" in rp_j
            and open(mcp_f, encoding="utf-8").read() == orig,
            "MCP sweat_fix(plan=true, verify=true) returns graded plan without modifying file",
            repr(rp),
        )

        # apply=True + verify=True + strict_security=True + format=True applies cleanly
        ra = rpc({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {
                "name": "sweat_fix",
                "arguments": {
                    "path": mcp_f,
                    "apply": True,
                    "verify": True,
                    "strict_security": True,
                    "include_medium": True,
                    "verify_contracts": True,
                    "format": True,
                },
            },
        })
        ra_j = json.loads(ra["result"]["content"][0]["text"])
        check(
            not ra["result"]["isError"]
            and ra_j["dry_run"] is False
            and ra_j["verified"] is True
            and ra_j["remaining_errors"] == 0
            and "use std.io (println)" in open(mcp_f, encoding="utf-8").read(),
            "MCP sweat_fix applies verified, contract-checked, formatted edits cleanly",
            repr(ra),
        )

        # Invalid non-boolean flag rejected
        rbad = rpc({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {"name": "sweat_fix", "arguments": {"path": mcp_f, "verify": "yes"}},
        })
        check(rbad["result"]["isError"] is True, "MCP sweat_fix rejects non-boolean `verify` argument", repr(rbad))
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def main():
    with tempfile.TemporaryDirectory(prefix="sweat_fix_verify_") as td:
        test_fix_verify_and_gates(td)
        test_typo_imports_and_multiedit(td)
        test_mcp_fix_parity(td)
    print(f"\nSUMMARY: {PASS} passed, {FAIL} failed")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
