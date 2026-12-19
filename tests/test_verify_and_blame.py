#!/usr/bin/env python3
"""End-to-end tests for Tier 1/2 agent-language features:
- api-check authority/effect diffing (effect_widened / effect_narrowed)
- safety-audit proved_safe vs trusted assumption ledger & `sweat review`
- structured runtime contract blame ([E2008] blame=caller, [E2009] blame=callee)
- pure-Sweat linear-integer contract verifier (`--verify-contracts`, E1910, proved elision)
- `@deterministic` (E1902), `L2218` unused effect, `L2223` literal-provenance SQL
- `sweat query similar` AST-shape clone detection
- `sweat test --deny-ambient-io` (E1903) and `@allow_ambient_io`
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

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


def run(cmd, cwd=None):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)


def write(path: Path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="./build/sweat-stage2")
    args = ap.parse_args()
    sw = str(Path(args.compiler).resolve())
    qemu = shutil.which("qemu-aarch64-static") or "/usr/bin/qemu-aarch64-static"

    with tempfile.TemporaryDirectory(prefix="sweat_tier12_") as td:
        root = Path(td)

        # 1. api-check effect diffing
        print("\n[1] api-check effect diffing")
        api_src = root / "api.swt"
        snap = root / "api.snap"
        write(api_src, "module api\npub fn compute(x: Int) -> Int { x + 1 }\npub fn fetch() io -> Int { 1 }\n")
        r = run([sw, "api-check", str(api_src), "--snapshot", str(snap)])
        check(r.returncode == 0, "snapshot created", r.stderr)

        write(
            api_src,
            "module api\npub fn compute(x: Int) io -> Int { x + 1 }\npub fn fetch() -> Int { 1 }\n",
        )
        r = run([sw, "api-check", str(api_src), "--check", str(snap), "--json"])
        j = json.loads(r.stdout)
        check(
            r.returncode == 1
            and j["breaking"] is True
            and len(j["effect_widened"]) == 1
            and "io" in j["effect_widened"][0]["added"]
            and len(j["effect_narrowed"]) == 1
            and "io" in j["effect_narrowed"][0]["removed"]
            and j["removed"] == []
            and j["added"] == [],
            "detects effect_widened (breaking) and effect_narrowed (non-breaking)",
            r.stdout + r.stderr,
        )

        # 2. safety-audit ledger + sweat review
        print("\n[2] safety-audit ledger + sweat review")
        rev_src = root / "rev.swt"
        write(
            rev_src,
            "module rev\n"
            "@deterministic\n"
            "pub fn clamp_pos(x: Int) -> Int {\n"
            "  requires x >= 0\n"
            "  ensures result >= 0\n"
            "  x\n"
            "}\n"
            "@realtime_assume\n"
            "pub fn rt_helper() -> Int { 7 }\n",
        )
        r = run([sw, "safety-audit", str(rev_src), "--json"])
        aj = json.loads(r.stdout)
        check(
            r.returncode == 0
            and aj["ledger"]["proved_count"] >= 1
            and aj["ledger"]["trusted_count"] >= 1
            and any(e["kind"] == "deterministic" for e in aj["ledger"]["proved_safe"])
            and any(e["kind"] == "realtime_assume" for e in aj["ledger"]["trusted"]),
            "safety-audit populates proved_safe and trusted assumption ledger",
            r.stdout + r.stderr,
        )
        r = run([sw, "review", str(rev_src), "--json"])
        rj = json.loads(r.stdout)
        check(
            r.returncode == 0
            and rj["public_fns"] == 2
            and rj["contracts"] == 2
            and rj["ledger"]["proved_count"] >= 1
            and rj["ledger"]["trusted_count"] >= 1,
            "sweat review combines API, effects, contracts, and assumption ledger",
            r.stdout + r.stderr,
        )

        # 3. Runtime contract blame (E2008 caller / E2009 callee) on x86-64 (+ AArch64 if qemu available)
        print("\n[3] Runtime contract blame [E2008] / [E2009]")
        req_src = root / "req_fail.swt"
        write(
            req_src,
            "module req_fail\n"
            "fn need_pos(x: Int) -> Int {\n"
            "  requires x > 0\n"
            "  x\n"
            "}\n"
            "fn main() io -> Unit {\n"
            "  let a = -3\n"
            "  var b = a\n"
            "  b = b - 1\n"
            "  let _ = need_pos(b)\n"
            "}\n",
        )
        req_bin = root / "req_fail"
        rc = run([sw, "build", str(req_src), "-o", str(req_bin), "--human"])
        check(rc.returncode == 0, "builds req_fail x86-64", rc.stderr)
        rr = run([str(req_bin)])
        check(
            rr.returncode != 0 and "[E2008]" in rr.stderr and "blame=caller" in rr.stderr,
            "requires violation prints [E2008] blame=caller on x86-64",
            rr.stderr,
        )

        ens_src = root / "ens_fail.swt"
        write(
            ens_src,
            "module ens_fail\n"
            "fn bad_abs(x: Int) -> Int {\n"
            "  ensures result >= 0\n"
            "  var y = x\n"
            "  y = y - 1\n"
            "  y\n"
            "}\n"
            "fn main() io -> Unit {\n"
            "  let _ = bad_abs(-2)\n"
            "}\n",
        )
        ens_bin = root / "ens_fail"
        rc = run([sw, "build", str(ens_src), "-o", str(ens_bin), "--human"])
        check(rc.returncode == 0, "builds ens_fail x86-64", rc.stderr)
        rr = run([str(ens_bin)])
        check(
            rr.returncode != 0 and "[E2009]" in rr.stderr and "blame=callee" in rr.stderr,
            "ensures violation prints [E2009] blame=callee on x86-64",
            rr.stderr,
        )

        if os.path.isfile(qemu):
            req_a64 = root / "req_fail_a64"
            rc = run([sw, "build", str(req_src), "--target", "aarch64-linux", "-o", str(req_a64), "--human"])
            check(rc.returncode == 0, "builds req_fail aarch64", rc.stderr)
            rr = run([qemu, str(req_a64)])
            check(
                rr.returncode != 0 and "[E2008]" in rr.stderr and "blame=caller" in rr.stderr,
                "requires violation prints [E2008] blame=caller on AArch64",
                rr.stderr,
            )

        # 4. Pure-Sweat contract verifier (--verify-contracts, E1910, proved elision)
        print("\n[4] Contract verifier (--verify-contracts & E1910)")
        cv_src = root / "cv.swt"
        write(
            cv_src,
            "module cv\n"
            "fn ok_inc(x: U8) -> Int {\n"
            "  requires x >= 0u8\n"
            "  ensures result >= 1\n"
            "  std.rt.to_int(x) + 1\n"
            "}\n"
            "fn pct(x: Int) -> Int {\n"
            "  requires x >= 0 && x <= 100\n"
            "  x\n"
            "}\n"
            "fn bad_call() -> Int {\n"
            "  pct(-5)\n"
            "}\n",
        )
        r = run([sw, "check", str(cv_src), "--verify-contracts", "--json"])
        cvj = json.loads(r.stdout)
        check(
            r.returncode == 1
            and cvj["proved"] >= 1
            and cvj["refuted"] >= 1
            and "E1910" in r.stderr
            and "blame=caller" in r.stderr,
            "--verify-contracts proves valid clause, refutes pct(-5) with E1910 blame=caller",
            r.stdout + r.stderr,
        )

        # Proved-clause elision produces no [E2008]/[E2009] trap string in binary
        el_src = root / "elide.swt"
        write(
            el_src,
            "module elide\n"
            "fn always_pos(x: Int) -> Int {\n"
            "  requires x >= 0\n"
            "  ensures result >= 0\n"
            "  x + 1\n"
            "}\n"
            "fn main() -> Unit { let _ = always_pos(5) }\n",
        )
        el_bin = root / "elide_bin"
        r = run([sw, "build", str(el_src), "--release", "--strip", "-o", str(el_bin), "--human"])
        check(r.returncode == 0, "builds elide_bin", r.stderr)
        raw = el_bin.read_bytes()
        check(b"E2009" not in raw, "proved ensures clause is elided from binary", f"size={len(raw)}")

        # 5. @deterministic (E1902)
        print("\n[5] @deterministic (E1902)")
        det_bad = root / "det_bad.swt"
        write(
            det_bad,
            "module det_bad\n"
            "use std.io (println)\n"
            "@deterministic\n"
            "fn bad_det() io -> Unit {\n"
            "  println(\"hi\")\n"
            "}\n"
            "fn main() io -> Unit { bad_det() }\n",
        )
        r = run([sw, "check", str(det_bad), "--json"])
        check(r.returncode == 1 and "E1902" in r.stderr, "@deterministic rejects io with E1902", r.stderr)

        det_ok = root / "det_ok.swt"
        write(
            det_ok,
            "module det_ok\n"
            "@deterministic\n"
            "fn pure_add(a: Int, b: Int) -> Int { a + b }\n"
            "fn main() -> Unit { let _ = pure_add(2, 3) }\n",
        )
        r = run([sw, "check", str(det_ok), "--human"])
        check(r.returncode == 0, "@deterministic accepts pure function", r.stderr)

        # 6. L2218 unused effect lint
        print("\n[6] L2218 unused declared effect lint")
        ue_src = root / "ue.swt"
        write(ue_src, "module ue\npub fn add(a: Int, b: Int) io -> Int { a + b }\n")
        r = run([sw, "lint", str(ue_src), "--json"])
        check(r.returncode == 0 and "L2218" in r.stderr, "sweat lint flags unused io effect with L2218", r.stderr)
        r = run([sw, "check", str(ue_src), "--human"])
        check(r.returncode == 0 and "L2218" not in r.stderr, "default sweat check does not emit L2218", r.stderr)

        # 7. L2223 literal-provenance SQL lint
        print("\n[7] L2223 literal-provenance SQL lint")
        sql_src = root / "sql_bad.swt"
        write(
            sql_src,
            "module sql_bad\n"
            "use std.sqlite (Db)\n"
            "fn bad(ref db: Db, name: String) io -> Unit {\n"
            "  let q = \"SELECT * FROM t WHERE name = '\" + name + \"'\"\n"
            "  let _ = db.exec(q)\n"
            "}\n"
            "fn good(ref db: Db) io -> Unit {\n"
            "  let _ = db.exec(\"SELECT 1\")\n"
            "}\n",
        )
        r = run([sw, "lint", str(sql_src), "--strict-security", "--json"])
        check(
            "L2223" in r.stderr and r.stderr.count("L2223") == 1,
            "L2223 flags dynamic SQL once and permits literal SQL",
            r.stderr,
        )

        # 8. sweat query similar
        print("\n[8] sweat query similar")
        sim_src = root / "sim.swt"
        write(
            sim_src,
            "module sim\n"
            "fn add_one(x: Int) -> Int { x + 1 }\n"
            "fn bump(y: Int) -> Int { y + 99 }\n"
            "fn mul_two(z: Int) -> Int { z * 2 }\n",
        )
        r = run([sw, "query", "similar", str(sim_src)])
        sj = json.loads(r.stdout)
        check(
            r.returncode == 0
            and len(sj["clusters"]) == 1
            and sj["clusters"][0]["count"] == 2
            and {f["name"] for f in sj["clusters"][0]["functions"]} == {"add_one", "bump"},
            "sweat query similar clusters renamed/re-literalized clones",
            r.stdout + r.stderr,
        )

        # 9. sweat test --deny-ambient-io
        print("\n[9] sweat test --deny-ambient-io (E1903)")
        t_bad = root / "t_bad.swt"
        write(
            t_bad,
            "module t_bad\n"
            "use std.io (println)\n"
            "test \"prints\" {\n"
            "  println(\"ambient\")\n"
            "}\n",
        )
        r = run([sw, "test", str(t_bad), "--deny-ambient-io", "--json"])
        check(
            r.returncode == 1 and "E1903" in r.stderr and "with_mock_caps" in r.stderr,
            "--deny-ambient-io rejects ambient io with E1903 and with_mock_caps hint",
            r.stderr,
        )
        t_ok = root / "t_ok.swt"
        write(
            t_ok,
            "module t_ok\n"
            "use std.io (println)\n"
            "@allow_ambient_io\n"
            "test \"allowed\" {\n"
            "  println(\"ok\")\n"
            "}\n"
            "test \"pure\" {\n"
            "  assert(2 + 2 == 4)\n"
            "}\n",
        )
        r = run([sw, "test", str(t_ok), "--deny-ambient-io", "--json"])
        check(
            r.returncode == 0 and "E1903" not in r.stderr,
            "@allow_ambient_io opts a test out while pure tests pass",
            r.stdout + r.stderr,
        )

    print(f"\nTOTAL: {PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
