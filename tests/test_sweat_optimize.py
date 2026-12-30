#!/usr/bin/env python3
"""End-to-end tests for the Self-Optimizing Build Loop:
  - `sweat optimize [path] [--json] [--pgo] [--bench-args "..."] [-o out]`
  - `sweat build [path] --pgo=auto [-o out]`
  - Stage 1 static perf audit diagnostics P3001-P3005 (and 0 false positives on clean code)
  - Stage 2 dynamic test allocation report + workload PGO/allocation profiling
  - Stage 3 Auto-PGO rebuild producing a verified zero-libc static PIE binary
  - `sweat explain P3001`..`P3005`
"""

import argparse
import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile

from elf_checks import assert_zero_libc_pie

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


def run_cmd(cmd, cwd=None, timeout=60):
    return subprocess.run(
        cmd,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )


def write_text(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def main():
    global SWEAT
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=SWEAT)
    args = ap.parse_args()
    SWEAT = args.compiler

    if not os.path.exists(SWEAT):
        print(f"ERROR: compiler not found at {SWEAT}", file=sys.stderr)
        sys.exit(2)

    with tempfile.TemporaryDirectory(prefix="sweat-optimize-") as td:
        print("=== 1. Static Perf Audit (P3001-P3005) + Dynamic Alloc/PGO + Auto-PGO Rebuild ===")
        noisy_path = os.path.join(td, "perf_antipatterns.swt")
        pgo_file = os.path.join(td, "trained.pgo")
        out_bin = os.path.join(td, "perf_pgo_bin")

        write_text(
            noisy_path,
            """module perf_antipatterns

use std.io (println)
use std.env (args)
use std.json (parse)

// P3005: tiny pure helper without @inline(always) called inside hot loop
fn tiny_step(x: Int) -> Int {
  x * 3 + 1
}

// P3001: O(N^2) String concatenation in a loop
fn build_csv_slow(n: Int) -> String {
  var s = ""
  for i in 0..n {
    s = s + "a"
  }
  s
}

// P3002: List.empty() and Bytes.empty() pushed inside bounded loops
fn collect_unprealloc(n: Int) -> Int {
  var xs: List[Int] = List.empty()
  var bs: Bytes = Bytes.empty()
  for i in 0..n {
    xs.push(i)
    bs.push(65u8)
  }
  // P3005: List[Option[Int]] collection bloat
  var opts: List[Option[Int]] = List.with_capacity(4usize)
  opts.push(Option.some(1))
  let _ = opts.len()
  to_int(xs.len() + bs.len())
}

// P3003: Heap-allocating string interpolation and Map.empty() inside loop
fn format_in_loop(n: Int) -> Int {
  var acc = 0
  var i = 0
  while i < n {
    let label = "item={i}"
    var m: Map[String, Int] = Map.empty()
    m.set(label, i)
    acc += tiny_step(i)
    i += 1
  }
  acc
}

// P3004: std.json.parse on read-only JSON payload
fn parse_cfg_slow() -> Bool {
  match parse("{\\"ok\\": true}") {
    .ok(_) { true }
    .err(_) { false }
  }
}

test "perf_unit_smoke" {
  assert build_csv_slow(5).len() == 5usize
  assert collect_unprealloc(8) == 16
  assert format_in_loop(5) > 0
  assert parse_cfg_slow()
}

fn main() io {
  let av = args()
  let n = if av.len() > 1usize { av[1usize].parse_int() else 40 } else { 40 }
  let a = build_csv_slow(n).len()
  let b = collect_unprealloc(n)
  let c = format_in_loop(n)
  let ok = parse_cfg_slow()
  assert ok
  println("{a}:{b}:{c}")
}
""",
        )

        # Need `to_int` imported cleanly — let's check: use `std.rt (to_int)`
        src_txt = open(noisy_path, "r", encoding="utf-8").read()
        src_txt = src_txt.replace("use std.json (parse)", "use std.json (parse)\nuse std.rt (to_int)")
        write_text(noisy_path, src_txt)

        r_opt = run_cmd(
            [
                SWEAT,
                "optimize",
                noisy_path,
                "--json",
                "--pgo",
                "--bench-args",
                "120",
                "--save-pgo",
                pgo_file,
                "-o",
                out_bin,
            ]
        )
        check(
            r_opt.returncode == 0,
            "sweat optimize --json --pgo --bench-args 120 --save-pgo -o exits 0",
            f"rc={r_opt.returncode} err={r_opt.stderr[:600]} out={r_opt.stdout[:600]}",
        )

        rep = None
        try:
            rep = json.loads(r_opt.stdout)
        except json.JSONDecodeError as exc:
            check(False, "sweat optimize --json produces valid JSON", f"{exc}: {r_opt.stdout[:400]}")

        if rep is not None:
            diags = rep.get("diagnostics", [])
            codes = {d.get("code") for d in diags}
            check(
                rep.get("kind") == "optimize_report"
                and rep.get("ok") is True
                and {"P3001", "P3002", "P3003", "P3004", "P3005"}.issubset(codes),
                "Stage 1 static perf audit detects P3001, P3002, P3003, P3004, and P3005",
                f"codes={sorted(codes)} diags={diags}",
            )
            check(
                all(d.get("line", 0) > 0 and d.get("message") and d.get("suggestion") for d in diags),
                "every performance diagnostic carries file, line, message, and actionable suggestion",
                str(diags[:3]),
            )

            dyn = rep.get("dynamic", {})
            tests = dyn.get("tests", [])
            check(
                dyn.get("tests_run", 0) >= 1
                and dyn.get("tests_passed", 0) >= 1
                and dyn.get("tests_failed", 1) == 0
                and len(tests) >= 1
                and tests[0].get("allocations", 0) > 0
                and tests[0].get("alloc_bytes", 0) > 0,
                "Stage 2 runs tests with --report-allocs and captures per-test allocation counts & bytes",
                str(dyn),
            )

            if platform.machine() == "x86_64":
                hot = dyn.get("hot_functions", [])
                allocs = dyn.get("top_allocators", [])
                hot_names = [f.get("name") for f in hot]
                check(
                    dyn.get("profiled") is True
                    and dyn.get("workload_exit_code") == 0
                    and dyn.get("total_calls", 0) >= 120
                    and dyn.get("total_allocations", 0) > 0
                    and dyn.get("total_alloc_bytes", 0) > 0
                    and len(hot) >= 1
                    and len(allocs) >= 1
                    and any("tiny_step" in nm for nm in hot_names),
                    "Stage 2 profiles workload with --bench-args and ranks hot functions & top allocators",
                    f"hot={hot_names[:6]} dyn={dyn}",
                )

                pgo_info = rep.get("pgo", {})
                pgo_bytes = open(pgo_file, "rb").read() if os.path.exists(pgo_file) else b""
                pgo_valid = (
                    len(pgo_bytes) >= 272
                    and pgo_bytes[:8] == b"SWPGO002"
                    and pgo_bytes[-128:] == hashlib.sha512(pgo_bytes[:-128]).hexdigest().encode()
                )
                check(
                    pgo_info.get("enabled") is True
                    and pgo_info.get("applied") is True
                    and pgo_info.get("before_bytes", 0) > 0
                    and pgo_info.get("after_bytes", 0) > 0
                    and pgo_info.get("output") == out_bin
                    and pgo_valid,
                    "Stage 3 saves valid checksummed SWPGO002 profile and reports before/after PGO sizes",
                    f"pgo={pgo_info} pgo_valid={pgo_valid}",
                )

                pie_ok = os.path.exists(out_bin) and assert_zero_libc_pie(out_bin)[0]
                r_exec = run_cmd([out_bin, "120"]) if os.path.exists(out_bin) else None
                check(
                    pie_ok and r_exec is not None and r_exec.returncode == 0 and r_exec.stdout.strip().startswith("120:240:"),
                    "Stage 3 PGO-optimized output binary is zero-libc static PIE and runs with exact output",
                    f"pie_ok={pie_ok} out={r_exec.stdout if r_exec else None!r} err={r_exec.stderr if r_exec else None!r}",
                )

        print("\n=== 2. Zero False Positives on Clean Optimized Code ===")
        clean_path = os.path.join(td, "clean_fast.swt")
        write_text(
            clean_path,
            """module clean_fast

use std.io (println)
use std.rt (to_usize)
use std.strings (Builder)
use std.json (parse_tape)

@inline(always)
fn fast_step(x: Int) -> Int {
  x * 3 + 1
}

fn build_clean(n: Int) -> Int {
  var b = Builder.with_capacity(to_usize(n))
  var xs: List[Int] = List.with_capacity(to_usize(n))
  var bs: Bytes = Bytes.with_capacity(to_usize(n))
  var acc = 0
  for i in 0..n {
    (inout b).push_str("a")
    xs.push(i)
    bs.push(65u8)
    acc += fast_step(i)
  }
  let _ = b.as_string()
  acc + to_int_len(xs.len(), bs.len())
}

@inline(always)
fn to_int_len(a: USize, b: USize) -> Int {
  std.rt.to_int(a + b)
}

fn parse_clean() -> Bool {
  match parse_tape("{\\"ok\\": true}") {
    .ok(_) { true }
    .err(_) { false }
  }
}

fn main() io {
  let v = build_clean(30)
  assert parse_clean()
  println("ok={v}")
}
""",
        )
        r_clean = run_cmd([SWEAT, "optimize", clean_path, "--json"])
        j_clean = json.loads(r_clean.stdout) if r_clean.returncode == 0 else None
        check(
            r_clean.returncode == 0
            and j_clean is not None
            and j_clean.get("diagnostics_count") == 0
            and j_clean.get("diagnostics") == [],
            "clean optimized code produces 0 static performance false positives",
            f"rc={r_clean.returncode} out={r_clean.stdout[:600]} err={r_clean.stderr[:400]}",
        )

        print("\n=== 3. `sweat build --pgo=auto`, Human Output, and `sweat explain P3001..P3005` ===")
        auto_bin = os.path.join(td, "auto_pgo_bin")
        r_auto = run_cmd([SWEAT, "build", clean_path, "--pgo=auto", "-o", auto_bin, "--json"])
        j_auto = json.loads(r_auto.stdout) if r_auto.returncode == 0 else None
        r_auto_run = run_cmd([auto_bin]) if os.path.exists(auto_bin) else None
        check(
            r_auto.returncode == 0
            and j_auto is not None
            and j_auto.get("pgo", {}).get("applied") is True
            and r_auto_run is not None
            and r_auto_run.returncode == 0
            and r_auto_run.stdout.strip().startswith("ok="),
            "sweat build --pgo=auto -o produces working auto-PGO binary",
            f"rc={r_auto.returncode} out={r_auto.stdout[:500]} err={r_auto.stderr[:400]}",
        )

        r_human = run_cmd([SWEAT, "optimize", noisy_path, "--pgo", "--bench-args", "50", "--human"])
        check(
            r_human.returncode == 0
            and "[Stage 1]" in r_human.stdout
            and "[P3001]" in r_human.stdout
            and "[Stage 2]" in r_human.stdout
            and "[Stage 3]" in r_human.stdout,
            "sweat optimize --human renders readable 3-stage optimization report",
            r_human.stdout[:600] + r_human.stderr[:300],
        )

        explain_ok = True
        for code in ("P3001", "P3002", "P3003", "P3004", "P3005"):
            re = run_cmd([SWEAT, "explain", code, "--json"])
            if re.returncode != 0 or json.loads(re.stdout).get("code") != code:
                explain_ok = False
                break
        check(explain_ok, "sweat explain P3001..P3005 --json documents all 5 perf diagnostic codes")

        print("\n=== 4. Security Hygiene, Soundness & Zero False Positives on Edge Cases ===")
        # 4a. --save-pgo and -o must refuse to overwrite source files, symlinks, or nonexistent parent dirs
        orig_clean = open(clean_path, "r", encoding="utf-8").read()
        victim_path = os.path.join(td, "victim.txt")
        write_text(victim_path, "DO_NOT_TOUCH")
        sym_pgo = os.path.join(td, "sym.pgo")
        sym_out = os.path.join(td, "sym.bin")
        os.symlink(victim_path, sym_pgo)
        os.symlink(victim_path, sym_out)

        r_ow_pgo = run_cmd([SWEAT, "optimize", clean_path, "--save-pgo", clean_path, "--json"])
        r_ow_out = run_cmd([SWEAT, "optimize", clean_path, "-o", clean_path, "--json"])
        r_sym_pgo = run_cmd([SWEAT, "optimize", clean_path, "--save-pgo", sym_pgo, "--json"])
        r_sym_out = run_cmd([SWEAT, "optimize", clean_path, "-o", sym_out, "--json"])
        r_no_par = run_cmd([SWEAT, "optimize", clean_path, "--save-pgo", os.path.join(td, "no_such_dir", "out.pgo"), "--json"])
        check(
            r_ow_pgo.returncode == 2
            and r_ow_out.returncode == 2
            and r_sym_pgo.returncode == 2
            and r_sym_out.returncode == 2
            and r_no_par.returncode == 2
            and open(clean_path, "r", encoding="utf-8").read() == orig_clean
            and open(victim_path, "r", encoding="utf-8").read() == "DO_NOT_TOUCH",
            "--save-pgo and -o reject source overwrite, symlinks, and missing parent dir with exit 2",
            f"rcs=({r_ow_pgo.returncode},{r_ow_out.returncode},{r_sym_pgo.returncode},{r_sym_out.returncode},{r_no_par.returncode})",
        )

        # 4b. Failing workload must NOT publish -o binary, must set ok=false & pgo.applied=false & return workload exit code
        fail_src = os.path.join(td, "fail_workload.swt")
        write_text(
            fail_src,
            """module fail_workload
fn main() {
  assert false
}
""",
        )
        fail_out = os.path.join(td, "should_not_exist_bin")
        r_fw = run_cmd([SWEAT, "build", fail_src, "--pgo=auto", "-o", fail_out, "--json"])
        j_fw = json.loads(r_fw.stdout) if r_fw.stdout.strip().startswith("{") else None
        check(
            r_fw.returncode != 0
            and not os.path.exists(fail_out)
            and j_fw is not None
            and j_fw.get("ok") is False
            and j_fw.get("pgo", {}).get("applied") is False
            and j_fw.get("pgo", {}).get("output") is None,
            "failing workload skips Stage 3 publish, sets ok=false & pgo.applied=false, and returns non-zero",
            f"rc={r_fw.returncode} exists={os.path.exists(fail_out)} out={r_fw.stdout[:400]}",
        )

        # 4c. --bench-args unclosed quote / trailing backslash rejected with exit 2; backslash & newline accepted
        r_bad_q = run_cmd([SWEAT, "optimize", clean_path, "--bench-args", "\"unterminated"])
        r_bad_bs = run_cmd([SWEAT, "optimize", clean_path, "--bench-args", "abc\\"])
        r_good_ba = run_cmd([SWEAT, "optimize", clean_path, "--bench-args", "a\\ b\nc", "--json"])
        check(
            r_bad_q.returncode == 2 and r_bad_bs.returncode == 2 and r_good_ba.returncode == 0,
            "--bench-args rejects unclosed quote / trailing backslash (exit 2) and handles escapes/newlines",
            f"rcs=({r_bad_q.returncode}, {r_bad_bs.returncode}, {r_good_ba.returncode})",
        )

        # 4d. Zero false positives on all 7 subtle P3001-P3005 edge cases
        fp_src = os.path.join(td, "no_false_positives.swt")
        write_text(
            fp_src,
            """module no_false_positives

struct FmtDummy {
  base: Int
}
impl FmtDummy {
  @inline(always)
  fn format(ref self, x: Int) -> Int {
    self.base + x
  }
}

fn fib(k: Int) -> Int {
  if k <= 1 { k } else { fib(k - 1) + fib(k - 2) }
}

fn loop_inside_unsafe(n: Int) -> Int {
  unsafe {
    var acc = 0
    for i in 0..n { acc += i }
    acc
  }
}

fn check_edge_cases(n: Int) -> Int {
  var total = 0

  // 1. Loop-local String += is O(N), NOT O(N^2) P3001
  for i in 0..n {
    var local_s = "a"
    local_s += "b"
    total += std.rt.to_int(local_s.len())
  }

  // 2. Shadowed List.with_capacity inside inner block must NOT trigger P3002 from outer List.empty()
  var xs: List[Int] = List.empty()
  if n > 0 {
    var xs: List[Int] = List.with_capacity(std.rt.to_usize(n))
    for i in 0..n { xs.push(i) }
    total += std.rt.to_int(xs.len())
  }

  // 3. Reassigning List.empty() to List.with_capacity() before loop must NOT trigger P3002
  xs = List.with_capacity(std.rt.to_usize(n))
  for i in 0..n { xs.push(i) }
  total += std.rt.to_int(xs.len())

  // 4. Unbounded sentinel loop (while cur != 0) must NOT trigger P3002
  var ys: List[Int] = List.empty()
  var cur = n
  while cur != 0 {
    ys.push(cur)
    cur -= 1
  }
  total += std.rt.to_int(ys.len())

  // 5. Closure inside loop must NOT inherit outer loop_depth or empty_vars
  var zs: List[Int] = List.empty()
  let _ = zs.len()
  for i in 0..3 {
    let f = fn(x: Int) -> Int {
      var loc = "a"
      loc += "b"
      x + std.rt.to_int(loc.len())
    }
    total += f(i)
  }

  // 6. Non-String .format() method must NOT trigger P3003
  let fd = FmtDummy(base: 1)
  for i in 0..n {
    total += fd.format(i)
  }

  // 7. Recursive helper & helper containing loop inside unsafe must NOT trigger P3005
  for i in 0..4 {
    total += fib(i)
    total += loop_inside_unsafe(i)
  }

  total
}

fn main() {
  let v = check_edge_cases(5)
  assert v > 0
}
""",
        )
        r_fp = run_cmd([SWEAT, "optimize", fp_src, "--json"])
        j_fp = json.loads(r_fp.stdout) if r_fp.returncode == 0 else None
        check(
            r_fp.returncode == 0
            and j_fp is not None
            and j_fp.get("diagnostics_count") == 0
            and j_fp.get("diagnostics") == [],
            "zero false positives across all 7 P3001-P3005 edge cases (loop-local +=, shadow, reassign, !=, closure, non-String format, recursive/unsafe-loop helper)",
            f"rc={r_fp.returncode} diags={j_fp.get('diagnostics') if j_fp else None} err={r_fp.stderr[:400]}",
        )

    print(f"\nSUMMARY: {PASS} passed, {FAIL} failed")
    sys.exit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
