#!/usr/bin/env python3
"""Opt-in Linux allocation-site attribution (SWT-065) and scoped budgets (SWT-064)."""

import argparse
import json
import os
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

BASE = """module sites
use std.rt (heap_alloc, heap_free, alloc_scope_begin, alloc_scope_end, alloc_scope_copies, alloc_scope_allocs)
use std.thread (Thread)

fn helper_a() {
  let p = unsafe { heap_alloc(64usize) }
  unsafe { heap_free(p) }
}
fn helper_b() {
  let p = unsafe { heap_alloc(64usize) }
  unsafe { heap_free(p) }
}
fn helper_list() {
  var xs = List[Int]()
  for i in 0..100 { xs.push(i) }
  assert xs.len() == 100usize
}
fn worker_alloc() -> Int { helper_b(); 7 }
"""

TESTS = '''
test "separates" {
  helper_a()
  helper_b()
  helper_list()
}
test "held" {
  let p = unsafe { heap_alloc(4096usize) }
  unsafe { heap_free(p) }
  let q = unsafe { heap_alloc(128usize) }
  let r0 = unsafe { heap_alloc(0usize) }
  assert q != r0
  unsafe { heap_free(q) }
  unsafe { heap_free(r0) }
  let _held = unsafe { heap_alloc(256usize) }
}
test "worker" {
  helper_a()
  let t = Thread.start(fn() -> Int { worker_alloc() })
  let r = t.join()
  assert r == 7
}
test "warmed" {
  helper_a()
  assert alloc_scope_begin(1000000u64, 1000000u64) == 1u64
  helper_list()
  let b = alloc_scope_end()
  assert b > 0u64
  assert alloc_scope_copies() > 0u64
  assert alloc_scope_allocs() > 0u64
}
test "scope_bytes_overrun" {
  assert alloc_scope_begin(10u64, 1000000u64) == 1u64
  helper_a()
}
test "scope_copy_overrun" {
  assert alloc_scope_begin(100000000u64, 10u64) == 1u64
  helper_list()
}
test "scope_exact" {
  assert alloc_scope_begin(64u64, 0u64) == 1u64
  helper_a()
  assert alloc_scope_end() == 64u64
  assert alloc_scope_copies() == 0u64
}
'''


def check(compiler, root):
    if platform.system() != "Linux":
        print("allocation sites: skipped (Linux only)")
        return
    src = root / "cases.swt"
    src.write_text(BASE + TESTS)

    def run(*args, code=0, fmt="json"):
        p = subprocess.run([compiler, "test", src, "--format", fmt, *args],
                           text=True, capture_output=True, cwd=root, timeout=60)
        assert p.returncode == code, (args, p.returncode, p.stdout, p.stderr)
        if fmt != "json" or code == 2:
            return p.stdout + p.stderr
        return {t["name"]: t for t in json.loads(p.stdout)["tests"]}

    cases = run("--report-alloc-sites", "-j", "2", code=1)
    sep = cases["separates"]
    assert sep["status"] == "pass", sep
    sites = {s["line"]: s for s in sep["alloc_sites"] if s["site_id"] != 0}
    # helper_a allocates on line 5, helper_b on line 9, list push on line 14.
    # (BASE starts at line 1; count precisely instead of hard-coding.)
    lines = BASE.splitlines()
    la = next(i + 1 for i, ln in enumerate(lines) if "helper_a" in ln) + 1
    lb = next(i + 1 for i, ln in enumerate(lines) if "fn helper_b" in ln) + 1
    assert sites[la]["alloc_bytes"] == 64 and sites[la]["allocations"] == 1, sites
    assert sites[lb]["alloc_bytes"] == 64 and sites[lb]["allocations"] == 1, sites
    assert sites[la]["file"].endswith("cases.swt"), sites
    # Reconcile with the SWT-048 totals, including the unknown bucket.
    assert sum(s["alloc_bytes"] for s in sep["alloc_sites"]) == sep["alloc_bytes"], sep
    assert sum(s["copy_bytes"] for s in sep["alloc_sites"]) == sep["copy_bytes"], sep
    assert sum(s["allocations"] for s in sep["alloc_sites"]) == sep["allocations"], sep
    assert sep["alloc_sites_truncated"] is False, sep
    assert "alloc_live_overflow" in sep, sep
    list_sites = [s for s in sep["alloc_sites"] if s["copy_bytes"] > 0]
    assert list_sites and all(s["line"] != la and s["line"] != lb for s in list_sites), sep

    held = cases["held"]
    assert held["status"] == "pass", held
    live = {s["line"]: s["live_bytes"] for s in held["alloc_sites"]}
    assert any(v > 0 for v in live.values()), held
    assert sum(live.values()) > 0, held

    worker = cases["worker"]
    assert worker["status"] == "pass", worker
    w_sites = {s["line"]: s for s in worker["alloc_sites"] if s["site_id"] != 0}
    assert w_sites[la]["alloc_bytes"] == 64, worker
    assert w_sites[lb]["alloc_bytes"] == 64, worker  # worker charged once, at helper_b
    unknown = [s for s in worker["alloc_sites"] if s["site_id"] == 0]
    assert unknown and unknown[0]["file"] is None, worker  # thread machinery bucket

    assert cases["warmed"]["status"] == "pass", cases["warmed"]
    assert cases["scope_exact"]["status"] == "pass", cases["scope_exact"]

    over = cases["scope_bytes_overrun"]
    assert over["status"] == "fail" and over["reason"] == "allocation_scope_limit", over
    assert over["scope_kind"] == "alloc_bytes" and over["scope_limit"] == 10, over
    assert over["scope_current"] >= 64, over
    assert over["scope_site"]["line"] == la, over

    cover = cases["scope_copy_overrun"]
    assert cover["status"] == "fail" and cover["reason"] == "allocation_scope_limit", cover
    assert cover["scope_kind"] == "copy_bytes" and cover["scope_limit"] == 10, cover
    assert cover["scope_current"] > 10, cover
    assert cover["scope_site"] is not None and cover["scope_site"]["file"], cover

    human = run("--report-alloc-sites", "--filter", "separates", fmt="human")
    assert "alloc_sites:" in human, human
    over_human = run("--report-alloc-sites", "--filter", "scope_bytes_overrun", fmt="human", code=1)
    assert "allocation scope exceeded" in over_human and f":{la}" in over_human, over_human

    # Without the flag the new fields stay absent; with plain
    # --report-allocs scoped budgets still work but sites stay absent.
    plain = run("--report-allocs", "--filter", "separates")
    assert "alloc_sites" not in plain["separates"], plain
    assert plain["separates"]["alloc_bytes"] > 0, plain
    scoped = run("--report-allocs", "--filter", "scope_exact")
    assert scoped["scope_exact"]["status"] == "pass", scoped

    # Scope is unavailable (labelled 0) outside metered test runs.
    prog = root / "prog.swt"
    prog.write_text(
        "module prog\n"
        "use std.rt (alloc_scope_begin, alloc_scope_end)\n"
        "use std.io (println)\n"
        "fn main() io { println(\"{alloc_scope_begin(100u64, 100u64)}/{alloc_scope_end()}\") }\n"
    )
    exe = root / "prog"
    p = subprocess.run([compiler, "build", prog, "-o", exe], text=True, capture_output=True, timeout=60)
    assert p.returncode == 0, (p.stdout, p.stderr)
    out = subprocess.run([str(exe)], text=True, capture_output=True, timeout=30)
    assert out.stdout.strip() == "0/0", out.stdout

    # Bounded site table: 70 distinct allocation lines fold into the
    # unknown bucket, truncation is exposed, and totals still reconcile.
    helpers = []
    calls = []
    for i in range(70):
        helpers.append(f"fn h{i}() {{ let p = unsafe {{ heap_alloc(32usize) }}; unsafe {{ heap_free(p) }} }}")
        calls.append(f"h{i}()")
    trunc_src = "module trunc\nuse std.rt (heap_alloc, heap_free)\n" + "\n".join(helpers) + \
        '\ntest "many" {\n' + "\n".join(calls) + "\n}\n"
    src.write_text(trunc_src)
    many = run("--report-alloc-sites")["many"]
    assert many["status"] == "pass", many
    assert many["alloc_sites_truncated"] is True, many
    assert sum(s["alloc_bytes"] for s in many["alloc_sites"]) == many["alloc_bytes"], many
    assert any(s["site_id"] == 0 and s["alloc_bytes"] > 0 for s in many["alloc_sites"]), many
    assert len([s for s in many["alloc_sites"] if s["site_id"] != 0]) <= 63, many

    for args in (["--report-alloc-sites", "--sanitize"], ["--report-alloc-sites", "--race"],
                 ["--report-alloc-sites", "--doc"], ["--report-alloc-sites", "--list"],
                 ["--report-alloc-sites", "--report-alloc-sites"]):
        assert "--report-alloc-sites" in run(*args, code=2), args

    # Native AArch64 metering under qemu-user: single-threaded sites
    # stay exact; once a thread has started, worker work must land in
    # the unknown bucket rather than borrow another thread's site.
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    if qemu and platform.machine() in ("x86_64", "AMD64"):
        src.write_text(BASE + TESTS)
        env = dict(os.environ, SWEAT_QEMU_AARCH64=qemu)
        # An emulator configured for cross tests must never intercept a
        # native test child or resolve relative to an untrusted checkout.
        native = subprocess.run([compiler, "test", src, "--filter", "separates",
                                 "--report-alloc-sites", "--format", "json"],
                                text=True, capture_output=True, cwd=root, timeout=60, env=env)
        assert native.returncode == 0, (native.stdout, native.stderr)
        assert json.loads(native.stdout)["tests"][0]["status"] == "pass"
        relative = subprocess.run([compiler, "test", src, "--target", "aarch64-linux"],
                                  text=True, capture_output=True, cwd=root, timeout=60,
                                  env=dict(env, SWEAT_QEMU_AARCH64="./qemu"))
        assert relative.returncode == 2 and "absolute path" in relative.stderr
        p = subprocess.run([compiler, "test", src, "--target", "aarch64-linux",
                            "--report-alloc-sites", "--format", "json"],
                           text=True, capture_output=True, cwd=root, timeout=300, env=env)
        assert p.returncode == 1, (p.returncode, p.stdout, p.stderr)
        a64 = {t["name"]: t for t in json.loads(p.stdout)["tests"]}
        a_sep = a64["separates"]
        assert a_sep["status"] == "pass", a_sep
        a_sites = {s["line"]: s for s in a_sep["alloc_sites"] if s["site_id"] != 0}
        assert a_sites[la]["alloc_bytes"] == 64 and a_sites[lb]["alloc_bytes"] == 64, a_sep
        assert sum(s["alloc_bytes"] for s in a_sep["alloc_sites"]) == a_sep["alloc_bytes"], a_sep
        a_worker = a64["worker"]
        assert a_worker["status"] == "pass", a_worker
        a_w = {s["line"]: s for s in a_worker["alloc_sites"] if s["site_id"] != 0}
        assert a_w[la]["alloc_bytes"] == 64, a_worker  # pre-spawn main-thread site
        assert lb not in a_w, a_worker  # worker helper must not borrow a site
        a_unk = [s for s in a_worker["alloc_sites"] if s["site_id"] == 0]
        assert a_unk and a_unk[0]["alloc_bytes"] >= 64, a_worker
        a_over = a64["scope_bytes_overrun"]
        assert a_over["reason"] == "allocation_scope_limit", a_over
        assert a_over["scope_kind"] == "alloc_bytes" and a_over["scope_limit"] == 10, a_over
        assert a_over["scope_site"] is not None and a_over["scope_site"]["line"] == la, a_over
        print("allocation sites: AArch64 qemu metering passed")
    else:
        print("allocation sites: AArch64 qemu metering skipped")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    with tempfile.TemporaryDirectory(prefix="sweat-alloc-sites-") as tmp:
        check(parser.parse_args().compiler.resolve(), Path(tmp))
    print("Allocation sites and scopes: attribution, worker, budgets and truncation passed")
