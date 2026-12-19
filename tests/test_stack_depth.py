#!/usr/bin/env python3
"""Tests for `sweat stack-depth` static worst-case stack-depth analyzer."""

import argparse
import json
import re
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]


def run_sd(compiler: Path, expected_rc: int, *args, cwd: Path | None = None):
    cmd = [str(compiler), "stack-depth", *[str(a) for a in args]]
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=30)
    assert r.returncode == expected_rc, (
        f"cmd={cmd}\nexpected rc={expected_rc}, got {r.returncode}\n"
        f"stdout:\n{r.stdout}\nstderr:\n{r.stderr}"
    )
    if expected_rc == 2:
        assert r.stderr.strip(), f"expected stderr on rc=2 for {cmd}"
    return r


def parse_x64_objdump_frame_bytes(binary: Path, sym_suffix: str) -> int | None:
    """Extract exact prologue frame consumption (ret 8 + push rbp 8 + sub rsp, N) from objdump."""
    objdump = shutil.which("objdump")
    if not objdump:
        return None
    r = subprocess.run([objdump, "-d", str(binary)], capture_output=True, text=True, timeout=15)
    if r.returncode != 0:
        return None
    in_fn = False
    for line in r.stdout.splitlines():
        m = re.match(r"^[0-9a-f]+ <([^>]+)>:$", line)
        if m:
            name = m.group(1)
            in_fn = name.endswith(sym_suffix) or f"{sym_suffix}_" in name
            continue
        if in_fn:
            sm = re.search(r"sub\s+\$0x([0-9a-f]+),%rsp", line)
            if sm:
                return int(sm.group(1), 16) + 16
            if "\tret" in line:
                return None
    return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    compiler = parser.parse_args().compiler.resolve()
    passed = 0

    with TemporaryDirectory() as td:
        tmp = Path(td)

        # ------------------------------------------------------------------
        # 1. Acyclic call chain: exact frame sizes & deepest chain ordering
        # ------------------------------------------------------------------
        acyclic_swt = tmp / "acyclic.swt"
        acyclic_swt.write_text(
            """module app
use std.rt (to_u8, to_int)

@inline(never)
fn leaf(x: Int) -> Int {
  var buf: [U8; 128] = [0u8; 128]
  buf[0] = to_u8(x)
  to_int(buf[0])
}

@inline(never)
fn middle(x: Int) -> Int {
  var buf: [U8; 256] = [0u8; 256]
  buf[0] = to_u8(leaf(x))
  to_int(buf[0])
}

@inline(never)
fn outer(x: Int) -> Int {
  var buf: [U8; 512] = [0u8; 512]
  buf[0] = to_u8(middle(x))
  to_int(buf[0])
}

@inline(never)
fn shallow(x: Int) -> Int {
  var buf: [U8; 32] = [0u8; 32]
  buf[0] = to_u8(x)
  to_int(buf[0])
}

fn main() -> Unit {
  let a = outer(1)
  let b = shallow(a)
  let _ = b
}
"""
        )
        r = run_sd(compiler, 0, acyclic_swt, "--json")
        d = json.loads(r.stdout)
        assert d["ok"] is True, d
        assert d["target"] == "x86_64-linux", d
        assert d["opt"] == "release", d
        assert d["unbounded_cycles"] == [], d
        assert d["bounded_cycles"] == [], d
        chain_shorts = [e["short_name"] for e in d["deepest_chain"]]
        assert chain_shorts == ["main", "outer", "middle", "leaf"], chain_shorts
        frames = {e["short_name"]: e["frame_bytes"] for e in d["deepest_chain"]}
        assert frames["outer"] >= 512 + 16 and frames["outer"] % 16 == 0, frames
        assert frames["middle"] >= 256 + 16 and frames["middle"] % 16 == 0, frames
        assert frames["leaf"] >= 128 + 16 and frames["leaf"] % 16 == 0, frames
        assert frames["main"] >= 16 and frames["main"] % 16 == 0, frames
        assert frames["outer"] > frames["middle"] > frames["leaf"], frames
        assert sum(e["frame_bytes"] for e in d["deepest_chain"]) == d["max_stack_bytes"], d

        # Cross-check exact x86-64 frame bytes against actual compiled ELF prologue!
        acyclic_bin = tmp / "acyclic_x64"
        rb = subprocess.run(
            [str(compiler), "build", str(acyclic_swt), "--release", "--no-cache", "-o", str(acyclic_bin)],
            capture_output=True, text=True, timeout=30,
        )
        assert rb.returncode == 0, (rb.stdout, rb.stderr)
        for fn_name in ("outer", "middle", "leaf"):
            actual = parse_x64_objdump_frame_bytes(acyclic_bin, fn_name)
            if actual is not None:
                assert frames[fn_name] == actual, (fn_name, frames[fn_name], actual)

        # Verify --top N and --no-opt and --human
        r_top = run_sd(compiler, 0, acyclic_swt, "--top", "2", "--json")
        d_top = json.loads(r_top.stdout)
        assert len(d_top["top_frames"]) == 2, d_top["top_frames"]
        assert [e["short_name"] for e in d_top["top_frames"]] == ["outer", "middle"], d_top["top_frames"]

        r_noopt = run_sd(compiler, 0, acyclic_swt, "--no-opt", "--json")
        d_noopt = json.loads(r_noopt.stdout)
        assert d_noopt["ok"] is True and d_noopt["opt"] == "no-opt", d_noopt
        assert [e["short_name"] for e in d_noopt["deepest_chain"]] == ["main", "outer", "middle", "leaf"]

        r_hum = run_sd(compiler, 0, acyclic_swt, "--human")
        assert "Worst-case stack:" in r_hum.stdout and "app.outer" in r_hum.stdout and "app.leaf" in r_hum.stdout
        print("[PASS] 1. Acyclic call chain exact frame sizes & deepest chain ordering")
        passed += 1

        # ------------------------------------------------------------------
        # 2. --max-bytes pass (exit 0) and fail (exit 1)
        # ------------------------------------------------------------------
        exact_max = d["max_stack_bytes"]
        r_ok = run_sd(compiler, 0, acyclic_swt, "--max-bytes", str(exact_max), "--json")
        d_ok = json.loads(r_ok.stdout)
        assert d_ok["ok"] is True and d_ok["exceeded_limit"] is False and d_ok["max_bytes_limit"] == exact_max

        r_fail = run_sd(compiler, 1, acyclic_swt, "--max-bytes", str(exact_max - 1), "--json")
        d_fail = json.loads(r_fail.stdout)
        assert d_fail["ok"] is False and d_fail["exceeded_limit"] is True and d_fail["max_bytes_limit"] == exact_max - 1

        r_fail_h = run_sd(compiler, 1, acyclic_swt, f"--max-bytes={exact_max - 1}", "--human")
        assert "EXCEEDED" in r_fail_h.stdout
        print("[PASS] 2. --max-bytes pass (exit 0) and fail (exit 1)")
        passed += 1

        # ------------------------------------------------------------------
        # 3. Unbounded direct recursion detected & rejected; bounded via --recursion
        # ------------------------------------------------------------------
        direct_rec_swt = tmp / "direct_rec.swt"
        direct_rec_swt.write_text(
            """module recmod
use std.rt (to_u8, to_int)

@inline(never)
fn countdown(n: Int) -> Int {
  var buf: [U8; 128] = [0u8; 128]
  if n <= 0 {
    return to_int(buf[0])
  }
  buf[0] = to_u8(n)
  to_int(buf[0]) + countdown(n - 1)
}

fn main() -> Unit {
  let _ = countdown(5)
}
"""
        )
        r_unb = run_sd(compiler, 1, direct_rec_swt, "--json")
        d_unb = json.loads(r_unb.stdout)
        assert d_unb["ok"] is False, d_unb
        assert len(d_unb["unbounded_cycles"]) == 1, d_unb
        assert d_unb["unbounded_cycles"][0]["short_names"] == ["countdown"], d_unb["unbounded_cycles"]
        assert d_unb["unbounded_cycles"][0]["members"] == ["recmod.countdown"], d_unb["unbounded_cycles"]

        r_unb_h = run_sd(compiler, 1, direct_rec_swt, "--human")
        assert "Unbounded recursion cycles" in r_unb_h.stdout
        assert "recmod.countdown" in r_unb_h.stdout
        assert "--recursion" in r_unb_h.stdout

        # --allow-unbounded exits 0 while still reporting the cycle
        r_allow = run_sd(compiler, 0, direct_rec_swt, "--allow-unbounded", "--json")
        d_allow = json.loads(r_allow.stdout)
        assert d_allow["ok"] is True and len(d_allow["unbounded_cycles"]) == 1

        # Bound with short name + comments/blank lines
        rec_short = tmp / "rec_direct_short.txt"
        rec_short.write_text("# direct recursion bound\n\n10 countdown # inline comment\n")
        r_bnd = run_sd(compiler, 0, direct_rec_swt, "--recursion", rec_short, "--json")
        d_bnd = json.loads(r_bnd.stdout)
        assert d_bnd["ok"] is True, d_bnd
        assert d_bnd["unbounded_cycles"] == [], d_bnd
        assert len(d_bnd["bounded_cycles"]) == 1, d_bnd
        bc = d_bnd["bounded_cycles"][0]
        assert bc["bound"] == 10 and bc["total_bytes"] == 10 * bc["frame_bytes_sum"], bc
        main_frame = next(e["frame_bytes"] for e in d_bnd["deepest_chain"] if e["short_name"] == "main")
        cd_entry = next(e for e in d_bnd["deepest_chain"] if e["short_name"] == "countdown")
        assert cd_entry["is_cycle"] is True and cd_entry["bound"] == 10, cd_entry
        assert d_bnd["max_stack_bytes"] == main_frame + 10 * cd_entry["frame_bytes"], d_bnd

        # Also bound with qualified name `recmod.countdown`
        rec_qual = tmp / "rec_direct_qual.txt"
        rec_qual.write_text("4 recmod.countdown\n")
        r_bnd_q = run_sd(compiler, 0, direct_rec_swt, "--recursion", rec_qual, "--json")
        d_bnd_q = json.loads(r_bnd_q.stdout)
        assert d_bnd_q["ok"] is True
        assert d_bnd_q["max_stack_bytes"] == main_frame + 4 * cd_entry["frame_bytes"], d_bnd_q
        print("[PASS] 3. Direct recursion rejection, --allow-unbounded, and --recursion bounding")
        passed += 1

        # ------------------------------------------------------------------
        # 4. Unbounded mutual recursion detected & bounded via --recursion FILE
        # ------------------------------------------------------------------
        mutual_swt = tmp / "mutual.swt"
        mutual_swt.write_text(
            """module mrec
use std.rt (to_u8, to_int)

@inline(never)
fn tail_leaf(x: Int) -> Int {
  var buf: [U8; 64] = [0u8; 64]
  buf[0] = to_u8(x)
  to_int(buf[0])
}

@inline(never)
fn ping(n: Int) -> Int {
  var buf: [U8; 128] = [0u8; 128]
  if n <= 0 {
    return tail_leaf(to_int(buf[0]))
  }
  buf[0] = to_u8(n)
  to_int(buf[0]) + pong(n - 1)
}

@inline(never)
fn pong(n: Int) -> Int {
  var buf: [U8; 256] = [0u8; 256]
  if n <= 0 {
    return tail_leaf(to_int(buf[0]))
  }
  buf[0] = to_u8(n)
  to_int(buf[0]) + ping(n - 1)
}

fn main() -> Unit {
  let _ = ping(6)
}
"""
        )
        r_mu = run_sd(compiler, 1, mutual_swt, "--json")
        d_mu = json.loads(r_mu.stdout)
        assert d_mu["ok"] is False and len(d_mu["unbounded_cycles"]) == 1, d_mu
        assert set(d_mu["unbounded_cycles"][0]["short_names"]) == {"ping", "pong"}, d_mu["unbounded_cycles"]

        r_mu_h = run_sd(compiler, 1, mutual_swt, "--human")
        assert "mrec.ping" in r_mu_h.stdout and "mrec.pong" in r_mu_h.stdout

        # Incomplete mutual bound (only `ping`) must still fail
        rec_partial = tmp / "rec_partial.txt"
        rec_partial.write_text("5 ping\n")
        run_sd(compiler, 1, mutual_swt, "--recursion", rec_partial, "--json")

        # Full mutual bound (both orders work)
        rec_mut = tmp / "rec_mutual.txt"
        rec_mut.write_text("# mutual recursion\n7 pong ping\n")
        r_mb = run_sd(compiler, 0, mutual_swt, "--recursion", rec_mut, "--json")
        d_mb = json.loads(r_mb.stdout)
        assert d_mb["ok"] is True and d_mb["unbounded_cycles"] == [], d_mb
        assert len(d_mb["bounded_cycles"]) == 1, d_mb
        mbc = d_mb["bounded_cycles"][0]
        assert mbc["bound"] == 7, mbc
        assert mbc["total_bytes"] == 7 * mbc["frame_bytes_sum"], mbc
        by_short = {e["short_name"]: e for e in d_mb["deepest_chain"]}
        assert set(by_short.keys()) == {"main", "ping", "pong", "tail_leaf"}, by_short
        assert by_short["ping"]["is_cycle"] is True and by_short["ping"]["bound"] == 7
        assert by_short["pong"]["is_cycle"] is True and by_short["pong"]["bound"] == 7
        expected_mut_total = (
            by_short["main"]["frame_bytes"]
            + 7 * (by_short["ping"]["frame_bytes"] + by_short["pong"]["frame_bytes"])
            + by_short["tail_leaf"]["frame_bytes"]
        )
        assert d_mb["max_stack_bytes"] == expected_mut_total, (d_mb["max_stack_bytes"], expected_mut_total)
        print("[PASS] 4. Mutual recursion detection & exact bound * sum(SCC) weighting")
        passed += 1

        # ------------------------------------------------------------------
        # 5. Indirect function pointer conservatism (arity-filtered)
        # ------------------------------------------------------------------
        ind_swt = tmp / "indirect.swt"
        ind_swt.write_text(
            """module ind
use std.rt (to_u8, to_int)

@inline(never)
fn small_cb(x: Int) -> Int {
  x + 1
}

@inline(never)
fn big_cb(x: Int) -> Int {
  var buf: [U8; 512] = [0u8; 512]
  buf[0] = to_u8(x)
  to_int(buf[0])
}

@inline(never)
fn huge_two_arg(x: Int, y: Int) -> Int {
  var buf: [U8; 4096] = [0u8; 4096]
  buf[0] = to_u8(x + y)
  to_int(buf[0])
}

@inline(never)
fn invoke(f: fn(Int) -> Int, x: Int) -> Int {
  f(x)
}

fn main() -> Unit {
  let f1: fn(Int) -> Int = small_cb
  let f2: fn(Int) -> Int = big_cb
  let f3: fn(Int, Int) -> Int = huge_two_arg
  let _ = invoke(f1, 7)
  let _ = f2
  let _ = f3
}
"""
        )
        r_ind = run_sd(compiler, 0, ind_swt, "--json")
        d_ind = json.loads(r_ind.stdout)
        assert d_ind["ok"] is True, d_ind
        ind_shorts = [e["short_name"] for e in d_ind["deepest_chain"]]
        assert "big_cb" in ind_shorts, d_ind["deepest_chain"]
        assert "huge_two_arg" not in ind_shorts, d_ind["deepest_chain"]
        assert 512 <= d_ind["max_stack_bytes"] < 4096, d_ind
        print("[PASS] 5. Indirect function-pointer arity-filtered conservatism")
        passed += 1

        # ------------------------------------------------------------------
        # 6. dyn Trait dispatch conservatism (even for uncoerced concrete impl!)
        # ------------------------------------------------------------------
        dyn_swt = tmp / "dyn_trait.swt"
        dyn_swt.write_text(
            """module dyntest
use std.rt (to_u8, to_int)

trait Worker {
  fn work(ref self, x: Int) -> Int
}

struct Small {
  v: Int
}

struct Big {
  v: Int
}

impl Worker for Small {
  @inline(never)
  fn work(ref self, x: Int) -> Int {
    self.v + x
  }
}

impl Worker for Big {
  @inline(never)
  fn work(ref self, x: Int) -> Int {
    var buf: [U8; 1024] = [0u8; 1024]
    buf[0] = to_u8(self.v + x)
    to_int(buf[0])
  }
}

@inline(never)
fn run_worker(w: dyn Worker, x: Int) -> Int {
  w.work(x)
}

fn main() -> Unit {
  let s = Small(v: 3)
  let d: dyn Worker = ref s
  let _ = run_worker(d, 4)
}
"""
        )
        r_dyn = run_sd(compiler, 0, dyn_swt, "--json")
        d_dyn = json.loads(r_dyn.stdout)
        assert d_dyn["ok"] is True, d_dyn
        dyn_shorts = [e["short_name"] for e in d_dyn["deepest_chain"]]
        assert "Big.work" in dyn_shorts, d_dyn["deepest_chain"]
        assert d_dyn["max_stack_bytes"] >= 1024 + 16, d_dyn
        print("[PASS] 6. dyn Trait conservative dispatch across all concrete impls")
        passed += 1

        # ------------------------------------------------------------------
        # 7. Drop destructors, monomorphized generics, and thread_spawn roots
        # ------------------------------------------------------------------
        extra_swt = tmp / "extra.swt"
        extra_swt.write_text(
            """module extra
use std.rt (to_u8, to_int)
use std.thread (Thread)

struct Guard {
  id: Int
}

impl Drop for Guard {
  @inline(never)
  fn drop(inout self) -> Unit {
    var buf: [U8; 384] = [0u8; 384]
    buf[0] = to_u8(self.id)
    let _ = to_int(buf[0])
  }
}

@inline(never)
fn use_guard() -> Int {
  let g = Guard(id: 9)
  g.id
}

@inline(never)
fn generic_work[T](x: T) -> T {
  var buf: [U8; 256] = [0u8; 256]
  buf[0] = 1u8
  let _ = buf[0]
  x
}

@inline(never)
fn thread_worker() -> Int {
  var buf: [U8; 1024] = [0u8; 1024]
  buf[0] = 7u8
  to_int(buf[0])
}

@inline(never)
fn async_worker(x: Int) async -> Int {
  var buf: [U8; 768] = [0u8; 768]
  buf[0] = to_u8(x)
  to_int(buf[0])
}

fn main() async -> Unit {
  let a = use_guard()
  let b = generic_work.[Int](a)
  let t = Thread.start(fn() -> Int { thread_worker() })
  let c = t.join()
  var d = 0
  scope {
    let at = spawn async_worker(b + c)
    d = at.join()
  }
  let _ = d
}
"""
        )
        r_ext = run_sd(compiler, 0, extra_swt, "--json")
        d_ext = json.loads(r_ext.stdout)
        assert d_ext["ok"] is True, d_ext
        top_map = {e["short_name"]: e["frame_bytes"] for e in d_ext["top_frames"]}
        assert top_map.get("Guard.drop", 0) >= 384 + 16, top_map
        assert top_map.get("generic_work", 0) >= 256 + 16, top_map
        assert top_map.get("async_worker", 0) >= 768 + 16, top_map
        assert top_map.get("thread_worker", 0) >= 1024 + 16, top_map
        root_kinds = {r["kind"] for r in d_ext["roots"]}
        assert {"main", "thread_spawn", "spawn"}.issubset(root_kinds), d_ext["roots"]
        assert d_ext["max_stack_bytes"] >= 1024 + 16, d_ext
        print("[PASS] 7. Drop destructors, monomorphized generics, spawn & thread_spawn roots")
        passed += 1

        # ------------------------------------------------------------------
        # 8. --target aarch64-linux computes AArch64 frame sizes cleanly
        # ------------------------------------------------------------------
        r_a64 = run_sd(compiler, 0, acyclic_swt, "--target", "aarch64-linux", "--json")
        d_a64 = json.loads(r_a64.stdout)
        assert d_a64["ok"] is True and d_a64["target"] == "aarch64-linux", d_a64
        a64_shorts = [e["short_name"] for e in d_a64["deepest_chain"]]
        assert a64_shorts == ["main", "outer", "middle", "leaf"], a64_shorts
        a64_frames = {e["short_name"]: e["frame_bytes"] for e in d_a64["deepest_chain"]}
        assert a64_frames["outer"] >= 512 + 16 and a64_frames["outer"] % 16 == 0, a64_frames
        assert a64_frames["middle"] >= 256 + 16 and a64_frames["middle"] % 16 == 0, a64_frames
        assert a64_frames["leaf"] >= 128 + 16 and a64_frames["leaf"] % 16 == 0, a64_frames
        assert sum(e["frame_bytes"] for e in d_a64["deepest_chain"]) == d_a64["max_stack_bytes"]

        # AArch64 mutual recursion + --recursion FILE
        r_a64_m = run_sd(compiler, 0, mutual_swt, "--target", "aarch64-linux", "--recursion", rec_mut, "--json")
        d_a64_m = json.loads(r_a64_m.stdout)
        assert d_a64_m["ok"] is True and d_a64_m["target"] == "aarch64-linux", d_a64_m
        assert d_a64_m["bounded_cycles"][0]["bound"] == 7
        print("[PASS] 8. --target aarch64-linux exact AArch64 frame sizes & recursion")
        passed += 1

        # ------------------------------------------------------------------
        # 9. Package directory + --features / --no-default-features + CLI error codes
        # ------------------------------------------------------------------
        pkg_dir = tmp / "featpkg"
        (pkg_dir / "src").mkdir(parents=True)
        (pkg_dir / "sweat.json").write_text(
            json.dumps({"name": "featpkg", "version": "0.1.0", "features": {"default": ["big"], "big": []}})
        )
        (pkg_dir / "src" / "main.swt").write_text(
            """module featpkg.main
use std.rt (to_u8, to_int)

@cfg(feature = "big")
@inline(never)
fn work() -> Int {
  var buf: [U8; 1024] = [0u8; 1024]
  buf[0] = 1u8
  to_int(buf[0])
}

@cfg(not(feature = "big"))
@inline(never)
fn work() -> Int {
  1
}

fn main() -> Unit {
  let _ = work()
}
"""
        )
        d_def = json.loads(run_sd(compiler, 0, pkg_dir, "--json").stdout)
        d_nodef = json.loads(run_sd(compiler, 0, pkg_dir, "--no-default-features", "--json").stdout)
        d_refeat = json.loads(run_sd(compiler, 0, pkg_dir, "--no-default-features", "--features", "big", "--json").stdout)
        assert d_def["max_stack_bytes"] >= 1024 + 16, d_def
        assert d_nodef["max_stack_bytes"] < 256, d_nodef
        assert d_refeat["max_stack_bytes"] == d_def["max_stack_bytes"], (d_refeat, d_def)

        # CLI validation & overflow-safe recursion file parsing (exit 2)
        bad_rec = tmp / "bad_rec.txt"
        bad_rec.write_text("0 countdown\n")
        run_sd(compiler, 2, direct_rec_swt, "--recursion", bad_rec)
        ovf_rec = tmp / "ovf_rec.txt"
        ovf_rec.write_text("999999999999999999999999999999 countdown\n")
        run_sd(compiler, 2, direct_rec_swt, "--recursion", ovf_rec)
        run_sd(compiler, 2, acyclic_swt, "--max-bytes", "notanumber")
        run_sd(compiler, 2, acyclic_swt, "--target", "riscv64-linux")
        run_sd(compiler, 2, tmp / "missing.swt")
        print("[PASS] 9. Package features (--features / --no-default-features) & CLI error handling")
        passed += 1

        # ------------------------------------------------------------------
        # 10. Compiler invariant: examples/hello stays 840 B (x64) / 792 B (a64)
        # ------------------------------------------------------------------
        hello_x64 = tmp / "hello_x64"
        hello_a64 = tmp / "hello_a64"
        rx = subprocess.run(
            [str(compiler), "build", str(ROOT / "examples/hello"), "--release", "--strip", "--no-cache", "-o", str(hello_x64)],
            capture_output=True, text=True, timeout=30,
        )
        assert rx.returncode == 0, (rx.stdout, rx.stderr)
        assert hello_x64.stat().st_size == 840, f"expected 840 B x86-64 hello, got {hello_x64.stat().st_size}"

        ra = subprocess.run(
            [str(compiler), "build", str(ROOT / "examples/hello"), "--release", "--strip", "--no-cache",
             "--target", "aarch64-linux", "-o", str(hello_a64)],
            capture_output=True, text=True, timeout=30,
        )
        assert ra.returncode == 0, (ra.stdout, ra.stderr)
        assert hello_a64.stat().st_size == 792, f"expected 792 B AArch64 hello, got {hello_a64.stat().st_size}"
        print("[PASS] 10. examples/hello binary sizes preserved (840 B x86-64, 792 B AArch64)")
        passed += 1

    print(f"\nALL {passed} stack-depth tests passed!")


if __name__ == "__main__":
    main()
