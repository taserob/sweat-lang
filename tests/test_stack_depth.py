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


def x64_instructions(binary: Path, sym_suffix: str) -> list[list[str]] | None:
    """Return AT&T instructions split into mnemonic and operands."""
    objdump = shutil.which("objdump")
    if not objdump:
        return None
    text = subprocess.check_output([objdump, "-d", "--no-show-raw-insn", str(binary)],
                                   text=True, timeout=15)
    match = re.search(rf"^[0-9a-f]+ <[^>]*{re.escape(sym_suffix)}(?:_\w+)?>:$", text, re.M)
    assert match, sym_suffix
    return [line.split(":", 1)[1].strip().split() for line in
            text[match.end():].strip().split("\n\n", 1)[0].splitlines() if ":" in line]


def parse_x64_objdump_frame_bytes(binary: Path, sym_suffix: str) -> int | None:
    """Count the return address, frame pointer, allocation and register pushes."""
    ops = x64_instructions(binary, sym_suffix)
    if ops is None:
        return None
    assert ops[:2] == [["push", "%rbp"], ["mov", "%rsp,%rbp"]], ops[:2]
    size = 16
    i = 2
    if ops[i:i+2] == [["push", "%rsi"], ["push", "%rdi"]]:
        size += 16
        i += 2
    if ops[i][0] == "sub" and ops[i][1].endswith(",%rsp"):
        size += int(ops[i][1].split(",")[0][1:], 0)
        i += 1
    elif ops[i][0] == "mov" and ops[i][1].endswith(",%r11d") and "_SW_probe" in " ".join(ops[i + 1]):
        size += int(ops[i][1].split(",")[0][1:], 0)
        i += 2
    while ops[i][0] == "push" and ops[i][1] in ("%rbx", "%r12", "%r13", "%r14", "%r15"):
        size += 8
        i += 1
    return size


def check_method_names(compiler, tmp):
    # The generic member's AST ID can equal a free function's symbol ID.
    # Padding overlaps these ranges without changing the reachable graph.
    source = tmp / "names.swt"
    source.write_text("""module names
fn pad() { let _ = List.from([%s]) }
struct Pocket[T] { x: T }
impl[T] Pocket[T] {
  @inline(never)
  fn get(ref self) -> T {
    var keep = [0; 4]
    keep[0] = 1
    self.x
  }
}
@inline(never)
fn get() -> Int {
  var keep = [0; 4]
  keep[0] = 1
  keep[0] - 1
}
struct Factory { n: Int }
impl Factory {
  @inline(never)
  fn get[T](x: T) -> T {
    var keep = [0; 4]
    keep[0] = 1
    x
  }
}
fn main() {
  let p = Pocket.[Int](x: 1)
  let _ = Factory.get.[Int](get() + p.get())
}
""" % ",".join(["0"] * 127))
    names = ["names.get", "names.Pocket.get", "names.Factory.get"]
    limits = [f"--budget={name}=512" for name in names]
    for target in ("x86_64", "aarch64"):
        for mode in ("--no-opt", "--release"):
            args = [source, "--target", target, mode, "--json"]
            report = json.loads(run_sd(compiler, 0, *args, *limits).stdout)
            assert [b["name"] for b in report["budgets"]] == names, report
            assert {f["name"] for f in report["top_frames"]} == {*names, "names.main"}, report
    assert "ambiguous" in run_sd(compiler, 2, source, "--budget=get=512").stderr


def check_element_equality(compiler, tmp):
    source = tmp / "equality.swt"
    source.write_text("""module equality
struct Item { n: Int }
impl Item {
  @inline(never)
  fn eq(ref self, ref other: Item) -> Bool {
    var keep = [0; 4]
    keep[0] = 1
    self.n == other.n && keep[0] == 1
  }
}
fn main() {
  let a = Option.some(Box.new([(Item(n: 4), 3)]))
  assert a == a
}
""")
    for target in ("x86_64", "aarch64"):
        for mode in ("--release", "--no-opt"):
            report = json.loads(run_sd(compiler, 0, source, "--target", target, mode, "--json").stdout)
            assert [e["name"] for e in report["deepest_chain"]] == [
                "equality.main", "equality.Item.eq"
            ], report


def check_budgets(compiler, source, report):
    """A passing global limit can hide a tighter limit on one branch."""
    assert "budgets" not in report
    frames = {f["short_name"]: f["frame_bytes"] for f in report["top_frames"]}
    middle = frames["middle"] + frames["leaf"]
    shallow = frames["shallow"]
    assert all(e["short_name"] != "shallow" for e in report["deepest_chain"])
    args = [source, "--target", report["target"], "--" + report["opt"], "--top=0",
            "--max-bytes", report["max_stack_bytes"]]
    budgets = ["--budget", f"middle={middle}", f"--budget=app.shallow={shallow}"]
    exact = json.loads(run_sd(compiler, 0, *args, *budgets, "--json").stdout)
    assert exact["ok"] and not exact["top_frames"]
    assert exact["budgets"] == [
        {"name": "app.middle", "max_stack_bytes": middle, "max_bytes_limit": middle, "status": "ok"},
        {"name": "app.shallow", "max_stack_bytes": shallow, "max_bytes_limit": shallow, "status": "ok"},
    ]
    assert exact["deepest_chain"] == report["deepest_chain"]
    for i, (name, size) in enumerate((("middle", middle), ("shallow", shallow))):
        tighter = budgets.copy()
        tighter[1 + i] = ("--budget=" if i else "") + f"{name}={size - 1}"
        failed = json.loads(run_sd(compiler, 1, *args, *tighter, "--json").stdout)
        assert not failed["ok"] and not failed["exceeded_limit"]
        assert failed["budgets"][i]["status"] == "exceeded"
        assert failed["budgets"][1 - i]["status"] == "ok"
    human = run_sd(compiler, 1, *args, "--budget=middle=0", "--human")
    assert f"app.middle  {middle} B (limit: 0 B) [exceeded] by {middle} B" in human.stdout
    assert f"including {frames['leaf']} B via app.leaf" in human.stdout
    assert "Largest stack frames" not in human.stdout


def check_self_calls(compiler, tmp, acyclic, tail, mixed):
    blocked = tmp / 'blocked "calls".swt'
    blocked.write_text("""module blocked
struct Guard { n: Int }
impl Drop for Guard {
  fn drop(inout self) { assert self.n > 0 }
}
@inline(never)
fn cleanup(n: Int) -> Int {
  if n == 0 { return 0 }
  let guard = Guard(n: n)
  cleanup(guard.n - 1)
}
@inline(never)
fn post(n: Int) -> Int {
  ensures result == 0
  if n == 0 { return 0 }
  post(n - 1)
}
@inline(never)
fn borrowed(ref n: Int) -> Int {
  if n == 0 { return 0 }
  let next = n - 1
  borrowed(next)
}
@inline(never)
fn nested(n: Int) -> Int {
  if n == 0 { return 0 }
  nested(nested(n - 1))
}
fn hidden(n: Int) -> Int { hidden(n) }
fn main() {
  let n = 4
  assert cleanup(n) + post(n) + borrowed(n) + nested(n) == 0
}
""")
    bounds = tmp / "mixed-bounds.txt"
    bounds.write_text("8 recurse\n")
    assert "--self-calls" in run_sd(compiler, 0, "--help").stdout
    run_sd(compiler, 2, tail, "--self-calls=bad")

    for target in ("x86_64-linux", "aarch64-linux"):
        common = ["--target", target, "--top", "0"]

        def sites(source, rc, *args):
            cmd = [source, *common, *args, "--json"]
            base = json.loads(run_sd(compiler, rc, *cmd).stdout)
            data = json.loads(run_sd(compiler, rc, *cmd, "--self-calls").stdout)
            rows = data.pop("self_calls")
            assert data == base and "self_calls" not in base, (base, data)
            assert all(row["file"] == str(source) for row in rows)
            return [(r["name"], r["line"], r["column"], r["kind"]) for r in rows]

        assert sites(acyclic, 0) == []
        assert sites(tail, 0, "--release", "--budget=accumulate=1024") == [
            ("tail.accumulate", 9, 3, "jump")]
        expected = [("mixed.recurse", 5, 26, "jump"), ("mixed.recurse", 6, 7, "call")]
        assert sites(mixed, 1, "--release", "--allow-unbounded", "--budget=recurse=1024") == expected
        assert sites(mixed, 0, "--release", "--recursion", bounds) == expected
        assert sites(blocked, 1, "--release") == [
            ("blocked.cleanup", 10, 3, "call"),
            ("blocked.post", 16, 3, "call"),
            ("blocked.borrowed", 22, 3, "call"),
            ("blocked.nested", 27, 3, "jump"),
            ("blocked.nested", 27, 10, "call"),
        ]
        # The backends can make different decisions with optimization disabled.
        no_opt = sites(tail, 0, "--allow-unbounded", "--no-opt")
        status = json.loads(run_sd(compiler, 0, tail, *common, "--no-opt", "--allow-unbounded", "--json").stdout)
        assert no_opt == [("tail.accumulate", 9, 3, "call" if status["unbounded_cycles"] else "jump")]
        human = run_sd(compiler, 1, mixed, *common, "--release", "--self-calls", "--human").stdout
        assert f"{mixed}:5:26  mixed.recurse  [jump]" in human
        assert f"{mixed}:6:7  mixed.recurse  [call]" in human
        assert "Direct self-calls" not in run_sd(compiler, 1, mixed, *common).stdout


def check_startup_result(compiler, tmp):
    """The entry point reserves a single aligned result slot for a failing main."""
    src = tmp / "startup.swt"
    for target in ("x86_64", "aarch64"):
        args = [src, "--target", target, "--release"]

        def report(*opts, rc=0):
            return json.loads(run_sd(compiler, rc, *args, *opts, "--json").stdout)

        # The one-byte enum tag plus the payload crosses a 16-byte edge.
        for n, slot in ((15, 16), (16, 32), (31, 32), (32, 48), (64, 80)):
            src.write_text(f"""module startup
fn main() fails [U8; {n}] {{
  if false {{ fail [0u8; {n}] }}
}}
""")
            data = report()
            root, = data["roots"]
            chain = sum(row["total_bytes"] for row in data["deepest_chain"])
            limit = chain + slot
            assert root["startup_result_bytes"] == slot, data
            assert root["max_stack_bytes"] == data["max_stack_bytes"] == limit
            exact = report(f"--max-bytes={limit}", f"--budget=main={chain}")
            assert exact["budgets"][0]["max_stack_bytes"] == chain
            assert report(f"--max-bytes={limit - 1}", rc=1)["exceeded_limit"]
            if target == "x86_64":
                exe = tmp / "entry"
                subprocess.run([compiler, "build", src, "--release", "--strip", "--no-cache",
                                "-o", exe], check=True, timeout=30)
                ops = x64_instructions(exe, "_start")
                if ops is not None:
                    assert ["sub", f"${slot:#x},%rsp"] in ops, ops
        assert "Startup result slot: 80 B" in run_sd(compiler, 0, *args, "--human").stdout

        # A larger export has no startup charge and can still be the deepest root.
        src.write_text(src.read_text() + """export fn other(n: Int) -> Int {
  var a = [0; 128]
  a[0] = n
  a[0]
}
""")
        data = report()
        roots = {r["short_name"]: r for r in data["roots"]}
        assert roots["main"]["startup_result_bytes"] == 80
        assert "startup_result_bytes" not in roots["other"]
        assert data["max_stack_bytes"] == roots["other"]["max_stack_bytes"]
        assert data["deepest_chain"][0]["short_name"] == "other"

        # A representable bounded chain can overflow only when adding startup.
        src.write_text("""module startup
@inline(never)
fn rec(n: Int) -> Int {
  if n == 0 { return 0 }
  1 + rec(n - 1)
}
fn main() fails [U8; 256] {
  if false { fail [0u8; 256] }
  let _ = rec(4)
}
""")
        bounds = tmp / "startup.bounds"
        bounds.write_text("3 rec\n")
        opts = ["--recursion", bounds]
        data = report(*opts)
        main = data["deepest_chain"][0]["frame_bytes"]
        weight = data["bounded_cycles"][0]["frame_bytes_sum"]
        slot = data["roots"][0]["startup_result_bytes"]
        assert slot == 272 and 0 < weight <= slot
        assert data["max_stack_bytes"] == main + weight * 3 + slot
        maximum = (1 << 64) - 1
        count = (maximum - main) // weight
        bounds.write_text(f"{count} rec\n")
        data = report(*opts, f"--max-bytes={maximum}", f"--budget=main={maximum}", rc=1)
        assert data["estimate_overflow"] and data["exceeded_limit"]
        assert data["max_stack_bytes"] == data["roots"][0]["max_stack_bytes"] == maximum
        assert data["budgets"][0]["max_stack_bytes"] == main + weight * count
        assert data["budgets"][0]["status"] == "ok"


def check_a64_page_frames(compiler, tmp):
    """Shifted SUB immediates allocate entire pages, including any padding."""
    src, exe = tmp / "page.swt", tmp / "page"
    for size, reserved in ((4000, 4016), (4080, 4096), (4096, 8192), (65536, 69632)):
        src.write_text(f"""module page
use std.rt (to_int)
@inline(never) fn page(i: Int) -> Int {{
  var buf = [0u8; {size}]
  buf[0] = 9u8
  to_int(buf[i])
}}
fn main() {{ assert page(0) == 9 }}
""")
        args = [src, "--target", "aarch64", "--release"]
        frame = reserved + 16  # saved frame pointer and link register
        data = json.loads(run_sd(compiler, 0, *args, f"--budget=page.page={frame}", "--json").stdout)
        assert data["budgets"][0]["max_stack_bytes"] == frame, data
        run_sd(compiler, 1, *args, f"--budget=page.page={frame - 1}")
        subprocess.run([compiler, "build", *args, "--strip", "--no-cache", "-o", exe],
                       check=True, timeout=30)
        # STP x29,x30,[sp,#-16]!; MOV x29,sp; SUB sp,sp,#imm{,lsl #12}
        encoded = reserved if reserved < 4096 else (1 << 12) | (reserved >> 12)
        sub = 0xd10003ff | (encoded << 10)
        assert bytes.fromhex("fd7bbfa9 fd030091") + sub.to_bytes(4, "little") in exe.read_bytes()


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
        # Call-free leaf functions use 8-byte alignment (no outgoing call needs 16-byte RSP);
        # non-leaf callers (`outer`, `middle`, `main`) preserve 16-byte SysV alignment.
        assert frames["leaf"] >= 128 + 16 and frames["leaf"] % 8 == 0, frames
        assert frames["main"] >= 16 and frames["main"] % 16 == 0, frames
        assert frames["outer"] > frames["middle"] > frames["leaf"], frames
        assert sum(e["frame_bytes"] for e in d["deepest_chain"]) == d["max_stack_bytes"], d

        # stack-depth measures release code without DWARF. Debug builds may
        # materialize additional temporaries, so compare the same codegen mode.
        acyclic_bin = tmp / "acyclic_x64"
        rb = subprocess.run(
            [str(compiler), "build", str(acyclic_swt), "--release", "--strip", "--no-cache", "-o", str(acyclic_bin)],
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
        for n in (0, 1, 3, 10, 2**64 - 1):
            rows = json.loads(run_sd(compiler, 0, acyclic_swt, "--top", n, "--json").stdout)["top_frames"]
            assert rows == d["top_frames"][:n]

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
        check_a64_page_frames(compiler, tmp)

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

        # 11. Independent stack budgets include callees and work off the deepest chain.
        for report in (d, d_a64, d_noopt):
            check_budgets(compiler, acyclic_swt, report)
        print("[PASS] 11. Per-function stacks, repeated budgets, exact and off-chain limits")
        passed += 1

        # 12. Explicit budgets require a finite bound, even when other cycles are allowed.
        maximum = 2**64 - 1
        for name in ("countdown", "main"):
            raw = run_sd(compiler, 1, direct_rec_swt, "--allow-unbounded", f"--budget={name}={maximum}", "--json")
            item = json.loads(raw.stdout)["budgets"][0]
            assert item["status"] == "unbounded" and item["max_stack_bytes"] is None
        rec_ovf = tmp / "rec_overflow.txt"
        rec_ovf.write_text(f"{maximum} countdown\n")
        raw = run_sd(compiler, 1, direct_rec_swt, "--recursion", rec_ovf, f"--budget=main={maximum}", "--json")
        item = json.loads(raw.stdout)["budgets"][0]
        assert item["status"] == "overflow" and item["max_stack_bytes"] is None
        # Saturation must not make an overflowing estimate equal to the largest limit.
        for target in ("x86_64", "aarch64"):
            args = [direct_rec_swt, "--target", target, "--recursion", rec_ovf]
            info = json.loads(run_sd(compiler, 0, *args, "--json").stdout)
            assert info["estimate_overflow"] and info["max_stack_bytes"] == maximum
            assert not info["exceeded_limit"]
            raw = run_sd(compiler, 1, *args, f"--max-bytes={maximum}", "--json")
            failed = json.loads(raw.stdout)
            assert not failed["ok"] and failed["exceeded_limit"] and failed["estimate_overflow"]
            human = run_sd(compiler, 1, *args, f"--max-bytes={maximum}", "--human")
            assert "[EXCEEDED: estimate overflow]" in human.stdout and "by 0 B" not in human.stdout
        for report in (d_mb, d_a64_m):
            entries = {e["short_name"]: e for e in report["deepest_chain"]}
            total = report["bounded_cycles"][0]["total_bytes"] + entries["tail_leaf"]["frame_bytes"]
            raw = run_sd(compiler, 1, mutual_swt, "--target", report["target"], "--recursion", rec_mut,
                         f"--budget=mrec.ping={total}", f"--budget=pong={total - 1}", "--json")
            rows = json.loads(raw.stdout)["budgets"]
            assert [(r["max_stack_bytes"], r["status"]) for r in rows] == [(total, "ok"), (total, "exceeded")]
        # A short unresolved cycle must not disappear behind a larger finite sibling.
        branch = tmp / "branch.swt"
        branch.write_text("""module branch
@inline(never)
fn recurse(n: Int) -> Int {
  if n == 0 { return n }
  1 + recurse(n - 1)
}
@inline(never)
fn large(n: Int) -> Int {
  var buf = [0; 256]
  buf[0] = n
  buf[0]
}
fn main() {
  let _ = large(1) + recurse(2)
}
""")
        raw = run_sd(compiler, 0, branch, "--allow-unbounded", "--budget=large=8192", "--json")
        assert json.loads(raw.stdout)["deepest_chain"][-1]["short_name"] == "large"
        raw = run_sd(compiler, 1, branch, "--allow-unbounded", "--budget=large=8192", "--budget=main=8192", "--json")
        assert [row["status"] for row in json.loads(raw.stdout)["budgets"]] == ["ok", "unbounded"]
        # A representable cycle may overflow only when a larger caller frame is added.
        caller = tmp / "caller.swt"
        caller.write_text(branch.read_text().replace("buf[0] = n", "buf[0] = recurse(n)"))
        for target in ("x86_64", "aarch64"):
            args = [caller, "--target", target, "--recursion", rec_ovf, "--max-bytes", maximum, "--json"]
            rec_ovf.write_text("1 recurse\n")
            plain = json.loads(run_sd(compiler, 0, *args).stdout)
            weight = plain["bounded_cycles"][0]["frame_bytes_sum"]
            assert "estimate_overflow" not in plain and plain["max_stack_bytes"] > 2 * weight
            rec_ovf.write_text(f"{maximum // weight} recurse\n")
            info = json.loads(run_sd(compiler, 1, *args, f"--budget=recurse={maximum}").stdout)
            assert info["estimate_overflow"] and info["exceeded_limit"]
            assert info["budgets"][0]["status"] == "ok"
            assert info["budgets"][0]["max_stack_bytes"] == maximum // weight * weight
        print("[PASS] 12. Bounded recursive budgets, unbounded sibling paths and overflow")
        passed += 1

        # 13. Bad inputs must never silently disable a check.
        assert "--budget NAME=BYTES" in run_sd(compiler, 0, "--help").stdout
        for arg in ("--budget", "--budget=", "--budget==1", "--budget=main", "--budget=main=",
                    "--budget=main=-1", "--budget=main=1=2", f"--budget=main={maximum + 1}"):
            assert "NAME=BYTES" in run_sd(compiler, 2, acyclic_swt, arg).stderr
        assert "unknown or unreachable" in run_sd(compiler, 2, acyclic_swt, "--budget=unused=64").stderr
        assert "duplicate" in run_sd(compiler, 2, acyclic_swt, "--budget=main=1", "--budget=app.main=2").stderr
        inline = tmp / "inlined.swt"
        inline.write_text("""module demo
@inline(always)
fn twice(x: Int) -> Int { x + x }
fn ignored() -> Int { 42 }
fn main() { let _ = twice(2) }
""")
        assert "unknown or unreachable" in run_sd(compiler, 2, inline, "--budget=ignored=64").stderr
        omitted = run_sd(compiler, 2, inline, "--target", "x86_64", "--release", "--budget=twice=0")
        assert "no standalone frame" in omitted.stderr
        run_sd(compiler, 0, inline, "--target", "x86_64", "--no-opt", "--budget=twice=1024")
        for target in ("x86_64", "aarch64"):
            plain = json.loads(run_sd(compiler, 0, inline, "--target", target, "--json").stdout)
            checked = json.loads(run_sd(compiler, 0, inline, "--target", target, "--json", "--budget=main=1024").stdout)
            assert checked.pop("budgets")[0]["max_stack_bytes"] == plain["max_stack_bytes"]
            assert checked == plain
        ambiguous = run_sd(compiler, 2, dyn_swt, "--budget", "work=1024")
        assert all(word in ambiguous.stderr for word in ("ambiguous", "dyntest.Big.work", "dyntest.Small.work"))
        raw = run_sd(compiler, 0, dyn_swt, "--budget=Big.work=4096", "--budget=dyntest.Small.work=4096", "--json")
        assert [b["name"] for b in json.loads(raw.stdout)["budgets"]] == ["dyntest.Big.work", "dyntest.Small.work"]
        check_method_names(compiler, tmp)
        check_element_equality(compiler, tmp)
        print("[PASS] 13. Budget validation, ambiguity and qualified names")
        passed += 1

        # Only the backend knows whether this particular call became a jump.
        tail = tmp / "tail.swt"
        tail.write_text("""module tail
@inline(never)
fn advance(i: Int, value: Int) -> Int {
  value + i
}
@inline(never)
fn accumulate(i: Int, value: Int) -> Int {
  if i == 0 { return value }
  accumulate(i - 1, advance(i, value))
}
fn main() {
  assert accumulate(1000000, 0) == 500000500000
}
""")
        mixed = tmp / "mixed.swt"
        mixed.write_text("""module mixed
@inline(never)
fn recurse(x: Int) -> Int {
  if x < 2 { return x }
  if x % 2 == 0 { return recurse(x - 1) }
  1 + recurse(x - 2)
}
fn main() {
  let _ = recurse(7)
}
""")
        for target in ("x86_64-linux", "aarch64-linux"):
            args = ["--target", target, "--release"]
            report = json.loads(run_sd(compiler, 0, tail, *args, "--budget=accumulate=1024", "--json").stdout)
            frames = {f["short_name"]: f["frame_bytes"] for f in report["top_frames"]}
            assert not report["unbounded_cycles"] and not report["bounded_cycles"]
            # Evaluating the argument still calls advance on the current frame.
            limit = frames["accumulate"] + frames["advance"]
            assert report["budgets"][0]["max_stack_bytes"] == limit, report
            run_sd(compiler, 1, tail, *args, f"--budget=accumulate={limit - 1}")
            run_sd(compiler, 1, mixed, *args, "--budget=recurse=1024")
            exe = tmp / "accumulate"
            subprocess.run([compiler, "build", tail, *args, "--strip", "--no-cache", "-o", exe], check=True, timeout=30)
            qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
            if target == "x86_64-linux":
                subprocess.run([exe], check=True, timeout=10)
            elif qemu:
                subprocess.run([qemu, exe], check=True, timeout=10)
        # The x86-64 backend retains this call with optimization disabled.
        run_sd(compiler, 1, tail, "--target", "x86_64-linux", "--no-opt", "--budget=accumulate=1024")
        print("[PASS] 14. Self-tail jumps, argument calls and mixed recursion")
        passed += 1

        check_self_calls(compiler, tmp, acyclic_swt, tail, mixed)
        print("[PASS] 15. Optional direct self-call sites, mixed recursion and retained frames")
        passed += 1

        check_startup_result(compiler, tmp)
        print("[PASS] 16. Startup result space, independent roots and overflow")
        passed += 1

        # Below-RSP scratch adds to the final frame, even if a later
        # expression needs more spill space than the loop itself.
        kernels = tmp / "kernels.swt"
        kernel = """
@inline(never)
fn NAME(n: USize, limit: F32) EFFECT -> F32 {
  var src = [1.0f32; 65537]
  var dst = [0.0f32; 65537]
  PREFIX for i in 0usize..n {
    GUARDvar x = src[i]
    while x < limit { x = x * 1.5f32 + 1.0f32 }
    dst[i] = x
  }
  dst[0usize]
}
"""
        kinds = {"plain": "", "packed": "simd", "workers": "par simd"}
        kernels.write_text("module kernels\nuse std.io (println)\n" + "".join(
            kernel.replace("NAME", name).replace("PREFIX", prefix)
            .replace("GUARD", "if i == 0xffffffffusize { break }\n    " if not prefix else "")
            .replace("EFFECT", "io" if "par" in prefix else "")
            for name, prefix in kinds.items()) + "fn main() io {\n" + "".join(
                f'  println("{{{name}(65537usize, 40.0f32)}}")\n' for name in kinds) + "}\n")
        lint = subprocess.run([compiler, "lint", kernels], capture_output=True, text=True, timeout=30)
        assert lint.returncode == 0 and "L2218" not in lint.stdout + lint.stderr, lint
        args = [kernels, "--release", "--target", "x86_64-linux", "--json"]
        frames = {f["short_name"]: f["frame_bytes"] for f in
                  json.loads(run_sd(compiler, 0, *args).stdout)["top_frames"]}
        # Worker scratch (272) plus thunk and feature-probe saves (56).
        for name, extra in (("packed", 64), ("workers", 328)):
            size = frames[name]
            assert size >= frames["plain"] + extra, frames
            run_sd(compiler, 0, *args, f"--budget={name}={size}")
            run_sd(compiler, 1, *args, f"--budget={name}={size - 1}")
        print("[PASS] 17. SIMD and parallel loop scratch, budgets and io usage")
        passed += 1

    print(f"\nALL {passed} stack-depth tests passed!")


if __name__ == "__main__":
    main()
