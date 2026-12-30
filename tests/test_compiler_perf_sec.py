#!/usr/bin/env python3
"""Comprehensive verification suite for Milestones D & E:
  D1: Small match/else inlining into callers (zero call, exact output, 0 leaks)
  D2: x86-64 leaf-only RSI/RDI GPR allocation + RA_IVF_XSTRING_OP safety
  D3: Persistent futex worker pool in par_loop.swt (<=15 clones across 100 dispatches)
  E1: Security lints L2223 (immutable let SQL), L2225..L2228 taint + Safe* clearing (L2224 reserved for const bounds)
  E2: Machine-applicable fix-its for E0901, E0621, E0601, L2213, L2218, L2222
  E3: Loop/#xs/.len() bounds + --verify-traps (E1911 + MF_TRAP_PROVED trap elision)
  +  @realtime stack-only custom Drop (rt_type_owns_heap)
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWEAT = os.environ.get("SWEAT_BIN", os.path.join(ROOT, "build", "sweat-stage2"))

passed = 0
failed = 0


def run_cmd(cmd, cwd=ROOT, timeout=60):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def ok(name):
    global passed
    passed += 1
    print(f"  [PASS] {name}")


def fail(name, detail=""):
    global failed
    failed += 1
    print(f"  [FAIL] {name}: {detail}")


def check_true(cond, name, detail=""):
    if cond:
        ok(name)
    else:
        fail(name, detail)


def parse_json_diags(stderr_text):
    diags = []
    for line in stderr_text.splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict) and "code" in obj:
                diags.append(obj)
        except json.JSONDecodeError:
            pass
    return diags


def diag_line(d):
    if "line" in d:
        return d["line"]
    p = d.get("primary") or {}
    return (p.get("start") or {}).get("line", 0)


def apply_first_fix(src_text, diag):
    fixes = diag.get("fixes") or []
    if not fixes:
        return None
    edits = fixes[0].get("edits") or []
    if not edits:
        return None
    raw = src_text.encode("utf-8")
    norm = []
    for e in edits:
        sp = e.get("span") or e
        if "start" in sp and isinstance(sp["start"], dict) and "byte" in sp["start"]:
            sb = sp["start"]["byte"]
            eb = sp["end"]["byte"]
        elif "start_byte" in e and "end_byte" in e:
            sb = e["start_byte"]
            eb = e["end_byte"]
        else:
            lines = src_text.splitlines(keepends=True)
            def lc_to_byte(ln, col):
                off = sum(len(lines[i].encode("utf-8")) for i in range(ln - 1))
                return off + (col - 1)
            st = sp.get("start") or {}
            en = sp.get("end") or {}
            sb = lc_to_byte(st.get("line", e.get("start_line", 1)), st.get("col", e.get("start_col", 1)))
            eb = lc_to_byte(en.get("line", e.get("end_line", 1)), en.get("col", e.get("end_col", 1)))
        rep_txt = e.get("new_text", e.get("replacement", ""))
        norm.append((sb, eb, rep_txt.encode("utf-8")))
    norm.sort(key=lambda t: t[0], reverse=True)
    for sb, eb, rep in norm:
        raw = raw[:sb] + rep + raw[eb:]
    return raw.decode("utf-8")


def disasm_fn(bin_path, fn_substr):
    r = run_cmd(["objdump", "-d", bin_path])
    if r.returncode != 0:
        return ""
    out = []
    inside = False
    for line in r.stdout.splitlines():
        if re.match(r"^[0-9a-f]+ <.*>:$", line):
            inside = fn_substr in line
        if inside:
            out.append(line)
    return "\n".join(out)


def test_d1_match_else_inlining(tmp):
    print("\n=== D1: Small match/else Inlining ===")
    src = os.path.join(tmp, "d1_inline.swt")
    bin_rel = os.path.join(tmp, "d1_rel")
    bin_noopt = os.path.join(tmp, "d1_noopt")
    with open(src, "w") as f:
        f.write("""module d1_inline

use std.io (println)

enum Mode {
  Zero
  Add(Int)
  Mul(Int)
}

fn step_mode(m: Mode, acc: Int) -> Int {
  match m {
    .Zero { acc }
    .Add(v) { acc + v }
    .Mul(v) { acc * v }
  }
}

fn unwrap_or_default(opt: Option[Int], fallback: Int) -> Int {
  opt else fallback
}

@inline(never)
fn run_loop(n: Int) -> Int {
  var acc = 1
  for i in 0..n {
    let m = if i % 3 == 0 {
      Mode.Add(2)
    } else if i % 3 == 1 {
      Mode.Mul(1)
    } else {
      Mode.Zero
    }
    acc = step_mode(m, acc)
    let o = if i % 2 == 0 { Option.some(3) } else { Option.none }
    acc = acc + unwrap_or_default(o, 1)
  }
  acc
}

fn main() io -> Unit {
  let r = run_loop(30)
  println(String.from_int(r))
}
""")
    r1 = run_cmd([SWEAT, "build", src, "--release", "--verify-codegen", "-o", bin_rel])
    check_true(r1.returncode == 0, "D1 release --verify-codegen build", r1.stderr)
    r2 = run_cmd([SWEAT, "build", src, "--no-opt", "-o", bin_noopt])
    check_true(r2.returncode == 0, "D1 no-opt build", r2.stderr)
    o1 = run_cmd([bin_rel])
    o2 = run_cmd([bin_noopt])
    check_true(o1.returncode == 0 and o1.stdout == o2.stdout and o1.stdout.strip() == "81",
               "D1 exact output release == no-opt == 81", f"rel={o1.stdout!r} noopt={o2.stdout!r}")
    asm = disasm_fn(bin_rel, "run_loop")
    has_step_call = "step_mode" in asm
    has_unwrap_call = "unwrap_or_default" in asm
    check_true(bool(asm) and not has_step_call and not has_unwrap_call,
               "D1 match & else helpers inlined (0 calls in run_loop)",
               f"step_call={has_step_call} unwrap_call={has_unwrap_call}\n{asm[:800]}")

    # Also test --check-leaks with heap-owning Option[String] inlined match/else
    src2 = os.path.join(tmp, "d1_heap.swt")
    with open(src2, "w") as f:
        f.write("""module d1_heap

use std.io (println)
use std.rt (to_int)

fn pick_str(o: Option[String]) -> USize {
  let s = o else "fallback"
  s.len()
}

fn main() io -> Unit {
  var total: USize = 0usize
  for i in 0..20 {
    let o = if i % 2 == 0 { Option.some("hello-" + String.from_int(i)) } else { Option.none }
    total = total + pick_str(o)
  }
  println(String.from_int(to_int(total)))
}
""")
    bin_h = os.path.join(tmp, "d1_heap_bin")
    rh = run_cmd([SWEAT, "build", src2, "--release", "--check-leaks", "-o", bin_h])
    check_true(rh.returncode == 0, "D1 heap inline build --check-leaks", rh.stderr)
    if rh.returncode == 0:
        oh = run_cmd([bin_h])
        check_true(oh.returncode == 0 and oh.stdout.strip() == "155",
                   "D1 heap inline runtime + 0 leaks", f"rc={oh.returncode} out={oh.stdout!r} err={oh.stderr!r}")

    # Hygiene regression: repeated inlining of NK_EX_ELSE nested inside tuple/call arguments
    src3 = os.path.join(tmp, "d1_nested_else.swt")
    with open(src3, "w") as f:
        f.write("""module d1_nested_else

use std.io (println)

fn add2(a: Int, b: Int) -> Int { a + b }

fn pair_unwrap(o1: Option[Int], o2: Option[Int]) -> Int {
  let p = (o1 else { let x = 3; x * 2 }, o2 else { let y = 4; y + 1 })
  add2(p.0, p.1)
}

@inline(never)
fn run_nested() -> Int {
  var acc = 0
  for i in 0..10 {
    let a = if i % 2 == 0 { Option.some(i) } else { Option.none }
    let b = if i % 3 == 0 { Option.some(i * 2) } else { Option.none }
    acc = acc + pair_unwrap(a, b) + pair_unwrap(b, a)
  }
  acc
}

fn main() io -> Unit {
  println(String.from_int(run_nested()))
}
""")
    bin_n = os.path.join(tmp, "d1_nested_bin")
    bin_n_noopt = os.path.join(tmp, "d1_nested_noopt")
    rn = run_cmd([SWEAT, "build", src3, "--release", "--verify-codegen", "--check-leaks", "-o", bin_n])
    rn2 = run_cmd([SWEAT, "build", src3, "--no-opt", "-o", bin_n_noopt])
    check_true(rn.returncode == 0 and rn2.returncode == 0, "D1 nested NK_EX_ELSE in tuple/call build --verify-codegen", rn.stderr + rn2.stderr)
    if rn.returncode == 0 and rn2.returncode == 0:
        on = run_cmd([bin_n])
        on2 = run_cmd([bin_n_noopt])
        check_true(on.returncode == 0 and on.stdout == on2.stdout and on.stdout.strip() == "233",
                   "D1 nested NK_EX_ELSE repeated inline exact output (release == no-opt == 233)", f"rc={on.returncode} rel={on.stdout!r} noopt={on2.stdout!r}")


def test_d2_leaf_rsi_rdi(tmp):
    print("\n=== D2: x86-64 Leaf-Only RSI/RDI Regalloc & RA_IVF_XSTRING_OP ===")
    src = os.path.join(tmp, "d2_regalloc.swt")
    bin_rel = os.path.join(tmp, "d2_rel")
    bin_noopt = os.path.join(tmp, "d2_noopt")
    with open(src, "w") as f:
        f.write("""module d2_regalloc

use std.io (println)
use std.rt (wrapping_add)

struct Pair4 {
  a: Int
  b: Int
  c: Int
  d: Int
}

@inline(never)
fn hot_leaf_9vars(n: Int) -> Int {
  var a = 1
  var b = 2
  var c = 3
  var d = 4
  var e = 5
  var f = 6
  var g = 7
  var h = 8
  var k = 9
  var i = 0
  while i < n {
    a = wrapping_add(a, b)
    b = wrapping_add(b, c)
    c = wrapping_add(c, d)
    d = wrapping_add(d, e)
    e = wrapping_add(e, f)
    f = wrapping_add(f, g)
    g = wrapping_add(g, h)
    h = wrapping_add(h, k)
    k = wrapping_add(k, a ^ i)
    i = i + 1
  }
  wrapping_add(wrapping_add(wrapping_add(a, b), wrapping_add(c, d)),
               wrapping_add(wrapping_add(e, f), wrapping_add(g, wrapping_add(h, k))))
}

@inline(never)
fn leaf_with_struct_copy(n: Int) -> Int {
  var x1 = 10
  var x2 = 20
  var x3 = 30
  var x4 = 40
  var x5 = 50
  var x6 = 60
  var x7 = 70
  var x8 = 80
  var p = Pair4(a: 1, b: 2, c: 3, d: 4)
  var i = 0
  while i < n {
    let q = Pair4(a: p.b + 1, b: p.c + 2, c: p.d + 3, d: p.a + i)
    p = q
    x1 = wrapping_add(x1, p.a)
    x2 = wrapping_add(x2, p.b)
    x3 = wrapping_add(x3, p.c)
    x4 = wrapping_add(x4, p.d)
    x5 = wrapping_add(x5, x1 ^ x2)
    x6 = wrapping_add(x6, x3 ^ x4)
    x7 = wrapping_add(x7, x5)
    x8 = wrapping_add(x8, x6)
    i = i + 1
  }
  wrapping_add(wrapping_add(x1 + x2, x3 + x4), wrapping_add(x5 + x6, x7 + x8))
}

fn main() io -> Unit {
  println(String.from_int(hot_leaf_9vars(100)))
  println(String.from_int(leaf_with_struct_copy(50)))
}
""")
    r1 = run_cmd([SWEAT, "build", src, "--release", "--verify-codegen", "-o", bin_rel])
    check_true(r1.returncode == 0, "D2 release --verify-codegen build", r1.stderr)
    r2 = run_cmd([SWEAT, "build", src, "--no-opt", "-o", bin_noopt])
    check_true(r2.returncode == 0, "D2 no-opt build", r2.stderr)
    o1 = run_cmd([bin_rel])
    o2 = run_cmd([bin_noopt])
    check_true(o1.returncode == 0 and o1.stdout == o2.stdout and len(o1.stdout.splitlines()) == 2,
               "D2 exact output release == no-opt", f"rel={o1.stdout!r} noopt={o2.stdout!r}")
    asm = disasm_fn(bin_rel, "hot_leaf_9vars")
    uses_si_di = ("%rsi" in asm or "%rdi" in asm or "%esi" in asm or "%edi" in asm)
    check_true(bool(asm) and uses_si_di,
               "D2 hot_leaf_9vars allocates RSI/RDI in leaf loop", asm[:800])


def test_d3_persistent_par_pool(tmp):
    print("\n=== D3: Persistent Futex Worker Pool in par_loop.swt ===")
    src = os.path.join(tmp, "d3_par_pool.swt")
    bin_p = os.path.join(tmp, "d3_par_pool")
    with open(src, "w") as f:
        f.write("""module d3_par_pool

use std.io (println)
use std.rt (heap_live_count, to_int)

@inline(never)
fn run_par_once(add_v: F32) io -> F32 {
  var src: [F32; 20000] = [1.0f32; 20000]
  var dst: [F32; 20000] = [0.0f32; 20000]
  let lim = 4.0f32
  par for i in 0usize..20000usize {
    var x = src[i]
    while x < lim {
      x = x + add_v
    }
    dst[i] = x
  }
  dst[0] + dst[19999]
}

fn main() io -> Unit {
  var bad = 0
  for round in 0..100 {
    let add_v = if round % 2 == 0 { 1.0f32 } else { 2.0f32 }
    let got = run_par_once(add_v)
    let exp = if round % 2 == 0 { 8.0f32 } else { 10.0f32 }
    if got != exp {
      bad = bad + 1
    }
  }
  let live = heap_live_count()
  println(String.from_int(bad) + ":" + String.from_int(to_int(live)))
}
""")
    rb = run_cmd([SWEAT, "build", src, "--release", "--strip", "--verify-codegen", "-o", bin_p])
    check_true(rb.returncode == 0, "D3 par_loop build --verify-codegen", rb.stderr)
    rr = run_cmd([bin_p])
    check_true(rr.returncode == 0 and rr.stdout.strip() == "0:0",
               "D3 100x par for exact F32 results (0 bad) and 0 heap live", f"rc={rr.returncode} out={rr.stdout!r}")
    if shutil.which("strace"):
        st = run_cmd(["strace", "-f", "-e", "trace=clone,clone3,sched_getaffinity", bin_p])
        clones = sum(1 for ln in st.stderr.splitlines() if "clone(" in ln or "clone3(" in ln)
        affs = sum(1 for ln in st.stderr.splitlines() if "sched_getaffinity(" in ln)
        check_true(st.returncode == 0 and 1 <= clones <= 15 and affs == 1,
                   f"D3 persistent pool: clones={clones} (1..15) & sched_getaffinity={affs} (==1) across 100 dispatches",
                   f"clones={clones} affs={affs}")
    else:
        ok("D3 strace skipped (not installed)")

    # Fork safety regression: parent runs par for, calls fork(), child runs par for without deadlocking
    src_fork = os.path.join(tmp, "d3_par_fork.swt")
    bin_fork = os.path.join(tmp, "d3_par_fork")
    with open(src_fork, "w") as f:
        f.write("""module d3_par_fork

use std.io (println)
use std.rt (syscall, addr_of, int_from_ptr)

@inline(never)
fn run_par_once(add_v: F32) io -> F32 {
  var src: [F32; 20000] = [1.0f32; 20000]
  var dst: [F32; 20000] = [0.0f32; 20000]
  let lim = 4.0f32
  par for i in 0usize..20000usize {
    var x = src[i]
    while x < lim {
      x = x + add_v
    }
    dst[i] = x
  }
  dst[0] + dst[19999]
}

fn main() io -> Unit {
  let p1 = run_par_once(1.0f32)
  let pid = unsafe { syscall(57, 0, 0, 0, 0, 0, 0) }
  if pid == 0 {
    let c1 = run_par_once(2.0f32)
    let c2 = run_par_once(1.0f32)
    let code = if c1 == 10.0f32 && c2 == 8.0f32 { 0 } else { 2 }
    unsafe { let _ = syscall(231, code, 0, 0, 0, 0, 0) }
  }
  var status: I32 = 0i32
  unsafe { let _ = syscall(61, pid, int_from_ptr(addr_of(status)), 0, 0, 0, 0) }
  let p2 = run_par_once(2.0f32)
  let ok_all = p1 == 8.0f32 && p2 == 10.0f32 && status == 0i32
  println(if ok_all { "fork-ok" } else { "fork-bad" })
}
""")
    rfb = run_cmd([SWEAT, "build", src_fork, "--release", "--strip", "-o", bin_fork])
    check_true(rfb.returncode == 0, "D3 par_loop fork-safety build", rfb.stderr)
    if rfb.returncode == 0:
        try:
            rfr = run_cmd([bin_fork], timeout=10)
            check_true(rfr.returncode == 0 and rfr.stdout.strip() == "fork-ok",
                       "D3 par_loop after fork() completes without deadlock in parent & child",
                       f"rc={rfr.returncode} out={rfr.stdout!r} err={rfr.stderr!r}")
        except subprocess.TimeoutExpired:
            fail("D3 par_loop after fork() completes without deadlock in parent & child", "DEADLOCKED (timeout 10s)")


def test_e1_security_lints(tmp):
    print("\n=== E1: Security Lints L2223, L2225..L2228 & Safe* Sanitizers (L2224 const bounds intact) ===")
    # 1. L2223: immutable let SQL allowed; dynamic interpolated SQL flagged
    sql_src = os.path.join(tmp, "e1_sql.swt")
    with open(sql_src, "w") as f:
        f.write("""module e1_sql

use std.sqlite (Db)

fn query_ok(ref db: Db) io fails String -> Unit {
  let q = "SELECT 1"
  let _ = db.exec(q)?
}

fn query_bad(ref db: Db, user: String) io fails String -> Unit {
  let q = "SELECT * FROM t WHERE name = '" + user + "'"
  let _ = db.exec(q)?
}

fn main() -> Unit {}
""")
    r = run_cmd([SWEAT, "lint", sql_src, "--strict-security", "--json"])
    diags = parse_json_diags(r.stderr)
    l2223 = [d for d in diags if d["code"] == "L2223"]
    check_true(len(l2223) == 1 and diag_line(l2223[0]) >= 10,
               "E1 L2223 permits immutable `let q = \"...\"` and flags dynamic SQL once",
               f"l2223={l2223}")

    # 2. L2225 (path traversal), L2226 (cmd injection), L2227 (XSS), L2228 (SSRF) + Safe* clearing
    sec_src = os.path.join(tmp, "e1_taint.swt")
    with open(sec_src, "w") as f:
        f.write("""module e1_taint

use std.fs (read_to_string)
use std.proc (Command)
use std.http (HttpRequest, HttpResponse, http_get)
use std.env (var_opt)

struct SafePath { raw: String }
impl SafePath {
  fn new(s: String) -> SafePath { SafePath(raw: s) }
  fn as_str(ref self) -> String { self.raw }
}

struct SafeHtml { raw: String }
impl SafeHtml {
  fn escape(s: String) -> SafeHtml { SafeHtml(raw: s) }
  fn as_str(ref self) -> String { self.raw }
}

struct SafeUrl { raw: String }
impl SafeUrl {
  fn parse(s: String) -> SafeUrl { SafeUrl(raw: s) }
  fn as_str(ref self) -> String { self.raw }
}

fn bad_sinks(ref req: HttpRequest) io -> Unit {
  let user_input = req.path
  let p = "/data/" + user_input
  let _ = read_to_string(p)
  let _ = Command.new(user_input)
  let _ = HttpResponse(status: 200, status_text: "OK", headers: Map.empty(), body: "<h1>" + user_input + "</h1>")
  let _ = http_get("https://example.com/" + user_input)
}

fn clean_sinks(ref req: HttpRequest) io -> Unit {
  let user_input = req.path
  let sp = SafePath.new(user_input)
  let _ = read_to_string(sp.as_str())
  let _ = Command.new("ls")
  let sh = SafeHtml.escape(user_input)
  let _ = HttpResponse(status: 200, status_text: "OK", headers: Map.empty(), body: "<h1>" + sh.as_str() + "</h1>")
  let su = SafeUrl.parse(user_input)
  let _ = http_get(su.as_str())
}

fn env_taint() io -> Unit {
  let v = var_opt("USER_PATH") else ""
  let _ = read_to_string(v)
}

fn main() -> Unit {}
""")
    r2 = run_cmd([SWEAT, "lint", sec_src, "--strict-security", "--json"])
    diags2 = parse_json_diags(r2.stderr)
    by_code = {}
    for d in diags2:
        by_code.setdefault(d["code"], []).append(diag_line(d))
    # bad_sinks is lines 26..33, clean_sinks is lines 35..44, env_taint is lines 46..49
    check_true(len(by_code.get("L2225", [])) == 2 and all(ln < 35 or ln >= 46 for ln in by_code["L2225"]),
               "E1 L2225 flags tainted fs path (HttpRequest + env) & clears SafePath", f"by_code={by_code}")
    check_true(len(by_code.get("L2226", [])) == 1 and by_code["L2226"][0] < 35,
               "E1 L2226 flags tainted std.proc command & permits literal", f"by_code={by_code}")
    check_true(len(by_code.get("L2227", [])) == 1 and by_code["L2227"][0] < 35,
               "E1 L2227 flags tainted HTML HttpResponse & clears SafeHtml", f"by_code={by_code}")
    check_true(len(by_code.get("L2228", [])) == 1 and by_code["L2228"][0] < 35,
               "E1 L2228 flags tainted http_get SSRF & clears SafeUrl", f"by_code={by_code}")
    check_true("L2224" not in by_code,
               "E1 L2224 does not collide with path traversal taint lint", f"by_code={by_code}")

    # 3. Verify L2224 remains exclusively constant array bounds lint
    cb_src = os.path.join(tmp, "e1_const_bounds.swt")
    with open(cb_src, "w") as f:
        f.write("""module e1_const_bounds

fn bad_idx() -> Int {
  let a: [Int; 3] = [1, 2, 3]
  a[5]
}

fn main() -> Unit {}
""")
    rcb = run_cmd([SWEAT, "lint", cb_src, "--json"])
    dcb = [d for d in parse_json_diags(rcb.stderr) if d["code"] == "L2224"]
    check_true(len(dcb) == 1 and "out of bounds" in dcb[0].get("message", ""),
               "E1 L2224 stays exclusively constant array out-of-bounds lint", f"dcb={dcb}")


def test_e2_fixits(tmp):
    print("\n=== E2: Machine-Applicable Fix-Its (E0901, E0621, E0601, L2213, L2218, L2222) ===")

    # 1. E0901 missing match arm
    p1 = os.path.join(tmp, "fix_e0901.swt")
    s1 = """module fix_e0901

enum Color {
  Red
  Green
  Blue
}

fn code(c: Color) -> Int {
  match c {
    .Red { 1 }
    .Green { 2 }
  }
}

fn main() -> Unit {}
"""
    with open(p1, "w") as f:
        f.write(s1)
    r = run_cmd([SWEAT, "check", p1, "--json"])
    ds = [d for d in parse_json_diags(r.stderr) if d["code"] == "E0901"]
    fixed1 = apply_first_fix(s1, ds[0]) if ds else None
    check_true(fixed1 is not None and ".Blue" in fixed1,
               "E2 E0901 emits fix-it inserting missing .Blue arm", f"ds={ds}")

    # 2. E0621 missing `fails E`
    p2 = os.path.join(tmp, "fix_e0621.swt")
    s2 = """module fix_e0621

fn risky() fails String -> Int {
  fail "oops"
}

fn caller() -> Int {
  let x = risky()?
  x + 1
}

fn main() -> Unit {}
"""
    with open(p2, "w") as f:
        f.write(s2)
    r = run_cmd([SWEAT, "check", p2, "--json"])
    ds = [d for d in parse_json_diags(r.stderr) if d["code"] == "E0621"]
    fixed2 = apply_first_fix(s2, ds[0]) if ds else None
    ok2 = False
    if fixed2 and "fails String" in fixed2:
        with open(p2, "w") as f:
            f.write(fixed2)
        ok2 = run_cmd([SWEAT, "check", p2, "--json"]).returncode == 0
    check_true(ok2, "E2 E0621 fix-it inserts `fails String` and checks cleanly", f"ds={ds} fixed={fixed2!r}")

    # 3. E0601 non-tail `?` on Result
    p3 = os.path.join(tmp, "fix_e0601_q.swt")
    s3 = """module fix_e0601_q

fn get_val() fails String -> Int { 42 }

fn use_val() fails String -> Int {
  let x: Int = get_val()
  x + 1
}

fn main() -> Unit {}
"""
    with open(p3, "w") as f:
        f.write(s3)
    r = run_cmd([SWEAT, "check", p3, "--json"])
    ds = [d for d in parse_json_diags(r.stderr) if d["code"] == "E0601"]
    fixed3 = apply_first_fix(s3, ds[0]) if ds else None
    ok3 = False
    if fixed3 and "get_val()?" in fixed3:
        with open(p3, "w") as f:
            f.write(fixed3)
        ok3 = run_cmd([SWEAT, "check", p3, "--json"]).returncode == 0
    check_true(ok3, "E2 E0601 fix-it appends `?` and checks cleanly", f"ds={ds} fixed={fixed3!r}")

    # 4. E0601 lossless int cast `as Int` (mixed-width arithmetic)
    p4 = os.path.join(tmp, "fix_e0601_cast.swt")
    s4 = """module fix_e0601_cast

fn widen(x: U32, y: Int) -> Int {
  x + y
}

fn main() -> Unit {}
"""
    with open(p4, "w") as f:
        f.write(s4)
    r = run_cmd([SWEAT, "check", p4, "--json"])
    ds = [d for d in parse_json_diags(r.stderr) if d["code"] == "E0601"]
    fixed4 = apply_first_fix(s4, ds[0]) if ds else None
    ok4 = False
    if fixed4 and "as Int" in fixed4:
        with open(p4, "w") as f:
            f.write(fixed4)
        ok4 = run_cmd([SWEAT, "check", p4, "--json"]).returncode == 0
    check_true(ok4, "E2 E0601 fix-it inserts `as Int` and checks cleanly", f"ds={ds} fixed={fixed4!r}")

    # 5. L2213 unused import + L2218 unused effect + L2222 write_string -> atomic_write
    p5 = os.path.join(tmp, "fix_lints.swt")
    s5 = """module fix_lints

use std.fs (write_string, read_to_string)

fn pure_but_io(x: Int) io -> Int {
  x + 1
}

fn save_it() io -> Unit {
  let _ = write_string("/tmp/sweat_fix_dummy", "ok")
}

fn main() -> Unit {}
"""
    with open(p5, "w") as f:
        f.write(s5)
    r = run_cmd([SWEAT, "lint", p5, "--strict-security", "--json"])
    diags = parse_json_diags(r.stderr)
    d2213 = [d for d in diags if d["code"] == "L2213"]
    d2218 = [d for d in diags if d["code"] == "L2218"]
    d2222 = [d for d in diags if d["code"] == "L2222"]
    f2213 = apply_first_fix(s5, d2213[0]) if d2213 else None
    f2218 = apply_first_fix(s5, d2218[0]) if d2218 else None
    f2222 = apply_first_fix(s5, d2222[0]) if d2222 else None
    check_true(f2213 is not None and "read_to_string" not in f2213 and "write_string" in f2213,
               "E2 L2213 fix-it removes unused import item cleanly", f"d={d2213} f={f2213!r}")
    check_true(f2218 is not None and "fn pure_but_io(x: Int) -> Int" in f2218,
               "E2 L2218 fix-it removes unused `io` effect cleanly", f"d={d2218} f={f2218!r}")
    check_true(f2222 is not None and "atomic_write(\"/tmp/sweat_fix_dummy\"" in f2222,
               "E2 L2222 fix-it replaces `write_string` with `atomic_write`", f"d={d2222} f={f2222!r}")


def test_e3_traps_loops_and_realtime_drop(tmp):
    print("\n=== E3: Loop/#xs/.len() Bounds, --verify-traps (E1911 + MF_TRAP_PROVED), & @realtime Drop ===")
    # 1. Refuted traps -> E1911
    bad_src = os.path.join(tmp, "e3_bad_traps.swt")
    with open(bad_src, "w") as f:
        f.write("""module e3_bad_traps

fn trap_div_zero(x: Int) -> Int {
  x / 0
}

fn trap_arr_oob(ref a: [Int; 4]) -> Int {
  a[10]
}

fn trap_shift_oob(x: Int) -> Int {
  x << 64
}

fn trap_add_ovf() -> Int {
  9223372036854775807 + 1
}

fn trap_list_neg(ref xs: List[Int]) -> Int {
  let neg: Int = -1
  xs[neg]
}

fn dead_branch_ok(x: Int) -> Int {
  if false {
    return x / 0
  }
  x
}

fn main() -> Unit {}
""")
    rb = run_cmd([SWEAT, "check", bad_src, "--verify-traps", "--json"])
    diags = parse_json_diags(rb.stderr)
    e1911 = [d for d in diags if d["code"] == "E1911"]
    e1911_lines = [diag_line(d) for d in e1911]
    check_true(rb.returncode != 0 and len(e1911) == 5 and all(ln < 24 for ln in e1911_lines),
               "E3 --verify-traps emits 5 E1911 (div0/oob/shift/ovf/neg) & ignores dead branch",
               f"rc={rb.returncode} lines={e1911_lines} stderr={rb.stderr}")

    # 2. Proved loops, #xs/.len(), preserved outer unmodified local, and trap elision in asm!
    good_src = os.path.join(tmp, "e3_proved_traps.swt")
    bin_vt = os.path.join(tmp, "e3_vt")
    bin_plain = os.path.join(tmp, "e3_plain")
    with open(good_src, "w") as f:
        f.write("""module e3_proved_traps

use std.io (println)
use std.rt (wrapping_add)

@inline(never)
fn proved_div_and_loop(x: Int, d: Int) -> Int {
  requires d > 0
  var last = 0
  for i in 0..=100 {
    let y = i + 10
    last = y / d
  }
  last + (100 / d)
}

@inline(never)
fn proved_arr_sum(ref a: [Int; 8]) -> Int {
  var s = 0
  for i in 0usize..8usize {
    s = wrapping_add(s, a[i])
  }
  s
}

@inline(never)
fn proved_list_sum(ref xs: List[Int]) -> Int {
  var s = 0
  for i in 0usize..#xs {
    s = wrapping_add(s, xs[i])
  }
  s
}

@inline(never)
fn proved_list_req(ref xs: List[Int], i: USize) -> Int {
  requires i < xs.len()
  xs[i]
}

@inline(never)
fn proved_shift(x: Int, n: Int) -> Int {
  requires n >= 0 && n < 32
  x >> n
}

fn main() io -> Unit {
  let a: [Int; 8] = [1, 2, 3, 4, 5, 6, 7, 8]
  let xs: List[Int] = [10, 20, 30, 40]
  let r1 = proved_div_and_loop(50, 5)
  let r2 = proved_arr_sum(a)
  let r3 = proved_list_sum(xs)
  let r4 = proved_list_req(xs, 2usize)
  let r5 = proved_shift(1024, 3)
  println(String.from_int(r1) + "," + String.from_int(r2) + "," + String.from_int(r3) + "," + String.from_int(r4) + "," + String.from_int(r5))
}
""")
    rc = run_cmd([SWEAT, "check", good_src, "--verify-traps", "--json"])
    check_true(rc.returncode == 0, "E3 proved traps check passes with 0 errors", rc.stderr)
    rep = json.loads(rc.stdout.strip().splitlines()[-1]) if rc.stdout.strip() else {}
    traps = rep.get("traps", {})
    check_true(traps.get("refuted") == 0 and traps.get("proved", 0) >= 6,
               f"E3 --verify-traps JSON reports proved={traps.get('proved')} (>=6), refuted=0",
               f"rep={rep}")

    rvt = run_cmd([SWEAT, "build", good_src, "--verify-traps", "--no-opt", "-o", bin_vt])
    rpl = run_cmd([SWEAT, "build", good_src, "--no-opt", "-o", bin_plain])
    check_true(rvt.returncode == 0 and rpl.returncode == 0, "E3 build with & without --verify-traps", rvt.stderr + rpl.stderr)
    ovt = run_cmd([bin_vt])
    opl = run_cmd([bin_plain])
    check_true(ovt.returncode == 0 and ovt.stdout == opl.stdout and ovt.stdout.strip() == "42,36,100,30,128",
               "E3 exact runtime output 42,36,100,30,128", f"vt={ovt.stdout!r} plain={opl.stdout!r}")

    # Verify MF_TRAP_PROVED actually elided trap branches in --no-opt disassembly!
    asm_div_vt = disasm_fn(bin_vt, "proved_div_and_loop")
    asm_div_pl = disasm_fn(bin_plain, "proved_div_and_loop")
    asm_list_vt = disasm_fn(bin_vt, "proved_list_req")
    asm_list_pl = disasm_fn(bin_plain, "proved_list_req")
    asm_sh_vt = disasm_fn(bin_vt, "proved_shift")
    asm_sh_pl = disasm_fn(bin_plain, "proved_shift")
    check_true(len(asm_div_vt.splitlines()) < len(asm_div_pl.splitlines()),
               f"E3 MF_TRAP_PROVED elides div/add traps ({len(asm_div_vt.splitlines())} < {len(asm_div_pl.splitlines())} lines)",
               f"vt={len(asm_div_vt.splitlines())} pl={len(asm_div_pl.splitlines())}")
    check_true(len(asm_list_vt.splitlines()) < len(asm_list_pl.splitlines()),
               f"E3 MF_TRAP_PROVED elides list bounds trap ({len(asm_list_vt.splitlines())} < {len(asm_list_pl.splitlines())} lines)",
               f"vt={len(asm_list_vt.splitlines())} pl={len(asm_list_pl.splitlines())}")
    check_true(len(asm_sh_vt.splitlines()) < len(asm_sh_pl.splitlines()),
               f"E3 MF_TRAP_PROVED elides shift trap ({len(asm_sh_vt.splitlines())} < {len(asm_sh_pl.splitlines())} lines)",
               f"vt={len(asm_sh_vt.splitlines())} pl={len(asm_sh_pl.splitlines())}")

    # 2b. Soundness regression: mutated List inside `for i in 0..xs.len()` MUST NOT elide bounds trap!
    mut_pop_src = os.path.join(tmp, "e3_for_mut_pop.swt")
    bin_mut_pop = os.path.join(tmp, "e3_for_mut_pop")
    with open(mut_pop_src, "w") as f:
        f.write("""module e3_for_mut_pop

fn main() -> Unit {
  var xs = List.from([10, 20, 30, 40])
  var sum = 0
  for i in 0usize..xs.len() {
    sum = sum + xs[i]
    let _ = (inout xs).pop()
  }
  let _ = sum
}
""")
    rmp = run_cmd([SWEAT, "build", mut_pop_src, "--forbid-unsafe", "--verify-traps", "-o", bin_mut_pop])
    check_true(rmp.returncode == 0, "E3 mutated-list pop loop builds under --forbid-unsafe --verify-traps", rmp.stderr)
    if rmp.returncode == 0:
        omp = run_cmd([bin_mut_pop])
        check_true(omp.returncode == 101,
                   f"E3 mutated-list pop loop retains runtime bounds trap (rc={omp.returncode} == 101)",
                   f"rc={omp.returncode} out={omp.stdout!r} err={omp.stderr!r}")

    mut_re_src = os.path.join(tmp, "e3_for_mut_reassign.swt")
    bin_mut_re = os.path.join(tmp, "e3_for_mut_reassign")
    with open(mut_re_src, "w") as f:
        f.write("""module e3_for_mut_reassign

fn main() -> Unit {
  var xs = List.from([10, 20, 30, 40])
  var sum = 0
  for i in 0usize..xs.len() {
    sum = sum + xs[i]
    xs = List.empty.[Int]()
  }
  let _ = sum
}
""")
    rmr = run_cmd([SWEAT, "build", mut_re_src, "--forbid-unsafe", "--verify-traps", "-o", bin_mut_re])
    check_true(rmr.returncode == 0, "E3 mutated-list reassign loop builds under --forbid-unsafe --verify-traps", rmr.stderr)
    if rmr.returncode == 0:
        omr = run_cmd([bin_mut_re])
        check_true(omr.returncode == 101,
                   f"E3 mutated-list reassign loop retains runtime bounds trap (rc={omr.returncode} == 101)",
                   f"rc={omr.returncode} out={omr.stdout!r} err={omr.stderr!r}")

    # 3. @realtime stack-only custom Drop (peer fix #89)
    rt_ok = os.path.join(tmp, "e3_rt_drop_ok.swt")
    with open(rt_ok, "w") as f:
        f.write("""module e3_rt_drop_ok

use std.io (println)

struct StackGuard {
  tag: Int
}

impl Drop for StackGuard {
  @realtime
  fn drop(inout self) -> Unit {
    self.tag = 0
  }
}

@realtime
fn make_guard(v: Int) -> StackGuard {
  StackGuard(tag: v)
}

@realtime
fn use_guard(g: StackGuard) -> Int {
  var x = make_guard(g.tag + 1)
  x = make_guard(7)
  x.tag
}

fn main() io -> Unit {
  println(String.from_int(use_guard(StackGuard(tag: 5))))
}
""")
    r_rt_ok = run_cmd([SWEAT, "check", rt_ok])
    check_true(r_rt_ok.returncode == 0, "E3 @realtime allows stack-only @realtime Drop (return/assign/param)", r_rt_ok.stderr)

    rt_bad = os.path.join(tmp, "e3_rt_drop_bad.swt")
    with open(rt_bad, "w") as f:
        f.write("""module e3_rt_drop_bad

struct BadGuard {
  tag: Int
}

impl Drop for BadGuard {
  fn drop(inout self) -> Unit {
    let s = "alloc-" + String.from_int(self.tag)
    let _ = s.len()
  }
}

fn make_bad() -> BadGuard {
  BadGuard(tag: 1)
}

@realtime
fn rt_entry() -> Int {
  let g = make_bad()
  g.tag
}

fn main() -> Unit {}
""")
    r_rt_bad = run_cmd([SWEAT, "check", rt_bad, "--json"])
    ds_rt = [d for d in parse_json_diags(r_rt_bad.stderr) if d["code"] == "E1901"]
    check_true(r_rt_bad.returncode != 0 and len(ds_rt) >= 1,
               "E3 @realtime still rejects stack-only struct whose Drop allocates (E1901)", r_rt_bad.stderr)


def main():
    if not os.path.exists(SWEAT):
        print(f"Compiler not found: {SWEAT}", file=sys.stderr)
        return 1
    with tempfile.TemporaryDirectory(prefix="sweat_perf_sec_") as tmp:
        test_d1_match_else_inlining(tmp)
        test_d2_leaf_rsi_rdi(tmp)
        test_d3_persistent_par_pool(tmp)
        test_e1_security_lints(tmp)
        test_e2_fixits(tmp)
        test_e3_traps_loops_and_realtime_drop(tmp)
    print(f"\nSummary: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
