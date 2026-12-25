#!/usr/bin/env python3
"""Round 1-D (Compiler Frontend, Sema, Opt & Arena Memory Efficiency) verification & A/B benchmark:
  - examples/hello exact sizes (840 B x86-64 / 792 B AArch64 / <= 226 B WASM32) & ELF64 security
  - Lexer word-based keyword dispatch, number scanning, slack pool & diagnostics parity
  - Parser scratch stack re-entrancy, let-else folding, & O(1) AST_DEPTH_CLS depth-limit check
  - NodeMeta 8B flat + paged 24B direct-indexed meta_ext growth (>5,000 extended nodes in one fn)
  - SemaScratch & BorrowState moved_hi resource move/branch/loop soundness (identical errors vs baseline)
  - RegAlloc iv_ht + inl_call_cache + Opt RC elision + GuardedIndex parity vs baseline
  - Interleaved 3-run median --timings & arena_peak_bytes benchmark (--bench --baseline)
"""
import argparse
import hashlib
import json
import os
import statistics
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_COMPILER = os.path.join(ROOT, "build", "sweat-stage2")
DEFAULT_BASELINE = "/tmp/sweat-pre-c7"

passed = 0
failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}" + (f" ({detail})" if detail else ""))
    else:
        failed += 1
        print(f"  [FAIL] {name}" + (f" ({detail})" if detail else ""))


def run_cmd(cmd, timeout=180):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=ROOT)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def parse_elf64_phdrs(path):
    with open(path, "rb") as f:
        data = f.read()
    assert data[:4] == b"\x7fELF", "not ELF"
    assert data[4] == 2, "not ELF64"
    e_type = struct.unpack_from("<H", data, 16)[0]
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize = struct.unpack_from("<H", data, 54)[0]
    e_phnum = struct.unpack_from("<H", data, 56)[0]
    phdrs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags = struct.unpack_from("<II", data, off)
        phdrs.append((p_type, p_flags))
    return e_type, phdrs


def verify_hello(compiler, tmpdir):
    print("\n=== 1. Hello Exact Sizes & ELF64 Security Invariants ===")
    x64 = os.path.join(tmpdir, "hello_x64")
    a64 = os.path.join(tmpdir, "hello_a64")
    wasm = os.path.join(tmpdir, "hello.wasm")

    r1 = run_cmd([compiler, "build", "examples/hello", "--no-cache", "--release", "--strip", "-o", x64])
    check("examples/hello x86-64 builds", r1.returncode == 0, r1.stderr.strip()[:120])
    if r1.returncode == 0:
        sz = os.path.getsize(x64)
        e_type, phdrs = parse_elf64_phdrs(x64)
        has_interp = any(t == 3 for t, _ in phdrs)
        has_rwx = any(t == 1 and (fl & 3) == 3 for t, fl in phdrs)
        gnu_stack = [fl for t, fl in phdrs if t == 0x6474E551]
        nx_stack = len(gnu_stack) == 1 and (gnu_stack[0] & 1) == 0
        out = run_cmd([x64])
        check(
            "x86-64 hello == exact 840 B, static PIE, 0 PT_INTERP, 0 RWX, NX stack",
            sz == 840 and e_type == 3 and not has_interp and not has_rwx and nx_stack and out.returncode == 0 and out.stdout.strip() == "Hello, world!",
            f"size={sz} B, e_type={e_type}, interp={has_interp}, rwx={has_rwx}, nx={nx_stack}, out={out.stdout.strip()!r}",
        )

    r2 = run_cmd([compiler, "build", "examples/hello", "--no-cache", "--release", "--strip", "--target", "aarch64-linux", "-o", a64])
    check("examples/hello AArch64 builds", r2.returncode == 0, r2.stderr.strip()[:120])
    if r2.returncode == 0:
        sz = os.path.getsize(a64)
        e_type, phdrs = parse_elf64_phdrs(a64)
        has_interp = any(t == 3 for t, _ in phdrs)
        has_rwx = any(t == 1 and (fl & 3) == 3 for t, fl in phdrs)
        gnu_stack = [fl for t, fl in phdrs if t == 0x6474E551]
        nx_stack = len(gnu_stack) == 1 and (gnu_stack[0] & 1) == 0
        check(
            "AArch64 hello == exact 792 B, static PIE, 0 PT_INTERP, 0 RWX, NX stack",
            sz == 792 and e_type == 3 and not has_interp and not has_rwx and nx_stack,
            f"size={sz} B, e_type={e_type}, interp={has_interp}, rwx={has_rwx}, nx={nx_stack}",
        )

    r3 = run_cmd([compiler, "build", "examples/hello", "--no-cache", "--release", "--strip", "--target", "wasm32", "-o", wasm])
    check("examples/hello WASM32 builds", r3.returncode == 0, r3.stderr.strip()[:120])
    if r3.returncode == 0:
        sz = os.path.getsize(wasm)
        check("WASM32 hello <= 226 B", sz <= 226, f"size={sz} B")


def verify_correctness_and_determinism(compiler, baseline, tmpdir):
    print("\n=== 2. Frontend, NodeMeta Ext, Sema BorrowState, RegAlloc & Determinism ===")

    # 2a. Rich program exercising lexer keywords, nested parser.scratch lists,
    # let-else folding, contracts (old/result in ensures), inlined callees with/without
    # nested calls (depth 1 & 2), guarded index, and resource moves.
    rich_src = r'''module main

use std.io (println)

resource struct Token {
  val: Int
}

struct Pair {
  a: Int
  b: Int
}

fn consume(t: Token) -> Int {
  t.val * 3 + 1
}

fn leaf_add(x: Int, y: Int) -> Int {
  requires x >= 0
  ensures result == x + y
  x + y
}

@inline(never)
fn opaque_bump(x: Int) -> Int {
  x + 7
}

fn mid_with_call(x: Int) -> Int {
  opaque_bump(x) + 1
}

fn mid_pure(x: Int) -> Int {
  leaf_add(x, x) + 2
}

fn top_caller(x: Int) -> Int {
  mid_with_call(x) + mid_pure(x)
}

fn test_resource_paths(flag: Bool, n: Int) -> Int {
  var acc = 0
  let t = Token(val: n)
  if flag {
    acc += consume(t)
  } else {
    let t2 = t
    acc += consume(t2) + 10
  }
  var i = 0
  while i < 4 {
    let loop_tok = Token(val: i + 1)
    acc += consume(loop_tok)
    i += 1
  }
  acc
}

fn test_let_else_and_match(xs: [Int; 8], idx: Int) -> Int {
  var sum = 0
  var i = 0
  while i < 8 {
    let opt = if i == idx { Option.some(xs[i]) } else { Option.none }
    let v = match opt {
      .some(x) { x * 2 }
      .none { i }
    }
    sum += v
    i += 1
  }
  let maybe: Option[Int] = if idx >= 0 && idx < 8 { Option.some(xs[idx]) } else { Option.none }
  let .some(picked) = maybe else {
    return sum + 999
  }
  sum + picked
}

fn main() io {
  let p = Pair(a: 10, b: 20)
  let arr: [Int; 8] = [3, 5, 7, 11, 13, 17, 19, 23]
  let r1 = top_caller(p.a + p.b)
  let r2 = test_resource_paths(true, 5) + test_resource_paths(false, 5)
  let r3 = test_let_else_and_match(arr, 3) + test_let_else_and_match(arr, 9)
  // Exercise many-statement block (> 32 stmts) on Parser.scratch
  var s = 0
  s += 1
  s += 2
  s += 3
  s += 4
  s += 5
  s += 6
  s += 7
  s += 8
  s += 9
  s += 10
  s += 11
  s += 12
  s += 13
  s += 14
  s += 15
  s += 16
  s += 17
  s += 18
  s += 19
  s += 20
  s += 21
  s += 22
  s += 23
  s += 24
  s += 25
  s += 26
  s += 27
  s += 28
  s += 29
  s += 30
  s += 31
  s += 32
  s += 33
  s += 34
  s += 35
  s += 36
  println("{r1},{r2},{r3},{s}")
}
'''
    rich_path = os.path.join(tmpdir, "rich.swt")
    with open(rich_path, "w") as f:
        f.write(rich_src)
    b1 = os.path.join(tmpdir, "rich_1")
    b2 = os.path.join(tmpdir, "rich_2")
    r1 = run_cmd([compiler, "build", "--no-cache", "--release", "--strip", rich_path, "-o", b1])
    r2 = run_cmd([compiler, "build", "--no-cache", "--release", "--strip", rich_path, "-o", b2])
    check("rich test builds cleanly twice", r1.returncode == 0 and r2.returncode == 0, r1.stderr.strip()[:120])
    if r1.returncode == 0 and r2.returncode == 0:
        h1, h2 = sha256_file(b1), sha256_file(b2)
        check("deterministic build (identical SHA-256)", h1 == h2, h1[:16])
        out_new = run_cmd([b1])
        check("rich test runs cleanly", out_new.returncode == 0 and out_new.stdout.strip() == "100,110,1085,666", f"got={out_new.stdout.strip()!r}")
        if baseline and os.path.exists(baseline):
            bb = os.path.join(tmpdir, "rich_base")
            rb = run_cmd([baseline, "build", "--no-cache", "--release", "--strip", rich_path, "-o", bb])
            out_base = run_cmd([bb]) if rb.returncode == 0 else None
            check(
                "rich test output matches baseline",
                rb.returncode == 0 and out_base.stdout == out_new.stdout,
                f"base={os.path.getsize(bb) if rb.returncode == 0 else -1} B, new={os.path.getsize(b1)} B",
            )

    # 2b. NodeMeta paged meta_ext stress (>5,000 extended nodes inside a single expression!)
    # Tests that meta_ext_need_grow inside check_expr grows across multiple 4096-entry blocks.
    elems = ", ".join(f"Box2(x: {i}, y: {i + 1})" for i in range(2600))
    meta_stress_src = (
        "module main\n"
        "use std.io (println)\n"
        "struct Box2 { x: Int, y: Int }\n"
        "fn main() io {\n"
        f"  let xs = [{elems}]\n"
        "  var total = 0\n"
        "  var i = 0\n"
        "  while i < 2600 {\n"
        "    total += xs[i].x + xs[i].y\n"
        "    i += 1\n"
        "  }\n"
        '  println("{total}")\n'
        "}\n"
    )
    ms_path = os.path.join(tmpdir, "meta_stress.swt")
    ms_bin = os.path.join(tmpdir, "meta_stress")
    with open(ms_path, "w") as f:
        f.write(meta_stress_src)
    rms = run_cmd([compiler, "build", "--no-cache", "--release", ms_path, "-o", ms_bin])
    expected_total = str(sum(2 * i + 1 for i in range(2600)))
    if rms.returncode == 0:
        oms = run_cmd([ms_bin])
        check("NodeMeta >5K paged meta_ext single-expr stress", oms.returncode == 0 and oms.stdout.strip() == expected_total, f"got={oms.stdout.strip()!r}")
    else:
        check("NodeMeta >5K paged meta_ext single-expr stress", False, rms.stderr.strip()[:160])

    # 2c. Negative soundness tests (MUST reject with exact error codes matching baseline!)
    neg_cases = [
        (
            "use-after-move across if/else merge",
            "module main\nresource struct R { x: Int }\nfn take(r: R) -> Int { r.x }\nfn f(c: Bool) -> Int {\n  let r = R(x: 1)\n  if c { let _ = take(r) }\n  take(r)\n}\nfn main() { let _ = f(true) }\n",
            "E1044",
        ),
        (
            "move resource inside loop without reinit",
            "module main\nresource struct R { x: Int }\nfn take(r: R) -> Int { r.x }\nfn f() -> Int {\n  let r = R(x: 1)\n  var s = 0\n  var i = 0\n  while i < 2 { s += take(r); i += 1 }\n  s\n}\nfn main() { let _ = f() }\n",
            "E1044",
        ),
        (
            "missing io effect",
            'module main\nuse std.io (println)\nfn f() { println("hi") }\nfn main() { f() }\n',
            "E0801",
        ),
        (
            "AST nesting depth exceeded (AST_DEPTH_CLS)",
            "module main\nfn main() {\n  let x = " + "(" * 85 + "1" + ")" * 85 + "\n  let _ = x\n}\n",
            "E0204",
        ),
    ]
    for label, src, code_prefix in neg_cases:
        np = os.path.join(tmpdir, f"neg_{abs(hash(label))}.swt")
        with open(np, "w") as f:
            f.write(src)
        rn = run_cmd([compiler, "check", "--json", np])
        combined_n = rn.stdout + "\n" + rn.stderr
        ok = rn.returncode != 0 and code_prefix in combined_n
        detail = f"rc={rn.returncode}"
        if baseline and os.path.exists(baseline):
            rb = run_cmd([baseline, "check", "--json", np])
            combined_b = rb.stdout + "\n" + rb.stderr
            # Extract diagnostic codes from JSON on stdout/stderr
            def extract_codes(out):
                codes = []
                for line in out.splitlines():
                    line = line.strip()
                    if line.startswith("{"):
                        try:
                            d = json.loads(line)
                            if "diagnostics" in d:
                                codes.extend(x.get("code", "") for x in d["diagnostics"])
                            elif "code" in d:
                                codes.append(d["code"])
                        except Exception:
                            pass
                return codes
            cn = extract_codes(combined_n)
            cb = extract_codes(combined_b)
            ok = ok and (rn.returncode == rb.returncode) and len(cn) > 0 and (cn == cb)
            detail = f"codes_new={cn}, codes_base={cb}"
        check(f"soundness reject: {label}", ok, detail)


def run_timings_once(compiler, args):
    r = run_cmd([compiler] + args, timeout=180)
    if r.returncode != 0:
        raise RuntimeError(f"Command failed ({compiler} {' '.join(args)}):\n{r.stderr[:400]}")
    for line in (r.stderr + "\n" + r.stdout).splitlines():
        line = line.strip()
        if line.startswith("{") and "total_ns" in line:
            return json.loads(line)
    raise RuntimeError(f"No --timings JSON found for {compiler} {' '.join(args)}")


def run_benchmarks(compiler, baseline, tmpdir, runs=3):
    print(f"\n=== 3. Phase-by-Phase --timings & arena_peak_bytes Benchmark (median of {runs} interleaved) ===")
    cases = [
        ("compiler-dbg", ["build", "compiler", "--no-cache", "--timings", "-o", os.path.join(tmpdir, "c_dbg")], 100.0, 1.00),
        ("compiler-rel", ["build", "compiler", "--no-cache", "--release", "--strip", "--timings", "-o", os.path.join(tmpdir, "c_rel")], 100.0, 1.00),
        ("compiler-chk", ["check", "compiler", "--timings"], 90.0, 1.02),
        ("sgrep-dbg", ["build", "apps/sgrep", "--no-cache", "--timings", "-o", os.path.join(tmpdir, "sg_dbg")], 5.0, 1.15),
        ("sgrep-rel", ["build", "apps/sgrep", "--no-cache", "--release", "--strip", "--timings", "-o", os.path.join(tmpdir, "sg_rel")], 5.0, 1.15),
        ("mcp-dbg", ["build", "tools/sweat-mcp", "--no-cache", "--timings", "-o", os.path.join(tmpdir, "mcp_dbg")], 2.5, 1.15),
        ("mcp-rel", ["build", "tools/sweat-mcp", "--no-cache", "--release", "--strip", "--timings", "-o", os.path.join(tmpdir, "mcp_rel")], 2.5, 1.15),
    ]

    for name, args, min_mem_saved_mb, max_time_ratio in cases:
        b_runs, n_runs = [], []
        b_out_size, n_out_size = None, None
        out_path = args[-1] if "-o" in args else None
        for _ in range(runs):
            if baseline:
                b_runs.append(run_timings_once(baseline, args))
                if out_path and os.path.exists(out_path):
                    b_out_size = os.path.getsize(out_path)
            n_runs.append(run_timings_once(compiler, args))
            if out_path and os.path.exists(out_path):
                n_out_size = os.path.getsize(out_path)

        print(f"\n  [{name}]")
        for ph in ["parse", "stdlib", "analysis", "lower", "codegen"]:
            nv_list = [r.get("phases_ns", {}).get(ph, 0) for r in n_runs]
            if max(nv_list) == 0:
                continue
            nm = statistics.median(nv_list) / 1e6
            if b_runs:
                bm = statistics.median(r.get("phases_ns", {}).get(ph, 0) for r in b_runs) / 1e6
                pct = ((nm - bm) / bm * 100.0) if bm else 0.0
                print(f"    {ph:16s}: base={bm:7.1f} ms  new={nm:7.1f} ms  ({pct:+6.1f}%)")
            else:
                print(f"    {ph:16s}: new={nm:7.1f} ms")

        nt = statistics.median(r["total_ns"] for r in n_runs) / 1e6
        na = statistics.median(r["arena_peak_bytes"] for r in n_runs)
        if b_runs:
            bt = statistics.median(r["total_ns"] for r in b_runs) / 1e6
            ba = statistics.median(r["arena_peak_bytes"] for r in b_runs)
            tpct = (nt - bt) / bt * 100.0 if bt else 0.0
            apct = (na - ba) / ba * 100.0 if ba else 0.0
            saved_mb = (ba - na) / 1e6
            print(f"    {'total':16s}: base={bt:7.1f} ms  new={nt:7.1f} ms  ({tpct:+6.1f}%)")
            print(f"    {'arena_peak_B':16s}: base={ba/1e6:7.2f} MB ({int(ba):,})  new={na/1e6:7.2f} MB ({int(na):,})  ({apct:+6.1f}%, {-saved_mb:+.2f} MB)")
            check(f"{name} arena_peak_bytes reduced by >= {min_mem_saved_mb:.0f} MB", saved_mb >= min_mem_saved_mb, f"saved={saved_mb:.2f} MB ({apct:+.1f}%)")
            check(f"{name} compile time within target ({max_time_ratio:.2f}x)", nt <= bt * max_time_ratio, f"{bt:.1f} -> {nt:.1f} ms ({tpct:+.1f}%)")
            if name.endswith("-rel") and b_out_size is not None and n_out_size is not None:
                print(f"    {'output_size':16s}: base={b_out_size:,} B  new={n_out_size:,} B  ({n_out_size - b_out_size:+,} B)")
                if name != "compiler-rel":
                    check(f"{name} binary size within budget", n_out_size <= int(b_out_size * 1.15), f"{b_out_size:,} -> {n_out_size:,} B")
        else:
            print(f"    {'total':16s}: new={nt:7.1f} ms")
            print(f"    {'arena_peak_B':16s}: new={na/1e6:7.2f} MB ({int(na):,})")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=DEFAULT_COMPILER)
    ap.add_argument("--baseline", default=DEFAULT_BASELINE)
    ap.add_argument("--bench", action="store_true")
    ap.add_argument("--runs", type=int, default=3)
    args = ap.parse_args()

    baseline = args.baseline if (args.baseline and os.path.exists(args.baseline)) else None
    print(f"=== Round 1-D Compiler Speed & Arena Efficiency Suite ({args.compiler}) ===")
    if baseline:
        print(f"    Baseline: {baseline}")

    with tempfile.TemporaryDirectory(prefix="sweat_r1d_") as tmpdir:
        verify_hello(args.compiler, tmpdir)
        verify_correctness_and_determinism(args.compiler, baseline, tmpdir)
        if args.bench:
            run_benchmarks(args.compiler, baseline, tmpdir, runs=args.runs)

    print(f"\nROUND 1-D SUMMARY: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
