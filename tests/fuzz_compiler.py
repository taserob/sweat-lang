#!/usr/bin/env python3
"""Sweat Differential Optimizer & Crash-Freedom Fuzzer (Tase Technologies, MIT).

Verifies:
  1. Differential equivalence: 60 randomized valid Sweat programs produce identical
     stdout & exit codes under default optimizer vs `--no-opt`, with 0 heap leaks.
  2. Crash freedom: 120 randomized hostile/truncated/malformed inputs never crash
     or segfault `sweat check` (exit code strictly in {0, 1, 2}, valid JSON diags).
"""
import argparse
import json
import os
import random
import subprocess
import sys
import tempfile


def gen_expr(rng, vars_avail, depth=0):
    if depth >= 3 or (depth > 0 and rng.random() < 0.45):
        if vars_avail and rng.random() < 0.6:
            return rng.choice(vars_avail)
        return str(rng.randint(-50, 50))
    op = rng.choice(["+", "-", "*", "&", "|", "^"])
    lhs = gen_expr(rng, vars_avail, depth + 1)
    rhs = gen_expr(rng, vars_avail, depth + 1)
    if op == "*":
        rhs = str(rng.randint(-12, 12))
    return f"({lhs} {op} {rhs})"


def gen_valid_program(rng, idx):
    """Generate a randomized valid Sweat program exercising ints, loops, structs, floats, RC strings & lists."""
    n_vars = rng.randint(2, 5)
    vnames = [f"v{i}" for i in range(n_vars)]
    lines = [
        f"module fuzz_{idx}",
        "use std.io (println)",
        "use std.rt (f64_to_int, heap_live_count)",
        "",
        "struct Pair {",
        "  a: Int",
        "  b: Int",
        "}",
        "",
        "fn helper(x: Int, y: Int) -> Int {",
        "  var acc = x",
        "  var i = 0",
        f"  let lim = {rng.randint(3, 18)}",
        "  while i < lim {",
        f"    if (i & 1) == 0 {{",
        f"      acc += (y + i) * {rng.randint(1, 5)}",
        "    } else {",
        f"      acc -= (i * {rng.randint(1, 4)})",
        "    }",
        "    i += 1",
        "  }",
        "  acc",
        "}",
        "",
        "fn rc_work(seed: Int) -> Int {",
        "  var xs: List[String] = List.empty()",
        "  var i = 0",
        f"  while i < {rng.randint(2, 8)} {{",
        "    (inout xs).push(\"k\" + String.from_int(seed + i))",
        "    i += 1",
        "  }",
        "  var total = 0",
        "  for s in xs {",
        "    total += String.from_int(seed).len() == 0usize ? 0 : 0" if False else "    if s.len() > 1usize {",
        "      total += 1",
        "    }",
        "  }",
        "  total",
        "}",
        "",
        "fn run_case() -> Int {",
    ]
    for vn in vnames:
        lines.append(f"  var {vn}: Int = {rng.randint(-30, 30)}")
    for _ in range(rng.randint(3, 7)):
        target = rng.choice(vnames)
        ex = gen_expr(rng, vnames, 0)
        lines.append(f"  {target} = {ex}")
    lines.append(f"  let p = Pair(a: {vnames[0]}, b: {vnames[1]})")
    lines.append("  var sum = helper(p.a, p.b)")
    lines.append(f"  var fx: F64 = {rng.randint(1, 20)}.5")
    lines.append(f"  var fy: F64 = {rng.randint(1, 10)}.25")
    lines.append("  let fz = f64_to_int((fx * fy + 1.5) * 4.0)")
    lines.append("  sum += fz + rc_work(p.a)")
    lines.append("  sum")
    lines.append("}")
    lines.append("")
    lines.append("fn main() io -> Unit {")
    lines.append("  let ans = run_case()")
    lines.append("  assert heap_live_count() == 0u64")
    lines.append("  println(String.from_int(ans))")
    lines.append("}")
    return "\n".join(lines) + "\n"


def gen_hostile_input(rng, seed_sources):
    mode = rng.choice(["truncate", "bitflip", "splice", "random_tokens", "deep_nest"])
    if mode == "truncate":
        base = rng.choice(seed_sources)
        cut = rng.randint(0, max(1, len(base)))
        return base[:cut]
    if mode == "bitflip":
        base = bytearray(rng.choice(seed_sources).encode("utf-8"))
        for _ in range(rng.randint(1, 12)):
            if base:
                idx = rng.randrange(len(base))
                base[idx] = rng.choice([0, 9, 10, 34, 35, 40, 41, 92, 123, 125, rng.randint(32, 126)])
        return base.decode("latin1")
    if mode == "splice":
        a = rng.choice(seed_sources)
        b = rng.choice(seed_sources)
        return a[: rng.randrange(max(1, len(a)))] + b[rng.randrange(max(1, len(b))):]
    if mode == "deep_nest":
        d = rng.randint(10, 60)
        return "module m\nfn f() -> Int {\n  " + "(" * d + "1" + ")" * d + "\n}\n"
    toks = [
        "module", "fn", "struct", "enum", "trait", "impl", "where", "dyn", "async",
        "scope", "spawn", "select", "let", "var", "ref", "inout", "if", "else", "match",
        "while", "for", "in", "loop", "return", "fail", "assert", "{", "}", "(", ")",
        "[", "]", ":", ",", ".", "?", "->", "+", "-", "*", "/", "==", "=", "\"hi\"",
        "\"unclosed", "123", "0xffu64", "3.14", "x", "T", "\n", "\n",
    ]
    return " ".join(rng.choice(toks) for _ in range(rng.randint(5, 80))) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default="./build/sweat-stage2")
    ap.add_argument("--seed", type=int, default=20260408)
    ap.add_argument("--diff-count", type=int, default=60)
    ap.add_argument("--crash-count", type=int, default=120)
    args = ap.parse_args()

    rng = random.Random(args.seed)
    compiler = args.compiler
    if not os.path.exists(compiler):
        print(f"FAIL: compiler not found: {compiler}", file=sys.stderr)
        sys.exit(2)

    seed_sources = [
        "module s1\nfn f(x: Int) -> Int {\n  if x > 0 { x + 1 } else { 0 }\n}\n",
        "module s2\nstruct P { a: Int, b: String }\nfn main() io -> Unit {\n  std.io.println(\"hi\")\n}\n",
        "module s3\ntrait T { fn g(ref self) -> Int }\nfn k[A](x: A) -> A where A: T { x }\n",
    ]

    with tempfile.TemporaryDirectory(prefix="sweat-fuzz-") as td:
        # 1. Differential fuzzing: opt vs --no-opt + 0 heap leaks
        diff_ok = 0
        for i in range(args.diff_count):
            src = gen_valid_program(rng, i)
            sf = os.path.join(td, f"d{i}.swt")
            b_opt = os.path.join(td, f"d{i}_opt")
            b_no = os.path.join(td, f"d{i}_no")
            with open(sf, "w") as f:
                f.write(src)
            c1 = subprocess.run([compiler, "build", sf, "--no-cache", "-o", b_opt], capture_output=True, text=True)
            c2 = subprocess.run([compiler, "build", sf, "--no-cache", "--no-opt", "-o", b_no], capture_output=True, text=True)
            if c1.returncode != 0 or c2.returncode != 0:
                print(f"[FAIL] diff case {i} compile failed:\nopt: {c1.stderr}\nno-opt: {c2.stderr}\nsrc:\n{src}")
                sys.exit(1)
            r1 = subprocess.run([b_opt], capture_output=True, text=True)
            r2 = subprocess.run([b_no], capture_output=True, text=True)
            if r1.returncode != r2.returncode or r1.stdout != r2.stdout:
                print(f"[FAIL] diff case {i} mismatch! opt=({r1.returncode},{r1.stdout!r}) vs no-opt=({r2.returncode},{r2.stdout!r})\nsrc:\n{src}")
                sys.exit(1)
            if r1.returncode != 0:
                print(f"[FAIL] diff case {i} runtime failed rc={r1.returncode} (leak or trap)\nsrc:\n{src}")
                sys.exit(1)
            diff_ok += 1

        # 2. Crash-freedom fuzzing on malformed/truncated/hostile inputs
        crash_ok = 0
        for i in range(args.crash_count):
            bad = gen_hostile_input(rng, seed_sources)
            bf = os.path.join(td, f"bad{i}.swt")
            with open(bf, "wb") as f:
                f.write(bad.encode("latin1"))
            r = subprocess.run([compiler, "check", bf, "--json"], capture_output=True, text=True)
            if r.returncode < 0 or r.returncode >= 128 or r.returncode not in (0, 1, 2):
                print(f"[FAIL] crash case {i}: compiler crashed with rc={r.returncode}!\ninput={bad!r}")
                sys.exit(1)
            if r.returncode == 1 and r.stderr.strip():
                for line in r.stderr.splitlines():
                    if line.strip():
                        try:
                            json.loads(line)
                        except Exception as exc:
                            print(f"[FAIL] crash case {i}: invalid JSON diag line: {line!r} ({exc})")
                            sys.exit(1)
            crash_ok += 1

    print(f"[PASS] Differential fuzzer: {diff_ok}/{args.diff_count} opt==no-opt (0 heap leaks)")
    print(f"[PASS] Crash-freedom fuzzer: {crash_ok}/{args.crash_count} hostile inputs handled cleanly with valid JSON diagnostics")
    print(f"TOTAL: {diff_ok + crash_ok} passed, 0 failed")


if __name__ == "__main__":
    main()
