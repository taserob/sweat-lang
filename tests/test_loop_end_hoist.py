#!/usr/bin/env python3
"""Focused tests for x86-64 loop-endpoint register hoisting in direct
range/byte scans (compiler/src/codegen.swt plain for-loop path).

A slot endpoint (ArgView length word or a fresh snapshot slot) is loaded
once into an allocator-free callee-saved register when register pressure
is low; the entry and back-edge compares then use that register instead
of reloading the frame slot every iteration. Bodies that can leave the
function (return/fail/try) keep the memory compare because their exits
bypass the loop's done label. Every case is differential: the optimized
release binary must match the --no-opt binary byte for byte.
"""

import argparse
import os
import platform
import re
import reprlib
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OBJDUMP = shutil.which("objdump") or "/usr/bin/objdump"
NM = shutil.which("nm") or "/usr/bin/nm"

passed = 0
failed = 0


def check(cond, name, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail}")


def run_cmd(args, timeout=60):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


def find_symbol(binary, substr):
    r = run_cmd([NM, binary])
    if r.returncode != 0:
        return None
    for line in r.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and substr in parts[2]:
            return parts[2]
    return None


def disasm_symbol(binary, substr):
    sym = find_symbol(binary, substr)
    if not sym or not os.path.isfile(OBJDUMP):
        return ""
    r = run_cmd([OBJDUMP, "-d", "--disassemble=" + sym, binary])
    return r.stdout if r.returncode == 0 else ""


def build_pair(compiler, td, name, src):
    sf = os.path.join(td, f"{name}.swt")
    with open(sf, "w") as f:
        f.write(src)
    rel = os.path.join(td, f"{name}_rel")
    plain = os.path.join(td, f"{name}_noopt")
    r1 = run_cmd([compiler, "build", sf, "--no-cache", "--release", "--strip", "-o", rel, "--human"])
    r2 = run_cmd([compiler, "build", sf, "--no-cache", "--no-opt", "-o", plain, "--human"])
    if r1.returncode != 0 or r2.returncode != 0:
        return None, None, (r1.stderr + r2.stderr).strip()
    return rel, plain, ""


def differential(compiler, td, name, src, argsets):
    rel, plain, err = build_pair(compiler, td, name, src)
    check(rel is not None, f"{name}: builds", err)
    if rel is None:
        return None
    for args in argsets:
        a = run_cmd([rel] + args)
        b = run_cmd([plain] + args)
        check(a.returncode == 0 and a.stdout == b.stdout and a.returncode == b.returncode,
              f"{name}: identical output for args={reprlib.repr(args)}",
              f"rel rc={a.returncode} out={a.stdout!r} err={a.stderr[:200]!r} | noopt rc={b.returncode} out={b.stdout!r} err={b.stderr[:200]!r}")
    return rel


def reg_cmp_pairs(body):
    """Register-register and frame-slot compares of a loop endpoint."""
    return re.findall(r"\bcmp\s+(-0x[\da-f]+\(%rbp\),%\w+|%\w+,%\w+)", body)


ARGVIEW_SRC = """module endhoist_argv
use std.env (ArgView as Arg, arg_view)
use std.io (println)
@inline(never)
fn poly(s: Arg) -> Int {
  var v = 0
  for i in s.size { v = (v*31+s[i])%65537 }
  v
}
@inline(never)
fn adler(s: Arg) -> Int {
  var a = 1
  var b = 0
  for i in s.size {
    a = (a+s[i])%65521
    b = (b+a)%65521
  }
  65536*b+a
}
fn main() io {
  let s = arg_view(1usize) else { return }
  println("p={poly(s)} a={adler(s)}")
}
"""


def pressure_src():
    # Keep enough live, frequently updated locals to spill the wildcard's
    # countdown. The receiver header must survive both full and partial loops.
    names = [f"x{i}" for i in range(20)]
    declarations = "\n  ".join(f"var {x} = {i + 1}" for i, x in enumerate(names))
    steps = "\n    ".join(f"{x} += {names[i-1]} % {i+3}" for i, x in enumerate(names))
    return f"""module endhoist_pressure
use std.env (ArgView, arg_view)
use std.io (println)
@inline(never)
fn pressure(s: ArgView, stop: Int) -> Int {{
  {declarations}
  for _ in s.size {{
    {steps}
    if x0 > stop {{ break }}
  }}
  ({' + '.join(names)}) * 1000 + s.size
}}
fn main() io {{
  let s = arg_view(1usize) else {{ return }}
  println("{{pressure(s, 9999)}} {{pressure(s, 3)}}")
}}
"""


FRESH_SRC = """module endhoist_fresh
use std.io (println)
@inline(never)
fn sumto(n: Int) -> Int {
  var v = 0
  for i in n+1 { v = (v*31+i)%65537 }
  v
}
@inline(never)
fn countdown(n: Int) -> Int {
  var v = 0
  for i in 0..n-1 { v += i*i }
  v
}
fn main() io {
  println("a={sumto(100)} b={sumto(-1)} c={sumto(0)} d={countdown(10)} e={countdown(1)} f={countdown(0)}")
}
"""

FIXED_SRC = """module endhoist_fixed
use std.io (println)
use std.env (ArgView, arg_view)
@inline(never)
fn fixed(x: Int) -> Int {
  var v
  for _ in 0..17 { v = v * 2 + x % 2; x /= 2 }
  v
}
@inline(never)
fn visits(s: ArgView) -> Int {
  var v
  for _ in 0usize..3usize {
    for i in #s {
      if s[i] == 97 { continue }
      if s[i] == 98 { break }
      v += s[i]
    }
  }
  v + #s
}
fn main() io {
  let s = arg_view(1usize) else { return }
  var items = List[Int]()
  for _ in 13 { items.push(3) }
  let copy = items
  for _ in 5 { items[0usize] += 2 }
  assert items.len() == 13usize && items[0usize] == 13 && copy[0usize] == 3
  var t
  for _ in 0 { t++ }
  for _ in -2 { t++ }
  for _ in 1..=1 { t++ }
  for _ in 0..9 by 2 { t++ }
  assert t == 6
  println("{fixed(-59)} {fixed(1457)} {visits(s)}")
}
"""

BORROWED_SRC = """module endhoist_borrowed
use std.io (println)
@inline(never)
fn spilled(inout end: Int) -> Int {
  var total = 0
  for i in 0..end {
    if i == 1 { end = -1; continue }
    total += i
  }
  total
}
fn main() io {
  var end = 5
  let r1 = spilled(inout end)
  let r2 = spilled(inout end)
  println("r1={r1} r2={r2} end={end}")
}
"""

RETURN_SRC = """module endhoist_return
use std.env (ArgView as Arg, arg_view)
use std.io (println)
@inline(never)
fn find(s: Arg, target: Int) -> Int {
  var v = 0
  for i in s.size {
    if s[i] == target { return v }
    v += s[i]
  }
  0 - v
}
fn main() io {
  let s = arg_view(1usize) else { return }
  println("hit={find(s, 111)} miss={find(s, 122)} again={find(s, 111)}")
}
"""

NESTED_SRC = """module endhoist_nested
use std.io (println)
@inline(never)
fn grid(n: Int, m: Int) -> Int {
  var v = 0
  for i in n+1 {
    for j in m+1 { v = (v*3+j-i)%1000003 }
  }
  v
}
@inline(never)
fn repeat(n: Int, m: Int) -> Int {
  var v = 0
  for i in n+1 {
    for _ in m { v = (v*3+i)%1000003 }
  }
  v
}
fn main() io {
  println("a={grid(4, 5)} b={grid(-1, 5)} c={grid(3, -1)} d={repeat(3, 5)} e={repeat(6, 0)}")
}
"""

INCLUSIVE_SRC = """module endhoist_inclusive
use std.io (println)
@inline(never)
fn upto(lo: Int, hi: Int) -> Int {
  var v = 0
  for i in lo..=hi {
    if i == 3 { break }
    v += i
  }
  v
}
@inline(never)
fn upto_at_max(hi: Int) -> Int {
  var v = 0
  for i in 9223372036854775805..=hi {
    v += 1
    if v == 2 { break }
  }
  v
}
fn main() io {
  println("a={upto(0, 10)} b={upto(5, 4)} c={upto(-2, 2)} d={upto_at_max(Int.max)} e={upto_at_max(0)}")
}
"""

CALL_SRC = """module endhoist_call
use std.io (println)
@inline(never)
fn helper(x: Int) -> Int { x*x+1 }
@inline(never)
fn run(n: Int) -> Int {
  var v = 0
  for i in n+2 { v = (v + helper(i))%1000003 }
  v
}
fn main() io {
  println("a={run(10)} b={run(0)} c={run(50)}")
}
"""

BREAK_SRC = """module endhoist_break
use std.env (ArgView as Arg, arg_view)
use std.io (println)
@inline(never)
fn scan(s: Arg) -> Int {
  var v = 0
  for i in s.size {
    if s[i] == 97 { continue }
    if s[i] == 122 { break }
    v += s[i]
  }
  v
}
fn main() io {
  let s = arg_view(1usize) else { return }
  println("r={scan(s)} tail={scan(s)}")
}
"""


def expect_hoisted(binary, fn_name, label):
    body = disasm_symbol(binary, f"{len(fn_name)}{fn_name}_")
    check(bool(body), f"{label}: symbol disassembles")
    pairs = reg_cmp_pairs(body)
    reg_pairs = [p for p in pairs if not p.startswith("-0x")]
    # Byte-access bounds checks may still reload the header length; the
    # endpoint itself is proven hoisted when some register compare repeats
    # (entry plus backedge of the same loop).
    repeated = any(reg_pairs.count(p) >= 2 for p in set(reg_pairs))
    check(repeated,
          f"{label}: endpoint compared in register at entry and backedge",
          body[:1200])


def expect_not_hoisted(binary, fn_name, label):
    body = disasm_symbol(binary, f"{len(fn_name)}{fn_name}_")
    mem_pairs = [p for p in reg_cmp_pairs(body) if p.startswith("-0x")]
    check(len(mem_pairs) >= 1, f"{label}: early-exit loop keeps frame-slot compare", body[:1200])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=os.path.join(ROOT, "build", "sweat-stage2"))
    args = ap.parse_args()
    compiler = os.path.abspath(args.compiler)
    if not os.path.exists(compiler):
        print(f"ERROR: compiler not found: {compiler}", file=sys.stderr)
        return 1
    is_x64 = (platform.system() == "Linux" and platform.machine() == "x86_64"
              and os.path.isfile(OBJDUMP) and os.path.isfile(NM))
    with tempfile.TemporaryDirectory(prefix="sweat_endhoist_") as td:
        rel = differential(compiler, td, "argv", ARGVIEW_SRC,
                           [["hello world"], [""], ["a"], ["x" * 5000]])
        if rel and is_x64:
            expect_hoisted(rel, "poly", "argv poly")
            expect_hoisted(rel, "adler", "argv adler")

        differential(compiler, td, "pressure", pressure_src(), [[""], ["x"], ["abcd"], ["t" * 64]])

        rel = differential(compiler, td, "fixed", FIXED_SRC, [[""], ["aaab"], ["xcdefb"], ["z" * 300]])
        if rel and is_x64:
            body = disasm_symbol(rel, "5fixed_")
            check(re.search(r"\bmov\s+\$0x11,%\w+", body) and re.search(r"\bdec\s+%r\w+", body)
                  and "(%rbp)" not in body and not re.search(r"\b(test|cmp)\s", body),
                  "fixed: positive countdown needs no frame slots or entry test", body)
            body = disasm_symbol(rel, "6visits_")
            check("(%rdi," in body and "%rsi" in body and not re.search(r"\bpush\s+%r(si|di)\b", body),
                  "fixed: nested scan retains the view in its argument registers", body)

        rel = differential(compiler, td, "fresh", FRESH_SRC, [[]])
        if rel and is_x64:
            expect_hoisted(rel, "sumto", "fresh sumto")

        rel = differential(compiler, td, "borrowed", BORROWED_SRC, [[]])
        if rel and is_x64:
            expect_hoisted(rel, "spilled", "borrowed spilled")

        rel = differential(compiler, td, "ret", RETURN_SRC,
                           [["hello"], [""], ["zzz"], ["abcabc"]])
        if rel and is_x64:
            expect_not_hoisted(rel, "find", "return-in-loop")

        rel = differential(compiler, td, "nested", NESTED_SRC, [[]])
        if rel and is_x64:
            expect_hoisted(rel, "grid", "nested grid")

        rel = differential(compiler, td, "inclusive", INCLUSIVE_SRC, [[]])
        if rel and is_x64:
            expect_hoisted(rel, "upto", "inclusive upto")

        rel = differential(compiler, td, "calls", CALL_SRC, [[]])
        if rel and is_x64:
            expect_hoisted(rel, "run", "call-in-body run")

        rel = differential(compiler, td, "breaks", BREAK_SRC,
                           [["banana"], [""], ["azz"], ["aaaa"]])
        if rel and is_x64:
            expect_hoisted(rel, "scan", "break/continue scan")

    print(f"\n=== Loop-end hoist summary: {passed} passed, {failed} failed ===")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
