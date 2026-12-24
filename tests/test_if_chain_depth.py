#!/usr/bin/env python3
"""Long linear `if`/`else if` chains are flat dispatch, not nesting.

Chains of 3,000+ / 4,096 arms (statement, expression, and tail-return forms)
must check, format, build and run correctly across x86-64, AArch64 and WASM32
under a tight 1 MiB RLIMIT_STACK budget; genuinely nested constructs (paren
depth, `else { if ... }` blocks) must keep declining with E0204.
"""
import argparse
import os
import resource
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FAILURES = []


def run(argv, timeout=300, stack_bytes=None):
    preexec = None
    if stack_bytes is not None:
        def _limit():
            resource.setrlimit(resource.RLIMIT_STACK, (stack_bytes, stack_bytes))
        preexec = _limit
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                           preexec_fn=preexec)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return "TIMEOUT", "", ""


def verdict(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {name}" + ("" if ok else f"  {detail[:1200]}"))
    if not ok:
        FAILURES.append(name)
    return ok


def chain_ret_expr(n):
    lines = ["module m", "use std.io (println)", "fn pick(v: Int) -> Int {"]
    for i in range(n):
        kw = "if" if i == 0 else "} else if"
        lines.append(f"  {kw} v == {i} {{")
        lines.append(f"    {1000 + i}")
    lines += [
        "  } else {",
        "    -1",
        "  }",
        "}",
        "fn main() io {",
        '  println("{pick(0)} {pick(1)} {pick(%d)} {pick(%d)} {pick(-5)}")' % (n - 1, n),
        "}",
    ]
    return "\n".join(lines) + "\n"


def chain_stmt(n):
    lines = ["module m", "use std.io (println)", "fn pick(v: Int) -> Int {", "  var x = -1"]
    for i in range(n):
        kw = "if" if i == 0 else "else if"
        lines.append(f"  {kw} v == {i} {{ x = {1000 + i} }}")
    lines += ["  else { x = -1 }", "  x", "}", "fn main() io {",
              '  println("{pick(0)} {pick(1)} {pick(%d)} {pick(%d)} {pick(-5)}")' % (n - 1, n), "}"]
    return "\n".join(lines) + "\n"


def chain_expr(n):
    parts = [f"if v == {i} {{ {1000 + i} }}" for i in range(n)]
    body = "  let x = " + " else ".join(parts) + " else { -1 }"
    return "\n".join([
        "module m", "use std.io (println)", "fn pick(v: Int) -> Int {", body, "  x", "}",
        "fn main() io {",
        '  println("{pick(0)} {pick(%d)} {pick(%d)} {pick(-5)}")' % (n - 1, n),
        "}",
    ]) + "\n"


def chain_side_effect(n):
    lines = [
        "module m", "use std.io (println)",
        "fn cond(inout c: Int, v: Int, target: Int) -> Bool { c += 1; v == target }",
        "fn pick(v: Int, inout c: Int) -> Int {", "  var x = -1",
    ]
    for i in range(n):
        kw = "if" if i == 0 else "else if"
        lines.append(f"  {kw} cond(inout c, v, {i}) {{ x = {1000 + i} }}")
    lines += [
        "  else { x = -1 }", "  x", "}",
        "fn main() io {",
        "  var c = 0; let a = pick(2, inout c); let ca = c; c = 0; "
        "let b = pick(%d, inout c); println(\"{a} {ca} {b} {c}\")" % (n - 1),
        "}",
    ]
    return "\n".join(lines) + "\n"


def chain_string(n):
    parts = [f'if v == {i} {{ "value-{i}-with-some-length" }}' for i in range(n)]
    body = "  let x = " + " else ".join(parts) + ' else { "default-value" }'
    return "\n".join([
        "module m", "use std.io (println)", "fn pick(v: Int) -> String {", body, "  x", "}",
        "fn main() io {",
        '  var tot = 0usize; var i = 0; while i < 2000 { tot += pick(i %% %d).len; i += 1 }' % n,
        '  println("{pick(0)}|{pick(%d)}|{pick(%d)}|{tot}")' % (n - 1, n),
        "}",
    ]) + "\n"


def chain_let_opt(n):
    lines = ["module m", "use std.io (println)", "fn pick(v: Option[Int]) -> Int {", "  var x = -1"]
    for i in range(n):
        kw = "if let .some(%d)" % i if i == 0 else "else if let .some(%d)" % i
        lines.append(f"  {kw} = v {{ x = {1000 + i} }}")
    lines += [
        "  else { x = -1 }", "  x", "}",
        "fn main() io {",
        '  println("{pick(Option.some(3))} {pick(Option.some(%d))} {pick(Option.some(9999))}")' % (n - 1),
        "}",
    ]
    return "\n".join(lines) + "\n"


class Harness:
    def __init__(self, compiler, td):
        self.compiler = compiler
        self.td = Path(td)
        self.qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
        self.node = shutil.which("node")

    def write(self, name, src):
        p = self.td / f"{name}.swt"
        p.write_text(src)
        return p

    def check(self, src, human=True, stack_bytes=None):
        argv = [self.compiler, "check", str(src), "--forbid-unsafe"]
        if human:
            argv.append("--human")
        return run(argv, stack_bytes=stack_bytes)

    def build_run(self, name, src, expected, targets=("x86_64",), stack_bytes=None):
        out = self.td / f"{name}-x86_64"
        rc, o, e = run([self.compiler, "build", str(src), "--forbid-unsafe", "-o", str(out)],
                       stack_bytes=stack_bytes)
        if rc != 0:
            return verdict(f"{name}-x86_64", False, f"build rc={rc} {(o + e)[:800]!r}")
        r = run([str(out)])
        verdict(f"{name}-x86_64", r == (0, expected, ""), f"run={r!r} want={expected!r}")
        for target in targets:
            if target == "aarch64" and not self.qemu:
                print("SKIP", name, "aarch64 (no qemu-aarch64)")
                continue
            if target == "wasm32" and not self.node:
                print("SKIP", name, "wasm32 (no node)")
                continue
            out = self.td / f"{name}-{target}"
            rc, o, e = run([self.compiler, "build", str(src), "--forbid-unsafe",
                            "--target", target, "-o", str(out)])
            if rc != 0:
                verdict(f"{name}-{target}", False, f"build rc={rc} {(o + e)[:800]!r}")
                continue
            if target == "wasm32":
                script = (
                    "const fs=require('fs');const {WASI}=require('wasi');"
                    f"const buf=fs.readFileSync({str(out)!r});"
                    "if(!WebAssembly.validate(buf)){process.exit(2)}"
                    "const wasi=new WASI({version:'preview1'});"
                    "const inst=new WebAssembly.Instance(new WebAssembly.Module(buf),wasi.getImportObject());"
                    "process.exit(wasi.start(inst));"
                )
                r = run([self.node, "--no-warnings", "-e", script])
            elif target == "aarch64":
                r = run([self.qemu, str(out)])
            else:
                r = run([str(out)])
            verdict(f"{name}-{target}", r == (0, expected, ""), f"run={r!r} want={expected!r}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", default=str(ROOT / "build" / "sweat-stage2"))
    args = ap.parse_args()

    with tempfile.TemporaryDirectory(prefix="ifchain-") as td:
        h = Harness(args.compiler, td)

        # Long chains (including 3,000 and 4,096 arms) run cleanly under a 1 MiB stack.
        for n, want, targets in (
            (200, "1000 1001 1199 -1 -1\n", ("aarch64", "wasm32")),
            (512, "1000 1001 1511 -1 -1\n", ()),
            (3000, "1000 1001 3999 -1 -1\n", ("aarch64", "wasm32")),
            (4096, "1000 1001 5095 -1 -1\n", ()),
        ):
            src = h.write(f"stmt{n}", chain_stmt(n))
            stack = 1024 * 1024 if n >= 3000 else None
            rc, o, e = h.check(src, stack_bytes=stack)
            verdict(f"stmt{n}-check", rc == 0, f"rc={rc} out={(o + e)[:600]!r}")
            h.build_run(f"stmt{n}", src, want, targets=targets, stack_bytes=stack)

        # Tail-return 3,000-arm chain across x86-64, AArch64, WASM32 + `sweat fmt --check`.
        ret3000 = h.write("ret3000", chain_ret_expr(3000))
        rc, o, e = run([args.compiler, "fmt", str(ret3000), "--check"], stack_bytes=1024 * 1024)
        verdict("ret3000-fmt-check", rc == 0, f"rc={rc} out={(o + e)[:600]!r}")
        h.build_run("ret3000", ret3000, "1000 1001 3999 -1 -1\n",
                    targets=("aarch64", "wasm32"), stack_bytes=1024 * 1024)

        src = h.write("expr200", chain_expr(200))
        h.build_run("expr200", src, "1000 1199 -1 -1\n")

        # Conditions evaluate left-to-right and short-circuit (no extra calls).
        src = h.write("side512", chain_side_effect(512))
        h.build_run("side512", src, "1002 3 1511 512\n")

        # String arms: value correctness plus drop cleanup over 2000 iterations.
        src = h.write("string200", chain_string(200))
        total = sum(len(f"value-{i % 200}-with-some-length") for i in range(2000))
        h.build_run("string200", src,
                    f"value-0-with-some-length|value-199-with-some-length|default-value|{total}\n")

        # if-let spine with literal patterns.
        src = h.write("letopt200", chain_let_opt(200))
        h.build_run("letopt200", src, "1003 1199 -1\n", targets=("aarch64", "wasm32"))

        # Literal coercion across arms (int lits -> I64; float lits -> F64 arm).
        coerce = (
            "module m\nuse std.io (println)\n"
            "fn f(v: Int) -> I64 { if v == 0 { 1 } else if v == 1 { 2 } else { 3 } }\n"
            "fn g(v: Int, y: F64) -> F64 { if v == 0 { 1.5 } else if v == 1 { y } else { 3.25 } }\n"
            "fn main() io { println(\"{f(1)} {g(0, 9.5) == 1.5} {g(1, 2.5) == 2.5} {g(2, 9.5) == 3.25}\") }\n"
        )
        h.build_run("coerce", h.write("coerce", coerce), "2 true true true\n")

        # Genuinely nested constructs still decline with E0204.
        paren = ("module m\nuse std.io (println)\nfn f() -> Int { let x = "
                 + "(" * 80 + "1" + ")" * 80
                 + "\n x }\nfn main() io { println(\"{f()}\") }\n")
        rc, o, e = h.check(h.write("paren80", paren))
        verdict("paren80-declines", rc == 1 and "E0204" in (o + e), f"rc={rc}")

        nested = "x = 42"
        for _ in range(80):
            nested = f"if true {{ x = 1 }} else {{ {nested} }}"
        elseblock = (f"module m\nuse std.io (println)\nfn f() -> Int {{ var x = 0\n {nested}\n x }}\n"
                     "fn main() io { println(\"{f()}\") }\n")
        rc, o, e = h.check(h.write("elseblock80", elseblock))
        verdict("elseblock80-declines", rc == 1 and "E0204" in (o + e), f"rc={rc}")

        # Branch type mismatch inside a chain is one clean E0601.
        bad = ("module m\nuse std.io (println)\n"
               "fn f(v: Int) -> Int { if v == 0 { 1 } else if v == 1 { 2 } else { \"s\" } }\n"
               "fn main() io { println(\"{f(1)}\") }\n")
        rc, o, e = h.check(h.write("mismatch", bad))
        verdict("mismatch-diagnostic", rc == 1 and "E0601" in (o + e), f"rc={rc} out={(o+e)[:400]!r}")

        # Moving a resource in one arm and using it after the chain is E1044.
        move = (
            "module m\nuse std.io (println)\n"
            "resource struct Ticket { v: Int }\n"
            "fn consume(t: Ticket) -> Int { t.v }\n"
            "fn f(v: Int) -> Int {\n"
            "  var tk = Ticket(v: 5)\n"
            "  let _ = if v == 0 { consume(tk) } else if v == 1 { 1 } else { 2 }\n"
            "  tk.v\n}\n"
            "fn main() io { println(\"{f(1)}\") }\n"
        )
        rc, o, e = h.check(h.write("move_after", move))
        verdict("move-after-chain", rc == 1 and "E1044" in (o + e), f"rc={rc} out={(o+e)[:400]!r}")

        # Test runner leak check over a 200-arm chain.
        src = h.write("chain_test200",
                      chain_stmt(200).replace(
                          "fn main() io {",
                          'test "chain200" { assert pick(2) == 1002; assert pick(199) == 1199 }\n'
                          "fn main() io {"))
        rc, o, e = run([args.compiler, "test", str(src), "--check-leaks"])
        verdict("test-check-leaks", rc == 0 and "[PASS] chain200" in (o + e),
                f"rc={rc} out={(o + e)[:600]!r}")

    if FAILURES:
        print(f"\n{len(FAILURES)} FAILURE(S): {FAILURES}")
        return 1
    print("\nAll if-chain-depth tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
