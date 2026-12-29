"""Opposite checked unit updates: carry polarity, type widths and panic sites."""

import argparse
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile

from test_stack_depth import x64_instructions


def program():
    lines = [
        "module updates",
        "use std.env (arg_view)",
        "var visits: Int = 0",
        "struct Item { n: Int }",
        "impl Eq for Item {",
        "  fn eq(ref self, ref other: Item) -> Bool { visits++; self.n == other.n }",
        "}",
        "@inline(never) fn custom(seed: Int, a: Item, b: Item) -> Int {",
        "  var total = seed",
        "  if !(a == b) { total += 1 } else { total -= 1 }",
        "  total",
        "}",
        "@inline(never) fn operand(n: Int) -> Int { visits++; n }",
        "@inline(never) fn effects(seed: Int, n: Int) -> Int {",
        "  var total = seed",
        "  if !(operand(n) < 2) { total -= 7 } else { total += 9 }",
        "  total",
        "}",
    ]
    calls = [
        "  assert custom(0, Item(n: 1), Item(n: 1)) == -1",
        "  assert custom(0, Item(n: 1), Item(n: 2)) == 1",
        "  assert visits == 2",
        "  assert effects(-9, 1) == 0 && effects(7, 2) == 0",
        "  assert visits == 4",
    ]
    traps, masks, declines = [], [], []
    for ty, suffix, signed in (("Int", "", True), ("I32", "i32", True),
                               ("ISize", "isize", True), ("U64", "u64", False),
                               ("U32", "u32", False)):
        for op, inverted in (("<", False), (">=", False), ("<", True), (">=", True)):
            for add_first in (True, False):
                split = not inverted and op == ">="
                fn = f"step{len(masks) + len(declines)}"
                cond = f"x {op} 5usize"
                if inverted:
                    cond = f"!({cond})"
                yes, no = ("+", "-") if add_first else ("-", "+")
                lines += [f"@inline(never) fn {fn}(seed: {ty}, x: USize) -> {ty} {{",
                          "  var total = seed"]
                first = len(lines) + 1
                st = f"  if {cond} {{ total {yes}= 1{suffix} }} else {{"
                if split:
                    lines.append(st)
                    st = "   "
                lines += [st + f" total {no}= 1{suffix} }}", "  total", "}"]
                (masks if signed and not split else declines).append(fn)
                for x in (0, 4, 5, 9, 2**64 - 1):
                    hit = ((x < 5) == (op == "<")) != inverted
                    plus = add_first == hit
                    args = f"{x}usize"
                    calls.append(f"  assert {fn}(3{suffix}, {args}) == {4 if plus else 2}{suffix}")
                    edge = f"{ty}.min" if plus else f"{ty}.max"
                    delta = "+" if plus else "-"
                    calls.append(f"  assert {fn}({edge}, {args}) == {edge} {delta} 1{suffix}")
                    if signed:
                        calls.append(f"  assert {fn}(-2{suffix}, {args}) == {-1 if plus else -3}{suffix}")
                    if x in (4, 5):
                        edge = f"{ty}.max" if plus else f"{ty}.min"
                        traps.append((fn, first + int(split and not hit), f"{fn}({edge}, {args})"))
    lines.extend(["fn main() io {", "  if let s = arg_view(1usize) {",
                  "    let n = s.parse_int().unwrap()"])
    for i, (_, _, expr) in enumerate(traps):
        lines.append(f"    if n == {i} {{ let _ = {expr} }}")
    lines.extend(["    return", "  }", *calls, "}"])
    return "\n".join(lines) + "\n", traps, masks, declines


def check(compiler, work):
    src = work / "updates.swt"
    text, traps, masks, declines = program()
    src.write_text(text)
    env = dict(os.environ, SWEAT_CACHE_DIR=str(work / "cache"))
    modes = [("scalar", ["--no-opt", "--no-cache"], []),
             ("release", ["--release", "--no-cache"], []),
             ("cold", ["--release"], []), ("warm", ["--release"], [])]
    qemu = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    if platform.machine() == "x86_64" and qemu:
        modes.append(("aarch64", ["--release", "--no-cache", "--target", "aarch64-linux"], [qemu]))
    for mode, flags, runner in modes:
        out = work / mode
        subprocess.run([compiler, "build", src, "--strip", "--verify-codegen", "--human",
                        *flags, "-o", out], check=True, timeout=60, env=env)
        if mode == "warm":
            assert out.read_bytes() == (work / "cold").read_bytes()
        p = subprocess.run([*runner, out], capture_output=True, timeout=15)
        assert (p.returncode, p.stdout, p.stderr) == (0, b"", b""), (mode, p)
        for i, (fn, line, expr) in enumerate(traps):
            p = subprocess.run([*runner, out, str(i)], capture_output=True, text=True, timeout=10)
            assert p.returncode == 101 and not p.stdout, (mode, expr, p)
            assert p.stderr.startswith(f"panic: integer overflow at {src}:{line} in {fn}\n"), (mode, expr, p)
        if mode == "release" and platform.machine() == "x86_64":
            for name in masks + declines:
                instructions = x64_instructions(out, f"{len(name)}{name}")
                if instructions is None:
                    break
                assert (["sbb", "%rax,%rax"] in instructions) == (name in masks), (name, instructions)
                if name in masks:
                    assert ["or", "$0x1,%rax"] in instructions
                    assert sum(op[0] == "jo" for op in instructions) == 1
        print(mode, len(masks), "signed forms,", len(declines), "fallbacks,", len(traps), "exact traps")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, required=True)
    with tempfile.TemporaryDirectory(prefix="sweat-updates-") as tmp:
        check(parser.parse_args().compiler.resolve(), Path(tmp))
