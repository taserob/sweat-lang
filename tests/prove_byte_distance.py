#!/usr/bin/env python3
"""Check the x86-64 distance prefix against the span and checked-sum model.

The proof assumes typed flat byte sequences backed by their stated lengths.
It covers the vector prefix and its handoff to the original scalar loop.
test_byte_distance exercises the recognition, actual results and trap sites.
"""

import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile

import z3 as z

from test_byte_distance import EXPECTED, ROOT, SOURCE, check_emission


def check_prefix(name, body, sources, offsets, after):
    """Match the complete guarded sequence, including both destination registers."""
    instructions = re.findall(r"^\s*([0-9a-f]+):\s*([^\n]+)$", body, re.M)
    addresses = [int(addr, 16) for addr, _ in instructions]
    ops = [" ".join(text.split("<")[0].split()) for _, text in instructions]
    step = ops.index("psadbw xmm0,xmm1")
    commit = ops.index("movq rax,xmm0", step) + 1
    scalar = addresses[commit + 4]
    acc = ops[commit].split(",")[-1]
    idx = ops[commit + 3].split(",")[0].split()[-1]
    locals_ = {"rbx", "r8", "r9", "r12", "r13", "r14", "r15"}
    assert acc != idx and {acc, idx} <= locals_, (name, acc, idx)
    two = sources == 2
    dx, dy = offsets
    target = f"{scalar:x}"
    start = ops.index("test rcx,rcx") - 1
    want = []
    if min(offsets) < 0:
        start -= 2
        want += [f"cmp {idx},{-min(offsets):#x}", f"jb {target}"]
    # The fixture's two headers are saved as (base,len) at rbp-16/-32.
    want += ["mov rcx,QWORD PTR [rbp-0x8]", "test rcx,rcx", f"js {target}"]
    if after:
        want += [f"sub rcx,{after:#x}", f"jb {target}"]
    want += [f"sub rcx,{idx}", f"jbe {target}"]
    if two:
        want += ["mov rdx,QWORD PTR [rbp-0x18]", f"sub rdx,{idx}", f"jle {target}",
                 "cmp rcx,rdx", "cmova rcx,rdx"]
    want += ["and rcx,0xfffffffffffffff0", f"je {target}", "mov rdx,rcx", "shr rdx,0x37", f"jne {target}"]
    left, right = (32, 16) if name == "swapped" else (16, 32)
    want += [f"mov rax,QWORD PTR [rbp-{left:#x}]"]
    if two:
        want += [f"mov r10,QWORD PTR [rbp-{right:#x}]", f"add r10,{idx}"]
    want += ["mov rdx,rcx", f"add rax,{idx}", "pxor xmm2,xmm2"]
    loop = addresses[start + len(want)]

    def load(lane, base, delta):
        offset = f"{delta:+#x}" if delta else ""
        return f"movdqu xmm{lane},XMMWORD PTR [{base}{offset}]"

    want += [load(0, "rax", dx), load(1, "r10" if two else "rax", dy)]
    if two:
        want += ["add r10,0x10"]
    want += ["psadbw xmm0,xmm1", "paddq xmm2,xmm0", "add rax,0x10", "sub rdx,0x10",
             f"jne {loop:x}", "pshufd xmm0,xmm2,0xee", "paddq xmm0,xmm2", "movq rax,xmm0",
             f"add rax,{acc}", f"jo {target}", f"mov {acc},rax", f"add {idx},rcx"]
    # In particular, the overflow and guard edges skip *both* commits.
    assert ops[start:commit + 4] == want, (name, ops[start:commit + 4], want)


def emitted(compiler):
    with tempfile.TemporaryDirectory(prefix="sweat-distance-proof-") as tmp:
        src, exe = Path(tmp) / "distance.swt", Path(tmp) / "distance"
        src.write_text(SOURCE)
        result = subprocess.run([compiler, "build", src, "--target", "x86_64-linux", "--release",
                                 "--strip", "--no-cache", "--verify-codegen", "--opt-notes", "--json",
                                 "-o", exe], capture_output=True, text=True, timeout=90)
        assert result.returncode == 0, result.stderr[:2000]
        check_emission(exe, (json.loads(s) for s in result.stderr.splitlines() if s.startswith("{")), True)
        asm = subprocess.check_output(["objdump", "-d", "-Mintel", "--no-show-raw-insn", exe], text=True)
        for name, plan in EXPECTED.items():
            match = re.search(rf"^[\da-f]+ <\S*{len(name)}{name}_[\da-f]+>:\n(.+?)(?:\n\n|\Z)", asm, re.M | re.S)
            assert match, name
            check_prefix(name, match[1], *plan)
    print(f"checked {len(EXPECTED)} emitted distance prefixes")


def prove(name, claim):
    solver = z.Solver()
    solver.set(timeout=15000)
    solver.add(z.Not(claim))
    result = solver.check()
    if result != z.unsat:
        raise AssertionError((name, solver.model() if result == z.sat else solver.reason_unknown()))
    print("proved ", name)


def laws():
    i, end, other, after, low, delta, k = z.BitVecs("i end other after low delta k", 64)
    remaining = end - after - i
    # TEST/JS; SUB/JB; SUB/JBE. A negative signed i cannot pass JBE.
    valid = z.And(end >= 0, z.ULE(after, 0x7fffffff), z.UGE(end, after), z.UGT(end - after, i))
    for two in (False, True):
        if two:
            # SUB/JLE compares the signed operands, even on overflow.
            accepted = z.And(valid, other > i)
            span = z.If(z.UGT(remaining, other - i), other - i, remaining)
            bounds = z.And(z.ULT(i + k, end), z.ULT(i + k, other))
        else:
            # delta is either displacement. CMP/JB protects the smaller.
            accepted = z.And(valid, low >= -0x7fffffff, low <= delta, delta <= after,
                             z.Or(low >= 0, z.UGE(i, -low)))
            span = remaining
            bounds = z.ULT(i + k + delta, end)
        n = span & -16
        passed = z.And(accepted, n != 0, z.LShR(n, 55) == 0)
        prove(f"{1 + two} source(s): every vector load and next scalar index",
              z.Implies(passed, z.And(z.UGE(n, 16), n & 15 == 0, z.UGT(i + n, i),
                                      z.ULE(i + n, end - after), z.Implies(z.ULT(k, n), bounds))))

    x, y = z.BitVecs("x y", 8)
    diff = z.ZeroExt(56, x) - z.ZeroExt(56, y)
    sad = z.ZeroExt(56, z.If(z.UGE(x, y), x - y, y - x))
    prove("PSADBW term equals checked scalar magnitude",
          z.And(sad == z.If(diff < 0, -diff, diff), z.ULE(sad, 255)))
    # Each of the two partial sums and their horizontal sum are bounded
    # by 255*n. Use a wide product so this bound itself cannot wrap.
    n = z.BitVec("bytes", 64)
    prove("PADDQ lanes and folded sum fit signed Int",
          z.Implies(z.LShR(n, 55) == 0, z.ULT(z.ZeroExt(8, n) * 255, 1 << 63)))
    a, partial, total = z.BitVecs("initial partial total", 64)
    exact = z.SignExt(1, a) + z.SignExt(1, total)
    overflow = z.And(a >= 0, total >= 0, a + total < 0)
    prove("JO iff the exact total overflows; success implies all prefixes fit",
          z.Implies(z.And(partial >= 0, partial <= total),
                    z.And(overflow == (exact != z.SignExt(1, a + total)),
                          z.Implies(z.Not(overflow),
                                    z.SignExt(1, a + partial) == z.SignExt(1, a) + z.SignExt(1, partial)))))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    emitted(parser.parse_args().compiler.resolve())
    laws()
