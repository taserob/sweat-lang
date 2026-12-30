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
    bounded_acc = name in ("swapped", "previous", "windowed", "forward")
    if bounded_acc:
        # Depth-1 loop with bounded constant initial accumulator (0): the
        # `shr rdx, 0x37` guard proves total <= 255 * (2^55 - 16) < Int.max,
        # so commit elides `jo` and accumulates directly into `acc`.
        scalar = addresses[commit + 2]
        acc = ops[commit].split(",")[0].split()[-1]
        idx = ops[commit + 1].split(",")[0].split()[-1]
    else:
        scalar = addresses[commit + 4]
        acc = ops[commit].split(",")[-1]
        idx = ops[commit + 3].split(",")[0].split()[-1]
    locals_ = {"rbx", "r8", "r9", "r12", "r13", "r14", "r15"}
    assert acc != idx and {acc, idx} <= locals_, (name, acc, idx)
    two = sources == 2
    dx, dy = offsets
    # Jump-threading may forward guards directly past an unconditional `jmp <head>`
    # at the scalar handoff into the rotated scalar loop header itself.
    targets = {f"{scalar:x}"}
    handoff = commit + (2 if bounded_acc else 4)
    if ops[handoff].startswith("jmp "):
        targets.add(ops[handoff].split()[1])

    def match_target(op, mnem):
        parts = op.split()
        return len(parts) == 2 and parts[0] == mnem and parts[1] in targets

    # Find the `sub rcx,<idx>` guard right before `and rcx,-16`.
    sub_idx = next(i for i in range(step - 1, -1, -1) if ops[i] == f"sub rcx,{idx}")
    pos = sub_idx
    if after:
        assert match_target(ops[pos - 1], "jb") and ops[pos - 2] == f"sub rcx,{after:#x}", (name, ops[pos - 3:pos + 2])
        pos -= 2
    # Length load into rcx: ArgView/String lengths are nonnegative, so `test/js`
    # is optional (elided for proven ArgView/String headers).
    if pos >= 2 and ops[pos - 2] == "test rcx,rcx" and match_target(ops[pos - 1], "js"):
        pos -= 2
    len_load = ops[pos - 1]
    live_av = (len_load == "mov rcx,rsi" and "mov rsi,QWORD PTR [rbp-0x8]" not in ops[:pos - 1])
    assert (len_load in ("mov rcx,QWORD PTR [rbp-0x8]", "mov rcx,rsi") or
            (len_load.startswith("mov rcx,") and f"mov {len_load.split(',')[1]},QWORD PTR [rbp-0x8]" in ops[:pos - 1])), \
        (name, len_load, ops[:pos])
    pos -= 1
    # Negative displacement lower-bound guard: either explicit `cmp idx,-low; jb`
    # or elided because idx was freshly initialized to a constant >= -low.
    if min(offsets) < 0:
        need = -min(offsets)
        if pos >= 2 and ops[pos - 2] == f"cmp {idx},{need:#x}" and match_target(ops[pos - 1], "jb"):
            pos -= 2
        else:
            idx32 = f"{idx}d" if idx.startswith("r") and idx[1:].isdigit() else ("e" + idx[1:])
            init_pat = re.compile(rf"^mov {re.escape(idx32)},0x([0-9a-f]+)$")
            inits = [int(m.group(1), 16) for op in ops[:pos] if (m := init_pat.match(op))]
            assert inits and inits[-1] >= need, (name, need, ops[:pos])

    # Walk forward from `sub rcx,<idx>` through the full guarded sequence and commits.
    cur = sub_idx
    assert ops[cur] == f"sub rcx,{idx}" and match_target(ops[cur + 1], "jbe"), (name, ops[cur:cur + 2])
    cur += 2
    if two:
        assert ops[cur] == "mov rdx,QWORD PTR [rbp-0x18]" and ops[cur + 1] == f"sub rdx,{idx}" \
            and match_target(ops[cur + 2], "jle") and ops[cur + 3:cur + 5] == ["cmp rcx,rdx", "cmova rcx,rdx"], \
            (name, ops[cur:cur + 5])
        cur += 5
    assert ops[cur] == "and rcx,0xfffffffffffffff0" and match_target(ops[cur + 1], "je") \
        and ops[cur + 2:cur + 4] == ["mov rdx,rcx", "shr rdx,0x37"] and match_target(ops[cur + 4], "jne"), \
        (name, ops[cur:cur + 5])
    cur += 5
    left, right = (32, 16) if name == "swapped" else (16, 32)
    want_base = "mov rax,rdi" if live_av else f"mov rax,QWORD PTR [rbp-{left:#x}]"
    assert ops[cur] == want_base, (name, ops[cur], want_base)
    cur += 1
    if two:
        assert ops[cur:cur + 2] == [f"mov r10,QWORD PTR [rbp-{right:#x}]", f"add r10,{idx}"], (name, ops[cur:cur + 2])
        cur += 2
    assert ops[cur:cur + 3] == ["mov rdx,rcx", f"add rax,{idx}", "pxor xmm2,xmm2"], (name, ops[cur:cur + 3])
    cur += 3
    loop = addresses[cur]

    def load(lane, base, delta):
        offset = f"{delta:+#x}" if delta else ""
        return f"movdqu xmm{lane},XMMWORD PTR [{base}{offset}]"

    tail = [load(0, "rax", dx), load(1, "r10" if two else "rax", dy)]
    if two:
        tail += ["add r10,0x10"]
    tail += ["psadbw xmm0,xmm1", "paddq xmm2,xmm0", "add rax,0x10", "sub rdx,0x10",
             f"jne {loop:x}", "pshufd xmm0,xmm2,0xee", "paddq xmm0,xmm2", "movq rax,xmm0"]
    if bounded_acc:
        tail += [f"add {acc},rax", f"add {idx},rcx"]
        assert ops[cur:cur + len(tail)] == tail and cur + len(tail) == commit + 2, (name, ops[cur:commit + 2], tail)
    else:
        tail += [f"add rax,{acc}"]
        assert ops[cur:cur + len(tail)] == tail, (name, ops[cur:cur + len(tail)], tail)
        cur += len(tail)
        # In particular, the overflow and guard edges skip *both* commits.
        assert match_target(ops[cur], "jo") and ops[cur + 1:cur + 3] == [f"mov {acc},rax", f"add {idx},rcx"] \
            and cur + 3 == commit + 4, (name, ops[cur:commit + 4])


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
    prove("bounded initial accumulator with 2^55 byte cap never overflows",
          z.Implies(z.And(a >= -32767, a <= 32767, z.LShR(n, 55) == 0,
                          total >= 0, z.ULE(z.ZeroExt(8, total), z.ZeroExt(8, n) * 255),
                          partial >= 0, partial <= total),
                    z.And(z.Not(overflow),
                          z.SignExt(1, a + total) == exact,
                          z.SignExt(1, a + partial) == z.SignExt(1, a) + z.SignExt(1, partial))))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/sweat-stage2")
    emitted(parser.parse_args().compiler.resolve())
    laws()
