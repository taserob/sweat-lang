#!/usr/bin/env python3
"""Wasm call-path staging + @inline(always) expansion.

Mixed ref/inout + owned calls must evaluate on the Wasm stack
(no per-arg frame-slot staging), and eligible @inline(always)
callees must expand at the call site (no call to the callee).
Semantics must match the pre-change compiler in release and
no-opt modes, including a call-containing argument (which keeps
the slot path when a borrow is present).
"""
import argparse
import collections
from pathlib import Path
import tempfile

from test_backends import make_pkg, run_cmd, run_wasm_wasi
from test_wasm_scalar_promotion import (
    LOAD, STORE, func_import_count_and_exports, memarg, sleb, uleb,
)

PROGRAM = """@forbid(unsafe)
module callpath.main
use std.io (println)

fn mix(inout acc: [I64; 4], inout other: [I64; 4], x: I64, y: I64, z: I64, w: I64, n: I64) -> I64 {
  acc[0] += x
  other[1] += y
  return acc[0] + other[1] + z * w + n
}

@inline(always)
fn inner(v: I64) -> I64 { v * 3i64 + 1i64 }

@inline(always)
fn outer(v: I64) -> I64 {
  let t = inner(v)
  t + inner(t)
}

fn main() io {
  var acc: [I64; 4] = [10i64, 20i64, 30i64, 40i64]
  var other: [I64; 4] = [1i64, 2i64, 3i64, 4i64]
  var total: I64 = 0i64
  total += mix(inout acc, inout other, 5i64, 7i64, 3i64, 4i64, 100i64)
  total += mix(inout acc, inout other, inner(2i64), 1i64, 2i64, 3i64, 0i64)
  total += outer(4i64)
  total += outer(inner(1i64))
  assert acc[0] == 22i64
  assert other[1] == 10i64
  println("{total} {acc[0]} {other[1]}")
}
"""

MIX_LIB = """@forbid(unsafe)
module callpath.main

fn mix(inout acc: [I64; 4], inout other: [I64; 4], x: I64, y: I64, z: I64, w: I64, n: I64) -> I64 {
  acc[0] += x
  other[1] += y
  return acc[0] + other[1] + z * w + n
}

export "C" fn kernel(seed: I64) -> I64 {
  var acc: [I64; 4] = [seed, seed, seed, seed]
  var other: [I64; 4] = [seed, seed, seed, seed]
  var total: I64 = 0i64
  for j in 0i64..100i64 {
    total += mix(inout acc, inout other, j, j + 1i64, j + 2i64, j + 3i64, j + 4i64)
  }
  return total + acc[0] + other[1]
}
"""

INL_LIB = """@forbid(unsafe)
module callpath.main

@inline(always)
fn inner(v: I64) -> I64 { v * 3i64 + 1i64 }

@inline(always)
fn outer(v: I64) -> I64 {
  let t = inner(v)
  t + inner(t)
}

export "C" fn kernel(seed: I64) -> I64 {
  var total: I64 = seed
  for j in 0i64..100i64 {
    total += outer(j)
  }
  return total
}
"""


def bodies(data):
    """Per-defined-function (call_targets, load+store count)."""
    i = 8
    out = []
    while i < len(data):
        sid = data[i]
        i += 1
        size, i = uleb(data, i)
        if sid == 10:
            end = i + size
            n, i = uleb(data, i)
            for _ in range(n):
                blen, i = uleb(data, i)
                bend = i + blen
                targets = []
                memops = 0
                nloc, i = uleb(data, i)
                for _ in range(nloc):
                    _, i = uleb(data, i)
                    i += 1
                while i < bend:
                    op = data[i]
                    i += 1
                    if op in LOAD or op in STORE:
                        memops += 1
                        i = memarg(data, i)
                    elif op in (0x20, 0x21, 0x22, 0x23, 0x24):
                        _, i = uleb(data, i)
                    elif op in (0x02, 0x03, 0x04):
                        _, i = sleb(data, i)
                    elif op in (0x0C, 0x0D):
                        _, i = uleb(data, i)
                    elif op == 0x0E:
                        cnt, i = uleb(data, i)
                        for _ in range(cnt + 1):
                            _, i = uleb(data, i)
                    elif op == 0x10:
                        tgt, i = uleb(data, i)
                        targets.append(tgt)
                    elif op == 0x11:
                        _, i = uleb(data, i)
                        _, i = uleb(data, i)
                    elif op == 0x1C:
                        cnt, i = uleb(data, i)
                        i += cnt
                    elif op in (0x25, 0x26):
                        _, i = uleb(data, i)
                    elif op in (0x3F, 0x40):
                        i += 1
                    elif op in (0x41, 0x42):
                        _, i = sleb(data, i)
                    elif op == 0x43:
                        i += 4
                    elif op == 0x44:
                        i += 8
                    elif op == 0xD0:
                        _, i = sleb(data, i)
                    elif op == 0xD2:
                        _, i = uleb(data, i)
                    elif op == 0xFD:
                        sub, i = uleb(data, i)
                        if sub <= 11 or sub in (92, 93):
                            memops += 1
                            i = memarg(data, i)
                        elif sub in (12, 13):
                            i += 16
                        elif 21 <= sub <= 32:
                            i += 1
                        elif 84 <= sub <= 91:
                            memops += 1
                            i = memarg(data, i)
                            i += 1
                    elif op == 0xFC:
                        sub, i = uleb(data, i)
                        if sub in (8, 9, 10, 11, 12, 13, 14, 15, 16, 17):
                            _, i = uleb(data, i)
                            _, i = uleb(data, i)
                    elif op in (0x00, 0x01, 0x05, 0x0B, 0x0F, 0x1A, 0x1B, 0xD1) or (0x45 <= op <= 0xC4):
                        pass
                    else:
                        raise RuntimeError(f"unknown opcode {op:#x} at offset {i - 1}")
                assert i == bend, (i, bend)
                out.append((targets, memops))
            assert i == end
        i += size
    return out


def kernel_body(path):
    data = Path(path).read_bytes()
    nimports, exports = func_import_count_and_exports(data)
    assert "kernel" in exports, exports
    kidx = exports["kernel"] - nimports
    return bodies(data)[kidx]


def main(cc):
    with tempfile.TemporaryDirectory() as tmp:
        pkg = make_pkg(tmp, "callpath", PROGRAM)
        out = Path(tmp) / "callpath.wasm"
        for mode in ("--release", "--no-opt"):
            r = run_cmd([cc, "build", pkg, "--target", "wasm32", mode, "-o", out])
            assert r.returncode == 0, (mode, r.stderr)
            r2 = run_wasm_wasi(str(out))
            assert r2.returncode == 0, (mode, r2.stderr, r2.stdout)
            assert r2.stdout == "280 22 10\n", (mode, r2.stdout)
            print(f"{mode}: semantics ok -> {r2.stdout.strip()}")

        # Mixed inout+owned kernel: frame-slot staging of every arg
        # costs 30 load/store in the kernel body pre-change (12 load
        # + 18 store at the single loop call site); direct-stack
        # staging keeps it at 16.
        mpkg = make_pkg(tmp, "callpath", MIX_LIB, kind="lib")
        mout = Path(tmp) / "mix.wasm"
        r = run_cmd([cc, "build", mpkg, "--target", "wasm32", "--release", "-o", mout])
        assert r.returncode == 0, r.stderr
        targets, memops = kernel_body(mout)
        print(f"mix kernel: call_targets={sorted(set(targets))} load/store={memops}")
        assert memops <= 20, (
            f"mixed call still stages args through frame slots: "
            f"kernel load/store={memops} (pre-change 30, direct-stack 16)")

        # @inline(always) chain: the kernel body must not call outer
        # (or inner); pre-change it calls outer once (two distinct
        # call targets in the body), post-change at most the single
        # trap helper remains (or zero calls once trap-only helpers
        # inline directly to `unreachable`).
        ipkg = make_pkg(tmp, "callpath", INL_LIB, kind="lib")
        iout = Path(tmp) / "inl.wasm"
        r = run_cmd([cc, "build", ipkg, "--target", "wasm32", "--release", "-o", iout])
        assert r.returncode == 0, r.stderr
        targets, memops = kernel_body(iout)
        distinct = set(targets)
        print(f"inl kernel: calls={len(targets)} distinct_targets={sorted(distinct)} "
              f"load/store={memops}")
        assert len(distinct) <= 1, (
            f"@inline(always) callee still called from kernel body: "
            f"distinct call targets={sorted(distinct)} (pre-change includes outer)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default="build/sweat-stage2")
    main(parser.parse_args().compiler.resolve())
