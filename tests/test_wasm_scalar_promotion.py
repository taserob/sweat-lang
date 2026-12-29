#!/usr/bin/env python3
"""Scalar promotion to real Wasm locals: semantics + structural evidence.

Eligible non-drop scalar locals/owned params must live in Wasm locals
(not shadow-stack memory), range/indexed loop induction must use
locals, and semantics must be preserved for narrow-type wrapping,
param mutation, loop-carried accumulators across calls, min/max
compound assignment, and memory-backed ref/inout variables.
"""
import argparse
import collections
from pathlib import Path
import tempfile

from test_backends import make_pkg, run_cmd, run_wasm_wasi


PROGRAM = """@forbid(unsafe)
module promo.main
use std.io (println)
use std.rt (wrapping_add)

fn bump(x: I64) -> I64 {
  return x + 1i64
}

fn mutate(x: I64) -> I64 {
  x += 10i64
  x *= 2i64
  return x
}

fn inc(inout v: I64) {
  v += 1i64
}

fn read_ref(ref v: I64) -> I64 {
  return v * 3i64
}

fn main() io {
  var acc: I64 = 0i64
  for i in 0i64..10i64 {
    acc += bump(i)
  }
  assert acc == 55i64
  acc += mutate(5i64)
  assert acc == 85i64
  var mm: I64 = 40i64
  mm min= 33i64
  mm max= 35i64
  acc += mm
  assert acc == 120i64
  var u: U8 = 255u8
  u = wrapping_add(u, 2u8)
  assert u == 1u8
  var s: I8 = 127i8
  s = wrapping_add(s, 1i8)
  assert s == 0i8 - 127i8 - 1i8
  var sum: I64 = 0i64
  let xs = List.from([3i64, 4i64, 5i64])
  for v in xs {
    sum += v
  }
  for j, w in xs {
    sum += w * 2i64
  }
  assert sum == 36i64
  var y: I64 = 21i64
  let r = read_ref(y)
  inc(inout y)
  acc += r + y
  assert acc == 205i64
  println("{acc} {sum} {u} {s}")
}
"""

LOAD = {0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35}
STORE = {0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e}


def uleb(d, i):
    r = 0
    s = 0
    while True:
        b = d[i]
        i += 1
        r |= (b & 0x7F) << s
        s += 7
        if not b & 0x80:
            return r, i


def sleb(d, i):
    r = 0
    s = 0
    while True:
        b = d[i]
        i += 1
        r |= (b & 0x7F) << s
        s += 7
        if not b & 0x80:
            if b & 0x40:
                r -= 1 << s
            return r, i


def memarg(d, i):
    align, i = uleb(d, i)
    if align & 0x40:
        _, i = uleb(d, i)
    _, i = uleb(d, i)
    return i


def fc_immediates(d, i):
    """Skip saturating conversions and bulk memory/table instructions."""
    sub, i = uleb(d, i)
    if sub >= 18:
        raise RuntimeError(f"unknown 0xfc opcode {sub}")
    if sub >= 8:
        _, i = uleb(d, i)
        if sub in (8, 10, 12, 14):  # memory/table.init and memory/table.copy
            _, i = uleb(d, i)
    return i


def walk_body(d, start, end):
    """Return (nlocals, opcode Counter) for one function body."""
    counts = collections.Counter()
    i = start
    nloc, i = uleb(d, i)
    nlocals = 0
    for _ in range(nloc):
        c, i = uleb(d, i)
        i += 1
        nlocals += c
    while i < end:
        op = d[i]
        i += 1
        counts["instr"] += 1
        if op in LOAD:
            counts["load"] += 1
            i = memarg(d, i)
        elif op in STORE:
            counts["store"] += 1
            i = memarg(d, i)
        elif op == 0x20:
            counts["local.get"] += 1
            _, i = uleb(d, i)
        elif op == 0x21:
            counts["local.set"] += 1
            _, i = uleb(d, i)
        elif op == 0x22:
            counts["local.tee"] += 1
            _, i = uleb(d, i)
        elif op == 0x23:
            counts["global.get"] += 1
            _, i = uleb(d, i)
        elif op == 0x24:
            counts["global.set"] += 1
            _, i = uleb(d, i)
        elif op in (0x02, 0x03, 0x04):
            counts["block"] += 1
            _, i = sleb(d, i)
        elif op in (0x0C, 0x0D):
            counts["br"] += 1
            _, i = uleb(d, i)
        elif op == 0x0E:
            n, i = uleb(d, i)
            for _ in range(n + 1):
                _, i = uleb(d, i)
        elif op == 0x10:
            _, i = uleb(d, i)
            counts["call"] += 1
        elif op == 0x11:
            _, i = uleb(d, i)
            _, i = uleb(d, i)
            counts["call_indirect"] += 1
        elif op == 0x1C:
            n, i = uleb(d, i)
            i += n
            counts["select_t"] += 1
        elif op in (0x25, 0x26):
            counts["table"] += 1
            _, i = uleb(d, i)
        elif op in (0x3F, 0x40):
            counts["mem"] += 1
            i += 1
        elif op == 0x41:
            _, i = sleb(d, i)
        elif op == 0x42:
            _, i = sleb(d, i)
        elif op == 0x43:
            i += 4
        elif op == 0x44:
            i += 8
        elif op == 0xD0:
            _, i = sleb(d, i)
        elif op == 0xD2:
            _, i = uleb(d, i)
        elif op == 0xFD:
            sub, i = uleb(d, i)
            counts["simd"] += 1
            if sub <= 11 or sub in (92, 93):
                counts["load" if sub != 11 else "store"] += 1
                i = memarg(d, i)
            elif sub in (12, 13):
                i += 16
            elif 21 <= sub <= 34:
                i += 1
            elif 84 <= sub <= 91:
                counts["load" if sub <= 87 else "store"] += 1
                i = memarg(d, i)
                i += 1
        elif op == 0xFC:
            counts["fc"] += 1
            i = fc_immediates(d, i)
        elif op in (0x00, 0x01, 0x05, 0x0B, 0x0F, 0x1A, 0x1B, 0xD1) or (0x45 <= op <= 0xC4):
            pass
        else:
            raise RuntimeError(f"unknown opcode {op:#x} at offset {i - 1}")
    assert i == end, (i, end)
    return nlocals, counts


def analyze(path):
    d = Path(path).read_bytes()
    i = 8
    total = collections.Counter()
    max_locals = 0
    while i < len(d):
        sid = d[i]
        i += 1
        size, i = uleb(d, i)
        if sid == 10:
            end = i + size
            n, i = uleb(d, i)
            for _ in range(n):
                blen, i = uleb(d, i)
                nlocals, counts = walk_body(d, i, i + blen)
                max_locals = max(max_locals, nlocals)
                total.update(counts)
                i += blen
            assert i == end
        i += size
    return max_locals, total


KERNEL_LIB = """@forbid(unsafe)
module promo.main

export "C" fn kernel(seed: I64) -> I64 {
  var acc: I64 = seed
  var tmp: I64 = 0i64
  for j in 0i64..100i64 {
    tmp = acc + j
    acc += tmp * 2i64
  }
  return acc
}
"""


def func_import_count_and_exports(d):
    i = 8
    n_func_imports = 0
    exports = {}
    while i < len(d):
        sid = d[i]
        i += 1
        size, i = uleb(d, i)
        end = i + size
        if sid == 2:
            n, i = uleb(d, i)
            for _ in range(n):
                ln, i = uleb(d, i)
                i += ln
                ln, i = uleb(d, i)
                i += ln
                kind = d[i]
                i += 1
                if kind == 0:
                    _, i = uleb(d, i)
                    n_func_imports += 1
                elif kind == 1:
                    i += 1
                    fl = d[i]
                    i += 1
                    _, i = uleb(d, i)
                    if fl:
                        _, i = uleb(d, i)
                elif kind == 2:
                    fl = d[i]
                    i += 1
                    _, i = uleb(d, i)
                    if fl:
                        _, i = uleb(d, i)
                elif kind == 3:
                    i += 2
                else:
                    raise RuntimeError("import kind")
            assert i == end
        elif sid == 7:
            n, i = uleb(d, i)
            for _ in range(n):
                ln, i = uleb(d, i)
                name = d[i:i + ln].decode()
                i += ln
                kind = d[i]
                i += 1
                idx, i = uleb(d, i)
                if kind == 0:
                    exports[name] = idx
            assert i == end
        i = end
    return n_func_imports, exports


def body_stats(d):
    i = 8
    stats = []
    while i < len(d):
        sid = d[i]
        i += 1
        size, i = uleb(d, i)
        if sid == 10:
            end = i + size
            n, i = uleb(d, i)
            for _ in range(n):
                blen, i = uleb(d, i)
                nlocals, counts = walk_body(d, i, i + blen)
                stats.append((nlocals, counts))
                i += blen
            assert i == end
        i += size
    return stats


def main(cc):
    with tempfile.TemporaryDirectory() as tmp:
        pkg = make_pkg(tmp, "promo", PROGRAM)
        out = Path(tmp) / "promo.wasm"
        for mode in ("--release", "--no-opt"):
            r = run_cmd([cc, "build", pkg, "--target", "wasm32", mode, "-o", out])
            assert r.returncode == 0, (mode, r.stderr)
            r2 = run_wasm_wasi(str(out))
            assert r2.returncode == 0, (mode, r2.stderr, r2.stdout)
            assert r2.stdout == "205 36 1 -128\n", (mode, r2.stdout)
            print(f"{mode}: semantics ok -> {r2.stdout.strip()}")
            if mode == "--release":
                max_locals, total = analyze(out)
                local_ops = total["local.get"] + total["local.set"] + total["local.tee"]
                mem_ops = total["load"] + total["store"]
                print(f"release: max_locals={max_locals} local_ops={local_ops} "
                      f"load/store={mem_ops} (load={total['load']} store={total['store']})")

        # Structural promotion evidence on the exported kernel itself:
        # scalar promotion eliminates all shadow-stack loads/stores and globals,
        # while unused-local compaction strips unreferenced scratch locals.
        kpkg = make_pkg(tmp, "promo", KERNEL_LIB, kind="lib")
        kout = Path(tmp) / "kernel.wasm"
        r = run_cmd([cc, "build", kpkg, "--target", "wasm32", "--release", "-o", kout])
        assert r.returncode == 0, r.stderr
        data = kout.read_bytes()
        nimports, exports = func_import_count_and_exports(data)
        assert "kernel" in exports, exports
        kidx = exports["kernel"] - nimports
        stats = body_stats(data)
        kernel_locals, kcounts = stats[kidx]
        kmem = kcounts["load"] + kcounts["store"]
        kglob = kcounts["global.get"] + kcounts["global.set"]
        print(f"kernel: locals={kernel_locals} mem_ops={kmem} glob_ops={kglob}")
        assert kernel_locals >= 4, (
            f"expected promoted Wasm locals in kernel, kernel_locals={kernel_locals}")
        assert kmem == 0 and kglob == 0, (
            f"expected zero shadow-stack spills/globals in promoted kernel, "
            f"mem_ops={kmem} glob_ops={kglob}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", type=Path, default="build/sweat-stage2")
    main(parser.parse_args().compiler.resolve())
