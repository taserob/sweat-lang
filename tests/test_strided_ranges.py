#!/usr/bin/env python3
"""Positive-step range regression tests across backends and comptime.

The remaining span `hi - cur` of a signed range can reach 2**64 - 1
(e.g. Int.min..Int.max), which is negative when read as a signed
distance.  Every backend must compare the (positive) step against that
span as an unsigned magnitude, or the loop exits after the first
iteration.  Comptime additionally evaluated `for ... by step` with a
unit step when the step had not yet been moved onto the range node.

One generated program covers full-span, landing-on-the-maximum,
step=1 with an early break, empty/descending, step-vs-span equality,
negative bounds, narrow (I8/U8/I32/U32) and unsigned widths, traced
bound/step evaluation order (each evaluated once, lo/hi/step), the
counted form, and comptime equivalents. Expected lines are computed
with Python `range` semantics. Also check control flow out of loop
headers, mutations during evaluation and checked accumulator overflow.

Usage: python3 tests/test_strided_ranges.py --compiler <path-to-sweat>
Native execution is mandatory; QEMU AArch64 and Node WASI run when
available. Decode the emitted Mach-O and PE loops on any host.
"""

import argparse
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
QEMU = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
NODE = shutil.which("node")

I64_MIN, I64_MAX = -(2**63), 2**63 - 1
U64_MAX = 2**64 - 1

# (type name, struct/fn tag, literal suffix, zero literal, min expr, max expr)
TYPES = {
    "Int": ("i64", "", "0", "Int.min", "Int.max"),
    "U64": ("u64", "u64", "0u64", "0u64", "U64.max"),
    "I8": ("i8", "i8", "0i8", "I8.min", "I8.max"),
    "U8": ("u8", "u8", "0u8", "0u8", "U8.max"),
    "I32": ("i32", "i32", "0i32", "I32.min", "I32.max"),
    "U32": ("u32", "u32", "0u32", "0u32", "U32.max"),
}

# (name, type, lo, hi, step, inclusive, break_after or None)
CASES = [
    ("i64-big-excl", "Int", I64_MIN, I64_MAX, I64_MAX, False, None),
    ("i64-big-incl", "Int", I64_MIN, I64_MAX, I64_MAX, True, None),
    ("i64-land-excl", "Int", 0, I64_MAX, I64_MAX, False, None),
    ("i64-land-incl", "Int", 0, I64_MAX, I64_MAX, True, None),
    ("i64-step1-early", "Int", I64_MIN, I64_MAX, 1, False, 3),
    ("i64-step1-early-incl", "Int", 0, I64_MAX, 1, True, 3),
    ("i64-ordinary", "Int", 0, 10, 3, False, None),
    ("i64-ordinary-incl", "Int", 0, 9, 3, True, None),
    ("i64-negative", "Int", -10, 10, 3, False, None),
    ("i64-negative-incl", "Int", -10, 10, 3, True, None),
    ("i64-empty", "Int", 5, 5, 1, False, None),
    ("i64-descending", "Int", 10, 0, 3, False, None),
    ("i64-single-incl", "Int", 5, 5, 7, True, None),
    ("i64-step-gt-span", "Int", 0, 5, 10, False, None),
    ("i64-step-gt-span-incl", "Int", 0, 5, 10, True, None),
    ("i64-step-eq-span-excl", "Int", 0, 10, 10, False, None),
    ("i64-step-eq-span-incl", "Int", 0, 10, 10, True, None),
    ("u64-max-excl", "U64", 0, U64_MAX, U64_MAX, False, None),
    ("u64-max-incl", "U64", 0, U64_MAX, U64_MAX, True, None),
    ("u64-big-step", "U64", 0, U64_MAX, I64_MAX, False, None),
    ("u64-ordinary", "U64", 0, 10, 3, False, None),
    ("u64-step1-early", "U64", 0, U64_MAX, 1, False, 3),
    ("i8-full-excl", "I8", -128, 127, 127, False, None),
    ("i8-full-incl", "I8", -128, 127, 127, True, None),
    ("i8-land-excl", "I8", 0, 127, 127, False, None),
    ("i8-land-incl", "I8", 0, 127, 127, True, None),
    ("i8-step1-early", "I8", -128, 127, 1, False, 3),
    ("i8-negative", "I8", -10, 10, 3, False, None),
    ("u8-max-excl", "U8", 0, 255, 255, False, None),
    ("u8-max-incl", "U8", 0, 255, 255, True, None),
    ("u8-step1-early", "U8", 0, 255, 1, False, 3),
    ("u8-ordinary", "U8", 0, 10, 3, False, None),
    ("i32-full-excl", "I32", -(2**31), 2**31 - 1, 2**31 - 1, False, None),
    ("i32-full-incl", "I32", -(2**31), 2**31 - 1, 2**31 - 1, True, None),
    ("i32-land-incl", "I32", 0, 2**31 - 1, 2**31 - 1, True, None),
    ("u32-max-incl", "U32", 0, 2**32 - 1, 2**32 - 1, True, None),
]


def lit(value, ty):
    _, suffix, _, mn, mx = TYPES[ty]
    bits = 64 if ty == "Int" else int(ty[1:])
    signed = ty.startswith("I")
    if signed and value == -(1 << (bits - 1)):
        return mn
    if value == (1 << (bits - int(signed))) - 1:
        return mx
    return f"{value}{suffix}"


# Sema moves the step onto the range, including for a counted loop.
# All five positions are executable before the inner loop owns jumps.
HEADERS = {
    "lo": "(if flag { OP; 0 } else { 0 })..2",
    "hi": "0..(if flag { OP; 2 } else { 2 })",
    "count": "(if flag { OP; 2 } else { 2 }) by 1",
    "count_step": "2 by if flag { OP; 1 } else { 1 }",
    "step": "0..2 by if flag { OP; 1 } else { 1 }",
}


def header_cases():
    """(name, body, result for true, result for false, force inlining)."""
    for part, header in HEADERS.items():
        early = header.replace("OP", "return 31")
        yield f"ret_{part}", f"var v; for j in {early} {{ v+=j }} v", 31, 1, True
        leave = header.replace("OP", "break 28")
        yield f"value_{part}", f"let v=loop {{ for j in {leave} {{ }} break 17 }} v+1", 29, 18, False
        for jump, expected in (("break", 12), ("continue", 36)):
            nested = header.replace("flag", "flag && i==1").replace("OP", jump)
            body = ("var v,h; for i in 4 { h++; if h>5 {return -1} "
                    f"for j in {nested} {{ v++ }} v+=10 }} v")
            yield f"{jump}_{part}", body, expected, 48, False
        write = header.replace("OP", "x=42")
        yield f"write_{part}", f"var x=1; for i in 3 {{ for j in {write} {{ }} x++ }} x", 43, 4, False

    for tag, lhs, other in (("cond", "", "false"), ("pat", "let .some(j) = ", "empty()")):
        test = f"while {lhs}if flag && i==1 && !seen"
        for jump, expected in (("break", 10), ("continue", 30)):
            body = ("var v; var seen=false; for i in 4 { "
                    f"{test} {{seen=true; {jump}}} else {{{other}}} {{v++}} v+=10 }} v")
            yield f"{tag}_{jump}", body, expected, 40, False
        yield f"{tag}_value", (f"loop {{ while {lhs}if flag {{break 14}} else {{{other}}} "
                               "{ } break 31 }"), 14, 31, False
    yield "inner_loop", """var v; var seen=false
  for i in 4 {
    while if flag && i==1 && !seen { seen=true; for k in 2 { v+=2 } continue } else { false } { v++ }
    v+=10
  }
  v""", 34, 40, False
    yield "break_ret", "let k=loop { break if flag {return 28} else {17} } k+1", 28, 18, True
    yield "snap_hi", "var x=5; var s; for i in x by if flag {x=1; 1} else {1} {s+=i} s+x", 11, 15, False
    yield "snap_lo", "var x; var s; for i in x..(if flag {x=4; 5} else {5}) {s+=i} s+x", 14, 10, False
    yield "break_unit", "var x; loop {break if flag {x+=7} else {x+=3}} x", 7, 3, True
    yield "break_return", "var x; let k=loop {break if flag {return 8} else {x+=3}}; x", 8, 3, True
    yield "break_stride", ("var x; loop {for _ in 0 by if flag {break if flag {x++}} else {1} {} "
                           "break if !flag {x+=3}} x"), 1, 3, False
    yield "guard_write", """var x=1
  match flag {
    true if (if flag { x=9; false } else { true }) { }
    _ { if x>2 { return 31 } }
  }
  x""", 31, 1, False
    for name, op, expected in (("set", "=", 2), ("min", "min=", 2), ("max", "max=", 18)):
        body = f"var x=19; for i in 1 {{ x {op} 1 }} if x<10 {{ x+1 }} else {{ x-1 }}"
        yield f"update_{name}", body, expected, expected, False


def overflow_cases():
    for part, header in HEADERS.items():
        write = header.replace("OP", "x=Int.max")
        yield f"nested {part}", f"var x; for i in 3 {{ for j in {write} {{ }} x++ }} x"
    yield "own count", "var x; for i in (if flag {x=Int.max; 1} else {1}) {x++} x"
    yield "inout step", "var x; for i in 2 { for j in 0 by set_max(inout x) { } x++ } x"
    yield "saved count", "var n=5; var x=Int.max-2; for i in n by if flag {n=1; 1} else {1} {x++} x"
    # Both a valued break and a step of an empty range can change the
    # initial accumulator used by the optimized bit-count loop.
    for name, setup in (("break value", "let k=loop {break if flag {v=Int.max;1} else {2}}"),
                        ("empty step", "for _ in 0 by if flag {v=Int.max;1} else {2} {}")):
        yield name, f"var x=3; var v=0; {setup}; while x>0 {{v+=x%2; x/=2}} v"
    yield "break Unit", "var x=Int.max; loop {break if flag {x++}} x"
    yield "failed guard", ("var x=1; match flag { true if (if flag {x=Int.max; false} else {true}) "
                           "{ } _ {x++} } x")
    yield "multiple guards", ("var x=Int.max-2; for i in 1 { match i { "
                              "0 if (if flag {x++; false} else {true}) { } "
                              "0 if (if flag {x++; false} else {true}) { } _ {x++} } } x")
    # The update fits. A separate read immediately afterwards must still trap.
    for initial, one in (("Int.max-1", "1"), ("U64.max-1u64", "1u64"), ("254u8", "1u8")):
        for update in ("x+=", "x=x+"):
            yield f"read after {update}{one}", (f"var x={initial}; for i in 1 {{ {update}{one}; "
                                                f"if x+{one}=={one} {{return -1}} }} 1")


def overflow_source(body):
    return f"""module overflow
use std.io
@inline(never)
fn set_max(inout x: Int) -> Int {{ x=Int.max; 1 }}
@inline(never)
fn probe(flag: Bool) -> Int {{
  {body}
}}
fn main() io {{ io.println("{{probe(true)}}") }}
"""


def expected_lines():
    out = {}
    for name, _ty, lo, hi, step, inc, brk in CASES:
        # Python-range arithmetic without materializing/wrapping at 2**64.
        span = (hi + 1 if inc else hi) - lo
        count = 0 if span <= 0 else (span - 1) // step + 1
        if brk is not None:
            count = min(count, brk)
        last = lo + (count - 1) * step if count else 0
        out[name] = f"{name} n={count} last={last}"
    out["counted"] = "counted n=4 last=9"
    out["traced"] = "traced ok=1"
    out["ct-inline"] = "ct-inline v=15098"
    out["ct-counted"] = "ct-counted v=4009"
    for name, code in [("ct-i64-big-excl", 1000), ("ct-i64-big-incl", 2000),
                       ("ct-i64-land-incl", 3000), ("ct-i64-step1-early", 4000),
                       ("ct-u64-max-incl", 5000), ("ct-i8-full-excl", 6000),
                       ("ct-u8-max-incl", 7000)]:
        out[name] = f"{name} v={code}"
    out["limits"] = "limits runtime=323 comptime=323"
    out["snapshot"] = "snapshot runtime=369 comptime=369"
    for name, _, yes, no, _ in header_cases():
        out[name] = f"{name} {yes} {no}"
    return out


def gen_source():
    used = {ty: set() for ty in TYPES}
    for _name, ty, _lo, _hi, _step, inc, brk in CASES:
        kind = ("early_incl" if inc else "early") if brk else ("incl" if inc else "excl")
        used[ty].add(kind)
    lines = [
        "module strided_ranges",
        "",
        "use std.io",
        "",
        "const LO: Int = Int.min",
        "const HI: Int = Int.max",
        "const UM: U64 = U64.max",
        "",
        "comptime fn limits() -> Int {",
        "  var n = 0",
        "  for _ in Int.min..=Int.max by Int.max { n++ }",
        "  for i in U64.min..=U64.max by U64.max {",
        "    n += 10",
        "    if i == U64.max { continue }",
        "    if i != 0u64 { return -1 }",
        "  }",
        "  for _ in I8.min..=I8.max by I8.max { n += 100 }",
        "  n",
        "}",
        "",
        "comptime fn snapshot() -> Int {",
        "  var lo = 0",
        "  var hi = 9",
        "  var step = 3",
        "  var n = 0",
        "  for i in lo..=hi by step {",
        "    lo = 50; hi = 1; step = 0",
        "    n = 10 * n + i",
        "    if i == 9 { continue }",
        "    if i > 6 { return -1 }",
        "  }",
        "  n",
        "}",
        "",
        "@inline(never)",
        "fn counted_i64(count: Int, step: Int) -> RI64 {",
        "  var n = 0",
        "  var prev = 0",
        "  for i in count by step { n += 1; prev = i }",
        "  RI64(n: n, last: prev)",
        "}",
        "",
        "fn tr_lo(inout c: Int) -> Int { c = c * 10 + 1; 0 }",
        "fn tr_hi(inout c: Int) -> Int { c = c * 10 + 2; 10 }",
        "fn tr_step(inout c: Int) -> Int { c = c * 10 + 3; 3 }",
        "",
        "@inline(never)",
        "fn traced() -> Int {",
        "  var c = 0",
        "  var n = 0",
        "  var prev = 0",
        "  for i in tr_lo(inout c)..tr_hi(inout c) by tr_step(inout c) { n += 1; prev = i }",
        "  if c == 123 && n == 4 && prev == 9 { 1 } else { 0 }",
        "}",
        "",
        "comptime fn ct_big_excl() -> Int {",
        "  var n = 0",
        "  var prev = 0",
        "  for i in LO..HI by HI { n += 1; prev = i }",
        "  if n == 3 && prev == HI - 1 { 1000 } else { n }",
        "}",
        "",
        "comptime fn ct_big_incl() -> Int {",
        "  var n = 0",
        "  var prev = 0",
        "  for i in LO..=HI by HI { n += 1; prev = i }",
        "  if n == 3 && prev == HI - 1 { 2000 } else { n }",
        "}",
        "",
        "comptime fn ct_land_incl() -> Int {",
        "  var n = 0",
        "  var prev = 0",
        "  for i in 0..=HI by HI { n += 1; prev = i }",
        "  if n == 2 && prev == HI { 3000 } else { n }",
        "}",
        "",
        "comptime fn ct_step1_early() -> Int {",
        "  var n = 0",
        "  var prev = 0",
        "  for i in LO..HI by 1 { n += 1; prev = i; if n == 3 { break } }",
        "  if n == 3 && prev == LO + 2 { 4000 } else { n }",
        "}",
        "",
        "comptime fn ct_u64_max_incl() -> Int {",
        "  var n = 0",
        "  var prev: U64 = 0u64",
        "  for i in 0u64..=UM by UM { n += 1; prev = i }",
        "  if n == 2 && prev == UM { 5000 } else { n }",
        "}",
        "",
        "comptime fn ct_i8_full_excl() -> Int {",
        "  var n = 0",
        "  var prev: I8 = 0i8",
        "  for i in (-128i8)..127i8 by 127i8 { n += 1; prev = i }",
        "  if n == 3 && prev == 126i8 { 6000 } else { n }",
        "}",
        "",
        "comptime fn ct_u8_max_incl() -> Int {",
        "  var n = 0",
        "  var prev: U8 = 0u8",
        "  for i in 0u8..=255u8 by 255u8 { n += 1; prev = i }",
        "  if n == 2 && prev == 255u8 { 7000 } else { n }",
        "}",
        "",
        "const CT1: Int = comptime ct_big_excl()",
        "const CT2: Int = comptime ct_big_incl()",
        "const CT3: Int = comptime ct_land_incl()",
        "const CT4: Int = comptime ct_step1_early()",
        "const CT5: Int = comptime ct_u64_max_incl()",
        "const CT6: Int = comptime ct_i8_full_excl()",
        "const CT7: Int = comptime ct_u8_max_incl()",
        "const LIMITS: Int = comptime limits()",
        "const SNAPSHOT: Int = comptime snapshot()",
        "",
    ]
    for ty, kinds in used.items():
        tag, suffix, zero, _mn, _mx = TYPES[ty]
        lines += [
            f"struct R{tag.upper()} {{",
            "  n: Int",
            f"  last: {ty}",
            "}",
            "",
        ]
        for kind in sorted(kinds):
            fn = f"{kind}_{tag}"
            early = kind.startswith("early")
            params = f"lo: {ty}, hi: {ty}" if early else f"lo: {ty}, hi: {ty}, step: {ty}"
            header = f"fn {fn}({params}) -> R{tag.upper()}"
            step_expr = f"1{suffix}" if early else "step"
            rng = "lo..=hi" if kind.endswith("incl") else "lo..hi"
            body_extra = "; if n == 3 { break }" if early else ""
            lines += [
                "@inline(never)",
                f"{header} {{",
                "  var n = 0",
                f"  var prev: {ty} = {zero}",
                f"  for i in {rng} by {step_expr} {{ n += 1; prev = i{body_extra} }}",
                f"  R{tag.upper()}(n: n, last: prev)",
                "}",
                "",
            ]
    lines.append("fn empty() -> Option[Int] { Option.none }")
    for name, body, _, _, inline in header_cases():
        lines += [f"@inline({'always' if inline else 'never'})",
                  f"fn {name}(flag: Bool) -> Int {{", f"  {body}", "}"]
    lines.append("fn main() io -> Unit {")
    for name, ty, lo, hi, step, inc, brk in CASES:
        tag = TYPES[ty][0]
        kind = ("early_incl" if inc else "early") if brk else ("incl" if inc else "excl")
        if brk:
            call = f"{kind}_{tag}({lit(lo, ty)}, {lit(hi, ty)})"
        else:
            call = f"{kind}_{tag}({lit(lo, ty)}, {lit(hi, ty)}, {lit(step, ty)})"
        lines.append(f'  let r_{name.replace("-", "_")} = {call}')
        lines.append(
            f'  io.println("{name} n={{r_{name.replace("-", "_")}.n}} '
            f'last={{r_{name.replace("-", "_")}.last}}")'
        )
    lines += [
        "  let rc = counted_i64(10, 3)",
        '  io.println("counted n={rc.n} last={rc.last}")',
        "  let tok = traced()",
        '  io.println("traced ok={tok}")',
        "  let ct_inline = comptime {",
        "    var n = 0",
        "    var prev = 0",
        "    for i in 0..100 by 7 { n += 1; prev = i }",
        "    n * 1000 + prev",
        "  }",
        '  io.println("ct-inline v={ct_inline}")',
        "  let ct_counted = comptime {",
        "    var n = 0",
        "    var prev = 0",
        "    for i in 10 by 3 { n += 1; prev = i }",
        "    n * 1000 + prev",
        "  }",
        '  io.println("ct-counted v={ct_counted}")',
        '  io.println("ct-i64-big-excl v={CT1}")',
        '  io.println("ct-i64-big-incl v={CT2}")',
        '  io.println("ct-i64-land-incl v={CT3}")',
        '  io.println("ct-i64-step1-early v={CT4}")',
        '  io.println("ct-u64-max-incl v={CT5}")',
        '  io.println("ct-i8-full-excl v={CT6}")',
        '  io.println("ct-u8-max-incl v={CT7}")',
        '  io.println("limits runtime={limits()} comptime={LIMITS}")',
        '  io.println("snapshot runtime={snapshot()} comptime={SNAPSHOT}")',
    ]
    for name, *_ in header_cases():
        lines.append(f'  io.println("{name} {{{name}(true)}} {{{name}(false)}}")')
    lines += ["}", ""]
    return "\n".join(lines)


def build(compiler, src, out, extra):
    return subprocess.run(
        [compiler, "build", src, "--no-cache", *extra, "-o", out],
        capture_output=True, text=True, timeout=300,
    )


def run_wasm(path):
    script = f"""
const fs = require('fs');
const {{ WASI }} = require('wasi');
const buf = fs.readFileSync({path!r});
const wasi = new WASI({{ version: 'preview1' }});
const inst = new WebAssembly.Instance(new WebAssembly.Module(buf), wasi.getImportObject());
process.exit(wasi.start(inst));
"""
    return subprocess.run([NODE, "--no-warnings", "-e", script],
                          capture_output=True, text=True, timeout=120)


def invalid_step(ty, step, comptime):
    suffix = "u64" if ty == "U64" else ""
    loop = f"for _ in 3{suffix}..1{suffix} by z {{ n++ }}"
    body = f"var n = 0; {loop} n"
    if comptime:
        return (f"module bad_step\nconst C: Int = comptime {{ let z = {step}; {body} }}\n"
                "fn main() { assert C == 0 }\n")
    return ("module bad_step\n@inline(never)\n"
            f"fn evaluate(z: {ty}) -> Int {{ {body} }}\n"
            f"fn main() {{ assert evaluate({step}) == 0 }}\n")


def desktop_probe(signed, inclusive):
    ty, suffix = ("Int", "") if signed else ("U64", "u64")
    return f"""module strides
@inline(never)
fn visits(lo: {ty}, hi: {ty}, step: {ty}) -> Int {{
  var n
  for i in lo..{'=' if inclusive else ''}hi by step {{
    if i == 3{suffix} {{ continue }}
    n++
  }}
  n
}}
fn main() {{ assert visits(0{suffix}, 9{suffix}, 3{suffix}) == {3 if inclusive else 2} }}
"""


def decode_pe_step(code, signed, inclusive):
    """PE x64: derive the head from the back edge, and the slots from the loads."""
    def branch(pc, op):
        assert code.startswith(op, pc), f"expected {op.hex()} at {pc:#x}"
        disp = pc + len(op)
        return disp + 4 + struct.unpack_from("<i", code, disp)[0]

    # RCX = end - cur; RDX = step; cmp RDX,RCX; ja/jae done.
    sub = b"\x48\x29\xc1\x48\x8b\x55"
    assert code.count(sub) == 1
    pos = code.index(sub)
    step = code[pos+6:pos+7]
    assert code[pos+7:pos+10] == b"\x48\x39\xca"
    done = branch(pos + 10, b"\x0f\x87" if inclusive else b"\x0f\x83")
    assert done == pos + 28
    head = branch(done - 5, b"\xe9")
    cur, end = code[head+3:head+4], code[head+7:head+8]
    assert len({cur, end, step}) == 3
    load = b"\x48\x8b\x45" + cur + b"\x48\x8b\x4d" + end
    store = b"\x48\x89\x45"
    # ADD RAX,RDX; mov [rbp+cur],rax. End and step are read-only snapshots.
    assert code[pos+16:done-5] == b"\x48\x01\xd0" + store + cur
    assert code[head-9:head-6] == b"\x48\x85\xc0"  # test rax,rax
    panic = branch(head - 6, b"\x0f\x8e" if signed else b"\x0f\x84")
    for slot in (cur, end, step):
        assert code[head-38:head-9].count(store + slot) == 1
    assert code[head-13:head-9] == store + step
    assert all(store + slot not in code[head:done] for slot in (end, step))
    compare = load + b"\x48\x39\xc8"
    assert code.startswith(compare, head)
    exit_op = (0x8f if inclusive else 0x8d) if signed else (0x87 if inclusive else 0x83)
    assert branch(head + len(compare), bytes((0x0f, exit_op))) == done
    advance = pos - (21 if inclusive else 8)
    assert code.startswith(load, advance) and code[pos-4:pos] == load[-4:]
    if inclusive:
        assert code.startswith(compare, advance)
        assert branch(advance + len(compare), b"\x0f\x84") == done
    # 'continue' goes to the advance. Bad steps and overflowing n++ share a panic.
    body = range(head + len(compare) + 6, advance)
    assert any(code[i] == 0xe9 and branch(i, b"\xe9") == advance for i in body)
    assert panic > done and any(code.startswith(b"\x0f\x80", i) and
                                branch(i, b"\x0f\x80") == panic for i in body)


def decode_macho_step(code, signed, inclusive):
    """Mach-O arm64: PC-relative branches are in words, LDUR/STUR use imm9."""
    words = [w for (w,) in struct.iter_unpack("<I", code[:len(code) & ~3])]

    def branch(pc, op):
        bits, shift = (26, 0) if op == 0x14000000 else (19, 5)
        mask = (1 << bits) - 1
        assert words[pc] & ~(mask << shift) == op, f"expected {op:#x} at word {pc}"
        disp = (words[pc] >> shift) & mask
        return pc + (disp if disp < 1 << (bits - 1) else disp - (1 << bits))

    # X10 = end - cur; X11 = step; cmp X11,X10; b.hi/b.hs done.
    assert words.count(0xcb09014a) == 1
    pos = words.index(0xcb09014a)
    assert words[pos+2] == 0xeb0a017f
    done = branch(pos + 3, 0x54000008 if inclusive else 0x54000002)
    assert done == pos + 7
    head = branch(done - 1, 0x14000000)
    cur, end, step = (words[i] & 0x1ff000 for i in (head, head + 1, pos + 1))
    assert len({cur, end, step}) == 3
    load = [0xf84003a9 | cur, 0xf84003aa | end]
    assert words[pos+1] == 0xf84003ab | step
    assert words[pos+4:done-1] == [0x8b0b0129, 0xf80003a9 | cur]  # add; stur
    assert words[head-2] == 0xf100001f  # cmp x0,#0
    panic = branch(head - 1, 0x5400000d if signed else 0xb4000000)  # b.le / cbz x0
    assert words[head-9:head-2:3] == [0xf80003a0 | slot for slot in (cur, end, step)]
    assert all((w & ~31) not in (0xf80003a0 | end, 0xf80003a0 | step) for w in words[head:done])
    compare = load + [0xeb0a013f]
    assert words[head:head+3] == compare
    exit_cc = (12 if inclusive else 10) if signed else (8 if inclusive else 2)
    assert branch(head + 3, 0x54000000 | exit_cc) == done
    advance = pos - (5 if inclusive else 2)
    assert words[advance:advance+2] == load and words[pos-1] == load[1]
    if inclusive:
        assert words[advance:advance+3] == compare
        assert branch(advance + 3, 0x54000000) == done  # b.eq
    body = range(head + 4, advance)
    assert any(words[i] >> 26 == 5 and branch(i, 0x14000000) == advance for i in body)
    assert panic > done and any(words[i] & 0xff00001f == 0x54000006 and
                                branch(i, 0x54000006) == panic for i in body)


def check_desktop_steps(compiler):
    with tempfile.TemporaryDirectory(prefix="desktop_steps_") as td:
        src, exe = Path(td) / "step.swt", Path(td) / "probe"
        for target, decode in (("macos-aarch64", decode_macho_step), ("windows-x64", decode_pe_step)):
            for signed in (True, False):
                for inclusive in (False, True):
                    src.write_text(desktop_probe(signed, inclusive))
                    r = build(compiler, src, exe, ["--target", target, "--release", "--strip", "--verify-codegen"])
                    if r.returncode:
                        raise AssertionError(f"{target}: {r.stderr[:600]}")
                    try:
                        decode(exe.read_bytes(), signed, inclusive)
                    except AssertionError as error:
                        raise AssertionError(f"{target} signed={signed} inclusive={inclusive}: {error}") from error
            print(f"checked {target} stepped-range instructions (4 signed/inclusive combinations)")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", default=os.path.join(ROOT, "build", "sweat-stage2"))
    args = ap.parse_args()
    compiler = os.path.abspath(args.compiler)
    if not os.path.exists(compiler):
        print(f"compiler not found: {compiler}")
        return 2

    expected = expected_lines()
    passed = failed = 0

    def report(ok, label, detail=""):
        nonlocal passed, failed
        if ok:
            passed += 1
            print(f"  [PASS] {label}")
        else:
            failed += 1
            print(f"  [FAIL] {label}: {detail}")

    def check_output(label, result):
        if result.returncode != 0:
            report(False, label, f"exit={result.returncode} {(result.stderr or result.stdout).strip()[:300]}")
            return
        got = result.stdout.splitlines()
        want = list(expected.values())
        bad = [(v, w) for v, w in zip(got, want) if v != w]
        report(got == want and not result.stderr, label,
               f"got {len(got)}/{len(want)} lines, differences: {bad[:3]}, stderr: {result.stderr[:300]}")

    with tempfile.TemporaryDirectory(prefix="strided_ranges_") as td:
        src = os.path.join(td, "main.swt")
        with open(src, "w") as f:
            f.write(gen_source())

        runners = [("native", [], [])]
        if QEMU:
            runners.append(("aarch64", ["--target", "aarch64"], [QEMU]))
        else:
            print("  [SKIP] aarch64 run (no qemu-aarch64)")
        if NODE:
            runners.append(("wasm32", ["--target", "wasm32"], []))
        else:
            print("  [SKIP] wasm32 run (no node)")

        bad_src = Path(td) / "bad.swt"
        invalid = [("Int", "0"), ("Int", "-3"), ("U64", "0u64")]
        for ty, step in invalid:
            bad_src.write_text(invalid_step(ty, step, True))
            r = build(compiler, bad_src, os.path.join(td, "bad"), ["--human"])
            report(r.returncode == 1 and "error[E1302]" in r.stderr and "positive integer" in r.stderr,
                   f"comptime rejects {ty} step {step} on empty range", r.stderr[:500])

        for target, flags, prefix in runners:
            out = os.path.join(td, target)
            for mode, opts in (("unoptimized", ["--no-opt"]), ("release", ["--release", "--strip"])):
                label = f"{target} {mode}"
                opts = flags + opts + ["--verify-codegen"]
                r = build(compiler, src, out, opts)
                report(r.returncode == 0, f"{label} build", (r.stderr or r.stdout).strip()[:600])
                if r.returncode:
                    continue

                def run():
                    if target == "wasm32":
                        return run_wasm(out)
                    return subprocess.run([*prefix, out], capture_output=True, text=True, timeout=15)

                check_output(f"{label} run", run())
                for ty, step in invalid:
                    bad_src.write_text(invalid_step(ty, step, False))
                    r = build(compiler, bad_src, out, opts)
                    if r.returncode:
                        report(False, f"{label} invalid-step build", r.stderr[:500])
                        continue
                    r = run()
                    if target == "wasm32":
                        trapped = r.returncode != 0 and "RuntimeError: unreachable" in r.stderr
                    else:
                        trapped = r.returncode == 101 and f"panic: runtime panic at {bad_src}:3 in evaluate" in r.stderr
                    report(trapped and not r.stdout, f"{label} rejects {ty} step {step} on empty range",
                           f"exit={r.returncode} {r.stderr[:400]}")
                for case, body in overflow_cases():
                    bad_src.write_text(overflow_source(body))
                    r = build(compiler, bad_src, out, opts)
                    if r.returncode:
                        report(False, f"{label} {case} build", r.stderr[:500])
                        continue
                    r = run()
                    if target == "wasm32":
                        trapped = r.returncode != 0 and "RuntimeError: unreachable" in r.stderr
                    else:
                        where = f"panic: integer overflow at {bad_src}:7 in probe"
                        trapped = r.returncode == 101 and where in r.stderr
                    report(trapped and not r.stdout, f"{label} overflow: {case}",
                           f"exit={r.returncode} {r.stdout[:150]} {r.stderr[:400]}")

        for target, magic in [("macos-aarch64", b"\xcf\xfa\xed\xfe"), ("windows-x64", b"MZ")]:
            out = os.path.join(td, target)
            r = build(compiler, src, out, ["--target", target])
            ok = r.returncode == 0
            if ok:
                with open(out, "rb") as f:
                    ok = f.read(4).startswith(magic)
            report(ok, f"{target} build", (r.stderr or r.stdout).strip()[:300])

    check_desktop_steps(compiler)
    print(f"strided_ranges: {passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
